// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use core::future::Future;
use core::task::{Poll, Waker};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Transaction, Txid};
use lightning::blinded_path::message::NextMessageHop;
use lightning::chain::chaininterface::FundingCandidate;
use lightning::chain::transaction::OutPoint as LdkOutPoint;
use lightning::events::bump_transaction::BumpTransactionEvent;
#[cfg(not(feature = "uniffi"))]
use lightning::events::PaidBolt12Invoice;
use lightning::events::{
	ClosureReason, Event as LdkEvent, FundingInfo, HTLCHandlingFailureType,
	InboundHTLCLocator as LdkInboundHtlcLocator,
	NegotiationFailureReason as LdkNegotiationFailureReason,
	OutboundHTLCLocator as LdkOutboundHtlcLocator, PaymentFailureReason, PaymentPurpose,
	ReplayEvent,
};
use lightning::ln::channel_state::{SpliceCandidateDetails, SpliceCandidateStatus};
use lightning::ln::channelmanager::{FailureCode, PaymentId, TrustedChannelFeatures};
use lightning::ln::funding::FundingContribution;
use lightning::ln::types::ChannelId;
use lightning::routing::gossip::NodeId;
use lightning::sign::{EntropySource, SpendableOutputDescriptor};
use lightning::util::config::{ChannelConfigOverrides, ChannelConfigUpdate};
use lightning::util::errors::APIError;
use lightning::util::persist::KVStore;
use lightning::util::ser::{CollectionLength, Readable, ReadableArgs, Writeable, Writer};
use lightning::{
	impl_writeable_tlv_based, impl_writeable_tlv_based_enum,
	impl_writeable_tlv_based_enum_upgradable,
};
use lightning_liquidity::lsps2::utils::compute_opening_fee;
use lightning_types::payment::{PaymentHash, PaymentPreimage};
use lightning_types::string::UntrustedString;

use crate::config::{may_announce_channel, Config, PEER_RECONNECTION_INTERVAL};
use crate::connection::ConnectionManager;
use crate::data_store::{DataStoreUpdateResult, UpdatableObject};
use crate::fail_stop::{FailStopCell, FailStopOperation};
use crate::fee_estimator::ConfirmationTarget;
#[cfg(feature = "uniffi")]
use crate::ffi::PaidBolt12Invoice;
use crate::inbound_channel_policy::check_inbound_channel;
use crate::io::{
	EVENT_QUEUE_PERSISTENCE_KEY, EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
	EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::liquidity::LiquiditySource;
use crate::logger::{log_debug, log_error, log_info, log_trace, log_warn, LdkLogger, Logger};
use crate::payment::asynchronous::om_mailbox::OnionMessageMailbox;
use crate::payment::asynchronous::static_invoice_store::StaticInvoiceStore;
use crate::payment::attempt::{
	bind_failure, bind_success, current_attempt, locate, FailureBinding, Located, SuccessBinding,
};
use crate::payment::forwarding_store::{ForwardRecord, ForwardingStore};
use crate::payment::inbound_hash_index::InboundPaymentHashIndex;
use crate::payment::reservation::Reservations;
use crate::payment::store::{
	Channel, PaymentDetails, PaymentDetailsUpdate, PaymentDirection, PaymentKind, PaymentStatus,
	StoredPaymentDetails, TransactionType,
};
use crate::payment::PaymentMetadata;
use crate::probing::Prober;
use crate::runtime::Runtime;
use crate::splice_watch::{round_to_follow, SpliceWatch, Unsignable};
use crate::types::{
	ChainMonitor, CustomTlvRecord, DynStore, KeysManager, OnionMessenger, PaymentStore, Sweeper,
	TombstoneStore, UserSpliceId, Wallet,
};
use crate::wallet::provenance::{ChannelOutputRole, ChannelTxFacts, FactsRecordOutcome};
use crate::wallet::{
	closed_channel_tracked_rounds, funding_candidates, tracked_splice_rounds, DiscardedFunding,
	HandOverGuard, OwnerError, SignedFundingRecord, SignedRoundError,
};
use crate::{
	apply_zero_conf_splice_min_depths, hex_utils, trusts_peer_0conf, ChannelManager, Error, Graph,
	PeerInfo, PeerStore, UserChannelId,
};

/// Identifies the channel and counterparty that a HTLC was processed with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HTLCLocator {
	/// The channel that the HTLC was sent or received on.
	pub channel_id: ChannelId,
	/// The amount, in milli-satoshis, of the HTLC that was sent or received, if known.
	///
	/// This will be `None` for events serialized by LDK Node v0.7.0 and prior.
	pub amount_msat: Option<u64>,
	/// The `user_channel_id` for the channel.
	///
	/// Will only be `None` for events serialized with LDK Node v0.3.0 or prior, or if the
	/// payment was settled via an on-chain transaction.
	pub user_channel_id: Option<UserChannelId>,
	/// The node id of the counterparty for this HTLC.
	///
	/// This is only `None` for HTLCs received prior to LDK Node v0.5 or for events serialized by
	/// versions prior to v0.5.
	pub node_id: Option<PublicKey>,
}

impl_writeable_tlv_based!(HTLCLocator, {
	(1, channel_id, required),
	(3, user_channel_id, option),
	(5, node_id, option),
	(7, amount_msat, option),
});

impl From<LdkInboundHtlcLocator> for HTLCLocator {
	fn from(value: LdkInboundHtlcLocator) -> Self {
		HTLCLocator {
			channel_id: value.channel_id,
			amount_msat: value.amount_msat,
			user_channel_id: value.user_channel_id.map(|u| UserChannelId(u)),
			node_id: value.node_id,
		}
	}
}

impl From<LdkOutboundHtlcLocator> for HTLCLocator {
	fn from(value: LdkOutboundHtlcLocator) -> Self {
		HTLCLocator {
			channel_id: value.channel_id,
			amount_msat: value.amount_msat,
			user_channel_id: value.user_channel_id.map(|u| UserChannelId(u)),
			node_id: value.node_id,
		}
	}
}

/// The reason a channel splice failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpliceFailureReason {
	/// The reason was not available.
	Unknown,
	/// The peer disconnected during negotiation. The splice may be re-initiated once the peer
	/// reconnects.
	PeerDisconnected,
	/// The counterparty explicitly aborted the negotiation. Re-initiating with the same
	/// parameters is unlikely to succeed — consider adjusting them or waiting for the
	/// counterparty to initiate.
	CounterpartyAborted {
		/// The counterparty's abort message.
		///
		/// This is counterparty-provided data. Use `Display` on [`UntrustedString`] for safe
		/// logging.
		msg: UntrustedString,
	},
	/// An error occurred during interactive transaction negotiation (e.g., the counterparty sent
	/// an invalid message). The negotiation was aborted.
	NegotiationError {
		/// A developer-readable error message.
		msg: String,
	},
	/// The funding contribution was invalid (e.g., insufficient balance for the splice amount).
	/// The splice may be re-initiated with adjusted parameters.
	ContributionInvalid,
	/// The negotiation was canceled by this node, which it does when it cannot sign the splice's
	/// funding transaction or LDK refuses the signed transaction.
	LocallyCanceled,
	/// The channel is closing, so the negotiation cannot continue. See [`Event::ChannelClosed`]
	/// for the closure reason.
	ChannelClosing,
	/// The contribution's feerate was too low to replace the splice's in-flight funding
	/// transaction. The fee bump may be re-initiated once feerates allow it.
	FeeRateTooLow,
	/// A fee bump could not be initiated (e.g., a prior splice funding transaction already
	/// confirmed). The channel remains operational.
	CannotInitiateRbf,
}

impl From<LdkNegotiationFailureReason> for SpliceFailureReason {
	fn from(reason: LdkNegotiationFailureReason) -> Self {
		match reason {
			LdkNegotiationFailureReason::Unknown => Self::Unknown,
			LdkNegotiationFailureReason::PeerDisconnected => Self::PeerDisconnected,
			LdkNegotiationFailureReason::CounterpartyAborted { msg } => {
				Self::CounterpartyAborted { msg }
			},
			LdkNegotiationFailureReason::NegotiationError { msg } => Self::NegotiationError { msg },
			LdkNegotiationFailureReason::ContributionInvalid => Self::ContributionInvalid,
			LdkNegotiationFailureReason::LocallyCanceled => Self::LocallyCanceled,
			LdkNegotiationFailureReason::ChannelClosing => Self::ChannelClosing,
			LdkNegotiationFailureReason::FeeRateTooLow => Self::FeeRateTooLow,
			LdkNegotiationFailureReason::CannotInitiateRbf => Self::CannotInitiateRbf,
		}
	}
}

impl_writeable_tlv_based_enum_upgradable!(SpliceFailureReason,
	(1, Unknown) => {},
	(3, PeerDisconnected) => {},
	(5, CounterpartyAborted) => {
		(1, msg, required),
	},
	(7, NegotiationError) => {
		(1, msg, required),
	},
	(9, ContributionInvalid) => {},
	(11, LocallyCanceled) => {},
	(13, ChannelClosing) => {},
	(15, FeeRateTooLow) => {},
	(17, CannotInitiateRbf) => {},
);

/// An output paid from a channel by a splice-out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SpliceOutput {
	/// The amount paid to the output, in satoshis.
	pub amount_sats: u64,
	/// The script the output pays to.
	pub script_pubkey: ScriptBuf,
}

impl_writeable_tlv_based!(SpliceOutput, {
	(0, amount_sats, required),
	(2, script_pubkey, required),
});

/// What a splice does with this node's on-chain funds, as asked of the [`Node`] API call that
/// initiated it. A fee bump of a splice's funding transaction rebuilds the splice's contribution
/// at a higher feerate, so a bump describes the splice it bumps: the same outputs, or the same
/// amount, less what the higher fee takes from a splice-in of all available funds.
///
/// [`Node`]: crate::Node
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpliceParameters {
	/// Funds are added to the channel, via [`Node::splice_in`] or [`Node::splice_in_with_all`].
	///
	/// [`Node::splice_in`]: crate::Node::splice_in
	/// [`Node::splice_in_with_all`]: crate::Node::splice_in_with_all
	In {
		/// The amount added to the channel, in satoshis, net of fees and change. This is what the
		/// splice's contribution adds, which can exceed the amount asked of [`Node::splice_in`] by
		/// what the wallet reserved for fees beyond the fee the splice pays. For
		/// [`Node::splice_in_with_all`], it is the amount the available funds resolved to.
		///
		/// [`Node::splice_in`]: crate::Node::splice_in
		///
		/// [`Node::splice_in_with_all`]: crate::Node::splice_in_with_all
		amount_sats: u64,
	},
	/// Funds are removed from the channel, via [`Node::splice_out`] or [`Node::splice_out_max`].
	///
	/// [`Node::splice_out`]: crate::Node::splice_out
	/// [`Node::splice_out_max`]: crate::Node::splice_out_max
	Out {
		/// The outputs paid from the channel.
		outputs: Vec<SpliceOutput>,
	},
}

impl From<&FundingContribution> for SpliceParameters {
	/// A contribution adding to the channel is a splice-in, and one adding nothing is a splice-out:
	/// this node's splice-outs pay outputs from the channel balance, so they add nothing to it,
	/// whereas its splice-ins add to it and pay outputs only to this node's own wallet (the anchor
	/// reserve a splice-in of all available funds keeps back), which are not what the splice is
	/// for. One exception: a splice-out that [`Node::bump_channel_funding_fee`] funds from the
	/// on-chain wallet keeps in the channel any surplus left by dropping change, and is then
	/// reported as a splice-in of that surplus.
	///
	/// [`Node::bump_channel_funding_fee`]: crate::Node::bump_channel_funding_fee
	fn from(contribution: &FundingContribution) -> Self {
		let value_added = contribution.value_added();
		if value_added > Amount::ZERO {
			Self::In { amount_sats: value_added.to_sat() }
		} else {
			Self::Out {
				outputs: contribution
					.outputs()
					.iter()
					.map(|o| SpliceOutput {
						amount_sats: o.value.to_sat(),
						script_pubkey: o.script_pubkey.clone(),
					})
					.collect(),
			}
		}
	}
}

impl_writeable_tlv_based_enum_upgradable!(SpliceParameters,
	(1, In) => {
		(1, amount_sats, required),
	},
	(3, Out) => {
		(1, outputs, required_vec),
	},
);

/// An event emitted by [`Node`], which should be handled by the user.
///
/// [`Node`]: [`crate::Node`]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum Event {
	/// A sent payment was successful.
	PaymentSuccessful {
		/// A local identifier used to track the payment.
		payment_id: PaymentId,
		/// The hash of the payment.
		payment_hash: PaymentHash,
		/// The preimage to the `payment_hash`.
		///
		/// Note that this serves as a payment receipt.
		///
		/// Will only be `None` for events serialized with LDK Node v0.4.2 or prior.
		payment_preimage: Option<PaymentPreimage>,
		/// The total fee which was spent at intermediate hops in this payment.
		fee_paid_msat: Option<u64>,
		/// The BOLT12 invoice that was paid.
		///
		/// This is useful for proof of payment. A third party can verify that the payment was made
		/// by checking that the `payment_hash` in the invoice matches `sha256(payment_preimage)`.
		///
		/// Will be `None` for non-BOLT12 payments.
		///
		/// Note that static invoices (indicated by [`PaidBolt12Invoice::StaticInvoice`], used for
		/// async payments) do not support proof of payment as the payment hash is not derived
		/// from a preimage known only to the recipient.
		bolt12_invoice: Option<PaidBolt12Invoice>,
	},
	/// A sent payment has failed.
	PaymentFailed {
		/// A local identifier used to track the payment.
		payment_id: PaymentId,
		/// The hash of the payment.
		///
		/// This will be `None` if the payment failed before receiving an invoice when paying a
		/// BOLT12 [`Offer`].
		///
		/// [`Offer`]: lightning::offers::offer::Offer
		payment_hash: Option<PaymentHash>,
		/// The reason why the payment failed.
		///
		/// This will be `None` for events serialized by LDK Node v0.2.1 and prior.
		reason: Option<PaymentFailureReason>,
	},
	/// A payment has been received.
	PaymentReceived {
		/// A local identifier used to track the payment.
		payment_id: PaymentId,
		/// The hash of the payment.
		payment_hash: PaymentHash,
		/// The value, in thousandths of a satoshi, that has been received.
		amount_msat: u64,
		/// Custom TLV records received on the payment
		custom_records: Vec<CustomTlvRecord>,
		/// The id of the claim behind this event, which tells apart repeat payments sharing a
		/// `payment_id`.
		///
		/// This will be `None` for events queued before it was recorded.
		claim_id: Option<PaymentId>,
	},
	/// An inbound payment was failed back to the payer instead of being claimed.
	///
	/// Emitted for each HTLC failed back. When LDK Node refuses a multi-part payment, the first
	/// part carries the reason and later parts report [`PaymentReceiveFailureReason::Other`].
	PaymentReceiveFailed {
		/// The hash of the payment.
		payment_hash: PaymentHash,
		/// Why the payment was failed back.
		reason: PaymentReceiveFailureReason,
	},
	/// A payment has been forwarded.
	PaymentForwarded {
		/// The set of incoming HTLCs that were forwarded to our node. Contains a single HTLC for
		/// source-routed payments, and may contain multiple HTLCs when we acted as a trampoline
		/// router.
		prev_htlcs: Vec<HTLCLocator>,
		/// The set of outgoing HTLCs forwarded by our node. Contains a single HTLC for regular
		/// source-routed payments, and may contain multiple HTLCs when we acted as a trampoline
		/// router.
		next_htlcs: Vec<HTLCLocator>,
		/// The total fee, in milli-satoshis, which was earned as a result of the payment.
		///
		/// Note that if we force-closed the channel over which we forwarded an HTLC while the HTLC
		/// was pending, the amount the next hop claimed will have been rounded down to the nearest
		/// whole satoshi. Thus, the fee calculated here may be higher than expected as we still
		/// claimed the full value in millisatoshis from the source. In this case,
		/// `claim_from_onchain_tx` will be set.
		///
		/// If the channel which sent us the payment has been force-closed, we will claim the funds
		/// via an on-chain transaction. In that case we do not yet know the on-chain transaction
		/// fees which we will spend and will instead set this to `None`.
		total_fee_earned_msat: Option<u64>,
		/// The share of the total fee, in milli-satoshis, which was withheld in addition to the
		/// forwarding fee.
		///
		/// This will only be `Some` if we forwarded an intercepted HTLC with less than the
		/// expected amount. This means our counterparty accepted to receive less than the invoice
		/// amount.
		///
		/// The caveat described above the `total_fee_earned_msat` field applies here as well.
		skimmed_fee_msat: Option<u64>,
		/// If this is `true`, the forwarded HTLC was claimed by our counterparty via an on-chain
		/// transaction.
		claim_from_onchain_tx: bool,
		/// The final amount forwarded, in milli-satoshis, after the fee is deducted.
		outbound_amount_forwarded_msat: u64,
	},
	/// A payment for a BOLT 11 invoice with a user-provided payment hash has been received.
	///
	/// This needs to be manually claimed by supplying the correct preimage to [`claim_for_id`].
	///
	/// If the provided parameters don't match the expectations or the preimage can't be
	/// retrieved in time, should be failed-back via [`fail_for_id`].
	///
	/// For every payment, the caller must verify that `claimable_amount_msat` meets their
	/// expectations before claiming, including payments for invoices created before upgrading.
	///
	/// Note claiming will necessarily fail after the `claim_deadline` has been reached.
	///
	/// This event is only emitted for unknown BOLT 11 payments if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. Enabling this may let any
	/// holder of a valid invoice generated by this node tie up inbound HTLC slots and grow the
	/// persisted event queue until the payment is claimed, failed, or times out.
	///
	/// If the same payment hash is paid more than once, claiming each event accepts each
	/// payment. Unexpected duplicate or late payments should be failed back.
	///
	/// Any `_for_hash` invoices created with LDK Node v0.7 or prior can still emit this event
	/// after upgrade and must be claimed or failed back regardless of the config setting.
	///
	/// [`claim_for_id`]: crate::payment::Bolt11Payment::claim_for_id
	/// [`fail_for_id`]: crate::payment::Bolt11Payment::fail_for_id
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	PaymentClaimable {
		/// A local identifier used to track the payment.
		payment_id: PaymentId,
		/// The hash of the payment.
		payment_hash: PaymentHash,
		/// The value, in thousandths of a satoshi, that is claimable.
		claimable_amount_msat: u64,
		/// The block height at which this payment will be failed back and will no longer be
		/// eligible for claiming.
		claim_deadline: Option<u32>,
		/// Custom TLV records attached to the payment
		custom_records: Vec<CustomTlvRecord>,
	},
	/// A channel has been created and is pending confirmation on-chain.
	ChannelPending {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The `user_channel_id` of the channel.
		user_channel_id: UserChannelId,
		/// The `temporary_channel_id` this channel used to be known by during channel establishment.
		former_temporary_channel_id: ChannelId,
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: PublicKey,
		/// The outpoint of the channel's funding transaction.
		funding_txo: OutPoint,
	},
	/// A channel is ready to be used.
	///
	/// This event is emitted when:
	/// - A new channel has been established and is ready for use
	/// - An existing channel has been spliced and is ready with the new funding output
	ChannelReady {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The `user_channel_id` of the channel.
		user_channel_id: UserChannelId,
		/// The `node_id` of the channel counterparty.
		///
		/// This will be `None` for events serialized by LDK Node v0.1.0 and prior.
		counterparty_node_id: Option<PublicKey>,
		/// The outpoint of the channel's funding transaction.
		///
		/// This represents the channel's current funding output, which may change when the
		/// channel is spliced. For spliced channels, this will contain the new funding output
		/// from the confirmed splice transaction.
		///
		/// This will be `None` for events serialized by LDK Node v0.6.0 and prior.
		funding_txo: Option<OutPoint>,
	},
	/// A channel has been closed.
	ChannelClosed {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The `user_channel_id` of the channel.
		user_channel_id: UserChannelId,
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: PublicKey,
		/// This will be `None` for events serialized by LDK Node v0.2.1 and prior.
		reason: Option<ClosureReason>,
		/// Upper bound on local balance in msats before close; `None` on legacy events.
		last_local_balance_msat: Option<u64>,
		/// Channel funding outpoint; `None` if closed before funding or on legacy events.
		channel_funding_txo: Option<OutPoint>,
	},
	/// A channel splice with local inputs or outputs has been negotiated and the funding
	/// transaction is pending confirmation on-chain.
	///
	/// This event is not emitted when only the counterparty contributes to a splice.
	SpliceNegotiated {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The `user_channel_id` of the channel.
		user_channel_id: UserChannelId,
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: PublicKey,
		/// The outpoint of the channel's splice funding transaction.
		new_funding_txo: OutPoint,
		/// The id given to the call that made our contribution to the splice, or that the LSPS2
		/// service gave its own splice.
		///
		/// Will be `None` for a contribution that carries no id, for a channel written by a version
		/// that did not record our contribution, and for events serialized by versions that did
		/// not record it.
		user_splice_id: Option<UserSpliceId>,
	},
	/// A channel splice negotiation round with local inputs or outputs, or a fee bump of a
	/// splice's funding transaction, has failed.
	///
	/// A failed fee bump leaves the splice it meant to bump unaffected; in particular, the
	/// splice's in-flight funding transaction may still confirm.
	///
	/// LDK has persisted the failure by the time this is emitted, so that a crash cannot bring the
	/// round back. That does not tell whether it can confirm: LDK also reports a round as failed
	/// whose signatures may have left, which [`Node::splice_out_rounds`] tells for a splice-out.
	///
	/// This event is not emitted when only the counterparty contributes to a splice.
	///
	/// [`Node::splice_out_rounds`]: crate::Node::splice_out_rounds
	SpliceNegotiationFailed {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The `user_channel_id` of the channel.
		user_channel_id: UserChannelId,
		/// The `node_id` of the channel counterparty.
		counterparty_node_id: PublicKey,
		/// The reason the splice failed.
		///
		/// Will be `None` for events serialized by LDK Node v0.7.
		reason: Option<SpliceFailureReason>,
		/// What the failed splice would have done with this node's funds. A failed fee bump
		/// describes the splice it meant to bump.
		///
		/// Will be `None` for events serialized by LDK Node v0.7, and for a failure LDK persisted
		/// before an upgrade to this version and reports after it.
		parameters: Option<SpliceParameters>,
		/// The id given to the call that made the failed contribution, or that the LSPS2 service
		/// gave its own splice.
		///
		/// Will be `None` for a contribution that carries no id, whenever `parameters` is `None`,
		/// and for events serialized by versions that did not record it.
		user_splice_id: Option<UserSpliceId>,
	},
	/// An on-chain wallet sync changed the wallet's transactions or its chain tip.
	///
	/// Raised once per sync that changed either: an Esplora sync, or on a Bitcoin Core source each
	/// connected block and each mempool poll. It is raised after the payment store reflects the
	/// change and before the wallet persists it, so a crash in between raises it again on the next
	/// sync. It is not raised for a sync that changed nothing, nor unless
	/// [`Config::emit_onchain_wallet_synced_events`] is enabled.
	///
	/// Transactions this node broadcasts enter the wallet when broadcast, not by a sync, so their
	/// appearance and their replacement by a fee bump are not reported; their confirmation,
	/// unconfirmation or drop is.
	///
	/// [`Config::emit_onchain_wallet_synced_events`]: crate::config::Config::emit_onchain_wallet_synced_events
	OnchainWalletSynced {
		/// The wallet transactions the sync saw appear, confirm, unconfirm, be replaced or be
		/// dropped, each once. Empty if only the chain tip moved.
		txids: Vec<Txid>,
		/// The height of the wallet's chain tip after the sync.
		tip_height: u32,
		/// Each synced transaction's direction and channel classification as recorded during
		/// the sync, in the same order as `txids`.
		txs: Vec<OnchainSyncedTx>,
	},
	/// The on-chain status of a transaction of one of this node's splice-outs changed, as
	/// [`Node::splice_tx_status`] reports it: it started being followed, confirmed, its
	/// confirmation count changed (up to LDK's `ANTI_REORG_DELAY`, past which it is treated as
	/// final), it was reorged out, or another transaction spending the same funding confirmed
	/// instead, was reorged out, or reached `ANTI_REORG_DELAY`, although the status then reads as
	/// before. A restart may raise it again for a status already reported.
	///
	/// Only raised if [`Config::emit_splice_tx_status_changed_events`] is enabled.
	///
	/// [`Node::splice_tx_status`]: crate::Node::splice_tx_status
	/// [`Config::emit_splice_tx_status_changed_events`]: crate::config::Config::emit_splice_tx_status_changed_events
	SpliceTxStatusChanged {
		/// The transaction whose status changed.
		txid: Txid,
	},
	/// A negotiated or signed channel splice round with local inputs or outputs was discarded
	/// without confirming: the channel closed, a sibling round locked, a conflicting transaction
	/// confirmed beyond the reorg depth, or an unbroadcast round was abandoned.
	///
	/// This event is not emitted when only the counterparty contributed to a splice.
	SpliceDiscarded {
		/// The `channel_id` of the channel.
		channel_id: ChannelId,
		/// The transaction id of the discarded splice round, if one was recorded.
		txid: Option<Txid>,
		/// Why the splice round was discarded.
		reason: SpliceDiscardReason,
		/// The id given to the call that made our contribution to the round, or that the LSPS2
		/// service gave its own splice.
		///
		/// Will be `None` for a contribution that carries no id, or for a round recorded by a
		/// version that did not persist it.
		user_splice_id: Option<UserSpliceId>,
	},
}

impl_writeable_tlv_based_enum!(Event,
	(0, PaymentSuccessful) => {
		(0, payment_hash, required),
		(1, fee_paid_msat, option),
		(3, payment_id, required),
		(5, payment_preimage, option),
		(7, bolt12_invoice, option),
	},
	(1, PaymentFailed) => {
		(0, payment_hash, option),
		(1, reason, upgradable_option),
		(3, payment_id, required),
	},
	(2, PaymentReceived) => {
		(0, payment_hash, required),
		(1, payment_id, required),
		(2, amount_msat, required),
		(3, custom_records, optional_vec),
		// Fork-private: odd so older readers skip it, high so upstream will not take it.
		(1_000_001, claim_id, option),
	},
	(3, ChannelReady) => {
		(0, channel_id, required),
		(1, counterparty_node_id, option),
		(2, user_channel_id, required),
		(3, funding_txo, option),
	},
	(4, ChannelPending) => {
		(0, channel_id, required),
		(2, user_channel_id, required),
		(4, former_temporary_channel_id, required),
		(6, counterparty_node_id, required),
		(8, funding_txo, required),
	},
	(5, ChannelClosed) => {
		(0, channel_id, required),
		(1, counterparty_node_id, required),
		(2, user_channel_id, required),
		(3, reason, upgradable_option),
		(1_000_001, last_local_balance_msat, option), // Fork type; renumber when upstreamed
		(1_000_003, channel_funding_txo, option), // Fork type; renumber when upstreamed
	},
	(6, PaymentClaimable) => {
		(0, payment_hash, required),
		(2, payment_id, required),
		(4, claimable_amount_msat, required),
		(6, claim_deadline, option),
		(7, custom_records, optional_vec),
	},
	(7, PaymentForwarded) => {
		// Legacy fields: read from old data, never written.
		(0, legacy_prev_channel_id, (legacy, ChannelId, |_| Ok(()), |_: &Event| None::<Option<ChannelId>>)),
		(1, legacy_prev_node_id, (legacy, PublicKey, |_| Ok(()), |_: &Event| None::<Option<PublicKey>>)),
		(2, legacy_next_channel_id, (legacy, ChannelId, |_| Ok(()), |_: &Event| None::<Option<ChannelId>>)),
		(3, legacy_next_node_id, (legacy, PublicKey, |_| Ok(()), |_: &Event| None::<Option<PublicKey>>)),
		(4, legacy_prev_user_channel_id, (legacy, u128, |_| Ok(()), |_: &Event| None::<Option<u128>>)),
		(6, legacy_next_user_channel_id, (legacy, u128, |_| Ok(()), |_: &Event| None::<Option<u128>>)),
		(8, total_fee_earned_msat, option),
		(10, skimmed_fee_msat, option),
		(12, claim_from_onchain_tx, required),
		(14, outbound_amount_forwarded_msat, (default_value, 0)),
		(15, prev_htlcs, (default_value_vec, vec![HTLCLocator {
			channel_id: legacy_prev_channel_id.ok_or(lightning::ln::msgs::DecodeError::InvalidValue)?,
			amount_msat: None,
			user_channel_id: legacy_prev_user_channel_id.map(UserChannelId),
			node_id: legacy_prev_node_id,
		}])),
		(17, next_htlcs, (default_value_vec, vec![HTLCLocator {
			channel_id: legacy_next_channel_id.ok_or(lightning::ln::msgs::DecodeError::InvalidValue)?,
			amount_msat: None,
			user_channel_id: legacy_next_user_channel_id.map(UserChannelId),
			node_id: legacy_next_node_id,
		}])),
	},
	(8, SpliceNegotiated) => {
		(1, channel_id, required),
		(3, counterparty_node_id, required),
		(5, user_channel_id, required),
		(7, new_funding_txo, required),
		(1_000_001, user_splice_id, option), // Fork type; renumber when upstreamed
	},
	(9, SpliceNegotiationFailed) => {
		(1, channel_id, required),
		(3, counterparty_node_id, required),
		(5, user_channel_id, required),
		// TLV 7 (abandoned_funding_txo) may be set for LDK Node v0.7.
		(9, reason, upgradable_option),
		(11, parameters, upgradable_option),
		(1_000_001, user_splice_id, option), // Fork type; renumber when upstreamed
	},
	// The fork's own variant, kept clear of upstream's next numbers until it is renumbered upstream.
	(255, PaymentReceiveFailed) => {
		(0, payment_hash, required),
		(2, reason, required),
	},
	// The fork's own variant, kept clear of upstream's next numbers until it is renumbered upstream.
	(253, OnchainWalletSynced) => {
		(0, txids, required_vec),
		(2, tip_height, required),
		(5, txs, optional_vec),
	},
	// The fork's own variant, kept clear of upstream's next numbers until it is renumbered upstream.
	(251, SpliceTxStatusChanged) => {
		(0, txid, required),
	},
	// The fork's own variant, kept clear of upstream's next numbers until it is renumbered upstream.
	(249, SpliceDiscarded) => {
		(0, channel_id, required),
		(2, txid, option),
		(4, reason, required),
		(1_000_001, user_splice_id, option), // Fork type; renumber when upstreamed
	},
);

/// Direction and channel classification of a wallet transaction reported by
/// [`Event::OnchainWalletSynced`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OnchainSyncedTx {
	/// The transaction id.
	pub txid: Txid,
	/// Whether the transaction moved funds into or out of the wallet.
	pub direction: PaymentDirection,
	/// What this node's channels make the transaction out to be, or `None` for an ordinary
	/// on-chain payment.
	pub tx_type: Option<TransactionType>,
	/// Matched payment record id; `None` only when decoded from legacy bytes.
	pub payment_id: Option<PaymentId>,
}

impl_writeable_tlv_based!(OnchainSyncedTx, {
	(0, txid, required),
	(2, direction, required),
	(4, tx_type, option),
	(1_000_001, payment_id, option), // Fork type; renumber when upstreamed
});

/// Why a negotiated or signed channel splice round with local inputs or outputs was discarded
/// without confirming, in [`Event::SpliceDiscarded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpliceDiscardReason {
	/// The round was signed while awaiting broadcast and abandoned before confirming.
	Abandoned,
	/// The channel closed with no remaining splice round of ours that can still confirm.
	ChannelClosed,
	/// A conflicting transaction confirmed beyond the reorg depth, invalidating the round.
	Conflicted,
	/// A sibling splice round was promoted to the channel's funding, superseding this round.
	Superseded,
}

impl_writeable_tlv_based_enum!(SpliceDiscardReason,
	(0, Abandoned) => {},
	(2, ChannelClosed) => {},
	(4, Conflicted) => {},
	(6, Superseded) => {},
);

/// Why an inbound payment was failed back, in [`Event::PaymentReceiveFailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PaymentReceiveFailureReason {
	/// The payment was for a payment this node itself sent; circular payments are unsupported.
	CircularPayment,
	/// A payment with the same hash was already received.
	DuplicatePayment,
	/// The counterparty withheld more than the LSPS2 opening fee the payment's invoice allows.
	ExcessiveSkimmedFee {
		/// The fee the counterparty withheld, in millisatoshis.
		counterparty_skimmed_fee_msat: u64,
		/// The most the invoice allows it to withhold, in millisatoshis.
		max_total_opening_fee_msat: u64,
	},
	/// The counterparty withheld a fee the payment's LSPS2 metadata gives no limit for: the
	/// invoice carries none, or one that does not decode or does not fit the payment.
	UnexpectedSkimmedFee {
		/// The fee the counterparty withheld, in millisatoshis.
		counterparty_skimmed_fee_msat: u64,
	},
	/// The payment was to a BOLT11 payment hash this node does not know.
	UnknownPaymentHash,
	/// The payment could not be claimed because its preimage is unknown.
	UnknownPreimage,
	/// The sender included an even, so required, custom TLV this node does not understand.
	UnknownRequiredTlv {
		/// The first such TLV's type.
		tlv_type: u64,
	},
	/// LDK failed the payment back itself, for instance on a multi-part payment timeout, or the
	/// application did; LDK's reason is logged.
	Other,
}

impl_writeable_tlv_based_enum!(PaymentReceiveFailureReason,
	(0, CircularPayment) => {},
	(2, DuplicatePayment) => {},
	(4, ExcessiveSkimmedFee) => {
		(0, counterparty_skimmed_fee_msat, required),
		(2, max_total_opening_fee_msat, required),
	},
	(6, UnexpectedSkimmedFee) => {
		(0, counterparty_skimmed_fee_msat, required),
	},
	(8, UnknownPaymentHash) => {},
	(10, UnknownPreimage) => {},
	(12, Other) => {},
	(14, UnknownRequiredTlv) => {
		(0, tlv_type, required),
	},
);

fn is_already_claimed(stored: &StoredPaymentDetails, claim_id: PaymentId) -> bool {
	stored.details.direction == PaymentDirection::Inbound
		&& stored.emitted_claim_ids.contains(&claim_id)
}

#[derive(Debug)]
pub(crate) enum EventQueueCommitError<E> {
	AfterPersist(E),
	PersistQueue(Error),
}

pub struct EventQueue<L: Deref>
where
	L::Target: LdkLogger,
{
	queue: Arc<Mutex<VecDeque<Event>>>,
	/// Serializes `add_event` / `event_handled` end-to-end (snapshot compute -> persist ->
	/// in-memory commit) so that in-memory state is only ever advanced after its snapshot
	/// has been durably persisted, and so that persistence submissions happen in the same
	/// order as the logical queue mutations. This is what makes failed enqueues/acks leave
	/// memory intact and keeps built-in store write-version allocation strictly ordered.
	operation_lock: tokio::sync::Mutex<()>,
	/// Claims whose `after_persist` failed in this process after their event was already persisted
	/// (either freshly pushed or loaded from disk and hit on the skip branch), so replays skip
	/// re-queuing even after `event_handled()` until `after_persist` succeeds.
	published_in_process_claims: Mutex<HashSet<PaymentId>>,
	waker: Arc<Mutex<Option<Waker>>>,
	kv_store: Arc<DynStore>,
	logger: L,
}

impl<L: Deref> EventQueue<L>
where
	L::Target: LdkLogger,
{
	pub(crate) fn new(kv_store: Arc<DynStore>, logger: L) -> Self {
		let queue = Arc::new(Mutex::new(VecDeque::new()));
		let waker = Arc::new(Mutex::new(None));
		Self {
			queue,
			operation_lock: tokio::sync::Mutex::new(()),
			published_in_process_claims: Mutex::new(HashSet::new()),
			waker,
			kv_store,
			logger,
		}
	}

	pub(crate) fn clear_published_claim(&self, claim_id: &PaymentId) {
		self.published_in_process_claims.lock().expect("lock").remove(claim_id);
	}

	pub(crate) async fn add_event(&self, event: Event) -> Result<(), Error> {
		self.add_events(std::iter::once(event)).await
	}

	/// Persists `event` (unless already published for `claim_id` in this process or queued for that
	/// claim, where a queued event without one matches only if `payment_id == claim_id`), runs
	/// `after_persist`, then publishes to memory and wakes waiters once persisted even if
	/// `after_persist` fails.
	pub(crate) async fn add_event_then<F, Fut, E>(
		&self, event: Event, claim_id: PaymentId, after_persist: F,
	) -> Result<(), EventQueueCommitError<E>>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<(), E>>,
	{
		let _guard = self.operation_lock.lock().await;

		let in_process = self.published_in_process_claims.lock().expect("lock").contains(&claim_id);
		let next_queue = if in_process {
			None
		} else {
			let locked_queue = self.queue.lock().expect("lock");
			let in_queue_exact = matches!(
				&event,
				Event::PaymentReceived {
					payment_id,
					payment_hash,
					amount_msat,
					claim_id: event_claim_id,
					..
				} if locked_queue.iter().any(|queued| matches!(
					queued,
					Event::PaymentReceived {
						payment_id: q_id,
						payment_hash: q_hash,
						amount_msat: q_amt,
						claim_id: q_claim_id,
						..
					} if match (event_claim_id, q_claim_id) {
						(Some(event_claim_id), Some(q_claim_id)) => q_claim_id == event_claim_id,
						_ => {
							*payment_id == claim_id
								&& q_id == payment_id
								&& q_hash == payment_hash
								&& q_amt == amount_msat
						},
					}
				))
			);
			if in_queue_exact {
				None
			} else {
				let mut next = locked_queue.clone();
				next.push_back(event);
				Some(next)
			}
		};

		if let Some(next_queue) = next_queue {
			let data = EventQueueSerWrapper(&next_queue).encode();
			self.persist_queue(data).await.map_err(EventQueueCommitError::PersistQueue)?;
			let after_result = after_persist().await;

			// Publish in memory once persisted even on `after_persist` failure: an ambiguous store
			// error may have committed `Succeeded`, so leaving memory behind disk would drop `event`.
			*self.queue.lock().expect("lock") = next_queue;
			if after_result.is_err() {
				self.published_in_process_claims.lock().expect("lock").insert(claim_id);
			} else {
				self.published_in_process_claims.lock().expect("lock").remove(&claim_id);
			}
			if let Some(waker) = self.waker.lock().expect("lock").take() {
				waker.wake();
			}
			after_result.map_err(EventQueueCommitError::AfterPersist)
		} else {
			let after_result = after_persist().await;
			if after_result.is_err() {
				self.published_in_process_claims.lock().expect("lock").insert(claim_id);
			} else {
				self.published_in_process_claims.lock().expect("lock").remove(&claim_id);
			}
			after_result.map_err(EventQueueCommitError::AfterPersist)
		}
	}

	pub(crate) async fn add_events(
		&self, events: impl IntoIterator<Item = Event>,
	) -> Result<(), Error> {
		let events: Vec<Event> = events.into_iter().collect();
		if events.is_empty() {
			return Ok(());
		}
		let _guard = self.operation_lock.lock().await;

		// 1. Compute the next state without mutating live memory yet.
		let next_queue = {
			let locked_queue = self.queue.lock().expect("lock");
			let mut next = locked_queue.clone();
			next.extend(events);
			next
		};
		let data = EventQueueSerWrapper(&next_queue).encode();

		// 2. Persist the *computed* snapshot BEFORE making it visible in memory. On failure
		//    the in-memory queue is left untouched, so a retry (e.g. an LDK `ReplayEvent`)
		//    performs the same logical operation and cannot duplicate the event.
		self.persist_queue(data).await?;

		// 3. Commit the in-memory mutation only now that persistence succeeded.
		*self.queue.lock().expect("lock") = next_queue;

		// 4. Wake any waiter (safe to do after commit).
		if let Some(waker) = self.waker.lock().expect("lock").take() {
			waker.wake();
		}
		Ok(())
	}

	pub(crate) fn next_event(&self) -> Option<Event> {
		let locked_queue = self.queue.lock().expect("lock");
		locked_queue.front().cloned()
	}

	pub(crate) async fn next_event_async(&self) -> Event {
		EventFuture { event_queue: Arc::clone(&self.queue), waker: Arc::clone(&self.waker) }.await
	}

	pub(crate) async fn event_handled(&self) -> Result<(), Error> {
		let _guard = self.operation_lock.lock().await;

		// 1. Compute the next state without mutating live memory yet.
		let next_queue = {
			let locked_queue = self.queue.lock().expect("lock");
			let mut next = locked_queue.clone();
			next.pop_front();
			next
		};
		let data = EventQueueSerWrapper(&next_queue).encode();

		// 2. Persist the *computed* snapshot BEFORE mutating memory. On failure the front
		//    event stays put in memory, so a user retry drops only that same front event
		//    (no silent skip of a different event).
		self.persist_queue(data).await?;

		// 3. Commit the in-memory mutation only now that persistence succeeded.
		*self.queue.lock().expect("lock") = next_queue;

		// 4. Wake any waiter (safe to do after commit).
		if let Some(waker) = self.waker.lock().expect("lock").take() {
			waker.wake();
		}
		Ok(())
	}

	async fn persist_queue(&self, encoded_queue: Vec<u8>) -> Result<(), Error> {
		KVStore::write(
			&*self.kv_store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
			encoded_queue,
		)
		.await
		.map_err(|e| {
			log_error!(
				self.logger,
				"Write for key {}/{}/{} failed due to: {}",
				EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
				EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
				EVENT_QUEUE_PERSISTENCE_KEY,
				e
			);
			Error::PersistenceFailed
		})?;
		Ok(())
	}
}

impl<L: Deref> ReadableArgs<(Arc<DynStore>, L)> for EventQueue<L>
where
	L::Target: LdkLogger,
{
	#[inline]
	fn read<R: lightning::io::Read>(
		reader: &mut R, args: (Arc<DynStore>, L),
	) -> Result<Self, lightning::ln::msgs::DecodeError> {
		let (kv_store, logger) = args;
		let read_queue: EventQueueDeserWrapper = Readable::read(reader)?;
		let queue = Arc::new(Mutex::new(read_queue.0));
		let waker = Arc::new(Mutex::new(None));
		Ok(Self {
			queue,
			operation_lock: tokio::sync::Mutex::new(()),
			published_in_process_claims: Mutex::new(HashSet::new()),
			waker,
			kv_store,
			logger,
		})
	}
}

struct EventQueueDeserWrapper(VecDeque<Event>);

impl Readable for EventQueueDeserWrapper {
	fn read<R: lightning::io::Read>(
		reader: &mut R,
	) -> Result<Self, lightning::ln::msgs::DecodeError> {
		let len: CollectionLength = Readable::read(reader)?;
		let mut queue = VecDeque::with_capacity(len.0 as usize);
		for _ in 0..len.0 {
			queue.push_back(Readable::read(reader)?);
		}
		Ok(Self(queue))
	}
}

struct EventQueueSerWrapper<'a>(&'a VecDeque<Event>);

impl Writeable for EventQueueSerWrapper<'_> {
	fn write<W: Writer>(&self, writer: &mut W) -> Result<(), lightning::io::Error> {
		CollectionLength(self.0.len() as u64).write(writer)?;
		for e in self.0.iter() {
			e.write(writer)?;
		}
		Ok(())
	}
}

struct EventFuture {
	event_queue: Arc<Mutex<VecDeque<Event>>>,
	waker: Arc<Mutex<Option<Waker>>>,
}

impl Future for EventFuture {
	type Output = Event;

	fn poll(
		self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>,
	) -> core::task::Poll<Self::Output> {
		if let Some(event) = self.event_queue.lock().expect("lock").front() {
			Poll::Ready(event.clone())
		} else {
			*self.waker.lock().expect("lock") = Some(cx.waker().clone());
			Poll::Pending
		}
	}
}

pub(crate) struct EventHandler<L: Deref + Clone + Sync + Send + 'static>
where
	L::Target: LdkLogger,
{
	event_queue: Arc<EventQueue<L>>,
	wallet: Arc<Wallet>,
	close_bump: Arc<crate::wallet::close_bump::CloseBumpExecutor>,
	channel_manager: Arc<ChannelManager>,
	chain_monitor: Arc<ChainMonitor>,
	connection_manager: Arc<ConnectionManager<L>>,
	output_sweeper: Arc<Sweeper>,
	splice_watch: Arc<SpliceWatch>,
	network_graph: Arc<Graph>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	tombstones: Arc<TombstoneStore>,
	reservations: Arc<Reservations>,
	inbound_payment_hash_index: Arc<InboundPaymentHashIndex>,
	forwarding_store: Arc<ForwardingStore>,
	peer_store: Arc<PeerStore<L>>,
	keys_manager: Arc<KeysManager>,
	static_invoice_store: Option<StaticInvoiceStore>,
	onion_messenger: Arc<OnionMessenger>,
	om_mailbox: Option<Arc<OnionMessageMailbox>>,
	prober: Option<Arc<Prober>>,
	runtime: Arc<Runtime>,
	logger: L,
	config: Arc<Config>,
	pending_funding_fee_rates: Arc<Mutex<HashMap<u128, FeeRate>>>,
	/// Why LDK Node refused an inbound payment, until LDK's `HTLCHandlingFailed` for it.
	receive_failures: Mutex<HashMap<PaymentHash, PaymentReceiveFailureReason>>,
	/// The splice failure sent back to LDK by [`EventHandler::replay_until_saved`], until it is
	/// handled, so that an equal one behind it waits for a write of its own.
	replayed_failure: Mutex<Option<LdkEvent>>,
	fail_stop: Arc<FailStopCell>,
	/// Changes once the stop sequence tells the background processor to stop.
	processor_stop: tokio::sync::watch::Receiver<()>,
}

/// Runs both lookups at once. Returns what `first` finds as soon as it does, dropping `second`, and
/// what `second` finds otherwise.
async fn first_found<T, E>(
	first: impl Future<Output = Result<Option<T>, E>>,
	second: impl Future<Output = Result<Option<T>, E>>,
) -> Result<Option<T>, E> {
	tokio::pin!(first, second);
	let mut second_result = None;
	let first_result = loop {
		tokio::select! {
			biased;
			result = &mut first => break result,
			result = &mut second, if second_result.is_none() => second_result = Some(result),
		}
	};
	match (first_result?, second_result) {
		(Some(found), _) => Ok(Some(found)),
		(None, Some(result)) => result,
		(None, None) => second.await,
	}
}

/// A splice round LDK asked this node to sign.
#[derive(Clone, Copy)]
struct RoundToSign {
	counterparty_node_id: PublicKey,
	channel_id: ChannelId,
	txid: Txid,
}

/// Why a splice round may not be handed to LDK signed.
enum WatchSpliceOutError {
	/// The watch could not be written.
	Persist(lightning::io::Error),
	Unsignable(Unsignable),
}

impl<L: Deref + Clone + Sync + Send + 'static> EventHandler<L>
where
	L::Target: LdkLogger,
{
	/// Starts following the splice round `tx` on chain if it is a round of a splice-out of ours on
	/// the channel, or a later round of a splice already followed, by the channel funding it
	/// spends. After an error the round must not be handed to LDK, as nothing would tell whether it
	/// confirmed.
	///
	/// That LDK still has the round, its funding and the id it is recorded under come from one
	/// listing of the channel. The counterparty can drop the round between two, and get it signed
	/// all the same by building it again: a second listing would then show no id for it.
	fn watch_splice_out(
		&self, _hand_over: &HandOverGuard<'_>, round: RoundToSign, tx: &Transaction,
	) -> Result<(), WatchSpliceOutError> {
		let channel = self
			.channel_manager
			.list_channels_with_counterparty(&round.counterparty_node_id)
			.into_iter()
			.find(|channel| channel.channel_id == round.channel_id)
			.ok_or(WatchSpliceOutError::Unsignable(Unsignable::Dropped))?;
		let funding = channel
			.funding_txo
			.map(|txo| txo.into_bitcoin_outpoint())
			.zip(channel.funding_redeem_script.as_ref().map(|script| script.to_p2wsh()));
		let followed = round_to_follow(
			tx,
			funding,
			channel.splice_details.as_ref(),
			|script| self.wallet.is_mine(script.clone()),
			|txids| self.splice_watch.follows_any(txids),
		)
		.map_err(WatchSpliceOutError::Unsignable)?;
		let Some(round) = followed else {
			return Ok(());
		};
		self.splice_watch
			.watch(round, self.channel_manager.current_best_block())
			.map_err(WatchSpliceOutError::Persist)
	}

	pub fn new(
		event_queue: Arc<EventQueue<L>>, wallet: Arc<Wallet>,
		close_bump: Arc<crate::wallet::close_bump::CloseBumpExecutor>,
		channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		connection_manager: Arc<ConnectionManager<L>>, output_sweeper: Arc<Sweeper>,
		splice_watch: Arc<SpliceWatch>, network_graph: Arc<Graph>,
		liquidity_source: Arc<LiquiditySource<Arc<Logger>>>, payment_store: Arc<PaymentStore>,
		tombstones: Arc<TombstoneStore>, reservations: Arc<Reservations>,
		inbound_payment_hash_index: Arc<InboundPaymentHashIndex>,
		forwarding_store: Arc<ForwardingStore>, peer_store: Arc<PeerStore<L>>,
		keys_manager: Arc<KeysManager>, static_invoice_store: Option<StaticInvoiceStore>,
		onion_messenger: Arc<OnionMessenger>, om_mailbox: Option<Arc<OnionMessageMailbox>>,
		prober: Option<Arc<Prober>>, runtime: Arc<Runtime>, logger: L, config: Arc<Config>,
		pending_funding_fee_rates: Arc<Mutex<HashMap<u128, FeeRate>>>,
		fail_stop: Arc<FailStopCell>, processor_stop: tokio::sync::watch::Receiver<()>,
	) -> Self {
		Self {
			event_queue,
			wallet,
			close_bump,
			channel_manager,
			chain_monitor,
			connection_manager,
			output_sweeper,
			splice_watch,
			network_graph,
			liquidity_source,
			payment_store,
			tombstones,
			reservations,
			inbound_payment_hash_index,
			forwarding_store,
			peer_store,
			keys_manager,
			static_invoice_store,
			onion_messenger,
			om_mailbox,
			prober,
			runtime,
			logger,
			config,
			pending_funding_fee_rates,
			receive_failures: Mutex::new(HashMap::new()),
			replayed_failure: Mutex::new(None),
			fail_stop,
			processor_stop,
		}
	}

	/// J11: once the node is fail-stopped, nothing more is handed to LDK in this session.
	fn refuse_if_fail_stopped(&self) -> Result<(), ReplayEvent> {
		if self.fail_stop.is_set() {
			return Err(ReplayEvent());
		}
		Ok(())
	}

	/// J11 for an event LDK hands over: once the node is fail-stopped, the event is replayed after
	/// the background processor is told to stop.
	async fn replay_once_processor_stops(&self) -> Result<(), ReplayEvent> {
		if !self.fail_stop.is_set() {
			return Ok(());
		}
		// LDK hands a replayed event straight back, so replaying at once spins the processor on
		// its worker and starves the stop sequence, which signals only after its other waits.
		let _ = self.processor_stop.clone().changed().await;
		Err(ReplayEvent())
	}

	/// Has LDK offer `failure` a second time before it is handled, as it is then on disk. LDK keeps
	/// a replayed event at the head of its queue, with every later one behind it, and its background
	/// processor offers them again only after it has written the channel manager, both the event and
	/// what it reports included (`process_events_async`).
	fn replay_until_saved(&self, failure: &LdkEvent) -> Result<(), ReplayEvent> {
		let mut replayed = self.replayed_failure.lock().expect("lock");
		if replayed.as_ref() == Some(failure) {
			return Ok(());
		}
		log_debug!(self.logger, "Holding back a splice's failure until LDK has written it");
		*replayed = Some(failure.clone());
		Err(ReplayEvent())
	}

	fn remove_peer_after_reconnect(&self, peer_info: PeerInfo, closed_channel_id: ChannelId) {
		if self.config.disable_lightning_connections {
			// Retain the peer for recovery when Lightning connections are enabled again.
			return;
		}

		let channel_manager = Arc::clone(&self.channel_manager);
		let connection_manager = Arc::clone(&self.connection_manager);
		let peer_store = Arc::clone(&self.peer_store);
		let logger = self.logger.clone();
		self.runtime.spawn_cancellable_background_task(async move {
			let has_other_channels = || {
				channel_manager
					.list_channels_with_counterparty(&peer_info.node_id)
					.iter()
					.any(|c| c.channel_id != closed_channel_id)
			};

			if peer_store.get_peer(&peer_info.node_id).is_none() || has_other_channels() {
				return;
			}

			// Ensure a connected peer cannot be mistaken for a completed recovery reconnect.
			// With no other channels left, reconnecting once gives `channel_reestablish` a chance
			// to retransmit the force-close error before we stop persisting the peer.
			connection_manager.disconnect_peer(peer_info.node_id);

			loop {
				if peer_store.get_peer(&peer_info.node_id).is_none() || has_other_channels() {
					return;
				}

				match connection_manager
					.connect_peer_if_necessary(peer_info.node_id, peer_info.address.clone())
					.await
				{
					Ok(()) => {
						if peer_store.get_peer(&peer_info.node_id).is_none() || has_other_channels()
						{
							return;
						}
						if let Err(e) = peer_store.remove_peer(&peer_info.node_id).await {
							log_error!(
								logger,
								"Failed to remove peer {} from peer store: {}",
								peer_info.node_id,
								e
							);
						} else {
							return;
						}
					},
					Err(e) => {
						log_debug!(
							logger,
							"Failed to reconnect peer {} before removing from peer store: {}",
							peer_info.node_id,
							e
						);
					},
				}

				tokio::time::sleep(PEER_RECONNECTION_INTERVAL).await;
			}
		});
	}

	/// Records why LDK Node is about to fail an inbound payment back, for the
	/// [`Event::PaymentReceiveFailed`] queued once LDK reports the failure.
	fn record_receive_failure(
		&self, payment_hash: PaymentHash, reason: PaymentReceiveFailureReason,
	) {
		self.receive_failures.lock().expect("lock").insert(payment_hash, reason);
	}

	async fn fail_claimable_payment(
		&self, payment_id: PaymentId, payment_hash: &PaymentHash,
	) -> Result<(), ReplayEvent> {
		self.refuse_if_fail_stopped()?;
		self.channel_manager.fail_htlc_backwards(payment_hash);

		let update = PaymentDetailsUpdate {
			hash: Some(Some(*payment_hash)),
			status: Some(PaymentStatus::Failed),
			..PaymentDetailsUpdate::new(payment_id)
		};
		match self.payment_store.update(update).await {
			Ok(_) => Ok(()),
			Err(e) => {
				log_error!(self.logger, "Failed to access payment store: {}", e);
				Err(ReplayEvent())
			},
		}
	}

	fn lsps2_max_total_opening_fee_msat(
		payment_metadata: &[u8], amount_msat: u64, counterparty_skimmed_fee_msat: u64,
	) -> Option<u64> {
		let metadata = PaymentMetadata::read(&mut &payment_metadata[..]).ok()?;
		Self::lsps2_max_total_opening_fee_msat_from_metadata(
			metadata,
			amount_msat,
			counterparty_skimmed_fee_msat,
		)
	}

	fn lsps2_bolt12_max_total_opening_fee_msat(
		payment_metadata: &BTreeMap<u64, Vec<u8>>, amount_msat: u64,
		counterparty_skimmed_fee_msat: u64,
	) -> Option<u64> {
		let metadata = PaymentMetadata::decode_from_bolt12_payment_metadata(payment_metadata)?;
		Self::lsps2_max_total_opening_fee_msat_from_metadata(
			metadata,
			amount_msat,
			counterparty_skimmed_fee_msat,
		)
	}

	fn lsps2_max_total_opening_fee_msat_from_metadata(
		metadata: PaymentMetadata, amount_msat: u64, counterparty_skimmed_fee_msat: u64,
	) -> Option<u64> {
		let lsps2_parameters = metadata.lsps2_parameters?;
		// `PaymentClaimable::amount_msat` excludes the fee withheld by the LSP. LSPS2
		// proportional fees are calculated from the amount sent by the payer, so add the
		// withheld fee back before computing the permitted fee.
		let payment_size_msat = amount_msat.checked_add(counterparty_skimmed_fee_msat)?;
		let proportional_limit =
			lsps2_parameters.max_proportional_opening_fee_ppm_msat.and_then(|max_prop_fee| {
				compute_opening_fee(
					payment_size_msat,
					lsps2_parameters.min_opening_fee_msat,
					max_prop_fee,
				)
			});
		match (lsps2_parameters.max_total_opening_fee_msat, proportional_limit) {
			(Some(total_limit), Some(proportional_limit)) => {
				Some(total_limit.min(proportional_limit))
			},
			(Some(total_limit), None) => Some(total_limit),
			(None, proportional_limit) => proportional_limit,
		}
		.filter(|fee| *fee <= payment_size_msat)
	}

	async fn resolve_inbound_payment_id(
		&self, event_payment_id: Option<PaymentId>, payment_hash: &PaymentHash,
	) -> Result<(PaymentId, Option<PaymentDetails>), ReplayEvent> {
		let (payment_id, stored) =
			self.resolve_inbound_payment_id_stored(event_payment_id, payment_hash).await?;
		Ok((payment_id, stored.map(|s| s.details)))
	}

	/// Finds the key of the outbound Lightning record an outbound payment event is about: the
	/// event's own ID, else `PaymentId(hash)`, since a BOLT11 or spontaneous attempt from 1 on
	/// hands off an ID of its own.
	async fn locate_outbound(
		&self, event_id: PaymentId, hash: Option<PaymentHash>,
	) -> Result<Located, Error> {
		let by_id = self.payment_store.get_stored_admitted(&event_id, &self.fail_stop).await?;
		if let found @ Located::Record(_) = locate(by_id.as_ref(), None, event_id, hash.as_ref()) {
			return Ok(found);
		}
		let by_hash = match hash.map(|hash| PaymentId(hash.0)).filter(|key| *key != event_id) {
			Some(key) => self.payment_store.get_stored_admitted(&key, &self.fail_stop).await?,
			None => None,
		};
		match locate(by_id.as_ref(), by_hash.as_ref(), event_id, hash.as_ref()) {
			Located::Absent => self.locate_removed(event_id, hash).await,
			found => Ok(found),
		}
	}

	/// Ends the reservation of a send whose event left its record at `attempt`, after the event
	/// was published: a failure is logged and the event stays handled, as the node fail-stops
	/// (J11) with the entry left open.
	async fn end_released(&self, record_id: PaymentId, attempt: u32) {
		if let Err(e) = self.reservations.end_released(record_id, attempt).await {
			log_error!(
				self.logger,
				"Failed to end the reservation of payment {} at attempt {}: {}",
				record_id,
				attempt,
				e
			);
		}
	}

	/// Whether the event's send was removed (I3): a tombstone under the event's ID, or under
	/// `PaymentId(hash)` for one whose attempts handed the event's ID off.
	async fn locate_removed(
		&self, event_id: PaymentId, hash: Option<PaymentHash>,
	) -> Result<Located, Error> {
		if self.tombstones.get(&event_id).await?.is_some() {
			return Ok(Located::Removed);
		}
		let Some(hash) = hash.filter(|hash| PaymentId(hash.0) != event_id) else {
			return Ok(Located::Absent);
		};
		match self.tombstones.get(&PaymentId(hash.0)).await? {
			Some(tombstone) if tombstone.names(event_id, &hash) => Ok(Located::Removed),
			_ => Ok(Located::Absent),
		}
	}

	/// Whether a record the event's binding found absent was removed after the lookup. A removal
	/// writes its tombstone before the delete, under the payment lock, and never removes one.
	async fn removed_since_lookup(
		&self, event_id: PaymentId, hash: Option<PaymentHash>,
	) -> Result<bool, ReplayEvent> {
		match self.locate_removed(event_id, hash).await {
			Ok(located) => Ok(located == Located::Removed),
			Err(e) => {
				log_error!(self.logger, "Failed to access the tombstone store: {}", e);
				Err(ReplayEvent())
			},
		}
	}

	async fn resolve_inbound_payment_id_stored(
		&self, event_payment_id: Option<PaymentId>, payment_hash: &PaymentHash,
	) -> Result<(PaymentId, Option<StoredPaymentDetails>), ReplayEvent> {
		let legacy_id = PaymentId(payment_hash.0);
		let payment_id = event_payment_id.unwrap_or(legacy_id);

		let lookup = |id: PaymentId| async move {
			Ok(self.payment_store.get_stored(&id).await?.map(|info| (id, info)))
		};
		let found = if legacy_id == payment_id {
			lookup(payment_id).await
		} else {
			first_found(lookup(payment_id), lookup(legacy_id)).await
		}
		.map_err(|e: Error| {
			log_error!(self.logger, "Failed to access payment store: {}", e);
			ReplayEvent()
		})?;

		Ok(match found {
			Some((id, info)) => (id, Some(info)),
			None => (payment_id, None),
		})
	}

	/// Inserts the record of an inbound payment that [`Self::resolve_inbound_payment_id`], given
	/// `event_payment_id`, has just found none for.
	async fn insert_unrecorded_payment(
		&self, event_payment_id: Option<PaymentId>, payment: PaymentDetails,
	) -> Result<(), Error> {
		if event_payment_id == Some(payment.id) {
			// LDK derives this id from the payment's HTLCs with a secret key, so only this handler,
			// which handles one event at a time, creates a record under it.
			self.payment_store.insert_stored(StoredPaymentDetails::new_unemitted(payment)).await
		} else {
			// `PaymentId(hash)` is also the key of a send, which may have been recorded since.
			self.payment_store.insert(payment).await
		}
	}

	async fn claim_inbound_funds(
		&self, is_bolt11: bool, payment_hash: PaymentHash, payment_id: PaymentId,
		preimage: PaymentPreimage,
	) -> Result<(), ReplayEvent> {
		if is_bolt11 {
			let claim_guard = self.inbound_payment_hash_index.lock_claim().await;
			if let Err(e) = self
				.inbound_payment_hash_index
				.record_if_not_claimed_locked(
					&claim_guard,
					&self.payment_store,
					&payment_hash,
					payment_id,
				)
				.await
			{
				log_error!(
					self.logger,
					"Failed to persist inbound payment hash barrier for hash {} / ID {}: {}",
					hex_utils::to_string(&payment_hash.0),
					payment_id,
					e
				);
				return Err(ReplayEvent());
			}
			self.refuse_if_fail_stopped()?;
			self.channel_manager.claim_funds(preimage);
		} else {
			self.refuse_if_fail_stopped()?;
			self.channel_manager.claim_funds(preimage);
		}
		Ok(())
	}

	/// [`Wallet::begin_hand_over`], with the event replayed once the node fail-stopped.
	async fn begin_hand_over(&self) -> Result<HandOverGuard<'_>, ReplayEvent> {
		self.wallet.begin_hand_over().await.map_err(|_| ReplayEvent())
	}

	/// What LDK lists of `round` while the channel has it waiting for our signatures. If it does not
	/// list it, it has dropped the round since it asked for them: its reports of that are on their
	/// way, and another splice may be under negotiation.
	fn awaiting_signatures(
		&self, _hand_over: &HandOverGuard<'_>, round: RoundToSign,
	) -> Option<SpliceCandidateDetails> {
		self.channel_manager
			.list_channels_with_counterparty(&round.counterparty_node_id)
			.into_iter()
			.filter(|channel| channel.channel_id == round.channel_id)
			.filter_map(|channel| channel.splice_details)
			.flat_map(|details| details.candidates)
			.find(|candidate| {
				matches!(
					candidate.status,
					SpliceCandidateStatus::AwaitingSignatures { txid, .. } if txid == round.txid
				)
			})
	}

	/// Cancels the splice round `round`, whose funding transaction this node will not sign, so that
	/// LDK releases what it reserved for this node's contribution through `DiscardFunding` and
	/// surfaces the failure through `SpliceNegotiationFailed`, which also takes back the round's
	/// record once the round is gone from the channel's history.
	///
	/// Does nothing if LDK no longer lists the round, as the channel can then have a contribution of
	/// another splice. LDK can still drop it before the cancel, which therefore names the listed
	/// contribution's id. LDK then drops all it has under that id, in the round and queued: also a
	/// fee bump of the same splice that waits behind a round the counterparty started. Each is
	/// reported as failed, and the bump can be asked for again.
	fn cancel_splice(&self, hand_over: &HandOverGuard<'_>, round: RoundToSign) {
		let Some(listed) = self.awaiting_signatures(hand_over, round) else {
			return;
		};
		let RoundToSign { counterparty_node_id, channel_id, .. } = round;
		let manager = &self.channel_manager;
		let cancelled = match listed.contribution.and_then(|c| c.user_splice_id()) {
			Some(id) => {
				manager.cancel_funding_contributed_for(&channel_id, &counterparty_node_id, id)
			},
			None => manager.cancel_funding_contributed(&channel_id, &counterparty_node_id),
		};
		if let Err(e) = cancelled {
			log_error!(
				self.logger,
				"Failed to cancel the splice on channel {}: {:?}",
				channel_id,
				e,
			);
		}
	}

	/// The channel's pending splice rounds that have a transaction, as LDK currently tracks them.
	fn pending_splice_rounds(
		&self, counterparty_node_id: PublicKey, channel_id: ChannelId,
	) -> Vec<FundingCandidate> {
		let splice_details = self
			.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.into_iter()
			.find(|channel| channel.channel_id == channel_id)
			.and_then(|channel| channel.splice_details);
		funding_candidates(splice_details.as_ref(), counterparty_node_id, channel_id)
	}

	/// The splice rounds LDK tracks for the channel, as [`tracked_splice_rounds`] lists them, or
	/// `None` once the channel is gone.
	fn tracked_splice_rounds(
		&self, counterparty_node_id: PublicKey, channel_id: ChannelId,
	) -> Option<Vec<Txid>> {
		self.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.into_iter()
			.find(|channel| channel.channel_id == channel_id)
			.map(|channel| {
				tracked_splice_rounds(channel.splice_details.as_ref(), channel.funding_txo)
			})
	}

	/// Records what one of this node's channels reported about a transaction it produced, and
	/// classifies the transaction's payment record from it if wallet sync wrote that record first.
	///
	/// A failure is logged rather than reported: these facts accompany a transaction this node has
	/// already released or a claim it has already made, so there is nothing left to withhold, and
	/// the producing event is re-offered until the claim resolves. A refusal for want of room costs
	/// a transaction reported without a classification, which this node likewise cannot take back.
	async fn record_channel_tx_facts(&self, facts: ChannelTxFacts) {
		let txid = facts.txid;
		match self.wallet.record_channel_tx_facts(facts).await {
			Ok(FactsRecordOutcome::Recorded) => {
				self.wallet.classify_recorded_transaction(txid).await
			},
			Ok(FactsRecordOutcome::Incomplete) => {
				log_error!(
					self.logger,
					"Reporting transaction {} without a classification: this node has no room to describe it",
					txid,
				);
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to record what channel transaction {} is: {}",
					txid,
					e
				);
			},
		}
	}

	/// Drops any unbroadcast signed splice rounds of `channel_id` that LDK no longer tracks when
	/// handling `LdkEvent::DiscardFunding` for a listed channel.
	///
	/// `FundingInfo::Contribution` is always paired with `Event::SpliceNegotiationFailed` (which
	/// LDK queues after `DiscardFunding`), an immediate `funding_contributed` error, or a sibling
	/// promotion already reported by `Event::ChannelReady`; emitting `Event::SpliceDiscarded`
	/// (`Abandoned`) here would precede and shadow that failure reason.
	async fn resolve_open_channel_discard_funding(
		&self, channel_id: ChannelId, tracked_rounds: &[Txid], funding_info: &FundingInfo,
	) -> Result<(), Error> {
		let emit_discarded = !matches!(funding_info, FundingInfo::Contribution { .. });
		self.wallet.drop_abandoned_splice_rounds(channel_id, tracked_rounds, emit_discarded).await
	}

	pub async fn handle_event(&self, event: LdkEvent) -> Result<(), ReplayEvent> {
		self.replay_once_processor_stops().await?;
		if matches!(event, LdkEvent::SpliceNegotiationFailed { .. }) {
			self.replay_until_saved(&event)?;
		}
		match event {
			LdkEvent::FundingGenerationReady {
				temporary_channel_id,
				counterparty_node_id,
				channel_value_satoshis,
				output_script,
				user_channel_id,
			} => {
				// Construct the raw transaction with the output that is paid the amount of the
				// channel.
				let confirmation_target = ConfirmationTarget::ChannelFunding;

				// We set nLockTime to the current height to discourage fee sniping.
				let cur_height = self.channel_manager.current_best_block().height;
				let locktime = LockTime::from_height(cur_height).unwrap_or(LockTime::ZERO);

				// Look up and remove any pending fee-rate override for this channel.
				let fee_rate_override =
					self.pending_funding_fee_rates.lock().expect("lock").remove(&user_channel_id);

				// Sign the final funding transaction and broadcast it.
				let channel_amount = Amount::from_sat(channel_value_satoshis);
				let for_lsps2_buy = self
					.liquidity_source
					.lsps2_service()
					.is_lsps2_buy_open(&counterparty_node_id, user_channel_id)
					.then_some(crate::wallet::Lsps2OpenBuy {
						user_channel_id,
						counterparty_node_id,
						temporary_channel_id,
					});
				let selection = match self.wallet.begin_selection().await {
					Ok(selection) => selection,
					Err(e) => {
						log_error!(
							self.logger,
							"Not funding channel {}: {}",
							temporary_channel_id,
							e
						);
						return Err(ReplayEvent());
					},
				};
				let funding_transaction = self
					.wallet
					.create_funding_transaction(
						&selection,
						user_channel_id,
						output_script.clone(),
						channel_amount,
						confirmation_target,
						locktime,
						fee_rate_override,
						for_lsps2_buy,
					)
					.await;
				match funding_transaction {
					Ok(final_tx) => {
						// LDK reports a transaction it took and then lets go, but not one it
						// never took. For the latter the wallet state held for the transaction
						// is returned here.
						let release_unused_funding = |tx: bitcoin::Transaction, retryable: bool| async move {
							let unlock_action = match for_lsps2_buy {
								Some(buy) if retryable => {
									crate::wallet::ReservationUnlockAction::DemoteBuy(
										buy.user_channel_id,
									)
								},
								Some(buy) => crate::wallet::ReservationUnlockAction::ReleaseBuy(
									buy.user_channel_id,
								),
								None => crate::wallet::ReservationUnlockAction::KeepFunding,
							};
							let released = self
								.wallet
								.release_unused_open_for_buy(selection.owners(), tx, unlock_action)
								.await;
							if let Err(e) = &released {
								log_error!(
									self.logger,
									"Failed to release the inputs of an unused funding transaction: {}",
									e
								);
							}
							released
						};

						// Record what the transaction is before handing it to LDK, which is what
						// authorizes either party to broadcast it. LDK identifies the funding
						// output by the same script and value, and derives the channel's id from
						// that outpoint, so the fact matches the channel LDK will report from here
						// on rather than the temporary one this event carries.
						let txid = final_tx.compute_txid();
						let funding_vout = final_tx
							.output
							.iter()
							.position(|output| {
								output.script_pubkey == output_script
									&& output.value == channel_amount
							})
							.and_then(|index| u16::try_from(index).ok());
						if let Some(vout) = funding_vout {
							let funding_txo = LdkOutPoint { txid, index: vout };
							let channel = Channel {
								counterparty_node_id,
								channel_id: ChannelId::v1_from_funding_outpoint(funding_txo),
							};
							if let Err(ReplayEvent()) = self
								.liquidity_source
								.lsps2_service()
								.handle_channel_open_initiated(
									&counterparty_node_id,
									user_channel_id,
									&channel.channel_id,
									channel_value_satoshis,
								)
								.await
							{
								let _ = release_unused_funding(final_tx, true).await;
								return Err(ReplayEvent());
							}
							let facts = ChannelTxFacts::new(txid)
								.with_outputs(
									&channel,
									Some(UserChannelId(user_channel_id)),
									ChannelOutputRole::Funding,
									[vout as u32],
								)
								.with_locked_inputs(
									final_tx.input.iter().map(|txin| txin.previous_output),
								);
							match self.wallet.record_own_funding_tx_facts(facts).await {
								Ok(FactsRecordOutcome::Recorded) => {},
								// Admitted however full the store is, the report can only be
								// refused as too large a record, which one funding output and
								// the inputs of a transaction do not make. Replaying would meet
								// the same refusal, so the
								// channel is funded with a transaction this node will report
								// without a classification.
								Ok(FactsRecordOutcome::Incomplete) => {
									log_error!(
										self.logger,
										"Funding channel {} with a transaction this node could not describe",
										temporary_channel_id,
									);
								},
								Err(e) => {
									log_error!(
										self.logger,
										"Failed to record the funding transaction of channel {}: {}",
										temporary_channel_id,
										e,
									);
									// The replayed event builds another transaction.
									let _ = release_unused_funding(final_tx, true).await;
									return Err(ReplayEvent());
								},
							}
						} else {
							log_error!(
								self.logger,
								"Failed to locate the funding output of channel {} in the transaction funding it",
								temporary_channel_id,
							);
						}

						let unused_tx = final_tx.clone();
						let needs_manual_broadcast = self
							.liquidity_source
							.lsps2_service()
							.lsps2_channel_needs_manual_broadcast(
								counterparty_node_id,
								user_channel_id,
							);

						let result = if needs_manual_broadcast {
							self.liquidity_source.lsps2_service().lsps2_store_funding_transaction(
								user_channel_id,
								counterparty_node_id,
								final_tx.clone(),
							);

							self.channel_manager.funding_transaction_generated_manual_broadcast(
								temporary_channel_id,
								counterparty_node_id,
								final_tx,
							)
						} else {
							self.channel_manager.funding_transaction_generated(
								temporary_channel_id,
								counterparty_node_id,
								final_tx,
							)
						};

						// A failed release stopped the node or left only the addresses marked used.
						if result.is_err()
							&& release_unused_funding(unused_tx, false).await.is_err()
						{
							return Err(ReplayEvent());
						}
						match result {
							Ok(()) => {},
							Err(APIError::APIMisuseError { err }) => {
								log_error!(
									self.logger,
									"Encountered APIMisuseError, this should never happen: {}",
									err
								);
								debug_assert!(false, "APIMisuseError: {}", err);
							},
							Err(APIError::ChannelUnavailable { err }) => {
								log_error!(
									self.logger,
									"Failed to process funding transaction as channel went away before we could fund it: {}",
									err
								);
							},
							Err(err) => {
								log_error!(
									self.logger,
									"Failed to process funding transaction: {:?}",
									err
								);
							},
						}
					},
					Err(Error::FailStopped) => {
						log_error!(
							self.logger,
							"Not funding channel {}: the node fail-stopped",
							temporary_channel_id
						);
						return Err(ReplayEvent());
					},
					Err(err) => {
						log_error!(self.logger, "Failed to create funding transaction: {}", err);
						if matches!(err, Error::InsufficientFunds) {
							self.liquidity_source.lsps2_service().log_buy_open_funding_failed(
								&counterparty_node_id,
								user_channel_id,
								channel_value_satoshis,
							);
						}
						match self.channel_manager.force_close_broadcasting_latest_txn(
							&temporary_channel_id,
							&counterparty_node_id,
							"Failed to create funding transaction".to_string(),
						) {
							Ok(()) | Err(APIError::ChannelUnavailable { .. }) => {},
							Err(e) => {
								log_error!(
									self.logger,
									"Failed to force close channel after funding generation failed: {:?}",
									e
								);
								debug_assert!(
									false,
									"Failed to force close channel after funding generation failed"
								);
							},
						}
					},
				}
			},
			LdkEvent::FundingTxBroadcastSafe {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				funding_txo,
				..
			} => {
				let channel = Channel { counterparty_node_id, channel_id };
				let facts = ChannelTxFacts::new(funding_txo.txid).with_outputs(
					&channel,
					Some(UserChannelId(user_channel_id)),
					ChannelOutputRole::Funding,
					[funding_txo.vout],
				);
				self.record_channel_tx_facts(facts).await;

				self.liquidity_source
					.lsps2_service()
					.lsps2_funding_tx_broadcast_safe(user_channel_id, counterparty_node_id);
			},
			LdkEvent::PaymentClaimable {
				payment_id,
				payment_hash,
				purpose,
				amount_msat,
				claim_deadline,
				onion_fields,
				counterparty_skimmed_fee_msat,
				..
			} => {
				let event_payment_id = payment_id;
				let (payment_id, mut payment_info) =
					self.resolve_inbound_payment_id(event_payment_id, &payment_hash).await?;

				if let Some((tlv_type, _)) = onion_fields
					.as_ref()
					.and_then(|fields| fields.custom_tlvs().iter().find(|(id, _)| id % 2 == 0))
				{
					log_info!(
						self.logger,
						"Refusing inbound payment with hash {} as the sender included unknown required TLVs (incl {})",
						hex_utils::to_string(&payment_hash.0),
						tlv_type,
					);
					self.record_receive_failure(
						payment_hash,
						PaymentReceiveFailureReason::UnknownRequiredTlv { tlv_type: *tlv_type },
					);
					let error_code = FailureCode::InvalidOnionPayload(Some((*tlv_type, 0)));
					self.refuse_if_fail_stopped()?;
					self.channel_manager.fail_htlc_backwards_with_reason(&payment_hash, error_code);
					return Ok(());
				}

				if let Some(info) = payment_info.as_ref() {
					if info.direction == PaymentDirection::Outbound {
						log_info!(
							self.logger,
							"Refused inbound payment with ID {}: circular payments are unsupported.",
							payment_id
						);
						self.record_receive_failure(
							payment_hash,
							PaymentReceiveFailureReason::CircularPayment,
						);
						self.refuse_if_fail_stopped()?;
						self.channel_manager.fail_htlc_backwards(&payment_hash);
						return Ok(());
					}

					if info.status == PaymentStatus::Succeeded
						|| matches!(&info.kind, PaymentKind::Spontaneous { .. })
					{
						let stored_preimage = match &info.kind {
							PaymentKind::Bolt11 { preimage, .. }
							| PaymentKind::Bolt12Offer { preimage, .. }
							| PaymentKind::Bolt12Refund { preimage, .. }
							| PaymentKind::Spontaneous { preimage, .. } => *preimage,
							_ => None,
						};

						if let Some(preimage) = stored_preimage {
							log_info!(
								self.logger,
								"Re-claiming previously succeeded payment with hash {} of {}msat",
								hex_utils::to_string(&payment_hash.0),
								amount_msat,
							);
							let is_bolt11 =
								matches!(purpose, PaymentPurpose::Bolt11InvoicePayment { .. });
							self.claim_inbound_funds(is_bolt11, payment_hash, payment_id, preimage)
								.await?;
							return Ok(());
						}

						log_info!(
							self.logger,
							"Refused duplicate inbound payment from payment hash {} of {}msat",
							hex_utils::to_string(&payment_hash.0),
							amount_msat,
						);
						self.record_receive_failure(
							payment_hash,
							PaymentReceiveFailureReason::DuplicatePayment,
						);
						self.refuse_if_fail_stopped()?;
						self.channel_manager.fail_htlc_backwards(&payment_hash);
						return Ok(());
					}
				}

				if counterparty_skimmed_fee_msat > 0 {
					let max_total_opening_fee_msat = match &purpose {
						PaymentPurpose::Bolt11InvoicePayment { .. } => onion_fields
							.as_ref()
							.and_then(|fields| fields.payment_metadata.as_ref())
							.and_then(|metadata| {
								Self::lsps2_max_total_opening_fee_msat(
									metadata,
									amount_msat,
									counterparty_skimmed_fee_msat,
								)
							}),
						PaymentPurpose::Bolt12OfferPayment { payment_context, .. } => {
							payment_context.payment_metadata.as_ref().and_then(|metadata| {
								Self::lsps2_bolt12_max_total_opening_fee_msat(
									metadata,
									amount_msat,
									counterparty_skimmed_fee_msat,
								)
							})
						},
						_ => None,
					};

					let Some(max_total_opening_fee_msat) = max_total_opening_fee_msat else {
						log_info!(
							self.logger,
							"Refusing inbound payment with hash {} as the counterparty withheld {}msat without valid LSPS2 payment metadata",
							hex_utils::to_string(&payment_hash.0),
							counterparty_skimmed_fee_msat,
						);
						self.record_receive_failure(
							payment_hash,
							PaymentReceiveFailureReason::UnexpectedSkimmedFee {
								counterparty_skimmed_fee_msat,
							},
						);
						self.fail_claimable_payment(payment_id, &payment_hash).await?;
						return Ok(());
					};

					if counterparty_skimmed_fee_msat > max_total_opening_fee_msat {
						log_info!(
							self.logger,
							"Refusing inbound payment with hash {} as the counterparty-withheld fee of {}msat exceeds our limit of {}msat",
							hex_utils::to_string(&payment_hash.0),
							counterparty_skimmed_fee_msat,
							max_total_opening_fee_msat,
						);
						self.record_receive_failure(
							payment_hash,
							PaymentReceiveFailureReason::ExcessiveSkimmedFee {
								counterparty_skimmed_fee_msat,
								max_total_opening_fee_msat,
							},
						);
						self.fail_claimable_payment(payment_id, &payment_hash).await?;
						return Ok(());
					}
				}

				if let Some(info) = payment_info.as_ref() {
					match &info.kind {
						PaymentKind::Bolt11 { .. } | PaymentKind::Bolt12Offer { .. } => {
							let update = PaymentDetailsUpdate {
								amount_msat: Some(Some(amount_msat)),
								counterparty_skimmed_fee_msat: Some(
									(counterparty_skimmed_fee_msat > 0)
										.then_some(counterparty_skimmed_fee_msat),
								),
								..PaymentDetailsUpdate::new(payment_id)
							};
							if let Err(e) = self.payment_store.update(update).await {
								log_error!(self.logger, "Failed to access payment store: {}", e);
								return Err(ReplayEvent());
							}
						},
						_ => debug_assert_eq!(counterparty_skimmed_fee_msat, 0, "We only expect the counterparty to withhold fees for LSPS2 invoice payments."),
					}
				}

				if payment_info.is_none() {
					if let PaymentPurpose::Bolt11InvoicePayment {
						payment_preimage: None,
						payment_secret,
						..
					} = &purpose
					{
						if !self.config.manually_handle_unknown_bolt11_payments {
							log_info!(
								self.logger,
								"Refusing unknown BOLT11 payment with hash {} of {}msat",
								hex_utils::to_string(&payment_hash.0),
								amount_msat,
							);
							self.record_receive_failure(
								payment_hash,
								PaymentReceiveFailureReason::UnknownPaymentHash,
							);
							self.refuse_if_fail_stopped()?;
							self.channel_manager.fail_htlc_backwards(&payment_hash);
							return Ok(());
						}

						let kind = PaymentKind::Bolt11 {
							hash: payment_hash,
							preimage: None,
							secret: Some(*payment_secret),
							counterparty_skimmed_fee_msat: if counterparty_skimmed_fee_msat > 0 {
								Some(counterparty_skimmed_fee_msat)
							} else {
								None
							},
						};
						let payment = PaymentDetails::new(
							payment_id,
							kind,
							Some(amount_msat),
							None,
							PaymentDirection::Inbound,
							PaymentStatus::Pending,
						);

						if let Err(e) =
							self.insert_unrecorded_payment(event_payment_id, payment.clone()).await
						{
							log_error!(
								self.logger,
								"Failed to insert payment with ID {}: {}",
								payment_id,
								e
							);
							return Err(ReplayEvent());
						}
						payment_info = Some(payment);
					}
				}

				let should_insert_payment = payment_info.is_none();
				if let Some(info) = payment_info {
					// If this is known by the store but ChannelManager doesn't know the preimage,
					// the payment needs to be manually claimed via user interaction.
					match info.kind {
						PaymentKind::Bolt11 { preimage, .. } => {
							if purpose.preimage().is_none() {
								debug_assert!(
									preimage.is_none(),
									"We would have registered the preimage if we knew"
								);

								let custom_records = onion_fields
									.map(|cf| {
										cf.custom_tlvs().into_iter().map(|tlv| tlv.into()).collect()
									})
									.unwrap_or_default();
								let event = Event::PaymentClaimable {
									payment_id,
									payment_hash,
									claimable_amount_msat: amount_msat,
									claim_deadline,
									custom_records,
								};
								match self.event_queue.add_event(event).await {
									Ok(_) => return Ok(()),
									Err(e) => {
										log_error!(
											self.logger,
											"Failed to push to event queue: {}",
											e
										);
										return Err(ReplayEvent());
									},
								};
							}
						},
						_ => {},
					}
				}

				log_info!(
					self.logger,
					"Received payment from payment hash {} of {}msat",
					hex_utils::to_string(&payment_hash.0),
					amount_msat,
				);
				let is_bolt11 = matches!(purpose, PaymentPurpose::Bolt11InvoicePayment { .. });
				let payment_preimage = match purpose {
					PaymentPurpose::Bolt11InvoicePayment {
						payment_preimage,
						payment_secret,
						..
					} => {
						if should_insert_payment {
							let kind = PaymentKind::Bolt11 {
								hash: payment_hash,
								preimage: payment_preimage,
								secret: Some(payment_secret),
								counterparty_skimmed_fee_msat: if counterparty_skimmed_fee_msat > 0
								{
									Some(counterparty_skimmed_fee_msat)
								} else {
									None
								},
							};

							let payment = PaymentDetails::new(
								payment_id,
								kind,
								Some(amount_msat),
								None,
								PaymentDirection::Inbound,
								PaymentStatus::Pending,
							);

							if let Err(e) =
								self.insert_unrecorded_payment(event_payment_id, payment).await
							{
								log_error!(
									self.logger,
									"Failed to insert payment with ID {}: {}",
									payment_id,
									e
								);
								return Err(ReplayEvent());
							}
						}

						payment_preimage
					},
					PaymentPurpose::Bolt12OfferPayment {
						payment_preimage,
						payment_secret,
						payment_context,
						..
					} => {
						let payer_note = payment_context.invoice_request.payer_note_truncated;
						let offer_id = payment_context.offer_id;
						let quantity = payment_context.invoice_request.quantity;
						if should_insert_payment {
							let kind = PaymentKind::Bolt12Offer {
								hash: Some(payment_hash),
								preimage: payment_preimage,
								secret: Some(payment_secret),
								counterparty_skimmed_fee_msat: (counterparty_skimmed_fee_msat > 0)
									.then_some(counterparty_skimmed_fee_msat),
								offer_id,
								payer_note,
								quantity,
							};

							let payment = PaymentDetails::new(
								payment_id,
								kind,
								Some(amount_msat),
								None,
								PaymentDirection::Inbound,
								PaymentStatus::Pending,
							);

							if let Err(e) =
								self.insert_unrecorded_payment(event_payment_id, payment).await
							{
								log_error!(
									self.logger,
									"Failed to insert payment with ID {}: {}",
									payment_id,
									e
								);
								return Err(ReplayEvent());
							}
						}
						payment_preimage
					},
					PaymentPurpose::Bolt12RefundPayment {
						payment_preimage,
						payment_secret,
						..
					} => {
						if should_insert_payment {
							// TODO: Set `payer_note` and `quantity` once LDK v0.4 exposes refund
							// context via `PaymentClaimable`.
							// See https://github.com/lightningdevkit/ldk-node/issues/1023.
							let kind = PaymentKind::Bolt12Refund {
								hash: Some(payment_hash),
								preimage: payment_preimage,
								secret: Some(payment_secret),
								payer_note: None,
								quantity: None,
							};

							let payment = PaymentDetails::new(
								payment_id,
								kind,
								Some(amount_msat),
								None,
								PaymentDirection::Inbound,
								PaymentStatus::Pending,
							);

							if let Err(e) =
								self.insert_unrecorded_payment(event_payment_id, payment).await
							{
								log_error!(
									self.logger,
									"Failed to insert payment with ID {}: {}",
									payment_id,
									e
								);
								return Err(ReplayEvent());
							}
						}
						payment_preimage
					},
					PaymentPurpose::SpontaneousPayment(preimage) => {
						if should_insert_payment {
							let kind = PaymentKind::Spontaneous {
								hash: payment_hash,
								preimage: Some(preimage),
							};

							let payment = PaymentDetails::new(
								payment_id,
								kind,
								Some(amount_msat),
								None,
								PaymentDirection::Inbound,
								PaymentStatus::Pending,
							);

							if let Err(e) =
								self.insert_unrecorded_payment(event_payment_id, payment).await
							{
								log_error!(
									self.logger,
									"Failed to insert payment with ID {}: {}",
									payment_id,
									e
								);
								return Err(ReplayEvent());
							}
						}

						Some(preimage)
					},
				};

				if let Some(preimage) = payment_preimage {
					self.claim_inbound_funds(is_bolt11, payment_hash, payment_id, preimage).await?;
				} else {
					log_error!(
						self.logger,
						"Failed to claim payment with ID {}: preimage unknown.",
						payment_id,
					);
					self.record_receive_failure(
						payment_hash,
						PaymentReceiveFailureReason::UnknownPreimage,
					);
					self.refuse_if_fail_stopped()?;
					self.channel_manager.fail_htlc_backwards(&payment_hash);

					let update = PaymentDetailsUpdate {
						hash: Some(Some(payment_hash)),
						status: Some(PaymentStatus::Failed),
						..PaymentDetailsUpdate::new(payment_id)
					};
					match self.payment_store.update(update).await {
						Ok(_) => return Ok(()),
						Err(e) => {
							log_error!(self.logger, "Failed to access payment store: {}", e);
							return Err(ReplayEvent());
						},
					};
				}
			},
			LdkEvent::PaymentClaimed {
				payment_id: event_payment_id,
				payment_hash,
				purpose,
				amount_msat,
				receiver_node_id: _,
				htlcs: _,
				sender_intended_total_msat: _,
				onion_fields,
			} => {
				let claim_guard = self.inbound_payment_hash_index.lock_claim().await;
				let (payment_id, existing) =
					self.resolve_inbound_payment_id_stored(event_payment_id, &payment_hash).await?;
				let claim_id = event_payment_id.unwrap_or(payment_id);
				log_info!(
					self.logger,
					"Claimed payment with ID {} from payment hash {} of {}msat.",
					payment_id,
					hex_utils::to_string(&payment_hash.0),
					amount_msat,
				);

				let is_bolt11 = matches!(purpose, PaymentPurpose::Bolt11InvoicePayment { .. });
				if is_bolt11 {
					if let Err(e) = self
						.inbound_payment_hash_index
						.record_if_not_claimed_locked(
							&claim_guard,
							&self.payment_store,
							&payment_hash,
							payment_id,
						)
						.await
					{
						log_error!(
							self.logger,
							"Failed to persist inbound payment hash index for hash {} / ID {}: {}",
							hex_utils::to_string(&payment_hash.0),
							payment_id,
							e
						);
						return Err(ReplayEvent());
					}
				}

				if existing.as_ref().is_some_and(|stored| is_already_claimed(stored, claim_id)) {
					self.event_queue.clear_published_claim(&claim_id);
					log_debug!(
						self.logger,
						"Skipping duplicate PaymentReceived for already-claimed payment ID {} (hash {}).",
						payment_id,
						hex_utils::to_string(&payment_hash.0),
					);
					return Ok(());
				}

				let (update, kind_for_insert) = match purpose {
					PaymentPurpose::Bolt11InvoicePayment {
						payment_preimage,
						payment_secret,
						..
					} => {
						let kind = PaymentKind::Bolt11 {
							hash: payment_hash,
							preimage: payment_preimage,
							secret: Some(payment_secret),
							counterparty_skimmed_fee_msat: None,
						};
						let update = PaymentDetailsUpdate {
							preimage: Some(payment_preimage),
							secret: Some(Some(payment_secret)),
							amount_msat: Some(Some(amount_msat)),
							status: Some(PaymentStatus::Succeeded),
							emitted_claim_id: Some(claim_id),
							..PaymentDetailsUpdate::new(payment_id)
						};
						(update, kind)
					},
					PaymentPurpose::Bolt12OfferPayment {
						payment_preimage,
						payment_secret,
						payment_context,
						..
					} => {
						let kind = PaymentKind::Bolt12Offer {
							hash: Some(payment_hash),
							preimage: payment_preimage,
							secret: Some(payment_secret),
							counterparty_skimmed_fee_msat: None,
							offer_id: payment_context.offer_id,
							payer_note: payment_context.invoice_request.payer_note_truncated,
							quantity: payment_context.invoice_request.quantity,
						};
						let update = PaymentDetailsUpdate {
							preimage: Some(payment_preimage),
							secret: Some(Some(payment_secret)),
							amount_msat: Some(Some(amount_msat)),
							status: Some(PaymentStatus::Succeeded),
							emitted_claim_id: Some(claim_id),
							..PaymentDetailsUpdate::new(payment_id)
						};
						(update, kind)
					},
					PaymentPurpose::Bolt12RefundPayment {
						payment_preimage,
						payment_secret,
						..
					} => {
						let kind = PaymentKind::Bolt12Refund {
							hash: Some(payment_hash),
							preimage: payment_preimage,
							secret: Some(payment_secret),
							payer_note: None,
							quantity: None,
						};
						let update = PaymentDetailsUpdate {
							preimage: Some(payment_preimage),
							secret: Some(Some(payment_secret)),
							amount_msat: Some(Some(amount_msat)),
							status: Some(PaymentStatus::Succeeded),
							emitted_claim_id: Some(claim_id),
							..PaymentDetailsUpdate::new(payment_id)
						};
						(update, kind)
					},
					PaymentPurpose::SpontaneousPayment(preimage) => {
						let kind = PaymentKind::Spontaneous {
							hash: payment_hash,
							preimage: Some(preimage),
						};
						let update = PaymentDetailsUpdate {
							preimage: Some(Some(preimage)),
							amount_msat: Some(Some(amount_msat)),
							status: Some(PaymentStatus::Succeeded),
							emitted_claim_id: Some(claim_id),
							..PaymentDetailsUpdate::new(payment_id)
						};
						(update, kind)
					},
				};

				let event = Event::PaymentReceived {
					payment_id,
					payment_hash,
					amount_msat,
					custom_records: onion_fields
						.map(|cf| cf.custom_tlvs().into_iter().map(|tlv| tlv.into()).collect())
						.unwrap_or_default(),
					claim_id: Some(claim_id),
				};
				let payment_store = &self.payment_store;
				let logger = &self.logger;
				let result = self
					.event_queue
					.add_event_then(event, claim_id, || async move {
						match payment_store.update(update).await {
							Ok(DataStoreUpdateResult::Updated)
							| Ok(DataStoreUpdateResult::Unchanged) => Ok(()),
							Ok(DataStoreUpdateResult::NotFound) => {
								let payment = PaymentDetails::new(
									payment_id,
									kind_for_insert,
									Some(amount_msat),
									None,
									PaymentDirection::Inbound,
									PaymentStatus::Succeeded,
								);
								payment_store
									.insert_stored(StoredPaymentDetails::new_with_emitted_claim(
										payment, claim_id,
									))
									.await
									.map_err(|e| {
										log_error!(
											logger,
											"Failed to insert payment with ID {}: {}",
											payment_id,
											e
										);
										e
									})
							},
							Err(e) => {
								log_error!(
									logger,
									"Failed to update payment with ID {}: {}",
									payment_id,
									e
								);
								Err(e)
							},
						}
					})
					.await;
				drop(claim_guard);

				match result {
					Ok(()) => return Ok(()),
					Err(EventQueueCommitError::PersistQueue(e)) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
					Err(EventQueueCommitError::AfterPersist(_)) => {
						return Err(ReplayEvent());
					},
				}
			},
			LdkEvent::PaymentSent {
				payment_id,
				payment_preimage,
				payment_hash,
				fee_paid_msat,
				bolt12_invoice,
				..
			} => {
				let payment_id = if let Some(id) = payment_id {
					id
				} else {
					debug_assert!(false, "payment_id should always be set.");
					return Ok(());
				};

				let mut record_id = match self.locate_outbound(payment_id, Some(payment_hash)).await
				{
					Ok(Located::Record(record_id)) => record_id,
					Ok(Located::Absent) => payment_id,
					Ok(Located::NotOutbound) => {
						log_info!(
							self.logger,
							"Ignoring payment success with ID {}: it names no outbound Lightning payment.",
							payment_id
						);
						return Ok(());
					},
					Ok(Located::Removed) => {
						log_info!(
							self.logger,
							"Ignoring payment success with ID {}: its payment was removed.",
							payment_id
						);
						return Ok(());
					},
					Err(e) => {
						log_error!(self.logger, "Failed to access payment store: {}", e);
						return Err(ReplayEvent());
					},
				};

				#[cfg(test)]
				crate::fail_stop::TestHooks::pass(&self.fail_stop.hooks.after_locate).await;
				let mut binding = SuccessBinding::Absent;
				let mut amount_msat = None;
				let mut ended_attempt = None;
				loop {
					self.payment_store
						.mutate_stored_guarded(
							&record_id,
							&self.fail_stop,
							FailStopOperation::PaymentSentWrite,
							|current| {
								binding = bind_success(current, payment_id, &payment_hash);
								let current =
									current.filter(|_| binding == SuccessBinding::Completes)?;
								amount_msat = current.details.amount_msat;
								ended_attempt = current.attempt;
								let mut updated = current.clone();
								updated.failure_reason = None;
								let update = PaymentDetailsUpdate {
									hash: Some(Some(payment_hash)),
									preimage: Some(Some(payment_preimage)),
									fee_paid_msat: Some(fee_paid_msat),
									status: Some(PaymentStatus::Succeeded),
									..PaymentDetailsUpdate::new(record_id)
								};
								updated.details.update(update).then_some(updated)
							},
						)
						.await
						.map_err(|e| {
							log_error!(self.logger, "Failed to access payment store: {}", e);
							ReplayEvent()
						})?;
					match (binding, PaymentId(payment_hash.0)) {
						(SuccessBinding::OtherPayment, key) if key != record_id => record_id = key,
						_ => break,
					}
				}
				if binding == SuccessBinding::Absent
					&& self.removed_since_lookup(payment_id, Some(payment_hash)).await?
				{
					log_info!(
						self.logger,
						"Ignoring payment success with ID {}: its payment was removed.",
						payment_id
					);
					return Ok(());
				}

				let payment_id = match binding {
					SuccessBinding::Completes => {
						log_info!(
							self.logger,
							"Successfully sent payment{}{} with payment hash {}",
							amount_msat.map(|amt| format!(" of {}msat", amt)).unwrap_or_default(),
							fee_paid_msat
								.map(|fee| format!(" (fee {} msat)", fee))
								.unwrap_or_default(),
							hex_utils::to_string(&payment_hash.0),
						);
						record_id
					},
					SuccessBinding::NotOutbound => {
						log_info!(
							self.logger,
							"Ignoring payment success with ID {}: it names no outbound Lightning payment.",
							payment_id
						);
						return Ok(());
					},
					SuccessBinding::NotAnAttempt
					| SuccessBinding::OtherPayment
					| SuccessBinding::Absent => {
						log_info!(
							self.logger,
							"Payment with ID {} succeeded without a matching record.",
							payment_id
						);
						payment_id
					},
				};
				let event = Event::PaymentSuccessful {
					payment_id,
					payment_hash,
					payment_preimage: Some(payment_preimage),
					fee_paid_msat,
					bolt12_invoice: bolt12_invoice.map(Into::into),
				};

				match self.event_queue.add_event(event).await {
					Ok(_) => {
						if let Some(attempt) = ended_attempt {
							self.end_released(record_id, attempt).await;
						}
						// Settling an outbound HTLC may free room for a deferred LSPS2 buy.
						self.liquidity_source.lsps2_service().request_all_pending_buys_served();
						return Ok(());
					},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
			},
			LdkEvent::PaymentFailed { payment_id, payment_hash, reason, .. } => {
				let mut record_id = match self.locate_outbound(payment_id, payment_hash).await {
					Ok(Located::Record(record_id)) => record_id,
					Ok(Located::Absent) => payment_id,
					Ok(Located::NotOutbound) => {
						log_info!(
							self.logger,
							"Ignoring payment failure with ID {}: it names no outbound Lightning payment.",
							payment_id
						);
						return Ok(());
					},
					Ok(Located::Removed) => {
						log_info!(
							self.logger,
							"Ignoring payment failure with ID {}: its payment was removed.",
							payment_id
						);
						return Ok(());
					},
					Err(e) => {
						log_error!(self.logger, "Failed to access payment store: {}", e);
						return Err(ReplayEvent());
					},
				};

				#[cfg(test)]
				crate::fail_stop::TestHooks::pass(&self.fail_stop.hooks.after_locate).await;
				let mut binding = FailureBinding::Absent;
				let mut ended_attempt = None;
				loop {
					self.payment_store
						.mutate_stored_guarded(
							&record_id,
							&self.fail_stop,
							FailStopOperation::PaymentFailedWrite,
							|current| {
								binding = bind_failure(current, payment_id, payment_hash.as_ref());
								let current =
									current.filter(|_| binding == FailureBinding::Releases)?;
								ended_attempt = current.attempt;
								let mut updated = current.clone();
								let update = PaymentDetailsUpdate {
									hash: Some(payment_hash),
									status: Some(PaymentStatus::Failed),
									..PaymentDetailsUpdate::new(record_id)
								};
								let details_changed = updated.details.update(update);
								let recorded =
									updated.attempt.is_some() && updated.failure_reason == reason;
								updated.attempt = Some(current_attempt(current));
								updated.failure_reason = reason;
								updated.details.stamp();
								(details_changed || !recorded).then_some(updated)
							},
						)
						.await
						.map_err(|e| {
							log_error!(self.logger, "Failed to access payment store: {}", e);
							ReplayEvent()
						})?;
					match (binding, payment_hash.map(|hash| PaymentId(hash.0))) {
						(FailureBinding::OtherPayment, Some(key)) if key != record_id => {
							record_id = key
						},
						_ => break,
					}
				}
				if binding == FailureBinding::Absent
					&& self.removed_since_lookup(payment_id, payment_hash).await?
				{
					log_info!(
						self.logger,
						"Ignoring payment failure with ID {}: its payment was removed.",
						payment_id
					);
					return Ok(());
				}

				match binding {
					FailureBinding::Releases | FailureBinding::Absent => {},
					// LDK may emit PaymentFailed after PaymentSent. Ignore the entire late failure so
					// it cannot alter payment metadata or emit a contradictory event.
					FailureBinding::AfterSuccess => {
						log_info!(
							self.logger,
							"Ignoring late payment failure for already-succeeded payment with ID {}.",
							record_id
						);
						return Ok(());
					},
					FailureBinding::NotOutbound => {
						log_info!(
							self.logger,
							"Ignoring payment failure with ID {}: it names no outbound Lightning payment.",
							payment_id
						);
						return Ok(());
					},
					FailureBinding::OtherPayment => {
						log_info!(
							self.logger,
							"Ignoring payment failure with ID {}: record {} is another payment's.",
							payment_id,
							record_id
						);
						return Ok(());
					},
					FailureBinding::OtherAttempt { current } => {
						log_info!(
							self.logger,
							"Ignoring failure of payment ID {}: record {} is at attempt {}, which it does not name.",
							payment_id,
							record_id,
							current
						);
						return Ok(());
					},
				}

				// An unchanged or absent record must still emit the event, including on replay
				// after the payment update succeeded but event-queue persistence failed.
				log_info!(
					self.logger,
					"Failed to send payment with ID {} due to {:?}.",
					payment_id,
					reason
				);
				let event = Event::PaymentFailed { payment_id: record_id, payment_hash, reason };
				match self.event_queue.add_event(event).await {
					Ok(_) => {
						if let Some(attempt) = ended_attempt {
							self.end_released(record_id, attempt).await;
						}
						// Failing an outbound HTLC may free room for a deferred LSPS2 buy.
						self.liquidity_source.lsps2_service().request_all_pending_buys_served();
						return Ok(());
					},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
			},

			LdkEvent::PaymentPathSuccessful { .. } => {},
			LdkEvent::PaymentPathFailed { .. } => {},
			LdkEvent::ProbeSuccessful { path, payment_id, .. } => {
				if let Some(prober) = &self.prober {
					prober.handle_background_probe_successful(&path, payment_id);
				}
			},
			LdkEvent::ProbeFailed { path, payment_id, .. } => {
				if let Some(prober) = &self.prober {
					prober.handle_background_probe_failed(&path, payment_id);
				}
			},
			LdkEvent::HTLCHandlingFailed { failure_type, failure_reason, prev_htlcs, .. } => {
				if let HTLCHandlingFailureType::Receive { payment_hash } = &failure_type {
					let reason = self
						.receive_failures
						.lock()
						.expect("lock")
						.get(payment_hash)
						.copied()
						.unwrap_or(PaymentReceiveFailureReason::Other);
					log_info!(
						self.logger,
						"Failed back inbound payment with hash {}: {:?} (LDK: {:?})",
						hex_utils::to_string(&payment_hash.0),
						reason,
						failure_reason,
					);
					let event = Event::PaymentReceiveFailed { payment_hash: *payment_hash, reason };
					if let Err(e) = self.event_queue.add_event(event).await {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					}
					// Only once queued, so a replay of this event still finds the reason.
					self.receive_failures.lock().expect("lock").remove(payment_hash);
				}
				self.liquidity_source
					.lsps2_service()
					.handle_htlc_handling_failed(failure_type, &prev_htlcs)
					.await?;
			},
			LdkEvent::SpendableOutputs { outputs, channel_id, counterparty_node_id } => {
				let spendable_outpoints = sweepable_outpoints(&outputs);
				let directly_paid_outpoints = direct_outpoints(&outputs);

				// Static outputs are excluded from the sweeper; `sweepable_outpoints` leaves them
				// out of the spendable record below, and `direct_outpoints` has them recorded as
				// paid straight to the wallet instead.
				match self
					.output_sweeper
					.track_spendable_outputs(outputs, channel_id, counterparty_node_id, true, None)
					.await
				{
					Ok(_) => {},
					Err(_) => {
						log_error!(self.logger, "Failed to track spendable outputs");
						return Err(ReplayEvent());
					},
				};

				// Record which channel resolved these outputs only once the sweeper tracks them:
				// the sweep itself must never wait on bookkeeping, and the sweeper's own record
				// is durable, so a failure here costs a label rather than the funds.
				if let (Some(counterparty_node_id), Some(channel_id)) =
					(counterparty_node_id, channel_id)
				{
					let channel = Channel { counterparty_node_id, channel_id };
					let spendable = ChannelTxFacts::per_transaction(
						&channel,
						None,
						ChannelOutputRole::Spendable,
						spendable_outpoints,
					);
					let directly_paid = ChannelTxFacts::per_transaction(
						&channel,
						None,
						ChannelOutputRole::Direct,
						directly_paid_outpoints,
					);
					for facts in spendable.into_iter().chain(directly_paid) {
						self.record_channel_tx_facts(facts).await;
					}
				}
			},
			LdkEvent::OpenChannelRequest {
				temporary_channel_id,
				counterparty_node_id,
				inbound_channel_request_counter,
				funding_satoshis,
				channel_type,
				channel_negotiation_type: _,
				is_announced,
				params: _,
			} => {
				if let Err(refusal) = check_inbound_channel(
					self.config.inbound_channel_peer_allowlist.as_deref(),
					self.config.zero_fee_commitments_policy,
					&counterparty_node_id,
					&channel_type,
				) {
					log_warn!(
						self.logger,
						"Rejecting inbound channel from peer {}: {}",
						counterparty_node_id,
						refusal,
					);
					self.channel_manager
						.force_close_broadcasting_latest_txn(
							&temporary_channel_id,
							&counterparty_node_id,
							refusal.to_string(),
						)
						.unwrap_or_else(|e| {
							log_error!(self.logger, "Failed to reject channel: {:?}", e);
						});
					return Ok(());
				}

				if is_announced {
					if let Err(err) = may_announce_channel(&*self.config) {
						log_error!(self.logger, "Rejecting inbound announced channel from peer {} due to missing configuration: {}", counterparty_node_id, err);

						self.channel_manager
							.force_close_broadcasting_latest_txn(
								&temporary_channel_id,
								&counterparty_node_id,
								"Channel request rejected".to_string(),
							)
							.unwrap_or_else(|e| {
								log_error!(self.logger, "Failed to reject channel: {:?}", e);
							});
						return Ok(());
					}
				}

				let anchor_channel = crate::requires_anchor_channel_type(&channel_type);
				let required_reserve_sats = crate::new_channel_anchor_reserve_sats(
					&self.config,
					&counterparty_node_id,
					anchor_channel,
				);

				if required_reserve_sats > 0 {
					let cur_anchor_reserve_sats = crate::total_anchor_channels_reserve_sats(
						&self.channel_manager,
						&self.config,
					);
					let spendable_amount_sats =
						self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0);

					if spendable_amount_sats < required_reserve_sats {
						log_error!(
							self.logger,
							"Rejecting inbound Anchor channel from peer {} due to insufficient available on-chain reserves. Available: {}/{}sats",
							counterparty_node_id,
							spendable_amount_sats,
							required_reserve_sats,
						);
						self.channel_manager
							.force_close_broadcasting_latest_txn(
								&temporary_channel_id,
								&counterparty_node_id,
								"Channel request rejected".to_string(),
							)
							.unwrap_or_else(|e| {
								log_error!(self.logger, "Failed to reject channel: {:?}", e);
							});
						return Ok(());
					}
				}

				let user_channel_id: u128 = u128::from_ne_bytes(
					self.keys_manager.get_secure_random_bytes()[..16]
						.try_into()
						.expect("slice is exactly 16 bytes"),
				);
				// If the peer is a configured LSP node, its trust_peer_0conf flag is honored too.
				let allow_0conf =
					trusts_peer_0conf(&self.config, &self.liquidity_source, &counterparty_node_id);

				let mut channel_override_config = None;

				// This must not depend on protocol discovery having succeeded: an LSP may open a
				// channel for a JIT invoice we issued before our last restart. We never set the
				// override on an accepted channel ourselves, so the fee-skimmed payment would be
				// rejected unless the user set it via `Node::update_channel_config` in time.
				if self.liquidity_source.is_lsps_node(&counterparty_node_id) {
					// When we're an LSPS2 client, allow claiming underpaying HTLCs as the LSP will skim off some fee. We'll
					// check that they don't take too much before claiming.
					channel_override_config = Some(ChannelConfigOverrides {
						update_overrides: Some(ChannelConfigUpdate {
							accept_underpaying_htlcs: Some(true),
							..Default::default()
						}),
						..Default::default()
					});

					// LSPS2 channels are unannounced; rely on LDK's default of 100%
					// inbound HTLC value-in-flight so the LSP can forward the initial
					// payment in full.
					debug_assert_eq!(
						self.channel_manager
							.get_current_config()
							.channel_handshake_config
							.unannounced_channel_max_inbound_htlc_value_in_flight_percentage,
						100
					);
				}
				let res = if allow_0conf {
					self.channel_manager.accept_inbound_channel_from_trusted_peer(
						&temporary_channel_id,
						&counterparty_node_id,
						inbound_channel_request_counter,
						user_channel_id,
						TrustedChannelFeatures::ZeroConf,
						channel_override_config,
					)
				} else {
					self.channel_manager.accept_inbound_channel(
						&temporary_channel_id,
						&counterparty_node_id,
						inbound_channel_request_counter,
						user_channel_id,
						channel_override_config,
					)
				};

				match res {
					Ok(()) => {
						log_info!(
							self.logger,
							"Accepting inbound{}{} channel of {}sats from{} peer {}",
							if allow_0conf { " 0conf" } else { "" },
							if anchor_channel { " Anchor" } else { "" },
							funding_satoshis,
							if allow_0conf { " trusted" } else { "" },
							counterparty_node_id,
						);
					},
					Err(e) => {
						log_error!(
							self.logger,
							"Error while accepting inbound{}{} channel from{} peer {}: {:?}",
							if allow_0conf { " 0conf" } else { "" },
							if anchor_channel { " Anchor" } else { "" },
							counterparty_node_id,
							if allow_0conf { " trusted" } else { "" },
							e,
						);
					},
				}
			},
			LdkEvent::PaymentForwarded {
				prev_htlcs,
				next_htlcs,
				total_fee_earned_msat,
				skimmed_fee_msat,
				claim_from_onchain_tx,
				outbound_amount_forwarded_msat,
			} => {
				{
					let read_only_network_graph = self.network_graph.read_only();
					let nodes = read_only_network_graph.nodes();
					let channels = self.channel_manager.list_channels();

					let node_str = |channel_id: &ChannelId| {
						channels
							.iter()
							.find(|c| c.channel_id == *channel_id)
							.and_then(|channel| {
								nodes.get(&NodeId::from_pubkey(&channel.counterparty.node_id))
							})
							.map_or("private_node".to_string(), |node| {
								node.announcement_info
									.as_ref()
									.map_or("unnamed node".to_string(), |ann| {
										format!("node {}", ann.alias())
									})
							})
					};
					let from_prev_str: String = prev_htlcs
						.iter()
						.map(|htlc| {
							format!("with {} on {}", node_str(&htlc.channel_id), htlc.channel_id)
						})
						.collect::<Vec<_>>()
						.join(", ");

					let to_next_str: String = next_htlcs
						.iter()
						.map(|htlc| {
							format!("with {} on {}", node_str(&htlc.channel_id), htlc.channel_id)
						})
						.collect::<Vec<_>>()
						.join(", ");

					let fee_earned = total_fee_earned_msat.unwrap_or(0);
					if claim_from_onchain_tx {
						log_info!(
						self.logger,
						"Forwarded payment with {} inbound HTLC(s) ({}) and {} outbound HTLC(s) ({}) of {}msat, earning {}msat in fees from claiming onchain.",
						prev_htlcs.len(),
						from_prev_str,
						next_htlcs.len(),
						to_next_str,
						outbound_amount_forwarded_msat,
						fee_earned,
					);
					} else {
						log_info!(
							self.logger,
							"Forwarded payment with {} inbound HTLC(s) ({}) and {} outbound HTLC(s) ({}) of {}msat, earning {}msat in fees.",
							prev_htlcs.len(),
							from_prev_str,
							next_htlcs.len(),
							to_next_str,
							outbound_amount_forwarded_msat,
							fee_earned,
						);
					}
				}

				// We only expect multiple next_htlcs when we have a trampoline forward, and we do
				// not support JIT channels in combination with trampoline. We're not at risk of
				// double-reporting a skimmed fee when we have multiple next_htlcs because we
				// expect our skimmed fee to be zero.
				if skimmed_fee_msat.is_some() {
					debug_assert_eq!(
						next_htlcs.len(),
						1,
						"unexpected skimmed fee for trampoline forward, fee may be double counted"
					);
				}

				for next_htlc in next_htlcs.iter() {
					self.liquidity_source
						.lsps2_service()
						.handle_payment_forwarded(
							Some(next_htlc.channel_id),
							next_htlc.node_id,
							&prev_htlcs,
							skimmed_fee_msat.unwrap_or(0),
						)
						.await?;
				}

				self.forwarding_store
					.record_forward(ForwardRecord {
						prev_htlcs: &prev_htlcs,
						next_htlcs: &next_htlcs,
						total_fee_earned_msat,
						skimmed_fee_msat,
						claim_from_onchain_tx,
						outbound_amount_forwarded_msat,
					})
					.await
					.map_err(|_| ReplayEvent())?;

				let event = Event::PaymentForwarded {
					prev_htlcs: prev_htlcs.into_iter().map(HTLCLocator::from).collect(),
					next_htlcs: next_htlcs.into_iter().map(HTLCLocator::from).collect(),
					total_fee_earned_msat,
					skimmed_fee_msat,
					claim_from_onchain_tx,
					outbound_amount_forwarded_msat,
				};
				self.event_queue.add_event(event).await.map_err(|e| {
					log_error!(self.logger, "Failed to push to event queue: {}", e);
					ReplayEvent()
				})?;
			},
			LdkEvent::ChannelPending {
				channel_id,
				user_channel_id,
				former_temporary_channel_id,
				counterparty_node_id,
				funding_txo,
				..
			} => {
				log_info!(
					self.logger,
					"New channel {} with counterparty {} has been created and is pending confirmation on chain.",
					channel_id,
					counterparty_node_id,
				);

				let former_temporary_channel_id = former_temporary_channel_id.expect(
					"LDK Node has only ever persisted ChannelPending events from rust-lightning 0.0.115 or later",
				);

				// The channel's minimum depth is known by now, so keep its splices zero-conf if it
				// is. Channels this misses, e.g., if the node stops before, are covered on startup.
				if let Some(channel) = self
					.channel_manager
					.list_channels_with_counterparty(&counterparty_node_id)
					.iter()
					.find(|channel| channel.channel_id == channel_id)
				{
					let trusted = trusts_peer_0conf(
						&self.config,
						&self.liquidity_source,
						&counterparty_node_id,
					);
					if let Err(e) = apply_zero_conf_splice_min_depths(
						&self.channel_manager,
						channel,
						trusted,
						&self.config,
						&self.liquidity_source,
					) {
						log_error!(
							self.logger,
							"Failed to set splice minimum depths of zero-conf channel {}: {:?}",
							channel_id,
							e
						);
					}
				}

				// The funding output alone says what the transaction is, and says it for every
				// channel a batched funding opens: each channel reports its own output, and the
				// reports of one transaction are kept together.
				let channel = Channel { counterparty_node_id, channel_id };
				let facts = ChannelTxFacts::new(funding_txo.txid).with_outputs(
					&channel,
					Some(UserChannelId(user_channel_id)),
					ChannelOutputRole::Funding,
					[funding_txo.vout],
				);
				self.record_channel_tx_facts(facts).await;

				let event = Event::ChannelPending {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					former_temporary_channel_id,
					counterparty_node_id,
					funding_txo,
				};
				self.liquidity_source.lsps2_service().handle_channel_pending(user_channel_id);
				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};

				let peer_to_store = {
					let network_graph = self.network_graph.read_only();
					let channels =
						self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
					channels
						.into_iter()
						.find(|c| c.channel_id == channel_id)
						.filter(|pending_channel| {
							!pending_channel.is_outbound
								&& self.peer_store.get_peer(&counterparty_node_id).is_none()
						})
						.and_then(|_| {
							network_graph
								.nodes()
								.get(&NodeId::from_pubkey(&counterparty_node_id))
								.and_then(|node_info| node_info.announcement_info.as_ref())
								.and_then(|ann_info| ann_info.addresses().first())
								.map(|address| PeerInfo {
									node_id: counterparty_node_id,
									address: address.clone(),
								})
						})
				};
				if let Some(peer) = peer_to_store {
					self.peer_store.add_peer(peer).await.unwrap_or_else(|e| {
						log_error!(
							self.logger,
							"Failed to add peer {} to peer store: {}",
							counterparty_node_id,
							e
						);
					});
				}
			},
			LdkEvent::ChannelReady {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				funding_txo,
				user_splice_id,
				..
			} => {
				if let Some(funding_txo) = funding_txo {
					log_info!(
						self.logger,
						"Channel {} with counterparty {} ready to be used with funding_txo {}",
						channel_id,
						counterparty_node_id,
						funding_txo,
					);
				} else {
					log_info!(
						self.logger,
						"Channel {} with counterparty {} ready to be used",
						channel_id,
						counterparty_node_id,
					);
				}

				// The funding this channel now runs on is either the one it opened with or the
				// splice round that just locked, so recording it here also catches a round that
				// locked before anything else reported it.
				if let Some(funding_txo) = funding_txo {
					let channel = Channel { counterparty_node_id, channel_id };
					let facts = ChannelTxFacts::new(funding_txo.txid).with_outputs(
						&channel,
						Some(UserChannelId(user_channel_id)),
						ChannelOutputRole::Funding,
						[funding_txo.vout],
					);
					self.record_channel_tx_facts(facts).await;
				}

				// A splice round LDK promoted to the funding — a zero-conf splice before its
				// transaction confirms — can still confirm once a later splice builds on it and
				// once the channel closes, when LDK no longer tracks it, so its funding payment
				// records the promotion and is kept at the close (see
				// `closed_channel_tracked_rounds`). LDK discards the round's siblings as it
				// promotes the round, so the channel's other funding payments are resolved now,
				// by the rounds the channel manager lists once the channel is updated — the
				// promoted round, and whatever was negotiated behind it — or left to the close for
				// a channel the manager no longer lists (see
				// `Wallet::resolve_promoted_splice_round`).
				if let Some(funding_txo) = funding_txo {
					if let Err(e) = self.wallet.promote_round(channel_id, funding_txo.txid).await {
						log_error!(
							self.logger,
							"Failed to record splice round {} of channel {} as its funding: {}",
							funding_txo.txid,
							channel_id,
							e,
						);
						if e == OwnerError::FailStopped {
							return Err(ReplayEvent());
						}
					}
				}

				let promoted_discards = if let Some(funding_txo) = funding_txo {
					let tracked_rounds =
						self.tracked_splice_rounds(counterparty_node_id, channel_id);
					match self
						.wallet
						.prepare_promoted_splice_round_discards(
							channel_id,
							funding_txo.txid,
							tracked_rounds.as_deref(),
						)
						.await
					{
						Ok(discards) => Some(discards),
						Err(e) => {
							log_error!(
								self.logger,
								"Failed to resolve the funding payments of channel {} as splice round \
								{} locked: {}",
								channel_id,
								funding_txo.txid,
								e,
							);
							return Err(ReplayEvent());
						},
					}
				} else {
					None
				};

				self.liquidity_source
					.lsps2_service()
					.handle_channel_ready(
						user_channel_id,
						&channel_id,
						&counterparty_node_id,
						user_splice_id,
					)
					.await?;

				// A buy may have waited for this channel, or for its splice to lock.
				self.liquidity_source.lsps2_service().request_buys_served(counterparty_node_id);

				let event = Event::ChannelReady {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id: Some(counterparty_node_id),
					funding_txo,
				};
				let (discard_events, entries_to_remove) = match promoted_discards {
					Some(discards) => (discards.events, discards.entries_to_remove),
					None => (Vec::new(), Vec::new()),
				};
				match self
					.event_queue
					.add_events(std::iter::once(event).chain(discard_events))
					.await
				{
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
				if let Err(e) = self.wallet.finish_discarded_entries(&entries_to_remove).await {
					log_error!(
						self.logger,
						"Failed to remove discarded splice tracker entries of channel {}: {}",
						channel_id,
						e,
					);
					return Err(ReplayEvent());
				}
			},
			LdkEvent::ChannelClosed {
				channel_id,
				reason,
				user_channel_id,
				counterparty_node_id,
				channel_funding_txo,
				last_local_balance_msat,
				..
			} => {
				log_info!(self.logger, "Channel {} closed due to: {}", channel_id, reason);

				// Clean up any funding fee-rate override still pending if the channel went
				// away before the funding transaction was generated.
				self.pending_funding_fee_rates.lock().expect("lock").remove(&user_channel_id);

				// A splice round this node signed dies with the channel unless LDK had already
				// handed it to the broadcaster. Whatever the channel manager reports for a round
				// still awaiting the counterparty's signatures when the channel closes is queued
				// after this event, so its record is taken back here. The channel manager lists
				// only the closed channel's last funding, but the channel's monitor still watches
				// every pending round the counterparty committed to and the background processor
				// has flushed to it, and our signatures may have left the node for such a round, so
				// it is kept (see `closed_channel_tracked_rounds`). A payment left with no round
				// of ours the monitor watches, and none LDK promoted to the funding before, is
				// failed: the monitor's `DiscardFunding` events settle such payments once the
				// close matures, but reach the handler ahead of this event when one sync delivers
				// the close and its maturity, and then find the channel still listed with every
				// one of its rounds. The monitor's guard is not `Send`, so its watched
				// transactions are collected before anything is awaited.
				let watched_txids: Vec<Txid> = self
					.chain_monitor
					.get_monitor(channel_id)
					.map(|monitor| {
						monitor.get_outputs_to_watch().into_iter().map(|(txid, _)| txid).collect()
					})
					.unwrap_or_default();
				let tracked_rounds =
					closed_channel_tracked_rounds(channel_funding_txo, watched_txids);
				let closed_discards = match self
					.wallet
					.prepare_closed_channel_splice_round_discards(
						channel_id,
						&tracked_rounds,
						false,
					)
					.await
				{
					Ok(discards) => discards,
					Err(e) => {
						log_error!(
							self.logger,
							"Failed to resolve the funding payments of channel {} at its close: {}",
							channel_id,
							e,
						);
						return Err(ReplayEvent());
					},
				};

				if let Err(e) = self.wallet.retire_absent_opens().await {
					log_error!(
						self.logger,
						"Failed to retire the wallet's input owners at the close of channel {}: {}",
						channel_id,
						e,
					);
					if e == OwnerError::FailStopped {
						return Err(ReplayEvent());
					}
				}

				// `counterparty_node_id` has been set on every `ChannelClosed` since LDK 0.0.117.
				let counterparty_node_id = counterparty_node_id
					.expect("counterparty_node_id is always set since LDK 0.0.117");

				// Drop the peer once its last channel with us has reached a terminal state.
				// For `HolderForceClosed`, retain it through one recovery reconnect so that
				// `channel_reestablish` can retransmit the force-close error before cleanup.
				// This also cleans up peers persisted for a channel that closed before funding
				// (e.g. `CounterpartyCoopClosedUnfundedChannel`), which would otherwise be
				// retried forever.
				// We exclude `channel_id` from the count because LDK emits `ChannelClosed`
				// before removing it from its internal list.
				let has_other_channels = self
					.channel_manager
					.list_channels_with_counterparty(&counterparty_node_id)
					.iter()
					.any(|c| c.channel_id != channel_id);

				let peer_to_reconnect = if !has_other_channels {
					if matches!(reason, ClosureReason::HolderForceClosed { .. }) {
						self.peer_store.get_peer(&counterparty_node_id)
					} else {
						if let Err(e) = self.peer_store.remove_peer(&counterparty_node_id).await {
							log_error!(
								self.logger,
								"Failed to remove peer {} from peer store: {}",
								counterparty_node_id,
								e
							);
							return Err(ReplayEvent());
						}
						None
					}
				} else {
					None
				};

				// Replay-safe via `channel_open_failed_for_channel`, so run before queuing the event.
				self.liquidity_source
					.lsps2_service()
					.handle_channel_closed(user_channel_id, channel_id, &counterparty_node_id)
					.await?;

				let event = Event::ChannelClosed {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					reason: Some(reason),
					last_local_balance_msat,
					channel_funding_txo: channel_funding_txo.map(|txo| txo.into_bitcoin_outpoint()),
				};

				match self
					.event_queue
					.add_events(std::iter::once(event).chain(closed_discards.events))
					.await
				{
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
				if let Err(e) =
					self.wallet.finish_discarded_entries(&closed_discards.entries_to_remove).await
				{
					log_error!(
						self.logger,
						"Failed to remove discarded splice tracker entries of closed channel {}: {}",
						channel_id,
						e,
					);
					return Err(ReplayEvent());
				}

				// A buy deferred for this channel is planned again without it.
				self.liquidity_source.lsps2_service().request_buys_served(counterparty_node_id);

				if let Some(peer_info) = peer_to_reconnect {
					self.remove_peer_after_reconnect(peer_info, channel_id);
				}
			},
			LdkEvent::DiscardFunding { channel_id, funding_info } => {
				// LDK lets a splice round go with this event — a sibling round locked, or the
				// channel's close matured. The event refers to this node's contribution to the
				// round rather than to the round itself, so the event itself resolves no funding
				// payment. For a channel the manager lists, the payments were resolved as the
				// sibling's promotion was handled, from the rounds the manager lists (see
				// `Wallet::resolve_promoted_splice_round`), and the event only takes back a round
				// that was never broadcast and that the manager no longer tracks: its pending
				// rounds and its funding, the monitor left out — its updates land after the
				// manager's, deferred to the background processor's flush, so it may still watch
				// a round the manager let go. For a channel the manager no longer lists — the
				// monitor's events for the rounds of a closed channel — the funding its monitor
				// settled on and whatever it still watches decide, as at `ChannelClosed`. The
				// monitor's guard is not `Send`, so its state is collected before anything is
				// awaited.
				let channel = self
					.channel_manager
					.list_channels()
					.into_iter()
					.find(|channel| channel.channel_id == channel_id);
				let resolved = match channel {
					Some(channel) => {
						let tracked_rounds = tracked_splice_rounds(
							channel.splice_details.as_ref(),
							channel.funding_txo,
						);
						self.resolve_open_channel_discard_funding(
							channel_id,
							&tracked_rounds,
							&funding_info,
						)
						.await
					},
					None => {
						let tracked_rounds = match self.chain_monitor.get_monitor(channel_id) {
							Ok(monitor) => closed_channel_tracked_rounds(
								Some(monitor.get_funding_txo()),
								monitor.get_outputs_to_watch().into_iter().map(|(txid, _)| txid),
							),
							Err(()) => Vec::new(),
						};
						self.wallet
							.resolve_closed_channel_splice_rounds(channel_id, &tracked_rounds)
							.await
					},
				};
				if let Err(e) = resolved {
					log_error!(
						self.logger,
						"Failed to resolve the funding payments of channel {} for a discarded \
						splice round: {}",
						channel_id,
						e,
					);
					return Err(ReplayEvent());
				}

				// A signed round or a sent open keeps the inputs a discard names.
				let discarded = match funding_info {
					FundingInfo::Tx { transaction } => DiscardedFunding::Open {
						txid: transaction.compute_txid(),
						inputs: Some(
							transaction.input.iter().map(|txin| txin.previous_output).collect(),
						),
						outputs: transaction.output,
					},
					FundingInfo::Contribution { inputs, outputs } => {
						DiscardedFunding::Contribution {
							inputs,
							outputs: outputs
								.into_iter()
								.map(|script_pubkey| bitcoin::TxOut {
									value: bitcoin::Amount::ZERO,
									script_pubkey,
								})
								.collect(),
						}
					},
					// The funding transaction of a channel LDK left to this node to broadcast, or
					// a splice round this node contributed nothing to. The event does not say what
					// the transaction spent, but the wallet recorded that for one it built.
					FundingInfo::OutPoint { outpoint } => DiscardedFunding::Open {
						txid: outpoint.txid,
						inputs: None,
						outputs: Vec::new(),
					},
				};
				match self.wallet.discard_funding(channel_id, discarded).await {
					Ok(()) => {},
					Err(e) => {
						log_error!(self.logger, "Failed reclaiming unused wallet state: {}", e);
						return Err(ReplayEvent());
					},
				}
			},
			LdkEvent::HTLCIntercepted {
				requested_next_hop_scid,
				intercept_id,
				inbound_amount_msat,
				expected_outbound_amount_msat,
				payment_hash,
				..
			} => {
				self.liquidity_source
					.lsps2_service()
					.handle_htlc_intercepted(
						requested_next_hop_scid,
						intercept_id,
						expected_outbound_amount_msat,
						payment_hash,
						inbound_amount_msat,
					)
					.await?;
			},
			LdkEvent::InvoiceReceived { .. } => {
				debug_assert!(false, "We currently don't handle BOLT12 invoices manually, so this event should never be emitted.");
			},
			LdkEvent::ConnectionNeeded { node_id, addresses } => {
				let spawn_logger = self.logger.clone();
				let spawn_cm = Arc::clone(&self.connection_manager);
				let future = async move {
					for addr in &addresses {
						match spawn_cm.connect_peer_if_necessary(node_id, addr.clone()).await {
							Ok(()) => {
								return;
							},
							Err(e) => {
								log_error!(
									spawn_logger,
									"Failed to establish connection to peer {}@{}: {}",
									node_id,
									addr,
									e
								);
							},
						}
					}
				};
				self.runtime.spawn_cancellable_background_task(future);
			},
			LdkEvent::BumpTransaction(bte) => {
				match bte {
					BumpTransactionEvent::ChannelClose {
						ref channel_id,
						ref counterparty_node_id,
						..
					} => {
						// Skip bumping channel closes if our counterparty is trusted.
						if self
							.config
							.anchor_channels_config
							.trusted_peers_no_reserve
							.contains(counterparty_node_id)
						{
							log_debug!(self.logger,
								"Ignoring BumpTransactionEvent::ChannelClose for channel {} due to trusted counterparty {}",
								channel_id, counterparty_node_id
							);
							return Ok(());
						}
					},
					BumpTransactionEvent::HTLCResolution { .. } => {},
				}

				self.close_bump
					.handle_event(
						&bte,
						&self.chain_monitor,
						self.channel_manager.current_best_block().height,
					)
					.await;

				// Record what the claim is spending only once it has been made: a claim must
				// never wait on bookkeeping, and LDK re-offers the event until the claim
				// resolves, so a failure here costs a label rather than the funds.
				let facts = match &bte {
					BumpTransactionEvent::ChannelClose {
						channel_id,
						counterparty_node_id,
						commitment_tx,
						anchor_descriptor,
						pending_htlcs,
						..
					} => {
						let channel = Channel {
							counterparty_node_id: *counterparty_node_id,
							channel_id: *channel_id,
						};
						// An HTLC below the dust limit is paid to fees instead of to an output of
						// its own, and so has no output index to record.
						let htlc_vouts =
							pending_htlcs.iter().filter_map(|htlc| htlc.transaction_output_index);
						vec![ChannelTxFacts::new(commitment_tx.compute_txid())
							.with_outputs(
								&channel,
								None,
								ChannelOutputRole::Anchor,
								[anchor_descriptor.outpoint.vout],
							)
							.with_outputs(&channel, None, ChannelOutputRole::Htlc, htlc_vouts)
							.with_self_role(TransactionType::UnilateralClose {
								counterparty_node_id: *counterparty_node_id,
								channel_id: *channel_id,
							})]
					},
					BumpTransactionEvent::HTLCResolution {
						channel_id,
						counterparty_node_id,
						htlc_descriptors,
						..
					} => {
						let channel = Channel {
							counterparty_node_id: *counterparty_node_id,
							channel_id: *channel_id,
						};
						ChannelTxFacts::per_transaction(
							&channel,
							None,
							ChannelOutputRole::Htlc,
							htlc_descriptors.iter().map(|descriptor| {
								let outpoint = descriptor.outpoint();
								(outpoint.txid, outpoint.vout)
							}),
						)
					},
				};
				for facts in facts {
					self.record_channel_tx_facts(facts).await;
				}
				self.wallet.finish_bump_broadcast().await;
			},
			LdkEvent::OnionMessageIntercepted { next_hop, message, .. } => {
				if let NextMessageHop::NodeId(peer_node_id) = next_hop {
					if let Some(om_mailbox) = self.om_mailbox.as_ref() {
						om_mailbox.onion_message_intercepted(peer_node_id, message);
					} else {
						log_trace!(
							self.logger,
							"Onion message intercepted, but no onion message mailbox available"
						);
					}
				} else {
					log_error!(self.logger, "Onion message intercepted for unknown SCID");
				}
			},
			LdkEvent::OnionMessagePeerConnected { peer_node_id } => {
				if let Some(om_mailbox) = self.om_mailbox.as_ref() {
					let messages = om_mailbox.onion_message_peer_connected(peer_node_id);

					for message in messages {
						if let Err(e) =
							self.onion_messenger.forward_onion_message(message, &peer_node_id)
						{
							log_trace!(
								self.logger,
								"Failed to forward onion message to peer {}: {:?}",
								peer_node_id,
								e
							);
						}
					}
				}
			},

			LdkEvent::PersistStaticInvoice {
				invoice,
				invoice_request_path,
				invoice_slot,
				recipient_id,
				invoice_persisted_path,
			} => {
				if let Some(store) = self.static_invoice_store.as_ref() {
					match store
						.handle_persist_static_invoice(
							invoice,
							invoice_request_path,
							invoice_slot,
							recipient_id,
						)
						.await
					{
						Ok(_) => {
							self.channel_manager.static_invoice_persisted(invoice_persisted_path);
						},
						Err(e) => {
							log_error!(self.logger, "Failed to persist static invoice: {}", e);
							return Err(ReplayEvent());
						},
					};
				}
			},
			LdkEvent::StaticInvoiceRequested {
				recipient_id,
				invoice_slot,
				reply_path,
				invoice_request,
			} => {
				if let Some(store) = self.static_invoice_store.as_ref() {
					let invoice =
						store.handle_static_invoice_requested(&recipient_id, invoice_slot).await;

					match invoice {
						Ok(Some((invoice, invoice_request_path))) => {
							if let Err(e) = self.channel_manager.respond_to_static_invoice_request(
								invoice,
								reply_path,
								invoice_request,
								invoice_request_path,
							) {
								log_error!(self.logger, "Failed to send static invoice: {:?}", e);
							}
						},
						Ok(None) => {
							log_trace!(
								self.logger,
								"No static invoice found for recipient {} and slot {}",
								hex_utils::to_string(&recipient_id),
								invoice_slot
							);
						},
						Err(e) => {
							log_error!(self.logger, "Failed to retrieve static invoice: {}", e);
							return Err(ReplayEvent());
						},
					}
				}
			},
			LdkEvent::FundingTransactionReadyForSigning {
				channel_id,
				counterparty_node_id,
				unsigned_transaction,
				..
			} => {
				if self
					.liquidity_source
					.lsps2_service()
					.cancel_unnegotiated_splices_if_offline(&counterparty_node_id, &channel_id)
				{
					return Ok(());
				}
				let round = RoundToSign {
					counterparty_node_id,
					channel_id,
					txid: unsigned_transaction.compute_txid(),
				};
				match self.wallet.sign_owned_inputs(unsigned_transaction) {
					Ok((partially_signed_tx, signed_inputs)) => {
						let prev_funding = self
							.channel_manager
							.list_channels_with_counterparty(&counterparty_node_id)
							.into_iter()
							.find(|channel| channel.channel_id == channel_id)
							.and_then(|channel| channel.funding_txo)
							.map(|txo| txo.into_bitcoin_outpoint());
						let Some(prev_funding) = prev_funding else {
							log_error!(
								self.logger,
								"Not signing the funding transaction for channel {}: the channel has no funding",
								channel_id,
							);
							self.cancel_splice(&self.begin_hand_over().await?, round);
							return Ok(());
						};
						// The round owns its inputs' locks before any signature leaves the node.
						match self
							.wallet
							.record_signed_round(
								channel_id,
								&partially_signed_tx,
								&signed_inputs,
								prev_funding,
							)
							.await
						{
							Ok(()) => {},
							Err(SignedRoundError::ChannelStateUnavailable) => {
								log_error!(
									self.logger,
									"Failed to check bump reservations before signing splice round of channel {}",
									channel_id,
								);
								return Err(ReplayEvent());
							},
							Err(SignedRoundError::FailStopped) => {
								log_error!(
									self.logger,
									"Failed to record the owner of the splice round of channel {}",
									channel_id,
								);
								return Err(ReplayEvent());
							},
							Err(SignedRoundError::Refused(refusal)) => {
								log_error!(
									self.logger,
									"Not signing the funding transaction for channel {}, aborting the splice: {:?}",
									channel_id,
									refusal,
								);
								self.cancel_splice(&self.begin_hand_over().await?, round);
								return Ok(());
							},
						}
						// Record the splice round before handing our signatures to LDK:
						// `funding_transaction_signed` releases them to the counterparty, after which
						// either party may broadcast — and wallet sync could observe the transaction
						// before this node has recorded what it is. The round's place in the channel's
						// splice history is written from that history, and the round's broadcast adds
						// nothing to it. On a failed write, replay rather than proceed unrecorded: LDK
						// re-offers the event in-session and regenerates it across restarts while the
						// transaction is unsigned.
						let candidates =
							self.pending_splice_rounds(counterparty_node_id, channel_id);
						let record = match self
							.wallet
							.record_signed_funding(&partially_signed_tx, &candidates)
							.await
						{
							Ok(record) => record,
							Err(e) => {
								log_error!(
									self.logger,
									"Failed to record the signed splice round of channel {}: {}",
									channel_id,
									e,
								);
								return Err(ReplayEvent());
							},
						};
						if record == SignedFundingRecord::Unmeasurable {
							// The round was not recorded and our signatures have not left the node, so
							// the splice is cancelled rather than replayed. A replay would meet the
							// same refusal, and an event that fails every time it is offered holds back
							// every event queued behind it — including the ones that claim inbound
							// HTLCs before they expire. Bounding the loss to this splice is the cheaper
							// failure.
							log_error!(
								self.logger,
								"Not signing the funding transaction for channel {}, aborting the \
							splice: this node's share of the round is not on record",
								channel_id,
							);
							self.cancel_splice(&self.begin_hand_over().await?, round);
							return Ok(());
						}
						// Held until LDK has the signatures, so that no other splice can take the round's place
						// after it is recorded below.
						let hand_over = self.begin_hand_over().await?;
						match self.watch_splice_out(&hand_over, round, &partially_signed_tx) {
							Ok(()) => {},
							Err(WatchSpliceOutError::Persist(e)) => {
								log_error!(
									self.logger,
									"Failed to persist the watch of the splice round of channel {}: {}",
									channel_id,
									e,
								);
								return Err(ReplayEvent());
							},
							Err(WatchSpliceOutError::Unsignable(Unsignable::Dropped)) => {
								log_info!(
									self.logger,
									"Not signing splice round {} of channel {}: LDK dropped it",
									round.txid,
									channel_id,
								);
								return Ok(());
							},
							Err(WatchSpliceOutError::Unsignable(
								refusal @ (Unsignable::NoId | Unsignable::UnknownFunding),
							)) => {
								// Cancelled rather than replayed: a replay would meet the same refusal
								// and hold back every event queued behind it.
								log_error!(
									self.logger,
									"Not signing splice-out {} of channel {}, aborting the splice: {:?}",
									round.txid,
									channel_id,
									refusal,
								);
								self.cancel_splice(&hand_over, round);
								return Ok(());
							},
						}
						// The write above can have taken long enough for the node to fail-stop.
						self.refuse_if_fail_stopped()?;
						match self.channel_manager.funding_transaction_signed(
							&channel_id,
							&counterparty_node_id,
							partially_signed_tx,
						) {
							Ok(()) => {
								self.liquidity_source
									.lsps2_service()
									.mark_splice_signed(&counterparty_node_id, &signed_inputs);
								log_info!(
								self.logger,
								"Signed funding transaction for channel {} with counterparty {}",
								channel_id,
								counterparty_node_id
							);
							},
							Err(e) => {
								// The signed transaction never reached LDK, so it can never be
								// broadcast: cancel the splice, which also takes back the record
								// written above.
								log_error!(
									self.logger,
									"LDK refused the signed funding transaction for channel {}, \
								aborting the splice: {:?}",
									channel_id,
									e,
								);
								self.cancel_splice(&hand_over, round);
							},
						}
					},
					Err(()) => {
						// No record has been written for this transaction yet, so there is nothing to
						// unwind: cancel the splice.
						log_error!(
						self.logger,
						"Failed signing the funding transaction for channel {}, aborting the splice",
						channel_id,
					);
						self.cancel_splice(&self.begin_hand_over().await?, round);
					},
				}
			},
			LdkEvent::SpliceNegotiated {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				new_funding_txo,
				user_splice_id,
				..
			} => {
				log_info!(
					self.logger,
					"Channel {} with counterparty {} negotiated splice with funding_txo {}",
					channel_id,
					counterparty_node_id,
					new_funding_txo,
				);

				let channel = Channel { counterparty_node_id, channel_id };
				let facts = ChannelTxFacts::new(new_funding_txo.txid)
					.with_outputs(
						&channel,
						Some(UserChannelId(user_channel_id)),
						ChannelOutputRole::Funding,
						[new_funding_txo.vout],
					)
					.with_self_role(TransactionType::InteractiveFunding {
						channels: vec![channel.clone()],
					});
				self.record_channel_tx_facts(facts).await;

				// LDK emits this event only once our `tx_signatures` for the round are ready to
				// send, so the counterparty may already have them and may broadcast the round
				// without us. The round, recorded when it was signed, therefore no longer awaits
				// broadcast. On a failed write, replay: LDK re-offers the event in-session and
				// persists it across restarts.
				if let Err(e) = self
					.wallet
					.record_broadcast_splice_round(channel_id, new_funding_txo.txid)
					.await
				{
					log_error!(
						self.logger,
						"Failed to mark splice round {} of channel {} as broadcast: {}",
						new_funding_txo.txid,
						channel_id,
						e,
					);
					return Err(ReplayEvent());
				}

				self.liquidity_source
					.lsps2_service()
					.handle_splice_negotiated(&counterparty_node_id, &channel_id, user_splice_id)
					.await?;

				let event = Event::SpliceNegotiated {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					new_funding_txo,
					user_splice_id: user_splice_id.map(UserSpliceId),
				};

				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
			},
			LdkEvent::SpliceNegotiationFailed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				reason,
				contribution,
			} => {
				log_info!(
					self.logger,
					"Channel {} with counterparty {} splice negotiation failed",
					channel_id,
					counterparty_node_id,
				);

				// A round this node signed was recorded when signing; if the failed round was
				// among them, it can no longer be broadcast, so take its record back. The
				// rounds LDK still tracks tell which recorded ones it abandoned (a contribution
				// can fail while an earlier signed round still awaits its signatures). A closed
				// channel is left to its `ChannelClosed` event: LDK queues one for every channel it
				// removes — before the failures a force-close reports, after the one a cooperative
				// close reports — and that event carries the channel's last funding, which this
				// handler can no longer read from the channel.
				if let Some(tracked_rounds) =
					self.tracked_splice_rounds(counterparty_node_id, channel_id)
				{
					// `Event::SpliceNegotiationFailed` is queued below for this failure, so do not
					// emit a second `Event::SpliceDiscarded` for the abandoned round.
					if let Err(e) = self
						.wallet
						.drop_abandoned_splice_rounds(channel_id, &tracked_rounds, false)
						.await
					{
						log_error!(
							self.logger,
							"Failed to drop the abandoned splice round of channel {} from its \
							funding payment: {}",
							channel_id,
							e,
						);
						return Err(ReplayEvent());
					}
				}

				if let Err(e) = self.wallet.reconcile_owners(channel_id).await {
					log_error!(
						self.logger,
						"Failed to reconcile the inputs of channel {} after its failed splice: {}",
						channel_id,
						e,
					);
					if e == OwnerError::FailStopped {
						return Err(ReplayEvent());
					}
				}

				let user_splice_id =
					contribution.as_ref().and_then(|c| c.contribution().user_splice_id());
				self.liquidity_source
					.lsps2_service()
					.handle_splice_negotiation_failed(
						&counterparty_node_id,
						&channel_id,
						&reason,
						user_splice_id,
					)
					.await?;

				let parameters =
					contribution.as_ref().map(|c| SpliceParameters::from(c.contribution()));
				let event = Event::SpliceNegotiationFailed {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					reason: Some(reason.into()),
					parameters,
					user_splice_id: user_splice_id.map(UserSpliceId),
				};

				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
				*self.replayed_failure.lock().expect("lock") = None;
			},
		}
		Ok(())
	}
}

/// The outpoints among `outputs` that the sweeper takes charge of, which are the ones a sweep
/// will spend. LDK reports an output paying a script of this wallet's own — its destination
/// script, or the shutdown script of a cooperative close — as a `StaticOutput`; the sweeper is
/// told to leave those alone, and the record does not call them spendable: whatever spends such
/// an output next is an ordinary wallet transaction, not a sweep. See `direct_outpoints` for
/// what is recorded about them instead.
fn sweepable_outpoints(outputs: &[SpendableOutputDescriptor]) -> Vec<(Txid, u32)> {
	outputs
		.iter()
		.filter(|output| !matches!(output, SpendableOutputDescriptor::StaticOutput { .. }))
		.map(|output| {
			let outpoint = output.spendable_outpoint();
			(outpoint.txid, outpoint.index as u32)
		})
		.collect()
}

/// The outpoints among `outputs` that LDK reports as `StaticOutput`s: those paying a script of
/// this wallet's own, which are the proceeds of a claim or the shutdown output of a cooperative
/// close. They are recorded as the channel's payment straight to the wallet, which is what
/// classifies the transaction as a claim.
fn direct_outpoints(outputs: &[SpendableOutputDescriptor]) -> Vec<(Txid, u32)> {
	outputs
		.iter()
		.filter(|output| matches!(output, SpendableOutputDescriptor::StaticOutput { .. }))
		.map(|output| {
			let outpoint = output.spendable_outpoint();
			(outpoint.txid, outpoint.index as u32)
		})
		.collect()
}

#[cfg(test)]
pub(crate) mod tests {
	use std::collections::{HashMap, VecDeque};
	use std::pin::Pin;
	use std::str::FromStr;
	use std::sync::atomic::{AtomicU16, Ordering};
	use std::sync::{Arc, Mutex};
	use std::time::Duration;

	use lightning::ln::outbound_payment::RecipientOnionFields;
	use lightning::util::persist::{
		MigratableKVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
	};
	use lightning::util::test_utils::TestLogger;
	use lightning_types::payment::PaymentSecret;

	use super::*;
	use crate::builder::NodeBuilder;
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::payment::store::LSPS2Parameters;
	use crate::types::DynStoreWrapper;

	fn htlc_locator(channel_byte: u8) -> HTLCLocator {
		HTLCLocator {
			channel_id: ChannelId([channel_byte; 32]),
			amount_msat: Some(channel_byte as u64),
			user_channel_id: Some(UserChannelId(channel_byte as u128)),
			node_id: None,
		}
	}

	#[test]
	fn payment_receive_failed_round_trips() {
		let reasons = [
			PaymentReceiveFailureReason::CircularPayment,
			PaymentReceiveFailureReason::DuplicatePayment,
			PaymentReceiveFailureReason::ExcessiveSkimmedFee {
				counterparty_skimmed_fee_msat: 2_000_000,
				max_total_opening_fee_msat: 1_000_000,
			},
			PaymentReceiveFailureReason::UnexpectedSkimmedFee {
				counterparty_skimmed_fee_msat: 1_000,
			},
			PaymentReceiveFailureReason::UnknownPaymentHash,
			PaymentReceiveFailureReason::UnknownPreimage,
			PaymentReceiveFailureReason::UnknownRequiredTlv { tlv_type: 65_536 },
			PaymentReceiveFailureReason::Other,
		];
		for reason in reasons {
			let event = Event::PaymentReceiveFailed { payment_hash: PaymentHash([7; 32]), reason };
			let read = <Event as Readable>::read(&mut &event.encode()[..]).unwrap();
			assert_eq!(read, event);
		}
	}

	#[test]
	fn lsps2_payment_metadata_decodes_total_fee_limit() {
		let metadata = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: Some(42_000),
				max_proportional_opening_fee_ppm_msat: None,
				min_opening_fee_msat: 1_000,
			}),
			lsps2_lease_parameters: None,
		};

		for (gross_amount_msat, expected) in
			[(41_999, None), (42_000, Some(42_000)), (100_000, Some(42_000))]
		{
			assert_eq!(
				EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
					&metadata.encode(),
					gross_amount_msat,
					0,
				),
				expected,
				"The total fee limit must not exceed the gross payment amount of {gross_amount_msat} msat"
			);
		}
	}

	#[test]
	fn lsps2_payment_metadata_honors_minimum_fee() {
		// Variable-amount metadata with 10,000 ppm (type 2) and a 1,000-msat minimum
		// (type 3), encoded in the payment metadata TLV format.
		let metadata =
			crate::hex_utils::to_vec("1700151402080000000000002710030800000000000003e8").unwrap();
		for (amount_msat, expected_fee_msat) in
			[(50_000, 1_000), (100_000, 1_000), (100_001, 1_001), (200_000, 2_000)]
		{
			assert_eq!(
				EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
					&metadata,
					amount_msat,
					0,
				),
				Some(expected_fee_msat),
				"The fee allowance must include the negotiated minimum and round up proportional fees"
			);
		}
	}

	#[test]
	fn lsps2_payment_metadata_bounds_variable_fees_by_gross_amount() {
		for (gross_amount_msat, proportional, expected) in [
			(100_000, 600_000, Some(60_000)),
			(100_000, 1_000_000, Some(100_000)),
			(100_000, 1_000_001, None),
			(100_000, u64::MAX, None),
		] {
			let metadata = PaymentMetadata {
				lsps2_parameters: Some(LSPS2Parameters {
					max_total_opening_fee_msat: None,
					max_proportional_opening_fee_ppm_msat: Some(proportional),
					min_opening_fee_msat: 0,
				}),
				lsps2_lease_parameters: None,
			};
			assert_eq!(
				EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
					&metadata.encode(),
					gross_amount_msat,
					0,
				),
				expected
			);
		}
	}

	#[test]
	fn lsps2_payment_metadata_applies_stricter_fee_limit() {
		let metadata = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: Some(42_000),
				max_proportional_opening_fee_ppm_msat: Some(10_000),
				min_opening_fee_msat: 0,
			}),
			lsps2_lease_parameters: None,
		};

		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
				&metadata.encode(),
				100_000,
				0,
			),
			Some(1_000)
		);
	}

	#[test]
	fn lsps2_proportional_fee_uses_gross_payment_amount() {
		let metadata = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: None,
				max_proportional_opening_fee_ppm_msat: Some(10_000),
				min_opening_fee_msat: 0,
			}),
			lsps2_lease_parameters: None,
		};

		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
				&metadata.encode(),
				198_000,
				2_000,
			),
			Some(2_000)
		);
	}

	#[test]
	fn lsps2_payment_metadata_missing_or_malformed_limit_is_rejected() {
		let empty_metadata =
			PaymentMetadata { lsps2_parameters: None, lsps2_lease_parameters: None }.encode();
		let metadata_without_fee_limit = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: None,
				max_proportional_opening_fee_ppm_msat: None,
				min_opening_fee_msat: 1_000,
			}),
			lsps2_lease_parameters: None,
		}
		.encode();

		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
				&empty_metadata,
				100_000,
				0,
			),
			None
		);
		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(&[0xff], 100_000, 0,),
			None
		);
		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_max_total_opening_fee_msat(
				&metadata_without_fee_limit,
				100_000,
				0,
			),
			None
		);
	}

	#[test]
	fn bolt12_lsps2_payment_metadata_decodes_fee_limit() {
		let metadata = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: None,
				max_proportional_opening_fee_ppm_msat: Some(10_000),
				min_opening_fee_msat: 0,
			}),
			lsps2_lease_parameters: None,
		}
		.encode_as_bolt12_payment_metadata();

		assert_eq!(
			EventHandler::<Arc<TestLogger>>::lsps2_bolt12_max_total_opening_fee_msat(
				&metadata, 100_000, 0,
			),
			Some(1_000)
		);
	}

	#[test]
	fn bolt12_lsps2_payment_metadata_requires_fee_limit() {
		let empty_metadata = BTreeMap::new();
		let metadata_without_fee_limit =
			PaymentMetadata { lsps2_parameters: None, lsps2_lease_parameters: None }
				.encode_as_bolt12_payment_metadata();
		let mut malformed_metadata = metadata_without_fee_limit.clone();
		*malformed_metadata.values_mut().next().unwrap() = vec![0xff];

		for metadata in [empty_metadata, malformed_metadata, metadata_without_fee_limit] {
			assert_eq!(
				EventHandler::<Arc<TestLogger>>::lsps2_bolt12_max_total_opening_fee_msat(
					&metadata, 100_000, 0,
				),
				None
			);
		}
	}

	fn test_node_and_event_handler() -> (crate::Node, EventHandler<Arc<Logger>>) {
		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let node = builder.build_with_store(entropy, InMemoryStore::new()).unwrap();

		let event_handler = EventHandler::new(
			Arc::clone(&node.event_queue),
			Arc::clone(&node.wallet),
			Arc::clone(&node.close_bump_executor),
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.connection_manager),
			Arc::clone(&node.output_sweeper),
			Arc::clone(&node.splice_watch),
			Arc::clone(&node.network_graph),
			Arc::clone(&node.liquidity_source),
			Arc::clone(&node.payment_store),
			Arc::clone(&node.tombstones),
			Arc::clone(&node.reservations),
			Arc::clone(&node.inbound_payment_hash_index),
			Arc::clone(&node.forwarding_store),
			Arc::clone(&node.peer_store),
			Arc::clone(&node.keys_manager),
			None,
			Arc::clone(&node.onion_messenger),
			node.om_mailbox.clone(),
			node.prober.clone(),
			Arc::clone(&node.runtime),
			Arc::clone(&node.logger),
			Arc::clone(&node.config),
			Arc::clone(&node.pending_funding_fee_rates),
			Arc::clone(&node.fail_stop),
			node.background_processor_stop_sender.subscribe(),
		);
		(node, event_handler)
	}

	#[test]
	fn lsps2_event_handler_funding_lifecycle_demotes_and_releases() {
		use std::sync::atomic::{AtomicBool, Ordering};

		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
		use lightning::events::{ClosureReason, NegotiationFailureReason};
		use lightning::ln::types::ChannelId;

		use crate::io::CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE;
		use crate::liquidity::service::reservations::{
			buffered_fee_rate_sat_per_kwu, BuyFundingKind, ConfirmedCoin, FundingTransition,
			ReservationStage,
		};
		use crate::liquidity::LSPS2ServiceConfig;

		#[derive(Clone)]
		struct FailFactsStore {
			inner: Arc<InMemoryStore>,
			fail_facts: Arc<AtomicBool>,
		}

		impl lightning::util::persist::KVStore for FailFactsStore {
			fn read(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
			) -> impl std::future::Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send
			{
				self.inner.read(primary_namespace, secondary_namespace, key)
			}

			fn write(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
			) -> impl std::future::Future<Output = Result<(), lightning::io::Error>> + 'static + Send
			{
				let fail = primary_namespace == CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE
					&& self.fail_facts.load(Ordering::Acquire);
				let inner = Arc::clone(&self.inner);
				let p = primary_namespace.to_string();
				let s = secondary_namespace.to_string();
				let k = key.to_string();
				async move {
					if fail {
						return Err(lightning::io::Error::new(
							lightning::io::ErrorKind::Other,
							"injected facts write failure",
						));
					}
					inner.write(&p, &s, &k, buf).await
				}
			}

			fn remove(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
			) -> impl std::future::Future<Output = Result<(), lightning::io::Error>> + 'static + Send
			{
				self.inner.remove(primary_namespace, secondary_namespace, key, lazy)
			}

			fn list(
				&self, primary_namespace: &str, secondary_namespace: &str,
			) -> impl std::future::Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send
			{
				self.inner.list(primary_namespace, secondary_namespace)
			}
		}

		impl lightning::util::persist::PaginatedKVStore for FailFactsStore {
			fn list_paginated(
				&self, primary_namespace: &str, secondary_namespace: &str,
				page_token: Option<lightning::util::persist::PageToken>,
			) -> impl std::future::Future<
				Output = Result<
					lightning::util::persist::PaginatedListResponse,
					lightning::io::Error,
				>,
			> + 'static
			       + Send {
				self.inner.list_paginated(primary_namespace, secondary_namespace, page_token)
			}
		}

		let fail_facts = Arc::new(AtomicBool::new(false));
		let store = FailFactsStore {
			inner: Arc::new(InMemoryStore::new()),
			fail_facts: Arc::clone(&fail_facts),
		};

		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		builder.enable_liquidity_provider(LSPS2ServiceConfig {
			require_token: None,
			advertise_service: false,
			channel_opening_fee_ppm: 10_000,
			channel_over_provisioning_ppm: 0,
			min_channel_opening_fee_msat: 0,
			min_channel_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 500_000_000,
			client_trusts_lsp: false,
			disable_client_reserve: false,
			inbound_splice_min_depth: 1,
			contribute_only_to_own_splices: true,
			existing_client_buys: crate::liquidity::LSPS2ExistingClientBuys::SpliceOrOpen,
		});
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([43; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![43; 64]).unwrap();
		let node = builder.build_with_store(entropy, store).unwrap();

		let event_handler = EventHandler::new(
			Arc::clone(&node.event_queue),
			Arc::clone(&node.wallet),
			Arc::clone(&node.close_bump_executor),
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.connection_manager),
			Arc::clone(&node.output_sweeper),
			Arc::clone(&node.splice_watch),
			Arc::clone(&node.network_graph),
			Arc::clone(&node.liquidity_source),
			Arc::clone(&node.payment_store),
			Arc::clone(&node.tombstones),
			Arc::clone(&node.reservations),
			Arc::clone(&node.inbound_payment_hash_index),
			Arc::clone(&node.forwarding_store),
			Arc::clone(&node.peer_store),
			Arc::clone(&node.keys_manager),
			None,
			Arc::clone(&node.onion_messenger),
			node.om_mailbox.clone(),
			node.prober.clone(),
			Arc::clone(&node.runtime),
			Arc::clone(&node.logger),
			Arc::clone(&node.config),
			Arc::clone(&node.pending_funding_fee_rates),
			Arc::clone(&node.fail_stop),
			node.background_processor_stop_sender.subscribe(),
		);

		let secp = Secp256k1::new();
		let peer = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[7u8; 32]).unwrap());
		let addr = node.onchain_payment().new_address().unwrap();
		let coin_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 },
				..Default::default()
			}],
			output: vec![TxOut { value: Amount::from_sat(500_000), script_pubkey: addr.script_pubkey() }],
		};
		let coin_op = OutPoint::new(coin_tx.compute_txid(), 0);
		let coin = ConfirmedCoin { outpoint: coin_op, value_sats: 500_000, spliceable: true };
		let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).block_hash();
		let b0 = bdk_chain::BlockId { height: 0, hash: genesis };
		let b1 = bdk_chain::BlockId {
			height: 1,
			hash: bitcoin::BlockHash::from_byte_array([1; 32]),
		};
		let chain = bdk_chain::local_chain::CheckPoint::new(b0).insert(b1);
		let mut tx_update = bdk_chain::TxUpdate::default();
		tx_update.txs = vec![Arc::new(coin_tx.clone())];
		tx_update.anchors = [(
			bdk_chain::ConfirmationBlockTime { block_id: b1, confirmation_time: 100 },
			coin_tx.compute_txid(),
		)]
		.into();
		node.runtime
			.block_on(
				node.wallet.apply_update(bdk_wallet::Update {
					tx_update,
					chain: Some(chain),
					..Default::default()
				}),
			)
			.unwrap();

		let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
		let ch = ChannelId::from_bytes([0x10; 32]);
		let buy_res = node.wallet.buy_reservations();
		let lsps2 = node.liquidity_source.lsps2_service();

		for (buy_id, splice_id, reason) in [
			(10u128, 100u128, NegotiationFailureReason::CannotInitiateRbf),
			(11u128, 101u128, NegotiationFailureReason::FeeRateTooLow),
		] {
			{
				let mut res = buy_res.lock().unwrap();
				res.transition_to_funding(FundingTransition {
					user_channel_id: buy_id,
					counterparty_node_id: peer,
					kind: BuyFundingKind::Splice,
					jit_sats: 100_000,
					buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
					is_unestablished: false,
					inputs: vec![coin_op],
					inputs_sats: 500_000,
					user_splice_id: Some(splice_id),
					opening_channel_id: None,
				});
				res.set_wait_for_deadline_if_absent(buy_id, deadline);
			}
			let epoch_before = buy_res.lock().unwrap().promotion_epoch();
			node.runtime
				.block_on(lsps2.handle_splice_negotiation_failed(&peer, &ch, &reason, Some(splice_id)))
				.unwrap();
			let res = buy_res.lock().unwrap();
			assert!(res.promotion_epoch() > epoch_before);
			let r = res.get(buy_id).unwrap();
			assert_eq!(r.stage, ReservationStage::PaidInFlight);
			assert_eq!(r.wait_for_deadline, Some(deadline));
			assert_eq!(r.allocated_coins, vec![coin]);
		}
		buy_res.lock().unwrap().release(10);
		buy_res.lock().unwrap().release(11);

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 12,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
			is_unestablished: false,
			inputs: vec![coin_op],
			inputs_sats: 500_000,
			user_splice_id: Some(102),
			opening_channel_id: None,
		});
		node.runtime
			.block_on(lsps2.handle_splice_negotiation_failed(
				&peer,
				&ch,
				&NegotiationFailureReason::CounterpartyAborted {
					msg: lightning_types::string::UntrustedString("aborted".to_string()),
				},
				Some(102),
			))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(12).is_none());

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 13,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
			is_unestablished: false,
			inputs: vec![coin_op],
			inputs_sats: 500_000,
			user_splice_id: Some(103),
			opening_channel_id: None,
		});
		node.runtime
			.block_on(lsps2.handle_splice_negotiated(&peer, &ch, Some(103)))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(13).is_none());

		let pending_ch = ChannelId::from_bytes([0x20; 32]);
		let temp_ch = ChannelId::from_bytes([0x21; 32]);
		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 14,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
			is_unestablished: false,
			inputs: vec![coin_op],
			inputs_sats: 500_000,
			user_splice_id: None,
			opening_channel_id: Some(pending_ch),
		});
		node.runtime
			.block_on(event_handler.handle_event(LdkEvent::ChannelPending {
				channel_id: pending_ch,
				user_channel_id: 14,
				former_temporary_channel_id: Some(temp_ch),
				counterparty_node_id: peer,
				funding_txo: coin_op,
				funding_redeem_script: None,
				channel_type: None,
			}))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(14).is_none());

		let old_ch = ChannelId::from_bytes([0x30; 32]);
		let live_ch = ChannelId::from_bytes([0x31; 32]);
		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 15,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
			is_unestablished: false,
			inputs: vec![coin_op],
			inputs_sats: 500_000,
			user_splice_id: None,
			opening_channel_id: Some(live_ch),
		});
		node.runtime
			.block_on(event_handler.handle_event(LdkEvent::ChannelClosed {
				channel_id: old_ch,
				user_channel_id: 15,
				reason: ClosureReason::CounterpartyCoopClosedUnfundedChannel,
				counterparty_node_id: Some(peer),
				channel_capacity_sats: Some(100_000),
				channel_funding_txo: None,
				last_local_balance_msat: None,
			}))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(15).is_some());
		node.runtime
			.block_on(event_handler.handle_event(LdkEvent::ChannelClosed {
				channel_id: live_ch,
				user_channel_id: 15,
				reason: ClosureReason::CounterpartyCoopClosedUnfundedChannel,
				counterparty_node_id: Some(peer),
				channel_capacity_sats: Some(100_000),
				channel_funding_txo: None,
				last_local_balance_msat: None,
			}))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(15).is_none());

		let funding_script = ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([11; 32]));
		let fgr_temp = ChannelId::from_bytes([0x40; 32]);
		{
			let mut res = buy_res.lock().unwrap();
			res.transition_to_funding(FundingTransition {
				user_channel_id: 16,
				counterparty_node_id: peer,
				kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
				jit_sats: 100_000,
				buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
				is_unestablished: false,
				inputs: vec![coin_op],
				inputs_sats: 500_000,
				user_splice_id: None,
				opening_channel_id: Some(fgr_temp),
			});
			res.set_wait_for_deadline_if_absent(16, deadline);
			assert!(res.demote_funding_to_paid_in_flight(16, vec![coin]));
		}
		let epoch_fgr = buy_res.lock().unwrap().promotion_epoch();
		fail_facts.store(true, Ordering::Release);
		let replay = node.runtime.block_on(event_handler.handle_event(
			LdkEvent::FundingGenerationReady {
				temporary_channel_id: fgr_temp,
				counterparty_node_id: peer,
				channel_value_satoshis: 100_000,
				output_script: funding_script.clone(),
				user_channel_id: 16,
			},
		));
		fail_facts.store(false, Ordering::Release);
		assert!(replay.is_err());
		{
			let res = buy_res.lock().unwrap();
			assert!(res.promotion_epoch() > epoch_fgr);
			let r = res.get(16).unwrap();
			assert_eq!(r.stage, ReservationStage::PaidInFlight);
			assert_eq!(r.wait_for_deadline, Some(deadline));
			assert_eq!(r.allocated_coins, vec![coin]);
		}

		node.runtime
			.block_on(event_handler.handle_event(LdkEvent::FundingGenerationReady {
				temporary_channel_id: fgr_temp,
				counterparty_node_id: peer,
				channel_value_satoshis: 100_000,
				output_script: funding_script,
				user_channel_id: 16,
			}))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(16).is_none());
	}

	#[test]
	fn lsps2_service_b2b_quotes_admission_repin_epoch_guard_and_reaping() {
		use std::collections::HashSet;

		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
		use lightning::events::HTLCHandlingFailureType;
		use lightning_liquidity::lsps0::ser::{LSPSDateTime, LSPSRequestId};
		use lightning_liquidity::lsps2::event::LSPS2ServiceEvent;
		use lightning_liquidity::lsps2::msgs::LSPS2OpeningFeeParams;

		use crate::liquidity::service::reservations::{
			AdmissionPolicy, BuyAdmissionRequest, BuyFundingKind, PromoteResult, ReconcileContext,
			ReservationStage,
		};
		use crate::liquidity::LSPS2ServiceConfig;

		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		builder.enable_liquidity_provider(LSPS2ServiceConfig {
			require_token: None,
			advertise_service: false,
			channel_opening_fee_ppm: 10_000,
			channel_over_provisioning_ppm: 0,
			min_channel_opening_fee_msat: 0,
			min_channel_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 400_000_000,
			client_trusts_lsp: false,
			disable_client_reserve: false,
			inbound_splice_min_depth: 1,
			contribute_only_to_own_splices: true,
			existing_client_buys: crate::liquidity::LSPS2ExistingClientBuys::SpliceOrOpen,
		});
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([44; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![44; 64]).unwrap();
		let node = builder.build_with_store(entropy, InMemoryStore::new()).unwrap();

		let secp = Secp256k1::new();
		let peer = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[8u8; 32]).unwrap());
		let addr_unspliceable = node.onchain_payment().new_address().unwrap();
		let addr_spliceable = node.onchain_payment().new_address().unwrap();

		let mut op_return_bytes = vec![0x6a, 0x20];
		op_return_bytes.extend_from_slice(&[0u8; 32]);
		let op_return_spk = ScriptBuf::from_bytes(op_return_bytes);
		let oversized_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 0 },
				..Default::default()
			}],
			output: std::iter::once(TxOut {
				value: Amount::from_sat(600_000),
				script_pubkey: addr_unspliceable.script_pubkey(),
			})
			.chain((0..2_000).map(|_| TxOut {
				value: Amount::from_sat(1_000),
				script_pubkey: op_return_spk.clone(),
			}))
			.collect(),
		};
		let op_unspliceable = OutPoint::new(oversized_tx.compute_txid(), 0);

		let normal_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 },
				..Default::default()
			}],
			output: vec![TxOut {
				value: Amount::from_sat(300_000),
				script_pubkey: addr_spliceable.script_pubkey(),
			}],
		};
		let op_spliceable = OutPoint::new(normal_tx.compute_txid(), 0);

		let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).block_hash();
		let b0 = bdk_chain::BlockId { height: 0, hash: genesis };
		let b1 = bdk_chain::BlockId {
			height: 1,
			hash: bitcoin::BlockHash::from_byte_array([2; 32]),
		};
		let chain = bdk_chain::local_chain::CheckPoint::new(b0).insert(b1);
		let mut tx_update = bdk_chain::TxUpdate::default();
		tx_update.txs = vec![Arc::new(oversized_tx.clone()), Arc::new(normal_tx.clone())];
		tx_update.anchors = [
			(
				bdk_chain::ConfirmationBlockTime { block_id: b1, confirmation_time: 100 },
				oversized_tx.compute_txid(),
			),
			(
				bdk_chain::ConfirmationBlockTime { block_id: b1, confirmation_time: 100 },
				normal_tx.compute_txid(),
			),
		]
		.into();
		node.runtime
			.block_on(node.wallet.apply_update(bdk_wallet::Update {
				tx_update,
				chain: Some(chain),
				..Default::default()
			}))
			.unwrap();

		let buy_res = node.wallet.buy_reservations();
		let lsps2 = node.liquidity_source.lsps2_service();

		// Open admission picks the largest coin (600k unspliceable); promoting as Splice re-pins onto 300k spliceable.
		let now = std::time::Instant::now();
		let empty_live = HashSet::new();
		let policy = AdmissionPolicy::default();
		node.wallet
			.with_buy_reservations_and_snapshot(|res, snap, locked, spent| {
				assert_eq!(snap.confirmed_unlocked_desc.len(), 2);
				assert!(!snap.confirmed_unlocked_desc[0].spliceable);
				assert!(snap.confirmed_unlocked_desc[1].spliceable);
				let ctx = ReconcileContext {
					snapshot: snap,
					now,
					live_paid_ids: &empty_live,
					snapshot_epoch: res.promotion_epoch(),
					bdk_locked_outpoints: locked,
					bdk_spent_outpoints: spent,
					policy,
				};
				let admitted = res.admit_buy(
					ctx,
					BuyAdmissionRequest {
						user_channel_id: 501,
						counterparty_node_id: peer,
						kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
						payment_size_msat: 200_000_000,
						base_fee_rate_sat_per_kwu: 250,
						is_unestablished: false,
						cur_anchor_reserve_sats: 0,
					},
				);
				let pinned = admitted.result.unwrap();
				assert_eq!(pinned.len(), 1);
				assert_eq!(pinned[0].outpoint, op_unspliceable);

				let live = HashSet::from([501u128]);
				let ctx_promote = ReconcileContext {
					snapshot: snap,
					now,
					live_paid_ids: &live,
					snapshot_epoch: res.promotion_epoch(),
					bdk_locked_outpoints: locked,
					bdk_spent_outpoints: spent,
					policy,
				};
				let promoted = res.promote_or_insert_paid(
					ctx_promote,
					BuyAdmissionRequest {
						user_channel_id: 501,
						counterparty_node_id: peer,
						kind: BuyFundingKind::Splice,
						payment_size_msat: 200_000_000,
						base_fee_rate_sat_per_kwu: 250,
						is_unestablished: false,
						cur_anchor_reserve_sats: 0,
					},
				);
				let Ok(PromoteResult::Pinned(re_pinned)) = promoted.result else {
					panic!("expected splice re-pin, got {:?}", promoted.result);
				};
				assert_eq!(re_pinned.len(), 1);
				assert_eq!(re_pinned[0].outpoint, op_spliceable);
			})
			.unwrap();

		// GetInfo is read-only and never mutates BuyReservations.
		let before_get_info = buy_res.lock().unwrap().clone();
		node.runtime.block_on(lsps2.handle_event(LSPS2ServiceEvent::GetInfo {
			request_id: LSPSRequestId("gi-1".to_string()),
			counterparty_node_id: peer,
			token: None,
		}));
		assert_eq!(*buy_res.lock().unwrap(), before_get_info);

		// Epoch guard: reconciling with a stale snapshot_epoch does NOT reap buy 501.
		let stale_epoch = buy_res.lock().unwrap().promotion_epoch() - 1;
		node.wallet
			.with_buy_reservations_and_snapshot(|res, snap, locked, spent| {
				let ctx = ReconcileContext {
					snapshot: snap,
					now,
					live_paid_ids: &empty_live,
					snapshot_epoch: stale_epoch,
					bdk_locked_outpoints: locked,
					bdk_spent_outpoints: spent,
					policy,
				};
				res.reconcile_mut(ctx);
				assert!(res.get(501).is_some());
			})
			.unwrap();

		// handle_htlc_handling_failed reconciles with fresh snapshot_epoch and reaps non-live buy 501.
		node.runtime
			.block_on(lsps2.handle_htlc_handling_failed(
				HTLCHandlingFailureType::InvalidOnion,
				&[],
			))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(501).is_none());

		let valid_until = LSPSDateTime::new_from_duration_since_epoch(
			std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap()
				+ std::time::Duration::from_secs(3600),
		);
		let make_params = || LSPS2OpeningFeeParams {
			min_fee_msat: 0,
			proportional: 10_000,
			valid_until,
			min_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 400_000_000,
			promise: "00".repeat(32),
		};

		// Race-window checks: Buy 1 stays pinned with zero false paid_shortfall when GetInfo or
		// BuyRequest arrives mid-open (between create_channel and FundingGenerationReady),
		// mid-splice (between splice_initiated and coin selection), across splice_abandoned, and
		// while Funding awaits persist_new_locks (inputs locked in BDK).
		let peer2 = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[9u8; 32]).unwrap());
		buy_res.lock().unwrap().transition_to_funding(
			crate::liquidity::service::reservations::FundingTransition {
				user_channel_id: 601,
				counterparty_node_id: peer,
				kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
				jit_sats: 200_000,
				buffered_fee_rate_sat_per_kwu:
					crate::liquidity::service::reservations::buffered_fee_rate_sat_per_kwu(250),
				is_unestablished: false,
				inputs: vec![op_unspliceable],
				inputs_sats: 600_000,
				user_splice_id: None,
				opening_channel_id: Some(lightning::ln::types::ChannelId::from_bytes([0x61; 32])),
			},
		);
		let live_601 = HashSet::from([601u128]);
		node.wallet
			.with_buy_reservations_and_snapshot(|res, snap, locked, spent| {
				assert!(res.demote_funding_to_paid_in_flight(
					601,
					vec![crate::liquidity::service::reservations::ConfirmedCoin {
						outpoint: op_unspliceable,
						value_sats: 600_000,
						spliceable: false,
					}],
				));
				// Window 1 & 2: PaidInFlight mid-open / mid-splice-init + GetInfo & BuyRequest.
				let ctx = ReconcileContext {
					snapshot: snap,
					now,
					live_paid_ids: &live_601,
					snapshot_epoch: res.promotion_epoch(),
					bdk_locked_outpoints: locked,
					bdk_spent_outpoints: spent,
					policy,
				};
				assert!(!res.reconcile_view(ctx).paid_shortfall);
				let buy2 = res.admit_buy(
					ctx,
					BuyAdmissionRequest {
						user_channel_id: 602,
						counterparty_node_id: peer2,
						kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
						payment_size_msat: 100_000_000,
						base_fee_rate_sat_per_kwu: 250,
						is_unestablished: false,
						cur_anchor_reserve_sats: 0,
					},
				);
				assert_eq!(buy2.result.unwrap()[0].outpoint, op_spliceable);
				assert_eq!(res.get(601).unwrap().allocated_coins[0].outpoint, op_unspliceable);
				res.release(602);
			})
			.unwrap();

		// Window 3 & 4: Funding awaiting persist_new_locks (BDK locked) and across splice_abandoned.
		node.runtime.block_on(node.wallet.lock_outpoints(vec![op_spliceable])).unwrap();
		buy_res.lock().unwrap().transition_to_funding(
			crate::liquidity::service::reservations::FundingTransition {
				user_channel_id: 603,
				counterparty_node_id: peer,
				kind: BuyFundingKind::Splice,
				jit_sats: 100_000,
				buffered_fee_rate_sat_per_kwu:
					crate::liquidity::service::reservations::buffered_fee_rate_sat_per_kwu(250),
				is_unestablished: false,
				inputs: vec![op_spliceable],
				inputs_sats: 300_000,
				user_splice_id: Some(703),
				opening_channel_id: None,
			},
		);
		let live_603 = HashSet::from([601u128, 603u128]);
		node.wallet
			.with_buy_reservations_and_snapshot(|res, snap, locked, spent| {
				let ctx = ReconcileContext {
					snapshot: snap,
					now,
					live_paid_ids: &live_603,
					snapshot_epoch: res.promotion_epoch(),
					bdk_locked_outpoints: locked,
					bdk_spent_outpoints: spent,
					policy,
				};
				let view = res.reconcile_view(ctx);
				assert!(!view.paid_shortfall);
				assert!(res.other_reserved_outpoints(Some(604)).contains(&op_spliceable));
			})
			.unwrap();
		node.runtime
			.block_on(node.wallet.release_inputs_and_outputs(vec![op_spliceable], Vec::new()))
			.unwrap();
		node.runtime
			.block_on(lsps2.handle_splice_negotiation_failed(
				&peer,
				&lightning::ln::types::ChannelId::from_bytes([0x63; 32]),
				&lightning::events::NegotiationFailureReason::CannotInitiateRbf,
				Some(703),
			))
			.unwrap();
		assert_eq!(buy_res.lock().unwrap().get(603).unwrap().stage, ReservationStage::PaidInFlight);
		assert_eq!(
			buy_res.lock().unwrap().get(603).unwrap().allocated_coins[0].outpoint,
			op_spliceable
		);
		buy_res.lock().unwrap().release(601);
		buy_res.lock().unwrap().release(603);

		node.runtime.block_on(lsps2.handle_event(LSPS2ServiceEvent::BuyRequest {
			request_id: LSPSRequestId("missing-req".to_string()),
			counterparty_node_id: peer,
			opening_fee_params: make_params(),
			payment_size_msat: Some(100_000_000),
		}));
		assert!(
			!buy_res.lock().unwrap().other_reserved_outpoints(None).is_empty(),
			"Unpaid reservation must be retained until TTL when invoice_parameters_generated errors"
		);

		// reconcile_on_startup runs cleanly with no channels/pending splices; seed_signed_splice_funding
		// populates Funding { inputs: [], user_splice_id } + splice_signed_at.
		node.runtime.block_on(lsps2.reconcile_on_startup()).unwrap();
		buy_res.lock().unwrap().seed_signed_splice_funding(909, peer, 808, false, now);
		let guard = buy_res.lock().unwrap();
		let seeded = guard.get(909).unwrap();
		assert_eq!(
			seeded.stage,
			ReservationStage::Funding {
				inputs: Vec::new(),
				inputs_sats: 0,
				user_splice_id: Some(808),
			}
		);
		assert_eq!(seeded.wait_for_deadline, None);
		assert_eq!(seeded.splice_signed_at, Some(now));
	}

	#[test]
	fn lsps2_service_b2c_deadlines_live_expiry_and_signing_age() {
		use std::time::{Duration, Instant};

		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use bitcoin::{OutPoint, Txid};
		use lightning::events::NegotiationFailureReason;
		use lightning::ln::types::ChannelId;

		use crate::liquidity::service::reservations::{BuyFundingKind, FundingTransition};
		use crate::liquidity::LSPS2ServiceConfig;

		let mut builder = NodeBuilder::from_config(Config::default());
		builder.set_log_facade_logger();
		builder.enable_liquidity_provider(LSPS2ServiceConfig {
			require_token: None,
			advertise_service: false,
			channel_opening_fee_ppm: 10_000,
			channel_over_provisioning_ppm: 0,
			min_channel_opening_fee_msat: 0,
			min_channel_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 400_000_000,
			client_trusts_lsp: false,
			disable_client_reserve: false,
			inbound_splice_min_depth: 1,
			contribute_only_to_own_splices: true,
			existing_client_buys: crate::liquidity::LSPS2ExistingClientBuys::SpliceOrOpen,
		});
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([45; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![45; 64]).unwrap();
		let node = builder.build_with_store(entropy, InMemoryStore::new()).unwrap();
		let lsps2 = node.liquidity_source.lsps2_service();
		let buy_res = node.wallet.buy_reservations();

		let secp = Secp256k1::new();
		let peer = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[9u8; 32]).unwrap());
		let op1 = OutPoint::new(Txid::from_byte_array([11; 32]), 0);
		let op2 = OutPoint::new(Txid::from_byte_array([12; 32]), 0);
		let now = Instant::now();
		let past = now - Duration::from_secs(5);

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 1001,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op1],
			inputs_sats: 300_000,
			user_splice_id: Some(2001),
			opening_channel_id: None,
		});
		buy_res.lock().unwrap().set_wait_for_deadline_if_absent(1001, past);
		assert_eq!(lsps2.next_valid_until_deadline(), Some(Duration::ZERO));
		node.runtime.block_on(lsps2.fail_expired_buys());
		assert_eq!(buy_res.lock().unwrap().get(1001).unwrap().wait_for_deadline, None);
		assert_eq!(lsps2.next_valid_until_deadline(), None);

		buy_res
			.lock()
			.unwrap()
			.set_wait_for_deadline_if_absent(1001, now + Duration::from_secs(60));
		let earlier = now - Duration::from_secs(20);
		assert!(buy_res.lock().unwrap().mark_splice_signed_by_splice_id(2001, earlier));
		assert_eq!(buy_res.lock().unwrap().get(1001).unwrap().splice_signed_at, Some(earlier));
		assert_eq!(buy_res.lock().unwrap().get(1001).unwrap().wait_for_deadline, None);
		lsps2.mark_splice_signed(&peer, &[op1]);
		let stamped = buy_res.lock().unwrap().get(1001).unwrap().splice_signed_at.unwrap();
		assert!(stamped > earlier);
		buy_res.lock().unwrap().release(1001);

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 1002,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op2],
			inputs_sats: 300_000,
			user_splice_id: Some(2002),
			opening_channel_id: None,
		});
		lsps2.pin_released_splices.lock().unwrap().insert(2002);
		node.runtime
			.block_on(lsps2.handle_splice_negotiation_failed(
				&peer,
				&ChannelId::from_bytes([0x22; 32]),
				&NegotiationFailureReason::LocallyCanceled,
				Some(2002),
			))
			.unwrap();
		assert!(buy_res.lock().unwrap().get(1002).is_none());
		assert!(!lsps2.pin_released_splices.lock().unwrap().contains(&2002));
		assert_eq!(lsps2.pin_released_awaiting_splice_lock.lock().unwrap().get(&1002), Some(&peer));

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 1003,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op2],
			inputs_sats: 300_000,
			user_splice_id: Some(2003),
			opening_channel_id: None,
		});
		buy_res.lock().unwrap().set_wait_for_deadline_if_absent(1003, past);
		node.runtime
			.block_on(lsps2.handle_channel_ready(
				1003,
				&ChannelId::from_bytes([0x22; 32]),
				&peer,
				None,
			))
			.unwrap();
		assert!(lsps2.pin_released_awaiting_splice_lock.lock().unwrap().is_empty());
		let refreshed = buy_res.lock().unwrap().get(1003).unwrap().wait_for_deadline.unwrap();
		assert!(refreshed > now + Duration::from_secs(60));
		buy_res.lock().unwrap().release(1003);

		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 1004,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op1],
			inputs_sats: 300_000,
			user_splice_id: None,
			opening_channel_id: Some(ChannelId::from_bytes([0x44; 32])),
		});
		buy_res.lock().unwrap().set_wait_for_deadline_if_absent(1004, past);
		node.runtime.block_on(lsps2.fail_expired_buys());
		assert!(buy_res.lock().unwrap().get(1004).is_none());
		assert_eq!(lsps2.next_valid_until_deadline(), None);

		lightning::ln::msgs::BaseMessageHandler::peer_connected(
			node.channel_manager.as_ref(),
			peer,
			&lightning::ln::msgs::Init {
				features: lightning::ln::msgs::BaseMessageHandler::provided_init_features(
					node.channel_manager.as_ref(),
					peer,
				),
				networks: None,
				remote_network_address: None,
			},
			false,
		)
		.unwrap();
		let stalled_temp_id =
			node.channel_manager.create_channel(peer, 100_000, 0, 1006, None, None).unwrap();
		assert_eq!(node.channel_manager.list_channels_with_counterparty(&peer).len(), 1);
		buy_res.lock().unwrap().transition_to_funding(FundingTransition {
			user_channel_id: 1006,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op1],
			inputs_sats: 300_000,
			user_splice_id: None,
			opening_channel_id: Some(stalled_temp_id),
		});
		buy_res.lock().unwrap().set_wait_for_deadline_if_absent(1006, past);
		node.runtime.block_on(lsps2.fail_expired_buys());
		assert!(node.channel_manager.list_channels_with_counterparty(&peer).is_empty());
		assert!(buy_res.lock().unwrap().get(1006).is_none());
		assert_eq!(lsps2.next_valid_until_deadline(), None);

		let event_handler = event_handler_for(&node);
		let res = node.runtime.block_on(event_handler.handle_event(
			LdkEvent::FundingGenerationReady {
				temporary_channel_id: ChannelId::from_bytes([0x55; 32]),
				counterparty_node_id: peer,
				channel_value_satoshis: 100_000,
				output_script: bitcoin::ScriptBuf::new(),
				user_channel_id: 1005,
			},
		));
		assert!(res.is_ok());

		assert!(lsps2.pin_released_splices.lock().unwrap().is_empty());
		assert!(lsps2.pin_released_awaiting_splice_lock.lock().unwrap().is_empty());
		assert!(lsps2.expiry_canceled_splices.lock().unwrap().is_empty());
	}

	#[test]
	fn lsps2_service_b2d_established_peers_persistence_and_classification() {
		use std::sync::atomic::{AtomicBool, Ordering};

		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use lightning::util::persist::{
			KVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
		};

		use crate::io::LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE;
		use crate::liquidity::LSPS2ServiceConfig;

		#[derive(Clone)]
		struct ToggleFailEstablishedStore {
			inner: Arc<InMemoryStore>,
			fail_writes: Arc<AtomicBool>,
		}

		impl KVStore for ToggleFailEstablishedStore {
			fn read(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
			) -> impl std::future::Future<Output = Result<Vec<u8>, lightning::io::Error>>
			       + Send
			       + 'static {
				KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
			}

			fn write(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
			) -> impl std::future::Future<Output = Result<(), lightning::io::Error>> + Send + 'static
			{
				let should_fail = primary_namespace
					== LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE
					&& self.fail_writes.load(Ordering::SeqCst);
				let inner = Arc::clone(&self.inner);
				let primary = primary_namespace.to_string();
				let secondary = secondary_namespace.to_string();
				let key = key.to_string();
				async move {
					if should_fail {
						return Err(lightning::io::Error::new(
							lightning::io::ErrorKind::Other,
							"injected established_peers write failure",
						));
					}
					KVStore::write(&*inner, &primary, &secondary, &key, buf).await
				}
			}

			fn remove(
				&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
			) -> impl std::future::Future<Output = Result<(), lightning::io::Error>> + Send + 'static
			{
				KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
			}

			fn list(
				&self, primary_namespace: &str, secondary_namespace: &str,
			) -> impl std::future::Future<Output = Result<Vec<String>, lightning::io::Error>>
			       + Send
			       + 'static {
				KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
			}
		}

		impl PaginatedKVStore for ToggleFailEstablishedStore {
			fn list_paginated(
				&self, primary_namespace: &str, secondary_namespace: &str,
				page_token: Option<PageToken>,
			) -> impl std::future::Future<
				Output = Result<PaginatedListResponse, lightning::io::Error>,
			> + Send
			       + 'static {
				PaginatedKVStore::list_paginated(
					&*self.inner,
					primary_namespace,
					secondary_namespace,
					page_token,
				)
			}
		}

		let lsps2_cfg = LSPS2ServiceConfig {
			require_token: None,
			advertise_service: false,
			channel_opening_fee_ppm: 10_000,
			channel_over_provisioning_ppm: 0,
			min_channel_opening_fee_msat: 0,
			min_channel_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 400_000_000,
			client_trusts_lsp: false,
			disable_client_reserve: false,
			inbound_splice_min_depth: 1,
			contribute_only_to_own_splices: true,
			existing_client_buys: crate::liquidity::LSPS2ExistingClientBuys::SpliceOrOpen,
		};
		let fail_writes = Arc::new(AtomicBool::new(false));
		let store = ToggleFailEstablishedStore {
			inner: Arc::new(InMemoryStore::new()),
			fail_writes: Arc::clone(&fail_writes),
		};
		let build_node = || {
			let mut builder = NodeBuilder::from_config(Config::default());
			builder.set_log_facade_logger();
			builder.enable_liquidity_provider(lsps2_cfg.clone());
			#[cfg(not(feature = "uniffi"))]
			let entropy = NodeEntropy::from_seed_bytes([46; 64]);
			#[cfg(feature = "uniffi")]
			let entropy = NodeEntropy::from_seed_bytes(vec![46; 64]).unwrap();
			builder.build_with_store(entropy, store.clone()).unwrap()
		};

		let node = build_node();
		let lsps2 = node.liquidity_source.lsps2_service();

		let secp = Secp256k1::new();
		let peer_fee =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[21u8; 32]).unwrap());
		let peer_zero =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[22u8; 32]).unwrap());

		node.runtime
			.block_on(lsps2.handle_payment_forwarded(None, Some(peer_zero), &[], 0))
			.unwrap();
		assert!(!lsps2.established_peers.lock().unwrap().contains(&peer_zero));

		fail_writes.store(true, Ordering::SeqCst);
		assert!(node
			.runtime
			.block_on(lsps2.handle_payment_forwarded(None, Some(peer_fee), &[], 1_000))
			.is_err());
		assert!(!lsps2.established_peers.lock().unwrap().contains(&peer_fee));

		fail_writes.store(false, Ordering::SeqCst);
		node.runtime
			.block_on(lsps2.handle_payment_forwarded(None, Some(peer_fee), &[], 1_000))
			.unwrap();
		assert!(lsps2.established_peers.lock().unwrap().contains(&peer_fee));

		drop(node);
		let restarted = build_node();
		let lsps2_restarted = restarted.liquidity_source.lsps2_service();
		assert!(lsps2_restarted.established_peers.lock().unwrap().contains(&peer_fee));
		assert!(!lsps2_restarted.established_peers.lock().unwrap().contains(&peer_zero));
	}

	#[test]
	fn claimable_payment_is_refused_unless_withheld_fee_is_allowed() {
		const MAX_TOTAL_OPENING_FEE_MSAT: u64 = 2_000;
		let allowing_metadata = PaymentMetadata {
			lsps2_parameters: Some(LSPS2Parameters {
				max_total_opening_fee_msat: Some(MAX_TOTAL_OPENING_FEE_MSAT),
				max_proportional_opening_fee_ppm_msat: None,
				min_opening_fee_msat: 1_000,
			}),
			lsps2_lease_parameters: None,
		}
		.encode();

		let (node, event_handler) = test_node_and_event_handler();

		// Each payment awaits a manual claim, so that one passing the fee check is surfaced as
		// claimable without `ChannelManager` having to know its HTLCs.
		let cases = [
			(1, Some(allowing_metadata.clone()), MAX_TOTAL_OPENING_FEE_MSAT, None),
			(
				2,
				Some(allowing_metadata),
				MAX_TOTAL_OPENING_FEE_MSAT + 1,
				Some(PaymentReceiveFailureReason::ExcessiveSkimmedFee {
					counterparty_skimmed_fee_msat: MAX_TOTAL_OPENING_FEE_MSAT + 1,
					max_total_opening_fee_msat: MAX_TOTAL_OPENING_FEE_MSAT,
				}),
			),
			(
				3,
				None,
				1,
				Some(PaymentReceiveFailureReason::UnexpectedSkimmedFee {
					counterparty_skimmed_fee_msat: 1,
				}),
			),
		];
		for (hash_byte, payment_metadata, counterparty_skimmed_fee_msat, refusal) in cases {
			let payment_hash = PaymentHash([hash_byte; 32]);
			let payment_id = PaymentId(payment_hash.0);
			let payment_secret = PaymentSecret([hash_byte; 32]);
			let amount_msat = 100_000;
			let payment = PaymentDetails::new(
				payment_id,
				PaymentKind::Bolt11 {
					hash: payment_hash,
					preimage: None,
					secret: Some(payment_secret),
					counterparty_skimmed_fee_msat: None,
				},
				None,
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			);
			let mut onion_fields = RecipientOnionFields::secret_only(payment_secret, amount_msat);
			onion_fields.payment_metadata = payment_metadata;
			let event = LdkEvent::PaymentClaimable {
				receiver_node_id: None,
				payment_hash,
				onion_fields: Some(onion_fields),
				amount_msat,
				counterparty_skimmed_fee_msat,
				purpose: PaymentPurpose::Bolt11InvoicePayment {
					payment_preimage: None,
					payment_secret,
				},
				receiving_channel_ids: Vec::new(),
				claim_deadline: None,
				payment_id: Some(payment_id),
			};

			let (status, queued_event) = node.runtime.block_on(async {
				node.payment_store.insert(payment).await.unwrap();
				event_handler.handle_event(event).await.unwrap();
				let status = node.payment_store.get(&payment_id).await.unwrap().unwrap().status;
				let queued_event = node.event_queue.next_event();
				if queued_event.is_some() {
					node.event_queue.event_handled().await.unwrap();
				}
				(status, queued_event)
			});

			let recorded =
				event_handler.receive_failures.lock().expect("lock").get(&payment_hash).copied();
			assert_eq!(recorded, refusal, "The refusal's reason must be recorded for its event");
			if refusal.is_some() {
				assert_eq!(
					status,
					PaymentStatus::Failed,
					"A withheld fee of {counterparty_skimmed_fee_msat} msat must fail the payment"
				);
				assert_eq!(
					queued_event, None,
					"A refused payment must not be offered for claiming"
				);
			} else {
				assert_eq!(
					status,
					PaymentStatus::Pending,
					"A withheld fee of {counterparty_skimmed_fee_msat} msat must be accepted"
				);
				assert!(
					matches!(queued_event, Some(Event::PaymentClaimable { .. })),
					"An accepted payment must be offered for claiming, got {queued_event:?}"
				);
			}
		}
	}

	#[tokio::test]
	async fn event_queue_persistence() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let event_queue = Arc::new(EventQueue::new(Arc::clone(&store), Arc::clone(&logger)));
		assert_eq!(event_queue.next_event(), None);

		let expected_event = Event::ChannelReady {
			channel_id: ChannelId([23u8; 32]),
			user_channel_id: UserChannelId(2323),
			counterparty_node_id: None,
			funding_txo: None,
		};
		event_queue.add_event(expected_event.clone()).await.unwrap();

		// Check we get the expected event and that it is returned until we mark it handled.
		for _ in 0..5 {
			assert_eq!(event_queue.next_event_async().await, expected_event);
			assert_eq!(event_queue.next_event(), Some(expected_event.clone()));
		}

		// Check we can read back what we persisted.
		let persisted_bytes = KVStore::read(
			&*store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		let deser_event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(deser_event_queue.next_event_async().await, expected_event);

		event_queue.event_handled().await.unwrap();
		assert_eq!(event_queue.next_event(), None);
	}

	#[derive(Clone, Debug, PartialEq, Eq)]
	enum LegacyEvent {
		ChannelClosed {
			channel_id: ChannelId,
			user_channel_id: UserChannelId,
			counterparty_node_id: Option<PublicKey>,
			reason: Option<ClosureReason>,
		},
		PaymentForwarded {
			prev_htlcs: Vec<HTLCLocator>,
			next_htlcs: Vec<HTLCLocator>,
			total_fee_earned_msat: Option<u64>,
			skimmed_fee_msat: Option<u64>,
			claim_from_onchain_tx: bool,
			outbound_amount_forwarded_msat: Option<u64>,
		},
		SpliceNegotiationFailed {
			channel_id: ChannelId,
			user_channel_id: UserChannelId,
			counterparty_node_id: PublicKey,
		},
	}

	impl_writeable_tlv_based_enum!(LegacyEvent,
		(5, ChannelClosed) => {
			(0, channel_id, required),
			(1, counterparty_node_id, option),
			(2, user_channel_id, required),
			(3, reason, upgradable_option),
		},
		(7, PaymentForwarded) => {
			(8, total_fee_earned_msat, option),
			(10, skimmed_fee_msat, option),
			(12, claim_from_onchain_tx, required),
			(14, outbound_amount_forwarded_msat, option),
			(15, prev_htlcs, (default_value_vec, Vec::new())),
			(17, next_htlcs, (default_value_vec, Vec::new())),
		},
		(9, SpliceNegotiationFailed) => {
			(1, channel_id, required),
			(3, counterparty_node_id, required),
			(5, user_channel_id, required),
		},
	);

	fn encode_legacy_event_queue(event: LegacyEvent) -> Vec<u8> {
		let mut queue = VecDeque::new();
		queue.push_back(event);

		let mut bytes = Vec::new();
		(queue.len() as u16).write(&mut bytes).unwrap();
		for event in queue.iter() {
			event.write(&mut bytes).unwrap();
		}
		bytes
	}

	#[test]
	fn event_queue_reads_legacy_channel_closed_with_counterparty() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let counterparty_node_id = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		)
		.unwrap();
		let channel_id = ChannelId([42u8; 32]);
		let user_channel_id = UserChannelId(4242);
		let legacy_event = LegacyEvent::ChannelClosed {
			channel_id,
			user_channel_id,
			counterparty_node_id: Some(counterparty_node_id),
			reason: None,
		};
		let persisted_bytes = encode_legacy_event_queue(legacy_event);

		let event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(
			event_queue.next_event(),
			Some(Event::ChannelClosed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				reason: None,
				last_local_balance_msat: None,
				channel_funding_txo: None,
			})
		);
	}

	#[test]
	fn event_queue_rejects_legacy_channel_closed_without_counterparty() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let legacy_event = LegacyEvent::ChannelClosed {
			channel_id: ChannelId([42u8; 32]),
			user_channel_id: UserChannelId(4242),
			counterparty_node_id: None,
			reason: None,
		};
		let persisted_bytes = encode_legacy_event_queue(legacy_event);

		let res = EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger));
		assert!(res.is_err());
	}

	#[test]
	fn event_queue_reads_legacy_splice_negotiation_failed() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let counterparty_node_id = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		)
		.unwrap();
		let channel_id = ChannelId([42u8; 32]);
		let user_channel_id = UserChannelId(4242);
		let legacy_event = LegacyEvent::SpliceNegotiationFailed {
			channel_id,
			user_channel_id,
			counterparty_node_id,
		};
		let persisted_bytes = encode_legacy_event_queue(legacy_event);

		let event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(
			event_queue.next_event(),
			Some(Event::SpliceNegotiationFailed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				reason: None,
				parameters: None,
				user_splice_id: None,
			})
		);
	}

	#[tokio::test]
	async fn splice_negotiated_round_trips_user_splice_id() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let event_queue = Arc::new(EventQueue::new(Arc::clone(&store), Arc::clone(&logger)));

		let expected_event = Event::SpliceNegotiated {
			channel_id: ChannelId([42u8; 32]),
			user_channel_id: UserChannelId(4242),
			counterparty_node_id: PublicKey::from_str(
				"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			)
			.unwrap(),
			new_funding_txo: OutPoint {
				txid: Txid::from_str(
					"0101010101010101010101010101010101010101010101010101010101010101",
				)
				.unwrap(),
				vout: 1,
			},
			user_splice_id: Some(UserSpliceId(7)),
		};
		event_queue.add_event(expected_event.clone()).await.unwrap();

		let persisted_bytes = KVStore::read(
			&*store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		let deser_event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(deser_event_queue.next_event(), Some(expected_event));
	}

	#[tokio::test]
	async fn splice_negotiation_failed_round_trips_reason_and_parameters() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let event_queue = Arc::new(EventQueue::new(Arc::clone(&store), Arc::clone(&logger)));

		let expected_event = Event::SpliceNegotiationFailed {
			channel_id: ChannelId([42u8; 32]),
			user_channel_id: UserChannelId(4242),
			counterparty_node_id: PublicKey::from_str(
				"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			)
			.unwrap(),
			reason: Some(SpliceFailureReason::CounterpartyAborted {
				msg: UntrustedString("no thanks".to_string()),
			}),
			parameters: Some(SpliceParameters::Out {
				outputs: vec![SpliceOutput {
					amount_sats: 10_000,
					script_pubkey: ScriptBuf::new(),
				}],
			}),
			user_splice_id: Some(UserSpliceId(7)),
		};
		event_queue.add_event(expected_event.clone()).await.unwrap();

		let persisted_bytes = KVStore::read(
			&*store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		let deser_event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(deser_event_queue.next_event(), Some(expected_event));
	}

	#[tokio::test]
	async fn splice_discarded_round_trips_all_reasons_and_optional_fields() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let event_queue = EventQueue::new(Arc::clone(&store), Arc::clone(&logger));
		let channel_id = ChannelId([9u8; 32]);
		let txid = bitcoin::hashes::Hash::from_byte_array([0x42; 32]);
		let events = [
			Event::SpliceDiscarded {
				channel_id,
				txid: Some(txid),
				reason: SpliceDiscardReason::Abandoned,
				user_splice_id: Some(UserSpliceId(1)),
			},
			Event::SpliceDiscarded {
				channel_id,
				txid: Some(txid),
				reason: SpliceDiscardReason::ChannelClosed,
				user_splice_id: None,
			},
			Event::SpliceDiscarded {
				channel_id,
				txid: None,
				reason: SpliceDiscardReason::Conflicted,
				user_splice_id: Some(UserSpliceId(2)),
			},
			Event::SpliceDiscarded {
				channel_id,
				txid: Some(txid),
				reason: SpliceDiscardReason::Superseded,
				user_splice_id: Some(UserSpliceId(3)),
			},
		];
		for event in &events {
			event_queue.add_event(event.clone()).await.unwrap();
		}

		let persisted_bytes = KVStore::read(
			&*store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		let deser_event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		for expected in events {
			assert_eq!(deser_event_queue.next_event(), Some(expected));
			deser_event_queue.event_handled().await.unwrap();
		}
		assert_eq!(deser_event_queue.next_event(), None);
	}

	#[test]
	fn legacy_reader_ignores_splice_failure_reason_and_parameters() {
		let counterparty_node_id = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		)
		.unwrap();
		let channel_id = ChannelId([42u8; 32]);
		let user_channel_id = UserChannelId(4242);
		let event = Event::SpliceNegotiationFailed {
			channel_id,
			user_channel_id,
			counterparty_node_id,
			reason: Some(SpliceFailureReason::PeerDisconnected),
			parameters: Some(SpliceParameters::In { amount_sats: 10_000 }),
			user_splice_id: Some(UserSpliceId(7)),
		};

		// The new fields use odd TLVs, so a reader without them — LDK Node v0.7 — must
		// still read the event.
		let mut bytes = Vec::new();
		1u16.write(&mut bytes).unwrap();
		event.write(&mut bytes).unwrap();

		let mut reader = &bytes[..];
		let num_events: u16 = Readable::read(&mut reader).unwrap();
		assert_eq!(num_events, 1);
		let legacy_event: LegacyEvent = Readable::read(&mut reader).unwrap();
		assert_eq!(
			legacy_event,
			LegacyEvent::SpliceNegotiationFailed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
			}
		);
	}

	#[test]
	fn event_queue_defaults_legacy_missing_forwarded_amount() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let prev_htlcs = vec![HTLCLocator {
			channel_id: ChannelId([1; 32]),
			amount_msat: None,
			user_channel_id: None,
			node_id: None,
		}];
		let next_htlcs = vec![HTLCLocator {
			channel_id: ChannelId([2; 32]),
			amount_msat: None,
			user_channel_id: None,
			node_id: None,
		}];
		let legacy_event = LegacyEvent::PaymentForwarded {
			prev_htlcs: prev_htlcs.clone(),
			next_htlcs: next_htlcs.clone(),
			total_fee_earned_msat: None,
			skimmed_fee_msat: None,
			claim_from_onchain_tx: true,
			outbound_amount_forwarded_msat: None,
		};
		let expected_event = LegacyEvent::PaymentForwarded {
			prev_htlcs,
			next_htlcs,
			total_fee_earned_msat: None,
			skimmed_fee_msat: None,
			claim_from_onchain_tx: true,
			outbound_amount_forwarded_msat: Some(0),
		};
		let persisted_bytes = encode_legacy_event_queue(legacy_event);

		let event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(
			event_queue.next_event().unwrap().encode(),
			expected_event.encode(),
			"legacy forwarded amount should normalize to zero"
		);
	}

	#[test]
	fn event_queue_reads_legacy_multi_htlc_forward() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let prev_htlcs = vec![htlc_locator(1), htlc_locator(2)];
		let next_htlcs = vec![htlc_locator(3)];
		let legacy_event = LegacyEvent::PaymentForwarded {
			prev_htlcs: prev_htlcs.clone(),
			next_htlcs: next_htlcs.clone(),
			total_fee_earned_msat: Some(200),
			skimmed_fee_msat: None,
			claim_from_onchain_tx: false,
			outbound_amount_forwarded_msat: Some(800),
		};
		let persisted_bytes = encode_legacy_event_queue(legacy_event);

		let event_queue =
			EventQueue::read(&mut &persisted_bytes[..], (Arc::clone(&store), logger)).unwrap();
		assert_eq!(
			event_queue.next_event(),
			Some(Event::PaymentForwarded {
				prev_htlcs,
				next_htlcs,
				total_fee_earned_msat: Some(200),
				skimmed_fee_msat: None,
				claim_from_onchain_tx: false,
				outbound_amount_forwarded_msat: 800,
			})
		);
	}

	#[test]
	fn payment_forwarded_event_roundtrips() {
		let event = Event::PaymentForwarded {
			prev_htlcs: vec![htlc_locator(1)],
			next_htlcs: vec![htlc_locator(2)],
			total_fee_earned_msat: Some(200),
			skimmed_fee_msat: None,
			claim_from_onchain_tx: false,
			outbound_amount_forwarded_msat: 800,
		};

		assert_eq!(Event::read(&mut &event.encode()[..]).unwrap(), event);
	}

	/// A `KVStore` wrapper used by the failure-path tests. It delegates to an
	/// `InMemoryStore` for the actual storage, but can be configured to fail the next
	/// `N` writes with an `io::Error`. This lets us deterministically exercise the
	/// "persist fails" branches of `add_event` / `event_handled` without touching real
	/// IO.
	struct FaultingStore {
		/// Wrapped store, held behind an `Arc` so we can move a clone into the boxed future
		/// that is only constructed after the fail decision is made.
		inner: Arc<InMemoryStore>,
		/// Number of writes that should still fail before the next success.
		fail_writes: Arc<Mutex<usize>>,
		/// Every successfully-applied write payload, captured in application order.
		applied_writes: Arc<Mutex<Vec<Vec<u8>>>>,
		/// When set, the next write signals `started` and applies only after `release`.
		gate: Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
	}

	impl FaultingStore {
		fn new() -> Self {
			Self {
				inner: Arc::new(InMemoryStore::new()),
				fail_writes: Arc::new(Mutex::new(0)),
				applied_writes: Arc::new(Mutex::new(Vec::new())),
				gate: Arc::new(Mutex::new(None)),
			}
		}

		/// Hold the next write pending: returns (started, release).
		fn gate_next_write(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
			let started = Arc::new(tokio::sync::Notify::new());
			let release = Arc::new(tokio::sync::Notify::new());
			*self.gate.lock().unwrap() = Some((Arc::clone(&started), Arc::clone(&release)));
			(started, release)
		}

		/// Cause the next `n` writes to fail before succeeding.
		fn fail_next_writes(&self, n: usize) {
			*self.fail_writes.lock().unwrap() = n;
		}
	}

	impl KVStore for FaultingStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
			let fut = KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key);
			async move { fut.await }
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
			// Delegate to `write_async` so the eager-vs-lazy `write` application behavior of the
			// inner store does not mask our fault injection. `write_async` applies the inner write
			// only after the (synchronous) fail decision, which is exactly how the built-in stores
			// allocate their write version at the top of `write()` before any async work.
			crate::types::DynStoreTrait::write_async(
				self,
				primary_namespace,
				secondary_namespace,
				key,
				buf,
			)
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
			let fut =
				KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy);
			async move { fut.await }
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
			let fut = KVStore::list(&*self.inner, primary_namespace, secondary_namespace);
			async move { fut.await }
		}
	}

	impl PaginatedKVStore for FaultingStore {
		fn list_paginated(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
		{
			let fut = PaginatedKVStore::list_paginated(
				&*self.inner,
				primary_namespace,
				secondary_namespace,
				page_token,
			);
			async move { fut.await }
		}
	}

	impl MigratableKVStore for FaultingStore {
		fn list_all_keys(
			&self,
		) -> impl Future<Output = Result<Vec<(String, String, String)>, lightning::io::Error>>
		       + 'static
		       + Send {
			let fut = MigratableKVStore::list_all_keys(&*self.inner);
			async move { fut.await }
		}
	}

	// Allow `FaultingStore` to be used directly as an `Arc<DynStore>` (the type the
	// `EventQueue` is constructed with) by bridging it to the object-safe `DynStoreTrait`.
	impl crate::types::DynStoreTrait for FaultingStore {
		fn read_async(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, lightning::io::Error>> + Send + 'static>>
		{
			Box::pin(KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key))
		}

		fn write_async(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> Pin<Box<dyn Future<Output = Result<(), lightning::io::Error>> + Send + 'static>> {
			// Decide synchronously whether this write should fail, mirroring how the built-in
			// stores allocate their write version at the top of `write()` before any async work.
			let should_fail = {
				let mut pending = self.fail_writes.lock().unwrap();
				if *pending > 0 {
					*pending -= 1;
					true
				} else {
					false
				}
			};
			let applied_writes = Arc::clone(&self.applied_writes);
			let gate = self.gate.lock().unwrap().take();
			// Owned copies so the boxed future is `'static`. Crucially, we defer the inner
			// `write` call until *inside* the async block, after the fail decision: `InMemoryStore`
			// applies its effect synchronously at `write()` call time, so an eager call would
			// apply the bytes even on a fault-injected failure. Deferring keeps the failure
			// honest — a failing write never touches the inner store.
			let inner = Arc::clone(&self.inner);
			let primary_namespace = primary_namespace.to_string();
			let secondary_namespace = secondary_namespace.to_string();
			let key = key.to_string();
			Box::pin(async move {
				if should_fail {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::Other,
						"injected write failure",
					));
				}
				if let Some((started, release)) = gate {
					started.notify_one();
					release.notified().await;
				}
				let res = KVStore::write(
					&*inner,
					&primary_namespace,
					&secondary_namespace,
					&key,
					buf.clone(),
				)
				.await;
				if res.is_ok() {
					applied_writes.lock().unwrap().push(buf);
				}
				res
			})
		}

		fn remove_async(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> Pin<Box<dyn Future<Output = Result<(), lightning::io::Error>> + Send + 'static>> {
			Box::pin(KVStore::remove(
				&*self.inner,
				primary_namespace,
				secondary_namespace,
				key,
				lazy,
			))
		}

		fn list_async(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> Pin<Box<dyn Future<Output = Result<Vec<String>, lightning::io::Error>> + Send + 'static>>
		{
			Box::pin(KVStore::list(&*self.inner, primary_namespace, secondary_namespace))
		}

		fn list_paginated_async(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> Pin<
			Box<
				dyn Future<Output = Result<PaginatedListResponse, lightning::io::Error>>
					+ Send
					+ 'static,
			>,
		> {
			Box::pin(PaginatedKVStore::list_paginated(
				&*self.inner,
				primary_namespace,
				secondary_namespace,
				page_token,
			))
		}
	}

	fn decode_event_queue(bytes: &[u8]) -> VecDeque<Event> {
		use lightning::util::ser::Readable;
		EventQueueDeserWrapper::read(&mut &bytes[..]).unwrap().0
	}

	async fn persisted_event_queue(store: &FaultingStore) -> VecDeque<Event> {
		let bytes = lightning::util::persist::KVStore::read(
			store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		decode_event_queue(&bytes)
	}

	/// Regression for failure mode 1: a failed enqueue must not leave the event in
	/// memory, so the LDK `ReplayEvent` retry enqueues exactly one copy.
	#[tokio::test]
	async fn event_queue_failed_enqueue_no_duplicate_on_replay() {
		let store = Arc::new(FaultingStore::new());
		let logger = Arc::new(TestLogger::new());
		let event_queue =
			Arc::new(EventQueue::new(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)));

		let event = Event::ChannelReady {
			channel_id: ChannelId([23u8; 32]),
			user_channel_id: UserChannelId(2323),
			counterparty_node_id: None,
			funding_txo: None,
		};

		// First write fails: add_event must return Err and keep the queue empty in memory.
		store.fail_next_writes(1);
		assert!(event_queue.add_event(event.clone()).await.is_err());
		assert_eq!(event_queue.next_event(), None, "event must not be in memory on failed enqueue");

		// Simulating the LDK ReplayEvent path: a retry enqueue that now succeeds.
		event_queue.add_event(event.clone()).await.unwrap();

		// Exactly one copy persisted and in memory.
		let persisted = persisted_event_queue(&store).await;
		assert_eq!(persisted.len(), 1, "no duplicate persisted after replay");
		assert_eq!(event_queue.next_event(), Some(event.clone()));
		assert_eq!(event_queue.next_event_async().await, event);
	}

	/// Regression for failure mode 2: a failed ack must keep the front event in memory
	/// (not silently drop it / skip to the next event).
	#[tokio::test]
	async fn event_queue_failed_ack_keeps_front_event() {
		let store = Arc::new(FaultingStore::new());
		let logger = Arc::new(TestLogger::new());
		let event_queue =
			Arc::new(EventQueue::new(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)));

		let a = Event::ChannelReady {
			channel_id: ChannelId([1u8; 32]),
			user_channel_id: UserChannelId(1),
			counterparty_node_id: None,
			funding_txo: None,
		};
		let b = Event::ChannelReady {
			channel_id: ChannelId([2u8; 32]),
			user_channel_id: UserChannelId(2),
			counterparty_node_id: None,
			funding_txo: None,
		};

		event_queue.add_event(a.clone()).await.unwrap();
		event_queue.add_event(b.clone()).await.unwrap();
		assert_eq!(event_queue.next_event(), Some(a.clone()));

		// First ack write fails: front event must remain A in memory and persisted.
		store.fail_next_writes(1);
		assert!(event_queue.event_handled().await.is_err());
		assert_eq!(
			event_queue.next_event(),
			Some(a.clone()),
			"front event must survive failed ack"
		);
		let persisted = persisted_event_queue(&store).await;
		assert_eq!(persisted.len(), 2);
		assert_eq!(persisted.front(), Some(&a));

		// Retry ack succeeds: now the front is B and persisted is [B].
		event_queue.event_handled().await.unwrap();
		assert_eq!(event_queue.next_event(), Some(b.clone()));
		let persisted = persisted_event_queue(&store).await;
		assert_eq!(persisted.len(), 1);
		assert_eq!(persisted.front(), Some(&b));
	}

	/// Stress the `operation_lock`'s mutual exclusion under concurrent load: 200 tasks race
	/// to add-then-ack an event, and because every enqueue/ack is fully serialized behind
	/// the lock (snapshot compute -> persist -> in-memory commit), no update is lost and the
	/// persisted snapshot always ends up equal to the in-memory queue. This exercises the
	/// lock itself under contention (no panics, no gaps, no duplicates); the failure-mode-3/4
	/// ordering property is closed structurally by this same serialization.
	#[tokio::test]
	async fn event_queue_concurrent_enqueue_and_ack_ordered() {
		let store = Arc::new(FaultingStore::new());
		let logger = Arc::new(TestLogger::new());
		let event_queue =
			Arc::new(EventQueue::new(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)));

		const N: u16 = 200;
		let mut tasks = Vec::new();
		for i in 0..N {
			let eq = Arc::clone(&event_queue);
			tasks.push(tokio::spawn(async move {
				let event = Event::ChannelReady {
					channel_id: ChannelId([(i & 0xff) as u8; 32]),
					user_channel_id: UserChannelId(i as u128),
					counterparty_node_id: None,
					funding_txo: None,
				};
				eq.add_event(event).await.unwrap();
				// Immediately ack the just-added event. Because the operation is serialized
				// end-to-end, the in-memory queue and the persisted snapshot stay consistent.
				let _ = eq.next_event();
				eq.event_handled().await.unwrap();
			}));
		}
		for t in tasks {
			t.await.unwrap();
		}

		// The queue should be empty and the persisted snapshot should too (every enqueue was
		// acked exactly once). No event was duplicated or skipped.
		assert_eq!(event_queue.next_event(), None);
		let persisted = persisted_event_queue(&store).await;
		assert_eq!(persisted.len(), 0, "persisted snapshot must match in-memory queue");

		// Applied writes must form a consistent sequence: each persisted snapshot's length
		// tracks the net enqueue/ack count, so the final applied write is the empty queue.
		let applied = store.applied_writes.lock().unwrap();
		let last = applied.last().expect("at least one write applied");
		assert_eq!(decode_event_queue(last).len(), 0);
	}

	/// Regression for failure mode 4 (restart resurrection): when the in-memory and
	/// persisted states diverge only via transient write failures, reading the persisted
	/// bytes back must restore exactly the last successfully committed state — no
	/// resurrected already-acked events and no missing newer events.
	#[tokio::test]
	async fn event_queue_restart_resurrection() {
		let store = Arc::new(FaultingStore::new());
		let logger = Arc::new(TestLogger::new());
		let event_queue =
			Arc::new(EventQueue::new(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)));

		let a = Event::ChannelReady {
			channel_id: ChannelId([1u8; 32]),
			user_channel_id: UserChannelId(1),
			counterparty_node_id: None,
			funding_txo: None,
		};
		let b = Event::ChannelReady {
			channel_id: ChannelId([2u8; 32]),
			user_channel_id: UserChannelId(2),
			counterparty_node_id: None,
			funding_txo: None,
		};

		event_queue.add_event(a.clone()).await.unwrap();
		event_queue.add_event(b.clone()).await.unwrap();

		// Ack `a`, but force that ack's write to fail: in-memory + persisted both keep [a, b].
		store.fail_next_writes(1);
		assert!(event_queue.event_handled().await.is_err());

		// Now read back from the persisted bytes (simulating a restart).
		let persisted_bytes = lightning::util::persist::KVStore::read(
			&*store,
			EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
			EVENT_QUEUE_PERSISTENCE_KEY,
		)
		.await
		.unwrap();
		let restored = EventQueue::read(
			&mut &persisted_bytes[..],
			(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)),
		)
		.unwrap();

		// The persisted state never dropped `a`, so it is correctly restored as the front.
		assert_eq!(restored.next_event(), Some(a.clone()));
		assert_eq!(restored.next_event_async().await, a);
	}

	/// An older snapshot's write completing after a newer one's must not win: enqueue `b`
	/// with its write held pending, ack `a` meanwhile, then let `b`'s write land.
	#[tokio::test]
	async fn event_queue_stale_write_does_not_overwrite_newer() {
		let store = Arc::new(FaultingStore::new());
		let logger = Arc::new(TestLogger::new());
		let event_queue =
			Arc::new(EventQueue::new(Arc::clone(&store) as Arc<DynStore>, Arc::clone(&logger)));
		let a = Event::ChannelReady {
			channel_id: ChannelId([1u8; 32]),
			user_channel_id: UserChannelId(1),
			counterparty_node_id: None,
			funding_txo: None,
		};
		let b = Event::ChannelReady {
			channel_id: ChannelId([2u8; 32]),
			user_channel_id: UserChannelId(2),
			counterparty_node_id: None,
			funding_txo: None,
		};
		event_queue.add_event(a.clone()).await.unwrap();

		let (started, release) = store.gate_next_write();
		let eq = Arc::clone(&event_queue);
		let add_b = tokio::spawn(async move { eq.add_event(b).await });
		started.notified().await;

		let eq = Arc::clone(&event_queue);
		let ack_a = tokio::spawn(async move { eq.event_handled().await });
		for _ in 0..10 {
			tokio::task::yield_now().await;
		}
		release.notify_one();
		add_b.await.unwrap().unwrap();
		ack_a.await.unwrap().unwrap();

		let persisted = persisted_event_queue(&store).await;
		assert_eq!(persisted.len(), 1, "persisted {:?}", persisted);
		assert_eq!(event_queue.next_event(), persisted.front().cloned());
	}

	#[tokio::test]
	async fn event_queue_concurrency() {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		let logger = Arc::new(TestLogger::new());
		let event_queue = Arc::new(EventQueue::new(Arc::clone(&store), Arc::clone(&logger)));
		assert_eq!(event_queue.next_event(), None);

		let expected_event = Event::ChannelReady {
			channel_id: ChannelId([23u8; 32]),
			user_channel_id: UserChannelId(2323),
			counterparty_node_id: None,
			funding_txo: None,
		};

		// Check `next_event_async` won't return if the queue is empty and always rather timeout.
		tokio::select! {
			_ = tokio::time::sleep(Duration::from_secs(1)) => {
				// Timeout
			}
			_ = event_queue.next_event_async() => {
				panic!();
			}
		}

		assert_eq!(event_queue.next_event(), None);
		// Check we get the expected number of events when polling/enqueuing concurrently.
		let enqueued_events = AtomicU16::new(0);
		let received_events = AtomicU16::new(0);
		let mut delayed_enqueue = false;

		for _ in 0..25 {
			event_queue.add_event(expected_event.clone()).await.unwrap();
			enqueued_events.fetch_add(1, Ordering::SeqCst);
		}

		loop {
			tokio::select! {
				_ = tokio::time::sleep(Duration::from_millis(10)), if !delayed_enqueue => {
					event_queue.add_event(expected_event.clone()).await.unwrap();
					enqueued_events.fetch_add(1, Ordering::SeqCst);
					delayed_enqueue = true;
				}
				e = event_queue.next_event_async() => {
					assert_eq!(e, expected_event);
					event_queue.event_handled().await.unwrap();
					received_events.fetch_add(1, Ordering::SeqCst);

					event_queue.add_event(expected_event.clone()).await.unwrap();
					enqueued_events.fetch_add(1, Ordering::SeqCst);
				}
				e = event_queue.next_event_async() => {
					assert_eq!(e, expected_event);
					event_queue.event_handled().await.unwrap();
					received_events.fetch_add(1, Ordering::SeqCst);
				}
			}

			if delayed_enqueue
				&& received_events.load(Ordering::SeqCst) == enqueued_events.load(Ordering::SeqCst)
			{
				break;
			}
		}
		assert_eq!(event_queue.next_event(), None);
	}

	/// A `StaticOutput` pays a script of this wallet's own, so the sweeper is told to leave it
	/// alone and it is recorded as the channel's payment straight to the wallet rather than as
	/// spendable: the transaction that spends it next is an ordinary wallet transaction, not a
	/// sweep. The outputs the sweeper does take are the ones recorded as spendable.
	#[test]
	fn static_outputs_are_not_recorded_as_spendable() {
		use bitcoin::hashes::Hash;
		use lightning::sign::StaticPaymentOutputDescriptor;

		let outpoint =
			|byte: u8| LdkOutPoint { txid: Txid::from_byte_array([byte; 32]), index: byte as u16 };
		let output = bitcoin::TxOut {
			value: Amount::from_sat(1_000),
			script_pubkey: bitcoin::ScriptBuf::new(),
		};
		let outputs = vec![
			SpendableOutputDescriptor::StaticOutput {
				outpoint: outpoint(1),
				output: output.clone(),
				channel_keys_id: Some([1u8; 32]),
			},
			SpendableOutputDescriptor::StaticPaymentOutput(StaticPaymentOutputDescriptor {
				outpoint: outpoint(2),
				output,
				channel_keys_id: [2u8; 32],
				channel_value_satoshis: 100_000,
				channel_transaction_parameters: None,
			}),
		];

		assert_eq!(sweepable_outpoints(&outputs), vec![(outpoint(2).txid, 2)]);
		assert_eq!(direct_outpoints(&outputs), vec![(outpoint(1).txid, 1)]);
	}

	fn test_event_queue(len: usize) -> VecDeque<Event> {
		(0..len)
			.map(|i| Event::ChannelReady {
				channel_id: ChannelId([23u8; 32]),
				user_channel_id: UserChannelId(i as u128),
				counterparty_node_id: None,
				funding_txo: None,
			})
			.collect()
	}

	#[test]
	fn event_queue_round_trips_around_u16_max() {
		for len in [65_534, 65_535, 65_536, 65_540] {
			let queue = test_event_queue(len);
			let bytes = EventQueueSerWrapper(&queue).encode();
			let read_queue: EventQueueDeserWrapper = Readable::read(&mut &bytes[..]).unwrap();
			assert_eq!(read_queue.0.len(), len);
			assert_eq!(read_queue.0, queue);
		}
	}

	#[test]
	fn event_queue_keeps_legacy_encoding_below_u16_max() {
		let queue = test_event_queue(3);

		// Before `CollectionLength`, the count was written as a plain `u16`.
		let mut legacy_bytes = Vec::new();
		(queue.len() as u16).write(&mut legacy_bytes).unwrap();
		for event in queue.iter() {
			event.write(&mut legacy_bytes).unwrap();
		}

		assert_eq!(EventQueueSerWrapper(&queue).encode(), legacy_bytes);
		let read_queue: EventQueueDeserWrapper = Readable::read(&mut &legacy_bytes[..]).unwrap();
		assert_eq!(read_queue.0, queue);
	}

	/// A KV call a test fails or pauses, by primary namespace.
	#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
	pub(crate) enum KvCall {
		Remove,
		Write,
	}

	/// Where an injected failure lands relative to the call's commit.
	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
	pub(crate) enum Fault {
		AfterCommit,
		BeforeCommit,
	}

	type Gates = Arc<Mutex<HashMap<(String, KvCall), crate::fail_stop::Gate>>>;

	#[derive(Clone)]
	pub(crate) struct SharedBarrierTestStore {
		pub(crate) inner: Arc<InMemoryStore>,
		faults: Arc<Mutex<HashMap<(String, KvCall), Fault>>>,
		gates: Gates,
		fail_index_writes: Arc<std::sync::atomic::AtomicBool>,
		fail_index_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		pub(crate) fail_event_writes: Arc<std::sync::atomic::AtomicBool>,
		pub(crate) fail_event_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		fail_payment_writes: Arc<std::sync::atomic::AtomicBool>,
		fail_payment_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		pub(crate) event_write_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
		index_write_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
		payment_write_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
		payment_write_error: Arc<Mutex<lightning::io::ErrorKind>>,
		fail_tombstone_writes: Arc<std::sync::atomic::AtomicBool>,
		fail_tombstone_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		fail_tombstone_reads: Arc<std::sync::atomic::AtomicBool>,
		read_errors: Arc<Mutex<HashMap<(String, String), lightning::io::ErrorKind>>>,
		fail_payment_removes: Arc<std::sync::atomic::AtomicBool>,
		fail_payment_removes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		tombstone_write_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
		payment_remove_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
		/// Every `(primary namespace, key)` read, in order.
		pub(crate) reads: Arc<Mutex<Vec<(String, String)>>>,
		/// Every `(primary namespace, key)` removed, in order.
		pub(crate) removes: Arc<Mutex<Vec<(String, String)>>>,
	}

	impl SharedBarrierTestStore {
		pub(crate) fn new() -> Self {
			Self {
				inner: Arc::new(InMemoryStore::new()),
				faults: Arc::new(Mutex::new(HashMap::new())),
				gates: Arc::new(Mutex::new(HashMap::new())),
				fail_index_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_index_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_event_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_event_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_payment_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_payment_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(
					false,
				)),
				event_write_barrier: Arc::new(Mutex::new(None)),
				index_write_barrier: Arc::new(Mutex::new(None)),
				payment_write_barrier: Arc::new(Mutex::new(None)),
				payment_write_error: Arc::new(Mutex::new(lightning::io::ErrorKind::Other)),
				fail_tombstone_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_tombstone_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(
					false,
				)),
				fail_tombstone_reads: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				read_errors: Arc::new(Mutex::new(HashMap::new())),
				fail_payment_removes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_payment_removes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(
					false,
				)),
				tombstone_write_barrier: Arc::new(Mutex::new(None)),
				payment_remove_barrier: Arc::new(Mutex::new(None)),
				reads: Arc::new(Mutex::new(Vec::new())),
				removes: Arc::new(Mutex::new(Vec::new())),
			}
		}

		/// What the inner store holds under the key, past every fault. Only `NotFound` is absence.
		pub(crate) async fn read_present(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> Option<Vec<u8>> {
			match self.inner.read(primary_namespace, secondary_namespace, key).await {
				Ok(bytes) => Some(bytes),
				Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => None,
				Err(e) => {
					panic!("reading {}/{}/{}: {}", primary_namespace, secondary_namespace, key, e)
				},
			}
		}

		/// Fails every `call` in `namespace` at `fault` until reset.
		pub(crate) fn fail(&self, namespace: &str, call: KvCall, fault: Fault) {
			self.faults.lock().unwrap().insert((namespace.to_string(), call), fault);
		}

		/// Pauses the next `call` in `namespace` until the returned release is notified; the
		/// first is notified on arrival.
		pub(crate) fn gate(&self, namespace: &str, call: KvCall) -> crate::fail_stop::Gate {
			let gate = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
			self.gates.lock().unwrap().insert((namespace.to_string(), call), gate.clone());
			gate
		}

		fn injected(
			&self, namespace: &str, call: KvCall,
		) -> (Option<Fault>, Option<crate::fail_stop::Gate>) {
			let key = (namespace.to_string(), call);
			let fault = self.faults.lock().unwrap().get(&key).copied();
			let gate = self.gates.lock().unwrap().remove(&key);
			(fault, gate)
		}

		/// Fails every `read` of `(namespace, key)` with `kind` until reset.
		pub(crate) fn fail_read(&self, namespace: &str, key: &str, kind: lightning::io::ErrorKind) {
			self.read_errors.lock().unwrap().insert((namespace.to_string(), key.to_string()), kind);
		}

		pub(crate) fn reset_faults(&self) {
			self.faults.lock().unwrap().clear();
			self.read_errors.lock().unwrap().clear();
			self.fail_index_writes.store(false, Ordering::SeqCst);
			self.fail_index_writes_after_commit.store(false, Ordering::SeqCst);
			self.fail_event_writes.store(false, Ordering::SeqCst);
			self.fail_event_writes_after_commit.store(false, Ordering::SeqCst);
			self.fail_payment_writes.store(false, Ordering::SeqCst);
			self.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);
			self.fail_tombstone_writes.store(false, Ordering::SeqCst);
			self.fail_tombstone_writes_after_commit.store(false, Ordering::SeqCst);
			self.fail_tombstone_reads.store(false, Ordering::SeqCst);
			self.fail_payment_removes.store(false, Ordering::SeqCst);
			self.fail_payment_removes_after_commit.store(false, Ordering::SeqCst);
		}
	}

	impl KVStore for SharedBarrierTestStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + Send + 'static {
			self.reads.lock().unwrap().push((primary_namespace.to_string(), key.to_string()));
			let fail = primary_namespace
				== crate::payment::tombstone::OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE
				&& self.fail_tombstone_reads.load(Ordering::SeqCst);
			let read_error = self
				.read_errors
				.lock()
				.unwrap()
				.get(&(primary_namespace.to_string(), key.to_string()))
				.copied();
			let read = self.inner.read(primary_namespace, secondary_namespace, key);
			async move {
				if let Some(kind) = read_error {
					return Err(lightning::io::Error::new(kind, "injected read failure"));
				}
				if fail {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::Other,
						"injected read failure",
					));
				}
				read.await
			}
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + Send + 'static {
			let is_index =
				primary_namespace == crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE;
			let is_events = primary_namespace == EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE
				&& secondary_namespace == EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE
				&& key == EVENT_QUEUE_PERSISTENCE_KEY;
			let is_payments =
				primary_namespace == crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE;
			let is_tombstones = primary_namespace
				== crate::payment::tombstone::OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE;

			let fail_before = (is_index && self.fail_index_writes.load(Ordering::SeqCst))
				|| (is_events && self.fail_event_writes.load(Ordering::SeqCst))
				|| (is_payments && self.fail_payment_writes.load(Ordering::SeqCst))
				|| (is_tombstones && self.fail_tombstone_writes.load(Ordering::SeqCst));
			let fail_after = (is_index
				&& self.fail_index_writes_after_commit.load(Ordering::SeqCst))
				|| (is_events && self.fail_event_writes_after_commit.load(Ordering::SeqCst))
				|| (is_payments && self.fail_payment_writes_after_commit.load(Ordering::SeqCst))
				|| (is_tombstones
					&& self.fail_tombstone_writes_after_commit.load(Ordering::SeqCst));
			let (fault, gate) = self.injected(primary_namespace, KvCall::Write);
			let fail_before = fail_before || fault == Some(Fault::BeforeCommit);
			let fail_after = fail_after || fault == Some(Fault::AfterCommit);
			let barrier = if gate.is_some() {
				gate
			} else if is_tombstones {
				self.tombstone_write_barrier.lock().expect("lock").take()
			} else if is_events {
				self.event_write_barrier.lock().expect("lock").take()
			} else if is_index {
				self.index_write_barrier.lock().expect("lock").take()
			} else if is_payments {
				self.payment_write_barrier.lock().expect("lock").take()
			} else {
				None
			};
			let error_kind = if is_payments {
				*self.payment_write_error.lock().expect("lock")
			} else {
				lightning::io::ErrorKind::Other
			};
			let inner = Arc::clone(&self.inner);
			let primary = primary_namespace.to_string();
			let secondary = secondary_namespace.to_string();
			let key = key.to_string();
			async move {
				if let Some((entered, release)) = barrier {
					entered.notify_one();
					release.notified().await;
				}
				if fail_before {
					return Err(lightning::io::Error::new(error_kind, "injected write failure"));
				}
				inner.write(&primary, &secondary, &key, buf).await?;
				if fail_after {
					return Err(lightning::io::Error::new(
						error_kind,
						"injected ambiguous post-commit write failure",
					));
				}
				Ok(())
			}
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + Send + 'static {
			self.removes.lock().unwrap().push((primary_namespace.to_string(), key.to_string()));
			let is_payments =
				primary_namespace == crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE;
			let fail_before = is_payments && self.fail_payment_removes.load(Ordering::SeqCst);
			let fail_after =
				is_payments && self.fail_payment_removes_after_commit.load(Ordering::SeqCst);
			let (fault, gate) = self.injected(primary_namespace, KvCall::Remove);
			let fail_before = fail_before || fault == Some(Fault::BeforeCommit);
			let fail_after = fail_after || fault == Some(Fault::AfterCommit);
			let barrier = if gate.is_some() {
				gate
			} else if is_payments {
				self.payment_remove_barrier.lock().expect("lock").take()
			} else {
				None
			};
			let inner = Arc::clone(&self.inner);
			let primary = primary_namespace.to_string();
			let secondary = secondary_namespace.to_string();
			let key = key.to_string();
			async move {
				if let Some((entered, release)) = barrier {
					entered.notify_one();
					release.notified().await;
				}
				if fail_before {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::Other,
						"injected remove failure",
					));
				}
				inner.remove(&primary, &secondary, &key, lazy).await?;
				if fail_after {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::Other,
						"injected ambiguous post-commit remove failure",
					));
				}
				Ok(())
			}
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + Send + 'static {
			self.inner.list(primary_namespace, secondary_namespace)
		}
	}

	impl lightning::util::persist::PaginatedKVStore for SharedBarrierTestStore {
		fn list_paginated(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<lightning::util::persist::PageToken>,
		) -> impl Future<
			Output = Result<lightning::util::persist::PaginatedListResponse, lightning::io::Error>,
		> + Send
		       + 'static {
			self.inner.list_paginated(primary_namespace, secondary_namespace, page_token)
		}
	}

	fn node_and_event_handler_with_store(
		store: SharedBarrierTestStore,
	) -> (crate::Node, EventHandler<Arc<Logger>>) {
		node_and_event_handler_with_hooks(store, None, None)
	}

	fn node_and_event_handler_with_hooks(
		store: SharedBarrierTestStore,
		fail_stop_handler: Option<Box<dyn Fn(&crate::FailStop) + Send + Sync>>,
		log_writer: Option<Arc<dyn crate::logger::LogWriter>>,
	) -> (crate::Node, EventHandler<Arc<Logger>>) {
		let mut config = Config::default();
		config.network = bitcoin::Network::Regtest;
		let mut builder = crate::Builder::from_config(config);
		match log_writer {
			Some(log_writer) => {
				builder.set_custom_logger(log_writer);
			},
			None => {
				builder.set_log_facade_logger();
			},
		}
		#[cfg(not(feature = "uniffi"))]
		if let Some(handler) = fail_stop_handler {
			builder.set_fail_stop_handler(handler);
		}
		#[cfg(feature = "uniffi")]
		assert!(fail_stop_handler.is_none(), "ArcedNodeBuilder takes no fail-stop handler");
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let node = builder.build_with_store(entropy, store).unwrap();
		let event_handler = event_handler_for(&node);
		(node, event_handler)
	}

	/// An event handler over `node`'s own stores, as the node's background processor uses.
	pub(crate) fn event_handler_for(node: &crate::Node) -> EventHandler<Arc<Logger>> {
		EventHandler::new(
			Arc::clone(&node.event_queue),
			Arc::clone(&node.wallet),
			Arc::clone(&node.close_bump_executor),
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.connection_manager),
			Arc::clone(&node.output_sweeper),
			Arc::clone(&node.splice_watch),
			Arc::clone(&node.network_graph),
			Arc::clone(&node.liquidity_source),
			Arc::clone(&node.payment_store),
			Arc::clone(&node.tombstones),
			Arc::clone(&node.reservations),
			Arc::clone(&node.inbound_payment_hash_index),
			Arc::clone(&node.forwarding_store),
			Arc::clone(&node.peer_store),
			Arc::clone(&node.keys_manager),
			None,
			Arc::clone(&node.onion_messenger),
			node.om_mailbox.clone(),
			node.prober.clone(),
			Arc::clone(&node.runtime),
			Arc::clone(&node.logger),
			Arc::clone(&node.config),
			Arc::clone(&node.pending_funding_fee_rates),
			Arc::clone(&node.fail_stop),
			node.background_processor_stop_sender.subscribe(),
		)
	}

	fn bolt11_claimable_event(
		payment_id: PaymentId, payment_hash: PaymentHash, preimage: Option<PaymentPreimage>,
		payment_secret: PaymentSecret, amount_msat: u64,
		onion_fields: Option<RecipientOnionFields>, counterparty_skimmed_fee_msat: u64,
	) -> LdkEvent {
		LdkEvent::PaymentClaimable {
			receiver_node_id: None,
			payment_hash,
			onion_fields,
			amount_msat,
			counterparty_skimmed_fee_msat,
			purpose: PaymentPurpose::Bolt11InvoicePayment {
				payment_preimage: preimage,
				payment_secret,
			},
			receiving_channel_ids: Vec::new(),
			claim_deadline: None,
			payment_id: Some(payment_id),
		}
	}

	fn bolt11_claimed_event(
		payment_id: PaymentId, payment_hash: PaymentHash, preimage: Option<PaymentPreimage>,
		payment_secret: PaymentSecret, amount_msat: u64,
	) -> LdkEvent {
		LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash,
			amount_msat,
			purpose: PaymentPurpose::Bolt11InvoicePayment {
				payment_preimage: preimage,
				payment_secret,
			},
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(amount_msat),
			onion_fields: None,
			payment_id: Some(payment_id),
		}
	}

	#[test]
	fn attempt_a_timeout_then_attempt_b_retry_never_reports_stale_outcome_or_resolves_b_with_a() {
		use crate::payment::InboundPaymentLookup;
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0x11; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0x22; 32]);
		let id_a = PaymentId([0xaa; 32]);
		let id_b = PaymentId([0xbb; 32]);
		let id_c = PaymentId([0xcc; 32]);
		let amount_msat = 100_000;

		let ev_a = bolt11_claimable_event(id_a, hash, Some(preimage), secret, amount_msat, None, 0);
		node.channel_manager.push_pending_event(ev_a.clone());
		node.runtime.block_on(event_handler.handle_event(ev_a)).unwrap();
		assert_eq!(
			node.inbound_payment_by_hash(&hash).unwrap(),
			InboundPaymentLookup::ClaimInProgress { payment_id: Some(id_a) }
		);

		let _ = node.channel_manager.get_and_clear_pending_events();
		assert_eq!(node.inbound_payment_by_hash(&hash).unwrap(), InboundPaymentLookup::None);
		assert_eq!(node.payment(&id_a).unwrap().unwrap().status, PaymentStatus::Pending);

		node.runtime.block_on(async {
			KVStore::write(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
				id_a.0.to_vec(),
			)
			.await
			.unwrap();
		});

		let ev_b_claimable =
			bolt11_claimable_event(id_b, hash, Some(preimage), secret, amount_msat, None, 0);
		let ev_b_claimed = bolt11_claimed_event(id_b, hash, Some(preimage), secret, amount_msat);
		node.channel_manager.push_pending_event(ev_b_claimed.clone());
		node.runtime.block_on(event_handler.handle_event(ev_b_claimable)).unwrap();
		assert_eq!(
			node.inbound_payment_by_hash(&hash).unwrap(),
			InboundPaymentLookup::ClaimInProgress { payment_id: Some(id_b) }
		);

		node.runtime.block_on(event_handler.handle_event(ev_b_claimed)).unwrap();
		let _ = node.channel_manager.get_and_clear_pending_events();
		assert_eq!(node.payment(&id_a).unwrap().unwrap().status, PaymentStatus::Pending);
		match node.inbound_payment_by_hash(&hash).unwrap() {
			InboundPaymentLookup::Claimed { details } => {
				assert_eq!(details.id, id_b);
				assert_eq!(details.status, PaymentStatus::Succeeded);
			},
			other => panic!("expected Claimed for attempt B, got {:?}", other),
		}

		let ev_c = bolt11_claimable_event(id_c, hash, Some(preimage), secret, amount_msat, None, 0);
		node.channel_manager.push_pending_event(ev_c.clone());
		node.runtime.block_on(event_handler.handle_event(ev_c)).unwrap();
		match node.inbound_payment_by_hash(&hash).unwrap() {
			InboundPaymentLookup::Claimed { details } => assert_eq!(details.id, id_b),
			other => panic!("expected Claimed for attempt B, got {:?}", other),
		}
	}

	#[test]
	fn crash_between_barrier_write_and_channel_manager_progress_reports_claim_in_progress_until_reconciled(
	) {
		use crate::payment::InboundPaymentLookup;
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning::util::persist::{
			CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
		};

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage_live = PaymentPreimage([0x31; 32]);
		let hash_live = PaymentHash(Sha256::hash(&preimage_live.0).to_byte_array());
		let secret_live = PaymentSecret([0x32; 32]);
		let id_live = PaymentId([0x33; 32]);

		let preimage_dead = PaymentPreimage([0x41; 32]);
		let hash_dead = PaymentHash(Sha256::hash(&preimage_dead.0).to_byte_array());
		let secret_dead = PaymentSecret([0x42; 32]);
		let id_dead = PaymentId([0x43; 32]);
		let amount_msat = 75_000;

		let ev_live = bolt11_claimable_event(
			id_live,
			hash_live,
			Some(preimage_live),
			secret_live,
			amount_msat,
			None,
			0,
		);
		node.channel_manager.push_pending_event(ev_live.clone());
		node.runtime.block_on(async {
			KVStore::write(
				&store,
				CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
				CHANNEL_MANAGER_PERSISTENCE_KEY,
				node.channel_manager.encode(),
			)
			.await
			.unwrap();
		});

		node.runtime.block_on(event_handler.handle_event(ev_live)).unwrap();
		let ev_dead = bolt11_claimable_event(
			id_dead,
			hash_dead,
			Some(preimage_dead),
			secret_dead,
			amount_msat,
			None,
			0,
		);
		node.runtime.block_on(event_handler.handle_event(ev_dead)).unwrap();

		drop(event_handler);
		drop(node);

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store.clone());

		assert_eq!(
			restarted.inbound_payment_by_hash(&hash_live).unwrap(),
			InboundPaymentLookup::ClaimInProgress { payment_id: Some(id_live) }
		);

		let ev_live_claimed =
			bolt11_claimed_event(id_live, hash_live, Some(preimage_live), secret_live, amount_msat);
		restarted.runtime.block_on(restarted_handler.handle_event(ev_live_claimed)).unwrap();
		let _ = restarted.channel_manager.get_and_clear_pending_events();
		match restarted.inbound_payment_by_hash(&hash_live).unwrap() {
			InboundPaymentLookup::Claimed { details } => assert_eq!(details.id, id_live),
			other => panic!("expected Claimed after restart reconciliation, got {:?}", other),
		}

		assert_eq!(
			restarted.inbound_payment_by_hash(&hash_dead).unwrap(),
			InboundPaymentLookup::None
		);
		let err = restarted
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash_dead.0),
			))
			.unwrap_err();
		assert_eq!(err.kind(), lightning::io::ErrorKind::NotFound);
	}

	#[tokio::test]
	async fn the_first_lookup_wins_without_waiting_for_the_second() {
		use std::future::{pending, ready};

		type Found = Result<Option<u8>, &'static str>;
		let some = |value| ready(Found::Ok(Some(value)));
		let alone = tokio::time::timeout(Duration::from_secs(10), first_found(some(1), pending()));
		assert_eq!(alone.await.expect("the first answer is enough"), Ok(Some(1)));
		assert_eq!(first_found(some(1), ready(Err("second"))).await, Ok(Some(1)));
		assert_eq!(first_found(ready(Ok(None)), some(2)).await, Ok(Some(2)));
		assert_eq!(first_found(ready(Ok(None)), ready(Found::Ok(None))).await, Ok(None));
		assert_eq!(first_found(ready(Err("first")), some(2)).await, Err("first"));
		assert_eq!(first_found(ready(Found::Ok(None)), ready(Err("second"))).await, Err("second"));
	}

	#[tokio::test]
	async fn a_second_lookup_that_fails_early_does_not_hide_the_first() {
		let second_failed = tokio::sync::Notify::new();
		let first = async {
			second_failed.notified().await;
			Ok(Some(1))
		};
		let second = async {
			second_failed.notify_one();
			Err("second")
		};
		assert_eq!(first_found(first, second).await, Ok(Some(1)));
	}

	#[tokio::test]
	async fn the_second_lookup_runs_while_the_first_waits() {
		// Each side finishes only once the other has started, so one after the other would hang.
		let (first_started, second_started) =
			(tokio::sync::Notify::new(), tokio::sync::Notify::new());
		let first = async {
			first_started.notify_one();
			second_started.notified().await;
			Ok::<_, ()>(None)
		};
		let second = async {
			second_started.notify_one();
			first_started.notified().await;
			Ok(Some(2))
		};
		let found = tokio::time::timeout(Duration::from_secs(10), first_found(first, second));
		assert_eq!(found.await.expect("the lookups run together"), Ok(Some(2)));
	}

	#[test]
	fn a_first_seen_claimable_payment_reads_each_possible_id_once() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());
		let payment_reads = |event: LdkEvent| {
			let before = store.reads.lock().unwrap().len();
			node.runtime.block_on(event_handler.handle_event(event)).unwrap();
			store.reads.lock().unwrap()[before..]
				.iter()
				.filter(|(namespace, _)| {
					namespace == crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE
				})
				.map(|(_, key)| key.clone())
				.collect::<Vec<_>>()
		};
		let claimable = |seed: u8, payment_id: Option<PaymentId>| {
			let preimage = PaymentPreimage([seed; 32]);
			let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
			let secret = PaymentSecret([seed; 32]);
			let mut event = bolt11_claimable_event(
				PaymentId([0; 32]),
				hash,
				Some(preimage),
				secret,
				1_000,
				None,
				0,
			);
			if let LdkEvent::PaymentClaimable { payment_id: id, .. } = &mut event {
				*id = payment_id;
			}
			(hash, event)
		};

		let id = PaymentId([0x71; 32]);
		let (hash, event) = claimable(0x61, Some(id));
		assert_eq!(
			payment_reads(event),
			vec![hex_utils::to_string(&id.0), hex_utils::to_string(&hash.0)]
		);
		assert_eq!(node.payment(&id).unwrap().unwrap().status, PaymentStatus::Pending);

		// Without an id of LDK's, the record's key is one a send can use, so the insert reads it
		// again.
		let (hash, event) = claimable(0x62, None);
		assert_eq!(payment_reads(event), vec![hex_utils::to_string(&hash.0); 2]);
		let recorded = node.payment(&PaymentId(hash.0)).unwrap().unwrap();
		assert_eq!(recorded.status, PaymentStatus::Pending);
	}

	#[test]
	fn rejected_payment_writes_no_inbound_hash_barrier() {
		use crate::payment::InboundPaymentLookup;
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning::ln::outbound_payment::RecipientCustomTlvs;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());
		let amount_msat = 100_000;

		let assert_no_barrier = |hash: &PaymentHash| {
			let err = node
				.runtime
				.block_on(KVStore::read(
					&store,
					crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
					&hex_utils::to_string(&hash.0),
				))
				.unwrap_err();
			assert_eq!(err.kind(), lightning::io::ErrorKind::NotFound);
			assert_eq!(node.inbound_payment_by_hash(hash).unwrap(), InboundPaymentLookup::None);
		};

		let preimage_tlv = PaymentPreimage([0x51; 32]);
		let hash_tlv = PaymentHash(Sha256::hash(&preimage_tlv.0).to_byte_array());
		let onion_even = RecipientOnionFields::secret_only(PaymentSecret([0x51; 32]), amount_msat)
			.with_custom_tlvs(RecipientCustomTlvs::new(vec![(65_536, vec![1])]).unwrap());
		let ev_tlv = bolt11_claimable_event(
			PaymentId([0x51; 32]),
			hash_tlv,
			Some(preimage_tlv),
			PaymentSecret([0x51; 32]),
			amount_msat,
			Some(onion_even),
			0,
		);
		node.runtime.block_on(event_handler.handle_event(ev_tlv)).unwrap();
		assert_no_barrier(&hash_tlv);

		let preimage_out = PaymentPreimage([0x52; 32]);
		let hash_out = PaymentHash(Sha256::hash(&preimage_out.0).to_byte_array());
		let id_out = PaymentId([0x52; 32]);
		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				id_out,
				PaymentKind::Bolt11 {
					hash: hash_out,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Outbound,
				PaymentStatus::Pending,
			)))
			.unwrap();
		let ev_out = bolt11_claimable_event(
			id_out,
			hash_out,
			Some(preimage_out),
			PaymentSecret([0x52; 32]),
			amount_msat,
			None,
			0,
		);
		node.runtime.block_on(event_handler.handle_event(ev_out)).unwrap();
		assert_no_barrier(&hash_out);

		let preimage_fee = PaymentPreimage([0x53; 32]);
		let hash_fee = PaymentHash(Sha256::hash(&preimage_fee.0).to_byte_array());
		let ev_fee = bolt11_claimable_event(
			PaymentId([0x53; 32]),
			hash_fee,
			Some(preimage_fee),
			PaymentSecret([0x53; 32]),
			amount_msat,
			None,
			500,
		);
		node.runtime.block_on(event_handler.handle_event(ev_fee)).unwrap();
		assert_no_barrier(&hash_fee);

		let hash_unknown = PaymentHash([0x54; 32]);
		let ev_unknown = bolt11_claimable_event(
			PaymentId([0x54; 32]),
			hash_unknown,
			None,
			PaymentSecret([0x54; 32]),
			amount_msat,
			None,
			0,
		);
		node.runtime.block_on(event_handler.handle_event(ev_unknown)).unwrap();
		assert_no_barrier(&hash_unknown);
	}

	#[test]
	fn barrier_write_failure_replays_event_without_calling_claim_funds() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0x61; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0x62; 32]);
		let payment_id = PaymentId([0x63; 32]);
		let amount_msat = 90_000;

		let ev =
			bolt11_claimable_event(payment_id, hash, Some(preimage), secret, amount_msat, None, 0);

		let _ = node.channel_manager.get_and_clear_needs_persistence();
		store.fail_index_writes.store(true, Ordering::SeqCst);
		let res = node.runtime.block_on(event_handler.handle_event(ev.clone()));
		assert!(res.is_err());
		// rust-lightning's `claim_payment_internal` unconditionally sets `needs_persist_flag`.
		assert!(!node.channel_manager.get_and_clear_needs_persistence());
		let err = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
			))
			.unwrap_err();
		assert_eq!(err.kind(), lightning::io::ErrorKind::NotFound);

		store.fail_index_writes.store(false, Ordering::SeqCst);
		node.runtime.block_on(event_handler.handle_event(ev)).unwrap();
		assert!(node.channel_manager.get_and_clear_needs_persistence());

		let stored = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
			))
			.unwrap();
		assert_eq!(stored, payment_id.0.to_vec());
	}

	#[test]
	fn payment_claimed_ensures_hash_index_before_marking_succeeded() {
		use crate::payment::InboundPaymentLookup;
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0x71; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0x72; 32]);
		let payment_id = PaymentId([0x73; 32]);
		let amount_msat = 80_000;

		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);

		store.fail_index_writes.store(true, Ordering::SeqCst);
		assert!(node.runtime.block_on(event_handler.handle_event(ev.clone())).is_err());
		assert_eq!(node.payment(&payment_id).unwrap(), None);
		let err = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
			))
			.unwrap_err();
		assert_eq!(err.kind(), lightning::io::ErrorKind::NotFound);

		store.fail_index_writes.store(false, Ordering::SeqCst);
		node.runtime.block_on(event_handler.handle_event(ev)).unwrap();
		match node.inbound_payment_by_hash(&hash).unwrap() {
			InboundPaymentLookup::Claimed { details } => {
				assert_eq!(details.id, payment_id);
				assert_eq!(details.status, PaymentStatus::Succeeded);
			},
			other => panic!("expected Claimed after PaymentClaimed, got {:?}", other),
		}
	}

	#[test]
	fn manual_claim_for_id_writes_barrier_before_claim_funds() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, _) = node_and_event_handler_with_store(store.clone());
		*node.is_running.write().expect("lock") = true;

		let preimage = PaymentPreimage([0x81; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let payment_id = PaymentId([0x82; 32]);

		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				payment_id,
				PaymentKind::Bolt11 {
					hash,
					preimage: None,
					secret: Some(PaymentSecret([0x83; 32])),
					counterparty_skimmed_fee_msat: None,
				},
				Some(50_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let _ = node.channel_manager.get_and_clear_needs_persistence();
		store.fail_index_writes.store(true, Ordering::SeqCst);
		assert_eq!(
			node.bolt11_payment().claim_for_id(payment_id, preimage),
			Err(Error::PersistenceFailed)
		);
		assert!(!node.channel_manager.get_and_clear_needs_persistence());
		let err = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
			))
			.unwrap_err();
		assert_eq!(err.kind(), lightning::io::ErrorKind::NotFound);

		store.fail_index_writes.store(false, Ordering::SeqCst);
		node.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
		assert!(node.channel_manager.get_and_clear_needs_persistence());

		let stored = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				crate::io::INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&hash.0),
			))
			.unwrap();
		assert_eq!(stored, payment_id.0.to_vec());
	}

	#[test]
	fn discard_funding_contribution_before_splice_negotiation_failed_preserves_failure_reason() {
		use bitcoin::hashes::Hash as _;
		use bitcoin::transaction::Version;
		use bitcoin::{OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
		use lightning::chain::chaininterface::{ChannelFunding, FundingPurpose};

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store);
		let channel_id = ChannelId([0x41; 32]);
		let counterparty_node_id = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		)
		.unwrap();
		let wallet_script = node.onchain_payment().new_address().unwrap().script_pubkey();

		let record_round = |byte: u8, splice_id: u128| {
			let splice_out =
				TxOut { value: Amount::from_sat(500_000), script_pubkey: ScriptBuf::new() };
			let contribution = crate::wallet::test_utils::test_funding_contribution_with_outputs(
				300,
				253,
				std::slice::from_ref(&splice_out),
			)
			.with_user_splice_id(splice_id);
			let tx = Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([byte; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(50_000), script_pubkey: wallet_script.clone() },
					splice_out,
				],
			};
			let txid = tx.compute_txid();
			let candidates = vec![FundingCandidate {
				txid,
				channels: vec![ChannelFunding {
					counterparty_node_id,
					channel_id,
					purpose: FundingPurpose::Splice,
					contribution: Some(contribution),
				}],
			}];
			node.runtime.block_on(node.wallet.record_signed_funding(&tx, &candidates)).unwrap();
			(tx, txid)
		};

		// LDK queues DiscardFunding(Contribution) before SpliceNegotiationFailed on abort.
		let (_tx_aborted, _txid_aborted) = record_round(0x11, 42);
		node.runtime.block_on(async {
			event_handler
				.resolve_open_channel_discard_funding(
					channel_id,
					&[],
					&FundingInfo::Contribution { inputs: Vec::new(), outputs: Vec::new() },
				)
				.await
				.unwrap();
			let failure = LdkEvent::SpliceNegotiationFailed {
				channel_id,
				user_channel_id: 7,
				counterparty_node_id,
				contribution: None,
				reason: LdkNegotiationFailureReason::CounterpartyAborted {
					msg: UntrustedString("tx_abort".to_string()),
				},
			};
			// Handled once LDK offers it again.
			assert!(event_handler.handle_event(failure.clone()).await.is_err());
			event_handler.handle_event(failure).await.unwrap();
		});
		assert_eq!(
			node.next_event(),
			Some(Event::SpliceNegotiationFailed {
				channel_id,
				user_channel_id: UserChannelId(7),
				counterparty_node_id,
				reason: Some(SpliceFailureReason::CounterpartyAborted {
					msg: UntrustedString("tx_abort".to_string()),
				}),
				parameters: None,
				user_splice_id: None,
			})
		);
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);

		// FundingInfo::OutPoint and FundingInfo::Tx still emit SpliceDiscarded(Abandoned).
		let (_tx_outpoint, txid_outpoint) = record_round(0x22, 43);
		node.runtime.block_on(async {
			event_handler
				.resolve_open_channel_discard_funding(
					channel_id,
					&[],
					&FundingInfo::OutPoint {
						outpoint: LdkOutPoint { txid: txid_outpoint, index: 0 },
					},
				)
				.await
				.unwrap();
		});
		assert_eq!(
			node.next_event(),
			Some(Event::SpliceDiscarded {
				channel_id,
				txid: Some(txid_outpoint),
				reason: SpliceDiscardReason::Abandoned,
				user_splice_id: Some(UserSpliceId(43)),
			})
		);
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);

		let (tx_full, txid_full) = record_round(0x33, 44);
		node.runtime.block_on(async {
			event_handler
				.resolve_open_channel_discard_funding(
					channel_id,
					&[],
					&FundingInfo::Tx { transaction: tx_full },
				)
				.await
				.unwrap();
		});
		assert_eq!(
			node.next_event(),
			Some(Event::SpliceDiscarded {
				channel_id,
				txid: Some(txid_full),
				reason: SpliceDiscardReason::Abandoned,
				user_splice_id: Some(UserSpliceId(44)),
			})
		);
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);
	}

	/// A failure that could not be handled was saved all the same, so it waits for no other write.
	#[test]
	fn a_splice_failure_is_held_back_once_however_often_its_handling_fails() {
		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());
		let failure = LdkEvent::SpliceNegotiationFailed {
			channel_id: ChannelId([1; 32]),
			user_channel_id: 7,
			counterparty_node_id: node.node_id(),
			contribution: None,
			reason: LdkNegotiationFailureReason::ChannelClosing,
		};
		let handle = || node.runtime.block_on(event_handler.handle_event(failure.clone()));
		store.fail_event_writes.store(true, Ordering::SeqCst);
		assert!(handle().is_err(), "held back");
		assert!(handle().is_err(), "the event queue cannot be written");
		store.reset_faults();
		assert_eq!(node.next_event(), None);
		handle().expect("held back again");
		assert!(matches!(node.next_event(), Some(Event::SpliceNegotiationFailed { .. })));
		node.event_handled().unwrap();
		assert!(handle().is_err(), "the next one waits for its own write");
	}

	/// LDK writes its channel manager between two offers of an event.
	#[test]
	fn each_splice_failure_is_handled_when_ldk_offers_it_again() {
		let (node, event_handler) =
			node_and_event_handler_with_store(SharedBarrierTestStore::new());
		let failure = |byte: u8| LdkEvent::SpliceNegotiationFailed {
			channel_id: ChannelId([byte; 32]),
			user_channel_id: 7,
			counterparty_node_id: node.node_id(),
			contribution: None,
			reason: LdkNegotiationFailureReason::ChannelClosing,
		};
		// Each is offered from the head of LDK's queue until it is handled, also after one that looks
		// the same.
		for byte in [1, 1, 2, 1] {
			for expected in [None, Some(ChannelId([byte; 32]))] {
				let handled = node.runtime.block_on(event_handler.handle_event(failure(byte)));
				assert_eq!(handled.is_ok(), expected.is_some());
				let reported = node.next_event().map(|event| match event {
					Event::SpliceNegotiationFailed { channel_id, .. } => channel_id,
					event => panic!("{event:?}"),
				});
				assert_eq!(reported, expected);
				if reported.is_some() {
					node.event_handled().unwrap();
				}
			}
		}
	}

	#[test]
	fn onchain_wallet_synced_event_round_trips_txs_and_decodes_legacy_without_txs() {
		use bitcoin::hashes::Hash as _;
		use lightning::util::ser::{Readable, Writeable};

		let deposit_txid = Txid::from_byte_array([0x11; 32]);
		let close_txid = Txid::from_byte_array([0x22; 32]);
		let counterparty = PublicKey::from_slice(&[2u8; 33]).unwrap();
		let channel_id = ChannelId::from_bytes([0xaa; 32]);
		let event = Event::OnchainWalletSynced {
			txids: vec![deposit_txid, close_txid],
			tip_height: 42,
			txs: vec![
				OnchainSyncedTx {
					txid: deposit_txid,
					direction: PaymentDirection::Inbound,
					tx_type: None,
					payment_id: Some(PaymentId(deposit_txid.to_byte_array())),
				},
				OnchainSyncedTx {
					txid: close_txid,
					direction: PaymentDirection::Inbound,
					tx_type: Some(TransactionType::CooperativeClose {
						counterparty_node_id: counterparty,
						channel_id,
					}),
					payment_id: None,
				},
			],
		};
		let encoded = event.encode();
		let decoded = Event::read(&mut &encoded[..]).unwrap();
		assert_eq!(decoded, event);

		// Legacy encoding of variant 253 with only TLV 0 (`txids`) and TLV 2 (`tip_height`).
		let mut legacy = Vec::new();
		(|| -> Result<(), lightning::io::Error> {
			253u8.write(&mut legacy)?;
			lightning::write_tlv_fields!(&mut legacy, {
				(0, vec![deposit_txid], required_vec),
				(2, 42u32, required),
			});
			Ok(())
		})()
		.unwrap();
		let decoded_legacy = Event::read(&mut &legacy[..]).unwrap();
		assert_eq!(
			decoded_legacy,
			Event::OnchainWalletSynced {
				txids: vec![deposit_txid],
				tip_height: 42,
				txs: Vec::new(),
			}
		);

		let mut cursor = &encoded[1..];
		let mut legacy_txids: Vec<Txid> = Vec::new();
		let mut legacy_tip: u32 = 0;
		(|| -> Result<(), lightning::ln::msgs::DecodeError> {
			lightning::read_tlv_fields!(&mut cursor, {
				(0, legacy_txids, required_vec),
				(2, legacy_tip, required),
			});
			Ok(())
		})()
		.unwrap();
		assert_eq!(legacy_txids, vec![deposit_txid, close_txid]);
		assert_eq!(legacy_tip, 42);
	}

	#[test]
	fn channel_closed_round_trips_fork_tlvs_and_decodes_legacy_as_none() {
		use bitcoin::hashes::Hash as _;
		use lightning::util::ser::{Readable, Writeable};

		let channel_id = ChannelId([0x12; 32]);
		let user_channel_id = UserChannelId(99);
		let counterparty_node_id = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
		)
		.unwrap();
		let funding_txo = OutPoint::new(Txid::from_byte_array([0x34; 32]), 1);

		for (last_local_balance_msat, channel_funding_txo) in
			[(Some(123_456_000), Some(funding_txo)), (None, None)]
		{
			let event = Event::ChannelClosed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				reason: Some(ClosureReason::CounterpartyInitiatedCooperativeClosure),
				last_local_balance_msat,
				channel_funding_txo,
			};
			let encoded = event.encode();
			let decoded = Event::read(&mut &encoded[..]).unwrap();
			assert_eq!(decoded, event);
		}

		// Legacy variant 5 encoding with TLVs 0, 1, 2, 3 only.
		let mut legacy = Vec::new();
		(|| -> Result<(), lightning::io::Error> {
			5u8.write(&mut legacy)?;
			lightning::write_tlv_fields!(&mut legacy, {
				(0, channel_id, required),
				(1, counterparty_node_id, required),
				(2, user_channel_id, required),
				(3, Some(ClosureReason::CounterpartyForceClosed {
					peer_msg: UntrustedString("bye".to_string()),
				}), upgradable_option),
			});
			Ok(())
		})()
		.unwrap();
		let decoded_legacy = Event::read(&mut &legacy[..]).unwrap();
		assert_eq!(
			decoded_legacy,
			Event::ChannelClosed {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				reason: Some(ClosureReason::CounterpartyForceClosed {
					peer_msg: UntrustedString("bye".to_string()),
				}),
				last_local_balance_msat: None,
				channel_funding_txo: None,
			}
		);
	}

	#[test]
	fn payment_received_round_trips_claim_id_and_decodes_legacy_as_none() {
		let event = |claim_id| Event::PaymentReceived {
			payment_id: PaymentId([0x01; 32]),
			payment_hash: PaymentHash([0x02; 32]),
			amount_msat: 1_000,
			custom_records: Vec::new(),
			claim_id,
		};
		for claim_id in [Some(PaymentId([0x03; 32])), None] {
			let encoded = event(claim_id).encode();
			assert_eq!(Event::read(&mut &encoded[..]).unwrap(), event(claim_id));
		}
	}

	#[test]
	fn onchain_synced_tx_round_trips_payment_id_and_decodes_legacy_as_none() {
		use bitcoin::hashes::Hash as _;
		use lightning::util::ser::{Readable, Writeable};

		let txid = Txid::from_byte_array([0x55; 32]);
		let payment_id = PaymentId([0x77; 32]);
		for pid in [Some(payment_id), None] {
			let synced = OnchainSyncedTx {
				txid,
				direction: PaymentDirection::Inbound,
				tx_type: None,
				payment_id: pid,
			};
			let encoded = synced.encode();
			let decoded = OnchainSyncedTx::read(&mut &encoded[..]).unwrap();
			assert_eq!(decoded, synced);
		}

		// Legacy encoding with TLVs 0, 2, 4 only.
		let mut legacy = Vec::new();
		(|| -> Result<(), lightning::io::Error> {
			lightning::write_tlv_fields!(&mut legacy, {
				(0, txid, required),
				(2, PaymentDirection::Outbound, required),
				(4, None::<TransactionType>, option),
			});
			Ok(())
		})()
		.unwrap();
		let decoded_legacy = OnchainSyncedTx::read(&mut &legacy[..]).unwrap();
		assert_eq!(
			decoded_legacy,
			OnchainSyncedTx {
				txid,
				direction: PaymentDirection::Outbound,
				tx_type: None,
				payment_id: None,
			}
		);
	}

	#[test]
	fn payment_claimed_emits_once_and_skips_matching_replay() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use lightning::blinded_path::payment::{Bolt12OfferContext, Bolt12RefundContext};
		use lightning::offers::invoice_request::InvoiceRequestFields;
		use lightning::offers::offer::OfferId;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0x91; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0x92; 32]);
		let payment_id = PaymentId([0x93; 32]);
		let amount_msat = 75_000;

		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				payment_id,
				PaymentKind::Bolt11 {
					hash,
					preimage: Some(preimage),
					secret: Some(secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		node.runtime.block_on(event_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id,
				payment_hash: hash,
				amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(payment_id),
			}),
		);
		assert_eq!(node.payment(&payment_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
		node.event_handled().unwrap();

		node.runtime.block_on(event_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(node.next_event(), None);

		let secp = Secp256k1::new();
		let payer_signing_pubkey =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x11; 32]).unwrap());

		let b12_offer_preimage = PaymentPreimage([0x94; 32]);
		let b12_offer_hash = PaymentHash(Sha256::hash(&b12_offer_preimage.0).to_byte_array());
		let b12_offer_id = PaymentId([0x95; 32]);
		let b12_offer_ev = LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash: b12_offer_hash,
			amount_msat: 40_000,
			purpose: PaymentPurpose::Bolt12OfferPayment {
				payment_preimage: Some(b12_offer_preimage),
				payment_secret: PaymentSecret([0x96; 32]),
				payment_context: Bolt12OfferContext {
					offer_id: OfferId([0x97; 32]),
					invoice_request: InvoiceRequestFields {
						payer_signing_pubkey,
						quantity: None,
						payer_note_truncated: None,
						human_readable_name: None,
					},
					payment_metadata: None,
				},
			},
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(40_000),
			onion_fields: None,
			payment_id: Some(b12_offer_id),
		};
		node.runtime.block_on(event_handler.handle_event(b12_offer_ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: b12_offer_id,
				payment_hash: b12_offer_hash,
				amount_msat: 40_000,
				custom_records: Vec::new(),
				claim_id: Some(b12_offer_id),
			}),
		);
		node.event_handled().unwrap();
		node.runtime.block_on(event_handler.handle_event(b12_offer_ev.clone())).unwrap();
		assert_eq!(node.next_event(), None);

		let b12_refund_preimage = PaymentPreimage([0x98; 32]);
		let b12_refund_hash = PaymentHash(Sha256::hash(&b12_refund_preimage.0).to_byte_array());
		let b12_refund_id = PaymentId([0x99; 32]);
		let b12_refund_ev = LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash: b12_refund_hash,
			amount_msat: 45_000,
			purpose: PaymentPurpose::Bolt12RefundPayment {
				payment_preimage: Some(b12_refund_preimage),
				payment_secret: PaymentSecret([0x9a; 32]),
				payment_context: Bolt12RefundContext { payment_metadata: None },
			},
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(45_000),
			onion_fields: None,
			payment_id: Some(b12_refund_id),
		};
		node.runtime.block_on(event_handler.handle_event(b12_refund_ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: b12_refund_id,
				payment_hash: b12_refund_hash,
				amount_msat: 45_000,
				custom_records: Vec::new(),
				claim_id: Some(b12_refund_id),
			}),
		);
		node.event_handled().unwrap();
		node.runtime.block_on(event_handler.handle_event(b12_refund_ev.clone())).unwrap();
		assert_eq!(node.next_event(), None);

		let spont_preimage = PaymentPreimage([0x9b; 32]);
		let spont_hash = PaymentHash(Sha256::hash(&spont_preimage.0).to_byte_array());
		let spont_id = PaymentId([0x9c; 32]);
		let spont_ev = LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash: spont_hash,
			amount_msat: 50_000,
			purpose: PaymentPurpose::SpontaneousPayment(spont_preimage),
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(50_000),
			onion_fields: None,
			payment_id: Some(spont_id),
		};
		node.runtime.block_on(event_handler.handle_event(spont_ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: spont_id,
				payment_hash: spont_hash,
				amount_msat: 50_000,
				custom_records: Vec::new(),
				claim_id: Some(spont_id),
			}),
		);
		node.event_handled().unwrap();
		node.runtime.block_on(event_handler.handle_event(spont_ev.clone())).unwrap();
		assert_eq!(node.next_event(), None);

		// Keysend arriving on a legacy BOLT11 hash must not re-emit on restart.
		let keysend_preimage = PaymentPreimage([0x9d; 32]);
		let keysend_hash = PaymentHash(Sha256::hash(&keysend_preimage.0).to_byte_array());
		let legacy_b11_id = PaymentId(keysend_hash.0);
		let keysend_claim_id = PaymentId([0x9e; 32]);
		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				legacy_b11_id,
				PaymentKind::Bolt11 {
					hash: keysend_hash,
					preimage: Some(keysend_preimage),
					secret: Some(PaymentSecret([0x9f; 32])),
					counterparty_skimmed_fee_msat: None,
				},
				Some(30_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			)))
			.unwrap();
		let keysend_on_b11_ev = LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash: keysend_hash,
			amount_msat: 30_000,
			purpose: PaymentPurpose::SpontaneousPayment(keysend_preimage),
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(30_000),
			onion_fields: None,
			payment_id: Some(keysend_claim_id),
		};
		node.runtime.block_on(event_handler.handle_event(keysend_on_b11_ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: legacy_b11_id,
				payment_hash: keysend_hash,
				amount_msat: 30_000,
				custom_records: Vec::new(),
				claim_id: Some(keysend_claim_id),
			}),
		);
		node.event_handled().unwrap();

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store);
		for replay in [ev, b12_offer_ev, b12_refund_ev, spont_ev, keysend_on_b11_ev] {
			restarted.runtime.block_on(restarted_handler.handle_event(replay)).unwrap();
		}
		assert_eq!(restarted.next_event(), None);
	}

	#[test]
	fn payment_claimed_upgrade_and_downgrade_reupgrade_emit_once_then_skip() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, _) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0xa0; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xa1; 32]);
		let payment_id = PaymentId([0xa2; 32]);
		let amount_msat = 60_000;

		let old_succeeded = PaymentDetails::new(
			payment_id,
			PaymentKind::Bolt11 {
				hash,
				preimage: Some(preimage),
				secret: Some(secret),
				counterparty_skimmed_fee_msat: None,
			},
			Some(amount_msat),
			None,
			PaymentDirection::Inbound,
			PaymentStatus::Succeeded,
		);
		// Write old-format bytes (no emitted_claim_ids TLV), simulating an old-binary crash
		// between writing Succeeded and queuing PaymentReceived.
		node.runtime
			.block_on(KVStore::write(
				&store,
				crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&payment_id.0),
				old_succeeded.encode(),
			))
			.unwrap();

		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		let expected = Event::PaymentReceived {
			payment_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(payment_id),
		};

		let (upgraded, upgraded_handler) = node_and_event_handler_with_store(store.clone());
		upgraded.runtime.block_on(upgraded_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(upgraded.next_event(), Some(expected.clone()));
		upgraded.event_handled().unwrap();
		assert_eq!(
			upgraded
				.payment_store
				.get_stored(&payment_id)
				.await_sync(&upgraded.runtime)
				.emitted_claim_ids,
			vec![payment_id]
		);

		let (upgraded2, upgraded2_handler) = node_and_event_handler_with_store(store.clone());
		upgraded2.runtime.block_on(upgraded2_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(upgraded2.next_event(), None);

		// Simulate downgrade: old binary reads (ignoring odd TLV) and writes back (dropping TLV).
		let raw = node
			.runtime
			.block_on(KVStore::read(
				&store,
				crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&payment_id.0),
			))
			.unwrap();
		let old_decoded = PaymentDetails::read(&mut raw.as_slice()).unwrap();
		node.runtime
			.block_on(KVStore::write(
				&store,
				crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&payment_id.0),
				old_decoded.encode(),
			))
			.unwrap();

		let (reupgraded, reupgraded_handler) = node_and_event_handler_with_store(store.clone());
		reupgraded.runtime.block_on(reupgraded_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(reupgraded.next_event(), Some(expected));
		reupgraded.event_handled().unwrap();

		let (reupgraded2, reupgraded2_handler) = node_and_event_handler_with_store(store);
		reupgraded2.runtime.block_on(reupgraded2_handler.handle_event(ev)).unwrap();
		assert_eq!(reupgraded2.next_event(), None);
	}

	trait AwaitStoredExt {
		fn await_sync(self, rt: &Runtime) -> StoredPaymentDetails;
	}

	impl<F: Future<Output = Result<Option<StoredPaymentDetails>, Error>>> AwaitStoredExt for F {
		fn await_sync(self, rt: &Runtime) -> StoredPaymentDetails {
			rt.block_on(self).unwrap().unwrap()
		}
	}

	#[test]
	fn payment_claimed_repeated_in_process_replays_while_store_fails_queue_once() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0xb8; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xb9; 32]);
		let payment_id = PaymentId([0xba; 32]);
		let amount_msat = 70_000;

		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				payment_id,
				PaymentKind::Bolt11 {
					hash,
					preimage: Some(preimage),
					secret: Some(secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		let expected = Event::PaymentReceived {
			payment_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(payment_id),
		};

		// (a) Unacked replays leave 1 copy in memory and on disk.
		store.fail_payment_writes.store(true, Ordering::SeqCst);
		for _ in 0..3 {
			assert!(node.runtime.block_on(event_handler.handle_event(ev.clone())).is_err());
		}
		assert_eq!(node.event_queue.queue.lock().expect("lock").len(), 1);
		let persisted = node
			.runtime
			.block_on(KVStore::read(
				&store,
				EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
				EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
				EVENT_QUEUE_PERSISTENCE_KEY,
			))
			.unwrap();
		let decoded = EventQueueDeserWrapper::read(&mut &persisted[..]).unwrap();
		assert_eq!(decoded.0.len(), 1);
		assert_eq!(decoded.0.front(), Some(&expected));

		// (b) Host acks between replays while payment_store still fails: 0 further copies in this process.
		assert_eq!(node.next_event(), Some(expected.clone()));
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);
		for _ in 0..3 {
			assert!(node.runtime.block_on(event_handler.handle_event(ev.clone())).is_err());
			assert_eq!(node.next_event(), None);
		}

		// (d) Store still down across crash + reload after host acked: 1 copy in new process, 0 after ack.
		let (restarted, restarted_handler) = node_and_event_handler_with_store(store.clone());
		assert_eq!(restarted.next_event(), None);
		assert!(restarted.runtime.block_on(restarted_handler.handle_event(ev.clone())).is_err());
		assert_eq!(restarted.next_event(), Some(expected.clone()));
		restarted.event_handled().unwrap();
		for _ in 0..3 {
			assert!(restarted
				.runtime
				.block_on(restarted_handler.handle_event(ev.clone()))
				.is_err());
			assert_eq!(restarted.next_event(), None);
		}

		// (c) Post-crash loaded queue failing after_persist arms published_in_process_claims so acking
		// does not re-queue a second copy in that process.
		let (restarted2, restarted2_handler) = node_and_event_handler_with_store(store.clone());
		assert!(restarted2.runtime.block_on(restarted2_handler.handle_event(ev.clone())).is_err());
		let (restarted3, restarted3_handler) = node_and_event_handler_with_store(store.clone());
		assert_eq!(restarted3.next_event(), Some(expected.clone()));
		assert!(restarted3.runtime.block_on(restarted3_handler.handle_event(ev.clone())).is_err());
		assert_eq!(restarted3.event_queue.queue.lock().expect("lock").len(), 1);
		restarted3.event_handled().unwrap();
		for _ in 0..2 {
			assert!(restarted3
				.runtime
				.block_on(restarted3_handler.handle_event(ev.clone()))
				.is_err());
			assert_eq!(restarted3.next_event(), None);
		}

		store.fail_payment_writes.store(false, Ordering::SeqCst);
		restarted3.runtime.block_on(restarted3_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(
			restarted3.payment(&payment_id).unwrap().unwrap().status,
			PaymentStatus::Succeeded
		);
		assert!(restarted3
			.event_queue
			.published_in_process_claims
			.lock()
			.expect("lock")
			.is_empty());
		assert_eq!(restarted3.next_event(), None);

		// Legacy fallback: host acking between failing replays also pushes 0 further copies.
		let legacy_preimage = PaymentPreimage([0xbb; 32]);
		let legacy_hash = PaymentHash(Sha256::hash(&legacy_preimage.0).to_byte_array());
		let legacy_secret = PaymentSecret([0xbc; 32]);
		let legacy_id = PaymentId(legacy_hash.0);
		let legacy_claim_id = PaymentId([0xbd; 32]);
		assert_ne!(legacy_claim_id, legacy_id);

		restarted3
			.runtime
			.block_on(restarted3.payment_store.insert(PaymentDetails::new(
				legacy_id,
				PaymentKind::Bolt11 {
					hash: legacy_hash,
					preimage: None,
					secret: Some(legacy_secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let legacy_ev = bolt11_claimed_event(
			legacy_claim_id,
			legacy_hash,
			Some(legacy_preimage),
			legacy_secret,
			amount_msat,
		);
		let legacy_expected = Event::PaymentReceived {
			payment_id: legacy_id,
			payment_hash: legacy_hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(legacy_claim_id),
		};

		store.fail_payment_writes.store(true, Ordering::SeqCst);
		assert!(restarted3
			.runtime
			.block_on(restarted3_handler.handle_event(legacy_ev.clone()))
			.is_err());
		assert_eq!(restarted3.next_event(), Some(legacy_expected));
		restarted3.event_handled().unwrap();
		for _ in 0..3 {
			assert!(restarted3
				.runtime
				.block_on(restarted3_handler.handle_event(legacy_ev.clone()))
				.is_err());
			assert_eq!(restarted3.next_event(), None);
		}
		store.fail_payment_writes.store(false, Ordering::SeqCst);
		restarted3.runtime.block_on(restarted3_handler.handle_event(legacy_ev.clone())).unwrap();
		assert_eq!(
			restarted3.payment(&legacy_id).unwrap().unwrap().status,
			PaymentStatus::Succeeded
		);
		assert!(restarted3
			.event_queue
			.published_in_process_claims
			.lock()
			.expect("lock")
			.is_empty());
		assert_eq!(restarted3.next_event(), None);
	}

	#[test]
	fn payment_claimed_ambiguous_store_write_failure_does_not_lose_event() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		// (a) Cached-Pending update commits remotely then errors; process stays alive and recovers.
		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0xb1; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xb2; 32]);
		let payment_id = PaymentId([0xb3; 32]);
		let amount_msat = 65_000;

		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				payment_id,
				PaymentKind::Bolt11 {
					hash,
					preimage: Some(preimage),
					secret: Some(secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		let expected = Event::PaymentReceived {
			payment_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(payment_id),
		};

		store.fail_payment_writes_after_commit.store(true, Ordering::SeqCst);
		assert!(node.runtime.block_on(event_handler.handle_event(ev.clone())).is_err());
		store.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);

		assert_eq!(node.next_event(), Some(expected.clone()));
		node.event_handled().unwrap();
		node.runtime.block_on(event_handler.handle_event(ev.clone())).unwrap();
		assert_eq!(node.next_event(), None);
		assert!(node.event_queue.published_in_process_claims.lock().expect("lock").is_empty());

		// (b1) Cache-miss (insert_stored on absent record) commits remotely then errors; replay
		// reads committed record from store, skips, and clears published_in_process_claims.
		let miss_preimage = PaymentPreimage([0xb5; 32]);
		let miss_hash = PaymentHash(Sha256::hash(&miss_preimage.0).to_byte_array());
		let miss_secret = PaymentSecret([0xb6; 32]);
		let miss_id = PaymentId([0xb7; 32]);
		let miss_ev =
			bolt11_claimed_event(miss_id, miss_hash, Some(miss_preimage), miss_secret, amount_msat);
		let miss_expected = Event::PaymentReceived {
			payment_id: miss_id,
			payment_hash: miss_hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(miss_id),
		};
		store.fail_payment_writes_after_commit.store(true, Ordering::SeqCst);
		assert!(node.runtime.block_on(event_handler.handle_event(miss_ev.clone())).is_err());
		store.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);
		assert!(node
			.event_queue
			.published_in_process_claims
			.lock()
			.expect("lock")
			.contains(&miss_id));

		node.runtime.block_on(event_handler.handle_event(miss_ev)).unwrap();
		assert!(node.event_queue.published_in_process_claims.lock().expect("lock").is_empty());
		assert_eq!(node.next_event(), Some(miss_expected));
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);

		// (b2) Cached-Pending update commits remotely then errors, then the LRU entry is evicted
		// before replay; replay reads committed record from KV, skips, and clears
		// published_in_process_claims.
		let evict_preimage = PaymentPreimage([0xb8; 32]);
		let evict_hash = PaymentHash(Sha256::hash(&evict_preimage.0).to_byte_array());
		let evict_secret = PaymentSecret([0xb9; 32]);
		let evict_id = PaymentId([0xba; 32]);
		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				evict_id,
				PaymentKind::Bolt11 {
					hash: evict_hash,
					preimage: Some(evict_preimage),
					secret: Some(evict_secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();
		let evict_ev = bolt11_claimed_event(
			evict_id,
			evict_hash,
			Some(evict_preimage),
			evict_secret,
			amount_msat,
		);
		let evict_expected = Event::PaymentReceived {
			payment_id: evict_id,
			payment_hash: evict_hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(evict_id),
		};
		store.fail_payment_writes_after_commit.store(true, Ordering::SeqCst);
		assert!(node.runtime.block_on(event_handler.handle_event(evict_ev.clone())).is_err());
		store.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);
		assert!(node
			.event_queue
			.published_in_process_claims
			.lock()
			.expect("lock")
			.contains(&evict_id));

		for idx in 0..crate::config::PAYMENT_CACHE_CAPACITY.get() {
			let mut id_bytes = [0u8; 32];
			id_bytes[0] = 0xee;
			id_bytes[1..9].copy_from_slice(&(idx as u64).to_be_bytes());
			node.runtime
				.block_on(node.payment_store.insert(PaymentDetails::new(
					PaymentId(id_bytes),
					PaymentKind::Spontaneous { hash: PaymentHash(id_bytes), preimage: None },
					Some(1_000),
					None,
					PaymentDirection::Outbound,
					PaymentStatus::Succeeded,
				)))
				.unwrap();
		}

		assert!(!node.payment_store.is_cached(&evict_id));
		node.runtime.block_on(event_handler.handle_event(evict_ev)).unwrap();
		assert!(node.event_queue.published_in_process_claims.lock().expect("lock").is_empty());
		assert_eq!(node.next_event(), Some(evict_expected));
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);

		// (c) Ambiguous payment_store error + subsequent add_event before crash + reload preserves
		// PaymentReceived ahead of the later event.
		let crash_preimage = PaymentPreimage([0xbe; 32]);
		let crash_hash = PaymentHash(Sha256::hash(&crash_preimage.0).to_byte_array());
		let crash_secret = PaymentSecret([0xbf; 32]);
		let crash_id = PaymentId([0xc0; 32]);
		let crash_ev = bolt11_claimed_event(
			crash_id,
			crash_hash,
			Some(crash_preimage),
			crash_secret,
			amount_msat,
		);
		let crash_expected = Event::PaymentReceived {
			payment_id: crash_id,
			payment_hash: crash_hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(crash_id),
		};

		store.fail_payment_writes_after_commit.store(true, Ordering::SeqCst);
		assert!(node.runtime.block_on(event_handler.handle_event(crash_ev.clone())).is_err());
		store.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);

		let other_event = Event::ChannelReady {
			channel_id: ChannelId([0xb4; 32]),
			user_channel_id: UserChannelId(1),
			counterparty_node_id: None,
			funding_txo: None,
		};
		node.runtime.block_on(node.event_queue.add_event(other_event.clone())).unwrap();

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store);
		assert_eq!(restarted.payment(&crash_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
		restarted.runtime.block_on(restarted_handler.handle_event(crash_ev)).unwrap();
		assert_eq!(restarted.next_event(), Some(crash_expected));
		restarted.event_handled().unwrap();
		assert_eq!(restarted.next_event(), Some(other_event));
		restarted.event_handled().unwrap();
		assert_eq!(restarted.next_event(), None);
	}

	#[test]
	fn payment_claimed_fault_injection_matrix() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		#[derive(Clone, Copy, Debug)]
		enum Shape {
			Normal,
			Legacy,
		}
		#[derive(Clone, Copy, Debug)]
		enum Target {
			Index,
			Events,
			Payments,
		}
		#[derive(Clone, Copy, Debug)]
		enum Fault {
			BeforeCommit,
			AfterCommit,
			CrashAfterCommit,
		}
		#[derive(Clone, Copy, Debug)]
		enum AckTiming {
			BeforeReplay,
			AfterReplay,
		}

		let mut seed = 1u8;
		for shape in [Shape::Normal, Shape::Legacy] {
			for target in [Target::Index, Target::Events, Target::Payments] {
				for fault in [Fault::BeforeCommit, Fault::AfterCommit, Fault::CrashAfterCommit] {
					for ack in [AckTiming::BeforeReplay, AckTiming::AfterReplay] {
						seed = seed.wrapping_add(1);
						let store = SharedBarrierTestStore::new();
						let (node, handler) = node_and_event_handler_with_store(store.clone());

						let preimage = PaymentPreimage([seed; 32]);
						let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
						let secret = PaymentSecret([seed.wrapping_add(100); 32]);
						let claim_id = PaymentId([seed.wrapping_add(200); 32]);
						let legacy_id = PaymentId(hash.0);
						assert_ne!(claim_id, legacy_id);
						let amount_msat = 80_000;

						let target_payment_id = match shape {
							Shape::Normal => claim_id,
							Shape::Legacy => {
								node.runtime
									.block_on(node.payment_store.insert(PaymentDetails::new(
										legacy_id,
										PaymentKind::Bolt11 {
											hash,
											preimage: None,
											secret: Some(secret),
											counterparty_skimmed_fee_msat: None,
										},
										Some(amount_msat),
										None,
										PaymentDirection::Inbound,
										PaymentStatus::Pending,
									)))
									.unwrap();
								legacy_id
							},
						};

						let ev = bolt11_claimed_event(
							claim_id,
							hash,
							Some(preimage),
							secret,
							amount_msat,
						);
						let expected = Event::PaymentReceived {
							payment_id: target_payment_id,
							payment_hash: hash,
							amount_msat,
							custom_records: Vec::new(),
							claim_id: Some(claim_id),
						};

						match (target, fault) {
							(Target::Index, Fault::BeforeCommit) => {
								store.fail_index_writes.store(true, Ordering::SeqCst);
							},
							(Target::Index, Fault::AfterCommit | Fault::CrashAfterCommit) => {
								store.fail_index_writes_after_commit.store(true, Ordering::SeqCst);
							},
							(Target::Events, Fault::BeforeCommit) => {
								store.fail_event_writes.store(true, Ordering::SeqCst);
							},
							(Target::Events, Fault::AfterCommit | Fault::CrashAfterCommit) => {
								store.fail_event_writes_after_commit.store(true, Ordering::SeqCst);
							},
							(Target::Payments, Fault::BeforeCommit) => {
								store.fail_payment_writes.store(true, Ordering::SeqCst);
							},
							(Target::Payments, Fault::AfterCommit | Fault::CrashAfterCommit) => {
								store
									.fail_payment_writes_after_commit
									.store(true, Ordering::SeqCst);
							},
						}

						assert!(
							node.runtime.block_on(handler.handle_event(ev.clone())).is_err(),
							"case {:?}/{:?}/{:?}/{:?}",
							shape,
							target,
							fault,
							ack
						);
						store.reset_faults();

						let mut delivered = 0usize;
						let (active_node, active_handler) = match fault {
							Fault::CrashAfterCommit => {
								node_and_event_handler_with_store(store.clone())
							},
							Fault::BeforeCommit | Fault::AfterCommit => (node, handler),
						};

						if matches!(ack, AckTiming::BeforeReplay) {
							while let Some(got) = active_node.next_event() {
								assert_eq!(got, expected);
								delivered += 1;
								active_node.event_handled().unwrap();
							}
						}

						active_node
							.runtime
							.block_on(active_handler.handle_event(ev.clone()))
							.unwrap();
						while let Some(got) = active_node.next_event() {
							assert_eq!(got, expected);
							delivered += 1;
							active_node.event_handled().unwrap();
						}

						let expected_delivered = match (shape, target, fault, ack) {
							(_, Target::Events, Fault::CrashAfterCommit, AckTiming::BeforeReplay) => 2,
							_ => 1,
						};
						assert_eq!(
							delivered, expected_delivered,
							"case {:?}/{:?}/{:?}/{:?}: delivered {} (expected {})",
							shape, target, fault, ack, delivered, expected_delivered
						);

						let stored = active_node
							.payment_store
							.get_stored(&target_payment_id)
							.await_sync(&active_node.runtime);
						assert_eq!(stored.details.status, PaymentStatus::Succeeded);
						assert!(stored.emitted_claim_ids.contains(&claim_id));

						let (restarted, restarted_handler) =
							node_and_event_handler_with_store(store);
						restarted.runtime.block_on(restarted_handler.handle_event(ev)).unwrap();
						assert_eq!(restarted.next_event(), None);
					}
				}
			}
		}

		// Crash during event_handled() ack write: queue replays unacked event, claim skips (2 copies).
		let store = SharedBarrierTestStore::new();
		let (node, handler) = node_and_event_handler_with_store(store.clone());
		let preimage = PaymentPreimage([0xe1; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xe2; 32]);
		let payment_id = PaymentId([0xe3; 32]);
		let amount_msat = 55_000;
		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		let expected = Event::PaymentReceived {
			payment_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(payment_id),
		};
		node.runtime.block_on(handler.handle_event(ev.clone())).unwrap();
		assert_eq!(node.next_event(), Some(expected.clone()));
		store.fail_event_writes.store(true, Ordering::SeqCst);
		assert!(node.event_handled().is_err());
		store.fail_event_writes.store(false, Ordering::SeqCst);

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store);
		restarted.runtime.block_on(restarted_handler.handle_event(ev)).unwrap();
		assert_eq!(restarted.next_event(), Some(expected));
		restarted.event_handled().unwrap();
		assert_eq!(restarted.next_event(), None);
	}

	#[test]
	fn payment_claimed_legacy_fallback_dedupes_replays_and_emits_repeat_payments() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());

		let preimage = PaymentPreimage([0xc1; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xc2; 32]);
		let legacy_id = PaymentId(hash.0);
		let amount_msat = 90_000;

		node.runtime
			.block_on(node.payment_store.insert(PaymentDetails::new(
				legacy_id,
				PaymentKind::Bolt11 {
					hash,
					preimage: Some(preimage),
					secret: Some(secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			)))
			.unwrap();

		let legacy_none_ev = LdkEvent::PaymentClaimed {
			receiver_node_id: None,
			payment_hash: hash,
			amount_msat,
			purpose: PaymentPurpose::Bolt11InvoicePayment {
				payment_preimage: Some(preimage),
				payment_secret: secret,
			},
			htlcs: Vec::new(),
			sender_intended_total_msat: Some(amount_msat),
			onion_fields: None,
			payment_id: None,
		};
		node.runtime.block_on(event_handler.handle_event(legacy_none_ev.clone())).unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: legacy_id,
				payment_hash: hash,
				amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(legacy_id),
			}),
		);
		node.event_handled().unwrap();
		node.runtime.block_on(event_handler.handle_event(legacy_none_ev)).unwrap();
		assert_eq!(node.next_event(), None);

		let legacy_same_id_ev =
			bolt11_claimed_event(legacy_id, hash, Some(preimage), secret, amount_msat);
		node.runtime.block_on(event_handler.handle_event(legacy_same_id_ev)).unwrap();
		assert_eq!(node.next_event(), None);

		let first_claim_id = PaymentId([0xd1; 32]);
		assert_ne!(first_claim_id, legacy_id);
		let first_ev =
			bolt11_claimed_event(first_claim_id, hash, Some(preimage), secret, amount_msat);
		node.runtime.block_on(event_handler.handle_event(first_ev.clone())).unwrap();

		// Same-amount repeat while first_ev is still unhandled in EventQueue must not be suppressed.
		let second_claim_id = PaymentId([0xd2; 32]);
		assert_ne!(second_claim_id, legacy_id);
		assert_ne!(second_claim_id, first_claim_id);
		let second_ev =
			bolt11_claimed_event(second_claim_id, hash, Some(preimage), secret, amount_msat);
		node.runtime.block_on(event_handler.handle_event(second_ev.clone())).unwrap();

		let third_claim_id = PaymentId([0xd3; 32]);
		let third_amount_msat = 55_000;
		let third_ev =
			bolt11_claimed_event(third_claim_id, hash, Some(preimage), secret, third_amount_msat);
		node.runtime.block_on(event_handler.handle_event(third_ev.clone())).unwrap();

		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: legacy_id,
				payment_hash: hash,
				amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(first_claim_id),
			}),
		);
		node.event_handled().unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: legacy_id,
				payment_hash: hash,
				amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(second_claim_id),
			}),
		);
		node.event_handled().unwrap();
		assert_eq!(
			node.next_event(),
			Some(Event::PaymentReceived {
				payment_id: legacy_id,
				payment_hash: hash,
				amount_msat: third_amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(third_claim_id),
			}),
		);
		node.event_handled().unwrap();
		assert_eq!(node.next_event(), None);

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store.clone());
		restarted.runtime.block_on(restarted_handler.handle_event(first_ev)).unwrap();
		restarted.runtime.block_on(restarted_handler.handle_event(second_ev)).unwrap();
		restarted.runtime.block_on(restarted_handler.handle_event(third_ev)).unwrap();
		assert_eq!(restarted.next_event(), None);

		restarted.remove_payment(&legacy_id).unwrap();
		assert_eq!(restarted.payment(&legacy_id).unwrap(), None);
		assert_eq!(
			restarted.inbound_payment_by_hash(&hash).unwrap(),
			crate::InboundPaymentLookup::None
		);

		let pending_preimage = PaymentPreimage([0xc3; 32]);
		let pending_hash = PaymentHash(Sha256::hash(&pending_preimage.0).to_byte_array());
		let pending_secret = PaymentSecret([0xc4; 32]);
		let pending_legacy_id = PaymentId(pending_hash.0);
		let pending_claim_id = PaymentId([0xd4; 32]);
		assert_ne!(pending_claim_id, pending_legacy_id);

		restarted
			.runtime
			.block_on(restarted.payment_store.insert(PaymentDetails::new(
				pending_legacy_id,
				PaymentKind::Bolt11 {
					hash: pending_hash,
					preimage: None,
					secret: Some(pending_secret),
					counterparty_skimmed_fee_msat: None,
				},
				Some(amount_msat),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			)))
			.unwrap();

		let pending_ev = bolt11_claimed_event(
			pending_claim_id,
			pending_hash,
			Some(pending_preimage),
			pending_secret,
			amount_msat,
		);
		restarted.runtime.block_on(restarted_handler.handle_event(pending_ev.clone())).unwrap();
		assert_eq!(
			restarted.payment(&pending_legacy_id).unwrap().unwrap().status,
			PaymentStatus::Succeeded,
		);
		assert_eq!(
			restarted.next_event(),
			Some(Event::PaymentReceived {
				payment_id: pending_legacy_id,
				payment_hash: pending_hash,
				amount_msat,
				custom_records: Vec::new(),
				claim_id: Some(pending_claim_id),
			}),
		);
		restarted.event_handled().unwrap();

		let (restarted2, restarted2_handler) = node_and_event_handler_with_store(store);
		restarted2.runtime.block_on(restarted2_handler.handle_event(pending_ev)).unwrap();
		assert_eq!(restarted2.next_event(), None);

		let repeat = |claim_id: Option<PaymentId>| Event::PaymentReceived {
			payment_id: legacy_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id,
		};
		let commit = |claim_id: PaymentId| {
			restarted2
				.runtime
				.block_on(restarted2.event_queue.add_event_then(
					repeat(Some(claim_id)),
					claim_id,
					|| async { Ok::<(), Error>(()) },
				))
				.unwrap()
		};
		let fifth_claim_id = PaymentId([0xd5; 32]);
		let sixth_claim_id = PaymentId([0xd6; 32]);
		restarted2.runtime.block_on(restarted2.event_queue.add_event(repeat(None))).unwrap();
		commit(legacy_id);
		commit(fifth_claim_id);
		commit(fifth_claim_id);
		commit(sixth_claim_id);
		for claim_id in [None, Some(fifth_claim_id), Some(sixth_claim_id)] {
			assert_eq!(restarted2.next_event(), Some(repeat(claim_id)));
			restarted2.event_handled().unwrap();
		}
		assert_eq!(restarted2.next_event(), None);
	}

	#[test]
	fn remove_payment_serializes_with_in_flight_claim() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		let store = SharedBarrierTestStore::new();
		let (node, event_handler) = node_and_event_handler_with_store(store.clone());
		let node = Arc::new(node);
		let event_handler = Arc::new(event_handler);

		let preimage = PaymentPreimage([0xf1; 32]);
		let hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		let secret = PaymentSecret([0xf2; 32]);
		let payment_id = PaymentId([0xf3; 32]);
		let amount_msat = 85_000;
		let ev = bolt11_claimed_event(payment_id, hash, Some(preimage), secret, amount_msat);
		let expected = Event::PaymentReceived {
			payment_id,
			payment_hash: hash,
			amount_msat,
			custom_records: Vec::new(),
			claim_id: Some(payment_id),
		};

		let entered = Arc::new(tokio::sync::Notify::new());
		let release = Arc::new(tokio::sync::Notify::new());
		// Pause during persist_queue where claim_lock is held and payment_store.mutation_lock is not.
		*store.event_write_barrier.lock().expect("lock") =
			Some((Arc::clone(&entered), Arc::clone(&release)));

		let claim_handler = Arc::clone(&event_handler);
		let claim_runtime = Arc::clone(&node.runtime);
		let claim_ev = ev.clone();
		let claim_thread = std::thread::spawn(move || {
			claim_runtime.block_on(claim_handler.handle_event(claim_ev))
		});

		node.runtime.block_on(entered.notified());

		let remove_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let remove_done_flag = Arc::clone(&remove_done);
		let remove_node = Arc::clone(&node);
		let remove_thread = std::thread::spawn(move || {
			remove_node.remove_payment(&payment_id).unwrap();
			remove_done_flag.store(true, Ordering::SeqCst);
		});

		std::thread::sleep(std::time::Duration::from_millis(50));
		assert!(!remove_done.load(Ordering::SeqCst));

		release.notify_one();
		claim_thread.join().unwrap().unwrap();
		remove_thread.join().unwrap();
		assert!(remove_done.load(Ordering::SeqCst));
		assert_eq!(node.payment(&payment_id).unwrap(), None);
		assert_eq!(node.next_event(), Some(expected.clone()));
		node.event_handled().unwrap();

		// Replay after remove_payment recreates the record and re-emits PaymentReceived.
		let (restarted, restarted_handler) = node_and_event_handler_with_store(store);
		restarted.runtime.block_on(restarted_handler.handle_event(ev)).unwrap();
		assert_eq!(
			restarted.payment(&payment_id).unwrap().unwrap().status,
			PaymentStatus::Succeeded
		);
		assert_eq!(restarted.next_event(), Some(expected));
		restarted.event_handled().unwrap();
		assert_eq!(restarted.next_event(), None);
	}

	#[cfg(not(feature = "uniffi"))]
	mod tombstones {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		use super::*;
		use crate::fail_stop::FailStopCause;
		use crate::payment::attempt::attempt_id;
		use crate::payment::tombstone::{
			OutboundTombstone, OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE,
			OUTBOUND_TOMBSTONES_SECONDARY_NAMESPACE,
		};

		const PREIMAGE: PaymentPreimage = PaymentPreimage([0x51; 32]);

		fn hash() -> PaymentHash {
			PaymentHash(Sha256::hash(&PREIMAGE.0).to_byte_array())
		}

		fn record_id() -> PaymentId {
			PaymentId(hash().0)
		}

		fn seed(
			node: &crate::Node, direction: PaymentDirection, status: PaymentStatus,
			attempt: Option<u32>,
		) {
			let kind = PaymentKind::Bolt11 {
				hash: hash(),
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			};
			let details =
				PaymentDetails::new(record_id(), kind, Some(5_000), None, direction, status);
			let stored =
				StoredPaymentDetails { attempt, ..StoredPaymentDetails::new_unemitted(details) };
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
		}

		/// What the KV store holds, past every cache.
		fn persisted(store: &SharedBarrierTestStore) -> (bool, Option<OutboundTombstone>) {
			let key = hex_utils::to_string(&record_id().0);
			let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
			let record = runtime
				.block_on(store.read_present(
					crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
					crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
					&key,
				))
				.is_some();
			let tombstone = runtime
				.block_on(store.read_present(
					OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE,
					OUTBOUND_TOMBSTONES_SECONDARY_NAMESPACE,
					&key,
				))
				.map(|bytes| OutboundTombstone::read(&mut &bytes[..]).unwrap());
			(record, tombstone)
		}

		fn tombstone_at(attempt: u32) -> Option<OutboundTombstone> {
			Some(OutboundTombstone { id: record_id(), attempt })
		}

		fn sent(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentSent {
				payment_id: Some(payment_id),
				payment_preimage: PREIMAGE,
				payment_hash: hash(),
				amount_msat: None,
				fee_paid_msat: Some(7),
				bolt12_invoice: None,
			}
		}

		fn failed(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentFailed {
				payment_id,
				payment_hash: Some(hash()),
				reason: Some(PaymentFailureReason::RecipientRejected),
			}
		}

		fn no_events(node: &crate::Node) -> bool {
			node.event_queue.next_event().is_none()
		}

		#[test]
		fn a_removal_leaves_a_tombstone_at_the_last_attempt_then_deletes() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Succeeded, Some(2));
			node.remove_payment(&record_id()).unwrap();
			assert_eq!(persisted(&store), (false, tombstone_at(2)));
			assert_eq!(node.payment(&record_id()).unwrap(), None);
			// A repeated removal finds no record and changes nothing.
			node.remove_payment(&record_id()).unwrap();
			assert_eq!(persisted(&store), (false, tombstone_at(2)));

			// A record from older code leaves attempt 0, and never lowers a larger one (H1).
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Failed, None);
			node.remove_payment(&record_id()).unwrap();
			assert_eq!(persisted(&store), (false, tombstone_at(2)));
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Failed, None);
			node.remove_payment(&record_id()).unwrap();
			assert_eq!(persisted(&store), (false, tombstone_at(0)));
		}

		#[test]
		fn a_removal_refuses_only_an_outbound_send_in_flight() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Pending, Some(0));
			assert_eq!(node.remove_payment(&record_id()), Err(Error::PaymentInFlight));
			assert_eq!(persisted(&store), (true, None));
			assert!(node.fail_stop().is_none());

			seed(&node, PaymentDirection::Inbound, PaymentStatus::Pending, None);
			node.remove_payment(&record_id()).unwrap();
			assert_eq!(persisted(&store), (false, None));
		}

		#[test]
		fn a_fail_stopped_event_lookup_reads_nothing() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			let error = lightning::io::Error::new(lightning::io::ErrorKind::Other, "injected");
			let armed = node.fail_stop.arm(FailStopOperation::PaymentSentWrite, record_id());
			let _ = armed.observe::<()>(Err(error));
			let reads = store.reads.lock().unwrap().len();
			let located = node.runtime.block_on(handler.locate_outbound(record_id(), Some(hash())));
			assert_eq!(located.err(), Some(Error::FailStopped));
			assert_eq!(store.reads.lock().unwrap()[reads..], []);
		}

		#[test]
		fn a_removal_deletes_only_after_its_tombstone_is_acknowledged() {
			for after_commit in [false, true] {
				let store = SharedBarrierTestStore::new();
				let (node, _) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentDirection::Outbound, PaymentStatus::Succeeded, Some(1));
				let flag = if after_commit {
					&store.fail_tombstone_writes_after_commit
				} else {
					&store.fail_tombstone_writes
				};
				flag.store(true, Ordering::SeqCst);
				assert_eq!(node.remove_payment(&record_id()), Err(Error::PersistenceFailed));
				let stop = node.fail_stop().unwrap();
				assert_eq!(stop.operation, FailStopOperation::TombstoneWrite);
				let tombstone = if after_commit { tombstone_at(1) } else { None };
				assert_eq!(persisted(&store), (true, tombstone.clone()));

				store.reset_faults();
				assert_eq!(node.remove_payment(&record_id()), Err(Error::FailStopped));
				assert_eq!(persisted(&store), (true, tombstone));
				drop(node);

				let (rebuilt, _) = node_and_event_handler_with_store(store.clone());
				rebuilt.remove_payment(&record_id()).unwrap();
				assert_eq!(persisted(&store), (false, tombstone_at(1)));
			}
		}

		#[test]
		fn a_failed_record_delete_after_its_tombstone_fail_stops_the_node() {
			for after_commit in [false, true] {
				let store = SharedBarrierTestStore::new();
				let (node, _) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentDirection::Outbound, PaymentStatus::Failed, Some(1));
				let flag = if after_commit {
					&store.fail_payment_removes_after_commit
				} else {
					&store.fail_payment_removes
				};
				flag.store(true, Ordering::SeqCst);
				assert_eq!(node.remove_payment(&record_id()), Err(Error::PersistenceFailed));
				let stop = node.fail_stop().unwrap();
				assert_eq!(stop.operation, FailStopOperation::RecordDelete);
				assert_eq!(persisted(&store), (!after_commit, tombstone_at(1)));
			}
		}

		#[test]
		fn a_dropped_removal_fail_stops_the_node_as_cancelled() {
			for delete in [false, true] {
				let store = SharedBarrierTestStore::new();
				let (node, _) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentDirection::Outbound, PaymentStatus::Failed, Some(0));
				let entered = Arc::new(tokio::sync::Notify::new());
				let release = Arc::new(tokio::sync::Notify::new());
				let barrier = if delete {
					&store.payment_remove_barrier
				} else {
					&store.tombstone_write_barrier
				};
				*barrier.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));

				let id = record_id();
				node.runtime.block_on(async {
					let removal = node.wallet.remove_payment_leaving_tombstone(
						&id,
						&node.tombstones,
						&node.fail_stop,
					);
					tokio::select! {
						_ = removal => panic!("the store call was held"),
						_ = entered.notified() => {},
					}
				});
				let stop = node.fail_stop().unwrap();
				let operation = if delete {
					FailStopOperation::RecordDelete
				} else {
					FailStopOperation::TombstoneWrite
				};
				assert_eq!(stop.operation, operation);
				assert_eq!(stop.cause, FailStopCause::Cancelled);
				assert_eq!(node.remove_payment(&record_id()), Err(Error::FailStopped));
			}
		}

		#[test]
		fn an_event_of_a_removed_send_changes_and_emits_nothing() {
			for attempt in [0, 1] {
				let store = SharedBarrierTestStore::new();
				let (node, handler) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentDirection::Outbound, PaymentStatus::Succeeded, Some(attempt));
				node.remove_payment(&record_id()).unwrap();

				let handoff = attempt_id(&hash(), attempt);
				node.runtime.block_on(handler.handle_event(sent(handoff))).unwrap();
				node.runtime.block_on(handler.handle_event(failed(handoff))).unwrap();
				assert_eq!(node.payment(&record_id()).unwrap(), None);
				assert_eq!(node.payment(&handoff).unwrap(), None);
				assert!(no_events(&node));
			}
		}

		#[test]
		fn a_queued_failure_of_a_removed_attempt_never_binds_the_next_one() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Failed, Some(0));
			node.remove_payment(&record_id()).unwrap();
			// The next send's record, at the attempt above the tombstone.
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Pending, Some(1));

			node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 0)))).unwrap();
			let stored = node.runtime.block_on(node.payment_store.get_stored(&record_id()));
			let stored = stored.unwrap().unwrap();
			assert_eq!((stored.attempt, stored.details.status), (Some(1), PaymentStatus::Pending));
			assert!(no_events(&node));
		}

		#[test]
		fn an_event_whose_record_is_removed_after_its_lookup_emits_nothing() {
			for (status, event) in [
				(PaymentStatus::Succeeded, sent(attempt_id(&hash(), 1))),
				(PaymentStatus::Failed, failed(attempt_id(&hash(), 1))),
			] {
				let store = SharedBarrierTestStore::new();
				let (node, handler) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentDirection::Outbound, status, Some(1));
				let (located, release) =
					(Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
				*node.fail_stop.hooks.after_locate.lock().unwrap() =
					Some((Arc::clone(&located), Arc::clone(&release)));

				let (handled, removed) = node.runtime.block_on(async {
					let removing = async {
						located.notified().await;
						let removed = node
							.wallet
							.remove_payment_leaving_tombstone(
								&record_id(),
								&node.tombstones,
								&node.fail_stop,
							)
							.await;
						release.notify_one();
						removed
					};
					tokio::join!(handler.handle_event(event), removing)
				});
				assert!(handled.is_ok());
				assert_eq!(removed, Ok(()));
				assert_eq!(node.payment(&record_id()).unwrap(), None);
				assert!(no_events(&node), "{:?}", status);
			}
		}

		#[test]
		fn a_reserve_refuses_the_record_under_its_key_before_any_other_read() {
			use crate::payment::attempt::SendRefusal;
			use crate::payment::reservation::{RepairTemplate, ReserveOutcome, ReserveRefusal};
			for (direction, status, refusal) in [
				(
					PaymentDirection::Inbound,
					PaymentStatus::Succeeded,
					ReserveRefusal::OtherPayment { direction: PaymentDirection::Inbound },
				),
				(
					PaymentDirection::Outbound,
					PaymentStatus::Pending,
					ReserveRefusal::Attempt(SendRefusal::InFlightOrSucceeded {
						attempt: 1,
						status: PaymentStatus::Pending,
					}),
				),
				(
					PaymentDirection::Outbound,
					PaymentStatus::Succeeded,
					ReserveRefusal::Attempt(SendRefusal::InFlightOrSucceeded {
						attempt: 1,
						status: PaymentStatus::Succeeded,
					}),
				),
			] {
				let store = SharedBarrierTestStore::new();
				let (node, _) = node_and_event_handler_with_store(store.clone());
				seed(&node, direction, status, Some(1));
				store.fail_tombstone_reads.store(true, Ordering::SeqCst);
				let kind = PaymentKind::Bolt11 {
					hash: hash(),
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				};
				let record = PaymentDetails::new(
					record_id(),
					kind,
					Some(5_000),
					None,
					PaymentDirection::Outbound,
					PaymentStatus::Pending,
				);
				let template = RepairTemplate { record, invoice_amount_msat: Some(5_000) };
				let listings = std::sync::atomic::AtomicUsize::new(0);
				let reserved = node.runtime.block_on(node.payment_store.reserve(
					&template,
					Some(hash()),
					&node.tombstones,
					node.reservations.index(),
					&node.fail_stop,
					|| {
						listings.fetch_add(1, Ordering::SeqCst);
						Vec::new()
					},
				));
				assert_eq!(reserved, Ok(ReserveOutcome::Refused(refusal)));
				assert_eq!(listings.load(Ordering::SeqCst), 0);
			}
		}

		#[test]
		fn a_failed_tombstone_read_replays_the_event() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Succeeded, Some(1));
			node.remove_payment(&record_id()).unwrap();
			drop(node);

			// A new build reads the tombstone from the KV store.
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			store.fail_tombstone_reads.store(true, Ordering::SeqCst);
			let event = sent(attempt_id(&hash(), 1));
			assert!(node.runtime.block_on(handler.handle_event(event.clone())).is_err());
			assert!(no_events(&node));

			store.reset_faults();
			node.runtime.block_on(handler.handle_event(event)).unwrap();
			assert!(no_events(&node));
			assert_eq!(node.payment(&record_id()).unwrap(), None);
		}

		#[test]
		fn a_success_with_no_record_and_no_tombstone_emits_as_before() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			node.runtime.block_on(handler.handle_event(sent(record_id()))).unwrap();
			match node.event_queue.next_event() {
				Some(Event::PaymentSuccessful { payment_id, .. }) => {
					assert_eq!(payment_id, record_id())
				},
				other => panic!("expected PaymentSuccessful, got {:?}", other),
			}
			assert_eq!(node.payment(&record_id()).unwrap(), None);
		}

		#[test]
		fn an_inbound_payment_for_a_removed_sends_hash_is_not_circular() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentDirection::Outbound, PaymentStatus::Succeeded, Some(0));
			node.remove_payment(&record_id()).unwrap();

			let event = bolt11_claimable_event(
				record_id(),
				hash(),
				Some(PREIMAGE),
				PaymentSecret([0x52; 32]),
				90_000,
				None,
				0,
			);
			let _ = node.channel_manager.get_and_clear_needs_persistence();
			node.runtime.block_on(handler.handle_event(event)).unwrap();
			assert!(node.channel_manager.get_and_clear_needs_persistence());
		}
	}

	/// The reserve against what LDK lists (J9), and the end of a reservation from an event (J10).
	mod reservations {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning::ln::channelmanager::RecentPaymentDetails;

		use super::*;
		use crate::data_store::StorableObjectId;
		use crate::event::tests::{Fault, KvCall};
		use crate::fail_stop::FailStopOperation;
		use crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE as PAYMENTS;
		use crate::payment::attempt::attempt_id;
		use crate::payment::reservation::{
			Ended, RepairTemplate, ReservationEntry, ReserveOutcome, ReserveRefusal,
			OUTBOUND_RESERVATIONS_PRIMARY_NAMESPACE as RESERVATIONS,
		};

		const PREIMAGE: PaymentPreimage = PaymentPreimage([0x52; 32]);
		const INVOICE_MSAT: u64 = 5_000;

		fn hash() -> PaymentHash {
			PaymentHash(Sha256::hash(&PREIMAGE.0).to_byte_array())
		}

		fn record_id() -> PaymentId {
			PaymentId(hash().0)
		}

		fn kind() -> PaymentKind {
			PaymentKind::Bolt11 {
				hash: hash(),
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			}
		}

		fn details(status: PaymentStatus) -> PaymentDetails {
			PaymentDetails::new(
				record_id(),
				kind(),
				Some(INVOICE_MSAT),
				None,
				PaymentDirection::Outbound,
				status,
			)
		}

		fn seed(node: &crate::Node, status: PaymentStatus, attempt: Option<u32>) {
			let stored = StoredPaymentDetails {
				attempt,
				..StoredPaymentDetails::new_unemitted(details(status))
			};
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
		}

		fn fulfilled(payment_id: PaymentId) -> RecentPaymentDetails {
			RecentPaymentDetails::Fulfilled {
				payment_id,
				payment_hash: Some(hash()),
				fee_paid_msat: Some(7),
			}
		}

		fn reserve_with(
			node: &crate::Node, invoice_amount_msat: Option<u64>, listed: Vec<RecentPaymentDetails>,
		) -> Result<ReserveOutcome, Error> {
			let template =
				RepairTemplate { record: details(PaymentStatus::Pending), invoice_amount_msat };
			node.runtime.block_on(node.payment_store.reserve(
				&template,
				Some(hash()),
				&node.tombstones,
				node.reservations.index(),
				&node.fail_stop,
				|| listed,
			))
		}

		fn preimage(record: &StoredPaymentDetails) -> Option<PaymentPreimage> {
			match record.details.kind {
				PaymentKind::Bolt11 { preimage, .. } => preimage,
				ref other => panic!("not BOLT11: {:?}", other),
			}
		}

		fn reserve(
			node: &crate::Node, listed: Vec<RecentPaymentDetails>,
		) -> Result<ReserveOutcome, Error> {
			reserve_with(node, Some(INVOICE_MSAT), listed)
		}

		/// The persisted record and entry, past every cache and lock.
		fn persisted(
			store: &SharedBarrierTestStore,
		) -> (Option<StoredPaymentDetails>, Option<u32>) {
			let key = record_id().encode_to_hex_str();
			let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
			let read = |namespace: &str| runtime.block_on(store.read_present(namespace, "", &key));
			let record =
				read(PAYMENTS).map(|bytes| StoredPaymentDetails::read(&mut &bytes[..]).unwrap());
			let entry = read(RESERVATIONS)
				.map(|bytes| ReservationEntry::read(&mut &bytes[..]).unwrap().attempt);
			(record, entry)
		}

		fn summary(
			store: &SharedBarrierTestStore,
		) -> (Option<(Option<u32>, PaymentStatus, Option<u64>)>, Option<u32>) {
			let (record, entry) = persisted(store);
			let record = record.map(|r| (r.attempt, r.details.status, r.details.fee_paid_msat));
			(record, entry)
		}

		fn sent(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentSent {
				payment_id: Some(payment_id),
				payment_preimage: PREIMAGE,
				payment_hash: hash(),
				amount_msat: None,
				fee_paid_msat: Some(7),
				bolt12_invoice: None,
			}
		}

		fn failed(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentFailed {
				payment_id,
				payment_hash: Some(hash()),
				reason: Some(PaymentFailureReason::RecipientRejected),
			}
		}

		fn events(node: &crate::Node) -> Vec<Event> {
			std::iter::from_fn(|| {
				let event = node.event_queue.next_event()?;
				node.runtime.block_on(node.event_queue.event_handled()).unwrap();
				Some(event)
			})
			.collect()
		}

		#[test]
		fn every_status_write_stamps_its_update_time() {
			let old = |status: PaymentStatus, attempt: u32| {
				let mut details = details(status);
				details.latest_update_timestamp = 1;
				StoredPaymentDetails {
					attempt: Some(attempt),
					..StoredPaymentDetails::new_unemitted(details)
				}
			};
			let written = |store: &SharedBarrierTestStore| {
				persisted(store).0.map(|record| record.details.latest_update_timestamp)
			};
			let reason = Some(PaymentFailureReason::RecipientRejected);
			let index_entry = |node: &crate::Node| {
				let index = node.reservations.index();
				node.runtime.block_on(index.open(record_id(), 1, &node.fail_stop)).unwrap();
			};

			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			node.runtime
				.block_on(node.payment_store.insert_stored(old(PaymentStatus::Pending, 1)))
				.unwrap();
			let id = record_id();
			let rolled_back = node.payment_store.roll_back(&id, 1, reason, &node.fail_stop);
			assert_eq!(node.runtime.block_on(rolled_back), Ok(true));
			assert!(written(&store) > Some(1), "rollback");

			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			node.runtime
				.block_on(node.payment_store.insert_stored(old(PaymentStatus::Failed, 1)))
				.unwrap();
			let repaired = reserve(&node, vec![fulfilled(attempt_id(&hash(), 1))]);
			assert_eq!(repaired, Ok(ReserveOutcome::Repaired { attempt: 1 }));
			assert!(written(&store) > Some(1), "repair");

			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			node.runtime
				.block_on(node.payment_store.insert_stored(old(PaymentStatus::Pending, 1)))
				.unwrap();
			index_entry(&node);
			node.runtime.block_on(node.reservations.reconcile()).unwrap();
			assert_eq!(persisted(&store).0.map(|r| r.details.status), Some(PaymentStatus::Failed));
			assert!(written(&store) > Some(1), "reconcile");

			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			node.runtime
				.block_on(node.payment_store.insert_stored(old(PaymentStatus::Failed, 1)))
				.unwrap();
			node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 1)))).unwrap();
			assert_eq!(persisted(&store).0.and_then(|r| r.failure_reason), reason);
			assert!(written(&store) > Some(1), "reason");
		}

		fn operation(node: &crate::Node) -> Option<FailStopOperation> {
			node.fail_stop().map(|stop| stop.operation)
		}

		#[test]
		fn a_success_ldk_still_lists_repairs_an_older_failed_record() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentStatus::Failed, None);
			assert_eq!(
				reserve(&node, vec![fulfilled(record_id())]),
				Ok(ReserveOutcome::Repaired { attempt: 0 })
			);
			assert_eq!(summary(&store), (Some((Some(0), PaymentStatus::Succeeded, Some(7))), None));

			// A record already Succeeded is left as it is.
			assert_eq!(
				reserve(&node, vec![fulfilled(record_id())]),
				Ok(ReserveOutcome::Refused(ReserveRefusal::Attempt(
					crate::payment::attempt::SendRefusal::InFlightOrSucceeded {
						attempt: 0,
						status: PaymentStatus::Succeeded,
					}
				)))
			);
			assert_eq!(summary(&store), (Some((Some(0), PaymentStatus::Succeeded, Some(7))), None));
		}

		#[test]
		fn a_success_at_attempt_one_is_repaired_there_and_its_event_binds() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			seed(&node, PaymentStatus::Failed, Some(1));
			let one = attempt_id(&hash(), 1);
			assert_eq!(
				reserve(&node, vec![fulfilled(one)]),
				Ok(ReserveOutcome::Repaired { attempt: 1 })
			);
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Succeeded, Some(7))), None));

			node.runtime.block_on(handler.handle_event(sent(one))).unwrap();
			let (record, _) = persisted(&store);
			assert_eq!(preimage(&record.unwrap()), Some(PREIMAGE));
		}

		#[test]
		fn a_lost_record_is_rebuilt_with_the_invoices_amount() {
			for (amount, written) in [(Some(INVOICE_MSAT), Some(INVOICE_MSAT)), (None, None)] {
				let store = SharedBarrierTestStore::new();
				let (node, handler) = node_and_event_handler_with_store(store.clone());
				assert_eq!(
					reserve_with(&node, amount, vec![fulfilled(record_id())]),
					Ok(ReserveOutcome::Repaired { attempt: 0 })
				);
				let (record, entry) = persisted(&store);
				let record = record.unwrap();
				assert_eq!(
					(record.attempt, record.details.status, record.details.amount_msat, entry),
					(Some(0), PaymentStatus::Succeeded, written, None)
				);
				assert_eq!(preimage(&record), None);

				// Its replayed success is handled, and the payer is told.
				node.runtime.block_on(handler.handle_event(sent(record_id()))).unwrap();
				assert!(matches!(
					events(&node).as_slice(),
					[Event::PaymentSuccessful { payment_id, .. }] if *payment_id == record_id()
				));
			}
		}

		#[test]
		fn a_hash_ldk_still_sends_refuses_and_writes_nothing() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_store(store.clone());
			let pending = RecentPaymentDetails::Pending {
				payment_id: record_id(),
				payment_hash: hash(),
				total_msat: INVOICE_MSAT,
				pending_fee_msat: None,
				is_probe: false,
			};
			assert_eq!(
				reserve(&node, vec![pending]),
				Ok(ReserveOutcome::Refused(ReserveRefusal::Unresolved { payment_id: record_id() }))
			);
			assert_eq!(summary(&store), (None, None));
		}

		#[test]
		fn a_repair_whose_write_errors_fail_stops_the_node() {
			for (fault, left) in [
				(Fault::BeforeCommit, (None, PaymentStatus::Failed, None)),
				(Fault::AfterCommit, (Some(0), PaymentStatus::Succeeded, Some(7))),
			] {
				let store = SharedBarrierTestStore::new();
				let (node, handler) = node_and_event_handler_with_store(store.clone());
				seed(&node, PaymentStatus::Failed, None);
				store.fail(PAYMENTS, KvCall::Write, fault);
				assert_eq!(
					reserve(&node, vec![fulfilled(record_id())]),
					Err(Error::PersistenceFailed)
				);
				assert_eq!(operation(&node), Some(FailStopOperation::RepairWrite));
				store.reset_faults();
				assert_eq!(summary(&store), (Some(left), None));

				// The retry is refused before LDK is asked, with or without the listing.
				assert_eq!(reserve(&node, vec![]), Err(Error::FailStopped));
				assert_eq!(summary(&store), (Some(left), None));

				// A late failure for attempt 0 is replayed, and changes nothing.
				let late = node.runtime.block_on(handler.handle_event(failed(record_id())));
				assert!(late.is_err());
				assert_eq!(summary(&store), (Some(left), None));
				assert!(events(&node).is_empty());
			}
		}

		#[test]
		fn a_payment_sent_ends_its_attempts_reservation() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			assert_eq!(reserve(&node, vec![]), Ok(ReserveOutcome::Reserved { attempt: 1 }));
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Pending, None)), Some(1)));
			node.runtime.block_on(handler.handle_event(sent(attempt_id(&hash(), 1)))).unwrap();
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Succeeded, Some(7))), None));
		}

		#[test]
		fn a_payment_sent_whose_entry_removal_fails_completes_and_fail_stops() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			assert_eq!(reserve(&node, vec![]), Ok(ReserveOutcome::Reserved { attempt: 1 }));
			store.fail(RESERVATIONS, KvCall::Remove, Fault::BeforeCommit);
			node.runtime.block_on(handler.handle_event(sent(attempt_id(&hash(), 1)))).unwrap();
			assert_eq!(operation(&node), Some(FailStopOperation::IndexRemoval));
			store.reset_faults();
			assert_eq!(
				summary(&store),
				(Some((Some(1), PaymentStatus::Succeeded, Some(7))), Some(1))
			);
			assert_eq!(events(&node).len(), 1);
		}

		#[test]
		fn a_failure_ends_only_its_own_attempts_reservation() {
			let id = record_id();
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			assert_eq!(reserve(&node, vec![]), Ok(ReserveOutcome::Reserved { attempt: 1 }));
			node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 1)))).unwrap();
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Failed, None)), None));
			assert_eq!(events(&node).len(), 1);

			// The next attempt's entry outlives a late failure and a stale end for attempt 1.
			assert_eq!(reserve(&node, vec![]), Ok(ReserveOutcome::Reserved { attempt: 2 }));
			node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 1)))).unwrap();
			let stale = node.payment_store.end_reservation(
				&id,
				1,
				Ended::Released,
				node.reservations.index(),
				&node.fail_stop,
			);
			assert_eq!(node.runtime.block_on(stale), Ok(false));
			assert_eq!(summary(&store), (Some((Some(2), PaymentStatus::Pending, None)), Some(2)));
			assert!(events(&node).is_empty());

			// The hand-off's duplicate leaves the record Pending, and ends only that attempt.
			let still = node.payment_store.end_reservation(
				&id,
				2,
				Ended::StillPending,
				node.reservations.index(),
				&node.fail_stop,
			);
			assert_eq!(node.runtime.block_on(still), Ok(true));
			assert_eq!(summary(&store), (Some((Some(2), PaymentStatus::Pending, None)), None));
		}

		#[test]
		fn a_failure_whose_publish_fails_is_emitted_on_its_replay() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_store(store.clone());
			assert_eq!(reserve(&node, vec![]), Ok(ReserveOutcome::Reserved { attempt: 1 }));
			store.fail_event_writes.store(true, Ordering::SeqCst);
			let first = node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 1))));
			assert!(first.is_err());
			store.reset_faults();
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Failed, None)), Some(1)));

			node.runtime.block_on(handler.handle_event(failed(attempt_id(&hash(), 1)))).unwrap();
			assert_eq!(summary(&store), (Some((Some(1), PaymentStatus::Failed, None)), None));
			assert!(matches!(
				events(&node).as_slice(),
				[Event::PaymentFailed { payment_id, .. }] if *payment_id == record_id()
			));
		}
	}

	mod failure_reasons {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		use super::*;
		use crate::data_store::StorableObjectId;
		use crate::fail_stop::{FailStopCause, FailStopOperation};
		use crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE as PAYMENTS;
		use crate::payment::attempt::attempt_id;
		use crate::payment::reservation::{RepairTemplate, ReserveOutcome};
		use crate::payment::FailureProvenance;
		use lightning::ln::channelmanager::RecentPaymentDetails;

		const PREIMAGE: PaymentPreimage = PaymentPreimage([0x63; 32]);
		const REJECTED: PaymentFailureReason = PaymentFailureReason::RecipientRejected;
		const NO_ROUTE: PaymentFailureReason = PaymentFailureReason::RouteNotFound;

		fn hash() -> PaymentHash {
			PaymentHash(Sha256::hash(&PREIMAGE.0).to_byte_array())
		}

		fn record_id() -> PaymentId {
			PaymentId(hash().0)
		}

		fn details(status: PaymentStatus, amount_msat: u64) -> PaymentDetails {
			let kind = PaymentKind::Bolt11 {
				hash: hash(),
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			};
			let direction = PaymentDirection::Outbound;
			PaymentDetails::new(record_id(), kind, Some(amount_msat), None, direction, status)
		}

		fn seed(
			node: &crate::Node, status: PaymentStatus, attempt: Option<u32>, amount_msat: u64,
			failure_reason: Option<PaymentFailureReason>,
		) {
			let stored = StoredPaymentDetails {
				attempt,
				failure_reason,
				..StoredPaymentDetails::new_unemitted(details(status, amount_msat))
			};
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
		}

		fn failed(attempt: u32, reason: PaymentFailureReason) -> LdkEvent {
			LdkEvent::PaymentFailed {
				payment_id: attempt_id(&hash(), attempt),
				payment_hash: Some(hash()),
				reason: Some(reason),
			}
		}

		fn failure(node: &crate::Node) -> Option<FailureProvenance> {
			node.payment_record(&record_id()).unwrap().unwrap().failure
		}

		/// The persisted record's attempt and reason, past every cache.
		fn persisted(
			store: &SharedBarrierTestStore,
		) -> (Option<u32>, PaymentStatus, Option<PaymentFailureReason>) {
			let key = record_id().encode_to_hex_str();
			let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
			let bytes = runtime.block_on(store.inner.read(PAYMENTS, "", &key)).unwrap();
			let record = StoredPaymentDetails::read(&mut &bytes[..]).unwrap();
			(record.attempt, record.details.status, record.failure_reason)
		}

		fn emitted_reasons(node: &crate::Node) -> Vec<Option<PaymentFailureReason>> {
			std::iter::from_fn(|| {
				let event = node.event_queue.next_event()?;
				node.runtime.block_on(node.event_queue.event_handled()).unwrap();
				Some(event)
			})
			.filter_map(|event| match event {
				Event::PaymentFailed { reason, .. } => Some(reason),
				_ => None,
			})
			.collect()
		}

		#[test]
		fn a_failure_of_an_attempt_the_build_failed_records_ldks_reason() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Failed, Some(0), 5_000, None);
			assert_eq!(failure(&node), Some(FailureProvenance::Recorded(None)));

			node.runtime.block_on(handler.handle_event(failed(0, NO_ROUTE))).unwrap();
			assert_eq!(failure(&node), Some(FailureProvenance::Recorded(Some(NO_ROUTE))));
			assert_eq!(persisted(&store), (Some(0), PaymentStatus::Failed, Some(NO_ROUTE)));
			assert_eq!(emitted_reasons(&node), vec![Some(NO_ROUTE)]);
		}

		#[test]
		fn a_failure_records_its_attempts_reason_with_that_attempts_amount() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Pending, Some(1), 6_000, None);
			assert_eq!(failure(&node), None);

			node.runtime.block_on(handler.handle_event(failed(1, NO_ROUTE))).unwrap();
			let record = node.payment_record(&record_id()).unwrap().unwrap();
			assert_eq!(record.details.amount_msat, Some(6_000));
			assert_eq!(record.failure, Some(FailureProvenance::Recorded(Some(NO_ROUTE))));

			// A late failure of the earlier attempt binds nothing.
			node.runtime.block_on(handler.handle_event(failed(0, REJECTED))).unwrap();
			assert_eq!(failure(&node), Some(FailureProvenance::Recorded(Some(NO_ROUTE))));
			assert_eq!(persisted(&store), (Some(1), PaymentStatus::Failed, Some(NO_ROUTE)));
		}

		#[test]
		fn an_older_code_send_bound_as_attempt_zero_records_ldks_reason() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Pending, None, 5_000, None);

			node.runtime.block_on(handler.handle_event(failed(0, REJECTED))).unwrap();
			assert_eq!(persisted(&store), (Some(0), PaymentStatus::Failed, Some(REJECTED)));
			assert_eq!(failure(&node), Some(FailureProvenance::Recorded(Some(REJECTED))));
		}

		#[test]
		fn an_older_code_failure_is_legacy() {
			let (node, _) = test_node_and_event_handler();
			seed(&node, PaymentStatus::Failed, None, 5_000, None);
			assert_eq!(failure(&node), Some(FailureProvenance::Legacy));
		}

		#[test]
		fn a_new_attempt_clears_the_reason() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Failed, Some(0), 5_000, Some(NO_ROUTE));

			let template = RepairTemplate {
				record: details(PaymentStatus::Pending, 7_000),
				invoice_amount_msat: None,
			};
			let outcome = node.runtime.block_on(node.payment_store.reserve(
				&template,
				Some(hash()),
				&node.tombstones,
				node.reservations.index(),
				&node.fail_stop,
				Vec::new,
			));
			assert_eq!(outcome.unwrap(), ReserveOutcome::Reserved { attempt: 1 });
			assert_eq!(persisted(&store), (Some(1), PaymentStatus::Pending, None));
			assert_eq!(failure(&node), None);
		}

		#[test]
		fn a_success_clears_the_reason() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Failed, Some(0), 5_000, Some(NO_ROUTE));
			let sent = LdkEvent::PaymentSent {
				payment_id: Some(attempt_id(&hash(), 0)),
				payment_preimage: PREIMAGE,
				payment_hash: hash(),
				amount_msat: None,
				fee_paid_msat: Some(7),
				bolt12_invoice: None,
			};
			node.runtime.block_on(handler.handle_event(sent)).unwrap();
			assert_eq!(persisted(&store), (Some(0), PaymentStatus::Succeeded, None));
		}

		#[test]
		fn a_repaired_success_clears_the_reason() {
			let store = SharedBarrierTestStore::new();
			let (node, _) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Failed, Some(0), 5_000, Some(NO_ROUTE));
			let fulfilled = RecentPaymentDetails::Fulfilled {
				payment_id: attempt_id(&hash(), 0),
				payment_hash: Some(hash()),
				fee_paid_msat: Some(7),
			};
			let template = RepairTemplate {
				record: details(PaymentStatus::Pending, 5_000),
				invoice_amount_msat: None,
			};
			let outcome = node.runtime.block_on(node.payment_store.reserve(
				&template,
				Some(hash()),
				&node.tombstones,
				node.reservations.index(),
				&node.fail_stop,
				|| vec![fulfilled],
			));
			assert_eq!(outcome.unwrap(), ReserveOutcome::Repaired { attempt: 0 });
			assert_eq!(persisted(&store), (Some(0), PaymentStatus::Succeeded, None));
		}

		#[test]
		fn a_reason_update_whose_write_fails_fail_stops_the_node() {
			for after_commit in [false, true] {
				for kind in [lightning::io::ErrorKind::Other, lightning::io::ErrorKind::TimedOut] {
					let store = SharedBarrierTestStore::new();
					let (node, handler) =
						node_and_event_handler_with_hooks(store.clone(), None, None);
					seed(&node, PaymentStatus::Failed, Some(0), 5_000, None);
					*store.payment_write_error.lock().unwrap() = kind;
					let flag = if after_commit {
						&store.fail_payment_writes_after_commit
					} else {
						&store.fail_payment_writes
					};
					flag.store(true, Ordering::SeqCst);

					assert!(node
						.runtime
						.block_on(handler.handle_event(failed(0, NO_ROUTE)))
						.is_err());
					let stop = node.fail_stop().expect("the reason update must fail-stop the node");
					assert_eq!(stop.operation, FailStopOperation::PaymentFailedWrite);
					assert!(matches!(stop.cause, FailStopCause::Io { kind: k, .. } if k == kind));
					let landed = after_commit.then_some(NO_ROUTE);
					assert_eq!(persisted(&store), (Some(0), PaymentStatus::Failed, landed));

					store.reset_faults();
					assert!(node
						.runtime
						.block_on(handler.handle_event(failed(0, NO_ROUTE)))
						.is_err());
					assert_eq!(persisted(&store), (Some(0), PaymentStatus::Failed, landed));
					assert_eq!(emitted_reasons(&node), Vec::new());
				}
			}
		}

		#[test]
		fn a_dropped_reason_update_fail_stops_the_node_as_cancelled() {
			let store = SharedBarrierTestStore::new();
			let (node, handler) = node_and_event_handler_with_hooks(store.clone(), None, None);
			seed(&node, PaymentStatus::Failed, Some(0), 5_000, None);
			let entered = Arc::new(tokio::sync::Notify::new());
			let release = Arc::new(tokio::sync::Notify::new());
			*store.payment_write_barrier.lock().unwrap() =
				Some((Arc::clone(&entered), Arc::clone(&release)));

			node.runtime.block_on(async {
				tokio::select! {
					_ = handler.handle_event(failed(0, NO_ROUTE)) => panic!("the write was held"),
					_ = entered.notified() => {},
				}
			});
			let stop = node.fail_stop().expect("a dropped write must fail-stop the node");
			assert_eq!(stop.operation, FailStopOperation::PaymentFailedWrite);
			assert_eq!(stop.cause, FailStopCause::Cancelled);
		}
	}

	#[cfg(not(feature = "uniffi"))]
	mod fail_stop_events {
		use std::sync::atomic::AtomicBool;

		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		use super::*;
		use crate::fail_stop::FailStopCause;
		use crate::logger::{LogRecord, LogWriter};
		use crate::FailStop;

		const PREIMAGE: PaymentPreimage = PaymentPreimage([0x41; 32]);
		const LOGGED_FAILURE: &str = "Failed to access payment store";

		fn hash() -> PaymentHash {
			PaymentHash(Sha256::hash(&PREIMAGE.0).to_byte_array())
		}

		fn record_id() -> PaymentId {
			PaymentId(hash().0)
		}

		/// Sets its flag once a payment store failure is logged.
		struct FailureLogged(Arc<AtomicBool>);

		impl LogWriter for FailureLogged {
			fn log<'a>(&self, record: LogRecord<'a>) {
				if record.args.to_string().contains(LOGGED_FAILURE) {
					self.0.store(true, Ordering::SeqCst);
				}
			}
		}

		/// What the handler saw: each cause, and whether the failure had been logged by then.
		#[derive(Default)]
		struct Seen {
			causes: Mutex<Vec<(FailStop, bool)>>,
		}

		fn node_with_recording_handler(
			store: SharedBarrierTestStore,
		) -> (crate::Node, EventHandler<Arc<Logger>>, Arc<Seen>) {
			let seen = Arc::new(Seen::default());
			let logged = Arc::new(AtomicBool::new(false));
			let handler_seen = Arc::clone(&seen);
			let handler_logged = Arc::clone(&logged);
			let handler = Box::new(move |stop: &FailStop| {
				let logged = handler_logged.load(Ordering::SeqCst);
				handler_seen.causes.lock().unwrap().push((stop.clone(), logged));
			});
			let (node, event_handler) = node_and_event_handler_with_hooks(
				store,
				Some(handler),
				Some(Arc::new(FailureLogged(logged))),
			);
			(node, event_handler, seen)
		}

		fn seed_pending(node: &crate::Node) {
			let kind = PaymentKind::Bolt11 {
				hash: hash(),
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			};
			let details = PaymentDetails::new(
				record_id(),
				kind,
				Some(5_000),
				None,
				PaymentDirection::Outbound,
				PaymentStatus::Pending,
			);
			let stored = StoredPaymentDetails {
				attempt: Some(0),
				..StoredPaymentDetails::new_unemitted(details)
			};
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
		}

		fn sent() -> LdkEvent {
			LdkEvent::PaymentSent {
				payment_id: Some(record_id()),
				payment_preimage: PREIMAGE,
				payment_hash: hash(),
				amount_msat: None,
				fee_paid_msat: Some(7),
				bolt12_invoice: None,
			}
		}

		fn failed() -> LdkEvent {
			LdkEvent::PaymentFailed {
				payment_id: record_id(),
				payment_hash: Some(hash()),
				reason: Some(PaymentFailureReason::RecipientRejected),
			}
		}

		fn status(node: &crate::Node) -> PaymentStatus {
			node.payment(&record_id()).unwrap().unwrap().status
		}

		/// Fails the event's payment write as `fault` says, and checks the node fail-stops on it
		/// once, before the failure is logged, and refuses the event's replay.
		fn fail_stops_on(
			event: LdkEvent, operation: FailStopOperation, after_commit: bool,
			kind: lightning::io::ErrorKind,
		) {
			let store = SharedBarrierTestStore::new();
			let (node, event_handler, seen) = node_with_recording_handler(store.clone());
			seed_pending(&node);
			*store.payment_write_error.lock().unwrap() = kind;
			let flag = if after_commit {
				&store.fail_payment_writes_after_commit
			} else {
				&store.fail_payment_writes
			};
			flag.store(true, Ordering::SeqCst);

			assert!(node.runtime.block_on(event_handler.handle_event(event.clone())).is_err());
			let stop = node.fail_stop().expect("the write's failure must fail-stop the node");
			assert_eq!(stop.operation, operation);
			assert_eq!(stop.record, crate::FailStopRecord::Payment(record_id()));
			assert!(matches!(stop.cause, FailStopCause::Io { kind: k, .. } if k == kind));
			assert_eq!(*seen.causes.lock().unwrap(), vec![(stop, false)]);
			assert_eq!(status(&node), PaymentStatus::Pending);

			store.reset_faults();
			assert!(node.runtime.block_on(event_handler.handle_event(event)).is_err());
			assert_eq!(seen.causes.lock().unwrap().len(), 1);
			assert_eq!(status(&node), PaymentStatus::Pending);
		}

		#[test]
		fn a_failed_success_write_fail_stops_the_node_before_it_logs() {
			for after_commit in [false, true] {
				for kind in [lightning::io::ErrorKind::Other, lightning::io::ErrorKind::TimedOut] {
					fail_stops_on(sent(), FailStopOperation::PaymentSentWrite, after_commit, kind);
				}
			}
		}

		#[test]
		fn a_failed_failure_write_fail_stops_the_node_before_it_logs() {
			for after_commit in [false, true] {
				for kind in [lightning::io::ErrorKind::Other, lightning::io::ErrorKind::TimedOut] {
					fail_stops_on(
						failed(),
						FailStopOperation::PaymentFailedWrite,
						after_commit,
						kind,
					);
				}
			}
		}

		#[test]
		fn a_dropped_success_write_fail_stops_the_node_as_cancelled() {
			let store = SharedBarrierTestStore::new();
			let (node, event_handler, seen) = node_with_recording_handler(store.clone());
			seed_pending(&node);
			let entered = Arc::new(tokio::sync::Notify::new());
			let release = Arc::new(tokio::sync::Notify::new());
			*store.payment_write_barrier.lock().unwrap() =
				Some((Arc::clone(&entered), Arc::clone(&release)));

			node.runtime.block_on(async {
				tokio::select! {
					_ = event_handler.handle_event(sent()) => panic!("the write was held"),
					_ = entered.notified() => {},
				}
			});
			let stop = node.fail_stop().expect("a dropped write must fail-stop the node");
			assert_eq!(stop.operation, FailStopOperation::PaymentSentWrite);
			assert_eq!(stop.cause, FailStopCause::Cancelled);
			assert_eq!(*seen.causes.lock().unwrap(), vec![(stop, false)]);
		}

		#[test]
		fn a_panicking_handler_on_the_event_path_still_stops_the_node() {
			let store = SharedBarrierTestStore::new();
			let handler = Box::new(|_: &FailStop| panic!("host handler panicked"));
			let (node, event_handler) =
				node_and_event_handler_with_hooks(store.clone(), Some(handler), None);
			seed_pending(&node);
			let (stopped, watch) = std::sync::mpsc::channel();
			*node.fail_stop.hooks.stopped.lock().unwrap() = Some(stopped);
			store.fail_payment_writes.store(true, Ordering::SeqCst);

			assert!(node.runtime.block_on(event_handler.handle_event(sent())).is_err());
			assert!(node.fail_stop().is_some());
			watch.recv_timeout(std::time::Duration::from_secs(120)).unwrap();
			assert!(!node.is_running.is_poisoned());
			assert!(!node.status().is_running);
		}

		#[test]
		fn a_fail_stopped_node_refuses_an_inbound_claim() {
			let store = SharedBarrierTestStore::new();
			let (node, event_handler, _) = node_with_recording_handler(store.clone());
			seed_pending(&node);
			store.fail_payment_writes.store(true, Ordering::SeqCst);
			assert!(node.runtime.block_on(event_handler.handle_event(failed())).is_err());
			store.reset_faults();

			let preimage = PaymentPreimage([0x42; 32]);
			let inbound_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
			let event = bolt11_claimable_event(
				PaymentId([0x43; 32]),
				inbound_hash,
				Some(preimage),
				PaymentSecret([0x44; 32]),
				90_000,
				None,
				0,
			);
			let _ = node.channel_manager.get_and_clear_needs_persistence();
			assert!(node.runtime.block_on(event_handler.handle_event(event)).is_err());
			assert!(!node.channel_manager.get_and_clear_needs_persistence());
			assert_eq!(node.payment(&PaymentId([0x43; 32])).unwrap(), None);
		}

		#[test]
		fn a_claim_paused_past_the_entry_check_never_reaches_ldk_once_stopped() {
			let store = SharedBarrierTestStore::new();
			let (node, event_handler, _) = node_with_recording_handler(store.clone());
			let preimage = PaymentPreimage([0x45; 32]);
			let inbound_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
			let event = bolt11_claimable_event(
				PaymentId([0x46; 32]),
				inbound_hash,
				Some(preimage),
				PaymentSecret([0x47; 32]),
				90_000,
				None,
				0,
			);
			let entered = Arc::new(tokio::sync::Notify::new());
			let release = Arc::new(tokio::sync::Notify::new());
			*store.index_write_barrier.lock().unwrap() =
				Some((Arc::clone(&entered), Arc::clone(&release)));
			let _ = node.channel_manager.get_and_clear_needs_persistence();

			let handled = node.runtime.block_on(async {
				let handling = event_handler.handle_event(event);
				tokio::pin!(handling);
				tokio::select! {
					_ = &mut handling => panic!("the index write was held"),
					_ = entered.notified() => {},
				}
				let error = lightning::io::Error::new(lightning::io::ErrorKind::Other, "injected");
				let _ = node
					.fail_stop
					.arm(FailStopOperation::PaymentFailedWrite, record_id())
					.observe::<()>(Err(error));
				release.notify_one();
				handling.await
			});
			assert!(handled.is_err());
			assert!(!node.channel_manager.get_and_clear_needs_persistence());
		}
	}

	mod attempts {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;

		use super::*;
		use crate::payment::attempt::{
			attempt_id, next_attempt, SendRefusal, FIRST_NUMBERED_ATTEMPT,
		};

		const PREIMAGE: PaymentPreimage = PaymentPreimage([0x31; 32]);

		fn hash() -> PaymentHash {
			PaymentHash(Sha256::hash(&PREIMAGE.0).to_byte_array())
		}

		fn bolt11_details(
			direction: PaymentDirection, status: PaymentStatus, amount_msat: Option<u64>,
		) -> PaymentDetails {
			let kind = PaymentKind::Bolt11 {
				hash: hash(),
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			};
			PaymentDetails::new(PaymentId(hash().0), kind, amount_msat, None, direction, status)
		}

		fn seed(node: &crate::Node, stored: StoredPaymentDetails) {
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
		}

		fn seed_attempt(node: &crate::Node, status: PaymentStatus, attempt: Option<u32>) {
			let details = bolt11_details(PaymentDirection::Outbound, status, Some(5_000));
			seed(
				node,
				StoredPaymentDetails { attempt, ..StoredPaymentDetails::new_unemitted(details) },
			);
		}

		fn failed(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentFailed {
				payment_id,
				payment_hash: Some(hash()),
				reason: Some(PaymentFailureReason::RecipientRejected),
			}
		}

		fn sent(payment_id: PaymentId) -> LdkEvent {
			LdkEvent::PaymentSent {
				payment_id: Some(payment_id),
				payment_preimage: PREIMAGE,
				payment_hash: hash(),
				amount_msat: None,
				fee_paid_msat: Some(7),
				bolt12_invoice: None,
			}
		}

		fn handle(node: &crate::Node, handler: &EventHandler<Arc<Logger>>, event: LdkEvent) {
			node.runtime.block_on(handler.handle_event(event)).unwrap();
		}

		fn record(node: &crate::Node) -> StoredPaymentDetails {
			node.runtime
				.block_on(node.payment_store.get_stored(&PaymentId(hash().0)))
				.unwrap()
				.unwrap()
		}

		fn take_events(node: &crate::Node) -> Vec<Event> {
			node.runtime.block_on(async {
				let mut events = Vec::new();
				while let Some(event) = node.event_queue.next_event() {
					events.push(event);
					node.event_queue.event_handled().await.unwrap();
				}
				events
			})
		}

		#[test]
		fn an_attempt_after_the_first_binds_its_events_to_the_record() {
			let (node, handler) = test_node_and_event_handler();
			seed_attempt(&node, PaymentStatus::Pending, Some(1));

			handle(&node, &handler, sent(attempt_id(&hash(), 1)));
			let stored = record(&node);
			assert_eq!(stored.details.status, PaymentStatus::Succeeded);
			assert_eq!(stored.attempt, Some(1));
			match take_events(&node).as_slice() {
				[Event::PaymentSuccessful { payment_id, .. }] => {
					assert_eq!(*payment_id, PaymentId(hash().0))
				},
				other => panic!("expected one PaymentSuccessful, got {:?}", other),
			}

			let (node, handler) = test_node_and_event_handler();
			seed_attempt(&node, PaymentStatus::Pending, Some(1));
			handle(&node, &handler, failed(attempt_id(&hash(), 1)));
			assert_eq!(record(&node).details.status, PaymentStatus::Failed);
			match take_events(&node).as_slice() {
				[Event::PaymentFailed { payment_id, .. }] => {
					assert_eq!(*payment_id, PaymentId(hash().0))
				},
				other => panic!("expected one PaymentFailed, got {:?}", other),
			}
		}

		#[test]
		fn a_replayed_failure_of_an_earlier_attempt_never_releases_the_next() {
			let (node, handler) = test_node_and_event_handler();
			seed_attempt(&node, PaymentStatus::Pending, Some(1));

			handle(&node, &handler, failed(attempt_id(&hash(), 0)));
			let stored = record(&node);
			assert_eq!((stored.details.status, stored.attempt), (PaymentStatus::Pending, Some(1)));
			assert!(take_events(&node).is_empty());
			assert_eq!(
				next_attempt(Some(&stored), None, FIRST_NUMBERED_ATTEMPT),
				Err(SendRefusal::InFlightOrSucceeded {
					attempt: 1,
					status: PaymentStatus::Pending
				})
			);

			handle(&node, &handler, sent(attempt_id(&hash(), 1)));
			assert_eq!(record(&node).details.status, PaymentStatus::Succeeded);
		}

		#[test]
		fn a_record_from_older_code_binds_its_failure_as_attempt_zero() {
			let (node, handler) = test_node_and_event_handler();
			seed_attempt(&node, PaymentStatus::Pending, None);

			handle(&node, &handler, failed(PaymentId(hash().0)));
			assert_eq!(record(&node).details.status, PaymentStatus::Failed);
			assert!(matches!(take_events(&node).as_slice(), [Event::PaymentFailed { .. }]));
		}

		#[test]
		fn an_outbound_event_never_changes_an_inbound_record_under_its_id() {
			let (node, handler) = test_node_and_event_handler();
			let inbound = StoredPaymentDetails::new_unemitted(bolt11_details(
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
				Some(5_000),
			));
			seed(&node, inbound.clone());

			handle(&node, &handler, failed(PaymentId(hash().0)));
			handle(&node, &handler, sent(PaymentId(hash().0)));
			assert_eq!(record(&node), inbound);
			assert!(take_events(&node).is_empty());
		}

		#[test]
		fn a_success_completes_a_record_with_no_amount() {
			let (node, handler) = test_node_and_event_handler();
			let details = bolt11_details(PaymentDirection::Outbound, PaymentStatus::Pending, None);
			seed(&node, StoredPaymentDetails::new_attempt(details, 0));

			handle(&node, &handler, sent(PaymentId(hash().0)));
			let stored = record(&node);
			assert_eq!(stored.details.status, PaymentStatus::Succeeded);
			assert_eq!(stored.details.amount_msat, None);
		}

		#[test]
		fn an_attempt_is_stored_under_the_hash_and_not_under_its_hand_off_id() {
			let (node, _handler) = test_node_and_event_handler();
			seed_attempt(&node, PaymentStatus::Pending, Some(1));
			let by_hash = node.payment(&PaymentId(hash().0)).unwrap().unwrap();
			assert_eq!(by_hash.status, PaymentStatus::Pending);
			assert_eq!(node.payment(&attempt_id(&hash(), 1)).unwrap(), None);
		}
	}
}
