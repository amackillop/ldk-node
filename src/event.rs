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
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Txid};
use lightning::blinded_path::message::NextMessageHop;
use lightning::chain::chaininterface::FundingCandidate;
use lightning::chain::transaction::OutPoint as LdkOutPoint;
use lightning::events::bump_transaction::BumpTransactionEvent;
#[cfg(not(feature = "uniffi"))]
use lightning::events::PaidBolt12Invoice;
use lightning::events::{
	ClosureReason, Event as LdkEvent, FundingInfo, InboundHTLCLocator as LdkInboundHtlcLocator,
	NegotiationFailureReason as LdkNegotiationFailureReason,
	OutboundHTLCLocator as LdkOutboundHtlcLocator, PaymentFailureReason, PaymentPurpose,
	ReplayEvent,
};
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
use crate::fee_estimator::ConfirmationTarget;
#[cfg(feature = "uniffi")]
use crate::ffi::PaidBolt12Invoice;
use crate::io::{
	EVENT_QUEUE_PERSISTENCE_KEY, EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE,
	EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::liquidity::LiquiditySource;
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::payment::asynchronous::om_mailbox::OnionMessageMailbox;
use crate::payment::asynchronous::static_invoice_store::StaticInvoiceStore;
use crate::payment::forwarding_store::{ForwardRecord, ForwardingStore};
use crate::payment::store::{
	Channel, PaymentDetails, PaymentDetailsUpdate, PaymentDirection, PaymentKind, PaymentStatus,
	StoredPaymentDetails, TransactionType,
};
use crate::payment::PaymentMetadata;
use crate::probing::Prober;
use crate::runtime::Runtime;
use crate::types::{
	ChainMonitor, CustomTlvRecord, DynStore, KeysManager, OnionMessenger, PaymentStore, Sweeper,
	Wallet,
};
use crate::wallet::provenance::{ChannelOutputRole, ChannelTxFacts, FactsRecordOutcome};
use crate::wallet::{
	closed_channel_tracked_rounds, funding_candidates, tracked_splice_rounds, SignedFundingRecord,
};
use crate::{
	apply_zero_conf_splice_min_depths, hex_utils, trusts_peer_0conf, BumpTransactionEventHandler,
	ChannelManager, Error, Graph, PeerInfo, PeerStore, UserChannelId,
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
	/// for.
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
	},
	/// A channel splice negotiation round with local inputs or outputs, or a fee bump of a
	/// splice's funding transaction, has failed.
	///
	/// A failed fee bump leaves the splice it meant to bump unaffected; in particular, the
	/// splice's in-flight funding transaction may still confirm.
	///
	/// This event is not emitted when only the counterparty contributes to a splice.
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
	},
	(9, SpliceNegotiationFailed) => {
		(1, channel_id, required),
		(3, counterparty_node_id, required),
		(5, user_channel_id, required),
		// TLV 7 (abandoned_funding_txo) may be set for LDK Node v0.7.
		(9, reason, upgradable_option),
		(11, parameters, upgradable_option),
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
		let _guard = self.operation_lock.lock().await;
		let next_queue = {
			let locked_queue = self.queue.lock().expect("lock");
			let mut next = locked_queue.clone();
			next.push_back(event);
			next
		};
		let data = EventQueueSerWrapper(&next_queue).encode();

		self.persist_queue(data).await?;

		*self.queue.lock().expect("lock") = next_queue;
		if let Some(waker) = self.waker.lock().expect("lock").take() {
			waker.wake();
		}
		Ok(())
	}

	/// Persists `event` (unless already published for `claim_id` in this process or already
	/// queued for a non-legacy `claim_id == payment_id`), runs `after_persist`, then publishes to
	/// memory and wakes waiters once persisted even if `after_persist` fails.
	pub(crate) async fn add_event_then<F, Fut, E>(
		&self, event: Event, claim_id: PaymentId, after_persist: F,
	) -> Result<(), EventQueueCommitError<E>>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<(), E>>,
	{
		let _guard = self.operation_lock.lock().await;

		let in_process = self.published_in_process_claims.lock().expect("lock").contains(&claim_id);
		let next_queue = {
			let locked_queue = self.queue.lock().expect("lock");
			let in_queue_exact = matches!(
				&event,
				Event::PaymentReceived { payment_id, payment_hash, amount_msat, .. }
					if *payment_id == claim_id
						&& locked_queue.iter().any(|queued| matches!(
							queued,
							Event::PaymentReceived {
								payment_id: q_id,
								payment_hash: q_hash,
								amount_msat: q_amt,
								..
							} if q_id == payment_id && q_hash == payment_hash && q_amt == amount_msat
						))
			);
			if in_process || in_queue_exact {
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
			// error may have committed `emitted_claim_ids`, so leaving memory behind disk would
			// drop `event`.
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

	pub(crate) fn next_event(&self) -> Option<Event> {
		let locked_queue = self.queue.lock().expect("lock");
		locked_queue.front().cloned()
	}

	pub(crate) async fn next_event_async(&self) -> Event {
		EventFuture { event_queue: Arc::clone(&self.queue), waker: Arc::clone(&self.waker) }.await
	}

	pub(crate) async fn event_handled(&self) -> Result<(), Error> {
		let _guard = self.operation_lock.lock().await;
		let next_queue = {
			let locked_queue = self.queue.lock().expect("lock");
			let mut next = locked_queue.clone();
			next.pop_front();
			next
		};
		let data = EventQueueSerWrapper(&next_queue).encode();

		self.persist_queue(data).await?;

		*self.queue.lock().expect("lock") = next_queue;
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
	bump_tx_event_handler: Arc<BumpTransactionEventHandler>,
	channel_manager: Arc<ChannelManager>,
	chain_monitor: Arc<ChainMonitor>,
	connection_manager: Arc<ConnectionManager<L>>,
	output_sweeper: Arc<Sweeper>,
	network_graph: Arc<Graph>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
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
	// Lock order: `claim_lock` -> `event_queue` -> `payment_store`.
	claim_lock: Arc<tokio::sync::Mutex<()>>,
}

impl<L: Deref + Clone + Sync + Send + 'static> EventHandler<L>
where
	L::Target: LdkLogger,
{
	pub fn new(
		event_queue: Arc<EventQueue<L>>, wallet: Arc<Wallet>,
		bump_tx_event_handler: Arc<BumpTransactionEventHandler>,
		channel_manager: Arc<ChannelManager>, chain_monitor: Arc<ChainMonitor>,
		connection_manager: Arc<ConnectionManager<L>>, output_sweeper: Arc<Sweeper>,
		network_graph: Arc<Graph>, liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
		payment_store: Arc<PaymentStore>, forwarding_store: Arc<ForwardingStore>,
		peer_store: Arc<PeerStore<L>>, keys_manager: Arc<KeysManager>,
		static_invoice_store: Option<StaticInvoiceStore>, onion_messenger: Arc<OnionMessenger>,
		om_mailbox: Option<Arc<OnionMessageMailbox>>, prober: Option<Arc<Prober>>,
		runtime: Arc<Runtime>, logger: L, config: Arc<Config>,
		pending_funding_fee_rates: Arc<Mutex<HashMap<u128, FeeRate>>>,
		claim_lock: Arc<tokio::sync::Mutex<()>>,
	) -> Self {
		Self {
			event_queue,
			wallet,
			bump_tx_event_handler,
			channel_manager,
			chain_monitor,
			connection_manager,
			output_sweeper,
			network_graph,
			liquidity_source,
			payment_store,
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
			claim_lock,
		}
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

	async fn fail_claimable_payment(
		&self, payment_id: PaymentId, payment_hash: &PaymentHash,
	) -> Result<(), ReplayEvent> {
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

	async fn resolve_inbound_payment_id_stored(
		&self, event_payment_id: Option<PaymentId>, payment_hash: &PaymentHash,
	) -> Result<(PaymentId, Option<StoredPaymentDetails>), ReplayEvent> {
		let legacy_id = PaymentId(payment_hash.0);
		let payment_id = event_payment_id.unwrap_or(legacy_id);

		let payment_info = self.payment_store.get_stored(&payment_id).await.map_err(|e| {
			log_error!(self.logger, "Failed to access payment store: {}", e);
			ReplayEvent()
		})?;
		if let Some(info) = payment_info {
			return Ok((payment_id, Some(info)));
		}

		if legacy_id != payment_id {
			let legacy_payment_info =
				self.payment_store.get_stored(&legacy_id).await.map_err(|e| {
					log_error!(self.logger, "Failed to access payment store: {}", e);
					ReplayEvent()
				})?;
			if let Some(info) = legacy_payment_info {
				return Ok((legacy_id, Some(info)));
			}
		}

		Ok((payment_id, None))
	}

	async fn resolve_inbound_payment_id(
		&self, event_payment_id: Option<PaymentId>, payment_hash: &PaymentHash,
	) -> Result<(PaymentId, Option<PaymentDetails>), ReplayEvent> {
		let (payment_id, stored) =
			self.resolve_inbound_payment_id_stored(event_payment_id, payment_hash).await?;
		Ok((payment_id, stored.map(|s| s.details)))
	}

	/// Cancels a splice whose funding transaction this node will not sign, so that LDK releases
	/// what it reserved for this node's contribution through `DiscardFunding` and surfaces the
	/// failure through `SpliceNegotiationFailed`, which also takes back the round's record once
	/// the round is gone from the channel's history.
	///
	/// A refusal means the splice is already beyond cancelling — LDK reset the round itself, or
	/// the channel is gone — in which case those reports are on their way regardless and there is
	/// nothing further to unwind.
	fn cancel_splice(&self, counterparty_node_id: PublicKey, channel_id: ChannelId) {
		if let Err(e) =
			self.channel_manager.cancel_funding_contributed(&channel_id, &counterparty_node_id)
		{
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

	pub async fn handle_event(&self, event: LdkEvent) -> Result<(), ReplayEvent> {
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
				let funding_transaction = self
					.wallet
					.create_funding_transaction(
						output_script.clone(),
						channel_amount,
						confirmation_target,
						locktime,
						fee_rate_override,
					)
					.await;
				match funding_transaction {
					Ok(final_tx) => {
						// LDK reports a transaction it took and then lets go, but not one it
						// never took. For the latter the wallet state held for the transaction
						// is returned here.
						let release_unused_funding = |tx: bitcoin::Transaction| async move {
							let inputs =
								tx.input.into_iter().map(|txin| txin.previous_output).collect();
							if let Err(e) =
								self.wallet.release_inputs_and_outputs(inputs, tx.output).await
							{
								log_error!(
									self.logger,
									"Failed to release the inputs of an unused funding transaction: {}",
									e
								);
							}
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
									release_unused_funding(final_tx).await;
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

						if result.is_err() {
							release_unused_funding(unused_tx).await;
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
					Err(err) => {
						log_error!(self.logger, "Failed to create funding transaction: {}", err);
						self.channel_manager
							.force_close_broadcasting_latest_txn(
								&temporary_channel_id,
								&counterparty_node_id,
								"Failed to create funding transaction".to_string(),
							)
							.unwrap_or_else(|e| {
								log_error!(self.logger, "Failed to force close channel after funding generation failed: {:?}", e);
								debug_assert!(false,
									"Failed to force close channel after funding generation failed"
								);
							});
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
				let (payment_id, mut payment_info) =
					self.resolve_inbound_payment_id(payment_id, &payment_hash).await?;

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
					let error_code = FailureCode::InvalidOnionPayload(Some((*tlv_type, 0)));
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
							self.channel_manager.claim_funds(preimage);
							return Ok(());
						}

						log_info!(
							self.logger,
							"Refused duplicate inbound payment from payment hash {} of {}msat",
							hex_utils::to_string(&payment_hash.0),
							amount_msat,
						);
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

						if let Err(e) = self.payment_store.insert(payment.clone()).await {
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

							if let Err(e) = self.payment_store.insert(payment).await {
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

							if let Err(e) = self.payment_store.insert(payment).await {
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

							if let Err(e) = self.payment_store.insert(payment).await {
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

							if let Err(e) = self.payment_store.insert(payment).await {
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
					self.channel_manager.claim_funds(preimage);
				} else {
					log_error!(
						self.logger,
						"Failed to claim payment with ID {}: preimage unknown.",
						payment_id,
					);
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
				let claim_guard = self.claim_lock.lock().await;
				let (payment_id, existing) =
					self.resolve_inbound_payment_id_stored(event_payment_id, &payment_hash).await?;
				log_info!(
					self.logger,
					"Claimed payment with ID {} from payment hash {} of {}msat.",
					payment_id,
					hex_utils::to_string(&payment_hash.0),
					amount_msat,
				);

				let claim_id = event_payment_id.unwrap_or(payment_id);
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
				};
				let payment_store = &self.payment_store;
				let logger = &self.logger;
				let result = self
					.event_queue
					.add_event_then(event, claim_id, || async move {
						match payment_store.update(update).await {
							Ok(DataStoreUpdateResult::Updated)
							| Ok(DataStoreUpdateResult::Unchanged) => {},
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
									})?;
							},
							Err(e) => {
								log_error!(
									logger,
									"Failed to update payment with ID {}: {}",
									payment_id,
									e
								);
								return Err(e);
							},
						}
						Ok(())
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

				let update = PaymentDetailsUpdate {
					hash: Some(Some(payment_hash)),
					preimage: Some(Some(payment_preimage)),
					fee_paid_msat: Some(fee_paid_msat),
					status: Some(PaymentStatus::Succeeded),
					..PaymentDetailsUpdate::new(payment_id)
				};

				match self.payment_store.update(update).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to access payment store: {}", e);
						return Err(ReplayEvent());
					},
				};

				match self.payment_store.get(&payment_id).await {
					Ok(Some(payment)) => {
						let amount_msat = payment.amount_msat.expect(
							"outbound payments should record their amount before they can succeed",
						);
						log_info!(
							self.logger,
							"Successfully sent payment of {}msat{} with payment hash {}",
							amount_msat,
							if let Some(fee) = fee_paid_msat {
								format!(" (fee {} msat)", fee)
							} else {
								"".to_string()
							},
							hex_utils::to_string(&payment_hash.0),
						);
					},
					Ok(None) => {},
					Err(e) => {
						log_error!(
							self.logger,
							"Failed to read payment {} for success logging: {}",
							payment_id,
							e
						);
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
					Ok(_) => return Ok(()),
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
			},
			LdkEvent::PaymentFailed { payment_id, payment_hash, reason, .. } => {
				let mut ignore_late_failure = false;
				self.payment_store
					.mutate(&payment_id, |current| {
						let current = current?;
						// LDK may emit PaymentFailed after PaymentSent. Ignore the entire late
						// failure so it cannot alter payment metadata or emit a contradictory event.
						if current.direction == PaymentDirection::Outbound
							&& current.kind.is_lightning_payment()
							&& current.status == PaymentStatus::Succeeded
						{
							ignore_late_failure = true;
							return None;
						}
						let mut updated = current.clone();
						let update = PaymentDetailsUpdate {
							hash: Some(payment_hash),
							status: Some(PaymentStatus::Failed),
							..PaymentDetailsUpdate::new(payment_id)
						};
						updated.update(update).then_some(updated)
					})
					.await
					.map_err(|e| {
						log_error!(self.logger, "Failed to access payment store: {}", e);
						ReplayEvent()
					})?;

				if ignore_late_failure {
					log_info!(
						self.logger,
						"Ignoring late payment failure for already-succeeded payment with ID {}.",
						payment_id
					);
					return Ok(());
				}

				// An unchanged or absent record must still emit the event, including on replay
				// after the payment update succeeded but event-queue persistence failed.
				log_info!(
					self.logger,
					"Failed to send payment with ID {} due to {:?}.",
					payment_id,
					reason
				);
				let event = Event::PaymentFailed { payment_id, payment_hash, reason };
				match self.event_queue.add_event(event).await {
					Ok(_) => return Ok(()),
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
			LdkEvent::HTLCHandlingFailed { failure_type, .. } => {
				self.liquidity_source
					.lsps2_service()
					.handle_htlc_handling_failed(failure_type)
					.await;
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
							skimmed_fee_msat.unwrap_or(0),
							&prev_htlcs,
						)
						.await;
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
					if let Err(e) =
						apply_zero_conf_splice_min_depths(&self.channel_manager, channel, trusted)
					{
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
					let tracked_rounds =
						self.tracked_splice_rounds(counterparty_node_id, channel_id);
					if let Err(e) = self
						.wallet
						.resolve_promoted_splice_round(
							channel_id,
							funding_txo.txid,
							tracked_rounds.as_deref(),
						)
						.await
					{
						log_error!(
							self.logger,
							"Failed to resolve the funding payments of channel {} as splice round \
							{} locked: {}",
							channel_id,
							funding_txo.txid,
							e,
						);
						return Err(ReplayEvent());
					}
				}

				self.liquidity_source
					.lsps2_service()
					.handle_channel_ready(user_channel_id, &channel_id, &counterparty_node_id)
					.await;

				let event = Event::ChannelReady {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id: Some(counterparty_node_id),
					funding_txo,
				};
				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
			},
			LdkEvent::ChannelClosed {
				channel_id,
				reason,
				user_channel_id,
				counterparty_node_id,
				channel_funding_txo,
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
				if let Err(e) = self
					.wallet
					.resolve_closed_channel_splice_rounds(channel_id, &tracked_rounds)
					.await
				{
					log_error!(
						self.logger,
						"Failed to resolve the funding payments of channel {} at its close: {}",
						channel_id,
						e,
					);
					return Err(ReplayEvent());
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

				let event = Event::ChannelClosed {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					reason: Some(reason),
				};

				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};

				// We only tell the LSPS2 service once the event can't be replayed anymore, as it
				// would otherwise fail the HTLCs of a payment retried in the meantime.
				self.liquidity_source
					.lsps2_service()
					.handle_channel_closed(user_channel_id, channel_id, &counterparty_node_id)
					.await;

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
						self.wallet.drop_abandoned_splice_rounds(channel_id, &tracked_rounds).await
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

				let (inputs, outputs) = match funding_info {
					FundingInfo::Tx { transaction } => (
						transaction.input.into_iter().map(|txin| txin.previous_output).collect(),
						transaction.output,
					),
					FundingInfo::Contribution { inputs, outputs } => (
						inputs,
						outputs
							.into_iter()
							.map(|script_pubkey| bitcoin::TxOut {
								value: bitcoin::Amount::ZERO,
								script_pubkey,
							})
							.collect(),
					),
					// The funding transaction of a channel LDK left to this node to broadcast, or
					// a splice round this node contributed nothing to. The event does not say what
					// the transaction spent, but the wallet recorded that for one it built.
					FundingInfo::OutPoint { outpoint } => {
						(self.wallet.locked_funding_inputs(&outpoint.txid).await, Vec::new())
					},
				};
				if !inputs.is_empty() || !outputs.is_empty() {
					log_info!(
						self.logger,
						"Reclaiming unused wallet state from channel {} funding",
						channel_id,
					);
					if let Err(e) = self.wallet.release_inputs_and_outputs(inputs, outputs).await {
						log_error!(self.logger, "Failed reclaiming unused wallet state: {}", e);
						return Err(ReplayEvent());
					}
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
					.await;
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

				self.bump_tx_event_handler.handle_event(&bte).await;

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
			} => match self.wallet.sign_owned_inputs(unsigned_transaction) {
				Ok(partially_signed_tx) => {
					// Record the splice round before handing our signatures to LDK:
					// `funding_transaction_signed` releases them to the counterparty, after which
					// either party may broadcast — and wallet sync could observe the transaction
					// before this node has recorded what it is. The round's place in the channel's
					// splice history is written from that history, and the round's broadcast adds
					// nothing to it. On a failed write, replay rather than proceed unrecorded: LDK
					// re-offers the event in-session and regenerates it across restarts while the
					// transaction is unsigned.
					let candidates = self.pending_splice_rounds(counterparty_node_id, channel_id);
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
						self.cancel_splice(counterparty_node_id, channel_id);
						return Ok(());
					}
					match self.channel_manager.funding_transaction_signed(
						&channel_id,
						&counterparty_node_id,
						partially_signed_tx,
					) {
						Ok(()) => {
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
							self.cancel_splice(counterparty_node_id, channel_id);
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
					self.cancel_splice(counterparty_node_id, channel_id);
				},
			},
			LdkEvent::SpliceNegotiated {
				channel_id,
				user_channel_id,
				counterparty_node_id,
				new_funding_txo,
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

				let event = Event::SpliceNegotiated {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					new_funding_txo,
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
					if let Err(e) =
						self.wallet.drop_abandoned_splice_rounds(channel_id, &tracked_rounds).await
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

				let parameters =
					contribution.as_ref().map(|c| SpliceParameters::from(c.contribution()));
				let event = Event::SpliceNegotiationFailed {
					channel_id,
					user_channel_id: UserChannelId(user_channel_id),
					counterparty_node_id,
					reason: Some(reason.into()),
					parameters,
				};

				match self.event_queue.add_event(event).await {
					Ok(_) => {},
					Err(e) => {
						log_error!(self.logger, "Failed to push to event queue: {}", e);
						return Err(ReplayEvent());
					},
				};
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
mod tests {
	use std::collections::VecDeque;
	use std::str::FromStr;
	use std::sync::atomic::{AtomicU16, Ordering};
	use std::time::Duration;

	use lightning::ln::outbound_payment::RecipientOnionFields;
	use lightning::util::test_utils::TestLogger;
	use lightning::util::wallet_utils::Wallet as LdkWallet;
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

		let bump_tx_event_handler = Arc::new(BumpTransactionEventHandler::new(
			Arc::clone(&node.tx_broadcaster),
			Arc::new(LdkWallet::new(Arc::clone(&node.wallet), Arc::clone(&node.logger))),
			Arc::clone(&node.keys_manager),
			Arc::clone(&node.logger),
		));
		let event_handler = EventHandler::new(
			Arc::clone(&node.event_queue),
			Arc::clone(&node.wallet),
			bump_tx_event_handler,
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.connection_manager),
			Arc::clone(&node.output_sweeper),
			Arc::clone(&node.network_graph),
			Arc::clone(&node.liquidity_source),
			Arc::clone(&node.payment_store),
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
			Arc::clone(&node.claim_lock),
		);
		(node, event_handler)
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
			(1, Some(allowing_metadata.clone()), MAX_TOTAL_OPENING_FEE_MSAT, false),
			(2, Some(allowing_metadata), MAX_TOTAL_OPENING_FEE_MSAT + 1, true),
			(3, None, 1, true),
		];
		for (hash_byte, payment_metadata, counterparty_skimmed_fee_msat, expect_refusal) in cases {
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

			if expect_refusal {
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
			})
		);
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

	#[derive(Clone)]
	struct ClaimReplayTestStore {
		inner: Arc<InMemoryStore>,
		fail_event_writes: Arc<std::sync::atomic::AtomicBool>,
		fail_event_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		fail_payment_writes: Arc<std::sync::atomic::AtomicBool>,
		fail_payment_writes_after_commit: Arc<std::sync::atomic::AtomicBool>,
		event_write_barrier:
			Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>,
	}

	impl ClaimReplayTestStore {
		fn new() -> Self {
			Self {
				inner: Arc::new(InMemoryStore::new()),
				fail_event_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_event_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_payment_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
				fail_payment_writes_after_commit: Arc::new(std::sync::atomic::AtomicBool::new(
					false,
				)),
				event_write_barrier: Arc::new(Mutex::new(None)),
			}
		}

		fn reset_faults(&self) {
			self.fail_event_writes.store(false, Ordering::SeqCst);
			self.fail_event_writes_after_commit.store(false, Ordering::SeqCst);
			self.fail_payment_writes.store(false, Ordering::SeqCst);
			self.fail_payment_writes_after_commit.store(false, Ordering::SeqCst);
		}
	}

	impl KVStore for ClaimReplayTestStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + Send + 'static {
			self.inner.read(primary_namespace, secondary_namespace, key)
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + Send + 'static {
			let is_events = primary_namespace == EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE
				&& secondary_namespace == EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE
				&& key == EVENT_QUEUE_PERSISTENCE_KEY;
			let is_payments =
				primary_namespace == crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE;
			let fail_before = (is_events && self.fail_event_writes.load(Ordering::SeqCst))
				|| (is_payments && self.fail_payment_writes.load(Ordering::SeqCst));
			let fail_after = (is_events
				&& self.fail_event_writes_after_commit.load(Ordering::SeqCst))
				|| (is_payments && self.fail_payment_writes_after_commit.load(Ordering::SeqCst));
			let barrier = if is_events {
				self.event_write_barrier.lock().expect("lock").take()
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
						"injected write failure",
					));
				}
				inner.write(&primary, &secondary, &key, buf).await?;
				if fail_after {
					return Err(lightning::io::Error::new(
						lightning::io::ErrorKind::Other,
						"injected ambiguous post-commit write failure",
					));
				}
				Ok(())
			}
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> impl Future<Output = Result<(), lightning::io::Error>> + Send + 'static {
			self.inner.remove(primary_namespace, secondary_namespace, key, lazy)
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + Send + 'static {
			self.inner.list(primary_namespace, secondary_namespace)
		}
	}

	impl lightning::util::persist::PaginatedKVStore for ClaimReplayTestStore {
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
		store: ClaimReplayTestStore,
	) -> (crate::Node, EventHandler<Arc<Logger>>) {
		use crate::entropy::NodeEntropy;

		let mut config = Config::default();
		config.network = bitcoin::Network::Regtest;
		let mut builder = crate::Builder::from_config(config);
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();
		let node = builder.build_with_store(entropy, store).unwrap();

		let bump_tx_event_handler = Arc::new(BumpTransactionEventHandler::new(
			Arc::clone(&node.tx_broadcaster),
			Arc::new(LdkWallet::new(Arc::clone(&node.wallet), Arc::clone(&node.logger))),
			Arc::clone(&node.keys_manager),
			Arc::clone(&node.logger),
		));
		let event_handler = EventHandler::new(
			Arc::clone(&node.event_queue),
			Arc::clone(&node.wallet),
			bump_tx_event_handler,
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.connection_manager),
			Arc::clone(&node.output_sweeper),
			Arc::clone(&node.network_graph),
			Arc::clone(&node.liquidity_source),
			Arc::clone(&node.payment_store),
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
			Arc::clone(&node.claim_lock),
		);
		(node, event_handler)
	}

	fn bolt11_claimed_event(
		payment_id: PaymentId, payment_hash: PaymentHash, preimage: Option<PaymentPreimage>,
		payment_secret: lightning_types::payment::PaymentSecret, amount_msat: u64,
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
	fn payment_claimed_emits_once_and_skips_matching_replay() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use lightning::blinded_path::payment::{Bolt12OfferContext, Bolt12RefundContext};
		use lightning::offers::invoice_request::InvoiceRequestFields;
		use lightning::offers::offer::OfferId;
		use lightning_types::payment::PaymentSecret;

		let store = ClaimReplayTestStore::new();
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
			}),
		);
		node.event_handled().unwrap();

		let (restarted, restarted_handler) = node_and_event_handler_with_store(store);
		for replay in [ev, b12_offer_ev, b12_refund_ev, spont_ev, keysend_on_b11_ev] {
			restarted.runtime.block_on(restarted_handler.handle_event(replay)).unwrap();
		}
		assert_eq!(restarted.next_event(), None);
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
	fn payment_claimed_upgrade_and_downgrade_reupgrade_emit_once_then_skip() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning_types::payment::PaymentSecret;

		let store = ClaimReplayTestStore::new();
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

	#[test]
	fn payment_claimed_repeated_in_process_replays_while_store_fails_queue_once() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning_types::payment::PaymentSecret;

		let store = ClaimReplayTestStore::new();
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
		use lightning_types::payment::PaymentSecret;

		// (a) Cached-Pending update commits remotely then errors; process stays alive and recovers.
		let store = ClaimReplayTestStore::new();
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
		use lightning_types::payment::PaymentSecret;

		#[derive(Clone, Copy, Debug)]
		enum Shape {
			Normal,
			Legacy,
		}
		#[derive(Clone, Copy, Debug)]
		enum Target {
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
			for target in [Target::Events, Target::Payments] {
				for fault in [Fault::BeforeCommit, Fault::AfterCommit, Fault::CrashAfterCommit] {
					for ack in [AckTiming::BeforeReplay, AckTiming::AfterReplay] {
						seed = seed.wrapping_add(1);
						let store = ClaimReplayTestStore::new();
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
						};

						match (target, fault) {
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
							(
								Shape::Normal,
								Target::Events,
								Fault::CrashAfterCommit,
								AckTiming::BeforeReplay,
							) => 2,
							(Shape::Legacy, Target::Events, Fault::CrashAfterCommit, _) => 2,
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
		let store = ClaimReplayTestStore::new();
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
		use lightning_types::payment::PaymentSecret;

		let store = ClaimReplayTestStore::new();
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
			}),
		);
		restarted.event_handled().unwrap();

		let (restarted2, restarted2_handler) = node_and_event_handler_with_store(store);
		restarted2.runtime.block_on(restarted2_handler.handle_event(pending_ev)).unwrap();
		assert_eq!(restarted2.next_event(), None);
	}

	#[test]
	fn remove_payment_serializes_with_in_flight_claim() {
		use bitcoin::hashes::sha256::Hash as Sha256;
		use bitcoin::hashes::Hash;
		use lightning_types::payment::PaymentSecret;

		let store = ClaimReplayTestStore::new();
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
}
