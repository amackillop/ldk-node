// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Holds a payment handler allowing to send and receive on-chain payments.

use std::sync::{Arc, RwLock};

use bitcoin::{Address, BlockHash, OutPoint, Txid};
use lightning::ln::channelmanager::PaymentId;

use crate::config::Config;
use crate::error::Error;
use crate::fail_stop::FailStopCell;
use crate::ffi::{maybe_map_fee_rate, maybe_map_fee_rate_opt, FfiFeeRate};
use crate::liquidity::LiquiditySource;
use crate::logger::{log_info, LdkLogger, Logger};
use crate::payment::ConfirmationStatus;
use crate::runtime::Runtime;
use crate::types::{ChannelManager, SpliceContribution, Wallet};
pub use crate::wallet::self_split::{
	SplitSkipReason, SplitUtxosOutcome, SplitUtxosPolicy, MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB,
	MAX_SPLIT_OUTPUT_COUNT, MIN_SPLIT_OUTPUT_COUNT, MIN_SPLIT_OUTPUT_SATS,
};
use crate::wallet::{OnchainSendAmount, PreparedSendAmount};

/// Caller-supplied durable operation identifier for a prepared direct on-chain send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OnchainOperationId {
	/// Caller's payment identifier.
	pub payment_id: PaymentId,
	/// Monotonically increasing attempt counter for `payment_id`.
	pub version: u32,
}

/// Amount and fee an on-chain send or splice-out would have if made now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OnchainSendEstimate {
	/// Value the destination would receive, in satoshis.
	pub amount_sats: u64,
	/// Estimated transaction fee, in satoshis.
	pub fee_sats: u64,
}

/// Metadata of a signed, persisted direct on-chain transaction ready for idempotent broadcast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PreparedOnchainTx {
	/// The signed transaction's identifier.
	pub txid: Txid,
	/// Amount sent to the destination address, in satoshis.
	pub amount_sats: u64,
	/// Transaction fee, in satoshis.
	pub fee_sats: u64,
	/// Resolved fee rate used to build the transaction, in sat/kWu.
	pub feerate_sat_per_kwu: u64,
}

/// Outcome of [`OnchainPayment::prepare_bump_fee_rbf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum DirectBumpOutcome {
	/// The replacement transaction was signed, validated, persisted, and applied to the wallet
	/// unless already resolved or blocked by a conflict or missing parent, without broadcasting.
	Prepared(PreparedOnchainTx),
	/// The requested fee rate was below the minimum required for replacement under BIP 125.
	FeeRateTooLow {
		/// Lower bound on the required fee rate, in sat/kWu.
		///
		/// Reflects the minimum known at the check that refused this request; a retry at this
		/// rate may still require a higher rate once built (for example, if dropping a change
		/// output triggers BIP 125 Rule 4).
		min_fee_rate_sat_per_kwu: u64,
	},
}

/// Outcome of [`OnchainPayment::broadcast_prepared_onchain_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PreparedBroadcastOutcome {
	/// The prepared transaction was queued for broadcast.
	Broadcast {
		/// The transaction identifier that was queued for broadcast.
		txid: Txid,
	},
	/// The prepared transaction was not broadcast because it is already resolved, conflicts with
	/// a canonical transaction, or is missing a known parent.
	Skipped {
		/// The transaction identifier that was skipped.
		txid: Txid,
	},
}

/// Outcome of [`Node::bump_splice_out_fee`].
///
/// [`Node::bump_splice_out_fee`]: crate::Node::bump_splice_out_fee
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpliceBumpOutcome {
	/// The replacement contribution was handed off to LDK for negotiation.
	Bumped(SpliceContribution),
	/// The requested fee rate was below the minimum required to replace the pending splice.
	FeeRateTooLow {
		/// Minimum required fee rate, in sat/kWu.
		min_fee_rate_sat_per_kwu: u64,
	},
	/// Another splice or RBF negotiation is already active or queued on the channel.
	NegotiationInProgress,
	/// The channel has no eligible unconfirmed pure splice-out candidate to bump.
	NotBumpable,
}

/// An unspent output of the on-chain wallet, as returned by [`OnchainPayment::list_unspent`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct UnspentOutput {
	/// The outpoint identifying this output.
	pub outpoint: OutPoint,
	/// The output's value, in satoshis.
	pub value_sats: u64,
	/// Whether and where the transaction creating this output has confirmed.
	pub confirmation_status: ConfirmationStatus,
	/// Whether this output is locked for an in-flight funding or splice transaction.
	pub is_locked: bool,
	/// Whether this output belongs to the wallet's internal keychain (change or sweeps) rather
	/// than an external receive address.
	pub is_internal: bool,
}

/// Where a transaction known to the on-chain wallet stands on chain, as returned by
/// [`OnchainPayment::tx_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum OnchainTxStatus {
	/// Neither this transaction nor any transaction conflicting with it has confirmed.
	Unconfirmed,
	/// This transaction confirmed in the best chain.
	Confirmed {
		/// The height of the block that confirmed it.
		height: u32,
		/// The hash of the block that confirmed it.
		block_hash: BlockHash,
		/// The number of confirmations it has at the wallet's best block.
		confirmations: u32,
	},
	/// A transaction spending an input of this transaction (or of an unconfirmed ancestor)
	/// confirmed in the best chain.
	Conflicted {
		/// The conflicting transaction that confirmed.
		by: Txid,
		/// The height of the block that confirmed it.
		height: u32,
	},
}

/// Net balance effect, fee, and canonical status of a wallet transaction as returned by
/// [`OnchainPayment::tx_wallet_delta`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct WalletTxDelta {
	/// Sum of wallet-owned inputs spent by the transaction, in satoshis.
	pub sent_sats: u64,
	/// Sum of outputs paying to this wallet, in satoshis.
	pub received_sats: u64,
	/// Exact fee in satoshis when all spent prevouts are known, or `None` otherwise.
	pub fee_sats: Option<u64>,
	/// Whether the transaction is currently canonical in the wallet's chain view.
	pub is_canonical: bool,
}

/// A payment handler allowing to send and receive on-chain payments.
///
/// Should be retrieved by calling [`Node::onchain_payment`].
///
/// [`Node::onchain_payment`]: crate::Node::onchain_payment
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct OnchainPayment {
	wallet: Arc<Wallet>,
	channel_manager: Arc<ChannelManager>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	fail_stop: Arc<FailStopCell>,
	runtime: Arc<Runtime>,
	logger: Arc<Logger>,
}

impl OnchainPayment {
	#[allow(clippy::too_many_arguments)]
	pub(crate) fn new(
		wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		liquidity_source: Arc<LiquiditySource<Arc<Logger>>>, config: Arc<Config>,
		is_running: Arc<RwLock<bool>>, fail_stop: Arc<FailStopCell>, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Self {
		Self {
			wallet,
			channel_manager,
			liquidity_source,
			config,
			is_running,
			fail_stop,
			runtime,
			logger,
		}
	}

	pub(crate) async fn send_to_address_inner(
		&self, address: &bitcoin::Address, amount_sats: u64, fee_rate: Option<bitcoin::FeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<Txid, Error> {
		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let send_amount =
			OnchainSendAmount::ExactRetainingReserve { amount_sats, cur_anchor_reserve_sats };
		self.wallet.send_to_address(address, send_amount, fee_rate, min_confirmations).await
	}

	fn retained_reserve_sats(&self, retain_reserves: bool) -> u64 {
		if retain_reserves {
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config)
		} else {
			0
		}
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl OnchainPayment {
	/// Retrieve a new on-chain/funding address.
	pub fn new_address(&self) -> Result<Address, Error> {
		let funding_address = self.runtime.block_on(self.wallet.get_new_address())?;
		log_info!(self.logger, "Generated new funding address: {}", funding_address);
		Ok(funding_address)
	}

	/// Returns the unspent outputs of the on-chain wallet, confirmed and unconfirmed, including
	/// those currently locked for an in-flight funding or splice transaction.
	pub fn list_unspent(&self) -> Vec<UnspentOutput> {
		self.wallet.list_unspent()
	}

	/// Returns where a transaction known to the on-chain wallet stands on chain, or `None` if the
	/// wallet has no record of `txid`.
	///
	/// Replaced and evicted transactions remain in the wallet's transaction graph, so each version
	/// of an RBF replacement can be queried by its own [`Txid`]: an unconfirmed replacement leaves
	/// the replaced version [`OnchainTxStatus::Unconfirmed`] until a conflicting transaction
	/// confirms.
	pub fn tx_status(&self, txid: &Txid) -> Option<OnchainTxStatus> {
		self.wallet.tx_status(txid)
	}

	/// Returns the wallet-side balance delta, exact fee if all prevouts are known, and canonical
	/// status of `txid`, or `None` if no full transaction is in the wallet's graph.
	pub fn tx_wallet_delta(&self, txid: &Txid) -> Option<WalletTxDelta> {
		self.wallet.tx_wallet_delta(txid)
	}

	/// Returns the height of the wallet's latest checkpoint, matching [`OnchainPayment::tx_status`].
	pub fn best_block_height(&self) -> u32 {
		self.wallet.latest_checkpoint_height()
	}

	/// Builds, signs, and persists a direct on-chain send without immediately enqueuing a
	/// broadcast.
	///
	/// Persisting the prepared record and payment/tracker entries commits the send so a later
	/// chain-tip update may rebroadcast it and it cannot be cancelled. Calling again with the
	/// same `op_id` and matching parameters is idempotent and ensures the transaction is applied
	/// to the wallet and payment stores. Mismatched parameters fail with
	/// [`crate::NodeError::PreparedOnchainTxMismatch`].
	pub fn prepare_send_to_address(
		&self, op_id: OnchainOperationId, address: &bitcoin::Address, amount_sats: u64,
		fee_rate: Option<FfiFeeRate>, min_confirmations: Option<u32>,
	) -> Result<PreparedOnchainTx, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let send_amount = PreparedSendAmount::Exact { amount_sats, cur_anchor_reserve_sats };
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.runtime.block_on(self.wallet.prepare_send_to_address(
			op_id,
			address,
			send_amount,
			fee_rate_opt,
			min_confirmations,
		))
	}

	/// Builds, signs, and persists a direct drain send without retaining anchor reserves or
	/// immediately enqueuing a broadcast.
	///
	/// Persisting the prepared record and payment/tracker entries commits the send so a later
	/// chain-tip update may rebroadcast it and it cannot be cancelled. Calling again with the
	/// same `op_id` and matching parameters is idempotent and ensures the transaction is applied
	/// to the wallet and payment stores. Mismatched parameters fail with
	/// [`crate::NodeError::PreparedOnchainTxMismatch`].
	pub fn prepare_send_all_to_address(
		&self, op_id: OnchainOperationId, address: &bitcoin::Address, fee_rate: Option<FfiFeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<PreparedOnchainTx, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.runtime.block_on(self.wallet.prepare_send_to_address(
			op_id,
			address,
			PreparedSendAmount::AllDrainingReserve,
			fee_rate_opt,
			min_confirmations,
		))
	}

	/// Builds, signs, and persists an RBF replacement for an unconfirmed direct on-chain send
	/// without immediately enqueuing a broadcast.
	///
	/// Persisting the prepared record and payment/tracker entries commits the replacement so a
	/// later chain-tip update may rebroadcast it and it cannot be cancelled.
	///
	/// `replaces_txids` lists all prior versions of the direct send, oldest first, and must not
	/// be empty. The latest canonical unconfirmed version is bumped, keeping an output of exactly
	/// `recipient_amount_sats` to `recipient_address`, which that version must already pay, while
	/// respecting anchor reserves and BIP 125 Rules 3 and 4 for transactions known to the wallet
	/// (the wallet cannot observe an unconfirmed child created by a recipient).
	/// Targets with an in-view unconfirmed descendant or a locked output are refused with
	/// [`crate::NodeError::InvalidPaymentId`].
	///
	/// Calling again with the same `op_id` and matching parameters is idempotent and ensures the
	/// replacement is applied to the wallet and payment stores unless already resolved or blocked
	/// by a conflict or missing parent. Mismatched parameters fail with
	/// [`crate::NodeError::PreparedOnchainTxMismatch`].
	pub fn prepare_bump_fee_rbf(
		&self, op_id: OnchainOperationId, replaces_txids: Vec<Txid>,
		recipient_address: &bitcoin::Address, recipient_amount_sats: u64, fee_rate: FfiFeeRate,
		min_confirmations: Option<u32>,
	) -> Result<DirectBumpOutcome, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let fee_rate = maybe_map_fee_rate(fee_rate);
		self.runtime.block_on(self.wallet.prepare_bump_fee_rbf(
			op_id,
			replaces_txids,
			recipient_address,
			recipient_amount_sats,
			fee_rate,
			cur_anchor_reserve_sats,
			min_confirmations,
		))
	}

	/// Reads the metadata of a prepared direct on-chain transaction, if persisted.
	///
	/// Callable before [`crate::Node::start`] and after a fail-stop.
	pub fn prepared_onchain_tx(
		&self, op_id: OnchainOperationId,
	) -> Result<Option<PreparedOnchainTx>, Error> {
		self.runtime.block_on(self.wallet.prepared_onchain_tx(op_id))
	}

	/// Ensures a prepared direct on-chain transaction is recorded in the wallet and payment
	/// stores, then queues it for broadcast unless already resolved or blocked by a conflict,
	/// bump-reserved input, or missing parent.
	///
	/// Callable before [`crate::Node::start`]. Refused with [`crate::NodeError::FailStopped`]
	/// once the node has fail-stopped, or [`crate::NodeError::NotRunning`] if channel liveness
	/// is no longer attached.
	pub fn broadcast_prepared_onchain_tx(
		&self, op_id: OnchainOperationId,
	) -> Result<PreparedBroadcastOutcome, Error> {
		self.fail_stop.admit()?;
		self.runtime.block_on(self.wallet.broadcast_prepared_onchain_tx(op_id))
	}

	/// Send an on-chain payment to the given address.
	///
	/// This will respect any on-chain reserve we need to keep, i.e., won't allow to cut into
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`].
	///
	/// If `fee_rate` is set it will be used on the resulting transaction. Otherwise we'll retrieve
	/// a reasonable estimate from the configured chain source.
	///
	/// If `min_confirmations` is set and greater than `0`, only outputs with at least that many
	/// confirmations are eligible to be spent (pass `Some(1)` to exclude unconfirmed outputs).
	/// `None` or `Some(0)` imposes no confirmation minimum.
	///
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`]: crate::BalanceDetails::total_anchor_channels_reserve_sats
	pub fn send_to_address(
		&self, address: &bitcoin::Address, amount_sats: u64, fee_rate: Option<FfiFeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<Txid, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.runtime.block_on(self.send_to_address_inner(
			address,
			amount_sats,
			fee_rate_opt,
			min_confirmations,
		))
	}

	/// Send an on-chain payment to the given address, draining the available funds.
	///
	/// This is useful if you have closed all channels and want to migrate funds to another
	/// on-chain wallet.
	///
	/// Please note that if `retain_reserves` is set to `false` this will **not** retain any on-chain reserves, which might be potentially
	/// dangerous if you have open Anchor channels for which you can't trust the counterparty to
	/// spend the Anchor output after channel closure. If `retain_reserves` is set to `true`, this
	/// will try to send all spendable onchain funds, i.e.,
	/// [`BalanceDetails::spendable_onchain_balance_sats`].
	///
	/// If `fee_rate` is set it will be used on the resulting transaction. Otherwise a reasonable
	/// we'll retrieve an estimate from the configured chain source.
	///
	/// If `min_confirmations` is set and greater than `0`, only outputs with at least that many
	/// confirmations are drained (pass `Some(1)` to exclude unconfirmed outputs). `None` or
	/// `Some(0)` imposes no confirmation minimum.
	///
	/// [`BalanceDetails::spendable_onchain_balance_sats`]: crate::balance::BalanceDetails::spendable_onchain_balance_sats
	pub fn send_all_to_address(
		&self, address: &bitcoin::Address, retain_reserves: bool, fee_rate: Option<FfiFeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<Txid, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let send_amount = if retain_reserves {
			let cur_anchor_reserve_sats =
				crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
			OnchainSendAmount::AllRetainingReserve { cur_anchor_reserve_sats }
		} else {
			OnchainSendAmount::AllDrainingReserve
		};

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.runtime.block_on(self.wallet.send_to_address(
			address,
			send_amount,
			fee_rate_opt,
			min_confirmations,
		))
	}

	/// Returns the value, in satoshis, [`OnchainPayment::send_all_to_address`] would send to
	/// `address` with the same arguments, without broadcasting or modifying wallet state.
	///
	/// Fails with [`NodeError::NotRunning`] if the node is not running,
	/// [`NodeError::InvalidAddress`] if `address` is for another network, and
	/// [`NodeError::InsufficientFunds`] if available funds cannot cover the reserve, fees and a
	/// non-dust output.
	///
	/// [`NodeError::NotRunning`]: crate::NodeError::NotRunning
	/// [`NodeError::InvalidAddress`]: crate::NodeError::InvalidAddress
	/// [`NodeError::InsufficientFunds`]: crate::NodeError::InsufficientFunds
	pub fn max_send_amount(
		&self, address: &bitcoin::Address, retain_reserves: bool, fee_rate: Option<FfiFeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<u64, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats = self.retained_reserve_sats(retain_reserves);
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.max_send_amount(
			address,
			retain_reserves,
			cur_anchor_reserve_sats,
			fee_rate_opt,
			min_confirmations,
		)
	}

	/// Returns the estimated fee, in satoshis, of sending `amount_sats` to `address`, without
	/// broadcasting or modifying wallet state.
	///
	/// `retain_reserves` additionally requires the spendable balance, net of
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`], to cover the amount and fee, as
	/// [`OnchainPayment::send_to_address`] does. `fee_rate` and `min_confirmations` have the same
	/// meaning as there.
	///
	/// Coin selection may be randomized, so a later send can pay a different fee.
	///
	/// Fails with [`NodeError::NotRunning`] if the node is not running,
	/// [`NodeError::InvalidAddress`] if `address` is for another network,
	/// [`NodeError::InvalidFeeRate`] if the fee rate is below the relay floor,
	/// [`NodeError::OnchainTxCreationFailed`] if the amount is dust, and
	/// [`NodeError::InsufficientFunds`] if the available funds cannot cover the send.
	///
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`]: crate::BalanceDetails::total_anchor_channels_reserve_sats
	/// [`NodeError::NotRunning`]: crate::NodeError::NotRunning
	/// [`NodeError::InvalidAddress`]: crate::NodeError::InvalidAddress
	/// [`NodeError::InvalidFeeRate`]: crate::NodeError::InvalidFeeRate
	/// [`NodeError::OnchainTxCreationFailed`]: crate::NodeError::OnchainTxCreationFailed
	/// [`NodeError::InsufficientFunds`]: crate::NodeError::InsufficientFunds
	pub fn estimate_send_fee(
		&self, address: &bitcoin::Address, amount_sats: u64, retain_reserves: bool,
		fee_rate: Option<FfiFeeRate>, min_confirmations: Option<u32>,
	) -> Result<u64, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats = self.retained_reserve_sats(retain_reserves);
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.estimate_send_fee(
			address,
			amount_sats,
			retain_reserves,
			cur_anchor_reserve_sats,
			fee_rate_opt,
			min_confirmations,
		)
	}

	/// Returns the amount [`OnchainPayment::send_all_to_address`] would send to `address` with the
	/// same arguments and the fee it would pay, both read from one view of the wallet, without
	/// broadcasting or modifying wallet state.
	///
	/// Fails like [`OnchainPayment::max_send_amount`], and with
	/// [`NodeError::InvalidFeeRate`] if the fee rate is below the relay floor.
	///
	/// [`NodeError::InvalidFeeRate`]: crate::NodeError::InvalidFeeRate
	pub fn estimate_send_all(
		&self, address: &bitcoin::Address, retain_reserves: bool, fee_rate: Option<FfiFeeRate>,
		min_confirmations: Option<u32>,
	) -> Result<OnchainSendEstimate, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats = self.retained_reserve_sats(retain_reserves);
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.estimate_send_all(
			address,
			retain_reserves,
			cur_anchor_reserve_sats,
			fee_rate_opt,
			min_confirmations,
		)
	}

	/// Attempt to bump the fee of an unconfirmed transaction using Replace-by-Fee (RBF).
	///
	/// This creates a new transaction that replaces the original one, increasing the fee by the
	/// specified increment to improve its chances of confirmation.
	///
	/// The new transaction will have the same outputs as the original but with a
	/// higher fee, resulting in faster confirmation potential.
	///
	/// This will respect any on-chain reserve we need to keep, i.e., won't allow to cut into
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`].
	///
	/// Returns the [`Txid`] of the new replacement transaction if successful.
	///
	/// [`BalanceDetails::total_anchor_channels_reserve_sats`]: crate::BalanceDetails::total_anchor_channels_reserve_sats
	pub fn bump_fee_rbf(
		&self, payment_id: PaymentId, fee_rate: Option<FfiFeeRate>,
	) -> Result<Txid, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.runtime.block_on(self.wallet.bump_fee_rbf(
			payment_id,
			fee_rate_opt,
			cur_anchor_reserve_sats,
		))
	}

	/// Splits confirmed unlocked coins into internal outputs of `policy.target_utxo_sats` to
	/// maintain a pool of ready funding UTXOs.
	///
	/// Excludes coins pinned by active LSPS2 buy reservations, preserves the effective-value
	/// confirmed anchor reserve unless `policy.allow_split_last_confirmed_coin` is set, and
	/// enforces strict net expansion (`eligible_outputs_created > inputs_consumed`).
	///
	/// Note: if persisting the payment store fails after the self-split state and wallet change
	/// set have been durably written, this call returns [`crate::NodeError::PersistenceFailed`],
	/// and the next startup or chain tip reconciles the missing records and rebroadcasts the
	/// transaction.
	pub fn split_utxos(&self, policy: SplitUtxosPolicy) -> Result<SplitUtxosOutcome, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let cur_anchor_reserve_sats =
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let lsps2_service = self.liquidity_source.lsps2_service();
		let (snapshot_epoch, live_paid_ids, admission_policy) =
			lsps2_service.snapshot_reconcile_inputs();
		let split = self.runtime.block_on(self.wallet.split_utxos(
			policy,
			cur_anchor_reserve_sats,
			&live_paid_ids,
			snapshot_epoch,
			admission_policy,
		));
		if !split.to_fail_back.is_empty() && !matches!(split.result, Err(Error::FailStopped)) {
			self.runtime.block_on(lsps2_service.fail_back_unestablished_buys(split.to_fail_back));
		}
		split.result
	}
}
