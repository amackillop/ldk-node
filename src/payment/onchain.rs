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
use crate::ffi::{maybe_map_fee_rate_opt, FfiFeeRate};
use crate::logger::{log_info, LdkLogger, Logger};
use crate::payment::ConfirmationStatus;
use crate::runtime::Runtime;
use crate::types::{ChannelManager, Wallet};
use crate::wallet::OnchainSendAmount;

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

/// A payment handler allowing to send and receive on-chain payments.
///
/// Should be retrieved by calling [`Node::onchain_payment`].
///
/// [`Node::onchain_payment`]: crate::Node::onchain_payment
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct OnchainPayment {
	wallet: Arc<Wallet>,
	channel_manager: Arc<ChannelManager>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	fail_stop: Arc<FailStopCell>,
	runtime: Arc<Runtime>,
	logger: Arc<Logger>,
}

impl OnchainPayment {
	pub(crate) fn new(
		wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>, config: Arc<Config>,
		is_running: Arc<RwLock<bool>>, fail_stop: Arc<FailStopCell>, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Self {
		Self { wallet, channel_manager, config, is_running, fail_stop, runtime, logger }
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

		let cur_anchor_reserve_sats = if retain_reserves {
			crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config)
		} else {
			0
		};
		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.wallet.max_send_amount(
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
}
