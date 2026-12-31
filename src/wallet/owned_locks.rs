// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The wallet's side of [`input_owners`]: the transitions that write the owners and move the
//! locks, serialized by one mutex held from a coin's selection to its handoff to LDK.
//!
//! [`input_owners`]: super::input_owners

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bdk_chain::ChainPosition;
use bitcoin::{OutPoint, Transaction, TxOut, Txid};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::ln::types::ChannelId;

use super::input_owners::{
	plan_sweep, ChainDepth, FundingView, InputOwners, InputOwnersReport, InputOwnersStore, LdkView,
	LostRecord, ReadOwners, Retirement, SignRefusal, SignedRound, SweepInput,
};
use super::persist::KVStoreWalletPersister;
use super::Wallet;
use crate::fail_stop::{FailStopCell, FailStopOperation, FailStopRecord};
use crate::logger::{log_error, log_info, LdkLogger};
use crate::tx_broadcaster::BroadcastPackage;
use crate::Error;

/// How a wallet unlock updates any LSPS2 `BuyReservation` in `ReservationStage::Funding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReservationUnlockAction {
	/// Keep `Funding` untouched so `Funding.inputs` stays excluded in `other_reserved`.
	KeepFunding,
	/// Atomically demote `Funding -> PaidInFlight` re-pinning unlocked confirmed inputs.
	DemoteBuy(u128),
	/// Atomically release the reservation on a terminal open failure.
	ReleaseBuy(u128),
}

/// How long a broadcast package waits before it is offered again after its owners could not be
/// written.
pub(crate) const HELD_BROADCAST_RETRY: Duration = Duration::from_secs(10);

/// What the wallet holds in memory of [`input_owners`](super::input_owners).
struct OwnersMemory {
	owners: InputOwners,
	/// Whether the store holds `owners` and its marker. Until then a start sweep writes both.
	settled: bool,
	/// Opens retired without a broadcast attempt, whose transactions must not be sent. It changes
	/// only together with `owners`, so the broadcast loop never finds an open in neither.
	unsent: HashSet<Txid>,
}

/// The wallet's state for [`input_owners`](super::input_owners).
pub(crate) struct OwnersState {
	/// Serializes every owner write and lock change from a coin's selection to its handoff.
	transitions: tokio::sync::Mutex<()>,
	/// Serializes what LDK gets of our splices. Taken after `transitions` when both are needed.
	hand_over: tokio::sync::Mutex<()>,
	/// Taken after the wallet's own lock, and never held across an await.
	memory: Mutex<OwnersMemory>,
	/// Why the build rebuilt the owners from the locks, if it did.
	rebuilt: Option<LostRecord>,
	store: InputOwnersStore,
	view: OnceLock<Arc<dyn FundingView>>,
	retire_wake: tokio::sync::Notify,
	fail_stop: Arc<FailStopCell>,
}

impl OwnersState {
	pub(crate) fn new(
		store: InputOwnersStore, read: ReadOwners, fail_stop: Arc<FailStopCell>,
	) -> Self {
		let ReadOwners { owners, rebuilt, settled } = read;
		Self {
			transitions: tokio::sync::Mutex::new(()),
			hand_over: tokio::sync::Mutex::new(()),
			memory: Mutex::new(OwnersMemory { owners, settled, unsent: HashSet::new() }),
			rebuilt,
			store,
			view: OnceLock::new(),
			retire_wake: tokio::sync::Notify::new(),
			fail_stop,
		}
	}

	pub(crate) fn fail_stop(&self) -> &FailStopCell {
		&self.fail_stop
	}
}

/// Proof that the caller holds the transitions mutex.
pub(crate) struct OwnersGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

/// Proof that the caller holds the hand-over mutex.
pub(crate) struct HandOverGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

/// The transitions mutex held from a coin selection on, with the outputs locked when it began.
pub(crate) struct SelectionGuard<'a> {
	owners: OwnersGuard<'a>,
	locked_before: HashSet<OutPoint>,
}

impl<'a> SelectionGuard<'a> {
	pub(crate) fn owners(&self) -> &OwnersGuard<'a> {
		&self.owners
	}
}

/// Why an owner transition did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerError {
	/// A write's outcome is unknown and the node is stopping: nothing more may move.
	FailStopped,
	/// The owners and locks are settled, but the write that frees the addresses of a released
	/// transaction's outputs failed.
	WalletWrite,
}

impl From<OwnerError> for Error {
	fn from(e: OwnerError) -> Self {
		match e {
			OwnerError::FailStopped => Error::FailStopped,
			OwnerError::WalletWrite => Error::PersistenceFailed,
		}
	}
}

impl std::fmt::Display for OwnerError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			OwnerError::FailStopped => {
				f.write_str("a write's outcome is unknown and the node is stopping")
			},
			OwnerError::WalletWrite => {
				f.write_str("the wallet's address marks could not be written")
			},
		}
	}
}

/// Why a signing round may not proceed.
#[derive(Debug)]
pub(crate) enum SignedRoundError {
	/// The channel state could not be consulted to verify bump reservations.
	ChannelStateUnavailable,
	/// A write's outcome is unknown and the node is stopping: nothing may be handed to LDK.
	FailStopped,
	Refused(SignRefusal),
}

/// What LDK let go of in a `DiscardFunding` event.
pub(crate) enum DiscardedFunding {
	Contribution {
		inputs: Vec<OutPoint>,
		outputs: Vec<TxOut>,
	},
	/// A v1 funding transaction, with its inputs when the event carried it.
	Open {
		txid: Txid,
		inputs: Option<Vec<OutPoint>>,
		outputs: Vec<TxOut>,
	},
}

/// The wallet's chain, as [`ChainDepth`].
struct WalletChain<'a> {
	wallet: &'a bdk_wallet::Wallet,
	tip: u32,
}

impl ChainDepth for WalletChain<'_> {
	fn is_deep(&self, txid: &Txid) -> bool {
		self.wallet.get_tx(*txid).is_some_and(|tx| match tx.chain_position {
			ChainPosition::Confirmed { anchor, .. } => {
				self.tip.saturating_add(1).saturating_sub(anchor.block_id.height)
					>= ANTI_REORG_DELAY
			},
			ChainPosition::Unconfirmed { .. } => false,
		})
	}

	fn spent_deep(&self, outpoint: &OutPoint) -> bool {
		self.wallet.tx_graph().outspends(*outpoint).iter().any(|txid| self.is_deep(txid))
	}
}

fn wallet_chain(wallet: &bdk_wallet::Wallet) -> WalletChain<'_> {
	WalletChain { wallet, tip: wallet.latest_checkpoint().height() }
}

impl Wallet {
	/// Where the wallet reads LDK's view of its channels from, set once that state exists.
	pub(crate) fn set_funding_view(&self, view: Arc<dyn FundingView>) {
		if self.input_owners.view.set(view).is_err() {
			log_error!(self.logger, "The funding view was set twice");
			debug_assert!(false, "The funding view was set twice");
		}
	}

	/// Takes the mutex every owner transition holds.
	pub(crate) async fn lock_owners(&self) -> OwnersGuard<'_> {
		OwnersGuard(self.input_owners.transitions.lock().await)
	}

	/// Takes the mutex under which LDK gets a splice contribution of ours, or our signatures for a
	/// round or its cancellation. LDK refuses a contribution while it has one of ours queued or under
	/// negotiation, so none handed over later can take the place of the one behind a round it lists
	/// under this mutex. Two that LDK already has can: the one of the round before, which it reuses if
	/// the counterparty starts a replacement (`tx_init_rbf`), and a fee bump queued behind such a one.
	///
	/// Refused once the node fail-stopped, also if that happened while waiting for the mutex.
	///
	/// The owners mutex must not be waited for while this one is held.
	pub(crate) async fn begin_hand_over(&self) -> Result<HandOverGuard<'_>, OwnerError> {
		#[cfg(test)]
		self.input_owners
			.fail_stop
			.hooks
			.hand_overs
			.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		let hand_over = HandOverGuard(self.input_owners.hand_over.lock().await);
		self.admit()?;
		Ok(hand_over)
	}

	fn admit(&self) -> Result<(), OwnerError> {
		match self.input_owners.fail_stop.is_set() {
			true => Err(OwnerError::FailStopped),
			false => Ok(()),
		}
	}

	/// Takes the mutex for a coin selection and its handoff, refused once the node fail-stopped.
	pub(crate) async fn begin_selection(&self) -> Result<SelectionGuard<'_>, OwnerError> {
		let owners = self.lock_owners().await;
		self.admit()?;
		let locked_before = self.inner.lock().expect("lock").list_locked_outpoints().collect();
		Ok(SelectionGuard { owners, locked_before })
	}

	fn snapshot(&self) -> Option<LdkView> {
		self.input_owners.view.get().and_then(|view| view.snapshot())
	}

	/// Why the build rebuilt the owners, if it did, and the outputs held for an unknown reason.
	pub(crate) fn input_owners_report(&self) -> InputOwnersReport {
		InputOwnersReport {
			rebuilt: self.input_owners.rebuilt.clone(),
			held: self.owners_copy().held(),
		}
	}

	fn owners_copy(&self) -> InputOwners {
		self.input_owners.memory.lock().expect("lock").owners.clone()
	}

	/// The outputs some owner lists, or `None` once the node fail-stopped, when the copy may
	/// differ from the store.
	pub(super) fn owned_outpoints(&self) -> Option<HashSet<OutPoint>> {
		(!self.input_owners.fail_stop.is_set()).then(|| self.owners_copy().owned())
	}

	/// Locked outputs bump coin selection must exclude and unpromoted round txids on
	/// `closing_funding_txo`, read from one snapshot, or `None` once fail-stopped.
	pub(super) fn bump_lock_state(
		&self, closing_funding_txo: Option<OutPoint>,
	) -> Option<(HashSet<OutPoint>, HashSet<Txid>)> {
		if self.input_owners.fail_stop.is_set() {
			return None;
		}
		let owners = self.owners_copy();
		let excluded = owners.signed_or_unattributed_locked_outpoints(closing_funding_txo);
		let rounds = closing_funding_txo
			.map(|funding| owners.unpromoted_round_txids_for_funding(funding))
			.unwrap_or_default();
		Some((excluded, rounds))
	}

	/// Writes `after` and then, in one step, makes it the in-memory copy and updates the opens not
	/// to send, before any lock moves.
	async fn write_owners(
		&self, before: &InputOwners, after: &InputOwners,
	) -> Result<(), OwnerError> {
		let armed = self
			.input_owners
			.fail_stop
			.arm_on(FailStopOperation::InputOwnersWrite, FailStopRecord::InputOwners);
		armed.observe(self.input_owners.store.write(after).await).map_err(|e| {
			log_error!(self.logger, "Failed to write the wallet's input owners: {}", e);
			OwnerError::FailStopped
		})?;
		let mut memory = self.input_owners.memory.lock().expect("lock");
		memory.unsent.extend(before.unsent_opens_retired(after));
		for txid in after.open_txids() {
			memory.unsent.remove(&txid);
		}
		memory.owners = after.clone();
		Ok(())
	}

	/// Marks that the owners were written, after a write of them.
	async fn mark_owners_written(&self) -> Result<(), OwnerError> {
		let armed = self
			.input_owners
			.fail_stop
			.arm_on(FailStopOperation::InputOwnersWrite, FailStopRecord::InputOwners);
		armed.observe(self.input_owners.store.write_marker().await).map_err(|e| {
			log_error!(self.logger, "Failed to mark the wallet's input owners as written: {}", e);
			OwnerError::FailStopped
		})?;
		self.input_owners.memory.lock().expect("lock").settled = true;
		Ok(())
	}

	/// Persists what `persister` holds pending, stopping the node if the write fails or is
	/// abandoned.
	pub(super) async fn persist_guarded(
		&self, persister: &mut KVStoreWalletPersister, operation: FailStopOperation,
	) -> Result<(), OwnerError> {
		let armed = self.input_owners.fail_stop.arm_on(operation, FailStopRecord::Wallet);
		let persisted = persister.persist_staged().await.map_err(lightning::io::Error::from);
		armed.observe(persisted).map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			OwnerError::FailStopped
		})
	}

	/// Applies `change`, retires what `scope` allows and writes the owners, then locks what they
	/// list and unlocks what lost its owner and what of `extra_unlock` no owner lists.
	async fn settle_with(
		&self, _guard: &OwnersGuard<'_>, view: Option<LdkView>, scope: Retirement,
		change: impl FnOnce(InputOwners, Option<&LdkView>) -> InputOwners,
		extra_unlock: Vec<OutPoint>, unlock_action: ReservationUnlockAction,
	) -> Result<(), OwnerError> {
		self.admit()?;
		let before = self.owners_copy();
		let mut locked_persister = self.persister.lock().await;
		if scope == Retirement::All {
			// The live graph is ahead of what may be persisted. Finishing the sync wakes the
			// retirement again.
			let staged = {
				let mut locked_wallet = self.inner.lock().expect("lock");
				self.flush_pending_bump_syncs_locked(&mut locked_persister);
				if locked_persister.has_unfinished_sync() {
					return Ok(());
				}
				// Depth is read from the live graph: retiring on an unpersisted sync frees a coin a
				// restart finds unspent.
				locked_wallet.take_staged()
			};
			if let Some(staged) = staged {
				locked_persister.stage(staged);
			}
			if locked_persister.has_pending() {
				self.persist_guarded(&mut locked_persister, FailStopOperation::WalletFlush).await?;
			}
		}
		let after = {
			let locked_wallet = self.inner.lock().expect("lock");
			let changed = change(before.clone(), view.as_ref());
			changed.retire(&scope, view.as_ref(), &wallet_chain(&locked_wallet))
		};
		if after != before {
			self.write_owners(&before, &after).await?;
		}
		{
			let mut buy_res = match unlock_action {
				ReservationUnlockAction::KeepFunding => None,
				ReservationUnlockAction::DemoteBuy(_) | ReservationUnlockAction::ReleaseBuy(_) => {
					Some(self.buy_reservations.lock().expect("lock"))
				},
			};
			let mut locked_wallet = self.inner.lock().expect("lock");
			let owned = after.owned();
			for outpoint in &owned {
				if !locked_wallet.is_outpoint_locked(*outpoint) {
					locked_wallet.lock_outpoint(*outpoint);
				}
			}
			let mut unlocked_now = Vec::new();
			let released = before.owned().into_iter().chain(extra_unlock);
			for outpoint in released.filter(|outpoint| !owned.contains(outpoint)) {
				if locked_wallet.is_outpoint_locked(outpoint) {
					log_info!(
						self.logger,
						"Unlocking wallet output {}: no owner holds it",
						outpoint
					);
					locked_wallet.unlock_outpoint(outpoint);
					unlocked_now.push(outpoint);
				}
			}
			if let Some(ref mut buy_res) = buy_res {
				match unlock_action {
					ReservationUnlockAction::KeepFunding => {},
					ReservationUnlockAction::DemoteBuy(buy_id) => {
						let mut candidate_inputs = buy_res.funding_inputs(buy_id);
						if candidate_inputs.is_empty() {
							candidate_inputs = unlocked_now;
						}
						let re_pinned =
							Self::confirmed_coins_for_outpoints(&locked_wallet, &candidate_inputs);
						buy_res.demote_funding_to_paid_in_flight(buy_id, re_pinned);
					},
					ReservationUnlockAction::ReleaseBuy(buy_id) => {
						buy_res.release(buy_id);
					},
				}
			}
			if let Some(staged) = locked_wallet.take_staged() {
				locked_persister.stage(staged);
			}
		}
		self.persist_guarded(&mut locked_persister, FailStopOperation::OwnedLockWrite).await
	}

	async fn settle(
		&self, guard: &OwnersGuard<'_>, scope: Retirement,
		change: impl FnOnce(InputOwners, Option<&LdkView>) -> InputOwners,
		extra_unlock: Vec<OutPoint>, unlock_action: ReservationUnlockAction,
	) -> Result<(), OwnerError> {
		let view = self.snapshot();
		self.settle_with(guard, view, scope, change, extra_unlock, unlock_action).await
	}

	/// R: records `inputs` as reserved for a splice of `channel_id`, before LDK takes them.
	pub(crate) async fn reserve_inputs(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId, inputs: Vec<OutPoint>,
	) -> Result<(), OwnerError> {
		if inputs.is_empty() {
			return Ok(());
		}
		self.settle(
			guard,
			Retirement::None,
			|owners, _| owners.reserve(channel_id, &inputs),
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Unlocks the outputs locked since `selection` began that no owner lists, and frees the
	/// addresses `outputs` pay, for a selection LDK never took. Refused once the node
	/// fail-stopped, when an owner write may have committed.
	pub(crate) async fn release_selection(
		&self, selection: &SelectionGuard<'_>, outputs: Vec<TxOut>,
	) -> Result<(), OwnerError> {
		self.release_selection_for_buy(selection, outputs, None).await
	}

	/// Like [`Self::release_selection`], atomically demoting `demote_buy_id` from `Funding` to
	/// `PaidInFlight` inside the same `BuyReservations` + `inner` critical section.
	pub(crate) async fn release_selection_for_buy(
		&self, selection: &SelectionGuard<'_>, outputs: Vec<TxOut>, demote_buy_id: Option<u128>,
	) -> Result<(), OwnerError> {
		let owned = self.owned_outpoints().ok_or(OwnerError::FailStopped)?;
		let unlocked: Vec<OutPoint> = {
			let locked_wallet = self.inner.lock().expect("lock");
			locked_wallet
				.list_locked_outpoints()
				.filter(|outpoint| {
					!selection.locked_before.contains(outpoint) && !owned.contains(outpoint)
				})
				.collect()
		};
		self.release_inputs_and_outputs_for_buy(unlocked, outputs, demote_buy_id)
			.await
			.map_err(|_| OwnerError::WalletWrite)
	}

	/// Reconcile: drops the reservation inputs of `channel_id` LDK no longer lists, then retires
	/// the channel's rounds rule 2a allows.
	pub(crate) async fn reconcile_reservation(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId,
	) -> Result<(), OwnerError> {
		self.reconcile_with_extra(
			guard,
			channel_id,
			|owners| owners,
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Like [`Self::reconcile_reservation`], atomically demoting `buy_id` from `Funding` to
	/// `PaidInFlight` inside the same `BuyReservations` + `inner` critical section.
	pub(crate) async fn reconcile_reservation_for_buy(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId, buy_id: u128,
	) -> Result<(), OwnerError> {
		self.reconcile_with_extra(
			guard,
			channel_id,
			|owners| owners,
			Vec::new(),
			ReservationUnlockAction::DemoteBuy(buy_id),
		)
		.await
	}

	/// Reconciles `channel_id` for an event that names no inputs of its own.
	pub(crate) async fn reconcile_owners(&self, channel_id: ChannelId) -> Result<(), OwnerError> {
		let guard = self.lock_owners().await;
		self.reconcile_reservation(&guard, channel_id).await
	}

	async fn reconcile_with_extra(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId,
		change: impl FnOnce(InputOwners) -> InputOwners, extra_unlock: Vec<OutPoint>,
		unlock_action: ReservationUnlockAction,
	) -> Result<(), OwnerError> {
		self.settle(
			guard,
			Retirement::Unwatched(channel_id),
			|owners, view| {
				let owners = change(owners);
				match view {
					Some(view) => owners.reconcile(channel_id, &view.candidate_inputs(channel_id)),
					None => owners,
				}
			},
			extra_unlock,
			unlock_action,
		)
		.await
	}

	/// P: records that LDK made the round `txid` the funding of `channel_id`, and reconciles.
	pub(crate) async fn promote_round(
		&self, channel_id: ChannelId, txid: Txid,
	) -> Result<(), OwnerError> {
		let guard = self.lock_owners().await;
		self.reconcile_with_extra(
			&guard,
			channel_id,
			|owners| owners.promote(channel_id, txid),
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Retires what every rule allows.
	pub(crate) async fn retire_owners(&self) -> Result<(), OwnerError> {
		let guard = self.lock_owners().await;
		self.settle(
			&guard,
			Retirement::All,
			|owners, _| owners,
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Retires every open no broadcast was attempted for whose channel LDK no longer lists.
	pub(crate) async fn retire_absent_opens(&self) -> Result<(), OwnerError> {
		let guard = self.lock_owners().await;
		self.settle(
			&guard,
			Retirement::AbsentOpens,
			|owners, _| owners,
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Wakes [`Self::continuously_retire_owners`] after a sync is persisted.
	pub(super) fn wake_retirement(&self) {
		self.input_owners.retire_wake.notify_one();
	}

	/// Retires owners after every persisted sync, until `stop_receiver` fires.
	pub(crate) async fn continuously_retire_owners(
		&self, mut stop_receiver: tokio::sync::watch::Receiver<()>,
	) {
		loop {
			tokio::select! {
				biased;
				_ = stop_receiver.changed() => return,
				_ = self.input_owners.retire_wake.notified() => {},
			}
			if let Err(e) = self.retire_owners().await {
				log_error!(self.logger, "Failed to retire the wallet's input owners: {}", e);
			}
		}
	}

	/// Handles LDK's `DiscardFunding`: a discard reconciles the channel and takes no input from an
	/// owner. An input no owner lists is released as before owners were recorded.
	pub(crate) async fn discard_funding(
		&self, channel_id: ChannelId, discarded: DiscardedFunding,
	) -> Result<(), OwnerError> {
		let guard = self.lock_owners().await;
		let owned_before = self.owned_outpoints().ok_or(OwnerError::FailStopped)?;
		let (txid, inputs, outputs) = match discarded {
			DiscardedFunding::Contribution { inputs, outputs } => (None, inputs, outputs),
			DiscardedFunding::Open { txid, inputs, outputs } => {
				let named = match inputs {
					Some(inputs) => inputs,
					None => match self.owners_copy().open_inputs(&txid) {
						Some(inputs) => inputs,
						None => self.locked_funding_inputs(&txid).await,
					},
				};
				(Some(txid), named, outputs)
			},
		};
		if !inputs.is_empty() || !outputs.is_empty() {
			log_info!(
				self.logger,
				"Reclaiming unused wallet state from channel {} funding",
				channel_id
			);
		}
		self.reconcile_with_extra(
			&guard,
			channel_id,
			|owners| match &txid {
				Some(txid) => owners.retire_unbroadcast_open(txid),
				None => owners,
			},
			unowned(inputs, &owned_before),
			ReservationUnlockAction::KeepFunding,
		)
		.await?;
		// An open that may have left the node keeps its outputs' addresses as used.
		let sent = txid.is_some_and(|txid| self.owners_copy().open_inputs(&txid).is_some());
		if sent {
			return Ok(());
		}
		self.release_inputs_and_outputs(Vec::new(), outputs)
			.await
			.map_err(|_| OwnerError::WalletWrite)
	}

	/// S: records the round `tx`, with `signed` (what [`Wallet::sign_owned_inputs`] signed) as its
	/// inputs, before its signatures go to LDK, refusing as [`SignRefusal`] says.
	pub(crate) async fn record_signed_round(
		&self, channel_id: ChannelId, tx: &Transaction, signed: &[OutPoint], prev_funding: OutPoint,
	) -> Result<(), SignedRoundError> {
		if !tx.input.iter().any(|txin| txin.previous_output == prev_funding) {
			return Err(SignedRoundError::Refused(SignRefusal::NotSpendingFunding {
				funding: prev_funding,
			}));
		}
		let _guard = self.lock_owners().await;
		if self.input_owners.fail_stop.is_set() {
			return Err(SignedRoundError::FailStopped);
		}
		let before = self.owners_copy();
		let txid = tx.compute_txid();
		let siblings = before.round_txids(channel_id);
		let mut locked_persister = self.persister.lock().await;
		let open_claims = self
			.open_bump_claims_for_selection()
			.map_err(|_| SignedRoundError::ChannelStateUnavailable)?;
		let after = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			let reserved = self.reserved_bump_inputs(&open_claims, &locked_wallet);
			for input in signed {
				if reserved.contains(input) {
					return Err(SignedRoundError::Refused(SignRefusal::ReservedForBump {
						outpoint: *input,
					}));
				}
				let spender =
					locked_wallet.tx_graph().outspends(*input).iter().copied().find(|spender| {
						*spender != txid
							&& !siblings.contains(spender)
							&& locked_wallet.get_tx(*spender).is_some()
					});
				if let Some(spender) = spender {
					return Err(SignedRoundError::Refused(SignRefusal::SpentElsewhere {
						outpoint: *input,
						spender,
					}));
				}
			}
			let after = before
				.clone()
				.sign(SignedRound { channel_id, txid, inputs: signed.to_vec(), prev_funding })
				.map_err(SignedRoundError::Refused)?;
			for input in signed {
				if !locked_wallet.is_outpoint_locked(*input) {
					locked_wallet.lock_outpoint(*input);
				}
			}
			// Staged before any await, so a failed or abandoned write below keeps these changes.
			if let Some(staged) = locked_wallet.take_staged() {
				locked_persister.stage(staged);
			}
			after
		};
		if after != before {
			self.write_owners(&before, &after).await.map_err(|_| {
				log_error!(self.logger, "Failed to record splice round {}", txid);
				SignedRoundError::FailStopped
			})?;
		}
		self.persist_guarded(&mut locked_persister, FailStopOperation::OwnedLockWrite)
			.await
			.map_err(|_| SignedRoundError::FailStopped)
	}

	/// O: records the channel open `txid` the wallet built, before LDK gets it.
	pub(super) async fn record_open(
		&self, guard: &OwnersGuard<'_>, user_channel_id: u128, txid: Txid, inputs: Vec<OutPoint>,
	) -> Result<(), OwnerError> {
		self.settle(
			guard,
			Retirement::None,
			|owners, _| owners.open(user_channel_id, txid, inputs),
			Vec::new(),
			ReservationUnlockAction::KeepFunding,
		)
		.await
	}

	/// Returns what the wallet held for a channel open LDK never took: retires its owner, unlocks
	/// its inputs and then frees the addresses its outputs pay.
	#[cfg(test)]
	pub(crate) async fn release_unused_open(
		&self, guard: &OwnersGuard<'_>, tx: Transaction,
	) -> Result<(), OwnerError> {
		self.release_unused_open_for_buy(guard, tx, ReservationUnlockAction::KeepFunding).await
	}

	/// Like [`Self::release_unused_open`], applying `unlock_action` atomically inside the same
	/// `BuyReservations` + `inner` critical section that unlocks the BDK inputs.
	pub(crate) async fn release_unused_open_for_buy(
		&self, guard: &OwnersGuard<'_>, tx: Transaction, unlock_action: ReservationUnlockAction,
	) -> Result<(), OwnerError> {
		let txid = tx.compute_txid();
		let inputs: Vec<OutPoint> = tx.input.iter().map(|txin| txin.previous_output).collect();
		self.settle(
			guard,
			Retirement::None,
			|owners, _| owners.retire_unbroadcast_open(&txid),
			inputs,
			unlock_action,
		)
		.await?;
		self.release_inputs_and_outputs(Vec::new(), tx.output)
			.await
			.map_err(|_| OwnerError::WalletWrite)
	}

	/// B: records that a broadcast of every open `package` carries is attempted, and drops from
	/// it the opens retired unbroadcast. Hands the package back if the record cannot be written.
	pub(crate) async fn prepare_broadcast(
		&self, package: BroadcastPackage,
	) -> Result<BroadcastPackage, BroadcastPackage> {
		let txids = package.txid_set();
		let needs_transition = |memory: &OwnersMemory| {
			memory.owners.names_open(&txids)
				|| txids.iter().any(|txid| memory.unsent.contains(txid))
		};
		if !needs_transition(&self.input_owners.memory.lock().expect("lock")) {
			return Ok(package);
		}
		let guard = self.lock_owners().await;
		if self.owners_copy().names_open(&txids) {
			if let Err(e) = self
				.settle_with(
					&guard,
					None,
					Retirement::None,
					|owners, _| owners.mark_broadcast(&txids),
					Vec::new(),
					ReservationUnlockAction::KeepFunding,
				)
				.await
			{
				log_error!(self.logger, "Holding a funding broadcast back: {}", e);
				return Err(package);
			}
		}
		let dropped: HashSet<Txid> = {
			let memory = self.input_owners.memory.lock().expect("lock");
			txids.iter().filter(|txid| memory.unsent.contains(*txid)).copied().collect()
		};
		for txid in &dropped {
			log_info!(
				self.logger,
				"Not broadcasting {}: its channel open was retired unsent",
				txid
			);
		}
		Ok(package.without(&dropped))
	}

	/// The start sweep: settles the owners the build read, and the locks, against LDK.
	pub(crate) async fn sweep_locks_at_start(&self) -> Result<(), OwnerError> {
		let _guard = self.lock_owners().await;
		self.admit()?;
		let Some(view) = self.snapshot() else {
			log_error!(self.logger, "Keeping every wallet lock: the channel state is unavailable");
			return Ok(());
		};
		let outbound_funding_inputs = self.outbound_funding_inputs(&view).await;
		let mut locked_persister = self.persister.lock().await;
		// A node stopped and started again keeps the syncs it had yet to finish.
		let staged = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			self.flush_pending_bump_syncs_locked(&mut locked_persister);
			if locked_persister.has_unfinished_sync() {
				log_error!(
					self.logger,
					"Keeping every wallet lock: an on-chain sync is unfinished"
				);
				return Ok(());
			}
			locked_wallet.take_staged()
		};
		if let Some(staged) = staged {
			locked_persister.stage(staged);
		}
		if locked_persister.has_pending() {
			self.persist_guarded(&mut locked_persister, FailStopOperation::WalletFlush).await?;
		}
		let (owners, settled) = {
			let memory = self.input_owners.memory.lock().expect("lock");
			(memory.owners.clone(), memory.settled)
		};
		let plan = {
			let locked_wallet = self.inner.lock().expect("lock");
			let input = SweepInput {
				owners: owners.clone(),
				locked: locked_wallet.list_locked_outpoints().collect(),
				ldk: &view,
				outbound_funding_inputs,
			};
			plan_sweep(input, &wallet_chain(&locked_wallet))
		};
		if !settled || plan.owners != owners {
			if let Some(lost) = self.input_owners.rebuilt.as_ref().filter(|_| !settled) {
				log_error!(
					self.logger,
					"Rebuilding the wallet's input owners from its locks: {}. {} outputs may stay locked, as each waits for a transaction spending it to be {} blocks deep",
					lost,
					plan.owners.held().len(),
					ANTI_REORG_DELAY
				);
			}
			self.write_owners(&owners, &plan.owners).await?;
		}
		if !settled {
			self.mark_owners_written().await?;
		}
		{
			let mut locked_wallet = self.inner.lock().expect("lock");
			for outpoint in &plan.lock {
				locked_wallet.lock_outpoint(*outpoint);
			}
			for outpoint in &plan.unlock {
				log_info!(self.logger, "Unlocking wallet output {}: nothing holds it", outpoint);
				locked_wallet.unlock_outpoint(*outpoint);
			}
			if let Some(staged) = locked_wallet.take_staged() {
				locked_persister.stage(staged);
			}
		}
		self.persist_guarded(&mut locked_persister, FailStopOperation::OwnedLockWrite).await
	}

	/// The inputs the wallet recorded for its outbound channels' fundings, or `None` to keep every
	/// unowned lock: an unconfirmed outbound funding has no record, or a record cannot be read.
	async fn outbound_funding_inputs(&self, view: &LdkView) -> Option<HashSet<OutPoint>> {
		let mut inputs = HashSet::new();
		for channel in view.channels.iter().filter(|channel| channel.is_outbound) {
			let Some(funding) = channel.funding else { continue };
			let recorded = match self.channel_tx_facts_store.get(&funding.txid).await {
				Ok(facts) => facts.map(|facts| facts.locked_inputs).unwrap_or_default(),
				Err(e) => {
					log_error!(
						self.logger,
						"Failed to read the facts of funding {}: {}",
						funding.txid,
						e
					);
					return None;
				},
			};
			if recorded.is_empty() && channel.funding_confirmations == 0 {
				return None;
			}
			inputs.extend(recorded);
		}
		Some(inputs)
	}
}

fn unowned(inputs: Vec<OutPoint>, owned: &HashSet<OutPoint>) -> Vec<OutPoint> {
	inputs.into_iter().filter(|input| !owned.contains(input)).collect()
}
