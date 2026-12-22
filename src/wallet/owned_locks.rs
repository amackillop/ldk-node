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
	plan_sweep, ChainDepth, FundingView, InputOwners, InputOwnersStore, LdkView, Retired,
	SignRefusal, SignedRound, SweepInput,
};
use super::Wallet;
use crate::logger::{log_error, log_info, LdkLogger};
use crate::tx_broadcaster::BroadcastPackage;
use crate::Error;

/// How long a broadcast package waits before it is offered again after its owners could not be
/// written.
pub(crate) const HELD_BROADCAST_RETRY: Duration = Duration::from_secs(10);

/// The owners as the wallet holds them in memory.
pub(crate) enum OwnersCopy {
	Readable(InputOwners),
	/// The record could not be read at start: every owner write fails and nothing is unlocked,
	/// until a later start reads it.
	Unreadable,
}

/// The wallet's state for [`input_owners`](super::input_owners).
pub(crate) struct OwnersState {
	/// Serializes every owner write and lock change from a coin's selection to its handoff.
	transitions: tokio::sync::Mutex<()>,
	/// Taken after the wallet's own lock, and never held across an await.
	copy: Mutex<OwnersCopy>,
	/// Opens retired without a broadcast attempt, whose transactions must not be sent.
	unbroadcast: Mutex<HashSet<Txid>>,
	store: InputOwnersStore,
	view: OnceLock<Arc<dyn FundingView>>,
	retire_wake: tokio::sync::Notify,
}

impl OwnersState {
	pub(crate) fn new(store: InputOwnersStore, read: Result<InputOwners, ()>) -> Self {
		let copy = match read {
			Ok(owners) => OwnersCopy::Readable(owners),
			Err(()) => OwnersCopy::Unreadable,
		};
		Self {
			transitions: tokio::sync::Mutex::new(()),
			copy: Mutex::new(copy),
			unbroadcast: Mutex::new(HashSet::new()),
			store,
			view: OnceLock::new(),
			retire_wake: tokio::sync::Notify::new(),
		}
	}
}

/// Proof that the caller holds the transitions mutex.
pub(crate) struct OwnersGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

/// Why a signing round may not proceed.
#[derive(Debug)]
pub(crate) enum SignedRoundError {
	Refused(SignRefusal),
	/// Nothing was written, or the owners were but the locks were not.
	PersistenceFailed,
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

	fn snapshot(&self) -> Option<LdkView> {
		self.input_owners.view.get().and_then(|view| view.snapshot())
	}

	fn owners_copy(&self) -> Option<InputOwners> {
		match &*self.input_owners.copy.lock().expect("lock") {
			OwnersCopy::Readable(owners) => Some(owners.clone()),
			OwnersCopy::Unreadable => None,
		}
	}

	/// The outputs some owner lists, or `None` if the record is unreadable.
	pub(super) fn owned_outpoints(&self) -> Option<HashSet<OutPoint>> {
		self.owners_copy().map(|owners| owners.owned())
	}

	/// Writes `owners` and then updates the in-memory copy, before any lock moves.
	async fn write_owners(&self, owners: &InputOwners, unbroadcast: &[Txid]) -> Result<(), Error> {
		self.input_owners.store.write(owners).await.map_err(|e| {
			log_error!(self.logger, "Failed to write the wallet's input owners: {}", e);
			Error::PersistenceFailed
		})?;
		*self.input_owners.copy.lock().expect("lock") = OwnersCopy::Readable(owners.clone());
		self.input_owners.unbroadcast.lock().expect("lock").extend(unbroadcast.iter().copied());
		Ok(())
	}

	/// Applies `change` to the owners, retires what the evidence allows, writes the result, and
	/// then locks every owned output and unlocks every output the change left without an owner,
	/// along with those of `extra_unlock` no owner lists. `view` is LDK's, read inside the mutex.
	async fn settle_with(
		&self, _guard: &OwnersGuard<'_>, view: Option<LdkView>,
		change: impl FnOnce(InputOwners, Option<&LdkView>) -> InputOwners,
		extra_unlock: Vec<OutPoint>,
	) -> Result<(), Error> {
		let before = self.owners_copy().ok_or_else(|| {
			log_error!(
				self.logger,
				"Not changing the wallet's input owners: they could not be read"
			);
			Error::PersistenceFailed
		})?;
		// Held from the depth read to the lock write, so that the depth read is one a sync has
		// persisted.
		let mut locked_persister = self.persister.lock().await;
		let Retired { owners: after, unbroadcast_opens } = {
			let locked_wallet = self.inner.lock().expect("lock");
			let changed = change(before.clone(), view.as_ref());
			match &view {
				Some(view) => changed.retire(view, &wallet_chain(&locked_wallet)),
				None => Retired {
					owners: changed.retire_spent(&wallet_chain(&locked_wallet)),
					unbroadcast_opens: Vec::new(),
				},
			}
		};
		if after != before {
			self.write_owners(&after, &unbroadcast_opens).await?;
		}
		let change_set = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			let owned = after.owned();
			for outpoint in &owned {
				if !locked_wallet.is_outpoint_locked(*outpoint) {
					locked_wallet.lock_outpoint(*outpoint);
				}
			}
			let released = before.owned().into_iter().chain(extra_unlock);
			for outpoint in released.filter(|outpoint| !owned.contains(outpoint)) {
				if locked_wallet.is_outpoint_locked(outpoint) {
					log_info!(
						self.logger,
						"Unlocking wallet output {}: no owner holds it",
						outpoint
					);
					locked_wallet.unlock_outpoint(outpoint);
				}
			}
			locked_wallet.take_staged().unwrap_or_default()
		};
		locked_persister.persist_changeset(change_set).await.map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})
	}

	async fn settle(
		&self, guard: &OwnersGuard<'_>,
		change: impl FnOnce(InputOwners, Option<&LdkView>) -> InputOwners,
		extra_unlock: Vec<OutPoint>,
	) -> Result<(), Error> {
		let view = self.snapshot();
		self.settle_with(guard, view, change, extra_unlock).await
	}

	/// R: records `inputs` as reserved for a splice of `channel_id`, before LDK takes them.
	pub(crate) async fn reserve_inputs(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId, inputs: Vec<OutPoint>,
	) -> Result<(), Error> {
		self.settle(guard, |owners, _| owners.reserve(channel_id, &inputs), Vec::new()).await
	}

	/// Reconcile: drops the reservation inputs of `channel_id` LDK no longer lists, then retires
	/// what the evidence allows.
	pub(crate) async fn reconcile_reservation(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId,
	) -> Result<(), Error> {
		self.settle(
			guard,
			|owners, view| match view {
				Some(view) => owners.reconcile(channel_id, &view.candidate_inputs(channel_id)),
				None => owners,
			},
			Vec::new(),
		)
		.await
	}

	/// Reconciles `channel_id` for an event that names no inputs of its own.
	pub(crate) async fn reconcile_owners(&self, channel_id: ChannelId) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		self.reconcile_reservation(&guard, channel_id).await
	}

	/// P: records that LDK made the round `txid` the funding of `channel_id`, and reconciles.
	pub(crate) async fn promote_round(
		&self, channel_id: ChannelId, txid: Txid,
	) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		self.settle(
			&guard,
			|owners, view| {
				let owners = owners.promote(channel_id, txid);
				match view {
					Some(view) => owners.reconcile(channel_id, &view.candidate_inputs(channel_id)),
					None => owners,
				}
			},
			Vec::new(),
		)
		.await
	}

	/// Retires what the evidence allows.
	pub(crate) async fn retire_owners(&self) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		self.settle(&guard, |owners, _| owners, Vec::new()).await
	}

	/// Retires what the evidence allows, with `channel_id` closed even if LDK still lists it.
	pub(crate) async fn retire_owners_at_close(&self, channel_id: ChannelId) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		let view = self.snapshot().map(|mut view| {
			view.channels.retain(|channel| channel.channel_id != channel_id);
			view
		});
		self.settle_with(&guard, view, |owners, _| owners, Vec::new()).await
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

	/// Handles LDK's `DiscardFunding`: a discard is only a trigger and takes no input from an
	/// owner. An input no owner lists is released as before owners were recorded.
	pub(crate) async fn discard_funding(
		&self, channel_id: ChannelId, discarded: DiscardedFunding,
	) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		let owned_before = self.owned_outpoints().ok_or_else(|| {
			log_error!(self.logger, "Not releasing discarded funding inputs: owners unreadable");
			Error::PersistenceFailed
		})?;
		let (outputs, named) = match discarded {
			DiscardedFunding::Contribution { inputs, outputs } => {
				self.reconcile_with_extra(&guard, channel_id, unowned(inputs, &owned_before))
					.await?;
				return self.release_inputs_and_outputs(Vec::new(), outputs).await;
			},
			DiscardedFunding::Open { txid, inputs, outputs } => {
				let named = match inputs {
					Some(inputs) => inputs,
					None => match self.owners_copy().and_then(|owners| owners.open_inputs(&txid)) {
						Some(inputs) => inputs,
						None => self.locked_funding_inputs(&txid).await,
					},
				};
				(outputs, (txid, named))
			},
		};
		let (txid, inputs) = named;
		let mut unbroadcast = false;
		self.settle(
			&guard,
			|owners, _| {
				let (owners, retired) = owners.retire_unbroadcast_open(&txid);
				unbroadcast = retired;
				owners
			},
			unowned(inputs, &owned_before),
		)
		.await?;
		if unbroadcast {
			self.input_owners.unbroadcast.lock().expect("lock").insert(txid);
		}
		// An open that may have left the node keeps its outputs' addresses as used.
		let sent = self.owners_copy().is_some_and(|owners| owners.open_inputs(&txid).is_some());
		if sent {
			return Ok(());
		}
		self.release_inputs_and_outputs(Vec::new(), outputs).await
	}

	async fn reconcile_with_extra(
		&self, guard: &OwnersGuard<'_>, channel_id: ChannelId, extra_unlock: Vec<OutPoint>,
	) -> Result<(), Error> {
		self.settle(
			guard,
			|owners, view| match view {
				Some(view) => owners.reconcile(channel_id, &view.candidate_inputs(channel_id)),
				None => owners,
			},
			extra_unlock,
		)
		.await
	}

	/// S: records the splice round `tx` of `channel_id` before its signatures go to LDK. Refuses a
	/// round that does not spend `prev_funding`, that spends an output another channel or an open
	/// owns, or that spends an output a canonical transaction other than a round of this channel
	/// spends. The check and the lock of an unowned input happen under one wallet lock, so no send
	/// can take the input in between.
	pub(crate) async fn record_signed_round(
		&self, channel_id: ChannelId, tx: &Transaction, prev_funding: OutPoint,
	) -> Result<(), SignedRoundError> {
		if !tx.input.iter().any(|txin| txin.previous_output == prev_funding) {
			return Err(SignedRoundError::Refused(SignRefusal::NotSpendingFunding {
				funding: prev_funding,
			}));
		}
		let _guard = self.lock_owners().await;
		let before = self.owners_copy().ok_or(SignedRoundError::PersistenceFailed)?;
		let txid = tx.compute_txid();
		let siblings = before.round_txids(channel_id);
		let mut locked_persister = self.persister.lock().await;
		let (after, newly_locked, change_set) = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			let wallet_outputs: HashSet<OutPoint> =
				locked_wallet.list_output().map(|output| output.outpoint).collect();
			let inputs: Vec<OutPoint> = tx
				.input
				.iter()
				.map(|txin| txin.previous_output)
				.filter(|outpoint| wallet_outputs.contains(outpoint))
				.collect();
			for input in &inputs {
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
				.sign(SignedRound { channel_id, txid, inputs: inputs.clone(), prev_funding })
				.map_err(SignedRoundError::Refused)?;
			let newly_locked: Vec<OutPoint> = inputs
				.into_iter()
				.filter(|input| !locked_wallet.is_outpoint_locked(*input))
				.collect();
			for input in &newly_locked {
				locked_wallet.lock_outpoint(*input);
			}
			(after, newly_locked, locked_wallet.take_staged().unwrap_or_default())
		};
		if after != before {
			if let Err(e) = self.write_owners(&after, &[]).await {
				log_error!(self.logger, "Failed to record splice round {}: {}", txid, e);
				let mut locked_wallet = self.inner.lock().expect("lock");
				for input in newly_locked {
					locked_wallet.unlock_outpoint(input);
				}
				return Err(SignedRoundError::PersistenceFailed);
			}
		}
		locked_persister.persist_changeset(change_set).await.map_err(|e| {
			log_error!(self.logger, "Failed to persist the locks of splice round {}: {}", txid, e);
			SignedRoundError::PersistenceFailed
		})
	}

	/// O: records the channel open `txid` the wallet built, before LDK gets it.
	pub(super) async fn record_open(
		&self, guard: &OwnersGuard<'_>, user_channel_id: u128, txid: Txid, inputs: Vec<OutPoint>,
	) -> Result<(), Error> {
		self.input_owners.unbroadcast.lock().expect("lock").remove(&txid);
		self.settle(guard, |owners, _| owners.open(user_channel_id, txid, inputs), Vec::new()).await
	}

	/// Returns what the wallet held for a channel open LDK never took: retires its owner, unlocks
	/// its inputs and frees the addresses its outputs pay.
	pub(crate) async fn release_unused_open(&self, guard: &OwnersGuard<'_>, tx: Transaction) {
		let txid = tx.compute_txid();
		let inputs: Vec<OutPoint> = tx.input.iter().map(|txin| txin.previous_output).collect();
		let retired = self
			.settle(guard, |owners, _| owners.retire_unbroadcast_open(&txid).0, inputs)
			.await
			.and(self.release_inputs_and_outputs(Vec::new(), tx.output).await);
		self.input_owners.unbroadcast.lock().expect("lock").insert(txid);
		if let Err(e) = retired {
			log_error!(
				self.logger,
				"Failed to release the inputs of unused funding {}: {}",
				txid,
				e
			);
		}
	}

	/// B: records that a broadcast of every open `package` carries is attempted, and drops from
	/// it the opens retired unbroadcast. Hands the package back if the record cannot be written.
	pub(crate) async fn prepare_broadcast(
		&self, package: BroadcastPackage,
	) -> Result<BroadcastPackage, BroadcastPackage> {
		let txids = package.txid_set();
		let needs_transition = |copy: &Option<InputOwners>| {
			let unbroadcast = self.input_owners.unbroadcast.lock().expect("lock");
			copy.as_ref().map_or(package.has_funding(), |owners| {
				owners.names_open(&txids) || txids.iter().any(|txid| unbroadcast.contains(txid))
			})
		};
		if !needs_transition(&self.owners_copy()) {
			return Ok(package);
		}
		let guard = self.lock_owners().await;
		let Some(owners) = self.owners_copy() else {
			log_error!(self.logger, "Holding a funding broadcast back: owners unreadable");
			return Err(package);
		};
		if owners.names_open(&txids) {
			if let Err(e) = self
				.settle_with(&guard, None, |owners, _| owners.mark_broadcast(&txids), Vec::new())
				.await
			{
				log_error!(self.logger, "Holding a funding broadcast back: {}", e);
				return Err(package);
			}
		}
		let dropped: HashSet<Txid> = {
			let unbroadcast = self.input_owners.unbroadcast.lock().expect("lock");
			txids.iter().filter(|txid| unbroadcast.contains(*txid)).copied().collect()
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

	/// The start sweep: reconciles, adopts what LDK lists, retires, re-locks every owned output
	/// and unlocks what nothing holds.
	pub(crate) async fn sweep_locks_at_start(&self) -> Result<(), Error> {
		let guard = self.lock_owners().await;
		let Some(owners) = self.owners_copy() else {
			log_error!(
				self.logger,
				"Keeping every wallet lock: the input owners could not be read"
			);
			return Ok(());
		};
		let Some(view) = self.snapshot() else {
			log_error!(self.logger, "Keeping every wallet lock: the channel state is unavailable");
			return Ok(());
		};
		let outbound_funding_inputs = self.outbound_funding_inputs(&view).await;
		let mut locked_persister = self.persister.lock().await;
		let plan = {
			let locked_wallet = self.inner.lock().expect("lock");
			let input = SweepInput {
				owners: Some(owners.clone()),
				locked: locked_wallet.list_locked_outpoints().collect(),
				wallet_outputs: locked_wallet.list_output().map(|output| output.outpoint).collect(),
				ldk: &view,
				outbound_funding_inputs,
			};
			plan_sweep(input, &wallet_chain(&locked_wallet))
		};
		if let Some(after) = plan.owners.as_ref().filter(|after| **after != owners) {
			self.write_owners(after, &plan.unbroadcast_opens).await?;
		}
		let change_set = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			for outpoint in &plan.lock {
				locked_wallet.lock_outpoint(*outpoint);
			}
			for outpoint in &plan.unlock {
				log_info!(self.logger, "Unlocking wallet output {}: nothing holds it", outpoint);
				locked_wallet.unlock_outpoint(*outpoint);
			}
			locked_wallet.take_staged().unwrap_or_default()
		};
		let persisted = locked_persister.persist_changeset(change_set).await.map_err(|e| {
			log_error!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		});
		drop(guard);
		persisted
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
