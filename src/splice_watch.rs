// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Follows this node's splice-outs on chain: which of a splice's transactions confirmed and how
//! deep, or which other transaction spent the funding it replaces, across reorgs and later
//! splices of the channel.

use std::sync::{Arc, Mutex};

use bitcoin::block::Header;
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, Txid};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::chain::transaction::TransactionData;
use lightning::chain::{BlockLocator, Confirm, Filter, Listen, WatchedOutput};
use lightning::impl_writeable_tlv_based;
use lightning::io;
use lightning::ln::channel_state::{SpliceCandidateStatus, SpliceDetails};
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};

use crate::chain::ChainSource;
use crate::event::{Event, EventQueue, SpliceParameters};
use crate::io::{
	SPLICE_WATCH_LIVE_KEY, SPLICE_WATCH_LIVE_SECONDARY_NAMESPACE,
	SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE, SPLICE_WATCH_SETTLED_SECONDARY_NAMESPACE,
};
use crate::logger::{log_error, LdkLogger, Logger};
use crate::runtime::Runtime;
use crate::types::DynStore;

/// Where a transaction of one of this node's splice-outs stands on chain, as returned by
/// [`Node::splice_tx_status`].
///
/// [`Node::splice_tx_status`]: crate::Node::splice_tx_status
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SpliceTxStatus {
	/// Neither this transaction nor any other spending the funding it replaces has confirmed.
	Unconfirmed,
	/// This transaction confirmed.
	Confirmed {
		/// The height of the block that confirmed it.
		height: u32,
		/// The hash of the block that confirmed it.
		block_hash: BlockHash,
		/// The number of confirmations it has at the node's best block.
		confirmations: u32,
	},
	/// Another transaction spending the funding this one replaces confirmed: another version of
	/// the same splice, a close of the channel on that funding, or, if this one never reached the
	/// chain, a later splice.
	Conflicted {
		/// The transaction that confirmed.
		by: Txid,
		/// The height of the block that confirmed it.
		height: u32,
	},
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Spend {
	txid: Txid,
	height: u32,
	block_hash: BlockHash,
}

impl_writeable_tlv_based!(Spend, {
	(0, txid, required),
	(2, height, required),
	(4, block_hash, required),
});

/// One splice, by the funding output its versions spend.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Watch {
	spent: OutPoint,
	spent_script_pubkey: ScriptBuf,
	versions: Vec<Txid>,
	spend: Option<Spend>,
}

impl_writeable_tlv_based!(Watch, {
	(0, spent, required),
	(2, spent_script_pubkey, required),
	(4, versions, required_vec),
	(6, spend, option),
});

impl Watch {
	fn status(&self, txid: &Txid, tip_height: u32) -> SpliceTxStatus {
		match &self.spend {
			None => SpliceTxStatus::Unconfirmed,
			Some(spend) if spend.txid == *txid => SpliceTxStatus::Confirmed {
				height: spend.height,
				block_hash: spend.block_hash,
				confirmations: confirmations(spend.height, tip_height),
			},
			Some(spend) => SpliceTxStatus::Conflicted { by: spend.txid, height: spend.height },
		}
	}
}

fn confirmations(height: u32, tip_height: u32) -> u32 {
	(tip_height + 1).saturating_sub(height)
}

/// The watches whose spend is not yet treated as final, and the chain tip they are measured
/// against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Live {
	watches: Vec<Watch>,
	tip_height: u32,
	tip_hash: Option<BlockHash>,
}

impl_writeable_tlv_based!(Live, {
	(0, watches, required_vec),
	(2, tip_height, required),
	(4, tip_hash, option),
});

impl Live {
	/// Whether a spend is treated as final, at LDK's [`ANTI_REORG_DELAY`].
	fn is_settled(&self, spend: &Spend) -> bool {
		confirmations(spend.height, self.tip_height) >= ANTI_REORG_DELAY
	}

	/// Each version's status, with confirmations counted only up to [`ANTI_REORG_DELAY`], so that
	/// comparing two of these shows what changed for a caller.
	fn changes_seen(&self) -> Vec<(Txid, SpliceTxStatus)> {
		self.watches
			.iter()
			.flat_map(|watch| {
				watch.versions.iter().map(move |txid| {
					let status = match watch.status(txid, self.tip_height) {
						SpliceTxStatus::Confirmed { height, block_hash, confirmations } => {
							SpliceTxStatus::Confirmed {
								height,
								block_hash,
								confirmations: confirmations.min(ANTI_REORG_DELAY),
							}
						},
						status => status,
					};
					(*txid, status)
				})
			})
			.collect()
	}

	/// Adds `txid` to the watch of the splice spending `spent`, or starts one. Returns whether
	/// anything changed.
	fn add(&mut self, spent: OutPoint, spent_script_pubkey: ScriptBuf, txid: Txid) -> bool {
		match self.watches.iter_mut().find(|watch| watch.spent == spent) {
			Some(watch) if watch.versions.contains(&txid) => false,
			Some(watch) => {
				watch.versions.push(txid);
				true
			},
			None => {
				self.watches.push(Watch {
					spent,
					spent_script_pubkey,
					versions: vec![txid],
					spend: None,
				});
				true
			},
		}
	}

	/// Records the first confirmed transaction among `txdata` that spends each watched funding.
	fn confirmed<'a>(
		&mut self, txdata: impl Iterator<Item = &'a Transaction> + Clone, height: u32,
		block_hash: BlockHash,
	) {
		for watch in self.watches.iter_mut().filter(|watch| watch.spend.is_none()) {
			let spender = txdata
				.clone()
				.find(|tx| tx.input.iter().any(|input| input.previous_output == watch.spent));
			if let Some(tx) = spender {
				watch.spend = Some(Spend { txid: tx.compute_txid(), height, block_hash });
			}
		}
	}

	fn unconfirmed(&mut self, txid: &Txid) {
		for watch in &mut self.watches {
			if watch.spend.as_ref().is_some_and(|spend| spend.txid == *txid) {
				watch.spend = None;
			}
		}
	}

	fn tip(&mut self, block_hash: BlockHash, height: u32) {
		self.tip_hash = Some(block_hash);
		self.tip_height = height;
	}

	/// Forgets every spend confirmed above the fork point, which becomes the tip.
	fn disconnected_above(&mut self, fork_hash: BlockHash, fork_height: u32) {
		for watch in &mut self.watches {
			if watch.spend.as_ref().is_some_and(|spend| spend.height > fork_height) {
				watch.spend = None;
			}
		}
		self.tip(fork_hash, fork_height);
	}

	/// The spends to check for reorgs.
	fn relevant_txids(&self) -> Vec<(Txid, u32, Option<BlockHash>)> {
		self.watches
			.iter()
			.filter_map(|watch| watch.spend.as_ref())
			.map(|spend| (spend.txid, spend.height, Some(spend.block_hash)))
			.collect()
	}

	/// Removes and returns the watches whose spend is now treated as final.
	fn take_settled(&mut self) -> Vec<Watch> {
		let (settled, live) = std::mem::take(&mut self.watches)
			.into_iter()
			.partition(|watch| watch.spend.as_ref().is_some_and(|spend| self.is_settled(spend)));
		self.watches = live;
		settled
	}
}

/// The txids whose status differs between `before` and `after`.
fn changed(before: &[(Txid, SpliceTxStatus)], after: &[(Txid, SpliceTxStatus)]) -> Vec<Txid> {
	after
		.iter()
		.filter(|(txid, status)| {
			before.iter().find(|(known, _)| known == txid).map(|(_, old)| old) != Some(status)
		})
		.map(|(txid, _)| *txid)
		.collect()
}

/// A splice round to follow on chain, by the funding output it spends.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FollowedRound {
	pub txid: Txid,
	pub spent: OutPoint,
	pub spent_script_pubkey: ScriptBuf,
}

/// A splice round to follow does not spend the funding LDK reports for its channel.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnknownFunding;

/// How to follow `tx`, a splice round of a channel that awaits our signatures, or `None` if it is
/// neither a splice-out of ours nor a later round of a followed splice. `funding` is the channel's
/// funding output and its script, `details` its pending splice, `is_mine` tells whether a script is
/// the on-chain wallet's, and `follows_any` whether any of the given rounds is followed.
pub(crate) fn round_to_follow(
	tx: &Transaction, funding: Option<(OutPoint, ScriptBuf)>, details: Option<&SpliceDetails>,
	is_mine: impl Fn(&ScriptBuf) -> bool, follows_any: impl FnOnce(&[Txid]) -> bool,
) -> Result<Option<FollowedRound>, UnknownFunding> {
	let txid = tx.compute_txid();
	let candidates = || details.iter().flat_map(|details| details.candidates.iter());
	// A bump funded from the wallet can read as a splice-in of its surplus. It is told by the
	// output it still pays, as a splice-in pays only the anchor reserve back to the wallet.
	let is_splice_out = candidates().any(|candidate| {
		matches!(
			&candidate.status,
			SpliceCandidateStatus::AwaitingSignatures { txid: round, .. } if *round == txid
		) && candidate.contribution.as_ref().is_some_and(|contribution| {
			matches!(SpliceParameters::from(contribution), SpliceParameters::Out { .. })
				|| contribution.outputs().iter().any(|output| !is_mine(&output.script_pubkey))
		})
	});
	// Such a bump of a splice-out to the wallet itself is told only by the version it replaces.
	let pending: Vec<Txid> = candidates()
		.filter_map(|candidate| match &candidate.status {
			SpliceCandidateStatus::Negotiated { txid, .. } => Some(*txid),
			_ => None,
		})
		.collect();
	if !is_splice_out && !follows_any(&pending) {
		return Ok(None);
	}
	let (spent, spent_script_pubkey) = funding
		.filter(|(funding, _)| tx.input.iter().any(|input| input.previous_output == *funding))
		.ok_or(UnknownFunding)?;
	Ok(Some(FollowedRound { txid, spent, spent_script_pubkey }))
}

fn settled_key(spent: &OutPoint) -> String {
	format!("{}_{}", spent.txid, spent.vout)
}

struct State {
	live: Live,
	settled: Vec<Watch>,
	// Cleared when a write of the live watches fails, so the next update writes them even if it
	// changes nothing itself.
	live_persisted: bool,
}

pub(crate) struct SpliceWatch {
	state: Mutex<State>,
	kv_store: Arc<DynStore>,
	chain_source: Arc<ChainSource>,
	// Where status changes are raised. Unraised while unset.
	event_queue: Option<Arc<EventQueue<Arc<Logger>>>>,
	runtime: Arc<Runtime>,
	logger: Arc<Logger>,
}

impl SpliceWatch {
	/// Reads the persisted watches, if any, and asks `chain_source` to follow the live ones.
	pub(crate) async fn read(
		kv_store: Arc<DynStore>, chain_source: Arc<ChainSource>,
		event_queue: Option<Arc<EventQueue<Arc<Logger>>>>, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Result<Self, io::Error> {
		let invalid = |e| {
			log_error!(logger, "Failed to deserialize the splice watches: {:?}", e);
			io::Error::from(io::ErrorKind::InvalidData)
		};
		let mut live = match KVStore::read(
			&*kv_store,
			SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE,
			SPLICE_WATCH_LIVE_SECONDARY_NAMESPACE,
			SPLICE_WATCH_LIVE_KEY,
		)
		.await
		{
			Ok(bytes) => Live::read(&mut &bytes[..]).map_err(invalid)?,
			Err(e) if e.kind() == io::ErrorKind::NotFound => Live::default(),
			Err(e) => return Err(e),
		};
		let mut settled = Vec::new();
		for key in KVStore::list(
			&*kv_store,
			SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE,
			SPLICE_WATCH_SETTLED_SECONDARY_NAMESPACE,
		)
		.await?
		{
			let bytes = KVStore::read(
				&*kv_store,
				SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE,
				SPLICE_WATCH_SETTLED_SECONDARY_NAMESPACE,
				&key,
			)
			.await?;
			settled.push(Watch::read(&mut &bytes[..]).map_err(invalid)?);
		}
		// A watch is written as settled before the live watches without it, so a crash in between
		// leaves it in both.
		let live_count = live.watches.len();
		live.watches.retain(|watch| !settled.iter().any(|done| done.spent == watch.spent));
		let live_persisted = live.watches.len() == live_count;
		for watch in &live.watches {
			register(&*chain_source, watch);
		}
		Ok(Self {
			state: Mutex::new(State { live, settled, live_persisted }),
			kv_store,
			chain_source,
			event_queue,
			runtime,
			logger,
		})
	}

	/// Follows `txid`, a version of a splice-out spending `spent`, from now on. `best_block` is the
	/// node's, which the watch is measured from if it has seen no block yet.
	pub(crate) fn watch(
		&self, spent: OutPoint, spent_script_pubkey: ScriptBuf, txid: Txid,
		best_block: BlockLocator,
	) -> Result<(), io::Error> {
		self.update(|live| {
			if live.tip_hash.is_none() {
				live.tip(best_block.block_hash, best_block.height);
			}
			if live.add(spent, spent_script_pubkey, txid) {
				if let Some(watch) = live.watches.iter().find(|watch| watch.spent == spent) {
					register(&*self.chain_source, watch);
				}
			}
		})
	}

	/// The status of `txid` with confirmations counted at `best_height`, the node's best block, or
	/// at the last block the watch saw if that is higher.
	pub(crate) fn status(&self, txid: &Txid, best_height: u32) -> Option<SpliceTxStatus> {
		let state = self.state.lock().expect("lock");
		let best_height = best_height.max(state.live.tip_height);
		state
			.live
			.watches
			.iter()
			.chain(state.settled.iter())
			.find(|watch| watch.versions.contains(txid))
			.map(|watch| watch.status(txid, best_height))
	}

	/// Whether a live watch follows any of `txids`.
	pub(crate) fn follows_any(&self, txids: &[Txid]) -> bool {
		let state = self.state.lock().expect("lock");
		state
			.live
			.watches
			.iter()
			.any(|watch| watch.versions.iter().any(|version| txids.contains(version)))
	}

	/// The block to resume from: the last one the live watches saw, or `fallback` if none is live,
	/// as there is then nothing a missed block could change.
	#[cfg(feature = "chain-bitcoind")]
	pub(crate) fn current_best_block(&self, fallback: BlockLocator) -> BlockLocator {
		let state = self.state.lock().expect("lock");
		match state.live.tip_hash {
			Some(block_hash) if !state.live.watches.is_empty() => {
				BlockLocator::new(block_hash, state.live.tip_height)
			},
			_ => fallback,
		}
	}

	/// Applies `update`, raises [`Event::SpliceTxStatusChanged`] for each txid whose status
	/// changed if events are enabled, then persists the result: each watch that settled under its
	/// own key, and the live watches whenever they or, while any is live, their tip changed. As
	/// the events precede the writes, a crash in between raises them again after a restart, and a
	/// failed event fails the update before anything is written.
	fn update(&self, update: impl FnOnce(&mut Live)) -> Result<(), io::Error> {
		let mut state = self.state.lock().expect("lock");
		let before = state.live.changes_seen();
		let previous = state.live.clone();
		update(&mut state.live);
		let changed_txids = changed(&before, &state.live.changes_seen());

		if let Some(event_queue) = &self.event_queue {
			for txid in changed_txids {
				let event = Event::SpliceTxStatusChanged { txid };
				if let Err(e) = self.runtime.block_on(event_queue.add_event(event)) {
					log_error!(
						self.logger,
						"Failed to raise SpliceTxStatusChanged for {}: {}",
						txid,
						e
					);
					state.live_persisted = false;
					return Err(io::Error::new(io::ErrorKind::Other, e));
				}
			}
		}

		let mut settled = state.live.take_settled().into_iter();
		let tip_moved = (state.live.tip_hash, state.live.tip_height)
			!= (previous.tip_hash, previous.tip_height);
		let write_live = !state.live_persisted
			|| state.live.watches != previous.watches
			|| (tip_moved && !state.live.watches.is_empty());

		while let Some(watch) = settled.next() {
			let written = self.runtime.block_on(KVStore::write(
				&*self.kv_store,
				SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE,
				SPLICE_WATCH_SETTLED_SECONDARY_NAMESPACE,
				&settled_key(&watch.spent),
				watch.encode(),
			));
			match written {
				Ok(()) => state.settled.push(watch),
				Err(e) => {
					// Kept live with every watch not yet written, so the next update writes them.
					state.live.watches.push(watch);
					state.live.watches.extend(settled);
					state.live_persisted = false;
					return Err(e);
				},
			}
		}

		if write_live {
			let written = self.runtime.block_on(KVStore::write(
				&*self.kv_store,
				SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE,
				SPLICE_WATCH_LIVE_SECONDARY_NAMESPACE,
				SPLICE_WATCH_LIVE_KEY,
				state.live.encode(),
			));
			state.live_persisted = written.is_ok();
			written?;
		}
		Ok(())
	}

	/// Applies `update` from a chain callback, which has no caller to report a failed write to.
	fn update_logged(&self, update: impl FnOnce(&mut Live)) {
		if let Err(e) = self.update(update) {
			log_error!(self.logger, "Failed to persist the splice watches: {}", e);
		}
	}
}

/// Asks `filter` to report the transaction that spends the watched funding, which every version
/// of the splice and any conflicting transaction does.
fn register(filter: &impl Filter, watch: &Watch) {
	filter.register_output(WatchedOutput {
		block_hash: None,
		outpoint: lightning::chain::transaction::OutPoint {
			txid: watch.spent.txid,
			index: watch.spent.vout as u16,
		},
		script_pubkey: watch.spent_script_pubkey.clone(),
	});
}

impl Confirm for SpliceWatch {
	fn transactions_confirmed(&self, header: &Header, txdata: &TransactionData, height: u32) {
		let block_hash = header.block_hash();
		self.update_logged(|live| {
			live.confirmed(txdata.iter().map(|(_, tx)| *tx), height, block_hash)
		});
	}

	fn transaction_unconfirmed(&self, txid: &Txid) {
		self.update_logged(|live| live.unconfirmed(txid));
	}

	fn best_block_updated(&self, header: &Header, height: u32) {
		self.update_logged(|live| live.tip(header.block_hash(), height));
	}

	fn get_relevant_txids(&self) -> Vec<(Txid, u32, Option<BlockHash>)> {
		self.state.lock().expect("lock").live.relevant_txids()
	}
}

impl Listen for SpliceWatch {
	fn filtered_block_connected(&self, header: &Header, txdata: &TransactionData, height: u32) {
		let block_hash = header.block_hash();
		self.update_logged(|live| {
			live.confirmed(txdata.iter().map(|(_, tx)| *tx), height, block_hash);
			live.tip(block_hash, height);
		});
	}

	fn blocks_disconnected(&self, fork_point: BlockLocator) {
		self.update_logged(|live| {
			live.disconnected_above(fork_point.block_hash, fork_point.height)
		});
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;
	use bitcoin::{absolute, transaction, Amount, TxIn, TxOut};
	use lightning::ln::channel_state::SpliceCandidateDetails;
	use lightning::ln::funding::FundingContribution;

	use super::*;
	use crate::wallet::test_utils::{
		test_funding_contribution_with_outputs, test_funding_contribution_with_parts,
	};

	fn spending(outpoint: OutPoint, sats: u64) -> Transaction {
		Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![TxIn { previous_output: outpoint, ..Default::default() }],
			output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: ScriptBuf::new() }],
		}
	}

	fn funding() -> OutPoint {
		OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 0 }
	}

	fn hash(n: u8) -> BlockHash {
		BlockHash::from_byte_array([n; 32])
	}

	fn watching(versions: &[&Transaction]) -> Live {
		let mut live = Live::default();
		for tx in versions {
			live.add(funding(), ScriptBuf::new(), tx.compute_txid());
		}
		live
	}

	fn status(live: &Live, txid: &Txid) -> Option<SpliceTxStatus> {
		live.watches
			.iter()
			.find(|watch| watch.versions.contains(txid))
			.map(|watch| watch.status(txid, live.tip_height))
	}

	#[test]
	fn a_watched_splice_out_is_unconfirmed_until_a_spend_of_its_funding_confirms() {
		let splice = spending(funding(), 1);
		let mut live = watching(&[&splice]);
		live.tip_height = 100;
		assert_eq!(status(&live, &splice.compute_txid()), Some(SpliceTxStatus::Unconfirmed));
		assert_eq!(status(&live, &Txid::from_byte_array([9; 32])), None);

		let unrelated = spending(OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 }, 1);
		live.confirmed([&unrelated].into_iter(), 101, hash(1));
		assert_eq!(status(&live, &splice.compute_txid()), Some(SpliceTxStatus::Unconfirmed));

		live.confirmed([&unrelated, &splice].into_iter(), 101, hash(1));
		live.tip_height = 102;
		assert_eq!(
			status(&live, &splice.compute_txid()),
			Some(SpliceTxStatus::Confirmed { height: 101, block_hash: hash(1), confirmations: 2 })
		);
	}

	#[test]
	fn a_version_is_conflicted_by_a_sibling_or_a_close_that_confirms_instead() {
		let (first, bump) = (spending(funding(), 1), spending(funding(), 2));
		let mut live = watching(&[&first, &bump]);
		live.confirmed([&bump].into_iter(), 101, hash(1));
		assert_eq!(
			status(&live, &first.compute_txid()),
			Some(SpliceTxStatus::Conflicted { by: bump.compute_txid(), height: 101 })
		);

		let close = spending(funding(), 3);
		let mut live = watching(&[&first]);
		live.confirmed([&close].into_iter(), 101, hash(1));
		assert_eq!(
			status(&live, &first.compute_txid()),
			Some(SpliceTxStatus::Conflicted { by: close.compute_txid(), height: 101 })
		);
	}

	#[test]
	fn a_reorged_spend_leaves_the_splice_unconfirmed() {
		let splice = spending(funding(), 1);
		let mut live = watching(&[&splice]);
		live.confirmed([&splice].into_iter(), 101, hash(1));
		live.unconfirmed(&splice.compute_txid());
		assert_eq!(status(&live, &splice.compute_txid()), Some(SpliceTxStatus::Unconfirmed));

		live.confirmed([&splice].into_iter(), 101, hash(1));
		live.tip(hash(3), 103);
		live.disconnected_above(hash(0), 100);
		assert_eq!(status(&live, &splice.compute_txid()), Some(SpliceTxStatus::Unconfirmed));
		assert_eq!((live.tip_hash, live.tip_height), (Some(hash(0)), 100));
	}

	fn awaiting_signatures(
		tx: &Transaction, contribution: FundingContribution,
	) -> SpliceCandidateDetails {
		SpliceCandidateDetails {
			contribution: Some(contribution),
			status: SpliceCandidateStatus::AwaitingSignatures {
				is_initiator: true,
				funding_feerate_sat_per_1000_weight: 253,
				new_channel_value_satoshis: 90_000,
				txid: tx.compute_txid(),
			},
		}
	}

	fn details(candidates: Vec<SpliceCandidateDetails>) -> SpliceDetails {
		SpliceDetails { candidates, confirmed_candidate: None, received_splice_locked_txid: None }
	}

	fn splice_out_contribution() -> FundingContribution {
		let output = TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new() };
		test_funding_contribution_with_outputs(200, 253, &[output])
	}

	fn own_script() -> ScriptBuf {
		ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros())
	}

	fn is_mine(script: &ScriptBuf) -> bool {
		*script == own_script()
	}

	/// A contribution that adds to the channel from the wallet, besides paying `script_pubkey`.
	fn splice_in_paying(script_pubkey: ScriptBuf) -> FundingContribution {
		let coin = Transaction {
			output: vec![TxOut { value: Amount::from_sat(50_000), script_pubkey: own_script() }],
			..spending(OutPoint::null(), 1)
		};
		let output = TxOut { value: Amount::from_sat(1_000), script_pubkey };
		let contribution =
			test_funding_contribution_with_parts(200, 253, 253, &[coin], &[output], None);
		assert!(contribution.value_added() > Amount::ZERO);
		contribution
	}

	/// A splice-in that keeps the anchor reserve back.
	fn splice_in_contribution() -> FundingContribution {
		splice_in_paying(own_script())
	}

	#[test]
	fn a_splice_out_is_followed_by_the_channel_funding_it_spends() {
		let splice = spending(funding(), 1);
		let script_pubkey = ScriptBuf::from_bytes(vec![7]);
		let followed = |contribution| {
			round_to_follow(
				&splice,
				Some((funding(), script_pubkey.clone())),
				Some(&details(vec![awaiting_signatures(&splice, contribution)])),
				is_mine,
				|_| false,
			)
		};
		let expected = FollowedRound {
			txid: splice.compute_txid(),
			spent: funding(),
			spent_script_pubkey: script_pubkey.clone(),
		};
		assert_eq!(followed(splice_out_contribution()).as_ref(), Ok(&Some(expected)));
		assert_eq!(followed(splice_in_contribution()), Ok(None));

		// A bump funded from the wallet, with no version it replaces left to tell it by.
		let external = ScriptBuf::from_bytes(vec![9]);
		assert_eq!(
			followed(splice_in_paying(external)),
			followed(splice_out_contribution()),
			"a wallet-funded splice-out"
		);
	}

	#[test]
	fn a_splice_out_that_spends_no_known_funding_is_refused() {
		let splice = spending(funding(), 1);
		let other = OutPoint { vout: 1, ..funding() };
		for known in [None, Some((other, ScriptBuf::new()))] {
			let round = details(vec![awaiting_signatures(&splice, splice_out_contribution())]);
			assert_eq!(
				round_to_follow(&splice, known.clone(), Some(&round), is_mine, |_| false),
				Err(UnknownFunding)
			);

			// A bump of a splice-out to the wallet itself can read as a splice-in.
			let first = Txid::from_byte_array([8; 32]);
			let negotiated = SpliceCandidateDetails {
				contribution: Some(splice_out_contribution()),
				status: SpliceCandidateStatus::Negotiated {
					txid: first,
					new_channel_value_satoshis: 90_000,
				},
			};
			let bump =
				details(vec![negotiated, awaiting_signatures(&splice, splice_in_contribution())]);
			let follows_first = |txids: &[Txid]| txids.contains(&first);
			assert_eq!(
				round_to_follow(&splice, known.clone(), Some(&bump), is_mine, follows_first),
				Err(UnknownFunding)
			);

			let round = details(vec![awaiting_signatures(&splice, splice_in_contribution())]);
			assert_eq!(round_to_follow(&splice, known, Some(&round), is_mine, |_| false), Ok(None));
		}
	}

	#[test]
	fn a_spend_settles_at_anti_reorg_delay_and_leaves_the_live_watches() {
		let splice = spending(funding(), 1);
		let mut live = watching(&[&splice]);
		live.confirmed([&splice].into_iter(), 101, hash(1));
		live.tip_height = 101 + ANTI_REORG_DELAY - 2;
		assert_eq!(live.relevant_txids(), vec![(splice.compute_txid(), 101, Some(hash(1)))]);
		assert!(live.take_settled().is_empty());

		live.tip_height = 101 + ANTI_REORG_DELAY - 1;
		let settled = live.take_settled();
		assert!(live.watches.is_empty());
		assert!(live.relevant_txids().is_empty());
		assert_eq!(
			settled[0].status(&splice.compute_txid(), 101 + ANTI_REORG_DELAY + 9),
			SpliceTxStatus::Confirmed {
				height: 101,
				block_hash: hash(1),
				confirmations: ANTI_REORG_DELAY + 10
			}
		);
	}

	#[test]
	fn a_change_is_seen_for_each_new_confirmation_until_the_spend_settles() {
		let (splice, bump) = (spending(funding(), 1), spending(funding(), 2));
		let mut live = watching(&[&splice, &bump]);
		let before = live.changes_seen();
		live.confirmed([&splice].into_iter(), 101, hash(1));
		live.tip_height = 101;
		assert_eq!(
			changed(&before, &live.changes_seen()),
			vec![splice.compute_txid(), bump.compute_txid()]
		);

		let before = live.changes_seen();
		live.tip_height = 102;
		assert_eq!(changed(&before, &live.changes_seen()), vec![splice.compute_txid()]);

		live.tip_height = 101 + ANTI_REORG_DELAY - 1;
		let before = live.changes_seen();
		live.tip_height += 1;
		assert!(changed(&before, &live.changes_seen()).is_empty());
	}

	#[test]
	fn a_version_starting_to_be_watched_is_a_change() {
		let splice = spending(funding(), 1);
		let mut live = Live::default();
		let before = live.changes_seen();
		assert!(live.add(funding(), ScriptBuf::new(), splice.compute_txid()));
		assert_eq!(changed(&before, &live.changes_seen()), vec![splice.compute_txid()]);
	}

	#[test]
	fn adding_a_known_version_changes_nothing() {
		let splice = spending(funding(), 1);
		let mut live = watching(&[&splice]);
		assert!(!live.add(funding(), ScriptBuf::new(), splice.compute_txid()));
		assert_eq!(live.watches.len(), 1);
	}

	#[test]
	fn watches_round_trip_through_their_encoding() {
		let splice = spending(funding(), 1);
		let mut live = watching(&[&splice]);
		live.confirmed([&splice].into_iter(), 101, hash(1));
		live.tip(hash(3), 103);
		assert_eq!(Live::read(&mut &live.encode()[..]).unwrap(), live);
		let watch = &live.watches[0];
		assert_eq!(&Watch::read(&mut &watch.encode()[..]).unwrap(), watch);
	}

	#[test]
	fn a_settled_watch_has_a_valid_store_key() {
		let key = settled_key(&funding());
		assert!(key.len() <= lightning::util::persist::KVSTORE_NAMESPACE_KEY_MAX_LEN);
		assert!(key
			.chars()
			.all(|c| lightning::util::persist::KVSTORE_NAMESPACE_KEY_ALPHABET.contains(c)));
	}
}
