// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Economics, broadcast recording, coin reservation, claim input eligibility, and fee planning
//! for force-close and HTLC bump transactions.

mod planner;

use planner::{
	plan_channel_close as run_plan_channel_close,
	plan_close_bump_funding_needed as run_plan_close_bump_funding_needed,
	plan_htlc_resolution as run_plan_htlc_resolution, BumpAction as PlannedAction,
	ChangeTemplate as PlannerChangeTemplate, ChannelCloseInput as PlannerChannelCloseInput,
	ConflictingRound, DirectCommitmentReason, FeeEstimates as PlannerFeeEstimates,
	FundingClaimUnit, HtlcCandidate as PlannerHtlcCandidate,
	HtlcResolutionInput as PlannerHtlcResolutionInput, PlannerCoin as CoinForPlan,
};
pub use planner::{CloseBumpConfig, CloseBumpFundingNeeded};

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bdk_wallet::KeychainKind;
use bitcoin::blockdata::constants::COINBASE_MATURITY;
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid};
use lightning::chain::chaininterface::{
	BroadcasterInterface, ConfirmationTarget as LdkConfirmationTarget,
	FeeEstimator as LdkFeeEstimator, TransactionType as LdkTransactionType,
	FEERATE_FLOOR_SATS_PER_KW,
};
use lightning::chain::channelmonitor::{OpenBumpClaim, OpenBumpClaimKind, ANTI_REORG_DELAY};
use lightning::chain::ClaimId;
use lightning::events::bump_transaction::BumpTransactionEvent;
use lightning::ln::chan_utils::{
	aggregated_htlc_success_input_output_pair_weight,
	aggregated_htlc_timeout_input_output_pair_weight, ANCHOR_INPUT_WITNESS_WEIGHT,
	EMPTY_WITNESS_WEIGHT, HTLC_SUCCESS_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
	HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT, HTLC_TIMEOUT_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
	HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
};
use lightning::ln::types::ChannelId;
use lightning::util::wallet_utils::{CoinSelection, CoinSelectionSource, ConfirmedUtxo, Input};
use lightning_types::features::ChannelTypeFeatures;

use super::persist::{KVStoreWalletPersister, UnfinishedSync};
use super::{synced_event_txids, Wallet};
use crate::logger::{log_debug, log_error, log_warn, LdkLogger, Logger};
use crate::payment::TransactionType;
use crate::types::{BumpTransactionEventHandler, ChainMonitor, KeysManager};
use crate::wallet::provenance::{ChannelTxFacts, FactsRecordOutcome};
use crate::{Broadcaster, Error};

// Version, locktime, both counts and the segwit marker and flag.
const TX_OVERHEAD_WEIGHT: u64 = (4 + 4 + 1 + 1) * 4 + 2;
// Private in rust-lightning 750a731ba, lightning/src/ln/chan_utils.rs.
const EMPTY_SCRIPT_SIG_WEIGHT: u64 = 4;
// Outpoint and sequence, empty script_sig, and a witness with a low-R (71-byte) signature.
const P2WPKH_INPUT_WEIGHT: u64 = 36 * 4 + 4 * 4 + 4 + (1 + 1 + 71 + 1 + 33);
// The empty OP_RETURN LDK adds to a close child with no change.
const OP_RETURN_OUTPUT_WEIGHT: u64 = (8 + 1 + 2) * 4;
const P2A_INPUT_WEIGHT: u64 = 36 * 4 + 4 * 4 + 4 + EMPTY_WITNESS_WEIGHT;
// Private in rust-lightning 750a731ba, lightning/src/ln/chan_utils.rs (zero-fee commitments).
const COMMITMENT_BASE_WEIGHT: u64 = 724;
const COMMITMENT_HTLC_WEIGHT: u64 = 172;

/// The feerate in sat/kWu at which a transaction of `weight_wu` spends `budget_sat`, rounded
/// down and saturating at `u32::MAX`.
fn rate_from_budget(budget_sat: u64, weight_wu: u64) -> u32 {
	let rate = u128::from(budget_sat) * 1000 / u128::from(weight_wu.max(1));
	u32::try_from(rate).unwrap_or(u32::MAX)
}

/// The highest feerate in sat/kWu worth paying to claim `batch_htlc_count` HTLCs totalling
/// `total_amount_sat` in one transaction on `channel_type`, without flooring at the relay minimum.
fn htlc_value_ceiling_kwu_for_channel(
	channel_type: &ChannelTypeFeatures, has_preimage: bool, total_amount_sat: u64,
	batch_htlc_count: usize, commitment_htlc_count: usize,
) -> u32 {
	let pair_weight = if has_preimage {
		aggregated_htlc_success_input_output_pair_weight(channel_type)
	} else {
		aggregated_htlc_timeout_input_output_pair_weight(channel_type)
	};
	// Without change: the HTLC outputs already make the transaction standard.
	let claim_weight =
		TX_OVERHEAD_WEIGHT + P2WPKH_INPUT_WEIGHT + pair_weight * batch_htlc_count as u64;
	let close_weight = if has_preimage {
		let commitment_weight =
			COMMITMENT_BASE_WEIGHT + COMMITMENT_HTLC_WEIGHT * commitment_htlc_count as u64;
		let anchor_input_weight = if channel_type.supports_anchor_zero_fee_commitments() {
			P2A_INPUT_WEIGHT
		} else {
			36 * 4 + 4 * 4 + EMPTY_SCRIPT_SIG_WEIGHT + ANCHOR_INPUT_WITNESS_WEIGHT
		};
		let child_weight = TX_OVERHEAD_WEIGHT
			+ anchor_input_weight
			+ P2WPKH_INPUT_WEIGHT
			+ OP_RETURN_OUTPUT_WEIGHT;
		commitment_weight + child_weight
	} else {
		0
	};
	rate_from_budget(total_amount_sat, close_weight + claim_weight)
}

/// The highest feerate in sat/kWu worth paying to claim `batch_htlc_count` HTLCs totalling
/// `total_amount_sat` in one transaction, without flooring at the relay minimum.
///
/// A preimage claim shares the amount with the close of a commitment carrying
/// `commitment_htlc_count` HTLCs, so its ceiling also covers the close. Weights are those of
/// zero-fee commitments, the lighter channel type, so a keyed-anchor channel's estimate is never
/// below the ceiling from its own weights.
fn htlc_value_ceiling_kwu(
	has_preimage: bool, total_amount_sat: u64, batch_htlc_count: usize,
	commitment_htlc_count: usize,
) -> u32 {
	htlc_value_ceiling_kwu_for_channel(
		&ChannelTypeFeatures::anchors_zero_fee_commitments(),
		has_preimage,
		total_amount_sat,
		batch_htlc_count,
		commitment_htlc_count,
	)
}

/// Whether one monitor's `claims` hold an unconfirmed anchor, or an unconfirmed HTLC package
/// whose ceiling reaches [`FEERATE_FLOOR_SATS_PER_KW`].
pub(crate) fn has_economic_open_bump_claims(claims: &[OpenBumpClaim]) -> bool {
	let unconfirmed = || claims.iter().filter(|claim| claim.confirmed_spend.is_none());
	if unconfirmed().any(|claim| matches!(claim.kind, OpenBumpClaimKind::ChannelCloseAnchor { .. }))
	{
		return true;
	}

	let commitment_htlc_count = claims
		.iter()
		.filter(|claim| matches!(claim.kind, OpenBumpClaimKind::HolderHtlc { .. }))
		.count();
	// A claim without an id is not yet packaged, so it is keyed by its own outpoint.
	let packages = unconfirmed().fold(HashMap::new(), |mut packages, claim| {
		if let OpenBumpClaimKind::HolderHtlc { has_preimage, amount_sat, .. } = claim.kind {
			let key = (claim.claim_id.ok_or(claim.outpoint), has_preimage);
			let (total_amount_sat, htlc_count) = packages.entry(key).or_insert((0u64, 0usize));
			*total_amount_sat = total_amount_sat.saturating_add(amount_sat);
			*htlc_count += 1;
		}
		packages
	});

	packages.into_iter().any(|((_, has_preimage), (total_amount_sat, htlc_count))| {
		htlc_value_ceiling_kwu(has_preimage, total_amount_sat, htlc_count, commitment_htlc_count)
			>= FEERATE_FLOOR_SATS_PER_KW
	})
}

fn is_wallet_outpoint(wallet: &bdk_wallet::Wallet, outpoint: OutPoint) -> bool {
	wallet
		.tx_graph()
		.get_txout(outpoint)
		.is_some_and(|txout| wallet.is_mine(txout.script_pubkey.clone()))
}

/// Wraps a broadcaster so wallet-funded bump/claim transactions enter the in-memory wallet and
/// `pending_bump_syncs` synchronously before broadcast, without waiting on disk I/O.
pub(crate) struct BumpBroadcaster<B = Arc<Broadcaster>> {
	inner: B,
	wallet: Arc<Wallet>,
	bump_broadcasts: AtomicUsize,
}

impl<B> BumpBroadcaster<B> {
	pub(crate) fn new(inner: B, wallet: Arc<Wallet>) -> Self {
		Self { inner, wallet, bump_broadcasts: AtomicUsize::new(0) }
	}

	/// Number of broadcast calls carrying an `AnchorBump` or `Claim` transaction.
	pub(crate) fn bump_broadcast_count(&self) -> usize {
		self.bump_broadcasts.load(Ordering::SeqCst)
	}
}

impl<B: BroadcasterInterface> BroadcasterInterface for BumpBroadcaster<B> {
	fn broadcast_transactions(&self, txs: &[(&Transaction, LdkTransactionType)]) {
		self.wallet.record_bump_broadcast(txs);
		if txs.iter().any(|(_, tx_type)| {
			matches!(
				tx_type,
				LdkTransactionType::AnchorBump { .. } | LdkTransactionType::Claim { .. }
			)
		}) {
			self.bump_broadcasts.fetch_add(1, Ordering::SeqCst);
		}
		self.inner.broadcast_transactions(txs);
	}
}

enum ScopedSelectionSlot {
	Consumed,
	Ready(CoinSelection),
}

/// Releases the scoped coin selection installed on [`BumpCoinSelectionSource`] on drop.
pub(crate) struct ScopedBumpSelectionGuard {
	source: Arc<BumpCoinSelectionSource>,
}

impl Drop for ScopedBumpSelectionGuard {
	fn drop(&mut self) {
		*self.source.scoped_selection.lock().expect("lock") = None;
	}
}

/// `CoinSelectionSource` for `BumpTransactionEventHandler`.
///
/// Serves a single-use scoped selection when installed and fails closed when unscoped or retried
/// inside a scope.
pub(crate) struct BumpCoinSelectionSource {
	wallet: Arc<Wallet>,
	scoped_selection: Mutex<Option<ScopedSelectionSlot>>,
}

impl BumpCoinSelectionSource {
	pub(crate) fn new(wallet: Arc<Wallet>) -> Self {
		Self { wallet, scoped_selection: Mutex::new(None) }
	}

	pub(crate) fn install_scoped_selection(
		self: &Arc<Self>, selection: CoinSelection,
	) -> Option<ScopedBumpSelectionGuard> {
		let mut slot = self.scoped_selection.lock().expect("lock");
		if slot.is_some() {
			return None;
		}
		*slot = Some(ScopedSelectionSlot::Ready(selection));
		drop(slot);
		Some(ScopedBumpSelectionGuard { source: Arc::clone(self) })
	}
}

impl CoinSelectionSource for BumpCoinSelectionSource {
	fn select_confirmed_utxos<'a>(
		&'a self, _claim_id: Option<ClaimId>, _must_spend: Vec<Input>, _must_pay_to: &'a [TxOut],
		_target_feerate_sat_per_1000_weight: u32, _max_tx_weight: u64,
	) -> impl Future<Output = Result<CoinSelection, ()>> + Send + 'a {
		async move {
			let mut slot = self.scoped_selection.lock().expect("lock");
			match slot.take() {
				Some(ScopedSelectionSlot::Ready(selection)) => {
					*slot = Some(ScopedSelectionSlot::Consumed);
					Ok(selection)
				},
				Some(ScopedSelectionSlot::Consumed) => {
					*slot = Some(ScopedSelectionSlot::Consumed);
					Err(())
				},
				None => Err(()),
			}
		}
	}

	fn sign_psbt<'a>(
		&'a self, psbt: Psbt,
	) -> impl Future<Output = Result<Transaction, ()>> + Send + 'a {
		async move { self.wallet.sign_psbt_inner(psbt) }
	}
}

/// Keeps a planned bump action's wallet inputs reserved in `Wallet::in_flight_bump_inputs` until
/// the action completes or is dropped.
pub(crate) struct BumpSelectionGuard {
	wallet: Arc<Wallet>,
	inputs: Vec<OutPoint>,
}

impl Drop for BumpSelectionGuard {
	fn drop(&mut self) {
		let mut in_flight = self.wallet.in_flight_bump_inputs.lock().expect("lock");
		for outpoint in &self.inputs {
			if let Some(count) = in_flight.get_mut(outpoint) {
				*count = count.saturating_sub(1);
				if *count == 0 {
					in_flight.remove(outpoint);
				}
			}
		}
	}
}

/// Weight and fee of a commitment transaction for package feerate calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommitmentPackage {
	pub(crate) weight_wu: u64,
	pub(crate) fee_sat: u64,
}

/// A live bump or claim transaction tracked in BDK's tx graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveBumpTx {
	pub(crate) txid: Txid,
	pub(crate) tx: Transaction,
	pub(crate) wallet_inputs: Vec<OutPoint>,
	pub(crate) non_wallet_inputs: Vec<OutPoint>,
	pub(crate) fee_sat: u64,
	pub(crate) weight_wu: u64,
	pub(crate) rate_kwu: u32,
	pub(crate) child_rate_kwu: u32,
}

/// Classification of unconfirmed bump/claim transactions in BDK's tx graph.
#[derive(Clone, Debug, Default)]
pub(crate) struct BumpTxClassification {
	pub(crate) confirmed_ahead_of_bdk_inputs: HashSet<OutPoint>,
	/// Anchor-child inputs whose commitment confirmed at or before BDK's tip while the child is
	/// still unconfirmed in BDK (within `ANTI_REORG_DELAY`). Reserved from ordinary sends, but
	/// freed for HTLC claims once BDK catches up to the commitment height so a third-party P2A
	/// spend cannot delay HTLC claims by 6 blocks.
	pub(crate) confirmed_anchor_child_inputs: HashSet<OutPoint>,
	pub(crate) dead_bump_txids: HashSet<Txid>,
	pub(crate) active_live_bump_txs: Vec<LiveBumpTx>,
	pub(crate) superseded_live_bump_txs: Vec<LiveBumpTx>,
}

struct BumpTxCandidate {
	txid: Txid,
	tx: Transaction,
	wallet_inputs: Vec<OutPoint>,
	non_wallet_inputs: Vec<OutPoint>,
}

fn claim_amount_sat(claim: &OpenBumpClaim) -> u64 {
	match claim.kind {
		OpenBumpClaimKind::ChannelCloseAnchor { amount_sat } => amount_sat,
		OpenBumpClaimKind::HolderHtlc { amount_sat, .. } => amount_sat,
	}
}

fn is_confirmed_ahead_of_bdk(
	txid: Txid, non_wallet_inputs: &[OutPoint],
	all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>, bdk_tip_height: u32,
) -> bool {
	non_wallet_inputs.iter().any(|outpoint| {
		let Some((_, claim)) = all_open_claims.get(outpoint) else { return false };
		let Some(spend) = claim.confirmed_spend else { return false };
		match claim.kind {
			OpenBumpClaimKind::ChannelCloseAnchor { .. } => {
				spend.txid == outpoint.txid && bdk_tip_height < spend.height
			},
			OpenBumpClaimKind::HolderHtlc { .. } => spend.txid == txid,
		}
	})
}

fn is_confirmed_anchor_child_within_anti_reorg(
	non_wallet_inputs: &[OutPoint],
	all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>, bdk_tip_height: u32,
) -> bool {
	non_wallet_inputs.iter().any(|outpoint| {
		let Some((_, claim)) = all_open_claims.get(outpoint) else { return false };
		let Some(spend) = claim.confirmed_spend else { return false };
		matches!(claim.kind, OpenBumpClaimKind::ChannelCloseAnchor { .. })
			&& spend.txid == outpoint.txid
			&& bdk_tip_height >= spend.height
			&& bdk_tip_height < spend.height.saturating_add(ANTI_REORG_DELAY)
	})
}

fn is_dead_bump_tx(
	txid: Txid, non_wallet_inputs: &[OutPoint],
	all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
) -> bool {
	non_wallet_inputs.iter().any(|outpoint| {
		let Some((_, claim)) = all_open_claims.get(outpoint) else { return false };
		let Some(spend) = claim.confirmed_spend else { return false };
		match claim.kind {
			OpenBumpClaimKind::ChannelCloseAnchor { .. } => spend.txid != outpoint.txid,
			OpenBumpClaimKind::HolderHtlc { .. } => spend.txid != txid,
		}
	})
}

/// Classifies unconfirmed bump/claim transactions in `wallet`'s tx graph against `all_open_claims`.
pub(crate) fn classify_bump_txs(
	wallet: &bdk_wallet::Wallet, all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
	commitment_packages: &HashMap<Txid, CommitmentPackage>,
) -> BumpTxClassification {
	if all_open_claims.is_empty() {
		return BumpTxClassification::default();
	}
	let bdk_tip_height = wallet.latest_checkpoint().height();
	let graph = wallet.tx_graph();
	let confirmed_txids: HashSet<Txid> = wallet
		.transactions()
		.filter(|tx| tx.chain_position.is_confirmed())
		.map(|tx| tx.tx_node.txid)
		.collect();

	let candidates: Vec<BumpTxCandidate> = graph
		.full_txs()
		.filter(|node| !confirmed_txids.contains(&node.txid))
		.filter_map(|node| {
			let (wallet_inputs, non_wallet_inputs): (Vec<_>, Vec<_>) = node
				.tx
				.input
				.iter()
				.map(|txin| txin.previous_output)
				.partition(|outpoint| is_wallet_outpoint(wallet, *outpoint));
			if non_wallet_inputs.is_empty() {
				return None;
			}
			Some(BumpTxCandidate {
				txid: node.txid,
				tx: node.tx.as_ref().clone(),
				wallet_inputs,
				non_wallet_inputs,
			})
		})
		.collect();

	let mut confirmed_ahead_of_bdk_inputs = HashSet::new();
	let mut confirmed_anchor_child_inputs = HashSet::new();
	let mut dead_bump_txids = HashSet::new();

	for candidate in &candidates {
		if is_confirmed_ahead_of_bdk(
			candidate.txid,
			&candidate.non_wallet_inputs,
			all_open_claims,
			bdk_tip_height,
		) {
			confirmed_ahead_of_bdk_inputs.extend(candidate.wallet_inputs.iter().copied());
		} else if is_confirmed_anchor_child_within_anti_reorg(
			&candidate.non_wallet_inputs,
			all_open_claims,
			bdk_tip_height,
		) {
			confirmed_anchor_child_inputs.extend(candidate.wallet_inputs.iter().copied());
		} else if is_dead_bump_tx(candidate.txid, &candidate.non_wallet_inputs, all_open_claims) {
			dead_bump_txids.insert(candidate.txid);
		}
	}

	let mut raw_live: Vec<LiveBumpTx> = candidates
		.into_iter()
		.filter(|candidate| {
			!graph
				.direct_conflicts(&candidate.tx)
				.any(|(_, conflict_txid)| confirmed_txids.contains(&conflict_txid))
				&& candidate.non_wallet_inputs.iter().all(|outpoint| {
					all_open_claims
						.get(outpoint)
						.is_some_and(|(_, claim)| claim.confirmed_spend.is_none())
				}) && candidate
				.wallet_inputs
				.iter()
				.all(|outpoint| !confirmed_ahead_of_bdk_inputs.contains(outpoint))
		})
		.map(|candidate| {
			let wallet_in_sat: u64 = candidate
				.wallet_inputs
				.iter()
				.filter_map(|outpoint| graph.get_txout(*outpoint))
				.map(|txout| txout.value.to_sat())
				.fold(0u64, u64::saturating_add);
			let claim_in_sat: u64 = candidate
				.non_wallet_inputs
				.iter()
				.filter_map(|outpoint| all_open_claims.get(outpoint))
				.map(|(_, claim)| claim_amount_sat(claim))
				.fold(0u64, u64::saturating_add);
			let output_sat: u64 = candidate
				.tx
				.output
				.iter()
				.map(|txout| txout.value.to_sat())
				.fold(0u64, u64::saturating_add);
			let fee_sat = wallet_in_sat.saturating_add(claim_in_sat).saturating_sub(output_sat);
			let weight_wu = candidate.tx.weight().to_wu();
			let child_rate_kwu = rate_from_budget(fee_sat, weight_wu);
			let rate_kwu = candidate
				.non_wallet_inputs
				.iter()
				.find_map(|outpoint| {
					let (_, claim) = all_open_claims.get(outpoint)?;
					matches!(claim.kind, OpenBumpClaimKind::ChannelCloseAnchor { .. })
						.then(|| commitment_packages.get(&outpoint.txid))
						.flatten()
				})
				.map_or(child_rate_kwu, |pkg| {
					rate_from_budget(
						pkg.fee_sat.saturating_add(fee_sat),
						pkg.weight_wu.saturating_add(weight_wu),
					)
				});
			LiveBumpTx {
				txid: candidate.txid,
				tx: candidate.tx,
				wallet_inputs: candidate.wallet_inputs,
				non_wallet_inputs: candidate.non_wallet_inputs,
				fee_sat,
				weight_wu,
				rate_kwu,
				child_rate_kwu,
			}
		})
		.collect();

	raw_live.sort_by(|a, b| (b.fee_sat, b.rate_kwu, b.txid).cmp(&(a.fee_sat, a.rate_kwu, a.txid)));
	let mut accepted_inputs = HashSet::new();
	let mut active_live_bump_txs = Vec::new();
	let mut superseded_live_bump_txs = Vec::new();
	for live in raw_live {
		let conflicts = live
			.wallet_inputs
			.iter()
			.chain(live.non_wallet_inputs.iter())
			.any(|outpoint| accepted_inputs.contains(outpoint));
		if !conflicts {
			accepted_inputs.extend(live.wallet_inputs.iter().copied());
			accepted_inputs.extend(live.non_wallet_inputs.iter().copied());
			active_live_bump_txs.push(live);
		} else {
			superseded_live_bump_txs.push(live);
		}
	}

	BumpTxClassification {
		confirmed_ahead_of_bdk_inputs,
		confirmed_anchor_child_inputs,
		dead_bump_txids,
		active_live_bump_txs,
		superseded_live_bump_txs,
	}
}

/// A confirmed wallet output eligible for bump/claim coin selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EligibleBumpUtxo {
	pub(crate) outpoint: OutPoint,
	pub(crate) txout: TxOut,
}

/// Tiered eligible outputs and mandatory replacement inputs for a bump/claim action.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EligibleBumpUtxos {
	pub(crate) tier1: Vec<EligibleBumpUtxo>,
	pub(crate) tier2: Vec<EligibleBumpUtxo>,
	pub(crate) mandatory_inputs: HashSet<OutPoint>,
}

/// Per-action constraints for [`eligible_bump_utxos`].
pub(crate) struct BumpEligibilityQuery<'a> {
	pub(crate) locked_excluded: &'a HashSet<OutPoint>,
	pub(crate) closing_unpromoted_round_txids: &'a HashSet<Txid>,
	pub(crate) event_used_coins: &'a HashSet<OutPoint>,
	pub(crate) allowed_own_outpoints: &'a HashSet<OutPoint>,
	pub(crate) preimage_channel_id: Option<ChannelId>,
	pub(crate) rep_wallet_inputs: &'a HashSet<OutPoint>,
}

/// Computes Tier 1 (free / own-batch / own-rep), Tier 2 (preemptable same-channel timeout), and
/// mandatory inputs (intersected with Tier 1 so exclusion always beats mandatory).
pub(crate) fn eligible_bump_utxos(
	wallet: &bdk_wallet::Wallet, all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
	classification: &BumpTxClassification, query: &BumpEligibilityQuery<'_>,
) -> EligibleBumpUtxos {
	let tip_height = wallet.latest_checkpoint().height();
	let graph = wallet.tx_graph();
	let confirmed_txids: HashSet<Txid> = wallet
		.transactions()
		.filter(|tx| tx.chain_position.is_confirmed())
		.map(|tx| tx.tx_node.txid)
		.collect();
	let active_live_txids: HashSet<Txid> =
		classification.active_live_bump_txs.iter().map(|live| live.txid).collect();
	let superseded_by_txid: HashMap<Txid, &LiveBumpTx> =
		classification.superseded_live_bump_txs.iter().map(|sup| (sup.txid, sup)).collect();
	let is_own = |live: &LiveBumpTx| {
		live.non_wallet_inputs.iter().all(|outpoint| query.allowed_own_outpoints.contains(outpoint))
	};
	let is_preemptable_timeout = |live: &LiveBumpTx| {
		query.preimage_channel_id.is_some_and(|this_channel| {
			live.non_wallet_inputs.iter().all(|outpoint| {
				matches!(
					all_open_claims.get(outpoint),
					Some((channel_id, claim))
						if *channel_id == this_channel
							&& matches!(
								claim.kind,
								OpenBumpClaimKind::HolderHtlc { has_preimage: false, .. }
							)
				)
			})
		})
	};

	let mut tier1 = Vec::new();
	let mut tier2 = Vec::new();

	for output in wallet.list_output() {
		let Some(confirmation_height) = output.chain_position.confirmation_height_upper_bound()
		else {
			continue;
		};
		let is_immature_coinbase =
			graph.get_tx(output.outpoint.txid).is_some_and(|tx| tx.is_coinbase())
				&& tip_height.saturating_sub(confirmation_height) + 1 < COINBASE_MATURITY;
		if is_immature_coinbase {
			continue;
		}
		let outspends = graph.outspends(output.outpoint);
		if outspends.iter().any(|spender| confirmed_txids.contains(spender)) {
			continue;
		}
		if query.event_used_coins.contains(&output.outpoint)
			|| classification.confirmed_ahead_of_bdk_inputs.contains(&output.outpoint)
		{
			continue;
		}
		let has_non_bump_canonical_spender = outspends.iter().any(|spender| {
			wallet.get_tx(*spender).is_some_and(|tx| !tx.chain_position.is_confirmed())
				&& !active_live_txids.contains(spender)
				&& !classification.dead_bump_txids.contains(spender)
				&& !query.closing_unpromoted_round_txids.contains(spender)
				&& !superseded_by_txid
					.get(spender)
					.is_some_and(|sup| is_own(sup) || is_preemptable_timeout(sup))
		});
		if has_non_bump_canonical_spender || query.locked_excluded.contains(&output.outpoint) {
			continue;
		}

		let live_spenders: Vec<&LiveBumpTx> = classification
			.active_live_bump_txs
			.iter()
			.filter(|live| live.wallet_inputs.contains(&output.outpoint))
			.collect();
		let canonical_superseded_spenders: Vec<&LiveBumpTx> = outspends
			.iter()
			.filter(|spender| {
				wallet.get_tx(**spender).is_some_and(|tx| !tx.chain_position.is_confirmed())
			})
			.filter_map(|spender| superseded_by_txid.get(spender).copied())
			.collect();
		let utxo = EligibleBumpUtxo { outpoint: output.outpoint, txout: output.txout };

		if (live_spenders.is_empty() && canonical_superseded_spenders.iter().all(|sup| is_own(sup)))
			|| (!live_spenders.is_empty() && live_spenders.iter().all(|live| is_own(live)))
		{
			tier1.push(utxo);
		} else if query.preimage_channel_id.is_some()
			&& live_spenders
				.iter()
				.chain(canonical_superseded_spenders.iter())
				.filter(|tx| !is_own(tx))
				.all(|tx| is_preemptable_timeout(tx))
		{
			tier2.push(utxo);
		}
	}

	tier1.sort_by_key(|utxo| utxo.outpoint);
	tier2.sort_by_key(|utxo| utxo.outpoint);
	let tier1_outpoints: HashSet<OutPoint> = tier1.iter().map(|utxo| utxo.outpoint).collect();
	let mandatory_inputs = query
		.rep_wallet_inputs
		.iter()
		.copied()
		.filter(|outpoint| tier1_outpoints.contains(outpoint))
		.collect();

	EligibleBumpUtxos { tier1, tier2, mandatory_inputs }
}

fn bump_self_role_facts(tx: &Transaction, tx_type: &LdkTransactionType) -> Option<ChannelTxFacts> {
	let self_role = match tx_type {
		LdkTransactionType::AnchorBump { counterparty_node_id, channel_id } => {
			TransactionType::AnchorBump {
				counterparty_node_id: *counterparty_node_id,
				channel_id: *channel_id,
			}
		},
		LdkTransactionType::Claim { counterparty_node_id, channel_id } => TransactionType::Claim {
			counterparty_node_id: *counterparty_node_id,
			channel_id: *channel_id,
		},
		_ => return None,
	};
	Some(ChannelTxFacts::new(tx.compute_txid()).with_self_role(self_role))
}

impl Wallet {
	/// Applies newly broadcast or evicted wallet-funded bump/claim transactions to `self.inner`
	/// and queues their `UnfinishedSync` entries before returning, without disk I/O.
	pub(super) fn record_bump_broadcast(&self, txs: &[(&Transaction, LdkTransactionType)]) {
		let mut locked_wallet = self.inner.lock().expect("lock");
		for (tx, tx_type) in txs {
			let self_facts = bump_self_role_facts(tx, tx_type);
			if let Some(ref facts) = self_facts {
				self.pending_bump_facts.lock().expect("lock").push_back(facts.clone());
			}
			let spends_wallet_utxo = tx
				.input
				.iter()
				.any(|txin| is_wallet_outpoint(&locked_wallet, txin.previous_output));
			if !spends_wallet_utxo || locked_wallet.get_tx(tx.compute_txid()).is_some() {
				continue;
			}
			let seen_at = Self::next_seen_at(&locked_wallet, tx);
			let events = locked_wallet.apply_unconfirmed_txs_events([((*tx).clone(), seen_at)]);
			let change_set = locked_wallet.take_staged().unwrap_or_default();
			let tip_height = locked_wallet.latest_checkpoint().height();
			self.pending_bump_syncs.lock().expect("lock").push_back(UnfinishedSync {
				txids: synced_event_txids(&events),
				events,
				tip_height,
				unlock_confirmed: false,
				bump_facts: self_facts.into_iter().collect(),
				change_set,
			});
		}
	}

	/// Moves queued bump syncs into `locked_persister.unfinished_syncs` in strict FIFO order.
	///
	/// Caller must hold both `self.persister` and `self.inner`.
	pub(super) fn flush_pending_bump_syncs_locked(
		&self, locked_persister: &mut KVStoreWalletPersister,
	) {
		let mut pending = self.pending_bump_syncs.lock().expect("lock");
		while let Some(sync) = pending.pop_front() {
			locked_persister.push_unfinished_sync(sync);
		}
	}

	/// Records queued bump `self_role` facts, flushes queued bump syncs, drains
	/// `unfinished_syncs`, and classifies any pre-existing records for those facts. Logs and
	/// swallows errors so claim handling never fails the event.
	pub(crate) async fn finish_bump_broadcast(&self) {
		let pending_facts: Vec<ChannelTxFacts> = {
			let mut pending = self.pending_bump_facts.lock().expect("lock");
			pending.drain(..).collect()
		};
		let mut recorded_txids = Vec::new();
		for facts in pending_facts {
			let txid = facts.txid;
			match self.record_channel_tx_facts(facts).await {
				Ok(FactsRecordOutcome::Recorded) => recorded_txids.push(txid),
				Ok(FactsRecordOutcome::Incomplete) => {
					log_error!(
						self.logger,
						"Incomplete bump channel facts for {}; leaving record unclassified",
						txid
					);
				},
				Err(e) => {
					log_error!(
						self.logger,
						"Failed to record bump channel facts for {}: {}",
						txid,
						e
					);
				},
			}
		}

		{
			let mut locked_persister = self.persister.lock().await;
			{
				let _locked_wallet = self.inner.lock().expect("lock");
				self.flush_pending_bump_syncs_locked(&mut locked_persister);
			}
			if let Err(e) = self.drain_unfinished_syncs(&mut locked_persister).await {
				log_error!(
					self.logger,
					"Failed to persist bump broadcast sync, the next sync retries it: {}",
					e
				);
			}
		}

		for txid in recorded_txids {
			self.classify_recorded_transaction(txid).await;
		}
	}

	/// Reads open bump claims before locking `self.inner`. Fails closed if `channel_liveness` is
	/// unset or returns `None`.
	pub(super) fn open_bump_claims_for_selection(
		&self,
	) -> Result<HashMap<OutPoint, (ChannelId, OpenBumpClaim)>, Error> {
		self.channel_liveness.get().and_then(|liveness| liveness.open_bump_claims()).ok_or_else(
			|| {
				log_error!(self.logger, "Refusing coin selection: channel state is unavailable");
				Error::NotRunning
			},
		)
	}

	/// Refcount-reserves `inputs` in `self.in_flight_bump_inputs`. Safe to call under `self.inner`.
	pub(super) fn reserve_in_flight_bump_inputs(
		self: &Arc<Self>, inputs: Vec<OutPoint>,
	) -> BumpSelectionGuard {
		let mut unique: Vec<OutPoint> = inputs;
		unique.sort();
		unique.dedup();
		let mut in_flight = self.in_flight_bump_inputs.lock().expect("lock");
		for &outpoint in &unique {
			*in_flight.entry(outpoint).or_insert(0) += 1;
		}
		drop(in_flight);
		BumpSelectionGuard { wallet: Arc::clone(self), inputs: unique }
	}

	/// Returns wallet inputs currently reserved by in-flight, active live, superseded live, or
	/// confirmed-ahead-of-BDK bump/claim transactions.
	pub(super) fn reserved_bump_inputs(
		&self, open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
		locked_wallet: &bdk_wallet::Wallet,
	) -> HashSet<OutPoint> {
		let classification = classify_bump_txs(locked_wallet, open_claims, &HashMap::new());
		let mut reserved = classification.confirmed_ahead_of_bdk_inputs;
		reserved.extend(classification.confirmed_anchor_child_inputs);
		reserved.extend(
			classification
				.active_live_bump_txs
				.into_iter()
				.chain(classification.superseded_live_bump_txs)
				.flat_map(|live| live.wallet_inputs),
		);
		reserved.extend(self.in_flight_bump_inputs.lock().expect("lock").keys().copied());
		reserved
	}
}

fn confirmed_utxo_from_wallet(
	wallet: &bdk_wallet::Wallet, outpoint: OutPoint,
) -> Option<ConfirmedUtxo> {
	let prevtx = wallet.tx_graph().get_tx(outpoint.txid)?.as_ref().clone();
	let script_pubkey = &prevtx.output.get(outpoint.vout as usize)?.script_pubkey;
	if script_pubkey.is_p2wpkh() {
		ConfirmedUtxo::new_p2wpkh(prevtx, outpoint.vout).ok()
	} else if script_pubkey.is_p2tr() {
		ConfirmedUtxo::new_p2tr_key_spend(prevtx, outpoint.vout).ok()
	} else {
		None
	}
}

fn planner_coins_from_eligible(
	wallet: &bdk_wallet::Wallet, eligible: EligibleBumpUtxos,
) -> planner::PlannerCoins {
	let convert = |utxos: Vec<EligibleBumpUtxo>| -> Vec<CoinForPlan> {
		utxos
			.into_iter()
			.filter_map(|utxo| {
				let confirmed = confirmed_utxo_from_wallet(wallet, utxo.outpoint)?;
				Some(CoinForPlan {
					outpoint: utxo.outpoint,
					value_sat: utxo.txout.value.to_sat(),
					satisfaction_weight: confirmed.into_utxo().satisfaction_weight,
				})
			})
			.collect()
	};
	let tier1 = convert(eligible.tier1);
	let tier2 = convert(eligible.tier2);
	let tier1_set: HashSet<OutPoint> = tier1.iter().map(|c| c.outpoint).collect();
	let mandatory =
		eligible.mandatory_inputs.into_iter().filter(|op| tier1_set.contains(op)).collect();
	planner::PlannerCoins { tier1, tier2, mandatory }
}

fn reusable_change_script(
	wallet: &bdk_wallet::Wallet, active_live_bump_txs: &[LiveBumpTx],
	covered_outpoints: &[OutPoint], preferred_rep_txid: Option<Txid>,
) -> Option<ScriptBuf> {
	let first_wallet_output = |tx: &Transaction| {
		tx.output
			.iter()
			.find(|txout| wallet.is_mine(txout.script_pubkey.clone()))
			.map(|txout| txout.script_pubkey.clone())
	};
	if let Some(rep_txid) = preferred_rep_txid {
		if let Some(script) = active_live_bump_txs
			.iter()
			.find(|live| live.txid == rep_txid)
			.and_then(|live| first_wallet_output(&live.tx))
		{
			return Some(script);
		}
	}
	let covered: HashSet<OutPoint> = covered_outpoints.iter().copied().collect();
	active_live_bump_txs
		.iter()
		.filter(|live| live.non_wallet_inputs.iter().any(|o| covered.contains(o)))
		.find_map(|live| first_wallet_output(&live.tx))
}

enum ExecutableAction {
	BroadcastCommitmentDirectly(DirectCommitmentReason),
	Build {
		scoped_event: BumpTransactionEvent,
		selection: CoinSelection,
		covered_outpoints: Vec<OutPoint>,
		_guard: BumpSelectionGuard,
	},
	Rebroadcast {
		tx: Transaction,
		covered_outpoints: Vec<OutPoint>,
		at_ceiling: bool,
	},
}

// P2WSH output weight: 8-byte value, 1-byte length, 34-byte script_pubkey.
const P2WSH_TXOUT_WEIGHT: u64 = (8 + 1 + 34) * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HtlcUnitKey {
	ClaimId([u8; 32]),
	OutPoint(OutPoint),
}

#[derive(Clone, Default)]
struct CloseBumpInputCache {
	/// Keyed by anchor outpoint; stores `(channel_id, funding_txo, input)`.
	channel_closes: BTreeMap<OutPoint, (ChannelId, Option<OutPoint>, PlannerChannelCloseInput)>,
	/// Keyed by `ClaimId.0` (`[u8; 32]`, since `ClaimId` derives `Hash`/`Eq` without `Ord`);
	/// stores `(channel_id, funding_txo, input)`.
	htlc_resolutions: BTreeMap<[u8; 32], (ChannelId, Option<OutPoint>, PlannerHtlcResolutionInput)>,
	/// Conflicting unpromoted splice-round fees cached from `handle_event` so synchronous
	/// `close_bump_status` never awaits.
	recorded_round_fees: BTreeMap<ChannelId, BTreeMap<Txid, u64>>,
}

impl CloseBumpInputCache {
	fn prune_for_open_claims(
		&mut self, open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
	) {
		self.channel_closes.retain(|anchor_outpoint, _| open_claims.contains_key(anchor_outpoint));
		self.htlc_resolutions.retain(|_, (_, _, input)| {
			input.candidates.iter().any(|c| open_claims.contains_key(&c.outpoint))
		});
		let open_channels: HashSet<ChannelId> =
			open_claims.values().map(|(channel_id, _)| *channel_id).collect();
		self.recorded_round_fees.retain(|channel_id, _| open_channels.contains(channel_id));
	}
}

fn change_template_for_wallet(wallet: &bdk_wallet::Wallet) -> PlannerChangeTemplate {
	let change_spk_template =
		wallet.peek_address(KeychainKind::Internal, 0).address.script_pubkey();
	PlannerChangeTemplate {
		output_weight_wu: TxOut { value: Amount::ZERO, script_pubkey: change_spk_template.clone() }
			.weight()
			.to_wu(),
		dust_sat: change_spk_template.minimal_non_dust().to_sat(),
	}
}

fn compute_conflicting_rounds(
	wallet: &bdk_wallet::Wallet, closing_unpromoted_rounds: &HashSet<Txid>,
	recorded_round_fees: &HashMap<Txid, u64>,
) -> Vec<ConflictingRound> {
	closing_unpromoted_rounds
		.iter()
		.filter_map(|round_txid| {
			let tx = wallet.get_tx(*round_txid)?;
			if tx.chain_position.is_confirmed() {
				return None;
			}
			let fee_sat = wallet
				.calculate_fee(&tx.tx_node.tx)
				.ok()
				.map(Amount::to_sat)
				.or_else(|| recorded_round_fees.get(round_txid).copied())
				.unwrap_or(0);
			let rate_kwu = rate_from_budget(fee_sat, tx.tx_node.tx.weight().to_wu());
			Some(ConflictingRound { fee_sat, rate_kwu })
		})
		.collect()
}

fn build_channel_close_input(
	commitment_tx: &Transaction, commitment_tx_fee_satoshis: u64,
	anchor_descriptor: &lightning::events::bump_transaction::AnchorDescriptor,
	has_any_pending_htlcs: bool, close_claimed: Option<(usize, u64)>,
) -> PlannerChannelCloseInput {
	let (claimed_inbound_htlc_count, claimed_inbound_htlc_sat_sum) =
		close_claimed.unwrap_or((0, 0));
	PlannerChannelCloseInput {
		channel_type: anchor_descriptor
			.channel_derivation_parameters
			.transaction_parameters
			.channel_type_features
			.clone(),
		anchor_outpoint: anchor_descriptor.outpoint,
		anchor_value_sat: anchor_descriptor.value.to_sat(),
		commitment_weight_wu: commitment_tx.weight().to_wu(),
		commitment_fee_sat: commitment_tx_fee_satoshis,
		has_any_pending_htlcs,
		claimed_inbound_htlc_count,
		claimed_inbound_htlc_sat_sum,
	}
}

fn build_htlc_resolution_input(
	channel_id: ChannelId, htlc_descriptors: &[lightning::sign::HTLCDescriptor],
	open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
) -> PlannerHtlcResolutionInput {
	let channel_type = htlc_descriptors[0]
		.channel_derivation_parameters
		.transaction_parameters
		.channel_type_features
		.clone();
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let (success_witness_weight, timeout_witness_weight) = if channel_type
		.supports_anchor_zero_fee_commitments()
	{
		(HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT, HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT)
	} else {
		(
			HTLC_SUCCESS_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
			HTLC_TIMEOUT_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
		)
	};
	let success_pair_weight = aggregated_htlc_success_input_output_pair_weight(&channel_type);
	let timeout_pair_weight = aggregated_htlc_timeout_input_output_pair_weight(&channel_type);
	let candidates: Vec<PlannerHtlcCandidate> = htlc_descriptors
		.iter()
		.enumerate()
		.map(|(index, descriptor)| {
			let has_preimage = descriptor.preimage.is_some();
			let output = descriptor.tx_output(&secp);
			PlannerHtlcCandidate {
				index,
				outpoint: descriptor.outpoint(),
				amount_msat: descriptor.htlc.amount_msat,
				cltv_expiry: descriptor.htlc.cltv_expiry,
				has_preimage,
				input_value_sat: descriptor.previous_utxo(&secp).value.to_sat(),
				output_value_sat: output.value.to_sat(),
				output_weight_wu: output.weight().to_wu(),
				satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT
					+ if has_preimage { success_witness_weight } else { timeout_witness_weight },
				pair_weight_wu: if has_preimage {
					success_pair_weight
				} else {
					timeout_pair_weight
				},
			}
		})
		.collect();
	let commitment_htlc_count = open_claims
		.values()
		.filter(|(ch, claim)| {
			*ch == channel_id && matches!(claim.kind, OpenBumpClaimKind::HolderHtlc { .. })
		})
		.count()
		.max(candidates.len());
	PlannerHtlcResolutionInput { channel_id, channel_type, candidates, commitment_htlc_count }
}

struct MonitorCloseMeta {
	tip: u32,
	funding_txo: Option<OutPoint>,
	channel_type: Option<ChannelTypeFeatures>,
	counterparty: Option<bitcoin::secp256k1::PublicKey>,
}

/// Plans, atomically reserves inputs for, and executes `BumpTransactionEvent` actions.
pub(crate) struct CloseBumpExecutor {
	wallet: Arc<Wallet>,
	broadcaster: Arc<BumpBroadcaster>,
	coin_selector: Arc<BumpCoinSelectionSource>,
	handler: Arc<BumpTransactionEventHandler>,
	logger: Arc<Logger>,
	config: CloseBumpConfig,
	last_stepped_tip: Mutex<HashMap<OutPoint, u32>>,
	last_inputs: Mutex<CloseBumpInputCache>,
}

impl CloseBumpExecutor {
	pub(crate) fn new(
		wallet: Arc<Wallet>, broadcaster: Arc<Broadcaster>, keys_manager: Arc<KeysManager>,
		logger: Arc<Logger>, config: CloseBumpConfig,
	) -> Self {
		let bump_broadcaster = Arc::new(BumpBroadcaster::new(broadcaster, Arc::clone(&wallet)));
		let coin_selector = Arc::new(BumpCoinSelectionSource::new(Arc::clone(&wallet)));
		let handler = Arc::new(BumpTransactionEventHandler::new(
			Arc::clone(&bump_broadcaster),
			Arc::clone(&coin_selector),
			keys_manager,
			Arc::clone(&logger),
		));
		Self {
			wallet,
			broadcaster: bump_broadcaster,
			coin_selector,
			handler,
			logger,
			config,
			last_stepped_tip: Mutex::new(HashMap::new()),
			last_inputs: Mutex::new(CloseBumpInputCache::default()),
		}
	}

	fn current_fee_estimates(&self) -> PlannerFeeEstimates {
		let fe = &self.wallet.fee_estimator;
		PlannerFeeEstimates::floored(
			fe.get_est_sat_per_1000_weight(LdkConfirmationTarget::UrgentOnChainSweep),
			fe.get_est_sat_per_1000_weight(LdkConfirmationTarget::OutputSpendingFee),
			fe.get_est_sat_per_1000_weight(LdkConfirmationTarget::ChannelCloseMinimum),
		)
	}

	/// Read-only query returning confirmed on-chain funds needed before uncovered waiting close
	/// or HTLC claim transactions can broadcast. Never mutates wallet state or prunes `last_inputs`.
	pub(crate) fn close_bump_status(
		&self, chain_monitor: &ChainMonitor, fallback_tip: u32,
		trusted_peers_no_reserve: &[bitcoin::secp256k1::PublicKey],
	) -> Option<CloseBumpFundingNeeded> {
		let Ok(open_claims) = self.wallet.open_bump_claims_for_selection() else {
			return None;
		};
		if open_claims.is_empty() {
			return None;
		}
		let cache = self.last_inputs.lock().expect("lock").clone();

		let mut channel_ids: BTreeSet<ChannelId> =
			open_claims.values().map(|(channel_id, _)| *channel_id).collect();
		channel_ids.extend(cache.channel_closes.values().map(|(channel_id, _, _)| *channel_id));
		channel_ids.extend(cache.htlc_resolutions.values().map(|(channel_id, _, _)| *channel_id));

		let mut monitor_meta: HashMap<ChannelId, MonitorCloseMeta> = HashMap::new();
		for channel_id in &channel_ids {
			let monitor = chain_monitor.get_monitor(*channel_id).ok();
			monitor_meta.insert(
				*channel_id,
				MonitorCloseMeta {
					tip: monitor.as_ref().map_or(fallback_tip, |m| m.current_best_block().height),
					funding_txo: monitor
						.as_ref()
						.map(|m| m.get_funding_txo().into_bitcoin_outpoint()),
					channel_type: monitor.as_ref().map(|m| m.channel_type_features()),
					counterparty: monitor.as_ref().map(|m| m.get_counterparty_node_id()),
				},
			);
		}

		self.close_bump_status_with_meta(
			&open_claims,
			&cache,
			&channel_ids,
			&monitor_meta,
			fallback_tip,
			trusted_peers_no_reserve,
		)
	}

	fn close_bump_status_with_meta(
		&self, open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
		cache: &CloseBumpInputCache, channel_ids: &BTreeSet<ChannelId>,
		monitor_meta: &HashMap<ChannelId, MonitorCloseMeta>, fallback_tip: u32,
		trusted_peers_no_reserve: &[bitcoin::secp256k1::PublicKey],
	) -> Option<CloseBumpFundingNeeded> {
		let mut lock_states: HashMap<Option<OutPoint>, (HashSet<OutPoint>, HashSet<Txid>)> =
			HashMap::new();
		let mut all_locked_excluded: HashSet<OutPoint> = HashSet::new();
		let mut needed_funding_txos: Vec<Option<OutPoint>> = Vec::new();
		for &channel_id in channel_ids {
			needed_funding_txos.push(monitor_meta.get(&channel_id).and_then(|m| m.funding_txo));
		}
		for (_, funding_txo, _) in cache.channel_closes.values() {
			needed_funding_txos.push(*funding_txo);
		}
		for (_, funding_txo, _) in cache.htlc_resolutions.values() {
			needed_funding_txos.push(*funding_txo);
		}
		for funding_txo in needed_funding_txos {
			if lock_states.contains_key(&funding_txo) {
				continue;
			}
			let state = self.wallet.bump_lock_state(funding_txo)?;
			all_locked_excluded.extend(state.0.iter().copied());
			lock_states.insert(funding_txo, state);
		}

		let estimates = self.current_fee_estimates();
		let locked_wallet = self.wallet.inner.lock().expect("lock");
		let change_template = change_template_for_wallet(&locked_wallet);

		let mut commitment_packages = HashMap::new();
		for (anchor_outpoint, (_, _, input)) in &cache.channel_closes {
			if open_claims.contains_key(anchor_outpoint) {
				commitment_packages.insert(
					anchor_outpoint.txid,
					CommitmentPackage {
						weight_wu: input.commitment_weight_wu,
						fee_sat: input.commitment_fee_sat,
					},
				);
			}
		}
		let classification = classify_bump_txs(&locked_wallet, open_claims, &commitment_packages);
		let canonical_superseded: Vec<LiveBumpTx> = classification
			.superseded_live_bump_txs
			.iter()
			.filter(|live| {
				locked_wallet.get_tx(live.txid).is_some_and(|tx| !tx.chain_position.is_confirmed())
			})
			.cloned()
			.collect();
		let active_live_txids: HashSet<Txid> =
			classification.active_live_bump_txs.iter().map(|live| live.txid).collect();
		let superseded_live_txids: HashSet<Txid> =
			classification.superseded_live_bump_txs.iter().map(|live| live.txid).collect();
		let active_live_non_wallet: HashSet<OutPoint> = classification
			.active_live_bump_txs
			.iter()
			.flat_map(|live| live.non_wallet_inputs.iter().copied())
			.collect();

		let unconfirmed_coins_sat: u64 = locked_wallet
			.list_unspent()
			.filter(|output| {
				!output.chain_position.is_confirmed()
					&& !locked_wallet.is_outpoint_locked(output.outpoint)
					&& !classification.dead_bump_txids.contains(&output.outpoint.txid)
					&& !active_live_txids.contains(&output.outpoint.txid)
					&& !superseded_live_txids.contains(&output.outpoint.txid)
					&& !all_locked_excluded.contains(&output.outpoint)
			})
			.map(|output| output.txout.value.to_sat())
			.fold(0u64, u64::saturating_add);

		let mut channel_htlc_counts: HashMap<ChannelId, usize> = HashMap::new();
		for (channel_id, claim) in open_claims.values() {
			if matches!(claim.kind, OpenBumpClaimKind::HolderHtlc { .. }) {
				*channel_htlc_counts.entry(*channel_id).or_insert(0) += 1;
			}
		}

		let mut units: Vec<FundingClaimUnit> = Vec::new();
		let mut unit_lock_context: Vec<(ChannelId, Option<OutPoint>)> = Vec::new();
		let empty_rounds: HashSet<Txid> = HashSet::new();
		let empty_excluded: HashSet<OutPoint> = HashSet::new();

		let mut uncovered_anchors: Vec<(OutPoint, ChannelId, u64)> = open_claims
			.iter()
			.filter_map(|(outpoint, (channel_id, claim))| {
				if claim.confirmed_spend.is_some()
					|| active_live_non_wallet.contains(outpoint)
					|| monitor_meta
						.get(channel_id)
						.and_then(|m| m.counterparty.as_ref())
						.is_some_and(|pk| trusted_peers_no_reserve.contains(pk))
				{
					return None;
				}
				match claim.kind {
					OpenBumpClaimKind::ChannelCloseAnchor { amount_sat } => {
						Some((*outpoint, *channel_id, amount_sat))
					},
					OpenBumpClaimKind::HolderHtlc { .. } => None,
				}
			})
			.collect();
		uncovered_anchors.sort_by_key(|(outpoint, _, _)| *outpoint);

		for (anchor_outpoint, channel_id, amount_sat) in uncovered_anchors {
			let mon_funding = monitor_meta.get(&channel_id).and_then(|m| m.funding_txo);
			let (funding_txo, input) = if let Some((_, cached_funding_txo, cached_input)) =
				cache.channel_closes.get(&anchor_outpoint)
			{
				(cached_funding_txo.or(mon_funding), cached_input.clone())
			} else {
				let open_htlc_count = channel_htlc_counts.get(&channel_id).copied().unwrap_or(0);
				let channel_type = monitor_meta
					.get(&channel_id)
					.and_then(|m| m.channel_type.clone())
					.unwrap_or_else(ChannelTypeFeatures::anchors_zero_fee_commitments);
				let fallback_input = PlannerChannelCloseInput {
					channel_type,
					anchor_outpoint,
					anchor_value_sat: amount_sat,
					commitment_weight_wu: COMMITMENT_BASE_WEIGHT
						+ COMMITMENT_HTLC_WEIGHT * open_htlc_count as u64,
					commitment_fee_sat: 0,
					has_any_pending_htlcs: open_htlc_count > 0,
					claimed_inbound_htlc_count: 0,
					claimed_inbound_htlc_sat_sum: 0,
				};
				(mon_funding, fallback_input)
			};
			let (locked_excluded, closing_unpromoted_rounds) = lock_states
				.get(&funding_txo)
				.map(|(ex, rnd)| (ex, rnd))
				.unwrap_or((&empty_excluded, &empty_rounds));
			let recorded_fees: HashMap<Txid, u64> = cache
				.recorded_round_fees
				.get(&channel_id)
				.map(|m| m.iter().map(|(&k, &v)| (k, v)).collect())
				.unwrap_or_default();
			let conflicting_rounds = compute_conflicting_rounds(
				&locked_wallet,
				closing_unpromoted_rounds,
				&recorded_fees,
			);
			let allowed_own: HashSet<OutPoint> = std::iter::once(anchor_outpoint).collect();
			let empty_set = HashSet::new();
			let eligible_raw = eligible_bump_utxos(
				&locked_wallet,
				open_claims,
				&classification,
				&BumpEligibilityQuery {
					locked_excluded,
					closing_unpromoted_round_txids: closing_unpromoted_rounds,
					event_used_coins: &empty_set,
					allowed_own_outpoints: &allowed_own,
					preimage_channel_id: None,
					rep_wallet_inputs: &empty_set,
				},
			);
			let eligible = planner_coins_from_eligible(&locked_wallet, eligible_raw);
			let current_tip = monitor_meta.get(&channel_id).map_or(fallback_tip, |m| m.tip);
			units.push(FundingClaimUnit::ChannelClose {
				input,
				conflicting_rounds,
				eligible,
				current_tip,
			});
		}

		let mut htlc_units: BTreeMap<
			(ChannelId, HtlcUnitKey),
			(Option<OutPoint>, PlannerHtlcResolutionInput),
		> = BTreeMap::new();
		let mut cached_htlc_outpoints: HashSet<OutPoint> = HashSet::new();
		for (&claim_id_bytes, (channel_id, funding_txo, cached_input)) in &cache.htlc_resolutions {
			let current_tip = monitor_meta.get(channel_id).map_or(fallback_tip, |m| m.tip);
			let candidates: Vec<PlannerHtlcCandidate> = cached_input
				.candidates
				.iter()
				.filter(|c| {
					let matches_claim = open_claims.get(&c.outpoint).is_some_and(|(_, claim)| {
						claim.confirmed_spend.is_none()
							&& claim.claim_id.is_none_or(|id| id.0 == claim_id_bytes)
					});
					if matches_claim {
						cached_htlc_outpoints.insert(c.outpoint);
					}
					matches_claim
						&& !active_live_non_wallet.contains(&c.outpoint)
						&& (c.has_preimage || c.cltv_expiry <= current_tip)
				})
				.cloned()
				.collect();
			if candidates.is_empty() {
				continue;
			}
			let full_count = channel_htlc_counts
				.get(channel_id)
				.copied()
				.unwrap_or(0)
				.max(cached_input.commitment_htlc_count);
			let input = PlannerHtlcResolutionInput {
				channel_id: *channel_id,
				channel_type: cached_input.channel_type.clone(),
				candidates,
				commitment_htlc_count: full_count,
			};
			let mon_funding = monitor_meta.get(channel_id).and_then(|m| m.funding_txo);
			htlc_units.insert(
				(*channel_id, HtlcUnitKey::ClaimId(claim_id_bytes)),
				(funding_txo.or(mon_funding), input),
			);
		}

		let mut fallback_groups: BTreeMap<(ChannelId, HtlcUnitKey), Vec<PlannerHtlcCandidate>> =
			BTreeMap::new();
		for (outpoint, (channel_id, claim)) in open_claims {
			if cached_htlc_outpoints.contains(outpoint)
				|| claim.confirmed_spend.is_some()
				|| active_live_non_wallet.contains(outpoint)
			{
				continue;
			}
			let OpenBumpClaimKind::HolderHtlc { has_preimage, cltv_expiry, amount_sat } =
				claim.kind
			else {
				continue;
			};
			let current_tip = monitor_meta.get(channel_id).map_or(fallback_tip, |m| m.tip);
			if !has_preimage && cltv_expiry > current_tip {
				continue;
			}
			let channel_type = monitor_meta
				.get(channel_id)
				.and_then(|m| m.channel_type.clone())
				.unwrap_or_else(ChannelTypeFeatures::anchors_zero_fee_commitments);
			let (success_witness_weight, timeout_witness_weight) =
				if channel_type.supports_anchor_zero_fee_commitments() {
					(
						HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
						HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
					)
				} else {
					(
						HTLC_SUCCESS_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
						HTLC_TIMEOUT_INPUT_KEYED_ANCHOR_WITNESS_WEIGHT,
					)
				};
			let success_pair_weight =
				aggregated_htlc_success_input_output_pair_weight(&channel_type);
			let timeout_pair_weight =
				aggregated_htlc_timeout_input_output_pair_weight(&channel_type);
			let key = claim
				.claim_id
				.map(|id| HtlcUnitKey::ClaimId(id.0))
				.unwrap_or(HtlcUnitKey::OutPoint(*outpoint));
			let group = fallback_groups.entry((*channel_id, key)).or_default();
			let index = group.len();
			group.push(PlannerHtlcCandidate {
				index,
				outpoint: *outpoint,
				amount_msat: amount_sat.saturating_mul(1000),
				cltv_expiry,
				has_preimage,
				input_value_sat: amount_sat,
				output_value_sat: amount_sat,
				output_weight_wu: P2WSH_TXOUT_WEIGHT,
				satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT
					+ if has_preimage { success_witness_weight } else { timeout_witness_weight },
				pair_weight_wu: if has_preimage {
					success_pair_weight
				} else {
					timeout_pair_weight
				},
			});
		}
		for ((channel_id, key), mut candidates) in fallback_groups {
			let full_count =
				channel_htlc_counts.get(&channel_id).copied().unwrap_or(0).max(candidates.len());
			let mon_funding = monitor_meta.get(&channel_id).and_then(|m| m.funding_txo);
			match htlc_units.entry((channel_id, key)) {
				std::collections::btree_map::Entry::Vacant(slot) => {
					let channel_type = monitor_meta
						.get(&channel_id)
						.and_then(|m| m.channel_type.clone())
						.unwrap_or_else(ChannelTypeFeatures::anchors_zero_fee_commitments);
					let input = PlannerHtlcResolutionInput {
						channel_id,
						channel_type,
						candidates,
						commitment_htlc_count: full_count,
					};
					slot.insert((mon_funding, input));
				},
				std::collections::btree_map::Entry::Occupied(mut slot) => {
					let (existing_funding, existing_input) = slot.get_mut();
					if existing_funding.is_none() {
						*existing_funding = mon_funding;
					}
					let base_idx = existing_input.candidates.len();
					for (offset, c) in candidates.iter_mut().enumerate() {
						c.index = base_idx + offset;
					}
					existing_input.candidates.extend(candidates);
					existing_input.commitment_htlc_count = existing_input
						.commitment_htlc_count
						.max(full_count)
						.max(existing_input.candidates.len());
				},
			}
		}

		for ((channel_id, _), (funding_txo, input)) in htlc_units {
			let unit_id = unit_lock_context.len();
			unit_lock_context.push((channel_id, funding_txo));
			let current_tip = monitor_meta.get(&channel_id).map_or(fallback_tip, |m| m.tip);
			units.push(FundingClaimUnit::HtlcResolution { input, unit_id, current_tip });
		}

		if units.is_empty() {
			return None;
		}

		type CacheKey = (usize, Vec<Txid>, Vec<OutPoint>, Option<ChannelId>, Vec<OutPoint>);
		let eligible_cache: RefCell<HashMap<CacheKey, planner::PlannerCoins>> =
			RefCell::new(HashMap::new());
		let empty_event_used: HashSet<OutPoint> = HashSet::new();

		run_plan_close_bump_funding_needed(
			&units,
			open_claims,
			&classification.active_live_bump_txs,
			&canonical_superseded,
			estimates,
			self.config,
			change_template,
			unconfirmed_coins_sat,
			|unit_id, working_active, allowed_own, preimage_channel_id, rep_wallet| {
				let mut active_ids: Vec<Txid> = working_active.iter().map(|t| t.txid).collect();
				active_ids.sort();
				let mut own_sorted: Vec<OutPoint> = allowed_own.iter().copied().collect();
				own_sorted.sort();
				let mut rep_sorted: Vec<OutPoint> = rep_wallet.iter().copied().collect();
				rep_sorted.sort();
				let key = (unit_id, active_ids, own_sorted, preimage_channel_id, rep_sorted);
				if let Some(cached) = eligible_cache.borrow().get(&key) {
					return cached.clone();
				}
				let (_, funding_txo) = unit_lock_context[unit_id];
				let (locked_excluded, closing_unpromoted_rounds) = lock_states
					.get(&funding_txo)
					.map(|(ex, rnd)| (ex, rnd))
					.unwrap_or((&empty_excluded, &empty_rounds));
				let working_classification = BumpTxClassification {
					confirmed_ahead_of_bdk_inputs: classification
						.confirmed_ahead_of_bdk_inputs
						.clone(),
					confirmed_anchor_child_inputs: classification
						.confirmed_anchor_child_inputs
						.clone(),
					dead_bump_txids: classification.dead_bump_txids.clone(),
					active_live_bump_txs: working_active.to_vec(),
					superseded_live_bump_txs: classification.superseded_live_bump_txs.clone(),
				};
				let eligible_raw = eligible_bump_utxos(
					&locked_wallet,
					open_claims,
					&working_classification,
					&BumpEligibilityQuery {
						locked_excluded,
						closing_unpromoted_round_txids: closing_unpromoted_rounds,
						event_used_coins: &empty_event_used,
						allowed_own_outpoints: allowed_own,
						preimage_channel_id,
						rep_wallet_inputs: rep_wallet,
					},
				);
				let coins = planner_coins_from_eligible(&locked_wallet, eligible_raw);
				eligible_cache.borrow_mut().insert(key, coins.clone());
				coins
			},
		)
	}

	pub(crate) async fn handle_event(
		&self, event: &BumpTransactionEvent, chain_monitor: &ChainMonitor, fallback_tip: u32,
	) {
		let Ok(open_claims) = self.wallet.open_bump_claims_for_selection() else {
			return;
		};
		let estimates = self.current_fee_estimates();
		let last_stepped_tip = self.last_stepped_tip.lock().expect("lock").clone();

		let (channel_id, counterparty_node_id, closing_funding_txo, current_tip, close_claimed) =
			match event {
				BumpTransactionEvent::ChannelClose {
					channel_id,
					counterparty_node_id,
					commitment_tx,
					pending_htlcs,
					..
				} => {
					let monitor = chain_monitor.get_monitor(*channel_id).ok();
					let tip =
						monitor.as_ref().map_or(fallback_tip, |m| m.current_best_block().height);
					let (claimed_count, claimed_sat) = pending_htlcs
						.iter()
						.filter(|h| !h.offered && h.transaction_output_index.is_some())
						.filter(|h| {
							// Missing monitor fails safe by treating inbound HTLCs as claimed.
							monitor
								.as_ref()
								.map_or(true, |m| m.has_payment_preimage(&h.payment_hash))
						})
						.fold((0usize, 0u64), |(cnt, sum), h| {
							(cnt + 1, sum.saturating_add(h.amount_msat / 1000))
						});
					let funding_txo = commitment_tx.input.first().map(|txin| txin.previous_output);
					(
						*channel_id,
						*counterparty_node_id,
						funding_txo,
						tip,
						Some((claimed_count, claimed_sat)),
					)
				},
				BumpTransactionEvent::HTLCResolution {
					channel_id, counterparty_node_id, ..
				} => {
					let monitor = chain_monitor.get_monitor(*channel_id).ok();
					let tip =
						monitor.as_ref().map_or(fallback_tip, |m| m.current_best_block().height);
					let funding_txo =
						monitor.as_ref().map(|m| m.get_funding_txo().into_bitcoin_outpoint());
					(*channel_id, *counterparty_node_id, funding_txo, tip, None)
				},
			};

		let Some((locked_excluded, closing_unpromoted_rounds)) =
			self.wallet.bump_lock_state(closing_funding_txo)
		else {
			log_error!(
				self.logger,
				"Refusing bump coin selection for channel {}: lock state fail-stopped",
				channel_id
			);
			return;
		};
		let mut recorded_round_fees = HashMap::new();
		if matches!(event, BumpTransactionEvent::ChannelClose { .. }) {
			for &round_txid in &closing_unpromoted_rounds {
				if let Some(fee_sat) = self
					.wallet
					.channel_tx_facts(&round_txid)
					.await
					.and_then(|facts| facts.local_figures)
					.and_then(|figures| figures.fee_paid_msat)
					.map(|msat| msat / 1000)
				{
					recorded_round_fees.insert(round_txid, fee_sat);
				}
			}
		}

		{
			let mut cache = self.last_inputs.lock().expect("lock");
			match event {
				BumpTransactionEvent::ChannelClose {
					commitment_tx,
					commitment_tx_fee_satoshis,
					anchor_descriptor,
					pending_htlcs,
					..
				} => {
					let input = build_channel_close_input(
						commitment_tx,
						*commitment_tx_fee_satoshis,
						anchor_descriptor,
						!pending_htlcs.is_empty(),
						close_claimed,
					);
					cache.channel_closes.insert(
						anchor_descriptor.outpoint,
						(channel_id, closing_funding_txo, input),
					);
					let fees_map: BTreeMap<Txid, u64> =
						recorded_round_fees.iter().map(|(&k, &v)| (k, v)).collect();
					cache.recorded_round_fees.insert(channel_id, fees_map);
				},
				BumpTransactionEvent::HTLCResolution { claim_id, htlc_descriptors, .. }
					if !htlc_descriptors.is_empty() =>
				{
					let input =
						build_htlc_resolution_input(channel_id, htlc_descriptors, &open_claims);
					cache
						.htlc_resolutions
						.insert(claim_id.0, (channel_id, closing_funding_txo, input));
				},
				BumpTransactionEvent::HTLCResolution { .. } => {},
			}
			cache.prune_for_open_claims(&open_claims);
		}

		let actions = self.plan_and_reserve_actions(
			event,
			&open_claims,
			&locked_excluded,
			&closing_unpromoted_rounds,
			&recorded_round_fees,
			estimates,
			&last_stepped_tip,
			current_tip,
			close_claimed,
		);

		for action in actions {
			match action {
				ExecutableAction::Build { scoped_event, selection, covered_outpoints, _guard } => {
					let Some(slot_guard) = self.coin_selector.install_scoped_selection(selection)
					else {
						log_error!(
							self.logger,
							"Scoped bump selection slot already occupied for channel {}",
							channel_id
						);
						continue;
					};
					let before_broadcasts = self.broadcaster.bump_broadcast_count();
					self.handler.handle_event(&scoped_event).await;
					if self.broadcaster.bump_broadcast_count() > before_broadcasts {
						let mut stepped = self.last_stepped_tip.lock().expect("lock");
						for outpoint in covered_outpoints {
							stepped.insert(outpoint, current_tip);
						}
					}
					drop(slot_guard);
					drop(_guard);
				},
				ExecutableAction::BroadcastCommitmentDirectly(reason) => {
					if let BumpTransactionEvent::ChannelClose { commitment_tx, .. } = event {
						match reason {
							DirectCommitmentReason::CannotImproveOnCommitment => {
								log_warn!(
									self.logger,
									"No wallet coin improves on commitment {} feerate; broadcasting commitment directly",
									commitment_tx.compute_txid()
								);
							},
							DirectCommitmentReason::KeyedAnchorNoCoin => {
								log_warn!(
									self.logger,
									"No affordable wallet coin for keyed-anchor close {}; broadcasting commitment directly",
									commitment_tx.compute_txid()
								);
							},
							DirectCommitmentReason::TargetAlreadyMet => {
								log_debug!(
									self.logger,
									"Commitment {} already meets target feerate; broadcasting directly",
									commitment_tx.compute_txid()
								);
							},
						}
						self.broadcaster.broadcast_transactions(&[(
							commitment_tx,
							LdkTransactionType::UnilateralClose {
								counterparty_node_id,
								channel_id,
							},
						)]);
					}
				},
				ExecutableAction::Rebroadcast { tx, covered_outpoints, at_ceiling } => {
					log_debug!(
						self.logger,
						"Rebroadcasting live bump transaction {} for channel {} (at_ceiling={})",
						tx.compute_txid(),
						channel_id,
						at_ceiling
					);
					match event {
						BumpTransactionEvent::ChannelClose { commitment_tx, .. } => {
							self.broadcaster.broadcast_transactions(&[
								(
									commitment_tx,
									LdkTransactionType::UnilateralClose {
										counterparty_node_id,
										channel_id,
									},
								),
								(
									&tx,
									LdkTransactionType::AnchorBump {
										counterparty_node_id,
										channel_id,
									},
								),
							]);
						},
						BumpTransactionEvent::HTLCResolution { .. } => {
							self.broadcaster.broadcast_transactions(&[(
								&tx,
								LdkTransactionType::Claim { counterparty_node_id, channel_id },
							)]);
						},
					}
					if at_ceiling {
						let mut stepped = self.last_stepped_tip.lock().expect("lock");
						for outpoint in covered_outpoints {
							stepped.insert(outpoint, current_tip);
						}
					}
				},
			}
		}
	}

	fn plan_and_reserve_actions(
		&self, event: &BumpTransactionEvent,
		open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
		locked_excluded: &HashSet<OutPoint>, closing_unpromoted_rounds: &HashSet<Txid>,
		recorded_round_fees: &HashMap<Txid, u64>, estimates: PlannerFeeEstimates,
		last_stepped_tip: &HashMap<OutPoint, u32>, current_tip: u32,
		close_claimed: Option<(usize, u64)>,
	) -> Vec<ExecutableAction> {
		let mut locked_wallet = self.wallet.inner.lock().expect("lock");
		let change_template = change_template_for_wallet(&locked_wallet);

		let mut commitment_packages = HashMap::new();
		if let BumpTransactionEvent::ChannelClose {
			commitment_tx,
			commitment_tx_fee_satoshis,
			..
		} = event
		{
			commitment_packages.insert(
				commitment_tx.compute_txid(),
				CommitmentPackage {
					weight_wu: commitment_tx.weight().to_wu(),
					fee_sat: *commitment_tx_fee_satoshis,
				},
			);
		}
		let classification = classify_bump_txs(&locked_wallet, open_claims, &commitment_packages);
		let canonical_superseded: Vec<LiveBumpTx> = classification
			.superseded_live_bump_txs
			.iter()
			.filter(|live| {
				locked_wallet.get_tx(live.txid).is_some_and(|tx| !tx.chain_position.is_confirmed())
			})
			.cloned()
			.collect();

		let plan = match event {
			BumpTransactionEvent::ChannelClose {
				commitment_tx,
				commitment_tx_fee_satoshis,
				anchor_descriptor,
				pending_htlcs,
				..
			} => {
				let input = build_channel_close_input(
					commitment_tx,
					*commitment_tx_fee_satoshis,
					anchor_descriptor,
					!pending_htlcs.is_empty(),
					close_claimed,
				);
				let conflicting_rounds = compute_conflicting_rounds(
					&locked_wallet,
					closing_unpromoted_rounds,
					recorded_round_fees,
				);
				let rep_wallet_inputs: HashSet<OutPoint> = classification
					.active_live_bump_txs
					.iter()
					.find(|live| live.non_wallet_inputs.contains(&anchor_descriptor.outpoint))
					.map(|live| live.wallet_inputs.iter().copied().collect())
					.unwrap_or_default();
				let allowed_own_outpoints: HashSet<OutPoint> =
					std::iter::once(anchor_descriptor.outpoint).collect();
				let empty = HashSet::new();
				let eligible_raw = eligible_bump_utxos(
					&locked_wallet,
					open_claims,
					&classification,
					&BumpEligibilityQuery {
						locked_excluded,
						closing_unpromoted_round_txids: closing_unpromoted_rounds,
						event_used_coins: &empty,
						allowed_own_outpoints: &allowed_own_outpoints,
						preimage_channel_id: None,
						rep_wallet_inputs: &rep_wallet_inputs,
					},
				);
				let eligible = planner_coins_from_eligible(&locked_wallet, eligible_raw);
				run_plan_channel_close(
					&input,
					&classification.active_live_bump_txs,
					&canonical_superseded,
					&conflicting_rounds,
					&eligible,
					estimates,
					self.config,
					change_template,
					last_stepped_tip,
					current_tip,
				)
			},
			BumpTransactionEvent::HTLCResolution { channel_id, htlc_descriptors, .. } => {
				if htlc_descriptors.is_empty() {
					return Vec::new();
				}
				let input = build_htlc_resolution_input(*channel_id, htlc_descriptors, open_claims);
				run_plan_htlc_resolution(
					&input,
					open_claims,
					&classification.active_live_bump_txs,
					&canonical_superseded,
					estimates,
					self.config,
					change_template,
					last_stepped_tip,
					current_tip,
					|working_active,
					 allowed_own_outpoints,
					 event_used_coins,
					 preimage_channel_id,
					 rep_wallet_inputs| {
						let working_classification = BumpTxClassification {
							confirmed_ahead_of_bdk_inputs: classification
								.confirmed_ahead_of_bdk_inputs
								.clone(),
							confirmed_anchor_child_inputs: classification
								.confirmed_anchor_child_inputs
								.clone(),
							dead_bump_txids: classification.dead_bump_txids.clone(),
							active_live_bump_txs: working_active.to_vec(),
							superseded_live_bump_txs: classification
								.superseded_live_bump_txs
								.clone(),
						};
						let eligible_raw = eligible_bump_utxos(
							&locked_wallet,
							open_claims,
							&working_classification,
							&BumpEligibilityQuery {
								locked_excluded,
								closing_unpromoted_round_txids: closing_unpromoted_rounds,
								event_used_coins,
								allowed_own_outpoints,
								preimage_channel_id,
								rep_wallet_inputs,
							},
						);
						planner_coins_from_eligible(&locked_wallet, eligible_raw)
					},
				)
			},
		};

		let mut executable = Vec::with_capacity(plan.actions.len());
		let mut used_fresh_internal = false;
		for action in plan.actions {
			match action {
				PlannedAction::Build(build_plan) => {
					let Some(confirmed_utxos) = build_plan
						.selected_coins
						.iter()
						.map(|op| confirmed_utxo_from_wallet(&locked_wallet, *op))
						.collect::<Option<Vec<_>>>()
					else {
						log_error!(
							self.logger,
							"Planned bump coin missing from wallet tx graph; skipping action"
						);
						continue;
					};
					let change_output = build_plan.change_sat.map(|value_sat| {
						let script_pubkey = reusable_change_script(
							&locked_wallet,
							&classification.active_live_bump_txs,
							&build_plan.covered_outpoints,
							build_plan.preferred_rep_txid,
						)
						.unwrap_or_else(|| {
							let info = if !used_fresh_internal {
								used_fresh_internal = true;
								locked_wallet.next_unused_address(KeychainKind::Internal)
							} else {
								locked_wallet.reveal_next_address(KeychainKind::Internal)
							};
							info.address.script_pubkey()
						});
						TxOut { value: Amount::from_sat(value_sat), script_pubkey }
					});
					let scoped_event = match event {
						BumpTransactionEvent::ChannelClose {
							channel_id,
							counterparty_node_id,
							claim_id,
							commitment_tx,
							commitment_tx_fee_satoshis,
							anchor_descriptor,
							pending_htlcs,
							..
						} => BumpTransactionEvent::ChannelClose {
							channel_id: *channel_id,
							counterparty_node_id: *counterparty_node_id,
							claim_id: *claim_id,
							package_target_feerate_sat_per_1000_weight: build_plan
								.target_feerate_sat_per_1000_weight,
							commitment_tx: commitment_tx.clone(),
							commitment_tx_fee_satoshis: *commitment_tx_fee_satoshis,
							anchor_descriptor: anchor_descriptor.clone(),
							pending_htlcs: pending_htlcs.clone(),
						},
						BumpTransactionEvent::HTLCResolution {
							channel_id,
							counterparty_node_id,
							claim_id,
							htlc_descriptors,
							tx_lock_time,
							..
						} => BumpTransactionEvent::HTLCResolution {
							channel_id: *channel_id,
							counterparty_node_id: *counterparty_node_id,
							claim_id: *claim_id,
							target_feerate_sat_per_1000_weight: build_plan
								.target_feerate_sat_per_1000_weight,
							htlc_descriptors: build_plan
								.descriptor_indices
								.iter()
								.map(|&idx| htlc_descriptors[idx].clone())
								.collect(),
							tx_lock_time: *tx_lock_time,
						},
					};
					let _guard =
						self.wallet.reserve_in_flight_bump_inputs(build_plan.selected_coins);
					executable.push(ExecutableAction::Build {
						scoped_event,
						selection: CoinSelection { confirmed_utxos, change_output },
						covered_outpoints: build_plan.covered_outpoints,
						_guard,
					});
				},
				PlannedAction::BroadcastCommitmentDirectly(reason) => {
					executable.push(ExecutableAction::BroadcastCommitmentDirectly(reason));
				},
				PlannedAction::Rebroadcast { tx, covered_outpoints, at_ceiling } => {
					executable.push(ExecutableAction::Rebroadcast {
						tx,
						covered_outpoints,
						at_ceiling,
					});
				},
			}
		}
		executable
	}
}

#[cfg(test)]
mod tests {
	use std::sync::{mpsc, Arc};
	use std::time::Duration;

	use bitcoin::hashes::Hash;
	use bitcoin::{Network, OutPoint, Txid};
	use lightning::chain::channelmonitor::ConfirmedSpend;
	use lightning::chain::ClaimId;

	use super::*;
	use crate::builder::NodeBuilder;
	use crate::config::Config;
	use crate::entropy::NodeEntropy;
	use crate::event::tests::SharedBarrierTestStore;
	use crate::event::Event;
	use crate::io::test_utils::random_storage_path;
	use crate::wallet::provenance::{ChannelLiveness, NodeChannelLiveness};
	use crate::Node;

	const DEADLINE: Duration = Duration::from_secs(30);

	fn claim(vout: u32, claim_id: Option<u8>, kind: OpenBumpClaimKind) -> OpenBumpClaim {
		OpenBumpClaim {
			claim_id: claim_id.map(|byte| ClaimId([byte; 32])),
			outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), vout),
			kind,
			confirmed_spend: None,
		}
	}

	fn htlc(vout: u32, claim_id: Option<u8>, has_preimage: bool, amount_sat: u64) -> OpenBumpClaim {
		let kind = OpenBumpClaimKind::HolderHtlc { has_preimage, cltv_expiry: 100, amount_sat };
		claim(vout, claim_id, kind)
	}

	fn anchor() -> OpenBumpClaim {
		claim(0, Some(0), OpenBumpClaimKind::ChannelCloseAnchor { amount_sat: 0 })
	}

	fn confirmed(claim: OpenBumpClaim) -> OpenBumpClaim {
		let spend = ConfirmedSpend { txid: Txid::from_byte_array([2; 32]), height: 100 };
		OpenBumpClaim { confirmed_spend: Some(spend), ..claim }
	}

	#[test]
	fn rate_from_budget_rounds_down_and_saturates() {
		assert_eq!(rate_from_budget(1_000, 3_000), 333);
		assert_eq!(rate_from_budget(5, 0), 5_000);
		assert_eq!(rate_from_budget(u64::MAX, 1), u32::MAX);
	}

	#[test]
	fn htlc_ceilings_pin_the_zero_fee_commitment_weights() {
		// Claim 973 WU, close 1418 WU with one HTLC and 1590 WU with two.
		assert_eq!(htlc_value_ceiling_kwu(true, 600, 1, 1), 250);
		assert_eq!(htlc_value_ceiling_kwu(true, 600, 1, 2), 234);
		assert_eq!(htlc_value_ceiling_kwu(true, 1_200, 2, 2), 372);
		// Claim 934 WU.
		assert_eq!(htlc_value_ceiling_kwu(false, 934, 1, 1), 1_000);
	}

	#[test]
	fn no_claims_are_not_economic() {
		assert!(!has_economic_open_bump_claims(&[]));
	}

	#[test]
	fn an_anchor_is_economic_until_its_spend_confirms() {
		assert!(has_economic_open_bump_claims(&[anchor()]));
		assert!(!has_economic_open_bump_claims(&[confirmed(anchor())]));
	}

	#[test]
	fn separate_uneconomic_preimage_packages_do_not_add_up() {
		let claims = [htlc(1, Some(1), true, 600), htlc(2, Some(2), true, 600)];
		assert!(!has_economic_open_bump_claims(&claims));
	}

	#[test]
	fn htlcs_of_one_preimage_package_add_up() {
		let claims = [htlc(1, Some(1), true, 600), htlc(2, Some(1), true, 600)];
		assert!(has_economic_open_bump_claims(&claims));
	}

	#[test]
	fn a_lone_preimage_htlc_is_economic_from_605_sat() {
		assert!(!has_economic_open_bump_claims(&[htlc(1, Some(1), true, 604)]));
		assert!(has_economic_open_bump_claims(&[htlc(1, Some(1), true, 605)]));
	}

	#[test]
	fn a_locktimed_timeout_htlc_is_economic_from_237_sat() {
		assert!(!has_economic_open_bump_claims(&[htlc(1, None, false, 236)]));
		assert!(has_economic_open_bump_claims(&[htlc(1, None, false, 237)]));
	}

	#[test]
	fn locktimed_htlcs_do_not_add_up() {
		let claims = [htlc(1, None, false, 236), htlc(2, None, false, 236)];
		assert!(!has_economic_open_bump_claims(&claims));
	}

	#[test]
	fn a_confirmed_htlc_is_not_economic() {
		assert!(!has_economic_open_bump_claims(&[confirmed(htlc(1, Some(1), true, 100_000))]));
	}

	fn node_over(store: SharedBarrierTestStore, runtime: &tokio::runtime::Runtime) -> Node {
		let mut config = Config::default();
		config.network = Network::Regtest;
		config.storage_dir_path = random_storage_path().to_str().unwrap().to_owned();
		let mut builder = NodeBuilder::from_config(config);
		builder.set_runtime(runtime.handle().clone()).unwrap();
		builder.build_with_store(NodeEntropy::from_seed_bytes([42; 64]), store).unwrap()
	}

	fn single_threaded_runtime() -> tokio::runtime::Runtime {
		tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.max_blocking_threads(1)
			.enable_all()
			.build()
			.unwrap()
	}

	#[test]
	fn event_handled_async_yields_its_only_worker_with_the_blocking_pool_saturated() {
		let runtime = single_threaded_runtime();
		let store = SharedBarrierTestStore::new();
		let node = Arc::new(node_over(store.clone(), &runtime));
		let event = Event::SpliceNegotiationFailed {
			channel_id: lightning::ln::types::ChannelId([1; 32]),
			user_channel_id: crate::UserChannelId(1),
			counterparty_node_id: node.node_id(),
			reason: None,
			parameters: None,
			user_splice_id: None,
		};
		runtime.block_on(node.event_queue.add_event(event)).unwrap();

		let (unblock, blocked) = mpsc::channel::<()>();
		let (occupied, is_occupied) = mpsc::channel();
		runtime.spawn_blocking(move || {
			occupied.send(()).unwrap();
			let _ = blocked.recv();
		});
		is_occupied.recv_timeout(DEADLINE).unwrap();

		let entered = Arc::new(tokio::sync::Notify::new());
		let release = Arc::new(tokio::sync::Notify::new());
		*store.event_write_barrier.lock().unwrap() =
			Some((Arc::clone(&entered), Arc::clone(&release)));

		let (report, outcome) = mpsc::channel();
		let handling = Arc::clone(&node);
		runtime.spawn(async move {
			report.send(handling.event_handled_async().await).unwrap();
		});
		// Only runs if the pending write left the worker free.
		runtime.spawn(async move {
			entered.notified().await;
			release.notify_one();
		});

		assert_eq!(outcome.recv_timeout(DEADLINE), Ok(Ok(())));
		assert_eq!(node.next_event(), None);
		unblock.send(()).unwrap();
	}

	#[test]
	fn open_bump_claims_are_unknown_once_the_chain_monitor_is_dropped() {
		let runtime = single_threaded_runtime();
		let node = node_over(SharedBarrierTestStore::new(), &runtime);
		let liveness = NodeChannelLiveness::new(
			&node.channel_manager,
			&node.chain_monitor,
			&node.output_sweeper,
		);
		assert_eq!(liveness.open_bump_claims(), Some(HashMap::new()));

		drop(node);
		// Tasks the builder spawned on the runtime hold the chain monitor until it goes too.
		drop(runtime);

		assert_eq!(liveness.open_bump_claims(), None);
	}

	mod bump_tx_tests {
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::{Arc, Mutex};
		use std::time::Duration;

		use bdk_chain::{BlockId, ConfirmationBlockTime, TxUpdate};
		use bdk_wallet::KeychainKind;
		use bitcoin::absolute::LockTime;
		use bitcoin::block::Header;
		use bitcoin::hashes::Hash;
		use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
		use bitcoin::transaction::Version;
		use bitcoin::{
			Amount, Block, BlockHash, CompactTarget, FeeRate, Network, OutPoint, ScriptBuf,
			Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Txid, Witness,
		};
		use lightning::chain::chaininterface::{
			BroadcasterInterface, TransactionType as LdkTransactionType,
		};
		use lightning::chain::channelmonitor::{ConfirmedSpend, OpenBumpClaim, OpenBumpClaimKind};
		use lightning::chain::{ClaimId, Listen};
		use lightning::io;
		use lightning::ln::types::ChannelId;
		use lightning::util::persist::{
			KVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
		};
		use lightning::util::wallet_utils::{CoinSelection, CoinSelectionSource, ConfirmedUtxo};

		use super::super::*;
		use crate::builder::NodeBuilder;
		use crate::config::Config;
		use crate::entropy::NodeEntropy;
		use crate::event::Event;
		use crate::fail_stop::{FailStopCell, FailStopOperation, FailStopRecord};
		use crate::io::test_utils::{random_storage_path, InMemoryStore};
		use crate::payment::store::TransactionType;
		use crate::payment::{
			ConfirmationStatus, OnchainOperationId, PaymentDirection, PaymentKind, PaymentStatus,
		};
		use crate::wallet::input_owners::{InputOwners, SignedRound};
		use crate::wallet::owned_locks::SignedRoundError;
		use crate::wallet::provenance::{ChannelLiveness, ChannelOutput};
		use crate::wallet::{OnchainPaymentTracker, OnchainSendAmount, PreparedSendAmount};
		use crate::{Error, Node, NodeMetrics, PersistedNodeMetrics};
		use lightning::ln::channelmanager::PaymentId;

		#[derive(Clone)]
		struct ToggleFailStore {
			inner: Arc<InMemoryStore>,
			fail_writes: Arc<AtomicBool>,
		}

		impl ToggleFailStore {
			fn new() -> Self {
				Self {
					inner: Arc::new(InMemoryStore::new()),
					fail_writes: Arc::new(AtomicBool::new(false)),
				}
			}
		}

		impl KVStore for ToggleFailStore {
			fn read(
				&self, primary: &str, secondary: &str, key: &str,
			) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
				KVStore::read(&*self.inner, primary, secondary, key)
			}

			fn write(
				&self, primary: &str, secondary: &str, key: &str, buf: Vec<u8>,
			) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
				let inner = Arc::clone(&self.inner);
				let fail = self.fail_writes.load(Ordering::SeqCst);
				let primary = primary.to_owned();
				let secondary = secondary.to_owned();
				let key = key.to_owned();
				async move {
					if fail {
						return Err(io::Error::new(io::ErrorKind::Other, "injected write failure"));
					}
					KVStore::write(&*inner, &primary, &secondary, &key, buf).await
				}
			}

			fn remove(
				&self, primary: &str, secondary: &str, key: &str, lazy: bool,
			) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
				KVStore::remove(&*self.inner, primary, secondary, key, lazy)
			}

			fn list(
				&self, primary: &str, secondary: &str,
			) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
				KVStore::list(&*self.inner, primary, secondary)
			}
		}

		impl PaginatedKVStore for ToggleFailStore {
			fn list_paginated(
				&self, primary: &str, secondary: &str, page_token: Option<PageToken>,
			) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send
			{
				PaginatedKVStore::list_paginated(&*self.inner, primary, secondary, page_token)
			}
		}

		struct RecordingBroadcaster {
			calls: Mutex<Vec<Vec<Txid>>>,
		}

		impl RecordingBroadcaster {
			fn new() -> Self {
				Self { calls: Mutex::new(Vec::new()) }
			}
		}

		impl BroadcasterInterface for RecordingBroadcaster {
			fn broadcast_transactions(&self, txs: &[(&Transaction, LdkTransactionType)]) {
				let txids = txs.iter().map(|(tx, _)| tx.compute_txid()).collect();
				self.calls.lock().unwrap().push(txids);
			}
		}

		struct MapLiveness {
			claims: Mutex<Option<HashMap<OutPoint, (ChannelId, OpenBumpClaim)>>>,
		}

		impl MapLiveness {
			fn new(claims: HashMap<OutPoint, (ChannelId, OpenBumpClaim)>) -> Arc<Self> {
				Arc::new(Self { claims: Mutex::new(Some(claims)) })
			}

			fn unavailable() -> Arc<Self> {
				Arc::new(Self { claims: Mutex::new(None) })
			}
		}

		impl ChannelLiveness for MapLiveness {
			fn live_channels(&self) -> Option<HashSet<ChannelId>> {
				Some(HashSet::new())
			}

			fn channel_outputs(&self) -> Option<Vec<ChannelOutput>> {
				Some(Vec::new())
			}

			fn spendable_txouts(&self) -> Option<Vec<(OutPoint, TxOut)>> {
				Some(Vec::new())
			}

			fn has_unresolved_close(&self) -> Option<bool> {
				Some(false)
			}

			fn open_bump_claims(&self) -> Option<HashMap<OutPoint, (ChannelId, OpenBumpClaim)>> {
				self.claims.lock().unwrap().clone()
			}
		}

		fn test_node_with_store<S>(store: S) -> Node
		where
			S: lightning::util::persist::KVStore
				+ lightning::util::persist::PaginatedKVStore
				+ Send
				+ Sync
				+ 'static,
		{
			let mut config = Config::default();
			config.network = Network::Regtest;
			config.emit_onchain_wallet_synced_events = true;
			config.storage_dir_path = random_storage_path().to_str().unwrap().to_owned();
			let builder = NodeBuilder::from_config(config);
			builder.build_with_store(NodeEntropy::from_seed_bytes([7; 64]), store).unwrap()
		}

		fn test_node() -> Node {
			test_node_with_store(InMemoryStore::new())
		}

		fn test_node_without_liveness() -> Arc<Wallet> {
			test_wallet_with_empty_signers(false)
		}

		fn test_wallet_with_empty_signers(empty_signers: bool) -> Arc<Wallet> {
			let store: Arc<crate::types::DynStore> =
				Arc::new(crate::types::DynStoreWrapper(InMemoryStore::new()));
			let logger = Arc::new(Logger::new_log_facade());
			let mut config = Config::default();
			config.network = Network::Regtest;
			let config = Arc::new(config);
			let runtime = Arc::new(crate::runtime::Runtime::new(Arc::clone(&logger)).unwrap());
			let mut persister =
				KVStoreWalletPersister::new(Arc::clone(&store), Arc::clone(&logger));
			let secp = Secp256k1::new();
			let ext = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
			let int = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
			let (descriptor, keymap) =
				bdk_wallet::descriptor::IntoWalletDescriptor::into_wallet_descriptor(
					ext,
					&secp,
					Network::Regtest.into(),
				)
				.unwrap();
			let (change_descriptor, change_keymap) =
				bdk_wallet::descriptor::IntoWalletDescriptor::into_wallet_descriptor(
					int,
					&secp,
					Network::Regtest.into(),
				)
				.unwrap();
			let signers = if empty_signers {
				[
					bdk_wallet::signer::SignersContainer::new(),
					bdk_wallet::signer::SignersContainer::new(),
				]
			} else {
				[
					bdk_wallet::signer::SignersContainer::build(keymap, &descriptor, &secp),
					bdk_wallet::signer::SignersContainer::build(
						change_keymap,
						&change_descriptor,
						&secp,
					),
				]
			};
			let bdk_wallet = runtime
				.block_on(
					bdk_wallet::Wallet::create(descriptor, change_descriptor)
						.network(Network::Regtest)
						.create_wallet_async(&mut persister),
				)
				.unwrap();
			let fee_estimator = Arc::new(crate::fee_estimator::OnchainFeeEstimator::new());
			let broadcaster = Arc::new(Broadcaster::new(Arc::clone(&logger)));
			let metrics = Arc::new(PersistedNodeMetrics::new(NodeMetrics::default()));
			let (chain_source, _) = crate::chain::ChainSource::new_esplora(
				"http://localhost:1".to_string(),
				HashMap::new(),
				crate::config::EsploraSyncConfig::default(),
				Arc::clone(&fee_estimator),
				Arc::clone(&broadcaster),
				Arc::clone(&store),
				Arc::clone(&config),
				Arc::clone(&logger),
				metrics,
			)
			.unwrap();
			let payment_store = Arc::new(crate::types::PaymentStore::new(
				Vec::new(),
				crate::data_store::KeepLeastRecentlyUsed::new(
					crate::config::PAYMENT_CACHE_CAPACITY,
				),
				crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
				crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
				Arc::clone(&store),
				Arc::clone(&logger),
			));
			let payment_tracker = Arc::new(OnchainPaymentTracker::new(
				Vec::new(),
				crate::data_store::KeepAllEntries,
				crate::io::ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
				crate::io::ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
				Arc::clone(&store),
				Arc::clone(&logger),
			));
			let facts_store = Arc::new(crate::types::ChannelTxFactsStore::new(
				Vec::new(),
				crate::data_store::KeepLeastRecentlyUsed::new(
					crate::config::CHANNEL_TX_FACTS_CACHE_CAPACITY,
				),
				crate::io::CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
				crate::io::CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
				Arc::clone(&store),
				Arc::clone(&logger),
			));
			let owners_store = crate::wallet::input_owners::InputOwnersStore::new(store);
			let owners = runtime.block_on(owners_store.read(Vec::new())).unwrap();
			let fail_stop = FailStopCell::new(None).0;
			Arc::new(Wallet::new(
				bdk_wallet,
				signers,
				persister,
				Vec::new(),
				broadcaster,
				fee_estimator,
				Arc::new(chain_source),
				payment_store,
				runtime,
				config,
				logger,
				payment_tracker,
				facts_store,
				HashSet::new(),
				crate::wallet::owned_locks::OwnersState::new(owners_store, owners, fail_stop),
				crate::wallet::self_split::SelfSplitState::default(),
			))
		}

		fn test_pubkey(byte: u8) -> PublicKey {
			let secp = Secp256k1::new();
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[byte; 32]).unwrap())
		}

		fn external_addr(wallet: &Wallet, idx: u32) -> bitcoin::Address {
			wallet.inner.lock().unwrap().peek_address(KeychainKind::External, idx).address
		}

		fn foreign_script(tag: u8) -> ScriptBuf {
			ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([tag; 20]))
		}

		fn foreign_addr(tag: u8) -> bitcoin::Address {
			bitcoin::Address::from_script(&foreign_script(tag), Network::Regtest).unwrap()
		}

		fn block_hash(byte: u8) -> BlockHash {
			BlockHash::from_byte_array([byte; 32])
		}

		fn fake_block(prev_hash: BlockHash, height_byte: u8, txs: Vec<Transaction>) -> Block {
			let header = Header {
				version: bitcoin::block::Version::TWO,
				prev_blockhash: prev_hash,
				merkle_root: TxMerkleNode::all_zeros(),
				time: 1_700_000_000 + u32::from(height_byte),
				bits: CompactTarget::from_consensus(0x207f_ffff),
				nonce: u32::from(height_byte),
			};
			Block { header, txdata: txs }
		}

		fn set_confirmed_coin(
			wallet: &Wallet, idx: u32, seed: u8, amount_sat: u64, height: u32,
		) -> OutPoint {
			let spk = external_addr(wallet, idx).script_pubkey();
			let tx = Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([seed; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![TxOut { value: Amount::from_sat(amount_sat), script_pubkey: spk }],
			};
			let txid = tx.compute_txid();
			let anchor = ConfirmationBlockTime {
				block_id: BlockId { height, hash: block_hash(height as u8) },
				confirmation_time: 1_700_000_000 + u64::from(height),
			};
			let mut locked = wallet.inner.lock().unwrap();
			let mut tx_update = TxUpdate::default();
			tx_update.txs.push(Arc::new(tx));
			tx_update.anchors.insert((anchor, txid));
			let tip = BlockId { height, hash: block_hash(height as u8) };
			let cp = locked.latest_checkpoint().insert(tip);
			locked
				.apply_update(bdk_wallet::Update {
					tx_update,
					chain: Some(cp),
					..Default::default()
				})
				.unwrap();
			let _ = locked.take_staged();
			OutPoint::new(txid, 0)
		}

		fn set_confirmed_coins(
			wallet: &Wallet, coins: &[(u32, u8, u64)], height: u32,
		) -> Vec<OutPoint> {
			let mut tx_update = TxUpdate::default();
			let anchor = ConfirmationBlockTime {
				block_id: BlockId { height, hash: block_hash(height as u8) },
				confirmation_time: 1_700_000_000 + u64::from(height),
			};
			let mut outpoints = Vec::new();
			for &(idx, seed, amount_sat) in coins {
				let spk = external_addr(wallet, idx).script_pubkey();
				let tx = Transaction {
					version: Version::TWO,
					lock_time: LockTime::ZERO,
					input: vec![TxIn {
						previous_output: OutPoint::new(Txid::from_byte_array([seed; 32]), 0),
						script_sig: ScriptBuf::new(),
						sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
						witness: Witness::new(),
					}],
					output: vec![TxOut { value: Amount::from_sat(amount_sat), script_pubkey: spk }],
				};
				let txid = tx.compute_txid();
				tx_update.txs.push(Arc::new(tx));
				tx_update.anchors.insert((anchor, txid));
				outpoints.push(OutPoint::new(txid, 0));
			}
			let mut locked = wallet.inner.lock().unwrap();
			let tip = BlockId { height, hash: block_hash(height as u8) };
			let cp = locked.latest_checkpoint().insert(tip);
			locked
				.apply_update(bdk_wallet::Update {
					tx_update,
					chain: Some(cp),
					..Default::default()
				})
				.unwrap();
			let _ = locked.take_staged();
			outpoints
		}

		fn bump_tx(
			wallet_inputs: &[OutPoint], non_wallet_inputs: &[OutPoint], output_sats: u64,
			output_script: ScriptBuf, lock_time: u32,
		) -> Transaction {
			let input = non_wallet_inputs
				.iter()
				.chain(wallet_inputs.iter())
				.map(|&previous_output| TxIn {
					previous_output,
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				})
				.collect();
			Transaction {
				version: Version::TWO,
				lock_time: LockTime::from_consensus(lock_time),
				input,
				output: vec![TxOut {
					value: Amount::from_sat(output_sats),
					script_pubkey: output_script,
				}],
			}
		}

		fn open_anchor_claim(
			outpoint: OutPoint, channel_id: u8, amount_sat: u64,
			confirmed_spend: Option<ConfirmedSpend>,
		) -> (OutPoint, (ChannelId, OpenBumpClaim)) {
			(
				outpoint,
				(
					ChannelId([channel_id; 32]),
					OpenBumpClaim {
						claim_id: Some(ClaimId([channel_id; 32])),
						outpoint,
						kind: OpenBumpClaimKind::ChannelCloseAnchor { amount_sat },
						confirmed_spend,
					},
				),
			)
		}

		fn open_htlc_claim(
			outpoint: OutPoint, channel_id: u8, has_preimage: bool, amount_sat: u64,
			confirmed_spend: Option<ConfirmedSpend>,
		) -> (OutPoint, (ChannelId, OpenBumpClaim)) {
			(
				outpoint,
				(
					ChannelId([channel_id; 32]),
					OpenBumpClaim {
						claim_id: Some(ClaimId([outpoint.vout as u8 + 1; 32])),
						outpoint,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage,
							cltv_expiry: 200,
							amount_sat,
						},
						confirmed_spend,
					},
				),
			)
		}

		fn insert_evicted_tx(wallet: &Wallet, tx: Transaction, evicted_at: u64) {
			let txid = tx.compute_txid();
			let mut locked = wallet.inner.lock().unwrap();
			locked.apply_unconfirmed_txs([(tx, evicted_at.saturating_sub(1))]);
			locked.apply_evicted_txs([(txid, evicted_at)]);
			let _ = locked.take_staged();
		}

		#[test]
		fn bump_broadcaster_records_anchor_and_claim_skips_bare_commit_and_never_waits_on_persister(
		) {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0x11, 50_000), (1, 0x19, 50_000)], 100);
			let (u1, u2) = (coins[0], coins[1]);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xa1; 32]), 0);
			let htlc_op = OutPoint::new(Txid::from_byte_array([0xa2; 32]), 1);

			let commit = bump_tx(
				&[],
				&[OutPoint::new(Txid::from_byte_array([0xf0; 32]), 0)],
				40_000,
				foreign_script(1),
				0,
			);
			let anchor_child = bump_tx(&[u1], &[anchor_op], 49_000, foreign_script(2), 0);
			let htlc_claim = bump_tx(&[u2], &[htlc_op], 49_500, foreign_script(3), 0);

			let recording = Arc::new(RecordingBroadcaster::new());
			let broadcaster = BumpBroadcaster::new(Arc::clone(&recording), Arc::clone(&wallet));
			let cp = test_pubkey(2);
			let ch = ChannelId([9; 32]);

			// Hold persister lock across broadcast to prove broadcast never waits on disk I/O.
			let _persister_guard = wallet.persister.try_lock().unwrap();
			broadcaster.broadcast_transactions(&[
				(
					&commit,
					LdkTransactionType::UnilateralClose {
						counterparty_node_id: cp,
						channel_id: ch,
					},
				),
				(
					&anchor_child,
					LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
				),
				(
					&htlc_claim,
					LdkTransactionType::Claim { counterparty_node_id: cp, channel_id: ch },
				),
			]);

			// Inner broadcaster called synchronously with all three txs.
			assert_eq!(
				*recording.calls.lock().unwrap(),
				vec![vec![
					commit.compute_txid(),
					anchor_child.compute_txid(),
					htlc_claim.compute_txid()
				]]
			);
			// Zero staged changes left in wallet.inner; 2 syncs queued (anchor + claim, not commit).
			{
				let mut locked = wallet.inner.lock().unwrap();
				assert!(locked.take_staged().is_none());
				assert!(locked.get_tx(commit.compute_txid()).is_none());
				assert!(locked.get_tx(anchor_child.compute_txid()).is_some());
				assert!(locked.get_tx(htlc_claim.compute_txid()).is_some());
			}
			assert_eq!(wallet.pending_bump_syncs.lock().unwrap().len(), 2);

			// Re-broadcasting already-canonical htlc_claim is a no-op.
			broadcaster.broadcast_transactions(&[(
				&htlc_claim,
				LdkTransactionType::Claim { counterparty_node_id: cp, channel_id: ch },
			)]);
			assert_eq!(wallet.pending_bump_syncs.lock().unwrap().len(), 2);

			// Evicting anchor_child and rebroadcasting re-applies it with a higher seen_at.
			let evicted_at = {
				let mut locked = wallet.inner.lock().unwrap();
				let prev = locked
					.tx_graph()
					.get_tx_node(anchor_child.compute_txid())
					.and_then(|n| n.last_seen)
					.unwrap();
				let evict_ts = prev + 5;
				locked.apply_evicted_txs([(anchor_child.compute_txid(), evict_ts)]);
				assert!(locked.get_tx(anchor_child.compute_txid()).is_none());
				let _ = locked.take_staged();
				evict_ts
			};
			broadcaster.broadcast_transactions(&[(
				&anchor_child,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			assert_eq!(wallet.pending_bump_syncs.lock().unwrap().len(), 3);
			let locked = wallet.inner.lock().unwrap();
			assert!(locked.get_tx(anchor_child.compute_txid()).is_some());
			let reapplied_seen = locked
				.tx_graph()
				.get_tx_node(anchor_child.compute_txid())
				.and_then(|n| n.last_seen)
				.unwrap();
			assert!(reapplied_seen > evicted_at);
		}

		#[test]
		fn bump_sync_flushes_fifo_before_apply_update_block_connected_and_owned_locks() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let u1 = set_confirmed_coin(&wallet, 0, 0x12, 50_000, 100);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xb1; 32]), 0);
			let t1 = bump_tx(&[u1], &[anchor_op], 49_000, foreign_script(1), 0);
			let t1_id = t1.compute_txid();
			let t2 = bump_tx(&[u1], &[anchor_op], 48_000, foreign_script(1), 0);
			let t2_id = t2.compute_txid();
			let cp = test_pubkey(2);
			let ch = ChannelId([1; 32]);
			let recording = Arc::new(RecordingBroadcaster::new());
			let broadcaster = BumpBroadcaster::new(recording, Arc::clone(&wallet));

			broadcaster.broadcast_transactions(&[(
				&t1,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			broadcaster.broadcast_transactions(&[(
				&t2,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			assert!(wallet.pending_bump_syncs.lock().unwrap().iter().any(|sync| sync
				.events
				.iter()
				.any(|e| matches!(
					e,
					bdk_wallet::WalletEvent::TxReplaced { txid, conflicts, .. }
						if *txid == t1_id && conflicts.iter().any(|(_, c)| *c == t2_id)
				))));
			node.runtime.block_on(wallet.finish_bump_broadcast());
			let mut synced_events = Vec::new();
			while let Some(ev) = node.next_event() {
				synced_events.push(ev);
				let _ = node.event_handled();
			}
			assert!(
				synced_events.iter().any(|e| matches!(
					e,
					Event::OnchainWalletSynced { txids, .. } if txids.contains(&t1_id)
				)),
				"expected OnchainWalletSynced for T1, got {synced_events:?}"
			);
			assert!(
				synced_events.iter().any(|e| matches!(
					e,
					Event::OnchainWalletSynced { txids, .. } if txids.contains(&t2_id)
				)),
				"expected OnchainWalletSynced for T2, got {synced_events:?}"
			);
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());

			let t3 = bump_tx(&[u1], &[anchor_op], 47_000, foreign_script(1), 0);
			let t3_id = t3.compute_txid();
			broadcaster.broadcast_transactions(&[(
				&t3,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			let mut tip_update = bdk_wallet::Update::default();
			tip_update.chain = Some(
				wallet
					.inner
					.lock()
					.unwrap()
					.latest_checkpoint()
					.insert(BlockId { height: 101, hash: block_hash(101) }),
			);
			node.runtime.block_on(wallet.apply_update(tip_update)).unwrap();
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());
			let mut order = Vec::new();
			while let Some(ev) = node.next_event() {
				if let Event::OnchainWalletSynced { txids, tip_height, .. } = ev {
					order.push((txids, tip_height));
				}
				let _ = node.event_handled();
			}
			let t3_pos = order.iter().position(|(txids, h)| txids.contains(&t3_id) && *h == 100);
			let tip_pos = order.iter().position(|(_, h)| *h == 101);
			assert!(
				t3_pos.is_some() && tip_pos.is_some() && t3_pos.unwrap() < tip_pos.unwrap(),
				"expected T3 sync at 100 before apply_update at 101, got {order:?}"
			);

			let t4 = bump_tx(&[u1], &[anchor_op], 46_000, foreign_script(1), 0);
			let t4_id = t4.compute_txid();
			broadcaster.broadcast_transactions(&[(
				&t4,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			let block102 = fake_block(block_hash(101), 102, Vec::new());
			wallet.block_connected(&block102, 102);
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());
			let mut bc_order = Vec::new();
			while let Some(ev) = node.next_event() {
				if let Event::OnchainWalletSynced { txids, tip_height, .. } = ev {
					bc_order.push((txids, tip_height));
				}
				let _ = node.event_handled();
			}
			let t4_pos = bc_order.iter().position(|(txids, h)| txids.contains(&t4_id) && *h == 101);
			let b102_pos = bc_order.iter().position(|(_, h)| *h == 102);
			assert!(
				t4_pos.is_some() && b102_pos.is_some() && t4_pos.unwrap() < b102_pos.unwrap(),
				"expected T4 sync at 101 before block_connected at 102, got {bc_order:?}"
			);

			let t5 = bump_tx(&[u1], &[anchor_op], 45_000, foreign_script(1), 0);
			broadcaster.broadcast_transactions(&[(
				&t5,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			node.runtime.block_on(wallet.retire_owners()).unwrap();
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());
			assert!(node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());
			node.runtime.block_on(wallet.finish_bump_broadcast());
			assert!(!node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());

			let t6 = bump_tx(&[u1], &[anchor_op], 44_000, foreign_script(1), 0);
			broadcaster.broadcast_transactions(&[(
				&t6,
				LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
			)]);
			node.runtime.block_on(wallet.sweep_locks_at_start()).unwrap();
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());
			assert!(node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());
			node.runtime.block_on(wallet.finish_bump_broadcast());
			assert!(!node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());
		}

		#[cfg(feature = "chain-bitcoind")]
		#[test]
		fn apply_mempool_txs_flushes_pending_bump_syncs_fifo() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0x15, 50_000), (1, 0x16, 50_000)], 100);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xb5; 32]), 0);
			let t_bump = bump_tx(&[coins[0]], &[anchor_op], 49_000, foreign_script(1), 0);
			let t_mempool = bump_tx(&[coins[1]], &[], 48_000, foreign_script(2), 0);
			let (bump_id, mem_id) = (t_bump.compute_txid(), t_mempool.compute_txid());
			let broadcaster =
				BumpBroadcaster::new(Arc::new(RecordingBroadcaster::new()), Arc::clone(&wallet));
			broadcaster.broadcast_transactions(&[(
				&t_bump,
				LdkTransactionType::AnchorBump {
					counterparty_node_id: test_pubkey(2),
					channel_id: ChannelId([1; 32]),
				},
			)]);
			node.runtime
				.block_on(wallet.apply_mempool_txs(vec![(t_mempool, 200)], vec![]))
				.unwrap();
			assert!(wallet.pending_bump_syncs.lock().unwrap().is_empty());
			let mut order = Vec::new();
			while let Some(ev) = node.next_event() {
				if let Event::OnchainWalletSynced { txids, .. } = ev {
					order.push(txids);
				}
				let _ = node.event_handled();
			}
			let bump_pos = order.iter().position(|txids| txids.contains(&bump_id));
			let mem_pos = order.iter().position(|txids| txids.contains(&mem_id));
			assert!(
				bump_pos.is_some() && mem_pos.is_some() && bump_pos.unwrap() < mem_pos.unwrap(),
				"expected bump sync before mempool sync, got {order:?}"
			);
		}

		#[test]
		fn finish_bump_broadcast_swallows_store_error_and_retries_successfully() {
			let store = ToggleFailStore::new();
			let fail_flag = Arc::clone(&store.fail_writes);
			let node = test_node_with_store(store);
			let wallet = Arc::clone(&node.wallet);
			let u1 = set_confirmed_coin(&wallet, 0, 0x13, 50_000, 100);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xc1; 32]), 0);
			let t1 = bump_tx(&[u1], &[anchor_op], 49_000, foreign_script(1), 0);
			let t1_id = t1.compute_txid();
			let recording = Arc::new(RecordingBroadcaster::new());
			let broadcaster = BumpBroadcaster::new(recording, Arc::clone(&wallet));
			broadcaster.broadcast_transactions(&[(
				&t1,
				LdkTransactionType::AnchorBump {
					counterparty_node_id: test_pubkey(2),
					channel_id: ChannelId([1; 32]),
				},
			)]);

			fail_flag.store(true, Ordering::SeqCst);
			node.runtime.block_on(wallet.finish_bump_broadcast());
			assert!(node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());

			fail_flag.store(false, Ordering::SeqCst);
			node.runtime.block_on(wallet.finish_bump_broadcast());
			assert!(!node.runtime.block_on(wallet.persister.lock()).has_unfinished_sync());
			let mut saw_t1 = false;
			while let Some(ev) = node.next_event() {
				if let Event::OnchainWalletSynced { txids, .. } = ev {
					saw_t1 |= txids.contains(&t1_id);
				}
				let _ = node.event_handled();
			}
			assert!(saw_t1);
		}

		#[test]
		fn classification_height_gates_confirmed_ahead_and_handles_dead_and_preempted_txs() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0x21, 50_000), (1, 0x22, 30_000)], 100);
			let (u1, u2) = (coins[0], coins[1]);

			let anchor_op = OutPoint::new(Txid::from_byte_array([0x31; 32]), 0);
			let close_t = bump_tx(&[u1], &[anchor_op], 49_000, foreign_script(1), 0);
			insert_evicted_tx(&wallet, close_t.clone(), 100);
			let claims_ahead: HashMap<_, _> = [open_anchor_claim(
				anchor_op,
				1,
				0,
				Some(ConfirmedSpend { txid: anchor_op.txid, height: 101 }),
			)]
			.into_iter()
			.collect();
			let locked = wallet.inner.lock().unwrap();
			let class = classify_bump_txs(&locked, &claims_ahead, &HashMap::new());
			assert_eq!(class.confirmed_ahead_of_bdk_inputs, HashSet::from([u1]));
			assert!(class.dead_bump_txids.is_empty());
			assert!(class.active_live_bump_txs.is_empty());
			let empty = HashSet::new();
			let empty_txids = HashSet::new();
			let plain_query = BumpEligibilityQuery {
				locked_excluded: &empty,
				closing_unpromoted_round_txids: &empty_txids,
				event_used_coins: &empty,
				allowed_own_outpoints: &empty,
				preimage_channel_id: None,
				rep_wallet_inputs: &empty,
			};
			let eligible = eligible_bump_utxos(&locked, &claims_ahead, &class, &plain_query);
			assert_eq!(eligible.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u2]);
			drop(locked);

			// ChannelCloseAnchor stays reserved for ordinary sends (confirmed_anchor_child_inputs)
			// from spend.height (101) through spend.height + ANTI_REORG_DELAY - 1 (106), while
			// freeing the coin in eligible_bump_utxos so HTLC claims are not delayed if another
			// child spent the P2A anchor. Clears completely at 107.
			set_confirmed_coins(&wallet, &[(0, 0x21, 50_000), (1, 0x22, 30_000)], 101);
			let locked_101 = wallet.inner.lock().unwrap();
			let class_101 = classify_bump_txs(&locked_101, &claims_ahead, &HashMap::new());
			assert!(class_101.confirmed_ahead_of_bdk_inputs.is_empty());
			assert_eq!(class_101.confirmed_anchor_child_inputs, HashSet::from([u1]));
			assert!(wallet.reserved_bump_inputs(&claims_ahead, &locked_101).contains(&u1));
			let elig_101 =
				eligible_bump_utxos(&locked_101, &claims_ahead, &class_101, &plain_query);
			assert_eq!(
				elig_101.tier1.iter().map(|u| u.outpoint).collect::<HashSet<_>>(),
				HashSet::from([u1, u2])
			);
			drop(locked_101);

			set_confirmed_coins(
				&wallet,
				&[(0, 0x21, 50_000), (1, 0x22, 30_000)],
				101 + ANTI_REORG_DELAY - 1,
			);
			let locked_106 = wallet.inner.lock().unwrap();
			let class_106 = classify_bump_txs(&locked_106, &claims_ahead, &HashMap::new());
			assert!(class_106.confirmed_ahead_of_bdk_inputs.is_empty());
			assert_eq!(class_106.confirmed_anchor_child_inputs, HashSet::from([u1]));
			assert!(wallet.reserved_bump_inputs(&claims_ahead, &locked_106).contains(&u1));
			drop(locked_106);

			set_confirmed_coins(
				&wallet,
				&[(0, 0x21, 50_000), (1, 0x22, 30_000)],
				101 + ANTI_REORG_DELAY,
			);
			let locked = wallet.inner.lock().unwrap();
			let class_caught_up = classify_bump_txs(&locked, &claims_ahead, &HashMap::new());
			assert!(class_caught_up.confirmed_ahead_of_bdk_inputs.is_empty());
			assert!(class_caught_up.confirmed_anchor_child_inputs.is_empty());
			assert!(!wallet.reserved_bump_inputs(&claims_ahead, &locked).contains(&u1));
			let eligible_caught_up =
				eligible_bump_utxos(&locked, &claims_ahead, &class_caught_up, &plain_query);
			assert_eq!(
				eligible_caught_up.tier1.iter().map(|u| u.outpoint).collect::<HashSet<_>>(),
				HashSet::from([u1, u2])
			);
			drop(locked);

			// Keyed-anchor child still canonical unconfirmed after bdk_tip >= spend.height stays excluded.
			let node_keyed = test_node();
			let w_keyed = Arc::clone(&node_keyed.wallet);
			let uk = set_confirmed_coin(&w_keyed, 0, 0x29, 50_000, 101);
			let keyed_child = bump_tx(&[uk], &[anchor_op], 49_000, foreign_script(1), 0);
			w_keyed.inner.lock().unwrap().apply_unconfirmed_txs([(keyed_child, 105)]);
			let locked_keyed = w_keyed.inner.lock().unwrap();
			let class_keyed = classify_bump_txs(&locked_keyed, &claims_ahead, &HashMap::new());
			assert!(class_keyed.confirmed_ahead_of_bdk_inputs.is_empty());
			assert_eq!(class_keyed.confirmed_anchor_child_inputs, HashSet::from([uk]));
			assert!(w_keyed.reserved_bump_inputs(&claims_ahead, &locked_keyed).contains(&uk));
			assert!(class_keyed.dead_bump_txids.is_empty());
			assert!(class_keyed.active_live_bump_txs.is_empty());
			let elig_keyed =
				eligible_bump_utxos(&locked_keyed, &claims_ahead, &class_keyed, &plain_query);
			assert!(elig_keyed.tier1.is_empty() && elig_keyed.tier2.is_empty());
			drop(locked_keyed);

			let node2 = test_node();
			let w2 = Arc::clone(&node2.wallet);
			let coins2 = set_confirmed_coins(&w2, &[(0, 0x31, 50_000), (1, 0x32, 30_000)], 100);
			let (c1, c2) = (coins2[0], coins2[1]);
			let htlc_op = OutPoint::new(Txid::from_byte_array([0x41; 32]), 0);
			let t1 = bump_tx(&[c1], &[htlc_op], 55_000, foreign_script(1), 0);
			let t2 = bump_tx(&[c2], &[htlc_op], 34_000, foreign_script(1), 0);
			insert_evicted_tx(&w2, t1.clone(), 100);
			w2.inner.lock().unwrap().apply_unconfirmed_txs([(t2.clone(), 105)]);
			let claims_t1_conf: HashMap<_, _> = [open_htlc_claim(
				htlc_op,
				1,
				true,
				10_000,
				Some(ConfirmedSpend { txid: t1.compute_txid(), height: 101 }),
			)]
			.into_iter()
			.collect();
			let locked2 = w2.inner.lock().unwrap();
			let class2 = classify_bump_txs(&locked2, &claims_t1_conf, &HashMap::new());
			assert_eq!(class2.confirmed_ahead_of_bdk_inputs, HashSet::from([c1]));
			assert_eq!(class2.dead_bump_txids, HashSet::from([t2.compute_txid()]));
			assert!(class2.active_live_bump_txs.is_empty());
			let elig2 = eligible_bump_utxos(&locked2, &claims_t1_conf, &class2, &plain_query);
			assert_eq!(elig2.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![c2]);
			drop(locked2);

			let node3 = test_node();
			let w3 = Arc::clone(&node3.wallet);
			let coin3 = set_confirmed_coin(&w3, 0, 0x41, 50_000, 100);
			let timeout_op = OutPoint::new(Txid::from_byte_array([0x51; 32]), 0);
			let preimage_op = OutPoint::new(Txid::from_byte_array([0x52; 32]), 1);
			let t_t = bump_tx(&[coin3], &[timeout_op], 58_000, foreign_script(1), 0);
			let t_p = bump_tx(&[coin3], &[preimage_op], 57_000, foreign_script(1), 0);
			insert_evicted_tx(&w3, t_t.clone(), 100);
			w3.inner.lock().unwrap().apply_unconfirmed_txs([(t_p.clone(), 105)]);
			let claims_preempt: HashMap<_, _> = [
				open_htlc_claim(timeout_op, 1, false, 10_000, None),
				open_htlc_claim(
					preimage_op,
					1,
					true,
					10_000,
					Some(ConfirmedSpend { txid: t_p.compute_txid(), height: 101 }),
				),
			]
			.into_iter()
			.collect();
			let locked3 = w3.inner.lock().unwrap();
			let class3 = classify_bump_txs(&locked3, &claims_preempt, &HashMap::new());
			assert_eq!(class3.confirmed_ahead_of_bdk_inputs, HashSet::from([coin3]));
			assert!(class3.active_live_bump_txs.is_empty());
			drop(locked3);

			let cp_anchor_claims: HashMap<_, _> = [open_anchor_claim(
				anchor_op,
				1,
				0,
				Some(ConfirmedSpend { txid: Txid::from_byte_array([0xee; 32]), height: 101 }),
			)]
			.into_iter()
			.collect();
			let node4 = test_node();
			let w4 = Arc::clone(&node4.wallet);
			let coin4 = set_confirmed_coin(&w4, 0, 0x51, 50_000, 100);
			let cp_close_child = bump_tx(&[coin4], &[anchor_op], 49_000, foreign_script(1), 0);
			w4.inner.lock().unwrap().apply_unconfirmed_txs([(cp_close_child.clone(), 105)]);
			let locked4 = w4.inner.lock().unwrap();
			let class4 = classify_bump_txs(&locked4, &cp_anchor_claims, &HashMap::new());
			assert!(class4.confirmed_ahead_of_bdk_inputs.is_empty());
			assert_eq!(class4.dead_bump_txids, HashSet::from([cp_close_child.compute_txid()]));
			let elig4 = eligible_bump_utxos(&locked4, &cp_anchor_claims, &class4, &plain_query);
			assert_eq!(elig4.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![coin4]);
		}

		#[test]
		fn superseded_live_txs_and_exact_fee_rate_calculation() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0x61, 50_000), (1, 0x62, 50_000)], 100);
			let (u1, u2) = (coins[0], coins[1]);
			let a = OutPoint::new(Txid::from_byte_array([0x71; 32]), 0);
			let b = OutPoint::new(Txid::from_byte_array([0x72; 32]), 1);
			let c = OutPoint::new(Txid::from_byte_array([0x73; 32]), 2);

			// T1 -> T2 -> T3 fee stepping: only T3 active.
			let t1 = bump_tx(&[u1], &[a], 59_000, foreign_script(1), 0);
			let t2 = bump_tx(&[u1], &[a], 58_000, foreign_script(1), 0);
			let t3 = bump_tx(&[u1], &[a], 57_000, foreign_script(1), 0);
			// Disjoint T_BC on u2: stays active alongside T3.
			let t_bc = bump_tx(&[u2], &[b, c], 68_000, foreign_script(2), 0);
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([
					(t1.clone(), 10),
					(t2.clone(), 11),
					(t3.clone(), 12),
					(t_bc.clone(), 13),
				]);
			}
			let claims: HashMap<_, _> = [
				open_htlc_claim(a, 1, true, 10_000, None),
				open_htlc_claim(b, 1, true, 10_000, None),
				open_htlc_claim(c, 1, true, 10_000, None),
			]
			.into_iter()
			.collect();
			let locked = wallet.inner.lock().unwrap();
			let class = classify_bump_txs(&locked, &claims, &HashMap::new());
			let active_ids: HashSet<Txid> =
				class.active_live_bump_txs.iter().map(|live| live.txid).collect();
			assert_eq!(active_ids, HashSet::from([t3.compute_txid(), t_bc.compute_txid()]));
			let t3_live = class
				.active_live_bump_txs
				.iter()
				.find(|live| live.txid == t3.compute_txid())
				.unwrap();
			assert_eq!(t3_live.fee_sat, 3_000);
			assert_eq!(t3_live.rate_kwu, rate_from_budget(3_000, t3.weight().to_wu()));
			assert_eq!(t3_live.child_rate_kwu, t3_live.rate_kwu);
			drop(locked);

			// T_ABC -> T_AB shrink (T_AB pays higher fee): only T_AB active.
			let node_shrink = test_node();
			let w_shrink = Arc::clone(&node_shrink.wallet);
			let u_s = set_confirmed_coin(&w_shrink, 0, 0x63, 50_000, 100);
			let t_abc = bump_tx(&[u_s], &[a, b, c], 78_000, foreign_script(1), 0);
			let t_ab = bump_tx(&[u_s], &[a, b], 67_000, foreign_script(1), 0);
			w_shrink.inner.lock().unwrap().apply_unconfirmed_txs([(t_abc, 10), (t_ab.clone(), 11)]);
			let locked_s = w_shrink.inner.lock().unwrap();
			let class_s = classify_bump_txs(&locked_s, &claims, &HashMap::new());
			assert_eq!(
				class_s.active_live_bump_txs.iter().map(|live| live.txid).collect::<Vec<_>>(),
				vec![t_ab.compute_txid()]
			);
			drop(locked_s);

			// Package feerate for ChannelCloseAnchor uses CommitmentPackage when supplied.
			let node_pkg = test_node();
			let w_pkg = Arc::clone(&node_pkg.wallet);
			let u_p = set_confirmed_coin(&w_pkg, 0, 0x64, 50_000, 100);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0x88; 32]), 0);
			let close_child = bump_tx(&[u_p], &[anchor_op], 48_240, foreign_script(1), 0);
			w_pkg.inner.lock().unwrap().apply_unconfirmed_txs([(close_child.clone(), 10)]);
			let anchor_claims: HashMap<_, _> =
				[open_anchor_claim(anchor_op, 1, 240, None)].into_iter().collect();
			let pkgs: HashMap<_, _> =
				[(anchor_op.txid, CommitmentPackage { weight_wu: 1_000, fee_sat: 0 })]
					.into_iter()
					.collect();
			let locked_p = w_pkg.inner.lock().unwrap();
			let class_p = classify_bump_txs(&locked_p, &anchor_claims, &pkgs);
			let live_p = &class_p.active_live_bump_txs[0];
			assert_eq!(live_p.fee_sat, 2_000);
			assert_eq!(
				live_p.child_rate_kwu,
				rate_from_budget(2_000, close_child.weight().to_wu())
			);
			assert_eq!(
				live_p.rate_kwu,
				rate_from_budget(2_000, 1_000 + close_child.weight().to_wu())
			);
			let class_no_pkg = classify_bump_txs(&locked_p, &anchor_claims, &HashMap::new());
			assert_eq!(
				class_no_pkg.active_live_bump_txs[0].rate_kwu,
				class_no_pkg.active_live_bump_txs[0].child_rate_kwu
			);
			drop(locked_p);

			// Live preemption T_t -> T_p (T_p pays higher fee on shared coin): only T_p active.
			let node_pre = test_node();
			let w_pre = Arc::clone(&node_pre.wallet);
			let u_pre = set_confirmed_coin(&w_pre, 0, 0x65, 50_000, 100);
			let timeout_op = OutPoint::new(Txid::from_byte_array([0x89; 32]), 0);
			let preimage_op = OutPoint::new(Txid::from_byte_array([0x8a; 32]), 1);
			let t_t = bump_tx(&[u_pre], &[timeout_op], 59_000, foreign_script(1), 0);
			let t_p = bump_tx(&[u_pre], &[preimage_op], 57_000, foreign_script(1), 0);
			w_pre.inner.lock().unwrap().apply_unconfirmed_txs([(t_t, 10), (t_p.clone(), 11)]);
			let pre_claims: HashMap<_, _> = [
				open_htlc_claim(timeout_op, 1, false, 10_000, None),
				open_htlc_claim(preimage_op, 1, true, 10_000, None),
			]
			.into_iter()
			.collect();
			let locked_pre = w_pre.inner.lock().unwrap();
			let class_pre = classify_bump_txs(&locked_pre, &pre_claims, &HashMap::new());
			assert_eq!(
				class_pre.active_live_bump_txs.iter().map(|live| live.txid).collect::<Vec<_>>(),
				vec![t_p.compute_txid()]
			);
		}

		#[test]
		fn signed_splice_lock_filter_and_eligible_bump_utxos_tiers_and_mandatory_precedence() {
			let op_res = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
			let op_round_ok = OutPoint::new(Txid::from_byte_array([2; 32]), 0);
			let op_round_promoted = OutPoint::new(Txid::from_byte_array([3; 32]), 0);
			let op_round_other = OutPoint::new(Txid::from_byte_array([4; 32]), 0);
			let op_open = OutPoint::new(Txid::from_byte_array([5; 32]), 0);
			let op_unattr = OutPoint::new(Txid::from_byte_array([6; 32]), 0);
			let prev_f = OutPoint::new(Txid::from_byte_array([0xf1; 32]), 0);
			let other_f = OutPoint::new(Txid::from_byte_array([0xf2; 32]), 0);

			let unattr_owners: InputOwners = {
				let store: Arc<crate::types::DynStore> =
					Arc::new(crate::types::DynStoreWrapper(InMemoryStore::new()));
				let owners_store = crate::wallet::input_owners::InputOwnersStore::new(store);
				let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
				rt.block_on(async {
					owners_store.write_marker().await.unwrap();
					owners_store.read(vec![op_unattr]).await.unwrap().owners
				})
			};
			let round_owners = unattr_owners
				.reserve(ChannelId([1; 32]), &[op_res])
				.sign(SignedRound {
					channel_id: ChannelId([1; 32]),
					txid: Txid::from_byte_array([0xd1; 32]),
					inputs: vec![op_round_ok],
					prev_funding: prev_f,
				})
				.unwrap()
				.sign(SignedRound {
					channel_id: ChannelId([1; 32]),
					txid: Txid::from_byte_array([0xd2; 32]),
					inputs: vec![op_round_promoted],
					prev_funding: prev_f,
				})
				.unwrap()
				.promote(ChannelId([1; 32]), Txid::from_byte_array([0xd2; 32]))
				.sign(SignedRound {
					channel_id: ChannelId([2; 32]),
					txid: Txid::from_byte_array([0xd3; 32]),
					inputs: vec![op_round_other],
					prev_funding: other_f,
				})
				.unwrap()
				.open(1, Txid::from_byte_array([0xd4; 32]), vec![op_open]);
			assert_eq!(
				round_owners.signed_or_unattributed_locked_outpoints(Some(prev_f)),
				HashSet::from([op_round_promoted, op_round_other, op_open, op_unattr])
			);
			assert_eq!(
				round_owners.signed_or_unattributed_locked_outpoints(None),
				HashSet::from([op_round_ok, op_round_promoted, op_round_other, op_open, op_unattr])
			);

			// Wallet::bump_lock_state fails closed when fail_stop is set.
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			assert_eq!(
				wallet.bump_lock_state(Some(prev_f)),
				Some((HashSet::new(), HashSet::new()))
			);
			let _ = wallet
				.input_owners
				.fail_stop()
				.arm_on(FailStopOperation::InputOwnersWrite, FailStopRecord::InputOwners)
				.observe(Err::<(), _>(io::Error::new(io::ErrorKind::Other, "injected")));
			assert_eq!(wallet.bump_lock_state(Some(prev_f)), None);

			// eligible_bump_utxos tiers and exclusion-beats-mandatory.
			let node_el = test_node();
			let w_el = Arc::clone(&node_el.wallet);
			let coins = set_confirmed_coins(
				&w_el,
				&[
					(0, 0x81, 10_000),
					(1, 0x82, 10_000),
					(2, 0x83, 10_000),
					(3, 0x84, 10_000),
					(4, 0x85, 10_000),
					(5, 0x86, 10_000),
				],
				100,
			);
			let (u_free, u_own, u_timeout, u_locked, u_event_used, u_foreign_preimage) =
				(coins[0], coins[1], coins[2], coins[3], coins[4], coins[5]);
			let own_op = OutPoint::new(Txid::from_byte_array([0x91; 32]), 0);
			let timeout_op = OutPoint::new(Txid::from_byte_array([0x92; 32]), 1);
			let foreign_pre_op = OutPoint::new(Txid::from_byte_array([0x93; 32]), 2);
			let t_own = bump_tx(&[u_own], &[own_op], 19_000, foreign_script(1), 0);
			let t_timeout = bump_tx(&[u_timeout], &[timeout_op], 19_000, foreign_script(1), 0);
			let t_foreign_pre =
				bump_tx(&[u_foreign_preimage], &[foreign_pre_op], 19_000, foreign_script(1), 0);
			w_el.inner.lock().unwrap().apply_unconfirmed_txs([
				(t_own.clone(), 10),
				(t_timeout.clone(), 11),
				(t_foreign_pre.clone(), 12),
			]);
			let claims: HashMap<_, _> = [
				open_htlc_claim(own_op, 1, true, 10_000, None),
				open_htlc_claim(timeout_op, 1, false, 10_000, None),
				open_htlc_claim(foreign_pre_op, 1, true, 10_000, None),
			]
			.into_iter()
			.collect();
			let locked = w_el.inner.lock().unwrap();
			let class = classify_bump_txs(&locked, &claims, &HashMap::new());
			let locked_excluded = HashSet::from([u_locked]);
			let event_used = HashSet::from([u_event_used]);
			let empty = HashSet::new();
			let allowed_own = HashSet::from([own_op]);
			let rep_inputs = HashSet::from([u_own, u_locked, u_event_used, u_foreign_preimage]);
			let empty_txids = HashSet::new();
			let elig = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &locked_excluded,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &event_used,
					allowed_own_outpoints: &allowed_own,
					preimage_channel_id: Some(ChannelId([1; 32])),
					rep_wallet_inputs: &rep_inputs,
				},
			);
			assert_eq!(
				elig.tier1.iter().map(|u| u.outpoint).collect::<HashSet<_>>(),
				HashSet::from([u_free, u_own])
			);
			assert_eq!(elig.tier2.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u_timeout]);
			// Exclusion beats mandatory: locked, event-used, and foreign-preimage coins drop out.
			assert_eq!(elig.mandatory_inputs, HashSet::from([u_own]));

			// Timeout coin is excluded when preimage_channel_id is None or another channel.
			let elig_no_pre = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &locked_excluded,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &empty,
					allowed_own_outpoints: &allowed_own,
					preimage_channel_id: None,
					rep_wallet_inputs: &empty,
				},
			);
			assert!(elig_no_pre.tier2.is_empty());
			let elig_other_chan = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &locked_excluded,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &empty,
					allowed_own_outpoints: &allowed_own,
					preimage_channel_id: Some(ChannelId([2; 32])),
					rep_wallet_inputs: &empty,
				},
			);
			assert!(elig_other_chan.tier2.is_empty());
		}

		#[test]
		fn bump_coin_selection_source_single_use_and_unscoped_fails_closed() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let source = Arc::new(BumpCoinSelectionSource::new(Arc::clone(&wallet)));
			let u1 = set_confirmed_coin(&wallet, 0, 0x91, 50_000, 100);
			let prevtx =
				wallet.inner.lock().unwrap().tx_details(u1.txid).unwrap().tx.as_ref().clone();
			let utxo = ConfirmedUtxo::new_p2wpkh(prevtx, 0).unwrap();
			let expected = CoinSelection { confirmed_utxos: vec![utxo], change_output: None };

			// Unscoped calls fail closed so the fee cap cannot be bypassed.
			let unscoped =
				node.runtime.block_on(source.select_confirmed_utxos(None, vec![], &[], 253, 4_000));
			assert!(unscoped.is_err());

			let expected_other = expected.clone();
			let expected_again = expected.clone();
			let guard = source.install_scoped_selection(expected).expect("slot is empty");
			// A second concurrent install fails closed without replacing or clearing the active one.
			assert!(source.install_scoped_selection(expected_other).is_none());
			let first =
				node.runtime.block_on(source.select_confirmed_utxos(None, vec![], &[], 253, 4_000));
			assert!(first.is_ok());
			assert_eq!(first.unwrap().confirmed_utxos[0].outpoint(), u1);
			let second =
				node.runtime.block_on(source.select_confirmed_utxos(None, vec![], &[], 253, 4_000));
			assert!(second.is_err());
			drop(guard);
			let after =
				node.runtime.block_on(source.select_confirmed_utxos(None, vec![], &[], 253, 4_000));
			assert!(after.is_err());

			let guard2 = source.install_scoped_selection(expected_again).expect("slot cleared");
			let reused =
				node.runtime.block_on(source.select_confirmed_utxos(None, vec![], &[], 253, 4_000));
			assert!(reused.is_ok());
			drop(guard2);
		}

		#[test]
		fn all_nine_wallet_paths_exclude_evicted_live_and_in_flight_bump_inputs_and_fail_closed() {
			let wallet = test_node_without_liveness();
			let runtime = Arc::clone(&wallet.runtime);
			let coins = set_confirmed_coins(&wallet, &[(0, 0xa1, 100_000), (1, 0xa2, 40_000)], 100);
			let (u_reserved, u_free) = (coins[0], coins[1]);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
			let evicted_live = bump_tx(&[u_reserved], &[anchor_op], 99_000, foreign_script(1), 0);
			insert_evicted_tx(&wallet, evicted_live, 100);
			wallet.set_channel_liveness(MapLiveness::new(
				[open_anchor_claim(anchor_op, 1, 0, None)].into_iter().collect(),
			));
			let dest = foreign_addr(0x77);
			let rate = FeeRate::from_sat_per_kwu(253);

			let sel = runtime
				.block_on(CoinSelectionSource::select_confirmed_utxos(
					&*wallet,
					None,
					vec![],
					&[TxOut {
						value: Amount::from_sat(10_000),
						script_pubkey: dest.script_pubkey(),
					}],
					rate.to_sat_per_kwu() as u32,
					400_000,
				))
				.unwrap();
			assert_eq!(
				sel.confirmed_utxos.iter().map(|u| u.outpoint()).collect::<Vec<_>>(),
				vec![u_free]
			);
			wallet.inner.lock().unwrap().unlock_outpoint(u_free);

			assert!(matches!(
				wallet.confirmed_funding_inputs_for(&[u_reserved]),
				Err(Error::InvalidOutpoint)
			));
			assert_eq!(
				wallet.confirmed_funding_inputs_for(&[u_free]).unwrap()[0].outpoint(),
				u_free
			);

			assert_eq!(
				wallet
					.list_confirmed_funding_inputs()
					.unwrap()
					.iter()
					.map(|u| u.outpoint())
					.collect::<Vec<_>>(),
				vec![u_free]
			);

			let guard_sel = runtime.block_on(wallet.begin_selection()).unwrap();
			let funding_err = runtime.block_on(wallet.create_funding_transaction(
				&guard_sel,
				1,
				foreign_script(0x55),
				Amount::from_sat(50_000),
				crate::fee_estimator::ConfirmationTarget::OnchainPayment,
				LockTime::ZERO,
				Some(rate),
				None,
			));
			assert_eq!(funding_err, Err(Error::InsufficientFunds));
			let funding_ok = runtime
				.block_on(wallet.create_funding_transaction(
					&guard_sel,
					2,
					foreign_script(0x55),
					Amount::from_sat(10_000),
					crate::fee_estimator::ConfirmationTarget::OnchainPayment,
					LockTime::ZERO,
					Some(rate),
					None,
				))
				.unwrap();
			assert_eq!(
				funding_ok.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(),
				vec![u_free]
			);
			runtime.block_on(wallet.release_unused_open(&guard_sel.owners(), funding_ok)).unwrap();
			drop(guard_sel);

			let send_err = runtime.block_on(wallet.send_to_address(
				&dest,
				OnchainSendAmount::ExactRetainingReserve {
					amount_sats: 50_000,
					cur_anchor_reserve_sats: 0,
				},
				Some(rate),
				None,
			));
			assert_eq!(send_err, Err(Error::InsufficientFunds));
			let op_id = OnchainOperationId { payment_id: PaymentId([1; 32]), version: 0 };
			let prep_err = runtime.block_on(wallet.prepare_send_to_address(
				op_id,
				&dest,
				PreparedSendAmount::Exact { amount_sats: 50_000, cur_anchor_reserve_sats: 0 },
				Some(rate),
				None,
			));
			assert_eq!(prep_err, Err(Error::InsufficientFunds));
			let send_ok_txid = runtime
				.block_on(wallet.send_to_address(
					&dest,
					OnchainSendAmount::ExactRetainingReserve {
						amount_sats: 10_000,
						cur_anchor_reserve_sats: 0,
					},
					Some(rate),
					None,
				))
				.unwrap();
			let send_ok_tx = wallet.inner.lock().unwrap().get_tx(send_ok_txid).unwrap().tx_node.tx;
			assert_eq!(
				send_ok_tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(),
				vec![u_free]
			);
			{
				let mut locked = wallet.inner.lock().unwrap();
				let seen =
					locked.tx_graph().get_tx_node(send_ok_txid).and_then(|n| n.last_seen).unwrap();
				locked.apply_evicted_txs([(send_ok_txid, seen.saturating_add(1))]);
			}
			let prep_ok = runtime
				.block_on(wallet.prepare_send_to_address(
					OnchainOperationId { payment_id: PaymentId([2; 32]), version: 0 },
					&dest,
					PreparedSendAmount::Exact { amount_sats: 10_000, cur_anchor_reserve_sats: 0 },
					Some(rate),
					None,
				))
				.unwrap();
			assert_eq!(prep_ok.amount_sats, 10_000);
			{
				let mut locked = wallet.inner.lock().unwrap();
				let seen =
					locked.tx_graph().get_tx_node(prep_ok.txid).and_then(|n| n.last_seen).unwrap();
				locked.apply_evicted_txs([(prep_ok.txid, seen.saturating_add(1))]);
			}

			let max_send = wallet.max_send_amount(&dest, false, 0, Some(rate), None).unwrap();
			assert!(max_send < 40_000, "max_send {max_send} must exclude u_reserved (100_000)");
			let est_all = wallet.estimate_send_all(&dest, false, 0, Some(rate), None).unwrap();
			assert!(est_all.amount_sats < 40_000);

			let round_tx = bump_tx(
				&[u_reserved],
				&[OutPoint::new(Txid::from_byte_array([0xf9; 32]), 0)],
				10_000,
				foreign_script(2),
				0,
			);
			let round_err = runtime.block_on(wallet.record_signed_round(
				ChannelId([1; 32]),
				&round_tx,
				&[u_reserved],
				OutPoint::new(Txid::from_byte_array([0xf9; 32]), 0),
			));
			assert!(matches!(
				round_err,
				Err(SignedRoundError::Refused(
					crate::wallet::input_owners::SignRefusal::ReservedForBump { outpoint }
				)) if outpoint == u_reserved
			));

			let max_fund = wallet.get_max_funding_amount(0, rate).unwrap();
			assert!(max_fund < 40_000, "max_fund {max_fund} must exclude u_reserved (100_000)");

			assert_eq!(
				wallet.estimate_send_fee(&dest, 50_000, false, 0, Some(rate), None),
				Err(Error::InsufficientFunds)
			);
			assert!(wallet.estimate_send_fee(&dest, 10_000, false, 0, Some(rate), None).is_ok());

			let w_in_flight = test_node_without_liveness();
			w_in_flight.set_channel_liveness(MapLiveness::new(HashMap::new()));
			let c_if =
				set_confirmed_coins(&w_in_flight, &[(0, 0xb1, 80_000), (1, 0xb2, 30_000)], 100);
			let (u_g, u_g_free) = (c_if[0], c_if[1]);
			let g1 = w_in_flight.reserve_in_flight_bump_inputs(vec![u_g, u_g]);
			let g2 = w_in_flight.reserve_in_flight_bump_inputs(vec![u_g]);
			assert_eq!(w_in_flight.list_confirmed_funding_inputs().unwrap().len(), 1);
			drop(g1);
			assert_eq!(w_in_flight.list_confirmed_funding_inputs().unwrap().len(), 1);
			drop(g2);
			let after_drop: HashSet<_> = w_in_flight
				.list_confirmed_funding_inputs()
				.unwrap()
				.into_iter()
				.map(|u| u.outpoint())
				.collect();
			assert_eq!(after_drop, HashSet::from([u_g, u_g_free]));

			for attach_unavailable in [false, true] {
				let w_fail = test_node_without_liveness();
				let u_fail = set_confirmed_coin(&w_fail, 0, 0xc1, 50_000, 100);
				let send_fail = bump_tx(&[u_fail], &[], 49_000, foreign_script(0x56), 0);
				let send_fail_id = send_fail.compute_txid();
				let send_fail_pid = PaymentId(send_fail_id.to_byte_array());
				{
					let mut locked = w_fail.inner.lock().unwrap();
					locked.apply_unconfirmed_txs([(send_fail, 10)]);
				}
				runtime.block_on(async {
					let stores = w_fail.payment_stores.lock().await;
					stores
						.insert_or_update_payment(crate::payment::PaymentDetails {
							id: send_fail_pid,
							kind: PaymentKind::Onchain {
								txid: send_fail_id,
								status: ConfirmationStatus::Unconfirmed,
								tx_type: None,
							},
							amount_msat: Some(49_000_000),
							fee_paid_msat: None,
							direction: PaymentDirection::Outbound,
							status: PaymentStatus::Pending,
							latest_update_timestamp: 1,
						})
						.await
						.unwrap();
				});
				if attach_unavailable {
					w_fail.set_channel_liveness(MapLiveness::unavailable());
				}
				assert!(matches!(
					runtime.block_on(CoinSelectionSource::select_confirmed_utxos(
						&*w_fail,
						None,
						vec![],
						&[TxOut {
							value: Amount::from_sat(10_000),
							script_pubkey: dest.script_pubkey(),
						}],
						rate.to_sat_per_kwu() as u32,
						400_000,
					)),
					Err(())
				));
				assert_eq!(
					w_fail.confirmed_funding_inputs_for(&[u_fail]).unwrap_err(),
					Error::NotRunning
				);
				assert_eq!(w_fail.list_confirmed_funding_inputs().unwrap_err(), Error::NotRunning);
				let g_fail = runtime.block_on(w_fail.begin_selection()).unwrap();
				assert_eq!(
					runtime.block_on(w_fail.create_funding_transaction(
						&g_fail,
						1,
						foreign_script(0x55),
						Amount::from_sat(10_000),
						crate::fee_estimator::ConfirmationTarget::OnchainPayment,
						LockTime::ZERO,
						Some(rate),
						None,
					)),
					Err(Error::NotRunning)
				);
				drop(g_fail);
				assert_eq!(
					runtime.block_on(w_fail.send_to_address(
						&dest,
						OnchainSendAmount::ExactRetainingReserve {
							amount_sats: 10_000,
							cur_anchor_reserve_sats: 0,
						},
						Some(rate),
						None,
					)),
					Err(Error::NotRunning)
				);
				let expected_guarded_err = if attach_unavailable {
					Error::NotRunning
				} else {
					Error::WalletOperationFailed
				};
				assert_eq!(
					runtime.block_on(w_fail.prepare_send_to_address(
						OnchainOperationId { payment_id: PaymentId([9; 32]), version: 0 },
						&dest,
						PreparedSendAmount::Exact {
							amount_sats: 10_000,
							cur_anchor_reserve_sats: 0,
						},
						Some(rate),
						None,
					)),
					Err(expected_guarded_err)
				);
				assert_eq!(
					runtime.block_on(w_fail.prepare_bump_fee_rbf(
						OnchainOperationId { payment_id: PaymentId([10; 32]), version: 0 },
						vec![send_fail_id],
						&foreign_addr(0x56),
						49_000,
						FeeRate::from_sat_per_kwu(1_000),
						0,
						None,
					)),
					Err(expected_guarded_err)
				);
				assert_eq!(
					runtime.block_on(w_fail.bump_fee_rbf(
						send_fail_pid,
						Some(FeeRate::from_sat_per_kwu(1_000)),
						0,
					)),
					Err(expected_guarded_err)
				);
				assert_eq!(
					w_fail.max_send_amount(&dest, false, 0, Some(rate), None),
					Err(Error::NotRunning)
				);
				assert_eq!(
					w_fail.estimate_send_all(&dest, false, 0, Some(rate), None),
					Err(Error::NotRunning)
				);
				assert!(matches!(
					runtime.block_on(w_fail.record_signed_round(
						ChannelId([1; 32]),
						&round_tx,
						&[u_fail],
						OutPoint::new(Txid::from_byte_array([0xf9; 32]), 0),
					)),
					Err(SignedRoundError::ChannelStateUnavailable)
				));
				assert_eq!(w_fail.get_max_funding_amount(0, rate), Err(Error::NotRunning));
				assert_eq!(
					w_fail.estimate_send_fee(&dest, 10_000, false, 0, Some(rate), None),
					Err(Error::NotRunning)
				);
			}
		}

		#[test]
		fn confirmed_ahead_of_bdk_inputs_are_excluded_by_wallet_paths() {
			let wallet = test_node_without_liveness();
			let runtime = Arc::clone(&wallet.runtime);
			let coins = set_confirmed_coins(&wallet, &[(0, 0xd4, 100_000), (1, 0xd5, 40_000)], 100);
			let (u_ahead, u_free) = (coins[0], coins[1]);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xda; 32]), 0);
			let close_t = bump_tx(&[u_ahead], &[anchor_op], 99_000, foreign_script(1), 0);
			insert_evicted_tx(&wallet, close_t, 100);
			wallet.set_channel_liveness(MapLiveness::new(
				[open_anchor_claim(
					anchor_op,
					1,
					0,
					Some(ConfirmedSpend { txid: anchor_op.txid, height: 101 }),
				)]
				.into_iter()
				.collect(),
			));

			assert_eq!(
				wallet
					.list_confirmed_funding_inputs()
					.unwrap()
					.iter()
					.map(|u| u.outpoint())
					.collect::<Vec<_>>(),
				vec![u_free]
			);
			assert_eq!(
				wallet.confirmed_funding_inputs_for(&[u_ahead]).unwrap_err(),
				Error::InvalidOutpoint
			);
			let round_tx = bump_tx(
				&[u_ahead],
				&[OutPoint::new(Txid::from_byte_array([0xf8; 32]), 0)],
				10_000,
				foreign_script(2),
				0,
			);
			assert!(matches!(
				runtime.block_on(wallet.record_signed_round(
					ChannelId([1; 32]),
					&round_tx,
					&[u_ahead],
					OutPoint::new(Txid::from_byte_array([0xf8; 32]), 0),
				)),
				Err(SignedRoundError::Refused(
					crate::wallet::input_owners::SignRefusal::ReservedForBump { outpoint }
				)) if outpoint == u_ahead
			));
		}

		#[test]
		fn rbf_paths_exclude_reserved_extra_and_target_inputs() {
			let wallet = test_node_without_liveness();
			let runtime = Arc::clone(&wallet.runtime);
			let coins = set_confirmed_coins(&wallet, &[(0, 0xe1, 50_000), (1, 0xe2, 50_000)], 100);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xeb; 32]), 0);
			let liveness = MapLiveness::new(HashMap::new());
			wallet.set_channel_liveness(Arc::clone(&liveness) as Arc<dyn ChannelLiveness>);
			let dest = foreign_addr(0x66);
			let base_rate = FeeRate::from_sat_per_kwu(253);

			let txid = runtime
				.block_on(wallet.send_to_address(
					&dest,
					OnchainSendAmount::ExactRetainingReserve {
						amount_sats: 49_000,
						cur_anchor_reserve_sats: 0,
					},
					Some(base_rate),
					None,
				))
				.unwrap();
			let orig_tx = wallet.inner.lock().unwrap().get_tx(txid).unwrap().tx_node.tx;
			assert_eq!(orig_tx.input.len(), 1);
			let u_send = orig_tx.input[0].previous_output;
			let u_extra = coins.into_iter().find(|&c| c != u_send).unwrap();
			let payment_id = PaymentId(txid.to_byte_array());
			let bump_rate = FeeRate::from_sat_per_kwu(5_000);

			let extra_bump = bump_tx(&[u_extra], &[anchor_op], 49_000, foreign_script(1), 0);
			insert_evicted_tx(&wallet, extra_bump, 100);
			let (anchor_key, anchor_val) = open_anchor_claim(anchor_op, 1, 0, None);
			liveness.claims.lock().unwrap().as_mut().unwrap().insert(anchor_key, anchor_val);
			assert_eq!(
				runtime.block_on(wallet.bump_fee_rbf(payment_id, Some(bump_rate), 0)),
				Err(Error::InsufficientFunds)
			);
			assert_eq!(
				runtime.block_on(wallet.prepare_bump_fee_rbf(
					OnchainOperationId { payment_id: PaymentId([7; 32]), version: 0 },
					vec![txid],
					&dest,
					49_000,
					bump_rate,
					0,
					None,
				)),
				Err(Error::InsufficientFunds)
			);
			liveness.claims.lock().unwrap().as_mut().unwrap().clear();

			let guard = wallet.reserve_in_flight_bump_inputs(vec![u_send]);
			assert_eq!(
				runtime.block_on(wallet.bump_fee_rbf(payment_id, Some(bump_rate), 0)),
				Err(Error::InvalidPaymentId)
			);
			assert_eq!(
				runtime.block_on(wallet.prepare_bump_fee_rbf(
					OnchainOperationId { payment_id: PaymentId([8; 32]), version: 0 },
					vec![txid],
					&dest,
					49_000,
					bump_rate,
					0,
					None,
				)),
				Err(Error::InvalidPaymentId)
			);
			drop(guard);

			let prepared = runtime
				.block_on(wallet.prepare_bump_fee_rbf(
					OnchainOperationId { payment_id: PaymentId([8; 32]), version: 0 },
					vec![txid],
					&dest,
					49_000,
					bump_rate,
					0,
					None,
				))
				.unwrap();
			assert!(matches!(prepared, crate::payment::DirectBumpOutcome::Prepared(_)));

			let w_ctrl = test_node_without_liveness();
			set_confirmed_coins(&w_ctrl, &[(0, 0xe3, 50_000), (1, 0xe4, 50_000)], 100);
			w_ctrl.set_channel_liveness(MapLiveness::new(HashMap::new()));
			let ctrl_txid = runtime
				.block_on(w_ctrl.send_to_address(
					&dest,
					OnchainSendAmount::ExactRetainingReserve {
						amount_sats: 49_000,
						cur_anchor_reserve_sats: 0,
					},
					Some(base_rate),
					None,
				))
				.unwrap();
			assert!(runtime
				.block_on(w_ctrl.bump_fee_rbf(
					PaymentId(ctrl_txid.to_byte_array()),
					Some(bump_rate),
					0,
				))
				.is_ok());
		}

		#[test]
		fn chain_tip_changed_skips_anchor_bump_and_claim_but_rebroadcasts_ordinary_sends() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(
				&wallet,
				&[(0, 0xd1, 90_000), (1, 0xd2, 90_000), (2, 0xd3, 90_000)],
				100,
			);
			let cp = test_pubkey(2);
			let ch = ChannelId([1; 32]);

			let ordinary = bump_tx(&[coins[0]], &[], 89_000, foreign_script(1), 0);
			let anchor = bump_tx(&[coins[1]], &[], 88_000, foreign_script(2), 0);
			let claim = bump_tx(&[coins[2]], &[], 87_000, foreign_script(3), 0);
			let (ord_id, anc_id, clm_id) =
				(ordinary.compute_txid(), anchor.compute_txid(), claim.compute_txid());
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(ordinary, 10), (anchor, 11), (claim, 12)]);
			}

			let insert_payment = |txid: Txid, tx_type: Option<TransactionType>| {
				let pid = PaymentId(txid.to_byte_array());
				let details = crate::payment::PaymentDetails {
					id: pid,
					kind: PaymentKind::Onchain {
						txid,
						status: ConfirmationStatus::Unconfirmed,
						tx_type,
					},
					amount_msat: Some(10_000),
					fee_paid_msat: None,
					direction: PaymentDirection::Outbound,
					status: PaymentStatus::Pending,
					latest_update_timestamp: 1,
				};
				node.runtime.block_on(async {
					let stores = wallet.payment_stores.lock().await;
					stores.insert_or_update_payment(details).await.unwrap();
					let entry = crate::wallet::payment_tracker::TrackedOnchainPayment::new(
						pid,
						txid,
						Vec::new(),
					);
					stores.mutate_tracked_payment(&pid, |_| Some(entry)).await.unwrap();
				});
			};
			insert_payment(ord_id, None);
			insert_payment(
				anc_id,
				Some(TransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch }),
			);
			insert_payment(
				clm_id,
				Some(TransactionType::Claim { counterparty_node_id: cp, channel_id: ch }),
			);

			let block_id = |height| BlockId { height, hash: block_hash(height as u8) };
			let event = bdk_wallet::WalletEvent::ChainTipChanged {
				old_tip: block_id(100),
				new_tip: block_id(101),
			};
			node.runtime.block_on(wallet.update_payment_store(vec![event], 101)).unwrap();

			let pkg = node
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet.broadcaster.next_package())
						.await
				})
				.expect("ordinary send should be rebroadcast");
			assert_eq!(
				pkg.into_sorted_transactions().iter().map(|t| t.compute_txid()).collect::<Vec<_>>(),
				vec![ord_id]
			);
			assert!(node
				.runtime
				.block_on(async {
					tokio::time::timeout(
						Duration::from_millis(50),
						wallet.broadcaster.next_package(),
					)
					.await
				})
				.is_err());
		}

		#[test]
		fn unclassified_bumps_excluded_from_pending_sends_and_classified_before_rebroadcast() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0xe1, 90_000), (1, 0xe2, 90_000)], 100);
			let cp = test_pubkey(2);
			let ch = ChannelId([5; 32]);

			let anchor_tx = bump_tx(
				&[coins[0]],
				&[OutPoint::new(Txid::from_byte_array([0xe3; 32]), 0)],
				88_000,
				foreign_script(1),
				0,
			);
			let claim_tx = bump_tx(
				&[coins[1]],
				&[OutPoint::new(Txid::from_byte_array([0xe4; 32]), 0)],
				87_000,
				foreign_script(2),
				0,
			);
			let (anc_id, clm_id) = (anchor_tx.compute_txid(), claim_tx.compute_txid());
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(anchor_tx, 10), (claim_tx, 11)]);
				let _ = locked.take_staged();
			}

			// Insert both payment records unclassified (tx_type: None), while their channel facts
			// are already stored.
			node.runtime.block_on(async {
				wallet
					.record_channel_tx_facts(ChannelTxFacts::new(anc_id).with_self_role(
						TransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
					))
					.await
					.unwrap();
				wallet
					.record_channel_tx_facts(ChannelTxFacts::new(clm_id).with_self_role(
						TransactionType::Claim { counterparty_node_id: cp, channel_id: ch },
					))
					.await
					.unwrap();
				for txid in [anc_id, clm_id] {
					let pid = PaymentId(txid.to_byte_array());
					let details = crate::payment::PaymentDetails {
						id: pid,
						kind: PaymentKind::Onchain {
							txid,
							status: ConfirmationStatus::Unconfirmed,
							tx_type: None,
						},
						amount_msat: Some(10_000),
						fee_paid_msat: None,
						direction: PaymentDirection::Outbound,
						status: PaymentStatus::Pending,
						latest_update_timestamp: 1,
					};
					let stores = wallet.payment_stores.lock().await;
					stores.insert_or_update_payment(details).await.unwrap();
					let entry = crate::wallet::payment_tracker::TrackedOnchainPayment::new(
						pid,
						txid,
						Vec::new(),
					);
					stores.mutate_tracked_payment(&pid, |_| Some(entry)).await.unwrap();
				}

				// pending_send_txids must exclude both so restore_evicted_sends cannot resurrect them.
				let sends = wallet.pending_send_txids().await.unwrap();
				assert!(sends.iter().all(|(t, _)| *t != anc_id && *t != clm_id));

				// ChainTipChanged must classify both before collecting outbound rebroadcasts and
				// emit zero standalone broadcasts.
				let block_id = |height| BlockId { height, hash: block_hash(height as u8) };
				let event = bdk_wallet::WalletEvent::ChainTipChanged {
					old_tip: block_id(100),
					new_tip: block_id(101),
				};
				wallet.update_payment_store(vec![event], 101).await.unwrap();
				assert!(
					tokio::time::timeout(
						Duration::from_millis(50),
						wallet.broadcaster.next_package(),
					)
					.await
					.is_err(),
					"unclassified AnchorBump/Claim must not rebroadcast standalone"
				);
				let anc_rec = wallet
					.payment_stores
					.payment(&PaymentId(anc_id.to_byte_array()))
					.await
					.unwrap()
					.unwrap();
				let clm_rec = wallet
					.payment_stores
					.payment(&PaymentId(clm_id.to_byte_array()))
					.await
					.unwrap()
					.unwrap();
				assert!(matches!(
					anc_rec.kind,
					PaymentKind::Onchain { tx_type: Some(TransactionType::AnchorBump { .. }), .. }
				));
				assert!(matches!(
					clm_rec.kind,
					PaymentKind::Onchain { tx_type: Some(TransactionType::Claim { .. }), .. }
				));
			});
		}

		#[test]
		fn record_bump_broadcast_records_self_role_facts_on_finish_and_on_early_drain() {
			for early_drain in [false, true] {
				let node = test_node();
				let wallet = Arc::clone(&node.wallet);
				let coins =
					set_confirmed_coins(&wallet, &[(0, 0xf1, 90_000), (1, 0xf2, 90_000)], 100);
				let cp = test_pubkey(2);
				let ch = ChannelId([6; 32]);
				let anc_tx = bump_tx(
					&[coins[0]],
					&[OutPoint::new(Txid::from_byte_array([0xf3; 32]), 0)],
					88_000,
					foreign_script(1),
					0,
				);
				let clm_tx = bump_tx(
					&[coins[1]],
					&[OutPoint::new(Txid::from_byte_array([0xf4; 32]), 0)],
					87_000,
					foreign_script(2),
					0,
				);
				let (anc_id, clm_id) = (anc_tx.compute_txid(), clm_tx.compute_txid());

				wallet.record_bump_broadcast(&[
					(
						&anc_tx,
						LdkTransactionType::AnchorBump { counterparty_node_id: cp, channel_id: ch },
					),
					(
						&clm_tx,
						LdkTransactionType::Claim { counterparty_node_id: cp, channel_id: ch },
					),
				]);

				node.runtime.block_on(async {
					if early_drain {
						// Concurrent apply_update drains pending_bump_syncs BEFORE
						// finish_bump_broadcast runs.
						wallet.apply_update(bdk_wallet::Update::default()).await.unwrap();
					} else {
						wallet.finish_bump_broadcast().await;
					}

					let anc_rec = wallet
						.payment_stores
						.payment(&PaymentId(anc_id.to_byte_array()))
						.await
						.unwrap()
						.expect("anchor payment created");
					let clm_rec = wallet
						.payment_stores
						.payment(&PaymentId(clm_id.to_byte_array()))
						.await
						.unwrap()
						.expect("claim payment created");
					assert!(
						matches!(
							anc_rec.kind,
							PaymentKind::Onchain {
								tx_type: Some(TransactionType::AnchorBump { .. }),
								..
							}
						),
						"expected classified AnchorBump (early_drain={early_drain}), got {:?}",
						anc_rec.kind
					);
					assert!(
						matches!(
							clm_rec.kind,
							PaymentKind::Onchain {
								tx_type: Some(TransactionType::Claim { .. }),
								..
							}
						),
						"expected classified Claim (early_drain={early_drain}), got {:?}",
						clm_rec.kind
					);
					let sends = wallet.pending_send_txids().await.unwrap();
					assert!(sends.iter().all(|(t, _)| *t != anc_id && *t != clm_id));

					let block_id = |height| BlockId { height, hash: block_hash(height as u8) };
					let event = bdk_wallet::WalletEvent::ChainTipChanged {
						old_tip: block_id(100),
						new_tip: block_id(101),
					};
					wallet.update_payment_store(vec![event], 101).await.unwrap();
					assert!(
						tokio::time::timeout(
							Duration::from_millis(50),
							wallet.broadcaster.next_package(),
						)
						.await
						.is_err(),
						"must not rebroadcast AnchorBump/Claim standalone (early_drain={early_drain})"
					);
				});
			}
		}

		#[test]
		fn real_handler_debug_mode_op_return_truc_child_weight_and_keyed_fallback() {
			use lightning::events::bump_transaction::{AnchorDescriptor, BumpTransactionEvent};
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters, HTLCOutputInCommitment,
				TRUC_CHILD_MAX_WEIGHT,
			};
			use lightning::sign::{ChannelDerivationParameters, ChannelSigner, SignerProvider};
			use lightning_types::payment::PaymentHash;

			struct TxRecordingBroadcaster(Mutex<Vec<Transaction>>);
			impl BroadcasterInterface for TxRecordingBroadcaster {
				fn broadcast_transactions(&self, txs: &[(&Transaction, LdkTransactionType)]) {
					let mut out = self.0.lock().unwrap();
					for (tx, _) in txs {
						out.push((*tx).clone());
					}
				}
			}

			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let keys_id = [0x33u8; 32];
			let cp_node_id = test_pubkey(2);
			let ch = ChannelId([0x44u8; 32]);

			let make_anchor_descriptor =
				|channel_type: ChannelTypeFeatures, outpoint: OutPoint, value_sat: u64| {
					let signer = node.keys_manager.derive_channel_signer(keys_id);
					let holder_pubkeys = signer.pubkeys(&secp).clone();
					let cp_base = ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12).into(),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					};
					let params = ChannelTransactionParameters {
						holder_pubkeys,
						holder_selected_contest_delay: 144,
						is_outbound_from_holder: true,
						counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
							pubkeys: cp_base,
							selected_contest_delay: 144,
						}),
						funding_outpoint: Some(lightning::chain::transaction::OutPoint {
							txid: Txid::from_byte_array([0x77; 32]),
							index: 0,
						}),
						splice_parent_funding_txid: None,
						channel_type_features: channel_type,
						channel_value_satoshis: 500_000,
					};
					AnchorDescriptor {
						channel_derivation_parameters: ChannelDerivationParameters {
							value_satoshis: 500_000,
							keys_id,
							transaction_parameters: params,
						},
						outpoint,
						value: Amount::from_sat(value_sat),
					}
				};

			let make_commit_tx = |anchor_script: ScriptBuf, anchor_sat: u64| Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(400_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::from_sat(anchor_sat), script_pubkey: anchor_script },
				],
			};

			// 1. Zero-change 44 WU OP_RETURN close through real BumpTransactionEventHandler.
			let small_coin = set_confirmed_coin(&wallet, 0, 0xb1, 700, 100);
			let commit_tx = make_commit_tx(shared_anchor_script_pubkey(), 0);
			let anchor_op = OutPoint::new(commit_tx.compute_txid(), 1);
			let anchor_desc = make_anchor_descriptor(
				ChannelTypeFeatures::anchors_zero_fee_commitments(),
				anchor_op,
				0,
			);
			let event = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([1; 32]),
				package_target_feerate_sat_per_1000_weight: 500,
				commitment_tx: commit_tx.clone(),
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: anchor_desc.clone(),
				pending_htlcs: vec![],
			};
			let recording = Arc::new(TxRecordingBroadcaster(Mutex::new(Vec::new())));
			let bump_bcast =
				Arc::new(BumpBroadcaster::new(Arc::clone(&recording), Arc::clone(&wallet)));
			let selector = Arc::new(BumpCoinSelectionSource::new(Arc::clone(&wallet)));
			let test_handler =
				lightning::events::bump_transaction::BumpTransactionEventHandler::new(
					Arc::clone(&bump_bcast),
					Arc::clone(&selector),
					Arc::clone(&node.keys_manager),
					Arc::clone(&node.logger),
				);
			let exec = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);
			let claims1 = HashMap::from([open_anchor_claim(anchor_op, 0x44, 0, None)]);
			let estimates = PlannerFeeEstimates::floored(500, 500, 253);
			let actions = exec.plan_and_reserve_actions(
				&event,
				&claims1,
				&HashSet::new(),
				&HashSet::new(),
				&HashMap::new(),
				estimates,
				&HashMap::new(),
				100,
				Some((0, 0)),
			);
			assert_eq!(actions.len(), 1);
			match actions.into_iter().next().unwrap() {
				ExecutableAction::Build { scoped_event, selection, _guard, .. } => {
					assert!(selection.change_output.is_none());
					assert_eq!(selection.confirmed_utxos[0].outpoint(), small_coin);
					let slot = selector.install_scoped_selection(selection).unwrap();
					let before = bump_bcast.bump_broadcast_count();
					node.runtime.block_on(test_handler.handle_event(&scoped_event));
					assert_eq!(bump_bcast.bump_broadcast_count(), before + 1);
					drop(slot);
					drop(_guard);
				},
				_ => panic!("expected Build action"),
			}
			let bcast = recording.0.lock().unwrap();
			assert_eq!(bcast.len(), 2);
			let child_tx = &bcast[1];
			assert_eq!(child_tx.output.len(), 1);
			assert!(child_tx.output[0].script_pubkey.is_op_return());
			assert_eq!(child_tx.output[0].weight().to_wu(), OP_RETURN_OUTPUT_WEIGHT);
			drop(bcast);

			// 2. Many small coins at 10,000 sat/kWu hit the TRUC_CHILD_MAX_WEIGHT cap:
			// 13 coins fit (< 4,000 WU); a 14th would exceed 4,000 WU.
			let node2 = test_node();
			let wallet2 = Arc::clone(&node2.wallet);
			let specs: Vec<(u32, u8, u64)> =
				(0u32..20).map(|i| (i, 0xc0 + i as u8, 1_000)).collect();
			set_confirmed_coins(&wallet2, &specs, 100);
			let commit2 = make_commit_tx(shared_anchor_script_pubkey(), 0);
			let anchor_op2 = OutPoint::new(commit2.compute_txid(), 1);
			let event2 = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([2; 32]),
				package_target_feerate_sat_per_1000_weight: 10_000,
				commitment_tx: commit2,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: make_anchor_descriptor(
					ChannelTypeFeatures::anchors_zero_fee_commitments(),
					anchor_op2,
					0,
				),
				pending_htlcs: vec![],
			};
			let rec2 = Arc::new(TxRecordingBroadcaster(Mutex::new(Vec::new())));
			let bb2 = Arc::new(BumpBroadcaster::new(Arc::clone(&rec2), Arc::clone(&wallet2)));
			let sel2 = Arc::new(BumpCoinSelectionSource::new(Arc::clone(&wallet2)));
			let h2 = lightning::events::bump_transaction::BumpTransactionEventHandler::new(
				Arc::clone(&bb2),
				Arc::clone(&sel2),
				Arc::clone(&node2.keys_manager),
				Arc::clone(&node2.logger),
			);
			let exec2 = CloseBumpExecutor::new(
				Arc::clone(&wallet2),
				Arc::clone(&node2.tx_broadcaster),
				Arc::clone(&node2.keys_manager),
				Arc::clone(&node2.logger),
				CloseBumpConfig::default(),
			);
			let claims2 = HashMap::from([open_anchor_claim(anchor_op2, 0x44, 0, None)]);
			let actions2 = exec2.plan_and_reserve_actions(
				&event2,
				&claims2,
				&HashSet::new(),
				&HashSet::new(),
				&HashMap::new(),
				PlannerFeeEstimates::floored(10_000, 10_000, 500),
				&HashMap::new(),
				100,
				Some((0, 0)),
			);
			assert_eq!(actions2.len(), 1);
			match actions2.into_iter().next().unwrap() {
				ExecutableAction::Build { scoped_event, selection, _guard, .. } => {
					let slot = sel2.install_scoped_selection(selection).unwrap();
					let before = bb2.bump_broadcast_count();
					node2.runtime.block_on(h2.handle_event(&scoped_event));
					assert_eq!(bb2.bump_broadcast_count(), before + 1);
					drop(slot);
					drop(_guard);
				},
				_ => panic!("expected Build action"),
			}
			let bcast2 = rec2.0.lock().unwrap();
			assert_eq!(bcast2[1].input.len(), 14);
			assert!(bcast2[1].weight().to_wu() < TRUC_CHILD_MAX_WEIGHT);
			drop(bcast2);

			// 3. Keyed-anchor zero-coin emits BroadcastCommitmentDirectly(KeyedAnchorNoCoin)
			// and broadcasts the bare commitment tagged UnilateralClose.
			let node3 = test_node();
			let wallet3 = test_node_without_liveness();
			let keyed_commit = make_commit_tx(foreign_script(9), 330);
			let keyed_commit_txid = keyed_commit.compute_txid();
			let keyed_op = OutPoint::new(keyed_commit_txid, 1);
			let keyed_event = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([3; 32]),
				package_target_feerate_sat_per_1000_weight: 2_000,
				commitment_tx: keyed_commit.clone(),
				commitment_tx_fee_satoshis: 100,
				anchor_descriptor: make_anchor_descriptor(
					ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
					keyed_op,
					330,
				),
				pending_htlcs: vec![HTLCOutputInCommitment {
					offered: false,
					amount_msat: 50_000_000,
					cltv_expiry: 200,
					payment_hash: PaymentHash([1; 32]),
					transaction_output_index: Some(0),
				}],
			};
			let claims3 = HashMap::from([open_anchor_claim(keyed_op, 0x44, 330, None)]);
			wallet3.set_channel_liveness(MapLiveness::new(claims3.clone()));
			let exec3 = CloseBumpExecutor::new(
				Arc::clone(&wallet3),
				Arc::clone(&wallet3.broadcaster),
				Arc::clone(&node3.keys_manager),
				Arc::clone(&node3.logger),
				CloseBumpConfig::default(),
			);
			let actions3 = exec3.plan_and_reserve_actions(
				&keyed_event,
				&claims3,
				&HashSet::new(),
				&HashSet::new(),
				&HashMap::new(),
				PlannerFeeEstimates::floored(2_000, 1_000, 500),
				&HashMap::new(),
				100,
				Some((1, 50_000_000)),
			);
			assert!(matches!(
				&actions3[..],
				[ExecutableAction::BroadcastCommitmentDirectly(
					DirectCommitmentReason::KeyedAnchorNoCoin
				)]
			));
			node3.runtime.block_on(exec3.handle_event(&keyed_event, &node3.chain_monitor, 100));
			assert_eq!(exec3.broadcaster.bump_broadcast_count(), 0);
			let pkg3 = node3
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet3.broadcaster.next_package())
						.await
				})
				.expect("bare keyed commitment should be broadcast");
			let facts3 = pkg3.channel_tx_facts();
			assert_eq!(facts3.len(), 1);
			assert_eq!(facts3[0].txid, keyed_commit_txid);
			assert_eq!(
				facts3[0].self_role,
				Some(TransactionType::UnilateralClose {
					counterparty_node_id: cp_node_id,
					channel_id: ch,
				})
			);

			// 4. Zero-fee commitment meeting target with zero coins broadcasts UnilateralClose directly.
			let wallet4 = test_node_without_liveness();
			let zf_commit = make_commit_tx(shared_anchor_script_pubkey(), 240);
			let zf_commit_txid = zf_commit.compute_txid();
			let zf_op = OutPoint::new(zf_commit_txid, 1);
			let zf_event = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([4; 32]),
				package_target_feerate_sat_per_1000_weight: 253,
				commitment_tx: zf_commit,
				commitment_tx_fee_satoshis: 5_000,
				anchor_descriptor: make_anchor_descriptor(
					ChannelTypeFeatures::anchors_zero_fee_commitments(),
					zf_op,
					240,
				),
				pending_htlcs: vec![],
			};
			let claims4 = HashMap::from([open_anchor_claim(zf_op, 0x44, 240, None)]);
			wallet4.set_channel_liveness(MapLiveness::new(claims4));
			let exec4 = CloseBumpExecutor::new(
				Arc::clone(&wallet4),
				Arc::clone(&wallet4.broadcaster),
				Arc::clone(&node3.keys_manager),
				Arc::clone(&node3.logger),
				CloseBumpConfig::default(),
			);
			node3.runtime.block_on(exec4.handle_event(&zf_event, &node3.chain_monitor, 100));
			assert_eq!(exec4.broadcaster.bump_broadcast_count(), 0);
			let pkg4 = node3
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet4.broadcaster.next_package())
						.await
				})
				.expect("target-met zero-fee commitment should broadcast directly");
			let facts4 = pkg4.channel_tx_facts();
			assert_eq!(facts4.len(), 1);
			assert_eq!(facts4[0].txid, zf_commit_txid);
			assert_eq!(
				facts4[0].self_role,
				Some(TransactionType::UnilateralClose {
					counterparty_node_id: cp_node_id,
					channel_id: ch,
				})
			);
		}

		#[test]
		fn real_handler_debug_mode_htlc_batching_and_missing_monitor_fails_safe() {
			use bitcoin::secp256k1::ecdsa::Signature;
			use lightning::events::bump_transaction::{AnchorDescriptor, BumpTransactionEvent};
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters, HTLCOutputInCommitment, TRUC_MAX_WEIGHT,
			};
			use lightning::sign::{
				ChannelDerivationParameters, ChannelSigner, HTLCDescriptor, SignerProvider,
			};
			use lightning_types::payment::{PaymentHash, PaymentPreimage};

			struct TxRecordingBroadcaster(Mutex<Vec<Transaction>>);
			impl BroadcasterInterface for TxRecordingBroadcaster {
				fn broadcast_transactions(&self, txs: &[(&Transaction, LdkTransactionType)]) {
					let mut out = self.0.lock().unwrap();
					for (tx, _) in txs {
						out.push((*tx).clone());
					}
				}
			}

			// 1. Real BumpTransactionEventHandler splits 60 preimage HTLCs under TRUC_MAX_WEIGHT.
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			set_confirmed_coins(&wallet, &[(0, 0xaa, 500_000), (1, 0xab, 500_000)], 100);
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let keys_id = [0x61u8; 32];
			let cp_node_id = test_pubkey(2);
			let ch = ChannelId([0x62u8; 32]);
			let signer = node.keys_manager.derive_channel_signer(keys_id);
			let params = ChannelTransactionParameters {
				holder_pubkeys: signer.pubkeys(&secp).clone(),
				holder_selected_contest_delay: 144,
				is_outbound_from_holder: true,
				counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
					pubkeys: ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					},
					selected_contest_delay: 144,
				}),
				funding_outpoint: Some(lightning::chain::transaction::OutPoint {
					txid: Txid::from_byte_array([0x77; 32]),
					index: 0,
				}),
				splice_parent_funding_txid: None,
				channel_type_features: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				channel_value_satoshis: 5_000_000,
			};
			let commit_txid = Txid::from_byte_array([0x63; 32]);
			let dummy_sig = Signature::from_compact(&[1u8; 64]).unwrap();
			let htlc_descriptors: Vec<HTLCDescriptor> = (0u32..60)
				.map(|i| HTLCDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 5_000_000,
						keys_id,
						transaction_parameters: params.clone(),
					},
					commitment_txid: commit_txid,
					per_commitment_number: 1,
					per_commitment_point: test_pubkey(15),
					feerate_per_kw: 0,
					htlc: HTLCOutputInCommitment {
						offered: false,
						amount_msat: 50_000_000,
						cltv_expiry: 200,
						payment_hash: PaymentHash([i as u8; 32]),
						transaction_output_index: Some(i),
					},
					preimage: Some(PaymentPreimage([i as u8; 32])),
					counterparty_sig: dummy_sig,
				})
				.collect();
			let claims: HashMap<OutPoint, (ChannelId, OpenBumpClaim)> = htlc_descriptors
				.iter()
				.map(|d| open_htlc_claim(d.outpoint(), 0x62, true, 50_000, None))
				.collect();
			let event = BumpTransactionEvent::HTLCResolution {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([0x64; 32]),
				target_feerate_sat_per_1000_weight: 1_000,
				htlc_descriptors,
				tx_lock_time: LockTime::ZERO,
			};
			let rec = Arc::new(TxRecordingBroadcaster(Mutex::new(Vec::new())));
			let bb = Arc::new(BumpBroadcaster::new(Arc::clone(&rec), Arc::clone(&wallet)));
			let sel = Arc::new(BumpCoinSelectionSource::new(Arc::clone(&wallet)));
			let handler = lightning::events::bump_transaction::BumpTransactionEventHandler::new(
				Arc::clone(&bb),
				Arc::clone(&sel),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
			);
			let exec = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);
			let actions = exec.plan_and_reserve_actions(
				&event,
				&claims,
				&HashSet::new(),
				&HashSet::new(),
				&HashMap::new(),
				PlannerFeeEstimates::floored(1_000, 1_000, 500),
				&HashMap::new(),
				100,
				None,
			);
			assert!(actions.len() >= 2, "60 preimage HTLCs must split into >= 2 batches");
			let change_scripts: Vec<ScriptBuf> = actions
				.iter()
				.filter_map(|action| match action {
					ExecutableAction::Build { selection, .. } => {
						selection.change_output.as_ref().map(|o| o.script_pubkey.clone())
					},
					_ => None,
				})
				.collect();
			if change_scripts.len() >= 2 {
				assert_ne!(
					change_scripts[0], change_scripts[1],
					"simultaneous new batches must use distinct fresh change scripts"
				);
			}
			// All planned Build actions must already be reserved before any action executes.
			let selected_per_action: Vec<Vec<OutPoint>> = actions
				.iter()
				.map(|action| match action {
					ExecutableAction::Build { selection, .. } => {
						selection.confirmed_utxos.iter().map(|u| u.outpoint()).collect()
					},
					_ => panic!("expected Build action for HTLC batch"),
				})
				.collect();
			{
				let locked = wallet.inner.lock().unwrap();
				let reserved = wallet.reserved_bump_inputs(&HashMap::new(), &locked);
				for coin in selected_per_action.iter().flatten() {
					assert!(reserved.contains(coin), "coin {coin} not reserved atomically");
				}
			}
			let first_coins = selected_per_action[0].clone();
			let second_coins = selected_per_action[1].clone();
			let mut actions_iter = actions.into_iter();
			if let Some(ExecutableAction::Build { scoped_event, selection, _guard, .. }) =
				actions_iter.next()
			{
				let slot = sel.install_scoped_selection(selection).unwrap();
				let before = bb.bump_broadcast_count();
				node.runtime.block_on(handler.handle_event(&scoped_event));
				assert_eq!(bb.bump_broadcast_count(), before + 1);
				drop(slot);
				drop(_guard);
				// Second batch's coin stays reserved after first batch's guard drops.
				let locked = wallet.inner.lock().unwrap();
				let in_flight = wallet.in_flight_bump_inputs.lock().unwrap();
				for coin in &second_coins {
					if !first_coins.contains(coin) {
						assert!(in_flight.contains_key(coin));
					}
				}
				drop(in_flight);
				drop(locked);
			}
			for action in actions_iter {
				match action {
					ExecutableAction::Build { scoped_event, selection, _guard, .. } => {
						let slot = sel.install_scoped_selection(selection).unwrap();
						let before = bb.bump_broadcast_count();
						node.runtime.block_on(handler.handle_event(&scoped_event));
						assert_eq!(bb.bump_broadcast_count(), before + 1);
						drop(slot);
						drop(_guard);
					},
					_ => panic!("expected Build action for HTLC batch"),
				}
			}
			let bcast = rec.0.lock().unwrap();
			assert!(bcast.len() >= 2);
			for tx in bcast.iter() {
				assert!(tx.weight().to_wu() < TRUC_MAX_WEIGHT);
			}
			drop(bcast);

			// 2. Missing monitor fails safe as claimed on ChannelClose via handle_event.
			let node_m = test_node();
			let wallet_m = Arc::clone(&node_m.wallet);
			set_confirmed_coin(&wallet_m, 0, 0x65, 200_000, 100);
			let commit_m = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(400_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let anchor_m = OutPoint::new(commit_m.compute_txid(), 1);
			let event_m = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([0x66; 32]),
				package_target_feerate_sat_per_1000_weight: 600,
				commitment_tx: commit_m,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 5_000_000,
						keys_id,
						transaction_parameters: params,
					},
					outpoint: anchor_m,
					value: Amount::ZERO,
				},
				pending_htlcs: vec![HTLCOutputInCommitment {
					offered: false,
					amount_msat: 50_000_000,
					cltv_expiry: 200,
					payment_hash: PaymentHash([9; 32]),
					transaction_output_index: Some(0),
				}],
			};
			let exec_m = CloseBumpExecutor::new(
				Arc::clone(&wallet_m),
				Arc::clone(&node_m.tx_broadcaster),
				Arc::clone(&node_m.keys_manager),
				Arc::clone(&node_m.logger),
				CloseBumpConfig {
					max_fee_rate_sat_per_kwu: Some(600),
					allow_above_limit_for_claimed_htlcs: true,
				},
			);
			// No monitor exists in node_m.chain_monitor for `ch`: handle_event must fail safe as claimed.
			node_m.runtime.block_on(exec_m.handle_event(&event_m, &node_m.chain_monitor, 100));
			let pkg = node_m
				.runtime
				.block_on(async {
					tokio::time::timeout(
						Duration::from_secs(1),
						wallet_m.broadcaster.next_package(),
					)
					.await
				})
				.expect("missing-monitor ChannelClose should still broadcast");
			let txs = pkg.into_sorted_transactions();
			assert_eq!(txs.len(), 2);
			let child = &txs[1];
			let out_sat: u64 = child.output.iter().map(|o| o.value.to_sat()).sum();
			let fee_sat = 200_000u64 - out_sat;
			let pkg_w = txs[0].weight().to_wu() + child.weight().to_wu();
			let pkg_rate = fee_sat * 1000 / pkg_w;
			assert!(
				pkg_rate > 600,
				"missing monitor must fail safe as claimed and exceed 600 sat/kWu cap, got {pkg_rate}"
			);
		}

		#[test]
		fn thirty_retries_same_tip_and_at_ceiling_keep_txid_and_internal_index() {
			use lightning::events::bump_transaction::{AnchorDescriptor, BumpTransactionEvent};
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters,
			};
			use lightning::sign::{ChannelDerivationParameters, ChannelSigner, SignerProvider};

			let node = test_node();
			let wallet = test_node_without_liveness();
			let coin = set_confirmed_coin(&wallet, 0, 0xd9, 100_000, 100);
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let keys_id = [0x55u8; 32];
			let cp_node_id = test_pubkey(2);
			let ch = ChannelId([0x44; 32]);
			let signer = node.keys_manager.derive_channel_signer(keys_id);
			let params = ChannelTransactionParameters {
				holder_pubkeys: signer.pubkeys(&secp).clone(),
				holder_selected_contest_delay: 144,
				is_outbound_from_holder: true,
				counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
					pubkeys: ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					},
					selected_contest_delay: 144,
				}),
				funding_outpoint: Some(lightning::chain::transaction::OutPoint {
					txid: Txid::from_byte_array([0x77; 32]),
					index: 0,
				}),
				splice_parent_funding_txid: None,
				channel_type_features: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				channel_value_satoshis: 500_000,
			};
			let commit_tx = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(400_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let commit_txid = commit_tx.compute_txid();
			let anchor_op = OutPoint::new(commit_txid, 1);
			let rep = bump_tx(&[coin], &[anchor_op], 98_500, foreign_script(3), 0);
			let rep_txid = rep.compute_txid();
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(rep, 100)]);
				let _ = locked.take_staged();
			}
			let claims = HashMap::from([open_anchor_claim(anchor_op, 0x44, 0, None)]);
			wallet.set_channel_liveness(MapLiveness::new(claims));
			wallet.fee_estimator.set_fee_rate_cache(HashMap::from([
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::UrgentOnChainSweep,
					),
					FeeRate::from_sat_per_kwu(5_000),
				),
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::OutputSpendingFee,
					),
					FeeRate::from_sat_per_kwu(2_000),
				),
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::ChannelCloseMinimum,
					),
					FeeRate::from_sat_per_kwu(500),
				),
			]));
			let cfg = CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(500),
				allow_above_limit_for_claimed_htlcs: false,
			};
			let exec = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&wallet.broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				cfg,
			);
			let event = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([9; 32]),
				package_target_feerate_sat_per_1000_weight: 500,
				commitment_tx: commit_tx,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: params,
					},
					outpoint: anchor_op,
					value: Amount::ZERO,
				},
				pending_htlcs: vec![],
			};

			let index_before =
				wallet.inner.lock().unwrap().derivation_index(KeychainKind::Internal);
			for tip in std::iter::repeat(100u32).take(30).chain(101..131) {
				node.runtime.block_on(exec.handle_event(&event, &node.chain_monitor, tip));
				let pkg = node
					.runtime
					.block_on(async {
						tokio::time::timeout(
							Duration::from_secs(1),
							wallet.broadcaster.next_package(),
						)
						.await
					})
					.expect("executor should rebroadcast at ceiling");
				let facts = pkg.channel_tx_facts();
				assert_eq!(facts.len(), 2);
				assert_eq!(facts[0].txid, commit_txid);
				assert_eq!(
					facts[0].self_role,
					Some(TransactionType::UnilateralClose {
						counterparty_node_id: cp_node_id,
						channel_id: ch,
					})
				);
				assert_eq!(facts[1].txid, rep_txid);
				assert_eq!(
					facts[1].self_role,
					Some(TransactionType::AnchorBump {
						counterparty_node_id: cp_node_id,
						channel_id: ch,
					})
				);
			}
			assert_eq!(exec.last_stepped_tip.lock().unwrap().get(&anchor_op), Some(&130));
			let index_after = wallet.inner.lock().unwrap().derivation_index(KeychainKind::Internal);
			assert_eq!(index_after, index_before);
		}

		#[test]
		fn reusable_change_script_and_replacement_reuse_internal_script_and_htlc_rebroadcast_tag() {
			use bitcoin::secp256k1::ecdsa::Signature;
			use lightning::events::bump_transaction::{AnchorDescriptor, BumpTransactionEvent};
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters, HTLCOutputInCommitment,
			};
			use lightning::sign::{
				ChannelDerivationParameters, ChannelSigner, HTLCDescriptor, SignerProvider,
			};
			use lightning_types::payment::{PaymentHash, PaymentPreimage};

			let node = test_node();
			let wallet = test_node_without_liveness();
			let coin = set_confirmed_coin(&wallet, 0, 0xd4, 100_000, 100);
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let keys_id = [0x58u8; 32];
			let cp_node_id = test_pubkey(2);
			let ch = ChannelId([0x48; 32]);
			let signer = node.keys_manager.derive_channel_signer(keys_id);
			let params = ChannelTransactionParameters {
				holder_pubkeys: signer.pubkeys(&secp).clone(),
				holder_selected_contest_delay: 144,
				is_outbound_from_holder: true,
				counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
					pubkeys: ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					},
					selected_contest_delay: 144,
				}),
				funding_outpoint: Some(lightning::chain::transaction::OutPoint {
					txid: Txid::from_byte_array([0x77; 32]),
					index: 0,
				}),
				splice_parent_funding_txid: None,
				channel_type_features: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				channel_value_satoshis: 500_000,
			};
			let commit_tx = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(400_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let anchor_op = OutPoint::new(commit_tx.compute_txid(), 1);
			let htlc_op = OutPoint::new(commit_tx.compute_txid(), 2);

			// Direct test of reusable_change_script: prefers preferred_rep_txid and ignores foreign.
			let (s0, s1) = {
				let locked = wallet.inner.lock().unwrap();
				(
					locked.peek_address(KeychainKind::Internal, 0).address.script_pubkey(),
					locked.peek_address(KeychainKind::Internal, 1).address.script_pubkey(),
				)
			};
			let tx_foreign = bump_tx(&[coin], &[anchor_op], 98_000, foreign_script(8), 0);
			let tx_other = bump_tx(&[coin], &[anchor_op], 98_000, s1.clone(), 0);
			let tx_pref = bump_tx(&[coin], &[anchor_op], 98_000, s0.clone(), 0);
			let mk_live = |tx: Transaction| LiveBumpTx {
				txid: tx.compute_txid(),
				tx,
				wallet_inputs: vec![coin],
				non_wallet_inputs: vec![anchor_op],
				fee_sat: 1_000,
				weight_wu: 1_000,
				rate_kwu: 1_000,
				child_rate_kwu: 1_000,
			};
			let live_foreign = mk_live(tx_foreign);
			let live_other = mk_live(tx_other);
			let live_pref = mk_live(tx_pref);
			{
				let locked = wallet.inner.lock().unwrap();
				assert_eq!(
					reusable_change_script(&locked, &[live_foreign], &[anchor_op], None),
					None
				);
				assert_eq!(
					reusable_change_script(
						&locked,
						&[live_other, live_pref.clone()],
						&[anchor_op],
						Some(live_pref.txid),
					),
					Some(s0.clone())
				);
			}

			// Replacement through CloseBumpExecutor reuses the same internal change script.
			let claims = HashMap::from([open_anchor_claim(anchor_op, 0x48, 0, None)]);
			wallet.set_channel_liveness(MapLiveness::new(claims));
			wallet.fee_estimator.set_fee_rate_cache(HashMap::from([
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::UrgentOnChainSweep,
					),
					FeeRate::from_sat_per_kwu(2_000),
				),
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::OutputSpendingFee,
					),
					FeeRate::from_sat_per_kwu(1_000),
				),
				(
					crate::fee_estimator::ConfirmationTarget::Lightning(
						LdkConfirmationTarget::ChannelCloseMinimum,
					),
					FeeRate::from_sat_per_kwu(500),
				),
			]));
			let exec = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&wallet.broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);
			let event = BumpTransactionEvent::ChannelClose {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([11; 32]),
				package_target_feerate_sat_per_1000_weight: 1_000,
				commitment_tx: commit_tx.clone(),
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: params.clone(),
					},
					outpoint: anchor_op,
					value: Amount::ZERO,
				},
				pending_htlcs: vec![],
			};
			node.runtime.block_on(exec.handle_event(&event, &node.chain_monitor, 100));
			let pkg1 = node
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet.broadcaster.next_package())
						.await
				})
				.unwrap();
			let txs1 = pkg1.into_sorted_transactions();
			let child1 = &txs1[1];
			let idx_after_first =
				wallet.inner.lock().unwrap().derivation_index(KeychainKind::Internal);
			assert_eq!(idx_after_first, Some(0));
			assert_eq!(child1.output[0].script_pubkey, s0);
			assert_eq!(exec.last_stepped_tip.lock().unwrap().get(&anchor_op), Some(&100));

			node.runtime.block_on(exec.handle_event(&event, &node.chain_monitor, 100));
			let pkg_same_tip = node
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet.broadcaster.next_package())
						.await
				})
				.unwrap();
			let txs_same_tip = pkg_same_tip.into_sorted_transactions();
			assert_eq!(txs_same_tip[1].compute_txid(), child1.compute_txid());
			assert_eq!(exec.last_stepped_tip.lock().unwrap().get(&anchor_op), Some(&100));

			node.runtime.block_on(exec.handle_event(&event, &node.chain_monitor, 101));
			let pkg2 = node
				.runtime
				.block_on(async {
					tokio::time::timeout(Duration::from_secs(1), wallet.broadcaster.next_package())
						.await
				})
				.unwrap();
			let txs2 = pkg2.into_sorted_transactions();
			let child2 = &txs2[1];
			assert_ne!(child2.compute_txid(), child1.compute_txid());
			assert_eq!(child2.output[0].script_pubkey, s0);
			assert_eq!(exec.last_stepped_tip.lock().unwrap().get(&anchor_op), Some(&101));
			assert_eq!(
				wallet.inner.lock().unwrap().derivation_index(KeychainKind::Internal),
				idx_after_first
			);

			// HTLCResolution Rebroadcast carries the Claim tag.
			let htlc_wallet = test_node_without_liveness();
			let htlc_coin = set_confirmed_coin(&htlc_wallet, 0, 0xd5, 100_000, 100);
			let htlc_rep = bump_tx(&[htlc_coin], &[htlc_op], 98_000, foreign_script(4), 0);
			let htlc_rep_txid = htlc_rep.compute_txid();
			{
				let mut locked = htlc_wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(htlc_rep, 100)]);
				let _ = locked.take_staged();
			}
			let htlc_claims = HashMap::from([open_htlc_claim(htlc_op, 0x48, true, 50_000, None)]);
			htlc_wallet.set_channel_liveness(MapLiveness::new(htlc_claims));
			let htlc_exec = CloseBumpExecutor::new(
				Arc::clone(&htlc_wallet),
				Arc::clone(&htlc_wallet.broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig {
					max_fee_rate_sat_per_kwu: Some(500),
					allow_above_limit_for_claimed_htlcs: false,
				},
			);
			let htlc_event = BumpTransactionEvent::HTLCResolution {
				channel_id: ch,
				counterparty_node_id: cp_node_id,
				claim_id: ClaimId([12; 32]),
				target_feerate_sat_per_1000_weight: 500,
				htlc_descriptors: vec![HTLCDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: params,
					},
					commitment_txid: commit_tx.compute_txid(),
					per_commitment_number: 1,
					per_commitment_point: test_pubkey(15),
					feerate_per_kw: 0,
					htlc: HTLCOutputInCommitment {
						offered: false,
						amount_msat: 50_000_000,
						cltv_expiry: 200,
						payment_hash: PaymentHash([1; 32]),
						transaction_output_index: Some(2),
					},
					preimage: Some(PaymentPreimage([1; 32])),
					counterparty_sig: Signature::from_compact(&[1u8; 64]).unwrap(),
				}],
				tx_lock_time: LockTime::ZERO,
			};
			node.runtime.block_on(htlc_exec.handle_event(&htlc_event, &node.chain_monitor, 101));
			let htlc_pkg = node
				.runtime
				.block_on(async {
					tokio::time::timeout(
						Duration::from_secs(1),
						htlc_wallet.broadcaster.next_package(),
					)
					.await
				})
				.expect("HTLC rebroadcast expected");
			let htlc_facts = htlc_pkg.channel_tx_facts();
			assert_eq!(htlc_facts.len(), 1);
			assert_eq!(htlc_facts[0].txid, htlc_rep_txid);
			assert_eq!(
				htlc_facts[0].self_role,
				Some(TransactionType::Claim { counterparty_node_id: cp_node_id, channel_id: ch })
			);
		}

		#[test]
		fn signing_failure_does_not_advance_last_stepped_tip() {
			use lightning::events::bump_transaction::{AnchorDescriptor, BumpTransactionEvent};
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters,
			};
			use lightning::sign::{ChannelDerivationParameters, ChannelSigner, SignerProvider};

			let node = test_node();
			let wallet = test_wallet_with_empty_signers(true);
			set_confirmed_coin(&wallet, 0, 0xd8, 100_000, 100);
			let secp = bitcoin::secp256k1::Secp256k1::new();
			let keys_id = [0x59u8; 32];
			let signer = node.keys_manager.derive_channel_signer(keys_id);
			let params = ChannelTransactionParameters {
				holder_pubkeys: signer.pubkeys(&secp).clone(),
				holder_selected_contest_delay: 144,
				is_outbound_from_holder: true,
				counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
					pubkeys: ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					},
					selected_contest_delay: 144,
				}),
				funding_outpoint: Some(lightning::chain::transaction::OutPoint {
					txid: Txid::from_byte_array([0x77; 32]),
					index: 0,
				}),
				splice_parent_funding_txid: None,
				channel_type_features: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				channel_value_satoshis: 500_000,
			};
			let commit_tx = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(400_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let anchor_op = OutPoint::new(commit_tx.compute_txid(), 1);
			wallet.set_channel_liveness(MapLiveness::new(HashMap::from([open_anchor_claim(
				anchor_op, 0x49, 0, None,
			)])));
			let exec = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&wallet.broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);
			let event = BumpTransactionEvent::ChannelClose {
				channel_id: ChannelId([0x49; 32]),
				counterparty_node_id: test_pubkey(2),
				claim_id: ClaimId([13; 32]),
				package_target_feerate_sat_per_1000_weight: 1_000,
				commitment_tx: commit_tx,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: params,
					},
					outpoint: anchor_op,
					value: Amount::ZERO,
				},
				pending_htlcs: vec![],
			};
			let claims = HashMap::from([open_anchor_claim(anchor_op, 0x49, 0, None)]);
			let planned = exec.plan_and_reserve_actions(
				&event,
				&claims,
				&HashSet::new(),
				&HashSet::new(),
				&HashMap::new(),
				exec.current_fee_estimates(),
				&HashMap::new(),
				100,
				None,
			);
			assert!(
				matches!(planned.as_slice(), [ExecutableAction::Build { .. }]),
				"expected a Build action to be planned before signing fails"
			);
			drop(planned);
			node.runtime.block_on(exec.handle_event(&event, &node.chain_monitor, 100));
			assert_eq!(exec.broadcaster.bump_broadcast_count(), 0);
			assert!(exec.last_stepped_tip.lock().unwrap().is_empty());
		}

		#[test]
		fn monitor_ahead_of_bdk_picks_u2_then_frees_u1_on_catch_up_and_blocks_dead_timeout() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			// u1 is larger than u2 so naive largest-first would pick u1 if not excluded.
			let coins = set_confirmed_coins(&wallet, &[(0, 0xe1, 90_000), (1, 0xe2, 40_000)], 100);
			let (u1, u2) = (coins[0], coins[1]);
			let commit_txid = Txid::from_byte_array([0x66; 32]);
			let anchor_op = OutPoint::new(commit_txid, 0);
			let close_child = bump_tx(&[u1], &[anchor_op], 89_000, foreign_script(1), 0);
			let close_child_txid = close_child.compute_txid();
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(close_child.clone(), 100)]);
				let _ = locked.take_staged();
			}

			let claims_ahead = HashMap::from([open_anchor_claim(
				anchor_op,
				0x44,
				0,
				Some(ConfirmedSpend { txid: commit_txid, height: 101 }),
			)]);
			let locked = wallet.inner.lock().unwrap();
			let class_ahead = classify_bump_txs(&locked, &claims_ahead, &HashMap::new());
			assert!(class_ahead.confirmed_ahead_of_bdk_inputs.contains(&u1));
			let elig_ahead = eligible_bump_utxos(
				&locked,
				&claims_ahead,
				&class_ahead,
				&BumpEligibilityQuery {
					locked_excluded: &HashSet::new(),
					closing_unpromoted_round_txids: &HashSet::new(),
					event_used_coins: &HashSet::new(),
					allowed_own_outpoints: &HashSet::new(),
					preimage_channel_id: None,
					rep_wallet_inputs: &HashSet::new(),
				},
			);
			assert_eq!(elig_ahead.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u2]);

			// Once a preemptor T_p confirms ahead of BDK, timeout T_t sharing u1 cannot become live.
			let timeout_op = OutPoint::new(commit_txid, 2);
			let pre_op = OutPoint::new(commit_txid, 3);
			let t_t = bump_tx(&[u1], &[timeout_op], 88_000, foreign_script(2), 0);
			drop(locked);
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(t_t.clone(), 90)]);
				let _ = locked.take_staged();
			}
			let t_p = bump_tx(&[u1], &[pre_op], 87_000, foreign_script(3), 0);
			let t_p_txid = t_p.compute_txid();
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(t_p, 95)]);
				let _ = locked.take_staged();
			}
			let claims_pre = HashMap::from([
				open_htlc_claim(timeout_op, 0x44, false, 50_000, None),
				open_htlc_claim(
					pre_op,
					0x44,
					true,
					50_000,
					Some(ConfirmedSpend { txid: t_p_txid, height: 101 }),
				),
			]);
			let locked = wallet.inner.lock().unwrap();
			let class_pre = classify_bump_txs(&locked, &claims_pre, &HashMap::new());
			assert!(class_pre.confirmed_ahead_of_bdk_inputs.contains(&u1));
			assert!(
				class_pre.active_live_bump_txs.iter().all(|tx| tx.txid != t_t.compute_txid()),
				"preempted timeout must not resurrect when preemptor confirms ahead of BDK"
			);
			drop(locked);

			// After BDK reaches spend.height (101) without confirming, u1 remains reserved until
			// ANTI_REORG_DELAY has elapsed (107).
			let mut locked = wallet.inner.lock().unwrap();
			let tip_101 = BlockId { height: 101, hash: block_hash(101) };
			let cp_101 = locked.latest_checkpoint().insert(tip_101);
			let mut tx_update = TxUpdate::default();
			tx_update.evicted_ats.insert((close_child_txid, 101));
			tx_update.evicted_ats.insert((t_t.compute_txid(), 101));
			tx_update.evicted_ats.insert((t_p_txid, 101));
			locked
				.apply_update(bdk_wallet::Update {
					tx_update,
					chain: Some(cp_101),
					..Default::default()
				})
				.unwrap();
			let class_101 = classify_bump_txs(&locked, &claims_ahead, &HashMap::new());
			assert!(class_101.confirmed_ahead_of_bdk_inputs.is_empty());
			assert!(class_101.confirmed_anchor_child_inputs.contains(&u1));
			assert!(wallet.reserved_bump_inputs(&claims_ahead, &locked).contains(&u1));

			let tip_107 = BlockId { height: 101 + ANTI_REORG_DELAY, hash: block_hash(107) };
			let cp_107 = locked.latest_checkpoint().insert(tip_107);
			locked
				.apply_update(bdk_wallet::Update { chain: Some(cp_107), ..Default::default() })
				.unwrap();
			let class_caught_up = classify_bump_txs(&locked, &claims_ahead, &HashMap::new());
			assert!(class_caught_up.confirmed_ahead_of_bdk_inputs.is_empty());
			assert!(class_caught_up.confirmed_anchor_child_inputs.is_empty());
			let elig_caught_up = eligible_bump_utxos(
				&locked,
				&claims_ahead,
				&class_caught_up,
				&BumpEligibilityQuery {
					locked_excluded: &HashSet::new(),
					closing_unpromoted_round_txids: &HashSet::new(),
					event_used_coins: &HashSet::new(),
					allowed_own_outpoints: &HashSet::new(),
					preimage_channel_id: None,
					rep_wallet_inputs: &HashSet::new(),
				},
			);
			assert!(elig_caught_up.tier1.iter().any(|u| u.outpoint == u1));
		}

		#[test]
		fn superseded_canonical_bump_stays_eligible_for_own_and_preemptable_claims() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(
				&wallet,
				&[(0, 0xa1, 50_000), (1, 0xa2, 50_000), (2, 0xa3, 50_000)],
				100,
			);
			let (u1, u2, u3) = (coins[0], coins[1], coins[2]);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0xb1; 32]), 0);
			let timeout_op = OutPoint::new(Txid::from_byte_array([0xb2; 32]), 1);
			let preimage_op = OutPoint::new(Txid::from_byte_array([0xb3; 32]), 2);

			// B1 is canonical unconfirmed; B2 is evicted with higher fee, so B1 is superseded.
			let b1 = bump_tx(&[u1], &[anchor_op], 49_000, foreign_script(1), 0);
			let b2 = bump_tx(&[u1], &[anchor_op], 47_000, foreign_script(1), 0);
			// T1 (timeout) canonical on u2 & u3, preempted by P1 (preimage) on u2 (u3 only has T1).
			let t1 = bump_tx(&[u2, u3], &[timeout_op], 109_000, foreign_script(2), 0);
			let p1 = bump_tx(&[u2], &[preimage_op], 57_000, foreign_script(3), 0);
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([(b1.clone(), 100), (t1.clone(), 100)]);
				let _ = locked.take_staged();
			}
			insert_evicted_tx(&wallet, b2.clone(), 90);
			insert_evicted_tx(&wallet, p1.clone(), 90);
			let claims: HashMap<_, _> = [
				open_anchor_claim(anchor_op, 1, 0, None),
				open_htlc_claim(timeout_op, 1, false, 10_000, None),
				open_htlc_claim(preimage_op, 1, true, 10_000, None),
			]
			.into_iter()
			.collect();
			let locked = wallet.inner.lock().unwrap();
			let class = classify_bump_txs(&locked, &claims, &HashMap::new());
			let sup_ids: HashSet<Txid> =
				class.superseded_live_bump_txs.iter().map(|s| s.txid).collect();
			assert_eq!(sup_ids, HashSet::from([b1.compute_txid(), t1.compute_txid()]));

			// Reserved inputs include canonical superseded bumps too.
			let reserved = wallet.reserved_bump_inputs(&claims, &locked);
			assert!(reserved.contains(&u1));
			assert!(reserved.contains(&u2));
			assert!(reserved.contains(&u3));

			let empty = HashSet::new();
			let empty_txids = HashSet::new();
			// Own anchor query gets u1 in tier1 & mandatory_inputs (B1 does not deadlock B3).
			let own_anchor = HashSet::from([anchor_op]);
			let rep_u1 = HashSet::from([u1]);
			let elig_anchor = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &empty,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &empty,
					allowed_own_outpoints: &own_anchor,
					preimage_channel_id: None,
					rep_wallet_inputs: &rep_u1,
				},
			);
			assert_eq!(elig_anchor.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u1]);
			assert_eq!(elig_anchor.mandatory_inputs, HashSet::from([u1]));

			// Same-channel preimage query sees u2 in tier1 (active own P1) and u3 in tier2
			// (canonical superseded preemptable timeout T1 only).
			let own_pre = HashSet::from([preimage_op]);
			let rep_u2 = HashSet::from([u2]);
			let elig_pre = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &empty,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &empty,
					allowed_own_outpoints: &own_pre,
					preimage_channel_id: Some(ChannelId([1; 32])),
					rep_wallet_inputs: &rep_u2,
				},
			);
			assert_eq!(elig_pre.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u2]);
			assert_eq!(elig_pre.mandatory_inputs, HashSet::from([u2]));
			assert_eq!(elig_pre.tier2.iter().map(|u| u.outpoint).collect::<Vec<_>>(), vec![u3]);

			// Foreign query (timeout/other channel) excludes u1, u2, and u3.
			let elig_foreign = eligible_bump_utxos(
				&locked,
				&claims,
				&class,
				&BumpEligibilityQuery {
					locked_excluded: &empty,
					closing_unpromoted_round_txids: &empty_txids,
					event_used_coins: &empty,
					allowed_own_outpoints: &empty,
					preimage_channel_id: Some(ChannelId([2; 32])),
					rep_wallet_inputs: &empty,
				},
			);
			assert!(elig_foreign.tier1.is_empty() && elig_foreign.tier2.is_empty());
		}

		#[test]
		fn unpromoted_closing_round_coin_is_eligible_while_promoted_or_other_is_rejected() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(
				&wallet,
				&[(0, 0xc1, 50_000), (1, 0xc2, 50_000), (2, 0xc3, 50_000)],
				100,
			);
			let (u_unpromoted, u_promoted, u_other) = (coins[0], coins[1], coins[2]);
			let prev_f = OutPoint::new(Txid::from_byte_array([0xf1; 32]), 0);
			let other_f = OutPoint::new(Txid::from_byte_array([0xf2; 32]), 0);

			let r_unpromoted = bump_tx(&[u_unpromoted], &[prev_f], 49_000, foreign_script(1), 0);
			let r_promoted = bump_tx(&[u_promoted], &[prev_f], 49_000, foreign_script(2), 0);
			let r_other = bump_tx(&[u_other], &[other_f], 49_000, foreign_script(3), 0);
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([
					(r_unpromoted.clone(), 100),
					(r_promoted.clone(), 100),
					(r_other.clone(), 100),
				]);
				let _ = locked.take_staged();
			}

			let owners = InputOwners::default()
				.sign(SignedRound {
					channel_id: ChannelId([1; 32]),
					txid: r_unpromoted.compute_txid(),
					inputs: vec![u_unpromoted],
					prev_funding: prev_f,
				})
				.unwrap()
				.sign(SignedRound {
					channel_id: ChannelId([1; 32]),
					txid: r_promoted.compute_txid(),
					inputs: vec![u_promoted],
					prev_funding: prev_f,
				})
				.unwrap()
				.promote(ChannelId([1; 32]), r_promoted.compute_txid())
				.sign(SignedRound {
					channel_id: ChannelId([2; 32]),
					txid: r_other.compute_txid(),
					inputs: vec![u_other],
					prev_funding: other_f,
				})
				.unwrap();
			let closing_rounds = owners.unpromoted_round_txids_for_funding(prev_f);
			assert_eq!(closing_rounds, HashSet::from([r_unpromoted.compute_txid()]));
			let locked_excluded = owners.signed_or_unattributed_locked_outpoints(Some(prev_f));

			let locked = wallet.inner.lock().unwrap();
			let empty = HashSet::new();
			let elig = eligible_bump_utxos(
				&locked,
				&HashMap::new(),
				&BumpTxClassification::default(),
				&BumpEligibilityQuery {
					locked_excluded: &locked_excluded,
					closing_unpromoted_round_txids: &closing_rounds,
					event_used_coins: &empty,
					allowed_own_outpoints: &empty,
					preimage_channel_id: None,
					rep_wallet_inputs: &empty,
				},
			);
			assert_eq!(
				elig.tier1.iter().map(|u| u.outpoint).collect::<Vec<_>>(),
				vec![u_unpromoted]
			);
		}

		#[test]
		fn holder_htlc_confirmed_ahead_of_bdk_stays_reserved_past_spend_height() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let u1 = set_confirmed_coin(&wallet, 0, 0xd1, 50_000, 100);
			let htlc_op = OutPoint::new(Txid::from_byte_array([0xd2; 32]), 0);
			let h_tx = bump_tx(&[u1], &[htlc_op], 55_000, foreign_script(1), 0);
			let h_txid = h_tx.compute_txid();
			insert_evicted_tx(&wallet, h_tx.clone(), 100);
			let claims: HashMap<_, _> = [open_htlc_claim(
				htlc_op,
				1,
				true,
				10_000,
				Some(ConfirmedSpend { txid: h_txid, height: 101 }),
			)]
			.into_iter()
			.collect();

			// Advance BDK tip well past spend.height + ANTI_REORG_DELAY without confirming h_tx.
			set_confirmed_coin(&wallet, 0, 0xd1, 50_000, 120);
			let locked = wallet.inner.lock().unwrap();
			let class_unconf = classify_bump_txs(&locked, &claims, &HashMap::new());
			assert_eq!(class_unconf.confirmed_ahead_of_bdk_inputs, HashSet::from([u1]));
			assert!(class_unconf.active_live_bump_txs.is_empty());
			drop(locked);

			// Once BDK actually confirms h_tx, the confirmed-ahead reservation clears.
			let mut locked = wallet.inner.lock().unwrap();
			let anchor = ConfirmationBlockTime {
				block_id: BlockId { height: 120, hash: block_hash(120) },
				confirmation_time: 120,
			};
			let mut tx_update = TxUpdate::default();
			tx_update.txs.push(Arc::new(h_tx));
			tx_update.anchors.insert((anchor, h_txid));
			locked.apply_update(bdk_wallet::Update { tx_update, ..Default::default() }).unwrap();
			let class_conf = classify_bump_txs(&locked, &claims, &HashMap::new());
			assert!(class_conf.confirmed_ahead_of_bdk_inputs.is_empty());
		}

		#[test]
		fn atomic_multi_action_guards_release_independently() {
			let node = test_node();
			let wallet = Arc::clone(&node.wallet);
			let coins = set_confirmed_coins(&wallet, &[(0, 0xf1, 50_000), (1, 0xf2, 50_000)], 100);
			let (u1, u2) = (coins[0], coins[1]);
			let guard1 = wallet.reserve_in_flight_bump_inputs(vec![u1]);
			let guard2 = wallet.reserve_in_flight_bump_inputs(vec![u2]);
			{
				let locked = wallet.inner.lock().unwrap();
				let reserved = wallet.reserved_bump_inputs(&HashMap::new(), &locked);
				assert!(reserved.contains(&u1));
				assert!(reserved.contains(&u2));
			}
			drop(guard1);
			{
				let locked = wallet.inner.lock().unwrap();
				let reserved = wallet.reserved_bump_inputs(&HashMap::new(), &locked);
				assert!(!reserved.contains(&u1));
				assert!(reserved.contains(&u2));
			}
			drop(guard2);
			let locked = wallet.inner.lock().unwrap();
			let reserved = wallet.reserved_bump_inputs(&HashMap::new(), &locked);
			assert!(reserved.is_empty());
		}

		#[cfg(cycle_tests)]
		#[test]
		fn bump_handler_wrappers_introduce_no_reference_cycle() {
			let runtime = tokio::runtime::Builder::new_multi_thread()
				.worker_threads(1)
				.enable_all()
				.build()
				.unwrap();
			let mut config = Config::default();
			config.network = Network::Regtest;
			config.emit_onchain_wallet_synced_events = true;
			config.storage_dir_path = random_storage_path().to_str().unwrap().to_owned();
			let mut builder = NodeBuilder::from_config(config);
			builder.set_runtime(runtime.handle().clone()).unwrap();
			let node = builder
				.build_with_store(NodeEntropy::from_seed_bytes([42; 64]), InMemoryStore::new())
				.unwrap();
			let weak_wallet = Arc::downgrade(&node.wallet);
			let executor = Arc::new(CloseBumpExecutor::new(
				Arc::clone(&node.wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			));
			drop(executor);
			drop(node);
			drop(runtime);
			assert_eq!(weak_wallet.strong_count(), 0);
		}

		#[test]
		fn real_p2wpkh_utxo_satisfaction_weight_matches_planner() {
			let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([3; 20]));
			let prevtx = Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([4; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![TxOut { value: Amount::from_sat(10_000), script_pubkey: spk }],
			};
			let confirmed = ConfirmedUtxo::new_p2wpkh(prevtx, 0).unwrap();
			assert_eq!(
				confirmed.into_utxo().satisfaction_weight,
				planner::P2WPKH_SATISFACTION_WEIGHT
			);
		}

		#[test]
		fn close_bump_status_excludes_bump_outputs_respects_fail_stop_and_keeps_cache() {
			let node = test_node();
			let wallet = test_node_without_liveness();
			let ch = ChannelId([0x44; 32]);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0x41; 32]), 0);
			let dead_htlc_op = OutPoint::new(Txid::from_byte_array([0x42; 32]), 0);
			let live_htlc_op = OutPoint::new(Txid::from_byte_array([0x43; 32]), 0);

			let mut claims = HashMap::new();
			claims.insert(anchor_op, open_anchor_claim(anchor_op, 0x44, 0, None).1);
			claims.insert(
				dead_htlc_op,
				open_htlc_claim(
					dead_htlc_op,
					0x44,
					true,
					50_000,
					Some(ConfirmedSpend { txid: Txid::from_byte_array([0x99; 32]), height: 100 }),
				)
				.1,
			);
			claims.insert(live_htlc_op, open_htlc_claim(live_htlc_op, 0x44, true, 50_000, None).1);
			wallet.set_channel_liveness(MapLiveness::new(claims));

			let deposit_tx = Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x51; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![TxOut {
					value: Amount::from_sat(1_000),
					script_pubkey: external_addr(&wallet, 0).script_pubkey(),
				}],
			};
			let dead_bump_tx =
				bump_tx(&[], &[dead_htlc_op], 2_000, external_addr(&wallet, 1).script_pubkey(), 0);
			let live_bump_tx =
				bump_tx(&[], &[live_htlc_op], 3_000, external_addr(&wallet, 2).script_pubkey(), 0);
			let locked_deposit_tx = Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x52; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![TxOut {
					value: Amount::from_sat(4_000),
					script_pubkey: external_addr(&wallet, 3).script_pubkey(),
				}],
			};
			let locked_op = OutPoint::new(locked_deposit_tx.compute_txid(), 0);
			{
				let mut locked = wallet.inner.lock().unwrap();
				locked.apply_unconfirmed_txs([
					(deposit_tx, 100),
					(dead_bump_tx, 101),
					(live_bump_tx, 102),
					(locked_deposit_tx, 103),
				]);
				let _ = locked.take_staged();
			}
			node.runtime.block_on(wallet.lock_outpoints(vec![locked_op])).unwrap();

			let executor = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);

			let stale_anchor = OutPoint::new(Txid::from_byte_array([0xde; 32]), 0);
			{
				let mut cache = executor.last_inputs.lock().unwrap();
				cache.channel_closes.insert(
					stale_anchor,
					(
						ch,
						None,
						PlannerChannelCloseInput {
							channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
							anchor_outpoint: stale_anchor,
							anchor_value_sat: 0,
							commitment_weight_wu: 724,
							commitment_fee_sat: 0,
							has_any_pending_htlcs: false,
							claimed_inbound_htlc_count: 0,
							claimed_inbound_htlc_sat_sum: 0,
						},
					),
				);
				let dummy_htlc = PlannerHtlcResolutionInput {
					channel_id: ch,
					channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
					candidates: Vec::new(),
					commitment_htlc_count: 1,
				};
				cache.htlc_resolutions.insert([1u8; 32], (ch, None, dummy_htlc.clone()));
				cache.htlc_resolutions.insert([2u8; 32], (ch, None, dummy_htlc));
			}

			let need = executor
				.close_bump_status(&node.chain_monitor, 100, &[])
				.expect("uncovered zero-fee anchor needs coins");
			assert!(need.min_sat >= 546);
			assert!(need.recommended_sat >= need.min_sat);
			assert_eq!(need.unconfirmed_coins_sat, 1_000);

			{
				let cache = executor.last_inputs.lock().unwrap();
				assert!(cache.channel_closes.contains_key(&stale_anchor));
				assert_eq!(cache.htlc_resolutions.len(), 2);
				assert!(cache.htlc_resolutions.contains_key(&[1u8; 32]));
				assert!(cache.htlc_resolutions.contains_key(&[2u8; 32]));
			}

			let err = lightning::io::Error::new(lightning::io::ErrorKind::Other, "injected");
			let _ = wallet
				.input_owners
				.fail_stop()
				.arm(FailStopOperation::PaymentSentWrite, PaymentId([7; 32]))
				.observe::<()>(Err(err));
			assert_eq!(executor.close_bump_status(&node.chain_monitor, 100, &[]), None);

			let err = lightning::io::Error::new(lightning::io::ErrorKind::Other, "injected");
			let _ = node
				.fail_stop
				.arm(FailStopOperation::PaymentSentWrite, PaymentId([8; 32]))
				.observe::<()>(Err(err));
			assert_eq!(node.close_bump_status(), None);
		}

		#[test]
		fn handle_event_populates_and_prunes_close_bump_input_cache() {
			use bitcoin::secp256k1::Secp256k1;
			use lightning::events::bump_transaction::AnchorDescriptor;
			use lightning::ln::chan_utils::{
				shared_anchor_script_pubkey, ChannelPublicKeys, ChannelTransactionParameters,
				CounterpartyChannelTransactionParameters,
			};
			use lightning::sign::{ChannelDerivationParameters, ChannelSigner, SignerProvider};

			let node = test_node();
			let wallet = test_node_without_liveness();
			let secp = Secp256k1::new();
			let keys_id = node.keys_manager.generate_channel_keys_id(false, 0);
			let signer = node.keys_manager.derive_channel_signer(keys_id);
			let make_params = |funding_byte: u8| ChannelTransactionParameters {
				holder_pubkeys: signer.pubkeys(&secp).clone(),
				holder_selected_contest_delay: 144,
				is_outbound_from_holder: true,
				counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
					pubkeys: ChannelPublicKeys {
						funding_pubkey: test_pubkey(10),
						revocation_basepoint: test_pubkey(11).into(),
						payment_point: test_pubkey(12),
						delayed_payment_basepoint: test_pubkey(13).into(),
						htlc_basepoint: test_pubkey(14).into(),
					},
					selected_contest_delay: 144,
				}),
				funding_outpoint: Some(lightning::chain::transaction::OutPoint {
					txid: Txid::from_byte_array([funding_byte; 32]),
					index: 0,
				}),
				splice_parent_funding_txid: None,
				channel_type_features: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				channel_value_satoshis: 500_000,
			};
			let commit_tx_1 = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x63; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(300_000), script_pubkey: foreign_script(1) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let anchor_1 = OutPoint::new(commit_tx_1.compute_txid(), 1);
			let commit_tx_2 = Transaction {
				version: bitcoin::transaction::Version::non_standard(3),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([0x64; 32]), 0),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
					witness: Witness::new(),
				}],
				output: vec![
					TxOut { value: Amount::from_sat(250_000), script_pubkey: foreign_script(2) },
					TxOut { value: Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
				],
			};
			let anchor_2 = OutPoint::new(commit_tx_2.compute_txid(), 1);

			let liveness =
				MapLiveness::new(HashMap::from([open_anchor_claim(anchor_1, 0x5a, 0, None)]));
			wallet.set_channel_liveness(liveness.clone());
			let executor = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);

			let event_1 = BumpTransactionEvent::ChannelClose {
				channel_id: ChannelId([0x5a; 32]),
				counterparty_node_id: test_pubkey(1),
				claim_id: ClaimId([0x71; 32]),
				package_target_feerate_sat_per_1000_weight: 500,
				commitment_tx: commit_tx_1,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: make_params(0x63),
					},
					outpoint: anchor_1,
					value: Amount::ZERO,
				},
				pending_htlcs: Vec::new(),
			};
			node.runtime.block_on(executor.handle_event(&event_1, &node.chain_monitor, 100));
			{
				let cache = executor.last_inputs.lock().unwrap();
				assert!(cache.channel_closes.contains_key(&anchor_1));
				assert_eq!(cache.channel_closes.len(), 1);
			}

			*liveness.claims.lock().unwrap() =
				Some(HashMap::from([open_anchor_claim(anchor_2, 0x5b, 0, None)]));
			let event_2 = BumpTransactionEvent::ChannelClose {
				channel_id: ChannelId([0x5b; 32]),
				counterparty_node_id: test_pubkey(2),
				claim_id: ClaimId([0x72; 32]),
				package_target_feerate_sat_per_1000_weight: 500,
				commitment_tx: commit_tx_2,
				commitment_tx_fee_satoshis: 0,
				anchor_descriptor: AnchorDescriptor {
					channel_derivation_parameters: ChannelDerivationParameters {
						value_satoshis: 500_000,
						keys_id,
						transaction_parameters: make_params(0x64),
					},
					outpoint: anchor_2,
					value: Amount::ZERO,
				},
				pending_htlcs: Vec::new(),
			};
			node.runtime.block_on(executor.handle_event(&event_2, &node.chain_monitor, 101));
			{
				let cache = executor.last_inputs.lock().unwrap();
				assert!(!cache.channel_closes.contains_key(&anchor_1));
				assert!(cache.channel_closes.contains_key(&anchor_2));
				assert_eq!(cache.channel_closes.len(), 1);
			}

			use bitcoin::secp256k1::ecdsa::Signature;
			use lightning::ln::chan_utils::HTLCOutputInCommitment;
			use lightning::sign::HTLCDescriptor;
			use lightning_types::payment::{PaymentHash, PaymentPreimage};

			let htlc_txid = Txid::from_byte_array([0x65; 32]);
			let htlc_op_1 = OutPoint::new(htlc_txid, 0);
			let htlc_op_2 = OutPoint::new(htlc_txid, 1);
			let claim_a = ClaimId([0x81; 32]);
			let claim_b = ClaimId([0x82; 32]);
			let make_htlc_claim = |op: OutPoint, cid: ClaimId| {
				(
					op,
					(
						ChannelId([0x5a; 32]),
						OpenBumpClaim {
							claim_id: Some(cid),
							outpoint: op,
							kind: OpenBumpClaimKind::HolderHtlc {
								has_preimage: true,
								cltv_expiry: 200,
								amount_sat: 50_000,
							},
							confirmed_spend: None,
						},
					),
				)
			};
			let make_htlc_desc = |vout: u32, hash_byte: u8| HTLCDescriptor {
				channel_derivation_parameters: ChannelDerivationParameters {
					value_satoshis: 500_000,
					keys_id,
					transaction_parameters: make_params(0x63),
				},
				commitment_txid: htlc_txid,
				per_commitment_number: 1,
				per_commitment_point: test_pubkey(15),
				feerate_per_kw: 0,
				htlc: HTLCOutputInCommitment {
					offered: false,
					amount_msat: 50_000_000,
					cltv_expiry: 200,
					payment_hash: PaymentHash([hash_byte; 32]),
					transaction_output_index: Some(vout),
				},
				preimage: Some(PaymentPreimage([hash_byte; 32])),
				counterparty_sig: Signature::from_compact(&[1u8; 64]).unwrap(),
			};

			*liveness.claims.lock().unwrap() = Some(HashMap::from([
				make_htlc_claim(htlc_op_1, claim_a),
				make_htlc_claim(htlc_op_2, claim_b),
			]));
			let htlc_event_a = BumpTransactionEvent::HTLCResolution {
				channel_id: ChannelId([0x5a; 32]),
				counterparty_node_id: test_pubkey(1),
				claim_id: claim_a,
				target_feerate_sat_per_1000_weight: 500,
				htlc_descriptors: vec![make_htlc_desc(0, 1)],
				tx_lock_time: LockTime::ZERO,
			};
			let htlc_event_b = BumpTransactionEvent::HTLCResolution {
				channel_id: ChannelId([0x5a; 32]),
				counterparty_node_id: test_pubkey(1),
				claim_id: claim_b,
				target_feerate_sat_per_1000_weight: 500,
				htlc_descriptors: vec![make_htlc_desc(1, 2)],
				tx_lock_time: LockTime::ZERO,
			};
			node.runtime.block_on(executor.handle_event(&htlc_event_a, &node.chain_monitor, 102));
			node.runtime.block_on(executor.handle_event(&htlc_event_b, &node.chain_monitor, 102));
			{
				let cache = executor.last_inputs.lock().unwrap();
				assert!(cache.channel_closes.is_empty());
				assert_eq!(cache.htlc_resolutions.len(), 2);
				assert!(cache.htlc_resolutions.contains_key(&claim_a.0));
				assert!(cache.htlc_resolutions.contains_key(&claim_b.0));
			}

			*liveness.claims.lock().unwrap() = Some(HashMap::from([make_htlc_claim(
				htlc_op_2, claim_b,
			)]));
			node.runtime.block_on(executor.handle_event(&htlc_event_b, &node.chain_monitor, 103));
			{
				let cache = executor.last_inputs.lock().unwrap();
				assert!(!cache.htlc_resolutions.contains_key(&claim_a.0));
				assert!(cache.htlc_resolutions.contains_key(&claim_b.0));
				assert_eq!(cache.htlc_resolutions.len(), 1);
			}
		}

		#[test]
		fn close_bump_status_skips_trusted_peer_anchors_respects_keyed_channels_and_merges_repackaged_htlcs() {
			let node = test_node();
			let wallet = test_node_without_liveness();
			let executor = CloseBumpExecutor::new(
				Arc::clone(&wallet),
				Arc::clone(&node.tx_broadcaster),
				Arc::clone(&node.keys_manager),
				Arc::clone(&node.logger),
				CloseBumpConfig::default(),
			);

			let ch = ChannelId([0x6a; 32]);
			let peer = test_pubkey(7);
			let anchor_op = OutPoint::new(Txid::from_byte_array([0x6b; 32]), 0);
			let channel_ids = BTreeSet::from([ch]);
			let zero_fee_meta = HashMap::from([(
				ch,
				MonitorCloseMeta {
					tip: 100,
					funding_txo: None,
					channel_type: Some(ChannelTypeFeatures::anchors_zero_fee_commitments()),
					counterparty: Some(peer),
				},
			)]);
			let anchor_claims = HashMap::from([open_anchor_claim(anchor_op, 0x6a, 0, None)]);

			assert!(executor
				.close_bump_status_with_meta(
					&anchor_claims,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&zero_fee_meta,
					100,
					&[],
				)
				.is_some());
			assert_eq!(
				executor.close_bump_status_with_meta(
					&anchor_claims,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&zero_fee_meta,
					100,
					&[peer],
				),
				None
			);

			let htlc_op_1 = OutPoint::new(Txid::from_byte_array([0x6c; 32]), 0);
			let htlc_op_2 = OutPoint::new(Txid::from_byte_array([0x6c; 32]), 1);
			let claim_y = ClaimId([0x8a; 32]);
			let mut anchor_and_htlc = anchor_claims.clone();
			anchor_and_htlc.insert(
				htlc_op_1,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(claim_y),
						outpoint: htlc_op_1,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: true,
							cltv_expiry: 200,
							amount_sat: 50_000,
						},
						confirmed_spend: None,
					},
				),
			);
			assert!(executor
				.close_bump_status_with_meta(
					&anchor_and_htlc,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&zero_fee_meta,
					100,
					&[peer],
				)
				.is_some());

			let keyed_meta = HashMap::from([(
				ch,
				MonitorCloseMeta {
					tip: 100,
					funding_txo: None,
					channel_type: Some(
						ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
					),
					counterparty: Some(peer),
				},
			)]);
			assert_eq!(
				executor.close_bump_status_with_meta(
					&anchor_claims,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&keyed_meta,
					100,
					&[],
				),
				None
			);

			let one_htlc_claims = HashMap::from([(
				htlc_op_1,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(claim_y),
						outpoint: htlc_op_1,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: true,
							cltv_expiry: 200,
							amount_sat: 50_000,
						},
						confirmed_spend: None,
					},
				),
			)]);
			let mut two_htlc_claims = one_htlc_claims.clone();
			two_htlc_claims.insert(
				htlc_op_2,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(claim_y),
						outpoint: htlc_op_2,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: true,
							cltv_expiry: 200,
							amount_sat: 50_000,
						},
						confirmed_spend: None,
					},
				),
			);
			let zf = ChannelTypeFeatures::anchors_zero_fee_commitments();
			let pair_w = aggregated_htlc_success_input_output_pair_weight(&zf);
			let mut partial_cache = CloseBumpInputCache::default();
			partial_cache.htlc_resolutions.insert(
				claim_y.0,
				(
					ch,
					None,
					PlannerHtlcResolutionInput {
						channel_id: ch,
						channel_type: zf.clone(),
						candidates: vec![PlannerHtlcCandidate {
							index: 0,
							outpoint: htlc_op_2,
							amount_msat: 50_000_000,
							cltv_expiry: 200,
							has_preimage: true,
							input_value_sat: 50_000,
							output_value_sat: 50_000,
							output_weight_wu: P2WSH_TXOUT_WEIGHT,
							satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT
								+ HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
							pair_weight_wu: pair_w,
						}],
						commitment_htlc_count: 1,
					},
				),
			);
			let merged_need = executor
				.close_bump_status_with_meta(
					&two_htlc_claims,
					&partial_cache,
					&channel_ids,
					&zero_fee_meta,
					100,
					&[],
				)
				.unwrap();
			let full_fallback_need = executor
				.close_bump_status_with_meta(
					&two_htlc_claims,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&zero_fee_meta,
					100,
					&[],
				)
				.unwrap();
			let one_only_need = executor
				.close_bump_status_with_meta(
					&one_htlc_claims,
					&CloseBumpInputCache::default(),
					&channel_ids,
					&zero_fee_meta,
					100,
					&[],
				)
				.unwrap();
			assert_eq!(merged_need.recommended_sat, full_fallback_need.recommended_sat);
			assert!(merged_need.recommended_sat > one_only_need.recommended_sat);

			let mut stale_claim_cache = CloseBumpInputCache::default();
			stale_claim_cache.htlc_resolutions.insert(
				[0x8b; 32],
				(
					ch,
					None,
					PlannerHtlcResolutionInput {
						channel_id: ch,
						channel_type: zf,
						candidates: vec![PlannerHtlcCandidate {
							index: 0,
							outpoint: htlc_op_1,
							amount_msat: 50_000_000,
							cltv_expiry: 200,
							has_preimage: true,
							input_value_sat: 50_000,
							output_value_sat: 50_000,
							output_weight_wu: P2WSH_TXOUT_WEIGHT,
							satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT
								+ HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
							pair_weight_wu: pair_w,
						}],
						commitment_htlc_count: 1,
					},
				),
			);
			let changed_claim_need = executor
				.close_bump_status_with_meta(
					&one_htlc_claims,
					&stale_claim_cache,
					&channel_ids,
					&zero_fee_meta,
					100,
					&[],
				)
				.unwrap();
			assert_eq!(changed_claim_need.recommended_sat, one_only_need.recommended_sat);
		}

		#[test]
		fn chain_tip_changed_skips_rebroadcast_when_classification_read_fails_transiently() {
			use std::future::Future;
			use std::sync::atomic::{AtomicBool, Ordering};

			#[derive(Clone)]
			struct FailOnceNamespaceReadStore {
				inner: Arc<InMemoryStore>,
				fail_primary: &'static str,
				armed: Arc<AtomicBool>,
			}

			impl lightning::util::persist::KVStore for FailOnceNamespaceReadStore {
				fn read(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
				) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
					let fail = primary_namespace == self.fail_primary
						&& self.armed.swap(false, Ordering::AcqRel);
					let fut = self.inner.read(primary_namespace, secondary_namespace, key);
					async move {
						if fail {
							return Err(lightning::io::Error::new(
								lightning::io::ErrorKind::Other,
								"injected transient read error",
							));
						}
						fut.await
					}
				}

				fn write(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
					buf: Vec<u8>,
				) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
					self.inner.write(primary_namespace, secondary_namespace, key, buf)
				}

				fn remove(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
					lazy: bool,
				) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
					self.inner.remove(primary_namespace, secondary_namespace, key, lazy)
				}

				fn list(
					&self, primary_namespace: &str, secondary_namespace: &str,
				) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
					self.inner.list(primary_namespace, secondary_namespace)
				}
			}

			impl lightning::util::persist::PaginatedKVStore for FailOnceNamespaceReadStore {
				fn list_paginated(
					&self, primary_namespace: &str, secondary_namespace: &str,
					page_token: Option<lightning::util::persist::PageToken>,
				) -> impl Future<
					Output = Result<
						lightning::util::persist::PaginatedListResponse,
						lightning::io::Error,
					>,
				> + 'static
				       + Send {
					self.inner.list_paginated(primary_namespace, secondary_namespace, page_token)
				}
			}

			for fail_primary in [
				crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				crate::io::CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE,
			] {
				let armed = Arc::new(AtomicBool::new(false));
				let store = FailOnceNamespaceReadStore {
					inner: Arc::new(InMemoryStore::new()),
					fail_primary,
					armed: Arc::clone(&armed),
				};
				let node = test_node_with_store(store.clone());
				let wallet = Arc::clone(&node.wallet);
				let coin = set_confirmed_coin(&wallet, 0, 0xf1, 90_000, 100);
				let send_coin = set_confirmed_coin(&wallet, 1, 0xf4, 90_000, 100);
				let cp = test_pubkey(2);
				let ch = ChannelId([6; 32]);
				let anchor_tx = bump_tx(
					&[coin],
					&[OutPoint::new(Txid::from_byte_array([0xf2; 32]), 0)],
					88_000,
					foreign_script(1),
					0,
				);
				let ordinary_tx = bump_tx(&[send_coin], &[], 88_000, foreign_script(2), 0);
				let anc_id = anchor_tx.compute_txid();
				let ord_id = ordinary_tx.compute_txid();
				let pid = PaymentId(anc_id.to_byte_array());
				let ord_pid = PaymentId(ord_id.to_byte_array());
				let entry = crate::wallet::payment_tracker::TrackedOnchainPayment::new(
					pid,
					anc_id,
					Vec::new(),
				);
				let ord_entry = crate::wallet::payment_tracker::TrackedOnchainPayment::new(
					ord_pid,
					ord_id,
					Vec::new(),
				);

				node.runtime.block_on(async {
					wallet
						.record_channel_tx_facts(ChannelTxFacts::new(anc_id).with_self_role(
							TransactionType::AnchorBump {
								counterparty_node_id: cp,
								channel_id: ch,
							},
						))
						.await
						.unwrap();
					let stores = wallet.payment_stores.lock().await;
					for (id, txid, tracked) in [(pid, anc_id, entry.clone()), (ord_pid, ord_id, ord_entry.clone())] {
						let details = crate::payment::PaymentDetails {
							id,
							kind: PaymentKind::Onchain {
								txid,
								status: ConfirmationStatus::Unconfirmed,
								tx_type: None,
							},
							amount_msat: Some(10_000),
							fee_paid_msat: None,
							direction: PaymentDirection::Outbound,
							status: PaymentStatus::Pending,
							latest_update_timestamp: 1,
						};
						stores.insert_or_update_payment(details).await.unwrap();
						stores.mutate_tracked_payment(&id, |_| Some(tracked)).await.unwrap();
					}
				});
				drop(wallet);
				drop(node);

				// Build a wallet over the same store with empty LRU caches for PaymentStore and
				// ChannelTxFactsStore so ChainTipChanged must read from KVStore and hit fail-once.
				let dyn_store: Arc<crate::types::DynStore> =
					Arc::new(crate::types::DynStoreWrapper(store));
				let logger = Arc::new(Logger::new_log_facade());
				let mut config = Config::default();
				config.network = Network::Regtest;
				let config = Arc::new(config);
				let runtime = Arc::new(crate::runtime::Runtime::new(Arc::clone(&logger)).unwrap());
				let mut persister =
					KVStoreWalletPersister::new(Arc::clone(&dyn_store), Arc::clone(&logger));
				let secp = Secp256k1::new();
				let ext = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
				let int = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
				let (descriptor, keymap) =
					bdk_wallet::descriptor::IntoWalletDescriptor::into_wallet_descriptor(
						ext,
						&secp,
						Network::Regtest.into(),
					)
					.unwrap();
				let (change_descriptor, change_keymap) =
					bdk_wallet::descriptor::IntoWalletDescriptor::into_wallet_descriptor(
						int,
						&secp,
						Network::Regtest.into(),
					)
					.unwrap();
				let signers = [
					bdk_wallet::signer::SignersContainer::build(keymap, &descriptor, &secp),
					bdk_wallet::signer::SignersContainer::build(
						change_keymap,
						&change_descriptor,
						&secp,
					),
				];
				let bdk_wallet = runtime
					.block_on(
						bdk_wallet::Wallet::load()
							.check_network(Network::Regtest)
							.load_wallet_async(&mut persister),
					)
					.unwrap()
					.expect("existing wallet");
				let fee_estimator = Arc::new(crate::fee_estimator::OnchainFeeEstimator::new());
				let broadcaster = Arc::new(Broadcaster::new(Arc::clone(&logger)));
				let metrics = Arc::new(PersistedNodeMetrics::new(NodeMetrics::default()));
				let (chain_source, _) = crate::chain::ChainSource::new_esplora(
					"http://localhost:1".to_string(),
					HashMap::new(),
					crate::config::EsploraSyncConfig::default(),
					Arc::clone(&fee_estimator),
					Arc::clone(&broadcaster),
					Arc::clone(&dyn_store),
					Arc::clone(&config),
					Arc::clone(&logger),
					metrics,
				)
				.unwrap();
				let payment_store = Arc::new(crate::types::PaymentStore::new(
					Vec::new(),
					crate::data_store::KeepLeastRecentlyUsed::new(
						crate::config::PAYMENT_CACHE_CAPACITY,
					),
					crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
					crate::io::PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
					Arc::clone(&dyn_store),
					Arc::clone(&logger),
				));
				let payment_tracker = Arc::new(OnchainPaymentTracker::new(
					vec![entry, ord_entry],
					crate::data_store::KeepAllEntries,
					crate::io::ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
					crate::io::ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
					Arc::clone(&dyn_store),
					Arc::clone(&logger),
				));
				let facts_store = Arc::new(crate::types::ChannelTxFactsStore::new(
					Vec::new(),
					crate::data_store::KeepLeastRecentlyUsed::new(
						crate::config::CHANNEL_TX_FACTS_CACHE_CAPACITY,
					),
					crate::io::CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
					crate::io::CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
					Arc::clone(&dyn_store),
					Arc::clone(&logger),
				));
				let owners_store = crate::wallet::input_owners::InputOwnersStore::new(dyn_store);
				let owners = runtime.block_on(owners_store.read(Vec::new())).unwrap();
				let fail_stop = FailStopCell::new(None).0;
				let wallet = Arc::new(Wallet::new(
					bdk_wallet,
					signers,
					persister,
					Vec::new(),
					broadcaster,
					fee_estimator,
					Arc::new(chain_source),
					payment_store,
					Arc::clone(&runtime),
					config,
					logger,
					payment_tracker,
					facts_store,
					HashSet::new(),
					crate::wallet::owned_locks::OwnersState::new(owners_store, owners, fail_stop),
					crate::wallet::self_split::SelfSplitState::default(),
				));
				let _ = set_confirmed_coin(&wallet, 0, 0xf1, 90_000, 100);
				let _ = set_confirmed_coin(&wallet, 1, 0xf4, 90_000, 100);
				{
					let mut locked = wallet.inner.lock().unwrap();
					locked.apply_unconfirmed_txs([(anchor_tx, 10), (ordinary_tx, 11)]);
					let _ = locked.take_staged();
				}

				runtime.block_on(async {
					armed.store(true, Ordering::Release);
					let block_id = |height| BlockId { height, hash: block_hash(height as u8) };
					let event = bdk_wallet::WalletEvent::ChainTipChanged {
						old_tip: block_id(100),
						new_tip: block_id(101),
					};
					wallet.update_payment_store(vec![event], 101).await.unwrap();
					assert!(
						!armed.load(Ordering::Acquire),
						"expected transient read error to fire for {fail_primary}"
					);
					while let Ok(pkg) = tokio::time::timeout(
						Duration::from_millis(50),
						wallet.broadcaster.next_package(),
					)
					.await
					{
						assert!(
							pkg.into_sorted_transactions()
								.iter()
								.all(|tx| tx.compute_txid() != anc_id),
							"unclassified AnchorBump must not rebroadcast after transient {fail_primary} read error"
						);
					}

					// Next tip recovers cleanly: AnchorBump classifies and stays withheld while
					// the ordinary send rebroadcasts.
					let next_event = bdk_wallet::WalletEvent::ChainTipChanged {
						old_tip: block_id(101),
						new_tip: block_id(102),
					};
					wallet.update_payment_store(vec![next_event], 102).await.unwrap();
					let pkg = tokio::time::timeout(
						Duration::from_millis(200),
						wallet.broadcaster.next_package(),
					)
					.await
					.expect("ordinary send should rebroadcast on healthy tip");
					assert_eq!(
						pkg.into_sorted_transactions()
							.iter()
							.map(|tx| tx.compute_txid())
							.collect::<Vec<_>>(),
						vec![ord_id]
					);
					assert!(
						tokio::time::timeout(
							Duration::from_millis(50),
							wallet.broadcaster.next_package(),
						)
						.await
						.is_err(),
						"classified AnchorBump must stay withheld on healthy tip"
					);
					let anc_rec = wallet.payment_stores.payment(&pid).await.unwrap().unwrap();
					assert!(matches!(
						anc_rec.kind,
						PaymentKind::Onchain {
							tx_type: Some(TransactionType::AnchorBump { .. }),
							..
						}
					));
				});
			}
		}

		#[test]
		fn prepared_send_apply_blocks_concurrent_bump_selection_before_persist() {
			use lightning::util::persist::KVStore as _;
			use std::future::Future;
			use std::sync::atomic::{AtomicBool, Ordering};
			use tokio::sync::Notify;

			#[derive(Clone)]
			struct TxGraphPersistBarrierStore {
				inner: Arc<InMemoryStore>,
				entered: Arc<Notify>,
				release: Arc<Notify>,
				armed: Arc<AtomicBool>,
			}

			impl lightning::util::persist::KVStore for TxGraphPersistBarrierStore {
				fn read(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
				) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
					self.inner.read(primary_namespace, secondary_namespace, key)
				}

				fn write(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
					buf: Vec<u8>,
				) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
					let should_pause = primary_namespace
						== crate::io::BDK_WALLET_TX_GRAPH_PRIMARY_NAMESPACE
						&& self.armed.swap(false, Ordering::AcqRel);
					let entered = Arc::clone(&self.entered);
					let release = Arc::clone(&self.release);
					let fut = self.inner.write(primary_namespace, secondary_namespace, key, buf);
					async move {
						if should_pause {
							entered.notify_one();
							release.notified().await;
						}
						fut.await
					}
				}

				fn remove(
					&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
					lazy: bool,
				) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
					self.inner.remove(primary_namespace, secondary_namespace, key, lazy)
				}

				fn list(
					&self, primary_namespace: &str, secondary_namespace: &str,
				) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
					self.inner.list(primary_namespace, secondary_namespace)
				}
			}

			impl lightning::util::persist::PaginatedKVStore for TxGraphPersistBarrierStore {
				fn list_paginated(
					&self, primary_namespace: &str, secondary_namespace: &str,
					page_token: Option<lightning::util::persist::PageToken>,
				) -> impl Future<
					Output = Result<
						lightning::util::persist::PaginatedListResponse,
						lightning::io::Error,
					>,
				> + 'static
				       + Send {
					self.inner.list_paginated(primary_namespace, secondary_namespace, page_token)
				}
			}

			// Prepare on a scratch node and copy only the prepared_onchain_txs record into a fresh
			// barrier-backed store (simulating a crash after write_prepared_onchain_tx and before
			// BDK persist).
			let prep_store = TxGraphPersistBarrierStore {
				inner: Arc::new(InMemoryStore::new()),
				entered: Arc::new(Notify::new()),
				release: Arc::new(Notify::new()),
				armed: Arc::new(AtomicBool::new(false)),
			};
			let prep_node = test_node_with_store(prep_store.clone());
			let prep_wallet = Arc::clone(&prep_node.wallet);
			let coin = set_confirmed_coin(&prep_wallet, 0, 0xf3, 90_000, 100);
			let op_id = crate::payment::OnchainOperationId {
				payment_id: PaymentId([0xf3; 32]),
				version: 0,
			};
			let dest = foreign_addr(3);
			let prepared = prep_node
				.runtime
				.block_on(prep_wallet.prepare_send_to_address(
					op_id,
					&dest,
					crate::wallet::PreparedSendAmount::Exact {
						amount_sats: 20_000,
						cur_anchor_reserve_sats: 0,
					},
					Some(FeeRate::from_sat_per_kwu(500)),
					Some(1),
				))
				.unwrap();
			let prepared_key = crate::wallet::prepared_tx::prepared_tx_key(op_id);
			let raw_prepared = prep_node
				.runtime
				.block_on(prep_store.inner.read(
					crate::io::PREPARED_ONCHAIN_TX_PERSISTENCE_PRIMARY_NAMESPACE,
					crate::io::PREPARED_ONCHAIN_TX_PERSISTENCE_SECONDARY_NAMESPACE,
					&prepared_key,
				))
				.unwrap();
			drop(prep_wallet);
			drop(prep_node);

			let entered = Arc::new(Notify::new());
			let release = Arc::new(Notify::new());
			let armed = Arc::new(AtomicBool::new(false));
			let store = TxGraphPersistBarrierStore {
				inner: Arc::new(InMemoryStore::new()),
				entered: Arc::clone(&entered),
				release: Arc::clone(&release),
				armed: Arc::clone(&armed),
			};
			let reloaded = test_node_with_store(store.clone());
			let wallet = Arc::clone(&reloaded.wallet);
			let reloaded_coin = set_confirmed_coin(&wallet, 0, 0xf3, 90_000, 100);
			assert_eq!(reloaded_coin, coin);
			let _ = wallet.inner.lock().unwrap().take_staged();

			let coin_eligible_for_bump = |locked: &bdk_wallet::Wallet| {
				let empty_claims = HashMap::new();
				let classification = classify_bump_txs(locked, &empty_claims, &HashMap::new());
				let empty_ops = HashSet::new();
				let empty_txids = HashSet::new();
				let eligible = eligible_bump_utxos(
					locked,
					&empty_claims,
					&classification,
					&BumpEligibilityQuery {
						locked_excluded: &empty_ops,
						closing_unpromoted_round_txids: &empty_txids,
						event_used_coins: &empty_ops,
						allowed_own_outpoints: &empty_ops,
						preimage_channel_id: None,
						rep_wallet_inputs: &empty_ops,
					},
				);
				eligible.tier1.iter().chain(eligible.tier2.iter()).any(|u| u.outpoint == coin)
			};
			assert!(
				coin_eligible_for_bump(&wallet.inner.lock().unwrap()),
				"control: coin must be eligible for bump selection before prepared apply"
			);

			reloaded.runtime.block_on(async {
				store
					.inner
					.write(
						crate::io::PREPARED_ONCHAIN_TX_PERSISTENCE_PRIMARY_NAMESPACE,
						crate::io::PREPARED_ONCHAIN_TX_PERSISTENCE_SECONDARY_NAMESPACE,
						&prepared_key,
						raw_prepared,
					)
					.await
					.unwrap();
				armed.store(true, Ordering::Release);
				let w_task = Arc::clone(&wallet);
				let handle = tokio::spawn(async move {
					w_task.broadcast_prepared_onchain_tx(op_id).await.unwrap()
				});

				tokio::time::timeout(Duration::from_secs(5), entered.notified())
					.await
					.expect("ensure_prepared_tx_applied must reach tx_graph persist");

				{
					let locked = wallet.inner.lock().unwrap();
					assert!(
						locked.transactions().any(|t| t.tx_node.txid == prepared.txid),
						"prepared tx must be canonical before tx_graph persist"
					);
					assert!(
						!coin_eligible_for_bump(&locked),
						"bump selection must not pick coin spent by in-flight prepared apply"
					);
				}

				release.notify_one();
				assert_eq!(
					handle.await.unwrap(),
					crate::wallet::PreparedBroadcastOutcome::Broadcast { txid: prepared.txid }
				);
			});
		}
	}
}
