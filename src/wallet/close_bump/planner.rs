// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Pure fee-planning logic for unilateral channel closes and HTLC claim transactions.

use std::collections::{HashMap, HashSet};

use bitcoin::hashes::Hash;
use bitcoin::policy::MAX_STANDARD_TX_WEIGHT;
use bitcoin::{OutPoint, Transaction, Txid, VarInt};
use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
use lightning::chain::channelmonitor::{OpenBumpClaim, OpenBumpClaimKind};
use lightning::ln::chan_utils::{
	aggregated_htlc_success_input_output_pair_weight, ANCHOR_INPUT_WITNESS_WEIGHT,
	EMPTY_WITNESS_WEIGHT, TRUC_CHILD_MAX_WEIGHT, TRUC_MAX_WEIGHT,
};
use lightning::ln::types::ChannelId;
use lightning_types::features::ChannelTypeFeatures;

use super::{
	htlc_value_ceiling_kwu_for_channel, rate_from_budget, LiveBumpTx, EMPTY_SCRIPT_SIG_WEIGHT,
	OP_RETURN_OUTPUT_WEIGHT, P2WPKH_INPUT_WEIGHT, TX_OVERHEAD_WEIGHT,
};

// Outpoint (36 bytes) + sequence (4 bytes) in weight units, excluding script_sig.
const BASE_INPUT_WEIGHT: u64 = 40 * 4;
// BIP 125 Rule 4 incremental relay feerate minimum in sat/kWu (1 sat/vB).
const INCREMENTAL_RELAY_FEE_RATE_KWU: u32 = 250;
// Reserved weight budget for wallet fee-paying inputs in rust-lightning's handle_htlc_resolution.
const USER_COINS_WEIGHT_BUDGET: u64 = 1000;
// Deferring later-expiring preimage claims stops once expiry is within this many blocks.
const PREIMAGE_DEADLINE_BLOCKS: u32 = 12;
// Floor for external P2WPKH deposits so users are never asked to send dust.
const MIN_DEPOSIT_DUST_SAT: u64 = 546;
// Upper bound for probing whether a waiting claim can be funded by adding a deposit coin.
const MAX_PROBE_SAT: u64 = 100_000_000;
// Satisfaction weight of a real P2WPKH input in this build (with low-R signature grinding).
pub(crate) const P2WPKH_SATISFACTION_WEIGHT: u64 = P2WPKH_INPUT_WEIGHT - BASE_INPUT_WEIGHT;

/// Confirmed on-chain funds needed before waiting force-close or HTLC claim transactions can
/// broadcast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseBumpFundingNeeded {
	/// Minimum confirmed satoshis to deposit so the waiting close or HTLC claim can broadcast
	/// (floored at 546 sat safe external deposit dust).
	pub min_sat: u64,
	/// Estimated confirmed satoshis to deposit to broadcast at the current capped target rate
	/// (including claim reserve when claimed inbound HTLCs exist and change-output weight
	/// headroom), at least `min_sat`.
	pub recommended_sat: u64,
	/// Unlocked unconfirmed wallet outputs already seen on chain (excluding live and dead bump tx
	/// outputs) that can fund the close once they confirm.
	pub unconfirmed_coins_sat: u64,
}

/// Fee-bumping policy for unilateral channel closes and HTLC claim transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseBumpConfig {
	/// Maximum feerate in satoshis per 1,000 weight units to pay for force-close anchor bumps
	/// and HTLC claims, or `None` to cap only at four times the fee estimate.
	///
	/// Values below the relay floor (`253` sat/kWu) are raised to the floor.
	pub max_fee_rate_sat_per_kwu: Option<u32>,
	/// Whether force-close anchor bumps and preimage HTLC claims may exceed
	/// [`Self::max_fee_rate_sat_per_kwu`] up to the claimed HTLC value share, still bounded by
	/// four times the fee estimate.
	pub allow_above_limit_for_claimed_htlcs: bool,
}

impl Default for CloseBumpConfig {
	fn default() -> Self {
		Self { max_fee_rate_sat_per_kwu: None, allow_above_limit_for_claimed_htlcs: true }
	}
}

/// Confirmation-target estimates in sat/kWu, each floored at [`FEERATE_FLOOR_SATS_PER_KW`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FeeEstimates {
	pub(crate) urgent_kwu: u32,
	pub(crate) output_kwu: u32,
	pub(crate) low_kwu: u32,
}

impl FeeEstimates {
	pub(crate) fn floored(urgent_kwu: u32, output_kwu: u32, low_kwu: u32) -> Self {
		Self {
			urgent_kwu: urgent_kwu.max(FEERATE_FLOOR_SATS_PER_KW),
			output_kwu: output_kwu.max(FEERATE_FLOOR_SATS_PER_KW),
			low_kwu: low_kwu.max(FEERATE_FLOOR_SATS_PER_KW),
		}
	}
}

/// A confirmed wallet coin available to the pure planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannerCoin {
	pub(crate) outpoint: OutPoint,
	pub(crate) value_sat: u64,
	pub(crate) satisfaction_weight: u64,
}

/// Size and dust threshold for a wallet change output without advancing the keychain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChangeTemplate {
	pub(crate) output_weight_wu: u64,
	pub(crate) dust_sat: u64,
}

/// Inputs describing a `ChannelClose` bump event.
#[derive(Clone, Debug)]
pub(crate) struct ChannelCloseInput {
	pub(crate) channel_type: ChannelTypeFeatures,
	pub(crate) anchor_outpoint: OutPoint,
	pub(crate) anchor_value_sat: u64,
	pub(crate) commitment_weight_wu: u64,
	pub(crate) commitment_fee_sat: u64,
	pub(crate) has_any_pending_htlcs: bool,
	pub(crate) claimed_inbound_htlc_count: usize,
	pub(crate) claimed_inbound_htlc_sat_sum: u64,
}

/// One HTLC descriptor candidate in an `HTLCResolution` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HtlcCandidate {
	pub(crate) index: usize,
	pub(crate) outpoint: OutPoint,
	pub(crate) amount_msat: u64,
	pub(crate) cltv_expiry: u32,
	pub(crate) has_preimage: bool,
	pub(crate) input_value_sat: u64,
	pub(crate) output_value_sat: u64,
	pub(crate) output_weight_wu: u64,
	pub(crate) satisfaction_weight: u64,
	pub(crate) pair_weight_wu: u64,
}

/// Inputs describing an `HTLCResolution` bump event.
#[derive(Clone, Debug)]
pub(crate) struct HtlcResolutionInput {
	pub(crate) channel_id: ChannelId,
	pub(crate) channel_type: ChannelTypeFeatures,
	pub(crate) candidates: Vec<HtlcCandidate>,
	pub(crate) commitment_htlc_count: usize,
}

/// Tiered coin set available for a single planning action.
#[derive(Clone, Debug, Default)]
pub(crate) struct PlannerCoins {
	pub(crate) tier1: Vec<PlannerCoin>,
	pub(crate) tier2: Vec<PlannerCoin>,
	pub(crate) mandatory: HashSet<OutPoint>,
}

/// A planned transaction build to execute through `BumpTransactionEventHandler`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuildPlan {
	pub(crate) target_feerate_sat_per_1000_weight: u32,
	pub(crate) selected_coins: Vec<OutPoint>,
	pub(crate) change_sat: Option<u64>,
	pub(crate) covered_outpoints: Vec<OutPoint>,
	pub(crate) descriptor_indices: Vec<usize>,
	pub(crate) preferred_rep_txid: Option<Txid>,
}

/// Why a commitment transaction is broadcast without an anchor child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectCommitmentReason {
	CannotImproveOnCommitment,
	KeyedAnchorNoCoin,
	TargetAlreadyMet,
}

/// One action emitted by the close/claim planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BumpAction {
	BroadcastCommitmentDirectly(DirectCommitmentReason),
	Build(BuildPlan),
	Rebroadcast { tx: Transaction, covered_outpoints: Vec<OutPoint>, at_ceiling: bool },
}

/// Multi-action output of one close or HTLC resolution planning pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan {
	pub(crate) actions: Vec<BumpAction>,
}

/// Matches rust-lightning `fee_for_weight` (`div_ceil(1000)`), widening to `u128`.
pub(crate) fn fee_for_weight(feerate_kwu: u32, weight_wu: u64) -> u64 {
	u64::try_from((u128::from(feerate_kwu) * u128::from(weight_wu)).div_ceil(1000))
		.unwrap_or(u64::MAX)
}

fn effective_limit(config: CloseBumpConfig) -> u32 {
	config.max_fee_rate_sat_per_kwu.map_or(u32::MAX, |limit| limit.max(FEERATE_FLOOR_SATS_PER_KW))
}

fn varint_size(count: usize) -> u64 {
	VarInt(count as u64).size() as u64
}

fn anchor_satisfaction_weight(channel_type: &ChannelTypeFeatures) -> u64 {
	EMPTY_SCRIPT_SIG_WEIGHT
		+ if channel_type.supports_anchor_zero_fee_commitments() {
			EMPTY_WITNESS_WEIGHT
		} else {
			ANCHOR_INPUT_WITNESS_WEIGHT
		}
}

fn max_child_weight(channel_type: &ChannelTypeFeatures) -> u64 {
	if channel_type.supports_anchor_zero_fee_commitments() {
		TRUC_CHILD_MAX_WEIGHT
	} else {
		MAX_STANDARD_TX_WEIGHT as u64
	}
}

fn max_htlc_tx_weight(channel_type: &ChannelTypeFeatures) -> u64 {
	if channel_type.supports_anchor_zero_fee_commitments() {
		TRUC_MAX_WEIGHT
	} else {
		MAX_STANDARD_TX_WEIGHT as u64
	}
}

fn close_child_weight(
	channel_type: &ChannelTypeFeatures, coins: &[&PlannerCoin], output_weight_wu: u64,
) -> u64 {
	let n_inputs = 1 + coins.len();
	let overhead = (8 + varint_size(n_inputs) + varint_size(1)) * 4 + 2;
	let coins_sat_weight: u64 = coins.iter().map(|c| c.satisfaction_weight).sum();
	overhead
		+ (n_inputs as u64) * BASE_INPUT_WEIGHT
		+ anchor_satisfaction_weight(channel_type)
		+ coins_sat_weight
		+ output_weight_wu
}

fn htlc_tx_weight(
	htlcs: &[&HtlcCandidate], coins: &[&PlannerCoin], change_weight_wu: Option<u64>,
) -> u64 {
	let n_inputs = htlcs.len() + coins.len();
	let n_outputs = htlcs.len() + usize::from(change_weight_wu.is_some());
	let overhead = (8 + varint_size(n_inputs) + varint_size(n_outputs)) * 4 + 2;
	let htlc_sat_weight: u64 = htlcs.iter().map(|h| h.satisfaction_weight).sum();
	let coins_sat_weight: u64 = coins.iter().map(|c| c.satisfaction_weight).sum();
	let htlc_out_weight: u64 = htlcs.iter().map(|h| h.output_weight_wu).sum();
	overhead
		+ (n_inputs as u64) * BASE_INPUT_WEIGHT
		+ htlc_sat_weight
		+ coins_sat_weight
		+ htlc_out_weight
		+ change_weight_wu.unwrap_or(0)
}

fn claims_reserve_weight(channel_type: &ChannelTypeFeatures, claimed_htlc_count: usize) -> u64 {
	TX_OVERHEAD_WEIGHT
		+ P2WPKH_INPUT_WEIGHT
		+ aggregated_htlc_success_input_output_pair_weight(channel_type) * claimed_htlc_count as u64
}

fn close_ceiling(
	input: &ChannelCloseInput, estimates: FeeEstimates, config: CloseBumpConfig,
) -> (u32, u32) {
	let target_e = if input.claimed_inbound_htlc_count > 0 || input.has_any_pending_htlcs {
		estimates.urgent_kwu
	} else {
		estimates.output_kwu
	};
	let four_e = 4u32.saturating_mul(target_e);
	let base = effective_limit(config).min(four_e);
	if input.claimed_inbound_htlc_count > 0 && config.allow_above_limit_for_claimed_htlcs {
		let b_sat = input.claimed_inbound_htlc_sat_sum;
		let anchor_input_weight =
			BASE_INPUT_WEIGHT + anchor_satisfaction_weight(&input.channel_type);
		let close_weight = input.commitment_weight_wu
			+ TX_OVERHEAD_WEIGHT
			+ anchor_input_weight
			+ P2WPKH_INPUT_WEIGHT
			+ OP_RETURN_OUTPUT_WEIGHT;
		let claims_weight =
			claims_reserve_weight(&input.channel_type, input.claimed_inbound_htlc_count);
		let total = close_weight.saturating_add(claims_weight).max(1);
		let share_sat = (u128::from(b_sat) * u128::from(close_weight) / u128::from(total)) as u64;
		let budget_rate = rate_from_budget(share_sat, close_weight);
		(target_e, four_e.min(base.max(budget_rate)))
	} else {
		(target_e, base)
	}
}

fn htlc_batch_ceiling(
	channel_type: &ChannelTypeFeatures, batch: &[&HtlcCandidate], commitment_htlc_count: usize,
	estimates: FeeEstimates, config: CloseBumpConfig,
) -> (u32, u32) {
	let is_preimage = batch.iter().any(|h| h.has_preimage);
	let target_e = if is_preimage { estimates.urgent_kwu } else { estimates.output_kwu };
	let four_e = 4u32.saturating_mul(target_e);
	let v_sat = batch.iter().fold(0u64, |acc, h| acc.saturating_add(h.amount_msat / 1000));
	let value_rate = htlc_value_ceiling_kwu_for_channel(
		channel_type,
		is_preimage,
		v_sat,
		batch.len(),
		commitment_htlc_count.max(batch.len()),
	);
	let ceiling = if is_preimage && config.allow_above_limit_for_claimed_htlcs {
		four_e.min(value_rate)
	} else {
		effective_limit(config).min(four_e).min(value_rate)
	};
	(target_e, ceiling)
}

/// Unconfirmed, unpromoted splice round conflicting with a closing commitment package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConflictingRound {
	pub(crate) fee_sat: u64,
	pub(crate) rate_kwu: u32,
}

#[derive(Clone, Copy, Debug)]
struct ReplacementFloors {
	child_replaced_fee: Option<u64>,
	package_replaced_fee: Option<u64>,
	min_replace_rate: u32,
	min_child_rate: u32,
}

impl ReplacementFloors {
	fn has_replacements(self) -> bool {
		self.child_replaced_fee.is_some() || self.package_replaced_fee.is_some()
	}
}

fn txs_conflict(a: &LiveBumpTx, b: &LiveBumpTx) -> bool {
	a.wallet_inputs.iter().any(|o| b.wallet_inputs.contains(o))
		|| a.non_wallet_inputs.iter().any(|o| b.non_wallet_inputs.contains(o))
}

fn replacement_floors_combined(
	replaced_active: &[&LiveBumpTx], replaced_superseded: &[&LiveBumpTx],
	conflicting_rounds: &[ConflictingRound],
) -> ReplacementFloors {
	if replaced_active.is_empty() && replaced_superseded.is_empty() && conflicting_rounds.is_empty()
	{
		return ReplacementFloors {
			child_replaced_fee: None,
			package_replaced_fee: None,
			min_replace_rate: 0,
			min_child_rate: 0,
		};
	}
	// Active and canonical superseded txs are each internally non-conflicting, so evaluate the
	// stronger compatible mempool snapshot rather than summing mutually conflicting siblings.
	let active_world = replaced_active
		.iter()
		.map(|tx| tx.fee_sat)
		.chain(
			replaced_superseded
				.iter()
				.filter(|sup| !replaced_active.iter().any(|act| txs_conflict(act, sup)))
				.map(|sup| sup.fee_sat),
		)
		.fold(0u64, u64::saturating_add);
	let superseded_world = replaced_superseded
		.iter()
		.map(|tx| tx.fee_sat)
		.chain(
			replaced_active
				.iter()
				.filter(|act| !replaced_superseded.iter().any(|sup| txs_conflict(act, sup)))
				.map(|act| act.fee_sat),
		)
		.fold(0u64, u64::saturating_add);
	let child_replaced_fee = (!replaced_active.is_empty() || !replaced_superseded.is_empty())
		.then_some(active_world.max(superseded_world));
	let package_replaced_fee = (!conflicting_rounds.is_empty())
		.then(|| conflicting_rounds.iter().fold(0u64, |acc, r| acc.saturating_add(r.fee_sat)));
	let min_replace_rate = replaced_active
		.iter()
		.chain(replaced_superseded.iter())
		.map(|tx| tx.rate_kwu)
		.chain(conflicting_rounds.iter().map(|r| r.rate_kwu))
		.max()
		.map_or(0, |r| r.saturating_add(INCREMENTAL_RELAY_FEE_RATE_KWU));
	let min_child_rate = replaced_active
		.iter()
		.chain(replaced_superseded.iter())
		.map(|tx| tx.child_rate_kwu)
		.max()
		.map_or(0, |r| r.saturating_add(INCREMENTAL_RELAY_FEE_RATE_KWU));
	ReplacementFloors { child_replaced_fee, package_replaced_fee, min_replace_rate, min_child_rate }
}

fn replaced_txs_for_outpoints<'a>(
	txs: &'a [LiveBumpTx], non_wallet_outpoints: &HashSet<OutPoint>,
	wallet_outpoints: &HashSet<OutPoint>,
) -> Vec<&'a LiveBumpTx> {
	txs.iter()
		.filter(|tx| {
			tx.non_wallet_inputs.iter().any(|o| non_wallet_outpoints.contains(o))
				|| tx.wallet_inputs.iter().any(|o| wallet_outpoints.contains(o))
		})
		.collect()
}

fn replaced_txs_for<'a>(
	working_active: &'a [LiveBumpTx], non_wallet_outpoints: &HashSet<OutPoint>,
	selected_wallet: &[&PlannerCoin],
) -> Vec<&'a LiveBumpTx> {
	let wallet_set: HashSet<OutPoint> = selected_wallet.iter().map(|c| c.outpoint).collect();
	replaced_txs_for_outpoints(working_active, non_wallet_outpoints, &wallet_set)
}

fn sort_coins_for_rate<'a>(
	coins: &'a [PlannerCoin], mandatory: &HashSet<OutPoint>, rate_kwu: u32,
) -> (Vec<&'a PlannerCoin>, Vec<&'a PlannerCoin>) {
	let (mut forced, mut optional): (Vec<_>, Vec<_>) =
		coins.iter().partition(|c| mandatory.contains(&c.outpoint));
	forced.sort_by_key(|c| c.outpoint);
	optional.sort_by(|a, b| {
		let eff = |c: &PlannerCoin| {
			let spend_fee = fee_for_weight(rate_kwu, BASE_INPUT_WEIGHT + c.satisfaction_weight);
			c.value_sat.saturating_sub(spend_fee)
		};
		eff(b)
			.cmp(&eff(a))
			.then_with(|| b.value_sat.cmp(&a.value_sat))
			.then_with(|| a.outpoint.cmp(&b.outpoint))
	});
	(forced, optional)
}

fn close_floor_child_fee(
	floors: ReplacementFloors, child_w: u64, pkg_w: u64, commitment_fee_sat: u64,
) -> u64 {
	let child_rule34 = floors.child_replaced_fee.map_or(0, |sum| {
		sum.saturating_add(fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, child_w))
	});
	let pkg_rule34 = floors.package_replaced_fee.map_or(0, |sum| {
		sum.saturating_add(fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, pkg_w))
			.saturating_sub(commitment_fee_sat)
	});
	let own_rate =
		if floors.min_child_rate > 0 { fee_for_weight(floors.min_child_rate, child_w) } else { 0 };
	child_rule34.max(pkg_rule34).max(own_rate)
}

fn try_close_selection_at_rate(
	input: &ChannelCloseInput, coins: &[&PlannerCoin], rate_kwu: u32, ceiling: u32,
	floors: ReplacementFloors, change_template: ChangeTemplate, extra_change_reserve: u64,
) -> Option<Option<u64>> {
	if coins.is_empty() {
		return None;
	}
	if floors.has_replacements() && rate_kwu < floors.min_replace_rate {
		return None;
	}
	let max_w = max_child_weight(&input.channel_type);
	let available =
		coins.iter().fold(input.anchor_value_sat, |acc, c| acc.saturating_add(c.value_sat));
	let min_change = change_template.dust_sat.max(extra_change_reserve);

	let w_change = close_child_weight(&input.channel_type, coins, change_template.output_weight_wu);
	let pkg_w_change = input.commitment_weight_wu.saturating_add(w_change);
	let target_child_fee_change =
		fee_for_weight(rate_kwu, pkg_w_change).saturating_sub(input.commitment_fee_sat);
	let floor_child_fee_change =
		close_floor_child_fee(floors, w_change, pkg_w_change, input.commitment_fee_sat);
	let max_child_fee_at_ceiling_change =
		fee_for_weight(ceiling, pkg_w_change).saturating_sub(input.commitment_fee_sat);
	let required_fee_with_change = target_child_fee_change.max(floor_child_fee_change);
	if w_change < max_w
		&& (!floors.has_replacements() || floor_child_fee_change <= max_child_fee_at_ceiling_change)
		&& available >= required_fee_with_change.saturating_add(min_change)
	{
		return Some(Some(available - required_fee_with_change));
	}

	if extra_change_reserve > 0 {
		return None;
	}

	let w_op_return = close_child_weight(&input.channel_type, coins, OP_RETURN_OUTPUT_WEIGHT);
	if w_op_return < max_w {
		let pkg_w = input.commitment_weight_wu.saturating_add(w_op_return);
		let target_child_fee =
			fee_for_weight(rate_kwu, pkg_w).saturating_sub(input.commitment_fee_sat);
		let floor_child_fee =
			close_floor_child_fee(floors, w_op_return, pkg_w, input.commitment_fee_sat);
		let max_child_fee_at_ceiling =
			fee_for_weight(ceiling, pkg_w).saturating_sub(input.commitment_fee_sat);
		let required_fee = target_child_fee.max(floor_child_fee);
		let capped_required_fee_with_change = target_child_fee_change
			.max(floor_child_fee_change.min(max_child_fee_at_ceiling_change));
		// Accept no-change only when available cannot fund a change output within the ceiling, not
		// when the weight cap alone rejected change or the burn would exceed the ceiling.
		if (!floors.has_replacements() || floor_child_fee <= max_child_fee_at_ceiling)
			&& available >= required_fee
			&& available <= max_child_fee_at_ceiling
			&& available < capped_required_fee_with_change.saturating_add(change_template.dust_sat)
		{
			return Some(None);
		}
	}

	None
}

fn pack_close_at_rate(
	input: &ChannelCloseInput, eligible: &[PlannerCoin], mandatory: &HashSet<OutPoint>,
	rep: Option<&LiveBumpTx>, canonical_superseded_bump_txs: &[LiveBumpTx],
	conflicting_rounds: &[ConflictingRound], rate_kwu: u32, ceiling: u32,
	base_floors: ReplacementFloors, change_template: ChangeTemplate, require_claim_reserve: bool,
) -> Option<(Vec<OutPoint>, Option<u64>)> {
	if eligible.is_empty()
		|| (base_floors.has_replacements() && rate_kwu < base_floors.min_replace_rate)
	{
		return None;
	}
	let max_w = max_child_weight(&input.channel_type);
	let anchor_set: HashSet<OutPoint> = std::iter::once(input.anchor_outpoint).collect();
	let rep_holder;
	let rep_slice: &[&LiveBumpTx] = match rep {
		Some(r) => {
			rep_holder = [r];
			&rep_holder
		},
		None => &[],
	};
	let floors_for = |coins: &[&PlannerCoin]| {
		let sel_superseded = replaced_txs_for(canonical_superseded_bump_txs, &anchor_set, coins);
		replacement_floors_combined(rep_slice, &sel_superseded, conflicting_rounds)
	};
	let extra_reserve = if require_claim_reserve {
		fee_for_weight(
			rate_kwu,
			claims_reserve_weight(&input.channel_type, input.claimed_inbound_htlc_count),
		)
	} else {
		0
	};
	let (forced, optional) = sort_coins_for_rate(eligible, mandatory, rate_kwu);
	let mut selected: Vec<&PlannerCoin> = forced;
	if !selected.is_empty() {
		let min_w = close_child_weight(
			&input.channel_type,
			&selected,
			if extra_reserve > 0 {
				change_template.output_weight_wu
			} else {
				OP_RETURN_OUTPUT_WEIGHT
			},
		);
		if min_w >= max_w {
			return None;
		}
		let floors = floors_for(&selected);
		if let Some(change) = try_close_selection_at_rate(
			input,
			&selected,
			rate_kwu,
			ceiling,
			floors,
			change_template,
			extra_reserve,
		) {
			return Some((selected.iter().map(|c| c.outpoint).collect(), change));
		}
	}
	for coin in optional {
		if !selected.is_empty() {
			let spend_fee = fee_for_weight(rate_kwu, BASE_INPUT_WEIGHT + coin.satisfaction_weight);
			if coin.value_sat <= spend_fee {
				continue;
			}
		}
		selected.push(coin);
		let min_w = close_child_weight(
			&input.channel_type,
			&selected,
			if extra_reserve > 0 {
				change_template.output_weight_wu
			} else {
				OP_RETURN_OUTPUT_WEIGHT
			},
		);
		if min_w >= max_w {
			selected.pop();
			continue;
		}
		let floors = floors_for(&selected);
		if let Some(change) = try_close_selection_at_rate(
			input,
			&selected,
			rate_kwu,
			ceiling,
			floors,
			change_template,
			extra_reserve,
		) {
			return Some((selected.iter().map(|c| c.outpoint).collect(), change));
		}
	}
	None
}

fn max_affordable_close(
	input: &ChannelCloseInput, eligible: &[PlannerCoin], mandatory: &HashSet<OutPoint>,
	rep: Option<&LiveBumpTx>, canonical_superseded_bump_txs: &[LiveBumpTx],
	conflicting_rounds: &[ConflictingRound], low: u32, high: u32, ceiling: u32,
	base_floors: ReplacementFloors, change_template: ChangeTemplate, require_claim_reserve: bool,
) -> Option<(u32, Vec<OutPoint>, Option<u64>)> {
	if low > high || eligible.is_empty() {
		return None;
	}
	if let Some((coins, change)) = pack_close_at_rate(
		input,
		eligible,
		mandatory,
		rep,
		canonical_superseded_bump_txs,
		conflicting_rounds,
		high,
		ceiling,
		base_floors,
		change_template,
		require_claim_reserve,
	) {
		return Some((high, coins, change));
	}
	let mut best = pack_close_at_rate(
		input,
		eligible,
		mandatory,
		rep,
		canonical_superseded_bump_txs,
		conflicting_rounds,
		low,
		ceiling,
		base_floors,
		change_template,
		require_claim_reserve,
	)
	.map(|(coins, change)| (low, coins, change))?;
	let mut lo = low;
	let mut hi = high;
	while lo + 1 < hi {
		let mid = lo + (hi - lo) / 2;
		if let Some((coins, change)) = pack_close_at_rate(
			input,
			eligible,
			mandatory,
			rep,
			canonical_superseded_bump_txs,
			conflicting_rounds,
			mid,
			ceiling,
			base_floors,
			change_template,
			require_claim_reserve,
		) {
			best = (mid, coins, change);
			lo = mid;
		} else {
			hi = mid;
		}
	}
	Some(best)
}

/// Pure fee planner for `BumpTransactionEvent::ChannelClose`.
pub(crate) fn plan_channel_close(
	input: &ChannelCloseInput, active_live_bump_txs: &[LiveBumpTx],
	canonical_superseded_bump_txs: &[LiveBumpTx], conflicting_rounds: &[ConflictingRound],
	eligible: &PlannerCoins, estimates: FeeEstimates, config: CloseBumpConfig,
	change_template: ChangeTemplate, last_stepped_tip: &HashMap<OutPoint, u32>, current_tip: u32,
) -> Plan {
	let (target_e, ceiling) = close_ceiling(input, estimates, config);
	let rep = active_live_bump_txs
		.iter()
		.find(|live| live.non_wallet_inputs.contains(&input.anchor_outpoint));
	let commitment_rate = rate_from_budget(input.commitment_fee_sat, input.commitment_weight_wu);
	let is_keyed_anchor = input.channel_type.supports_anchors_zero_fee_htlc_tx();
	let anchor_set: HashSet<OutPoint> = std::iter::once(input.anchor_outpoint).collect();

	let (capped, rep_floors, commitment_meets_floors) = if let Some(rep) = rep {
		let rep_wallet_set: HashSet<OutPoint> = rep.wallet_inputs.iter().copied().collect();
		let rep_superseded =
			replaced_txs_for_outpoints(canonical_superseded_bump_txs, &anchor_set, &rep_wallet_set);
		let base_floors = replacement_floors_combined(&[rep], &rep_superseded, conflicting_rounds);
		let same_tip = last_stepped_tip.get(&input.anchor_outpoint) == Some(&current_tip);
		let min_step = base_floors.min_replace_rate;
		let wanted = if same_tip {
			if target_e >= min_step {
				target_e
			} else {
				return Plan {
					actions: vec![BumpAction::Rebroadcast {
						tx: rep.tx.clone(),
						covered_outpoints: vec![input.anchor_outpoint],
						at_ceiling: false,
					}],
				};
			}
		} else {
			let bump = (rep.rate_kwu / 4).max(INCREMENTAL_RELAY_FEE_RATE_KWU);
			let stepped = rep.rate_kwu.saturating_add(bump);
			target_e.max(stepped.min(4u32.saturating_mul(target_e))).max(min_step)
		};
		let capped = wanted.min(ceiling);
		if capped < min_step {
			return Plan {
				actions: vec![BumpAction::Rebroadcast {
					tx: rep.tx.clone(),
					covered_outpoints: vec![input.anchor_outpoint],
					at_ceiling: true,
				}],
			};
		}
		(capped, base_floors, false)
	} else {
		let empty_wallet = HashSet::new();
		let anchor_superseded =
			replaced_txs_for_outpoints(canonical_superseded_bump_txs, &anchor_set, &empty_wallet);
		let base_floors = replacement_floors_combined(&[], &anchor_superseded, conflicting_rounds);
		let commitment_meets_floors = !base_floors.has_replacements()
			|| (commitment_rate >= base_floors.min_replace_rate
				&& base_floors.child_replaced_fee.is_none()
				&& base_floors.package_replaced_fee.map_or(true, |r_fee| {
					input.commitment_fee_sat
						>= r_fee.saturating_add(fee_for_weight(
							INCREMENTAL_RELAY_FEE_RATE_KWU,
							input.commitment_weight_wu,
						))
				}));
		let wanted = target_e.max(base_floors.min_replace_rate);
		let capped = wanted.min(ceiling);
		if commitment_rate >= capped && commitment_meets_floors {
			return Plan {
				actions: vec![BumpAction::BroadcastCommitmentDirectly(
					DirectCommitmentReason::TargetAlreadyMet,
				)],
			};
		}
		(capped, base_floors, commitment_meets_floors)
	};

	let low_rate = estimates.low_kwu.min(ceiling);
	let min_rate = FEERATE_FLOOR_SATS_PER_KW.max(rep_floors.min_replace_rate);

	let chosen = if input.claimed_inbound_htlc_count > 0 {
		max_affordable_close(
			input,
			&eligible.tier1,
			&eligible.mandatory,
			rep,
			canonical_superseded_bump_txs,
			conflicting_rounds,
			low_rate.max(rep_floors.min_replace_rate),
			capped,
			ceiling,
			rep_floors,
			change_template,
			true,
		)
	} else {
		None
	}
	.or_else(|| {
		max_affordable_close(
			input,
			&eligible.tier1,
			&eligible.mandatory,
			rep,
			canonical_superseded_bump_txs,
			conflicting_rounds,
			min_rate,
			capped,
			ceiling,
			rep_floors,
			change_template,
			false,
		)
	});

	if let Some((rate, selected_coins, change_sat)) = chosen {
		if rep.is_none() && rate <= commitment_rate && commitment_meets_floors {
			return Plan {
				actions: vec![BumpAction::BroadcastCommitmentDirectly(
					DirectCommitmentReason::CannotImproveOnCommitment,
				)],
			};
		}
		return Plan {
			actions: vec![BumpAction::Build(BuildPlan {
				target_feerate_sat_per_1000_weight: rate,
				selected_coins,
				change_sat,
				covered_outpoints: vec![input.anchor_outpoint],
				descriptor_indices: Vec::new(),
				preferred_rep_txid: rep.map(|r| r.txid),
			})],
		};
	}

	if let Some(rep) = rep {
		Plan {
			actions: vec![BumpAction::Rebroadcast {
				tx: rep.tx.clone(),
				covered_outpoints: vec![input.anchor_outpoint],
				at_ceiling: false,
			}],
		}
	} else if is_keyed_anchor {
		Plan {
			actions: vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::KeyedAnchorNoCoin,
			)],
		}
	} else if !commitment_meets_floors {
		Plan { actions: Vec::new() }
	} else if commitment_rate >= FEERATE_FLOOR_SATS_PER_KW {
		Plan {
			actions: vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::CannotImproveOnCommitment,
			)],
		}
	} else {
		Plan { actions: Vec::new() }
	}
}

fn try_htlc_selection_at_rate(
	channel_type: &ChannelTypeFeatures, htlcs: &[&HtlcCandidate], coins: &[&PlannerCoin],
	rate_kwu: u32, ceiling: u32, floors: ReplacementFloors, change_template: ChangeTemplate,
) -> Option<Option<u64>> {
	if coins.is_empty() || htlcs.is_empty() {
		return None;
	}
	if floors.has_replacements() && rate_kwu < floors.min_replace_rate {
		return None;
	}
	let max_w = max_htlc_tx_weight(channel_type);
	let v_sat = htlcs.iter().fold(0u64, |acc, h| acc.saturating_add(h.amount_msat / 1000));
	let htlc_contrib = htlcs.iter().fold(0u64, |acc, h| {
		acc.saturating_add(h.input_value_sat.saturating_sub(h.output_value_sat))
	});
	let available = coins.iter().fold(htlc_contrib, |acc, c| acc.saturating_add(c.value_sat));
	let max_fee_at_ceiling = |w: u64| fee_for_weight(ceiling, w);
	let required_floor = |w: u64| {
		floors
			.child_replaced_fee
			.map_or(0, |sum| sum.saturating_add(fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, w)))
	};

	let w_change = htlc_tx_weight(htlcs, coins, Some(change_template.output_weight_wu));
	let target_fee_change = fee_for_weight(rate_kwu, w_change);
	let floor_fee_change = required_floor(w_change);
	let required_fee_with_change = target_fee_change.max(floor_fee_change);
	if w_change < max_w
		&& (!floors.has_replacements() || floor_fee_change <= max_fee_at_ceiling(w_change))
		&& required_fee_with_change <= v_sat
		&& available >= required_fee_with_change.saturating_add(change_template.dust_sat)
	{
		return Some(Some(available - required_fee_with_change));
	}

	let w_no_change = htlc_tx_weight(htlcs, coins, None);
	if w_no_change < max_w {
		let target_fee = fee_for_weight(rate_kwu, w_no_change);
		let floor_fee = required_floor(w_no_change);
		let required_fee = target_fee.max(floor_fee);
		let max_no_change_fee = max_fee_at_ceiling(w_no_change).min(v_sat);
		let capped_required_fee_with_change =
			target_fee_change.max(floor_fee_change.min(max_fee_at_ceiling(w_change)));
		// Accept no-change only when available cannot fund a change output within the ceiling,
		// not when the weight cap alone rejected change or the burn would exceed ceiling or value.
		if (!floors.has_replacements() || floor_fee <= max_fee_at_ceiling(w_no_change))
			&& available >= required_fee
			&& available <= max_no_change_fee
			&& available < capped_required_fee_with_change.saturating_add(change_template.dust_sat)
		{
			return Some(None);
		}
	}

	None
}

fn pack_htlc_at_rate(
	channel_type: &ChannelTypeFeatures, htlcs: &[&HtlcCandidate], eligible: &PlannerCoins,
	allow_tier2: bool, working_active: &[LiveBumpTx], working_superseded: &[LiveBumpTx],
	rate_kwu: u32, ceiling: u32, change_template: ChangeTemplate,
) -> Option<(u32, Vec<OutPoint>, Option<u64>)> {
	if htlcs.is_empty()
		|| (eligible.tier1.is_empty() && (!allow_tier2 || eligible.tier2.is_empty()))
	{
		return None;
	}
	let max_w = max_htlc_tx_weight(channel_type);
	let non_wallet_outpoints: HashSet<OutPoint> = htlcs.iter().map(|h| h.outpoint).collect();
	let (forced_t1, opt_t1) = sort_coins_for_rate(&eligible.tier1, &eligible.mandatory, rate_kwu);
	let mut opt_t2: Vec<&PlannerCoin> =
		if allow_tier2 { eligible.tier2.iter().collect() } else { Vec::new() };
	opt_t2.sort_by(|a, b| {
		let min_tx_fee = |coin: &PlannerCoin| {
			working_active
				.iter()
				.filter(|tx| tx.wallet_inputs.contains(&coin.outpoint))
				.map(|tx| tx.fee_sat)
				.fold(0u64, u64::saturating_add)
		};
		let eff = |coin: &PlannerCoin| {
			coin.value_sat.saturating_sub(fee_for_weight(
				rate_kwu,
				BASE_INPUT_WEIGHT + coin.satisfaction_weight,
			))
		};
		min_tx_fee(a)
			.cmp(&min_tx_fee(b))
			.then_with(|| eff(b).cmp(&eff(a)))
			.then_with(|| a.outpoint.cmp(&b.outpoint))
	});

	let try_selected = |selected: &[&PlannerCoin]| -> Option<(u32, Vec<OutPoint>, Option<u64>)> {
		let replaced_active = replaced_txs_for(working_active, &non_wallet_outpoints, selected);
		let replaced_superseded =
			replaced_txs_for(working_superseded, &non_wallet_outpoints, selected);
		let floors = replacement_floors_combined(&replaced_active, &replaced_superseded, &[]);
		let eff_rate = if floors.has_replacements() {
			rate_kwu.max(floors.min_replace_rate)
		} else {
			rate_kwu
		};
		if eff_rate > ceiling {
			return None;
		}
		try_htlc_selection_at_rate(
			channel_type,
			htlcs,
			selected,
			eff_rate,
			ceiling,
			floors,
			change_template,
		)
		.map(|change| (eff_rate, selected.iter().map(|c| c.outpoint).collect(), change))
	};

	let mut selected: Vec<&PlannerCoin> = forced_t1;
	if !selected.is_empty() {
		if htlc_tx_weight(htlcs, &selected, None) >= max_w {
			return None;
		}
		if let Some(found) = try_selected(&selected) {
			return Some(found);
		}
	}

	for coin in opt_t1.into_iter().chain(opt_t2) {
		if !selected.is_empty() {
			let spend_fee = fee_for_weight(rate_kwu, BASE_INPUT_WEIGHT + coin.satisfaction_weight);
			if coin.value_sat <= spend_fee {
				continue;
			}
		}
		selected.push(coin);
		let min_w = htlc_tx_weight(htlcs, &selected, None);
		if min_w >= max_w {
			selected.pop();
			continue;
		}
		let replaced_active = replaced_txs_for(working_active, &non_wallet_outpoints, &selected);
		let replaced_superseded =
			replaced_txs_for(working_superseded, &non_wallet_outpoints, &selected);
		let floors = replacement_floors_combined(&replaced_active, &replaced_superseded, &[]);
		let floor_exceeds_ceiling = floors.has_replacements()
			&& (floors.min_replace_rate > ceiling
				|| floors
					.child_replaced_fee
					.unwrap_or(0)
					.saturating_add(fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, min_w))
					> fee_for_weight(ceiling, min_w));
		if floor_exceeds_ceiling {
			selected.pop();
			continue;
		}
		if let Some(found) = try_selected(&selected) {
			return Some(found);
		}
	}
	None
}

fn max_affordable_htlc(
	channel_type: &ChannelTypeFeatures, htlcs: &[&HtlcCandidate], eligible: &PlannerCoins,
	allow_tier2: bool, working_active: &[LiveBumpTx], working_superseded: &[LiveBumpTx], low: u32,
	high: u32, ceiling: u32, change_template: ChangeTemplate,
) -> Option<(u32, Vec<OutPoint>, Option<u64>)> {
	if low > high || ceiling < FEERATE_FLOOR_SATS_PER_KW || htlcs.is_empty() {
		return None;
	}
	if let Some(found) = pack_htlc_at_rate(
		channel_type,
		htlcs,
		eligible,
		allow_tier2,
		working_active,
		working_superseded,
		high,
		ceiling,
		change_template,
	) {
		return Some(found);
	}
	let mut best = pack_htlc_at_rate(
		channel_type,
		htlcs,
		eligible,
		allow_tier2,
		working_active,
		working_superseded,
		low,
		ceiling,
		change_template,
	)?;
	let mut lo = low;
	let mut hi = high;
	while lo + 1 < hi {
		let mid = lo + (hi - lo) / 2;
		if let Some(found) = pack_htlc_at_rate(
			channel_type,
			htlcs,
			eligible,
			allow_tier2,
			working_active,
			working_superseded,
			mid,
			ceiling,
			change_template,
		) {
			best = found;
			lo = mid;
		} else {
			hi = mid;
		}
	}
	Some(best)
}

fn try_rate_before_shrink(
	input: &HtlcResolutionInput, htlcs: &[&HtlcCandidate], eligible: &PlannerCoins,
	working_active: &[LiveBumpTx], working_superseded: &[LiveBumpTx], estimates: FeeEstimates,
	config: CloseBumpConfig, change_template: ChangeTemplate, rep: Option<&LiveBumpTx>,
	rep_min_rate: u32, same_tip_target: Option<u32>, is_preimage: bool,
) -> Option<BuildPlan> {
	let n = htlcs.len();
	if n == 0 {
		return None;
	}
	let allow_t2 = is_preimage && !eligible.tier2.is_empty();
	let rep_txid = rep.map(|r| r.txid);

	let try_prefix =
		|k: usize, floor_override: Option<u32>, allow_tier2: bool| -> Option<BuildPlan> {
			let prefix = &htlcs[..k];
			let (target_e, ceiling) = htlc_batch_ceiling(
				&input.channel_type,
				prefix,
				input.commitment_htlc_count,
				estimates,
				config,
			);
			if ceiling < FEERATE_FLOOR_SATS_PER_KW {
				return None;
			}
			let wanted = if let Some(rep) = rep {
				if let Some(same_tip_e) = same_tip_target {
					same_tip_e
				} else {
					let bump = (rep.rate_kwu / 4).max(INCREMENTAL_RELAY_FEE_RATE_KWU);
					let stepped = rep.rate_kwu.saturating_add(bump);
					target_e.max(stepped.min(4u32.saturating_mul(target_e))).max(rep_min_rate)
				}
			} else {
				target_e
			};
			let capped = wanted.min(ceiling);
			if rep.is_some() && capped < rep_min_rate {
				return None;
			}
			let low_rate = floor_override.unwrap_or_else(|| estimates.low_kwu.min(ceiling));
			let min_rate = low_rate.max(rep_min_rate).max(FEERATE_FLOOR_SATS_PER_KW);
			let high_rate = capped.max(if allow_tier2 && rep.is_none() { 0 } else { min_rate });
			let effective_high =
				if allow_tier2 && rep.is_none() { capped } else { high_rate.min(ceiling) };
			if min_rate > ceiling || min_rate > effective_high {
				return None;
			}
			let (rate, selected_coins, change_sat) = max_affordable_htlc(
				&input.channel_type,
				prefix,
				eligible,
				allow_tier2,
				working_active,
				working_superseded,
				min_rate,
				effective_high,
				ceiling,
				change_template,
			)?;
			Some(BuildPlan {
				target_feerate_sat_per_1000_weight: rate,
				selected_coins,
				change_sat,
				covered_outpoints: prefix.iter().map(|h| h.outpoint).collect(),
				descriptor_indices: prefix.iter().map(|h| h.index).collect(),
				preferred_rep_txid: rep_txid,
			})
		};

	if let Some(plan) = try_prefix(n, None, false) {
		return Some(plan);
	}
	if allow_t2 {
		if let Some(plan) = try_prefix(n, None, true) {
			return Some(plan);
		}
	}
	for k in (1..n).rev() {
		if let Some(plan) = try_prefix(k, None, false) {
			return Some(plan);
		}
		if allow_t2 {
			if let Some(plan) = try_prefix(k, None, true) {
				return Some(plan);
			}
		}
	}
	if let Some(plan) = try_prefix(1, Some(FEERATE_FLOOR_SATS_PER_KW), false) {
		return Some(plan);
	}
	if allow_t2 {
		if let Some(plan) = try_prefix(1, Some(FEERATE_FLOOR_SATS_PER_KW), true) {
			return Some(plan);
		}
	}
	None
}

fn remove_replaced_from_active(working_active: &mut Vec<LiveBumpTx>, plan: &BuildPlan) {
	let covered: HashSet<OutPoint> = plan.covered_outpoints.iter().copied().collect();
	let used_wallet: HashSet<OutPoint> = plan.selected_coins.iter().copied().collect();
	working_active.retain(|tx| {
		!tx.non_wallet_inputs.iter().any(|o| covered.contains(o))
			&& !tx.wallet_inputs.iter().any(|o| used_wallet.contains(o))
	});
}

fn partition_htlc_batches<'a>(
	channel_type: &ChannelTypeFeatures, htlcs: &[&'a HtlcCandidate],
) -> Vec<Vec<&'a HtlcCandidate>> {
	let max_w = max_htlc_tx_weight(channel_type);
	let limit = max_w.saturating_sub(USER_COINS_WEIGHT_BUDGET);
	let mut batches: Vec<Vec<&'a HtlcCandidate>> = Vec::new();
	let mut current: Vec<&'a HtlcCandidate> = Vec::new();
	let mut current_sum = 0u64;
	for &htlc in htlcs {
		if !current.is_empty() && current_sum.saturating_add(htlc.pair_weight_wu) >= limit {
			batches.push(std::mem::take(&mut current));
			current_sum = 0;
		}
		current_sum = current_sum.saturating_add(htlc.pair_weight_wu);
		current.push(htlc);
	}
	if !current.is_empty() {
		batches.push(current);
	}
	batches
}

struct UncoveredPreimageGroup {
	outpoints: Vec<OutPoint>,
	min_cltv_expiry: u32,
	fee_sat: u64,
	rate_kwu: u32,
}

fn uncovered_fundable_preimage_groups(
	channel_id: ChannelId, channel_type: &ChannelTypeFeatures,
	all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>, working_active: &[LiveBumpTx],
	covered_outpoints: &HashSet<OutPoint>, commitment_htlc_count: usize, estimates: FeeEstimates,
	config: CloseBumpConfig,
) -> Vec<UncoveredPreimageGroup> {
	let active_non_wallet: HashSet<OutPoint> =
		working_active.iter().flat_map(|tx| tx.non_wallet_inputs.iter().copied()).collect();
	let pair_weight = aggregated_htlc_success_input_output_pair_weight(channel_type);
	let mut groups: HashMap<_, (Vec<OutPoint>, u64, u32)> = HashMap::new();
	for (outpoint, (claim_channel, claim)) in all_open_claims {
		if *claim_channel != channel_id || claim.confirmed_spend.is_some() {
			continue;
		}
		if active_non_wallet.contains(outpoint) || covered_outpoints.contains(outpoint) {
			continue;
		}
		if let OpenBumpClaimKind::HolderHtlc { has_preimage: true, cltv_expiry, amount_sat } =
			claim.kind
		{
			let key = claim.claim_id.ok_or(*outpoint);
			let entry = groups.entry(key).or_insert_with(|| (Vec::new(), 0u64, u32::MAX));
			entry.0.push(*outpoint);
			entry.1 = entry.1.saturating_add(amount_sat);
			entry.2 = entry.2.min(cltv_expiry);
		}
	}
	let four_e = 4u32.saturating_mul(estimates.urgent_kwu);
	let user_cap = if config.allow_above_limit_for_claimed_htlcs {
		four_e
	} else {
		effective_limit(config).min(four_e)
	};
	groups
		.into_values()
		.filter_map(|(outpoints, total_sat, min_cltv_expiry)| {
			let value_ceiling = htlc_value_ceiling_kwu_for_channel(
				channel_type,
				true,
				total_sat,
				outpoints.len(),
				commitment_htlc_count,
			);
			let group_ceiling = user_cap.min(value_ceiling);
			if group_ceiling < FEERATE_FLOOR_SATS_PER_KW {
				return None;
			}
			let rate = estimates.urgent_kwu.min(group_ceiling);
			let est_weight =
				TX_OVERHEAD_WEIGHT + P2WPKH_INPUT_WEIGHT + pair_weight * outpoints.len() as u64;
			Some(UncoveredPreimageGroup {
				outpoints,
				min_cltv_expiry,
				fee_sat: fee_for_weight(rate, est_weight),
				rate_kwu: rate,
			})
		})
		.collect()
}

fn can_fund_fee_with_coins(coins: &[&PlannerCoin], fee_sat: u64, rate_kwu: u32) -> Option<usize> {
	let mut order: Vec<(usize, &PlannerCoin)> = coins.iter().copied().enumerate().collect();
	order.sort_by(|(_, a), (_, b)| {
		b.value_sat.cmp(&a.value_sat).then_with(|| a.outpoint.cmp(&b.outpoint))
	});
	let (idx, coin) = order.into_iter().next()?;
	let spend_fee = fee_for_weight(rate_kwu, BASE_INPUT_WEIGHT + coin.satisfaction_weight);
	if coin.value_sat >= fee_sat.saturating_add(spend_fee) {
		return Some(idx);
	}
	None
}

fn can_fund_both_simultaneously(
	free_coins: &[PlannerCoin], fee_a: u64, rate_a: u32, fee_b: u64, rate_b: u32,
) -> bool {
	if free_coins.len() < 2 {
		return false;
	}
	let try_order = |first_fee: u64, first_rate: u32, second_fee: u64, second_rate: u32| -> bool {
		let mut sorted: Vec<&PlannerCoin> = free_coins.iter().collect();
		sorted.sort_by(|a, b| {
			b.value_sat.cmp(&a.value_sat).then_with(|| a.outpoint.cmp(&b.outpoint))
		});
		let mut taken = vec![false; sorted.len()];
		let mut acc_a = 0u64;
		let mut total_spend_a = first_fee;
		let mut used_a = false;
		for (i, coin) in sorted.iter().enumerate() {
			acc_a = acc_a.saturating_add(coin.value_sat);
			total_spend_a = total_spend_a.saturating_add(fee_for_weight(
				first_rate,
				BASE_INPUT_WEIGHT + coin.satisfaction_weight,
			));
			taken[i] = true;
			used_a = true;
			if acc_a >= total_spend_a {
				break;
			}
		}
		if !used_a || acc_a < total_spend_a {
			return false;
		}
		let remaining: Vec<&PlannerCoin> =
			sorted.into_iter().enumerate().filter_map(|(i, c)| (!taken[i]).then_some(c)).collect();
		if remaining.is_empty() {
			return false;
		}
		if can_fund_fee_with_coins(&remaining, second_fee, second_rate).is_some() {
			return true;
		}
		let mut acc_b = 0u64;
		let mut total_spend_b = second_fee;
		for coin in remaining {
			acc_b = acc_b.saturating_add(coin.value_sat);
			total_spend_b = total_spend_b.saturating_add(fee_for_weight(
				second_rate,
				BASE_INPUT_WEIGHT + coin.satisfaction_weight,
			));
			if acc_b >= total_spend_b {
				return true;
			}
		}
		false
	};
	try_order(fee_a, rate_a, fee_b, rate_b) || try_order(fee_b, rate_b, fee_a, rate_a)
}

/// Pure two-step multi-action planner for `BumpTransactionEvent::HTLCResolution`.
///
/// `eligible_for` returns the eligible coins against the current working `active_live_bump_txs`
/// for `(allowed_own_outpoints, event_used_coins, preimage_channel_id, rep_wallet_inputs)`.
pub(crate) fn plan_htlc_resolution<F>(
	input: &HtlcResolutionInput, all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
	active_live_bump_txs: &[LiveBumpTx], canonical_superseded_bump_txs: &[LiveBumpTx],
	estimates: FeeEstimates, config: CloseBumpConfig, change_template: ChangeTemplate,
	last_stepped_tip: &HashMap<OutPoint, u32>, current_tip: u32, eligible_for: F,
) -> Plan
where
	F: Fn(
		&[LiveBumpTx],
		&HashSet<OutPoint>,
		&HashSet<OutPoint>,
		Option<ChannelId>,
		&HashSet<OutPoint>,
	) -> PlannerCoins,
{
	let mut candidates: Vec<&HtlcCandidate> = input.candidates.iter().collect();
	candidates.sort_by(|a, b| {
		b.amount_msat.cmp(&a.amount_msat).then_with(|| a.outpoint.cmp(&b.outpoint))
	});
	let event_outpoints: HashSet<OutPoint> = candidates.iter().map(|c| c.outpoint).collect();

	let mut working_active: Vec<LiveBumpTx> = active_live_bump_txs.to_vec();
	let mut working_superseded: Vec<LiveBumpTx> = canonical_superseded_bump_txs.to_vec();
	let mut event_used_coins: HashSet<OutPoint> = HashSet::new();
	let mut covered_outpoints: HashSet<OutPoint> = HashSet::new();
	let mut actions: Vec<BumpAction> = Vec::new();

	let live_reps: Vec<LiveBumpTx> = working_active
		.iter()
		.filter(|live| live.non_wallet_inputs.iter().any(|o| event_outpoints.contains(o)))
		.cloned()
		.collect();

	for rep in live_reps {
		let rep_outpoints_set: HashSet<OutPoint> = rep.non_wallet_inputs.iter().copied().collect();
		let rep_wallet_set: HashSet<OutPoint> = rep.wallet_inputs.iter().copied().collect();
		let rep_outpoints: Vec<OutPoint> = rep.non_wallet_inputs.clone();
		let rep_candidates: Vec<&HtlcCandidate> = candidates
			.iter()
			.copied()
			.filter(|c| rep_outpoints_set.contains(&c.outpoint))
			.collect();
		if rep_candidates.is_empty() {
			continue;
		}
		let is_preimage = rep_candidates.iter().any(|c| c.has_preimage);
		let (target_e, ceiling) = htlc_batch_ceiling(
			&input.channel_type,
			&rep_candidates,
			input.commitment_htlc_count,
			estimates,
			config,
		);
		let rep_superseded =
			replaced_txs_for_outpoints(&working_superseded, &rep_outpoints_set, &rep_wallet_set);
		let rep_floors = replacement_floors_combined(&[&rep], &rep_superseded, &[]);
		let same_tip = rep_outpoints.iter().all(|o| last_stepped_tip.get(o) == Some(&current_tip));
		let min_step = rep_floors.min_replace_rate;
		let (wanted, same_tip_target) = if same_tip {
			if target_e >= min_step {
				(target_e, Some(target_e))
			} else {
				actions.push(BumpAction::Rebroadcast {
					tx: rep.tx.clone(),
					covered_outpoints: rep_outpoints.clone(),
					at_ceiling: false,
				});
				covered_outpoints.extend(rep_outpoints);
				event_used_coins.extend(rep.wallet_inputs);
				continue;
			}
		} else {
			let bump = (rep.rate_kwu / 4).max(INCREMENTAL_RELAY_FEE_RATE_KWU);
			let stepped = rep.rate_kwu.saturating_add(bump);
			(target_e.max(stepped.min(4u32.saturating_mul(target_e))).max(min_step), None)
		};
		if wanted.min(ceiling) < min_step {
			actions.push(BumpAction::Rebroadcast {
				tx: rep.tx.clone(),
				covered_outpoints: rep_outpoints.clone(),
				at_ceiling: true,
			});
			covered_outpoints.extend(rep_outpoints);
			event_used_coins.extend(rep.wallet_inputs);
			continue;
		}

		let eligible = eligible_for(
			&working_active,
			&rep_outpoints_set,
			&event_used_coins,
			is_preimage.then_some(input.channel_id),
			&rep_wallet_set,
		);
		if let Some(plan) = try_rate_before_shrink(
			input,
			&rep_candidates,
			&eligible,
			&working_active,
			&working_superseded,
			estimates,
			config,
			change_template,
			Some(&rep),
			min_step,
			same_tip_target,
			is_preimage,
		) {
			remove_replaced_from_active(&mut working_active, &plan);
			remove_replaced_from_active(&mut working_superseded, &plan);
			covered_outpoints.extend(plan.covered_outpoints.iter().copied());
			event_used_coins.extend(plan.selected_coins.iter().copied());
			actions.push(BumpAction::Build(plan));
		} else {
			actions.push(BumpAction::Rebroadcast {
				tx: rep.tx.clone(),
				covered_outpoints: rep_outpoints.clone(),
				at_ceiling: false,
			});
			covered_outpoints.extend(rep_outpoints);
			event_used_coins.extend(rep.wallet_inputs);
		}
	}

	let remaining: Vec<&HtlcCandidate> =
		candidates.into_iter().filter(|c| !covered_outpoints.contains(&c.outpoint)).collect();
	if remaining.is_empty() {
		return Plan { actions };
	}

	let is_preimage = remaining.iter().any(|c| c.has_preimage);
	let remaining_outpoints: HashSet<OutPoint> = remaining.iter().map(|c| c.outpoint).collect();
	let uncovered_preimage = uncovered_fundable_preimage_groups(
		input.channel_id,
		&input.channel_type,
		all_open_claims,
		&working_active,
		&covered_outpoints,
		input.commitment_htlc_count,
		estimates,
		config,
	);
	let empty_set = HashSet::new();
	let free_coins =
		eligible_for(&working_active, &empty_set, &event_used_coins, None, &empty_set).tier1;

	let (rem_e, rem_ceiling) = htlc_batch_ceiling(
		&input.channel_type,
		&remaining,
		input.commitment_htlc_count,
		estimates,
		config,
	);
	let rem_rate = rem_e.min(rem_ceiling).max(FEERATE_FLOOR_SATS_PER_KW);
	let rem_est_weight = TX_OVERHEAD_WEIGHT
		+ P2WPKH_INPUT_WEIGHT
		+ remaining.iter().fold(0u64, |acc, h| acc.saturating_add(h.pair_weight_wu));
	let rem_est_fee = fee_for_weight(rem_rate, rem_est_weight);

	if !is_preimage {
		if !uncovered_preimage.is_empty() {
			let preimage_fee =
				uncovered_preimage.iter().fold(0u64, |acc, g| acc.saturating_add(g.fee_sat));
			let preimage_rate =
				uncovered_preimage.iter().map(|g| g.rate_kwu).max().unwrap_or(estimates.urgent_kwu);
			if !can_fund_both_simultaneously(
				&free_coins,
				preimage_fee,
				preimage_rate,
				rem_est_fee,
				rem_rate,
			) {
				return Plan { actions };
			}
		}
	} else {
		let this_min_expiry = remaining.iter().map(|c| c.cltv_expiry).min().unwrap_or(0);
		if this_min_expiry > current_tip.saturating_add(PREIMAGE_DEADLINE_BLOCKS) {
			let earlier: Option<(u64, u32)> = uncovered_preimage
				.iter()
				.filter(|g| {
					g.min_cltv_expiry < this_min_expiry
						&& g.outpoints.iter().all(|o| !remaining_outpoints.contains(o))
				})
				.fold(None, |acc, g| {
					let (sum, max_r) = acc.unwrap_or((0, 0));
					Some((sum.saturating_add(g.fee_sat), max_r.max(g.rate_kwu)))
				});
			if let Some((earlier_fee, earlier_rate)) = earlier {
				if !can_fund_both_simultaneously(
					&free_coins,
					earlier_fee,
					earlier_rate,
					rem_est_fee,
					rem_rate,
				) {
					return Plan { actions };
				}
			}
		}
	}

	for batch in partition_htlc_batches(&input.channel_type, &remaining) {
		let batch_outpoints: HashSet<OutPoint> = batch.iter().map(|c| c.outpoint).collect();
		let eligible = eligible_for(
			&working_active,
			&batch_outpoints,
			&event_used_coins,
			is_preimage.then_some(input.channel_id),
			&empty_set,
		);
		if let Some(plan) = try_rate_before_shrink(
			input,
			&batch,
			&eligible,
			&working_active,
			&working_superseded,
			estimates,
			config,
			change_template,
			None,
			0,
			None,
			is_preimage,
		) {
			remove_replaced_from_active(&mut working_active, &plan);
			remove_replaced_from_active(&mut working_superseded, &plan);
			event_used_coins.extend(plan.selected_coins.iter().copied());
			actions.push(BumpAction::Build(plan));
		}
	}

	Plan { actions }
}

/// One uncovered waiting claim unit evaluated by [`plan_close_bump_funding_needed`].
pub(crate) enum FundingClaimUnit {
	ChannelClose {
		input: ChannelCloseInput,
		conflicting_rounds: Vec<ConflictingRound>,
		eligible: PlannerCoins,
		current_tip: u32,
	},
	HtlcResolution {
		input: HtlcResolutionInput,
		unit_id: usize,
		current_tip: u32,
	},
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnitOutcome {
	/// Minimum `target_feerate_sat_per_1000_weight` across all `Build` actions in the plan.
	rate_kwu: u32,
	htlcs_covered: usize,
	/// True for HTLC units and for `ChannelClose` units with `claimed_inbound_htlc_count == 0`;
	/// for `ChannelClose` with claimed inbound HTLCs, true iff
	/// `change_sat >= fee_for_weight(rate_kwu, claims_reserve_weight(..))`.
	claim_reserve_held: bool,
}

impl UnitOutcome {
	fn meets_target(self, target: Self, low_rate_kwu: u32) -> bool {
		self.claim_reserve_held >= target.claim_reserve_held
			&& ((self.htlcs_covered >= target.htlcs_covered && self.rate_kwu >= target.rate_kwu)
				|| (self.htlcs_covered > target.htlcs_covered && self.rate_kwu >= low_rate_kwu))
	}
}

fn synthetic_coin_outpoint() -> OutPoint {
	OutPoint::new(bitcoin::Txid::all_zeros(), u32::MAX)
}

fn with_consumed_and_deposit(
	base: &PlannerCoins, consumed: &HashSet<OutPoint>, deposit_sat: Option<u64>,
) -> PlannerCoins {
	let keep = |coin: &PlannerCoin| !consumed.contains(&coin.outpoint);
	let mut tier1: Vec<PlannerCoin> = base.tier1.iter().filter(|c| keep(c)).cloned().collect();
	if let Some(value_sat) = deposit_sat {
		tier1.push(PlannerCoin {
			outpoint: synthetic_coin_outpoint(),
			value_sat,
			satisfaction_weight: P2WPKH_SATISFACTION_WEIGHT,
		});
	}
	let tier2: Vec<PlannerCoin> = base.tier2.iter().filter(|c| keep(c)).cloned().collect();
	let mandatory: HashSet<OutPoint> =
		base.mandatory.iter().copied().filter(|op| !consumed.contains(op)).collect();
	PlannerCoins { tier1, tier2, mandatory }
}

fn close_unit_outcome(input: &ChannelCloseInput, plan: &Plan) -> Option<UnitOutcome> {
	let mut builds = plan.actions.iter().filter_map(|action| match action {
		BumpAction::Build(bp) => Some(bp),
		_ => None,
	});
	let first = builds.next()?;
	let mut rate_kwu = first.target_feerate_sat_per_1000_weight;
	let mut all_builds = vec![first];
	for bp in builds {
		rate_kwu = rate_kwu.min(bp.target_feerate_sat_per_1000_weight);
		all_builds.push(bp);
	}
	let claim_reserve_held = if input.claimed_inbound_htlc_count == 0 {
		true
	} else {
		let reserve = fee_for_weight(
			rate_kwu,
			claims_reserve_weight(&input.channel_type, input.claimed_inbound_htlc_count),
		);
		all_builds.iter().all(|bp| bp.change_sat.is_some_and(|c| c >= reserve))
	};
	Some(UnitOutcome { rate_kwu, htlcs_covered: 0, claim_reserve_held })
}

fn htlc_unit_outcome(plan: &Plan) -> Option<UnitOutcome> {
	let mut rate_kwu: Option<u32> = None;
	let mut htlcs_covered = 0usize;
	for action in &plan.actions {
		if let BumpAction::Build(bp) = action {
			rate_kwu = Some(rate_kwu.map_or(bp.target_feerate_sat_per_1000_weight, |cur| {
				cur.min(bp.target_feerate_sat_per_1000_weight)
			}));
			htlcs_covered = htlcs_covered.saturating_add(bp.covered_outpoints.len());
		}
	}
	Some(UnitOutcome { rate_kwu: rate_kwu?, htlcs_covered, claim_reserve_held: true })
}

fn plan_has_build(plan: &Plan) -> bool {
	plan.actions.iter().any(|a| matches!(a, BumpAction::Build(_)))
}

fn synthetic_has_change(plan: &Plan) -> bool {
	let syn = synthetic_coin_outpoint();
	plan.actions.iter().any(|a| {
		matches!(a, BumpAction::Build(bp) if bp.selected_coins.contains(&syn) && bp.change_sat.is_some())
	})
}

/// Finds a deposit in `lo..=hi` on the with-change branch satisfying `eval(d).0`.
/// Every deposit at or above a with-change build also builds, avoiding no-change dead zones.
fn find_upward_closed_threshold(
	lo: u64, hi: u64, mut eval: impl FnMut(u64) -> (bool, bool),
) -> u64 {
	let (mut a, mut b) = (lo, hi);
	while a < b {
		let mid = a + (b - a) / 2;
		let (ok, has_change) = eval(mid);
		if ok && has_change {
			b = mid;
		} else {
			a = mid + 1;
		}
	}
	a
}

/// Computes confirmed deposit amounts needed for uncovered waiting close or HTLC claims by
/// invoking the real planner over each unit in caller-provided deterministic sorted order.
pub(crate) fn plan_close_bump_funding_needed<F>(
	units: &[FundingClaimUnit], all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
	active_live_bump_txs: &[LiveBumpTx], canonical_superseded_bump_txs: &[LiveBumpTx],
	estimates: FeeEstimates, config: CloseBumpConfig, change_template: ChangeTemplate,
	unconfirmed_coins_sat: u64, eligible_for: F,
) -> Option<CloseBumpFundingNeeded>
where
	F: Fn(
		usize,
		&[LiveBumpTx],
		&HashSet<OutPoint>,
		Option<ChannelId>,
		&HashSet<OutPoint>,
	) -> PlannerCoins,
{
	let empty_stepped = HashMap::new();
	let active_non_wallet: HashSet<OutPoint> =
		active_live_bump_txs.iter().flat_map(|tx| tx.non_wallet_inputs.iter().copied()).collect();
	let mut consumed_coins: HashSet<OutPoint> = HashSet::new();
	let mut total_min_shortfall = 0u64;
	let mut total_rec_shortfall = 0u64;

	for unit in units {
		match unit {
			FundingClaimUnit::ChannelClose { input, conflicting_rounds, eligible, current_tip } => {
				let eval_close = |deposit: Option<u64>| {
					let coins = with_consumed_and_deposit(eligible, &consumed_coins, deposit);
					plan_channel_close(
						input,
						active_live_bump_txs,
						canonical_superseded_bump_txs,
						conflicting_rounds,
						&coins,
						estimates,
						config,
						change_template,
						&empty_stepped,
						*current_tip,
					)
				};
				let base_plan = eval_close(None);
				if !base_plan.actions.is_empty() {
					for action in base_plan.actions {
						if let BumpAction::Build(bp) = action {
							consumed_coins.extend(bp.selected_coins);
						}
					}
					continue;
				}
				let probe_plan = eval_close(Some(MAX_PROBE_SAT));
				let Some(target) = close_unit_outcome(input, &probe_plan) else {
					continue;
				};
				let min_shortfall = find_upward_closed_threshold(1, MAX_PROBE_SAT, |d| {
					let plan = eval_close(Some(d));
					(plan_has_build(&plan), synthetic_has_change(&plan))
				});
				let rec_shortfall =
					find_upward_closed_threshold(min_shortfall, MAX_PROBE_SAT, |d| {
						let plan = eval_close(Some(d));
						let ok = close_unit_outcome(input, &plan)
							.is_some_and(|o| o.meets_target(target, estimates.low_kwu));
						(ok, synthetic_has_change(&plan))
					});
				total_min_shortfall = total_min_shortfall.saturating_add(min_shortfall);
				total_rec_shortfall = total_rec_shortfall.saturating_add(rec_shortfall);
				consumed_coins.extend(eligible.tier1.iter().map(|c| c.outpoint));
			},
			FundingClaimUnit::HtlcResolution { input, unit_id, current_tip } => {
				// Filter already-covered and confirmed candidates while keeping commitment_htlc_count
				// from the full set so a partly covered batch cannot mask uncovered HTLCs.
				let filtered_candidates: Vec<HtlcCandidate> = input
					.candidates
					.iter()
					.filter(|c| {
						!active_non_wallet.contains(&c.outpoint)
							&& all_open_claims
								.get(&c.outpoint)
								.map_or(true, |(_, claim)| claim.confirmed_spend.is_none())
					})
					.cloned()
					.collect();
				if filtered_candidates.is_empty() {
					continue;
				}
				let filtered_input = HtlcResolutionInput {
					channel_id: input.channel_id,
					channel_type: input.channel_type.clone(),
					candidates: filtered_candidates,
					commitment_htlc_count: input.commitment_htlc_count,
				};
				let is_preimage = filtered_input.candidates.iter().any(|c| c.has_preimage);
				let eval_htlc = |deposit: Option<u64>| {
					plan_htlc_resolution(
						&filtered_input,
						all_open_claims,
						active_live_bump_txs,
						canonical_superseded_bump_txs,
						estimates,
						config,
						change_template,
						&empty_stepped,
						*current_tip,
						|working_active,
						 allowed_own,
						 event_used,
						 preimage_channel_id,
						 rep_wallet| {
							let mut combined_consumed = consumed_coins.clone();
							combined_consumed.extend(event_used.iter().copied());
							let base = eligible_for(
								*unit_id,
								working_active,
								allowed_own,
								preimage_channel_id,
								rep_wallet,
							);
							with_consumed_and_deposit(&base, &combined_consumed, deposit)
						},
					)
				};
				let base_plan = eval_htlc(None);
				if !base_plan.actions.is_empty() {
					for action in base_plan.actions {
						if let BumpAction::Build(bp) = action {
							consumed_coins.extend(bp.selected_coins);
						}
					}
					continue;
				}
				let probe_plan = eval_htlc(Some(MAX_PROBE_SAT));
				let Some(target) = htlc_unit_outcome(&probe_plan) else {
					continue;
				};
				let min_shortfall = find_upward_closed_threshold(1, MAX_PROBE_SAT, |d| {
					let plan = eval_htlc(Some(d));
					(plan_has_build(&plan), synthetic_has_change(&plan))
				});
				let rec_shortfall =
					find_upward_closed_threshold(min_shortfall, MAX_PROBE_SAT, |d| {
						let plan = eval_htlc(Some(d));
						let ok = htlc_unit_outcome(&plan)
							.is_some_and(|o| o.meets_target(target, estimates.low_kwu));
						(ok, synthetic_has_change(&plan))
					});
				total_min_shortfall = total_min_shortfall.saturating_add(min_shortfall);
				total_rec_shortfall = total_rec_shortfall.saturating_add(rec_shortfall);
				let all_own: HashSet<OutPoint> =
					filtered_input.candidates.iter().map(|c| c.outpoint).collect();
				let empty_set = HashSet::new();
				let usable = eligible_for(
					*unit_id,
					active_live_bump_txs,
					&all_own,
					is_preimage.then_some(filtered_input.channel_id),
					&empty_set,
				);
				consumed_coins.extend(usable.tier1.iter().map(|c| c.outpoint));
				if is_preimage {
					consumed_coins.extend(usable.tier2.iter().map(|c| c.outpoint));
				}
			},
		}
	}

	if total_min_shortfall == 0 {
		return None;
	}
	let min_sat = total_min_shortfall.max(MIN_DEPOSIT_DUST_SAT);
	let recommended_sat = total_rec_shortfall.max(min_sat);
	Some(CloseBumpFundingNeeded { min_sat, recommended_sat, unconfirmed_coins_sat })
}

#[cfg(test)]
mod tests {
	use bitcoin::absolute::LockTime;
	use bitcoin::hashes::Hash;
	use bitcoin::transaction::Version;
	use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};
	use lightning::chain::ClaimId;
	use lightning::ln::chan_utils::{
		aggregated_htlc_timeout_input_output_pair_weight,
		HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT, HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT,
	};

	use super::*;

	fn outpoint(tx_byte: u8, vout: u32) -> OutPoint {
		OutPoint::new(Txid::from_byte_array([tx_byte; 32]), vout)
	}

	fn coin(tx_byte: u8, vout: u32, value_sat: u64) -> PlannerCoin {
		// P2WPKH satisfaction weight with grind_signatures disabled: 4 + (1 + 1 + 72 + 1 + 33).
		PlannerCoin { outpoint: outpoint(tx_byte, vout), value_sat, satisfaction_weight: 112 }
	}

	fn p2wpkh_change() -> ChangeTemplate {
		let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]));
		ChangeTemplate {
			output_weight_wu: TxOut { value: Amount::ZERO, script_pubkey: spk.clone() }
				.weight()
				.to_wu(),
			dust_sat: spk.minimal_non_dust().to_sat(),
		}
	}

	fn dummy_tx(non_wallet: &[OutPoint], wallet: &[OutPoint], tag: u8) -> Transaction {
		let mut input = Vec::new();
		for op in non_wallet.iter().chain(wallet.iter()) {
			input.push(TxIn {
				previous_output: *op,
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
				witness: Witness::new(),
			});
		}
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input,
			output: vec![TxOut {
				value: Amount::from_sat(10_000 + u64::from(tag)),
				script_pubkey: ScriptBuf::new_op_return([]),
			}],
		}
	}

	fn live_tx(
		tag: u8, non_wallet: Vec<OutPoint>, wallet: Vec<OutPoint>, fee_sat: u64, rate_kwu: u32,
		child_rate_kwu: u32,
	) -> LiveBumpTx {
		let tx = dummy_tx(&non_wallet, &wallet, tag);
		LiveBumpTx {
			txid: tx.compute_txid(),
			tx,
			wallet_inputs: wallet,
			non_wallet_inputs: non_wallet,
			fee_sat,
			weight_wu: 1_000,
			rate_kwu,
			child_rate_kwu,
		}
	}

	fn htlc_candidate(
		index: usize, tx_byte: u8, vout: u32, has_preimage: bool, amount_msat: u64,
		cltv_expiry: u32,
	) -> HtlcCandidate {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let pair_weight_wu = if has_preimage {
			aggregated_htlc_success_input_output_pair_weight(&ch_type)
		} else {
			aggregated_htlc_timeout_input_output_pair_weight(&ch_type)
		};
		let sat_w = EMPTY_SCRIPT_SIG_WEIGHT
			+ if has_preimage {
				HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT
			} else {
				HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT
			};
		let value_sat = amount_msat / 1000;
		HtlcCandidate {
			index,
			outpoint: outpoint(tx_byte, vout),
			amount_msat,
			cltv_expiry,
			has_preimage,
			input_value_sat: value_sat,
			output_value_sat: value_sat,
			output_weight_wu: 172,
			satisfaction_weight: sat_w,
			pair_weight_wu,
		}
	}

	fn close_input(
		channel_type: ChannelTypeFeatures, claimed_count: usize, claimed_msat: u64,
	) -> ChannelCloseInput {
		ChannelCloseInput {
			channel_type,
			anchor_outpoint: outpoint(0xaa, 0),
			anchor_value_sat: 0,
			commitment_weight_wu: 800,
			commitment_fee_sat: 0,
			has_any_pending_htlcs: claimed_count > 0,
			claimed_inbound_htlc_count: claimed_count,
			claimed_inbound_htlc_sat_sum: claimed_msat / 1000,
		}
	}

	#[test]
	fn close_claimed_htlc_exception_and_shared_vs_alone_fallback() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let input = close_input(ch_type, 1, 50_000_000);
		let estimates = FeeEstimates::floored(5_000, 1_000, 500);
		let eligible = PlannerCoins {
			tier1: vec![coin(0x01, 0, 100_000)],
			tier2: Vec::new(),
			mandatory: HashSet::new(),
		};

		let cfg_no_exc = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(600),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let p_no_exc = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&eligible,
			estimates,
			cfg_no_exc,
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(p_no_exc.actions.len(), 1);
		match &p_no_exc.actions[0] {
			BumpAction::Build(bp) => assert_eq!(bp.target_feerate_sat_per_1000_weight, 600),
			other => panic!("expected Build, got {other:?}"),
		}

		let cfg_exc = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(600),
			allow_above_limit_for_claimed_htlcs: true,
		};
		let p_exc = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&eligible,
			estimates,
			cfg_exc,
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		match &p_exc.actions[0] {
			BumpAction::Build(bp) => {
				assert!(bp.target_feerate_sat_per_1000_weight > 600);
				assert!(bp.change_sat.is_some());
			},
			other => panic!("expected Build above cap, got {other:?}"),
		}

		// With only enough satoshis for the close alone (not the claim reserve), the close falls
		// back to spending without reserving change for claims, down to 253 sat/kWu.
		let small = PlannerCoins {
			tier1: vec![coin(0x01, 0, 800)],
			tier2: Vec::new(),
			mandatory: HashSet::new(),
		};
		let p_alone = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&small,
			estimates,
			cfg_exc,
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		match &p_alone.actions[0] {
			BumpAction::Build(bp) => {
				assert!(bp.target_feerate_sat_per_1000_weight >= FEERATE_FLOOR_SATS_PER_KW);
				assert!(bp.change_sat.is_none());
			},
			other => panic!("expected Build alone, got {other:?}"),
		}
	}

	#[test]
	fn direct_commitment_broadcast_for_keyed_no_coin_and_zero_fee_target_met() {
		let estimates = FeeEstimates::floored(5_000, 1_000, 500);
		let empty = PlannerCoins::default();

		let keyed =
			close_input(ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(), 0, 0);
		let keyed_plan = plan_channel_close(
			&keyed,
			&[],
			&[],
			&[],
			&empty,
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(
			keyed_plan.actions,
			vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::KeyedAnchorNoCoin
			)]
		);

		let zero_fee = close_input(ChannelTypeFeatures::anchors_zero_fee_commitments(), 0, 0);
		let zf_plan = plan_channel_close(
			&zero_fee,
			&[],
			&[],
			&[],
			&empty,
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert!(zf_plan.actions.is_empty());

		// A zero-fee commitment carrying trimmed-HTLC fee (200 / 724 WU = 276 sat/kWu >= 253)
		// must broadcast directly even with zero wallet coins.
		let mut zf_trimmed = close_input(ChannelTypeFeatures::anchors_zero_fee_commitments(), 0, 0);
		zf_trimmed.commitment_weight_wu = 724;
		zf_trimmed.commitment_fee_sat = 200;
		let trimmed_plan = plan_channel_close(
			&zf_trimmed,
			&[],
			&[],
			&[],
			&empty,
			FeeEstimates::floored(253, 253, 253),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(
			trimmed_plan.actions,
			vec![BumpAction::BroadcastCommitmentDirectly(DirectCommitmentReason::TargetAlreadyMet)]
		);

		// A zero-fee commitment carrying trimmed-HTLC fee (400 / 724 WU = 552 sat/kWu >= 253)
		// below target 1,000 broadcasts directly when no wallet coin can improve on its feerate.
		let mut zf_relayable =
			close_input(ChannelTypeFeatures::anchors_zero_fee_commitments(), 0, 0);
		zf_relayable.commitment_weight_wu = 724;
		zf_relayable.commitment_fee_sat = 400;
		let relayable_empty = plan_channel_close(
			&zf_relayable,
			&[],
			&[],
			&[],
			&empty,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(
			relayable_empty.actions,
			vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::CannotImproveOnCommitment
			)]
		);

		// A single 250-sat coin affords only (400 + 250) / (724 + 523) = 521 sat/kWu <= 552.
		let worse_coin = PlannerCoins {
			tier1: vec![coin(0x05, 0, 250)],
			tier2: Vec::new(),
			mandatory: HashSet::new(),
		};
		let relayable_worse_coin = plan_channel_close(
			&zf_relayable,
			&[],
			&[],
			&[],
			&worse_coin,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(
			relayable_worse_coin.actions,
			vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::CannotImproveOnCommitment
			)]
		);
	}

	#[test]
	fn close_replacement_accepts_no_change_when_child_own_rate_blocks_change() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let mut input = close_input(ch_type.clone(), 0, 0);
		input.commitment_weight_wu = 1_412;
		let u1 = coin(0x01, 0, 2_000);
		let u2 = coin(0x02, 0, 1_750);
		let rep = live_tx(1, vec![input.anchor_outpoint], vec![u1.outpoint], 2_000, 1_034, 3_825);
		let eligible = PlannerCoins {
			tier1: vec![u1.clone(), u2.clone()],
			tier2: Vec::new(),
			mandatory: HashSet::from([u1.outpoint]),
		};
		let change = p2wpkh_change();
		let w_op_return = close_child_weight(&ch_type, &[&u1, &u2], OP_RETURN_OUTPUT_WEIGHT);
		let w_change = close_child_weight(&ch_type, &[&u1, &u2], change.output_weight_wu);
		let min_child_rate = rep.child_rate_kwu + INCREMENTAL_RELAY_FEE_RATE_KWU;
		let floor_no_change = fee_for_weight(min_child_rate, w_op_return);
		let floor_change = fee_for_weight(min_child_rate, w_change);
		let available = u1.value_sat + u2.value_sat;
		assert_eq!(w_op_return, 795);
		assert_eq!(w_change, 875);
		assert!(available >= floor_no_change, "{available} < {floor_no_change}");
		assert!(
			available < floor_change + change.dust_sat,
			"{available} >= {}",
			floor_change + change.dust_sat
		);
		let pkg_rate = ((u1.value_sat + u2.value_sat) * 1_000).div_ceil(1_412 + w_op_return) as u32;
		let old_surplus_bound = change.dust_sat + fee_for_weight(pkg_rate, change.output_weight_wu);
		assert!(
			available - floor_no_change >= old_surplus_bound,
			"test must sit above the stale rate_kwu surplus bound {old_surplus_bound}"
		);

		let plan = plan_channel_close(
			&input,
			&[rep],
			&[],
			&[],
			&eligible,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			change,
			&HashMap::from([(input.anchor_outpoint, 100)]),
			101,
		);
		match &plan.actions[..] {
			[BumpAction::Build(bp)] => {
				assert_eq!(bp.selected_coins, vec![u1.outpoint, u2.outpoint]);
				assert_eq!(bp.change_sat, None);
			},
			other => panic!("expected no-change Build in child-own-rate gap, got {other:?}"),
		}
	}

	#[test]
	fn close_ceiling_1_to_249_gap_rebroadcasts_and_child_own_rate_floor_applies() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let input = close_input(ch_type, 0, 0);
		let rep =
			live_tx(1, vec![input.anchor_outpoint], vec![outpoint(0x01, 0)], 600, 1_000, 1_000);
		let eligible = PlannerCoins {
			tier1: vec![coin(0x01, 0, 100_000)],
			tier2: Vec::new(),
			mandatory: HashSet::from([outpoint(0x01, 0)]),
		};
		let estimates = FeeEstimates::floored(5_000, 2_000, 500);
		for cap in [1_001u32, 1_249u32] {
			let cfg = CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(cap),
				allow_above_limit_for_claimed_htlcs: false,
			};
			let plan = plan_channel_close(
				&input,
				std::slice::from_ref(&rep),
				&[],
				&[],
				&eligible,
				estimates,
				cfg,
				p2wpkh_change(),
				&HashMap::new(),
				101,
			);
			assert!(matches!(
				&plan.actions[..],
				[BumpAction::Rebroadcast { tx, at_ceiling: true, .. }] if tx.compute_txid() == rep.txid
			));
		}

		// Child's own rate floor rejects a replacement whose package rate meets 1250
		// when the previous child's own rate was much higher than the ceiling.
		let high_child_rep =
			live_tx(2, vec![input.anchor_outpoint], vec![outpoint(0x01, 0)], 1_000, 1_000, 5_000);
		let cfg = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(1_500),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let plan = plan_channel_close(
			&input,
			std::slice::from_ref(&high_child_rep),
			&[],
			&[],
			&eligible,
			estimates,
			cfg,
			p2wpkh_change(),
			&HashMap::new(),
			101,
		);
		assert!(matches!(
			&plan.actions[..],
			[BumpAction::Rebroadcast { tx, .. }] if tx.compute_txid() == high_child_rep.txid
		));
	}

	#[test]
	fn close_truc_child_weight_cap_with_many_small_coins() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let input = close_input(ch_type.clone(), 0, 0);
		// 20 coins of 1,000 sat at 10,000 sat/kWu: 13 coins weigh 3,787 WU (< 4,000);
		// adding a 14th reaches 4,059 WU, so removing the TRUC cap would select more than 13.
		let coins: Vec<PlannerCoin> = (0u8..20).map(|i| coin(0x50 + i, 0, 1_000)).collect();
		let eligible =
			PlannerCoins { tier1: coins.clone(), tier2: Vec::new(), mandatory: HashSet::new() };
		let estimates = FeeEstimates::floored(10_000, 10_000, 500);
		let plan = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&eligible,
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		match &plan.actions[0] {
			BumpAction::Build(bp) => {
				assert_eq!(bp.selected_coins.len(), 13);
				let selected: Vec<&PlannerCoin> = bp
					.selected_coins
					.iter()
					.map(|op| coins.iter().find(|c| c.outpoint == *op).unwrap())
					.collect();
				let out_w = if bp.change_sat.is_some() {
					p2wpkh_change().output_weight_wu
				} else {
					OP_RETURN_OUTPUT_WEIGHT
				};
				assert!(close_child_weight(&ch_type, &selected, out_w) < TRUC_CHILD_MAX_WEIGHT);
			},
			other => panic!("expected Build, got {other:?}"),
		}
	}

	#[test]
	fn htlc_no_change_rejects_surplus_when_weight_cap_blocks_change() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let candidates: Vec<HtlcCandidate> =
			(0..58).map(|i| htlc_candidate(i, 0xaa, i as u32, true, 50_000_000, 200)).collect();
		let coins: Vec<PlannerCoin> = (0u8..6).map(|i| coin(0x30 + i, 0, 7_900)).collect();
		let refs: Vec<&HtlcCandidate> = candidates.iter().collect();
		let coin_refs: Vec<&PlannerCoin> = coins.iter().collect();
		let change = p2wpkh_change();
		let w_no_change = htlc_tx_weight(&refs, &coin_refs, None);
		let w_with_change = htlc_tx_weight(&refs, &coin_refs, Some(change.output_weight_wu));
		assert!(w_no_change < TRUC_MAX_WEIGHT, "expected {w_no_change} < {TRUC_MAX_WEIGHT}");
		assert!(w_with_change >= TRUC_MAX_WEIGHT, "expected {w_with_change} >= {TRUC_MAX_WEIGHT}");

		let input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: candidates.clone(),
			commitment_htlc_count: 58,
		};
		let estimates = FeeEstimates::floored(1_000, 1_000, 500);
		let cfg = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(1_000),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let plan = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			&[],
			&[],
			estimates,
			cfg,
			change,
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: coins.clone(),
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		let bp = match &plan.actions[0] {
			BumpAction::Build(bp) => bp,
			other => panic!("expected Build, got {other:?}"),
		};
		assert_eq!(bp.change_sat, None);
		assert_eq!(bp.selected_coins.len(), 5);
		assert_eq!(bp.descriptor_indices.len(), 58);
		assert_eq!(bp.target_feerate_sat_per_1000_weight, 995);
		let sel_htlcs: Vec<&HtlcCandidate> =
			bp.descriptor_indices.iter().map(|&i| &candidates[i]).collect();
		let sel_coins: Vec<&PlannerCoin> = bp
			.selected_coins
			.iter()
			.map(|op| coins.iter().find(|c| c.outpoint == *op).unwrap())
			.collect();
		let w_change = htlc_tx_weight(&sel_htlcs, &sel_coins, Some(change.output_weight_wu));
		let available: u64 = sel_coins.iter().map(|c| c.value_sat).sum();
		let required_with_change = fee_for_weight(bp.target_feerate_sat_per_1000_weight, w_change);
		assert!(
			available < required_with_change.saturating_add(change.dust_sat),
			"available {available} must stay below change threshold {}",
			required_with_change.saturating_add(change.dust_sat)
		);
	}

	#[test]
	fn htlc_step_a_shrink_removes_rep_so_step_b_avoids_double_charging_fee() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let a = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let b = htlc_candidate(1, 0xaa, 2, true, 40_000_000, 200);
		// With u1 = 2_350 sat and rep_ab.fee = 2_000 sat, u1 covers {A} (~2_255) but not
		// {A, B} (~2_430), forcing the first pass to shrink {A, B} -> {A}.
		let u1 = coin(0x11, 0, 2_350);
		let u2 = coin(0x12, 0, 50_000);
		let rep_ab =
			live_tx(1, vec![a.outpoint, b.outpoint], vec![u1.outpoint], 2_000, 1_000, 1_000);

		let input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![a.clone(), b.clone()],
			commitment_htlc_count: 2,
		};
		let estimates = FeeEstimates::floored(1_400, 1_000, 500);

		// The representative pass sees only u1, shrinks {A, B} -> {A}, and removes rep_ab from
		// working_active; the uncovered pass then sees u2 with rep_ab already gone.
		let plan = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			std::slice::from_ref(&rep_ab),
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			101,
			|working_active, allowed_own, used, _preimage_ch, rep_wallet| {
				let pool: Vec<PlannerCoin> = if allowed_own.contains(&a.outpoint) {
					vec![u1.clone()]
				} else {
					assert!(
						working_active.iter().all(|tx| tx.txid != rep_ab.txid),
						"rep_ab must be removed from working_active before uncovered descriptors run"
					);
					vec![u1.clone(), u2.clone()]
				};
				let tier1: Vec<PlannerCoin> = pool
					.into_iter()
					.filter(|c| !used.contains(&c.outpoint))
					.filter(|c| {
						working_active
							.iter()
							.filter(|tx| tx.wallet_inputs.contains(&c.outpoint))
							.all(|tx| tx.non_wallet_inputs.iter().all(|o| allowed_own.contains(o)))
					})
					.collect();
				let mandatory = tier1
					.iter()
					.filter(|c| rep_wallet.contains(&c.outpoint))
					.map(|c| c.outpoint)
					.collect();
				PlannerCoins { tier1, tier2: Vec::new(), mandatory }
			},
		);

		assert_eq!(plan.actions.len(), 2);
		match (&plan.actions[0], &plan.actions[1]) {
			(BumpAction::Build(first), BumpAction::Build(second)) => {
				assert_eq!(first.covered_outpoints, vec![a.outpoint]);
				assert_eq!(first.selected_coins, vec![u1.outpoint]);
				assert_eq!(second.covered_outpoints, vec![b.outpoint]);
				assert_eq!(second.selected_coins, vec![u2.outpoint]);
				// The uncovered pass sees rep_ab removed, so it pays normal urgent rate.
				assert_eq!(second.target_feerate_sat_per_1000_weight, estimates.urgent_kwu);
			},
			other => panic!("expected two Build actions, got {other:?}"),
		}
	}

	#[test]
	fn htlc_partial_rebroadcast_and_two_disjoint_reps() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let a = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let b = htlc_candidate(1, 0xaa, 2, true, 40_000_000, 200);
		let c = htlc_candidate(2, 0xaa, 3, true, 30_000_000, 200);
		let u1 = coin(0x11, 0, 50_000);
		let u2 = coin(0x12, 0, 50_000);
		let rep_a = live_tx(1, vec![a.outpoint], vec![u1.outpoint], 1_500, 1_500, 1_500);
		let rep_bc =
			live_tx(2, vec![b.outpoint, c.outpoint], vec![u2.outpoint], 2_000, 1_500, 1_500);
		let all_coins = vec![u1.clone(), u2.clone()];

		let eligible_fn = |working_active: &[LiveBumpTx],
		                   allowed_own: &HashSet<OutPoint>,
		                   used: &HashSet<OutPoint>,
		                   _preimage_ch: Option<ChannelId>,
		                   rep_wallet: &HashSet<OutPoint>| {
			let tier1: Vec<PlannerCoin> = all_coins
				.iter()
				.filter(|cn| !used.contains(&cn.outpoint))
				.filter(|cn| {
					working_active
						.iter()
						.filter(|tx| tx.wallet_inputs.contains(&cn.outpoint))
						.all(|tx| tx.non_wallet_inputs.iter().all(|o| allowed_own.contains(o)))
				})
				.cloned()
				.collect();
			let mandatory = tier1
				.iter()
				.filter(|cn| rep_wallet.contains(&cn.outpoint))
				.map(|cn| cn.outpoint)
				.collect();
			PlannerCoins { tier1, tier2: Vec::new(), mandatory }
		};

		let input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![a.clone(), b.clone(), c.clone()],
			commitment_htlc_count: 3,
		};
		let last_tip = HashMap::from([(a.outpoint, 100), (b.outpoint, 100), (c.outpoint, 100)]);
		let estimates = FeeEstimates::floored(1_000, 1_000, 500);

		// Two live disjoint reps on same tip -> both rebroadcast.
		let both_rep = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			&[rep_a.clone(), rep_bc.clone()],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&last_tip,
			100,
			eligible_fn,
		);
		assert_eq!(both_rep.actions.len(), 2);
		assert!(
			matches!(&both_rep.actions[0], BumpAction::Rebroadcast { tx, .. } if tx.compute_txid() == rep_a.txid)
		);
		assert!(
			matches!(&both_rep.actions[1], BumpAction::Rebroadcast { tx, .. } if tx.compute_txid() == rep_bc.txid)
		);

		// Partial rebroadcast for rep_a + uncovered {B, C} -> [Rebroadcast(T_A), Build(T_BC)].
		let partial = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			std::slice::from_ref(&rep_a),
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&last_tip,
			100,
			eligible_fn,
		);
		assert_eq!(partial.actions.len(), 2);
		assert!(
			matches!(&partial.actions[0], BumpAction::Rebroadcast { tx, .. } if tx.compute_txid() == rep_a.txid)
		);
		match &partial.actions[1] {
			BumpAction::Build(bp) => {
				assert_eq!(bp.covered_outpoints, vec![b.outpoint, c.outpoint]);
				assert_eq!(bp.selected_coins, vec![u2.outpoint]);
			},
			other => panic!("expected Build for B,C, got {other:?}"),
		}
	}

	#[test]
	fn htlc_three_step_and_disjoint_fee_sum_floors() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let a = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let b = htlc_candidate(1, 0xaa, 2, true, 50_000_000, 200);
		let c = htlc_candidate(2, 0xaa, 3, true, 50_000_000, 200);
		let u1 = coin(0x11, 0, 50_000);
		let u2 = coin(0x12, 0, 1_400);
		let u3 = coin(0x13, 0, 1_400);
		let change = p2wpkh_change();
		let estimates = FeeEstimates::floored(1_000, 1_000, 500);
		let single_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type.clone(),
			candidates: vec![a.clone()],
			commitment_htlc_count: 1,
		};

		// Full T1 -> T2 -> T3 progression driven through plan_htlc_resolution.
		let p1 = plan_htlc_resolution(
			&single_input,
			&HashMap::new(),
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			change,
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		let bp1 = match &p1.actions[0] {
			BumpAction::Build(bp) => bp,
			other => panic!("expected T1 Build, got {other:?}"),
		};
		assert_eq!(bp1.target_feerate_sat_per_1000_weight, 1_000);
		let fee1 = u1.value_sat - bp1.change_sat.unwrap_or(0);
		let t1 = live_tx(1, vec![a.outpoint], vec![u1.outpoint], fee1, 1_000, 1_000);

		let p2 = plan_htlc_resolution(
			&single_input,
			&HashMap::new(),
			std::slice::from_ref(&t1),
			&[],
			estimates,
			CloseBumpConfig::default(),
			change,
			&HashMap::from([(a.outpoint, 100)]),
			101,
			|_, _, _, _, rep_wallet| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: rep_wallet.clone(),
			},
		);
		let bp2 = match &p2.actions[0] {
			BumpAction::Build(bp) => bp,
			other => panic!("expected T2 Build, got {other:?}"),
		};
		assert_eq!(bp2.target_feerate_sat_per_1000_weight, 1_250);
		let fee2 = u1.value_sat - bp2.change_sat.unwrap_or(0);
		let t2 = live_tx(2, vec![a.outpoint], vec![u1.outpoint], fee2, 1_250, 1_250);

		let p3 = plan_htlc_resolution(
			&single_input,
			&HashMap::new(),
			std::slice::from_ref(&t2),
			&[],
			estimates,
			CloseBumpConfig::default(),
			change,
			&HashMap::from([(a.outpoint, 101)]),
			102,
			|_, _, _, _, rep_wallet| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: rep_wallet.clone(),
			},
		);
		let bp3 = match &p3.actions[0] {
			BumpAction::Build(bp) => bp,
			other => panic!("expected T3 Build, got {other:?}"),
		};
		assert_eq!(bp3.target_feerate_sat_per_1000_weight, 1_562);
		let fee3 = u1.value_sat - bp3.change_sat.unwrap_or(0);
		let w3 = htlc_tx_weight(&[&a], &[&u1], bp3.change_sat.map(|_| change.output_weight_wu));
		assert!(fee3 >= fee2 + fee_for_weight(250, w3));
		assert!(
			fee3 < fee1 + fee2,
			"T3 replaces T2 at a single step rather than summing prior fees"
		);

		// Disjoint {T_A, T_B} preemption: at urgent = 1,300 sat/kWu with two 1,400-sat coins and
		// live fees of 1,200 each, summing both replaced fees leaves no room for change (using
		// max instead of sum would leave ~1,073 sat of change).
		let t_a = live_tx(3, vec![a.outpoint], vec![u2.outpoint], 1_200, 1_000, 1_000);
		let t_b = live_tx(4, vec![b.outpoint], vec![u3.outpoint], 1_200, 1_000, 1_000);
		let disjoint_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![c.clone()],
			commitment_htlc_count: 3,
		};
		let w_two = htlc_tx_weight(&[&c], &[&u2, &u3], None);
		let required_sum = 1_200 + 1_200 + fee_for_weight(250, w_two);
		let p_disjoint = plan_htlc_resolution(
			&disjoint_input,
			&HashMap::new(),
			&[t_a.clone(), t_b.clone()],
			&[],
			FeeEstimates::floored(1_300, 1_000, 500),
			CloseBumpConfig::default(),
			change,
			&HashMap::new(),
			100,
			|_, _, _, pre_ch, _| {
				let tier2 =
					if pre_ch == Some(ch) { vec![u2.clone(), u3.clone()] } else { Vec::new() };
				PlannerCoins { tier1: Vec::new(), tier2, mandatory: HashSet::new() }
			},
		);
		match &p_disjoint.actions[0] {
			BumpAction::Build(bp) => {
				assert_eq!(bp.selected_coins.len(), 2);
				assert_eq!(bp.change_sat, None);
				let actual_fee = (u2.value_sat + u3.value_sat) - bp.change_sat.unwrap_or(0);
				assert!(actual_fee >= required_sum, "fee {actual_fee} < {required_sum}");
			},
			other => panic!("expected disjoint preempting Build, got {other:?}"),
		}

		// With a ceiling below the combined sum floor, no action is emitted.
		let p_capped = plan_htlc_resolution(
			&disjoint_input,
			&HashMap::new(),
			&[t_a, t_b],
			&[],
			FeeEstimates::floored(1_300, 1_000, 500),
			CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(1_400),
				allow_above_limit_for_claimed_htlcs: false,
			},
			change,
			&HashMap::new(),
			100,
			|_, _, _, pre_ch, _| {
				let tier2 =
					if pre_ch == Some(ch) { vec![u2.clone(), u3.clone()] } else { Vec::new() };
				PlannerCoins { tier1: Vec::new(), tier2, mandatory: HashSet::new() }
			},
		);
		assert!(p_capped.actions.is_empty());
	}

	#[test]
	fn waiting_rules_cover_rule1_rule2_deadline_exit_step_a_and_timeout_cap() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let timeout = htlc_candidate(0, 0xaa, 1, false, 50_000_000, 150);
		let pre_early = htlc_candidate(1, 0xaa, 2, true, 50_000_000, 130);
		let pre_late = htlc_candidate(2, 0xaa, 3, true, 50_000_000, 200);
		let u1 = coin(0x11, 0, 50_000);
		let u2 = coin(0x12, 0, 50_000);
		let estimates = FeeEstimates::floored(2_000, 1_000, 500);

		let open_claim = |c: &HtlcCandidate, id: u8| {
			(
				c.outpoint,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(ClaimId([id; 32])),
						outpoint: c.outpoint,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: c.has_preimage,
							cltv_expiry: c.cltv_expiry,
							amount_sat: c.amount_msat / 1000,
						},
						confirmed_spend: None,
					},
				),
			)
		};

		// Timeout claim waits on sole coin when an uncovered fundable preimage exists.
		let timeout_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type.clone(),
			candidates: vec![timeout.clone()],
			commitment_htlc_count: 2,
		};
		let claims_with_pre = HashMap::from([open_claim(&timeout, 1), open_claim(&pre_early, 2)]);
		let blocked = plan_htlc_resolution(
			&timeout_input,
			&claims_with_pre,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(blocked.actions.is_empty());

		// Timeout claim is not blocked when the preimage is already covered by a live tx.
		let live_pre = live_tx(1, vec![pre_early.outpoint], vec![u2.outpoint], 2_000, 2_000, 2_000);
		let unblocked_live = plan_htlc_resolution(
			&timeout_input,
			&claims_with_pre,
			&[live_pre],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|working, allowed, _, _, _| PlannerCoins {
				tier1: vec![u1.clone(), u2.clone()]
					.into_iter()
					.filter(|cn| {
						working
							.iter()
							.filter(|tx| tx.wallet_inputs.contains(&cn.outpoint))
							.all(|tx| tx.non_wallet_inputs.iter().all(|o| allowed.contains(o)))
					})
					.collect(),
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert_eq!(unblocked_live.actions.len(), 1);

		// Timeout claim is not blocked when the preimage claim is uneconomic (< 253 sat/kWu).
		let dust_pre = htlc_candidate(3, 0xaa, 4, true, 100_000, 130);
		let claims_dust_pre = HashMap::from([open_claim(&timeout, 1), open_claim(&dust_pre, 3)]);
		let unblocked_dust = plan_htlc_resolution(
			&timeout_input,
			&claims_dust_pre,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert_eq!(unblocked_dust.actions.len(), 1);

		// Later-expiring preimage defers on sole coin when expiry > tip + 12.
		let late_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type.clone(),
			candidates: vec![pre_late.clone()],
			commitment_htlc_count: 2,
		};
		let claims_two_pre = HashMap::from([open_claim(&pre_early, 2), open_claim(&pre_late, 4)]);
		let deferred = plan_htlc_resolution(
			&late_input,
			&claims_two_pre,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(deferred.actions.is_empty());

		// 13 blocks before expiry 200 is still deferred.
		let still_deferred = plan_htlc_resolution(
			&late_input,
			&claims_two_pre,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			187,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(still_deferred.actions.is_empty());

		// Deadline exit: at tip = 188 (expiry 200 <= 188 + 12), builds immediately.
		let deadline_ok = plan_htlc_resolution(
			&late_input,
			&claims_two_pre,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			188,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert_eq!(deadline_ok.actions.len(), 1);

		// Waiting rules respect effective_limit when allow_above_limit_for_claimed_htlcs is false.
		let small_a = coin(0x21, 0, 5_000);
		let small_b = coin(0x22, 0, 5_000);
		let unblocked_capped = plan_htlc_resolution(
			&timeout_input,
			&claims_with_pre,
			&[],
			&[],
			FeeEstimates::floored(10_000, 500, 253),
			CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(500),
				allow_above_limit_for_claimed_htlcs: false,
			},
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![small_a.clone(), small_b.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert_eq!(unblocked_capped.actions.len(), 1);

		// Live representative is never deferred: T_p on sole coin u1 steps despite earlier claim.
		let live_late = live_tx(2, vec![pre_late.outpoint], vec![u1.outpoint], 2_000, 1_500, 1_500);
		let step_a_runs = plan_htlc_resolution(
			&late_input,
			&claims_two_pre,
			std::slice::from_ref(&live_late),
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::from([(pre_late.outpoint, 100)]),
			101,
			|_, _, _, _, rep_wallet| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: rep_wallet.clone(),
			},
		);
		assert!(matches!(&step_a_runs.actions[..], [BumpAction::Build(_)]));

		// Timeout value cap skips uneconomic timeout (< 253 sat/kWu).
		let tiny_timeout = htlc_candidate(4, 0xaa, 5, false, 100_000, 150);
		let tiny_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![tiny_timeout],
			commitment_htlc_count: 1,
		};
		let skipped = plan_htlc_resolution(
			&tiny_input,
			&HashMap::new(),
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![u1.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(skipped.actions.is_empty());
	}

	#[test]
	fn tier2_preemption_raises_wanted_to_replacement_floor() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let pre = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let timeout_op = outpoint(0xaa, 2);
		let u1 = coin(0x11, 0, 50_000);
		let live_timeout = live_tx(1, vec![timeout_op], vec![u1.outpoint], 1_000, 1_000, 1_000);

		let input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![pre.clone()],
			commitment_htlc_count: 2,
		};
		// E (500) is below min_replace_rate (1250), but ceiling allows 4E = 2000.
		let estimates = FeeEstimates::floored(500, 500, 253);
		let plan = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			std::slice::from_ref(&live_timeout),
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, pre_ch, _| {
				let tier2 = if pre_ch == Some(ch) { vec![u1.clone()] } else { Vec::new() };
				PlannerCoins { tier1: Vec::new(), tier2, mandatory: HashSet::new() }
			},
		);
		match &plan.actions[0] {
			BumpAction::Build(bp) => {
				assert_eq!(bp.selected_coins, vec![u1.outpoint]);
				assert_eq!(bp.target_feerate_sat_per_1000_weight, 1_250);
			},
			other => panic!("expected preempting Build at 1250, got {other:?}"),
		}
	}

	#[test]
	fn tier2_skips_unpreemptable_high_rate_coin_and_uses_lower_rate_coin() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let pre = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let u_high = coin(0x21, 0, 50_000);
		let u_low = coin(0x22, 0, 50_000);
		// u_high's timeout tx has a lower absolute fee (so sorts first) but a rate above ceiling.
		let t_high_rate =
			live_tx(1, vec![outpoint(0xaa, 2)], vec![u_high.outpoint], 800, 3_000, 3_000);
		let t_low_rate =
			live_tx(2, vec![outpoint(0xaa, 3)], vec![u_low.outpoint], 1_000, 1_000, 1_000);
		let active = vec![t_high_rate, t_low_rate];
		let input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![pre],
			commitment_htlc_count: 3,
		};
		let estimates = FeeEstimates::floored(500, 500, 253);

		let plan = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			&active,
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, pre_ch, _| {
				let tier2 =
					if pre_ch == Some(ch) { vec![u_high.clone(), u_low.clone()] } else { vec![] };
				PlannerCoins { tier1: Vec::new(), tier2, mandatory: HashSet::new() }
			},
		);
		match &plan.actions[0] {
			BumpAction::Build(bp) => {
				assert_eq!(bp.selected_coins, vec![u_low.outpoint]);
				assert_eq!(bp.target_feerate_sat_per_1000_weight, 1_250);
			},
			other => panic!("expected Build using u_low, got {other:?}"),
		}

		// When the only Tier 2 coin's min_replace_rate exceeds ceiling (1250 > 1200), skip.
		let capped = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(1_200),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let skipped = plan_htlc_resolution(
			&input,
			&HashMap::new(),
			&active[1..],
			&[],
			estimates,
			capped,
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, pre_ch, _| {
				let tier2 = if pre_ch == Some(ch) { vec![u_low.clone()] } else { vec![] };
				PlannerCoins { tier1: Vec::new(), tier2, mandatory: HashSet::new() }
			},
		);
		assert!(skipped.actions.is_empty());
	}

	#[test]
	fn htlc_batch_partition_respects_user_coins_weight_budget() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let candidates: Vec<HtlcCandidate> =
			(0..60).map(|i| htlc_candidate(i, 0xaa, i as u32, true, 50_000_000, 200)).collect();
		let refs: Vec<&HtlcCandidate> = candidates.iter().collect();
		let batches = partition_htlc_batches(&ch_type, &refs);
		assert!(batches.len() >= 2);
		for batch in &batches {
			let sum: u64 = batch.iter().map(|h| h.pair_weight_wu).sum();
			assert!(sum < TRUC_MAX_WEIGHT - USER_COINS_WEIGHT_BUDGET);
		}
	}

	#[test]
	fn superseded_canonical_bump_sets_rate_floor_without_double_charging_fee() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let close = close_input(ch_type.clone(), 0, 0);
		let u1 = coin(0x01, 0, 50_000);
		let eligible = PlannerCoins {
			tier1: vec![u1.clone()],
			tier2: Vec::new(),
			mandatory: HashSet::from([u1.outpoint]),
		};
		// Active B2 has higher fee (1,000) than canonical superseded B1 (900), while B1 has a
		// higher feerate (1,400 > 1,000). B3 must clear B1's rate floor (1,650) without summing
		// both fees (1,900).
		let b2 = live_tx(2, vec![close.anchor_outpoint], vec![u1.outpoint], 1_000, 1_000, 1_000);
		let b1 = live_tx(1, vec![close.anchor_outpoint], vec![u1.outpoint], 900, 1_400, 1_400);
		let close_plan = plan_channel_close(
			&close,
			&[b2.clone()],
			&[b1.clone()],
			&[],
			&eligible,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::from([(close.anchor_outpoint, 100)]),
			101,
		);
		match &close_plan.actions[..] {
			[BumpAction::Build(bp)] => {
				assert_eq!(bp.target_feerate_sat_per_1000_weight, 1_650);
			},
			other => panic!("expected close Build clearing superseded rate floor, got {other:?}"),
		}

		// With B2 and B1 both carrying high fees (2,000 and 1,900) on a 2,400-sat coin, summing
		// them (3,900) would reject the replacement; taking max (2,000) allows B3.
		let tight_coin = coin(0x02, 0, 2_400);
		let b2_fee =
			live_tx(4, vec![close.anchor_outpoint], vec![tight_coin.outpoint], 2_000, 1_000, 1_000);
		let b1_fee =
			live_tx(3, vec![close.anchor_outpoint], vec![tight_coin.outpoint], 1_900, 1_000, 1_000);
		let close_tight = plan_channel_close(
			&close,
			&[b2_fee],
			&[b1_fee],
			&[],
			&PlannerCoins {
				tier1: vec![tight_coin.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::from([tight_coin.outpoint]),
			},
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::from([(close.anchor_outpoint, 100)]),
			101,
		);
		assert!(matches!(&close_tight.actions[..], [BumpAction::Build(_)]));

		// Same non-double-charging and max-rate floor for HTLCResolution.
		let a = htlc_candidate(0, 0xaa, 1, true, 50_000_000, 200);
		let h_b2 = live_tx(6, vec![a.outpoint], vec![tight_coin.outpoint], 2_000, 1_000, 1_000);
		let h_b1 = live_tx(5, vec![a.outpoint], vec![tight_coin.outpoint], 1_900, 1_400, 1_400);
		let htlc_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![a],
			commitment_htlc_count: 1,
		};
		let htlc_plan = plan_htlc_resolution(
			&htlc_input,
			&HashMap::new(),
			&[h_b2],
			&[h_b1],
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::from([(outpoint(0xaa, 1), 100)]),
			101,
			|_, _, _, _, rep_wallet| PlannerCoins {
				tier1: vec![tight_coin.clone()],
				tier2: Vec::new(),
				mandatory: rep_wallet.clone(),
			},
		);
		match &htlc_plan.actions[..] {
			[BumpAction::Build(bp)] => {
				assert!(bp.target_feerate_sat_per_1000_weight >= 1_650);
			},
			other => panic!("expected HTLC Build clearing superseded rate floor, got {other:?}"),
		}
	}

	#[test]
	fn htlc_no_change_burn_never_exceeds_value_or_ceiling() {
		let ch = ChannelId([1; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let change = p2wpkh_change();

		// 500-sat timeout HTLC with an 860-sat coin: burning 860 would lose 360 sat. With change
		// output the fee drops below 500 sat (never no-change burn).
		let h500 = htlc_candidate(0, 0xaa, 1, false, 500_000, 200);
		let h_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type.clone(),
			candidates: vec![h500.clone()],
			commitment_htlc_count: 1,
		};
		let c860 = coin(0x01, 0, 860);
		let plan_with_change = plan_htlc_resolution(
			&h_input,
			&HashMap::new(),
			&[],
			&[],
			FeeEstimates::floored(1_000, 1_000, 253),
			CloseBumpConfig::default(),
			change,
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![c860.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		match &plan_with_change.actions[..] {
			[BumpAction::Build(bp)] => {
				assert!(bp.change_sat.is_some(), "must emit change instead of burning 860 sat");
				let fee = c860.value_sat - bp.change_sat.unwrap();
				assert!(fee <= 500, "fee {fee} exceeded HTLC value 500");
			},
			other => panic!("expected Build with change or skip, got {other:?}"),
		}

		// 500-sat HTLC with a 550-sat coin: change is impossible above dust, and no-change burn
		// (550) exceeds HTLC value (500), so skip entirely.
		let c550 = coin(0x02, 0, 550);
		let plan_skip_loss = plan_htlc_resolution(
			&h_input,
			&HashMap::new(),
			&[],
			&[],
			FeeEstimates::floored(500, 500, 253),
			CloseBumpConfig::default(),
			change,
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![c550.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(
			plan_skip_loss.actions.is_empty(),
			"must not claim 500-sat HTLC with 550-sat no-change burn: {:?}",
			plan_skip_loss.actions
		);

		// Tight max_fee_rate_sat_per_kwu rejects a no-change burn exceeding max_fee_at_ceiling.
		let h_large = htlc_candidate(0, 0xaa, 2, true, 50_000_000, 200);
		let h_large_input = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: vec![h_large.clone()],
			commitment_htlc_count: 1,
		};
		let c_tmp = coin(0x03, 0, 1_000);
		let w_no_change = htlc_tx_weight(&[&h_large], &[&c_tmp], None);
		let ceiling = 500u32;
		let max_fee = fee_for_weight(ceiling, w_no_change);
		let burn_coin = coin(0x03, 0, max_fee + 50);
		assert!(burn_coin.value_sat < max_fee + change.dust_sat);
		let plan_capped = plan_htlc_resolution(
			&h_large_input,
			&HashMap::new(),
			&[],
			&[],
			FeeEstimates::floored(500, 500, 253),
			CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(ceiling),
				allow_above_limit_for_claimed_htlcs: false,
			},
			change,
			&HashMap::new(),
			100,
			|_, _, _, _, _| PlannerCoins {
				tier1: vec![burn_coin.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
		);
		assert!(
			plan_capped.actions.is_empty(),
			"must not burn {} above ceiling fee {max_fee}: {:?}",
			burn_coin.value_sat,
			plan_capped.actions
		);
	}

	#[test]
	fn close_no_change_burn_never_exceeds_ceiling_including_replacements() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let input = close_input(ch_type.clone(), 0, 0);
		let change = p2wpkh_change();
		let c_tmp = coin(0x01, 0, 1_000);
		let w_op_return = close_child_weight(&ch_type, &[&c_tmp], OP_RETURN_OUTPUT_WEIGHT);
		let pkg_w = input.commitment_weight_wu + w_op_return;
		let ceiling = 1_000u32;
		let max_child_fee = fee_for_weight(ceiling, pkg_w);
		let over_burn = coin(0x01, 0, max_child_fee + 100);
		assert!(over_burn.value_sat < max_child_fee + change.dust_sat);
		let cfg = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(ceiling),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let estimates = FeeEstimates::floored(1_000, 1_000, 253);

		// At the relay floor ceiling (253), the planner cannot lower the rate to add change and
		// must skip rather than burn over_burn_floor above max_child_fee_floor.
		let floor_ceiling = FEERATE_FLOOR_SATS_PER_KW;
		let max_child_fee_floor = fee_for_weight(floor_ceiling, pkg_w);
		let over_burn_floor = coin(0x01, 0, max_child_fee_floor + 100);
		assert!(over_burn_floor.value_sat < max_child_fee_floor + change.dust_sat);
		let fresh_at_floor = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&PlannerCoins {
				tier1: vec![over_burn_floor.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
			FeeEstimates::floored(floor_ceiling, floor_ceiling, floor_ceiling),
			CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(floor_ceiling),
				allow_above_limit_for_claimed_htlcs: false,
			},
			change,
			&HashMap::new(),
			100,
		);
		assert!(
			fresh_at_floor.actions.is_empty(),
			"fresh close at floor must not burn {} above {max_child_fee_floor}: {:?}",
			over_burn_floor.value_sat,
			fresh_at_floor.actions
		);

		// Direct check: try_close_selection_at_rate rejects no-change burn above
		// max_child_fee_at_ceiling both without and with a replacement whose
		// floor_child_fee_change exceeds max_child_fee_at_ceiling_change.
		assert_eq!(
			try_close_selection_at_rate(
				&input,
				&[&over_burn],
				ceiling,
				ceiling,
				ReplacementFloors {
					child_replaced_fee: None,
					package_replaced_fee: None,
					min_replace_rate: 0,
					min_child_rate: 0,
				},
				change,
				0,
			),
			None,
			"try_close_selection_at_rate must reject fresh burn {} > {max_child_fee}",
			over_burn.value_sat
		);

		// Above the floor, the planner lowers the rate and emits change instead of burning above
		// max_child_fee.
		let fresh_lower = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&PlannerCoins {
				tier1: vec![over_burn.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::new(),
			},
			estimates,
			cfg,
			change,
			&HashMap::new(),
			100,
		);
		match &fresh_lower.actions[..] {
			[BumpAction::Build(bp)] => {
				assert!(bp.change_sat.is_some());
				let fee = over_burn.value_sat - bp.change_sat.unwrap();
				assert!(fee <= max_child_fee, "fee {fee} > {max_child_fee}");
			},
			other => panic!("expected Build with change under ceiling, got {other:?}"),
		}

		// Replacement where floor_child_fee_change > max_child_fee_at_ceiling_change must still
		// reject a no-change burn above max_child_fee_at_ceiling.
		let rep_coin = coin(0x02, 0, max_child_fee + 100);
		let rep = live_tx(1, vec![input.anchor_outpoint], vec![rep_coin.outpoint], 800, 600, 600);
		let w_change = close_child_weight(&ch_type, &[&rep_coin], change.output_weight_wu);
		let pkg_w_change = input.commitment_weight_wu + w_change;
		let max_change_fee = fee_for_weight(ceiling, pkg_w_change);
		let rep_floor_change = 800 + fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, w_change);
		assert!(rep_floor_change <= max_change_fee + 200);
		let replaced = plan_channel_close(
			&input,
			std::slice::from_ref(&rep),
			&[],
			&[],
			&PlannerCoins {
				tier1: vec![rep_coin.clone()],
				tier2: Vec::new(),
				mandatory: HashSet::from([rep_coin.outpoint]),
			},
			estimates,
			cfg,
			change,
			&HashMap::from([(input.anchor_outpoint, 100)]),
			101,
		);
		assert!(
			matches!(&replaced.actions[..], [BumpAction::Rebroadcast { tx, .. }] if tx.compute_txid() == rep.txid),
			"replacement must rebroadcast instead of burning above ceiling: {:?}",
			replaced.actions
		);
	}

	#[test]
	fn close_conflicting_unpromoted_round_enforces_package_replacement_floor() {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let mut input = close_input(ch_type.clone(), 0, 0);
		input.commitment_weight_wu = 1_000;
		input.commitment_fee_sat = 0;
		let u1 = coin(0x01, 0, 50_000);
		let eligible =
			PlannerCoins { tier1: vec![u1.clone()], tier2: Vec::new(), mandatory: HashSet::new() };
		let round = ConflictingRound { fee_sat: 2_000, rate_kwu: 1_500 };

		// With target_e = 1,000 and ceiling = 4,000, the close package must beat round.rate + 250
		// (1,750) and commitment_fee + child_fee >= 2,000 + inc(pkg_w).
		let plan = plan_channel_close(
			&input,
			&[],
			&[],
			&[round],
			&eligible,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		match &plan.actions[..] {
			[BumpAction::Build(bp)] => {
				assert!(
					bp.target_feerate_sat_per_1000_weight >= 1_750,
					"rate {} < 1750",
					bp.target_feerate_sat_per_1000_weight
				);
				let w_change =
					close_child_weight(&ch_type, &[&u1], p2wpkh_change().output_weight_wu);
				let pkg_w = input.commitment_weight_wu + w_change;
				let child_fee = u1.value_sat - bp.change_sat.unwrap();
				let min_fee = round.fee_sat + fee_for_weight(INCREMENTAL_RELAY_FEE_RATE_KWU, pkg_w);
				assert!(child_fee >= min_fee, "child_fee {child_fee} < min_fee {min_fee}");
			},
			other => panic!("expected close Build replacing conflicting round, got {other:?}"),
		}

		// When ceiling is below round.rate + 250, do not build or broadcast commitment directly.
		let skipped = plan_channel_close(
			&input,
			&[],
			&[],
			&[round],
			&eligible,
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig {
				max_fee_rate_sat_per_kwu: Some(1_600),
				allow_above_limit_for_claimed_htlcs: false,
			},
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert!(skipped.actions.is_empty(), "expected skip, got {:?}", skipped.actions);

		// A keyed-anchor commitment with no affordable coin still broadcasts directly even when a
		// conflicting splice round is canonical in BDK.
		let keyed_input = ChannelCloseInput {
			channel_type: ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
			anchor_value_sat: 330,
			commitment_fee_sat: 400,
			..input
		};
		let keyed_direct = plan_channel_close(
			&keyed_input,
			&[],
			&[],
			&[round],
			&PlannerCoins::default(),
			FeeEstimates::floored(1_000, 1_000, 500),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert_eq!(
			keyed_direct.actions,
			vec![BumpAction::BroadcastCommitmentDirectly(
				DirectCommitmentReason::KeyedAnchorNoCoin
			)]
		);
	}

	fn coin_p2wpkh(tx_byte: u8, vout: u32, value_sat: u64) -> PlannerCoin {
		PlannerCoin {
			outpoint: outpoint(tx_byte, vout),
			value_sat,
			satisfaction_weight: P2WPKH_SATISFACTION_WEIGHT,
		}
	}

	fn make_htlc_candidate(
		index: usize, tx_byte: u8, vout: u32, amount_msat: u64, cltv_expiry: u32,
		has_preimage: bool,
	) -> HtlcCandidate {
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let witness_weight = if has_preimage {
			HTLC_SUCCESS_INPUT_P2A_ANCHOR_WITNESS_WEIGHT
		} else {
			HTLC_TIMEOUT_INPUT_P2A_ANCHOR_WITNESS_WEIGHT
		};
		let pair_weight_wu = if has_preimage {
			aggregated_htlc_success_input_output_pair_weight(&ch_type)
		} else {
			aggregated_htlc_timeout_input_output_pair_weight(&ch_type)
		};
		let sat = amount_msat / 1000;
		HtlcCandidate {
			index,
			outpoint: outpoint(tx_byte, vout),
			amount_msat,
			cltv_expiry,
			has_preimage,
			input_value_sat: sat,
			output_value_sat: sat,
			output_weight_wu: (8 + 1 + 34) * 4,
			satisfaction_weight: EMPTY_SCRIPT_SIG_WEIGHT + witness_weight,
			pair_weight_wu,
		}
	}

	fn single_unit_eval(
		unit: &FundingClaimUnit, all_open_claims: &HashMap<OutPoint, (ChannelId, OpenBumpClaim)>,
		active_live: &[LiveBumpTx], estimates: FeeEstimates, config: CloseBumpConfig,
		change_template: ChangeTemplate, base_coins: &PlannerCoins, deposit_sat: Option<u64>,
	) -> Plan {
		let empty_stepped = HashMap::new();
		let coins = with_consumed_and_deposit(base_coins, &HashSet::new(), deposit_sat);
		match unit {
			FundingClaimUnit::ChannelClose { input, conflicting_rounds, current_tip, .. } => {
				plan_channel_close(
					input,
					active_live,
					&[],
					conflicting_rounds,
					&coins,
					estimates,
					config,
					change_template,
					&empty_stepped,
					*current_tip,
				)
			},
			FundingClaimUnit::HtlcResolution { input, current_tip, .. } => {
				let active_non_wallet: HashSet<OutPoint> =
					active_live.iter().flat_map(|t| t.non_wallet_inputs.iter().copied()).collect();
				let filtered = HtlcResolutionInput {
					channel_id: input.channel_id,
					channel_type: input.channel_type.clone(),
					candidates: input
						.candidates
						.iter()
						.filter(|c| {
							!active_non_wallet.contains(&c.outpoint)
								&& all_open_claims
									.get(&c.outpoint)
									.map_or(true, |(_, cl)| cl.confirmed_spend.is_none())
						})
						.cloned()
						.collect(),
					commitment_htlc_count: input.commitment_htlc_count,
				};
				plan_htlc_resolution(
					&filtered,
					all_open_claims,
					active_live,
					&[],
					estimates,
					config,
					change_template,
					&empty_stepped,
					*current_tip,
					|_, _, _, _, _| coins.clone(),
				)
			},
		}
	}

	fn unit_outcome_for(unit: &FundingClaimUnit, plan: &Plan) -> Option<UnitOutcome> {
		match unit {
			FundingClaimUnit::ChannelClose { input, .. } => close_unit_outcome(input, plan),
			FundingClaimUnit::HtlcResolution { .. } => htlc_unit_outcome(plan),
		}
	}

	#[test]
	fn p2wpkh_satisfaction_weight_is_111() {
		assert_eq!(P2WPKH_SATISFACTION_WEIGHT, 111);
	}

	#[test]
	fn funding_needed_plain_close_default_vs_tight_cap_dead_zone() {
		let input = ChannelCloseInput {
			channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
			anchor_outpoint: outpoint(0x10, 0),
			anchor_value_sat: 0,
			commitment_weight_wu: 724,
			commitment_fee_sat: 0,
			has_any_pending_htlcs: false,
			claimed_inbound_htlc_count: 0,
			claimed_inbound_htlc_sat_sum: 0,
		};
		let estimates = FeeEstimates::floored(253, 253, 253);
		let unit = FundingClaimUnit::ChannelClose {
			input: input.clone(),
			conflicting_rounds: Vec::new(),
			eligible: PlannerCoins::default(),
			current_tip: 100,
		};
		let open_claims = HashMap::new();

		let default_need = plan_close_bump_funding_needed(
			&[unit],
			&open_claims,
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.unwrap();
		assert!(default_need.min_sat > MIN_DEPOSIT_DUST_SAT);
		assert_eq!(default_need.recommended_sat, default_need.min_sat);

		let tight_unit = FundingClaimUnit::ChannelClose {
			input: input.clone(),
			conflicting_rounds: Vec::new(),
			eligible: PlannerCoins::default(),
			current_tip: 100,
		};
		let tight_cfg = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(253),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let tight_need = plan_close_bump_funding_needed(
			&[tight_unit],
			&open_claims,
			&[],
			&[],
			estimates,
			tight_cfg,
			p2wpkh_change(),
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.unwrap();
		assert!(
			tight_need.min_sat > MIN_DEPOSIT_DUST_SAT,
			"expected tight cap to skip no-change dead zone, got {:?}",
			tight_need
		);
		let check_coins = PlannerCoins {
			tier1: vec![coin_p2wpkh(0x20, 0, tight_need.min_sat)],
			..PlannerCoins::default()
		};
		let plan = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&check_coins,
			estimates,
			tight_cfg,
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		assert!(plan_has_build(&plan), "depositing min_sat must build, got {:?}", plan.actions);
	}

	#[test]
	fn funding_needed_claimed_inbound_htlcs_holds_claim_reserve() {
		let input = ChannelCloseInput {
			channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
			anchor_outpoint: outpoint(0x11, 0),
			anchor_value_sat: 0,
			commitment_weight_wu: 724 + 172,
			commitment_fee_sat: 0,
			has_any_pending_htlcs: true,
			claimed_inbound_htlc_count: 1,
			claimed_inbound_htlc_sat_sum: 100_000,
		};
		let estimates = FeeEstimates::floored(1_000, 1_000, 253);
		let unit = FundingClaimUnit::ChannelClose {
			input: input.clone(),
			conflicting_rounds: Vec::new(),
			eligible: PlannerCoins::default(),
			current_tip: 100,
		};
		let need = plan_close_bump_funding_needed(
			&[unit],
			&HashMap::new(),
			&[],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.unwrap();
		assert!(need.recommended_sat > need.min_sat);
		let rec_coins = PlannerCoins {
			tier1: vec![coin_p2wpkh(0x21, 0, need.recommended_sat)],
			..PlannerCoins::default()
		};
		let rec_plan = plan_channel_close(
			&input,
			&[],
			&[],
			&[],
			&rec_coins,
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
		);
		let outcome = close_unit_outcome(&input, &rec_plan).unwrap();
		assert!(outcome.claim_reserve_held);
		assert_eq!(outcome.rate_kwu, 1_000);
	}

	#[test]
	fn funding_needed_keyed_anchor_and_uneconomic_htlc_return_none() {
		let keyed = FundingClaimUnit::ChannelClose {
			input: ChannelCloseInput {
				channel_type: ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies(),
				anchor_outpoint: outpoint(0x12, 0),
				anchor_value_sat: 330,
				commitment_weight_wu: 1124,
				commitment_fee_sat: 285,
				has_any_pending_htlcs: false,
				claimed_inbound_htlc_count: 0,
				claimed_inbound_htlc_sat_sum: 0,
			},
			conflicting_rounds: Vec::new(),
			eligible: PlannerCoins::default(),
			current_tip: 100,
		};
		assert_eq!(
			plan_close_bump_funding_needed(
				&[keyed],
				&HashMap::new(),
				&[],
				&[],
				FeeEstimates::floored(500, 500, 253),
				CloseBumpConfig::default(),
				p2wpkh_change(),
				0,
				|_, _, _, _, _| PlannerCoins::default(),
			),
			None
		);

		let tiny_htlc = FundingClaimUnit::HtlcResolution {
			input: HtlcResolutionInput {
				channel_id: ChannelId([1; 32]),
				channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				candidates: vec![make_htlc_candidate(0, 0x13, 0, 100_000, 200, true)],
				commitment_htlc_count: 1,
			},
			unit_id: 0,
			current_tip: 100,
		};
		assert_eq!(
			plan_close_bump_funding_needed(
				&[tiny_htlc],
				&HashMap::new(),
				&[],
				&[],
				FeeEstimates::floored(500, 500, 253),
				CloseBumpConfig::default(),
				p2wpkh_change(),
				0,
				|_, _, _, _, _| PlannerCoins::default(),
			),
			None
		);
	}

	#[test]
	fn funding_needed_partly_covered_1_of_5_htlc_batch_reports_remaining_four() {
		let ch = ChannelId([5; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let candidates: Vec<HtlcCandidate> =
			(0..5).map(|i| make_htlc_candidate(i, 0x30, i as u32, 50_000_000, 200, true)).collect();
		let mut open_claims = HashMap::new();
		for c in &candidates {
			open_claims.insert(
				c.outpoint,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(ClaimId([0xaa; 32])),
						outpoint: c.outpoint,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: true,
							cltv_expiry: 200,
							amount_sat: 50_000,
						},
						confirmed_spend: None,
					},
				),
			);
		}
		let covered_op = candidates[0].outpoint;
		let wallet_in = outpoint(0x40, 0);
		let live = LiveBumpTx {
			txid: Txid::from_byte_array([0x50; 32]),
			tx: dummy_tx(&[covered_op], &[wallet_in], 1),
			wallet_inputs: vec![wallet_in],
			non_wallet_inputs: vec![covered_op],
			fee_sat: 500,
			weight_wu: 1000,
			rate_kwu: 500,
			child_rate_kwu: 500,
		};
		let unit = FundingClaimUnit::HtlcResolution {
			input: HtlcResolutionInput {
				channel_id: ch,
				channel_type: ch_type.clone(),
				candidates: candidates.clone(),
				commitment_htlc_count: 5,
			},
			unit_id: 0,
			current_tip: 100,
		};
		let estimates = FeeEstimates::floored(500, 500, 253);
		let need = plan_close_bump_funding_needed(
			&[unit],
			&open_claims,
			&[live.clone()],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.expect("4 uncovered HTLCs in a 1-of-5 covered batch must report funding needed");

		let uncovered_only = HtlcResolutionInput {
			channel_id: ch,
			channel_type: ch_type,
			candidates: candidates[1..].to_vec(),
			commitment_htlc_count: 5,
		};
		let rec_coins = PlannerCoins {
			tier1: vec![coin_p2wpkh(0x60, 0, need.recommended_sat)],
			..PlannerCoins::default()
		};
		let plan = plan_htlc_resolution(
			&uncovered_only,
			&open_claims,
			&[live],
			&[],
			estimates,
			CloseBumpConfig::default(),
			p2wpkh_change(),
			&HashMap::new(),
			100,
			|_, _, _, _, _| rec_coins.clone(),
		);
		let outcome = htlc_unit_outcome(&plan).unwrap();
		assert_eq!(outcome.htlcs_covered, 4);
		assert_eq!(outcome.rate_kwu, 500);
		assert!(outcome.claim_reserve_held);
	}

	#[test]
	fn funding_needed_multi_claim_does_not_double_count_existing_coin() {
		let small_coin = coin_p2wpkh(0x70, 0, 1_500);
		let eligible = PlannerCoins { tier1: vec![small_coin], ..PlannerCoins::default() };
		let unit1 = FundingClaimUnit::ChannelClose {
			input: ChannelCloseInput {
				channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				anchor_outpoint: outpoint(0x71, 0),
				anchor_value_sat: 0,
				commitment_weight_wu: 724,
				commitment_fee_sat: 0,
				has_any_pending_htlcs: false,
				claimed_inbound_htlc_count: 0,
				claimed_inbound_htlc_sat_sum: 0,
			},
			conflicting_rounds: Vec::new(),
			eligible: eligible.clone(),
			current_tip: 100,
		};
		let unit2 = FundingClaimUnit::ChannelClose {
			input: ChannelCloseInput {
				channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				anchor_outpoint: outpoint(0x72, 0),
				anchor_value_sat: 0,
				commitment_weight_wu: 724,
				commitment_fee_sat: 0,
				has_any_pending_htlcs: false,
				claimed_inbound_htlc_count: 0,
				claimed_inbound_htlc_sat_sum: 0,
			},
			conflicting_rounds: Vec::new(),
			eligible,
			current_tip: 100,
		};
		let need = plan_close_bump_funding_needed(
			&[unit1, unit2],
			&HashMap::new(),
			&[],
			&[],
			FeeEstimates::floored(253, 253, 253),
			CloseBumpConfig::default(),
			p2wpkh_change(),
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		);
		assert!(need.is_some(), "second close must not reuse coin consumed by first close");
	}

	#[test]
	fn funding_needed_skips_non_contiguous_no_change_windows() {
		let change = p2wpkh_change();

		let ch = ChannelId([0x99; 32]);
		let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
		let htlc_amounts = [1_489u64, 1_153, 769];
		let candidates: Vec<HtlcCandidate> = htlc_amounts
			.iter()
			.enumerate()
			.map(|(i, &sat)| make_htlc_candidate(i, 0xa1, i as u32, sat * 1000, 100, true))
			.collect();
		let mut open_claims = HashMap::new();
		for (c, &sat) in candidates.iter().zip(&htlc_amounts) {
			open_claims.insert(
				c.outpoint,
				(
					ch,
					OpenBumpClaim {
						claim_id: Some(ClaimId([0xa2; 32])),
						outpoint: c.outpoint,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: true,
							cltv_expiry: 100,
							amount_sat: sat,
						},
						confirmed_spend: None,
					},
				),
			);
		}
		let htlc_unit = FundingClaimUnit::HtlcResolution {
			input: HtlcResolutionInput {
				channel_id: ch,
				channel_type: ch_type.clone(),
				candidates,
				commitment_htlc_count: 3,
			},
			unit_id: 0,
			current_tip: 100,
		};
		let htlc_est = FeeEstimates::floored(482, 482, 338);
		let htlc_need = plan_close_bump_funding_needed(
			std::slice::from_ref(&htlc_unit),
			&open_claims,
			&[],
			&[],
			htlc_est,
			CloseBumpConfig::default(),
			change,
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.expect("small preimage HTLCs with zero coins need funding");
		for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
			let plan = single_unit_eval(
				&htlc_unit,
				&open_claims,
				&[],
				htlc_est,
				CloseBumpConfig::default(),
				change,
				&PlannerCoins::default(),
				Some(htlc_need.min_sat + offset),
			);
			assert!(
				plan_has_build(&plan),
				"min_sat + {offset} ({}) did not build: {:?}",
				htlc_need.min_sat + offset,
				plan.actions
			);
		}

		let close_eligible =
			PlannerCoins { tier1: vec![coin_p2wpkh(0xa3, 0, 350)], ..PlannerCoins::default() };
		let close_unit = FundingClaimUnit::ChannelClose {
			input: ChannelCloseInput {
				channel_type: ch_type,
				anchor_outpoint: outpoint(0xa4, 0),
				anchor_value_sat: 0,
				commitment_weight_wu: 724 + 172 * 6,
				commitment_fee_sat: 0,
				has_any_pending_htlcs: true,
				claimed_inbound_htlc_count: 0,
				claimed_inbound_htlc_sat_sum: 0,
			},
			conflicting_rounds: Vec::new(),
			eligible: close_eligible.clone(),
			current_tip: 100,
		};
		let close_cfg = CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(268),
			allow_above_limit_for_claimed_htlcs: false,
		};
		let close_est = FeeEstimates::floored(268, 268, 253);
		let close_need = plan_close_bump_funding_needed(
			std::slice::from_ref(&close_unit),
			&HashMap::new(),
			&[],
			&[],
			close_est,
			close_cfg,
			change,
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.expect("zero-fee close with 6 HTLCs and one 350 sat coin under 268 cap needs funding");
		for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
			let plan = single_unit_eval(
				&close_unit,
				&HashMap::new(),
				&[],
				close_est,
				close_cfg,
				change,
				&close_eligible,
				Some(close_need.min_sat + offset),
			);
			assert!(
				plan_has_build(&plan),
				"close min_sat + {offset} ({}) did not build: {:?}",
				close_need.min_sat + offset,
				plan.actions
			);
		}

		let timeout_ch = ChannelId([0x9a; 32]);
		let timeout_amounts = [2_240u64, 1_754, 622, 285];
		let timeout_candidates: Vec<HtlcCandidate> = timeout_amounts
			.iter()
			.enumerate()
			.map(|(i, &sat)| make_htlc_candidate(i, 0xa5, i as u32, sat * 1000, 100, false))
			.collect();
		let mut timeout_claims = HashMap::new();
		for (c, &sat) in timeout_candidates.iter().zip(&timeout_amounts) {
			timeout_claims.insert(
				c.outpoint,
				(
					timeout_ch,
					OpenBumpClaim {
						claim_id: Some(ClaimId([0xa6; 32])),
						outpoint: c.outpoint,
						kind: OpenBumpClaimKind::HolderHtlc {
							has_preimage: false,
							cltv_expiry: 100,
							amount_sat: sat,
						},
						confirmed_spend: None,
					},
				),
			);
		}
		let timeout_unit = FundingClaimUnit::HtlcResolution {
			input: HtlcResolutionInput {
				channel_id: timeout_ch,
				channel_type: ChannelTypeFeatures::anchors_zero_fee_commitments(),
				candidates: timeout_candidates,
				commitment_htlc_count: 4,
			},
			unit_id: 0,
			current_tip: 100,
		};
		let timeout_est = FeeEstimates::floored(1_913, 1_913, 1_747);
		let timeout_need = plan_close_bump_funding_needed(
			std::slice::from_ref(&timeout_unit),
			&timeout_claims,
			&[],
			&[],
			timeout_est,
			CloseBumpConfig::default(),
			change,
			0,
			|_, _, _, _, _| PlannerCoins::default(),
		)
		.expect("mixed timeout HTLCs need funding");
		let timeout_probe = single_unit_eval(
			&timeout_unit,
			&timeout_claims,
			&[],
			timeout_est,
			CloseBumpConfig::default(),
			change,
			&PlannerCoins::default(),
			Some(MAX_PROBE_SAT),
		);
		let timeout_target = unit_outcome_for(&timeout_unit, &timeout_probe).unwrap();
		for deposit in [
			timeout_need.recommended_sat,
			4_889,
			timeout_need.recommended_sat + 200,
			timeout_need.recommended_sat + 1_000,
		] {
			let plan = single_unit_eval(
				&timeout_unit,
				&timeout_claims,
				&[],
				timeout_est,
				CloseBumpConfig::default(),
				change,
				&PlannerCoins::default(),
				Some(deposit),
			);
			let actual = unit_outcome_for(&timeout_unit, &plan);
			assert!(
				actual.is_some_and(|o| o.meets_target(timeout_target, timeout_est.low_kwu)),
				"deposit={deposit} gave {actual:?}, target {timeout_target:?}"
			);
		}
	}

	mod funding_proptests {
		use proptest::prelude::*;

		use super::*;

		proptest! {
			#![proptest_config(ProptestConfig::with_cases(128))]

			#[test]
			fn close_unit_funding_matches_real_planner(
				h in 0usize..=20,
				anchor in 0u64..=240,
				claimed in 0usize..=5,
				keyed in any::<bool>(),
				urgent in 253u32..=2_500,
				output in 253u32..=2_000,
				low in 253u32..=1_500,
				cap_opt in prop_oneof![Just(None), (253u32..=2_000).prop_map(Some)],
				allow_above in any::<bool>(),
				existing_vals in prop::collection::vec(200u64..=10_000, 0..=3),
			) {
				let channel_type = if keyed {
					ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies()
				} else {
					ChannelTypeFeatures::anchors_zero_fee_commitments()
				};
				let commitment_weight_wu = 724 + 172 * h as u64;
				let commitment_fee_sat = if keyed { fee_for_weight(253, commitment_weight_wu) } else { 0 };
				let input = ChannelCloseInput {
					channel_type,
					anchor_outpoint: outpoint(0x80, 0),
					anchor_value_sat: anchor,
					commitment_weight_wu,
					commitment_fee_sat,
					has_any_pending_htlcs: h > 0 || claimed > 0,
					claimed_inbound_htlc_count: claimed,
					claimed_inbound_htlc_sat_sum: (claimed as u64) * 50_000,
				};
				let eligible = PlannerCoins {
					tier1: existing_vals
						.into_iter()
						.enumerate()
						.map(|(i, v)| coin_p2wpkh(0x81, i as u32, v))
						.collect(),
					..PlannerCoins::default()
				};
				let estimates = FeeEstimates::floored(urgent, output.min(urgent), low.min(output).min(urgent));
				let config = CloseBumpConfig {
					max_fee_rate_sat_per_kwu: cap_opt,
					allow_above_limit_for_claimed_htlcs: allow_above,
				};
				let unit = FundingClaimUnit::ChannelClose {
					input,
					conflicting_rounds: Vec::new(),
					eligible: eligible.clone(),
					current_tip: 100,
				};
				let open_claims = HashMap::new();
				let change = p2wpkh_change();

				let need = plan_close_bump_funding_needed(
					std::slice::from_ref(&unit),
					&open_claims,
					&[],
					&[],
					estimates,
					config,
					change,
					0,
					|_, _, _, _, _| PlannerCoins::default(),
				);
				let base = single_unit_eval(&unit, &open_claims, &[], estimates, config, change, &eligible, None);
				let probe = single_unit_eval(&unit, &open_claims, &[], estimates, config, change, &eligible, Some(MAX_PROBE_SAT));
				let target = unit_outcome_for(&unit, &probe);

				prop_assert_eq!(need.is_none(), !base.actions.is_empty() || target.is_none());

				if let Some(need) = need {
					for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
						let at_min = single_unit_eval(&unit, &open_claims, &[], estimates, config, change, &eligible, Some(need.min_sat + offset));
						prop_assert!(plan_has_build(&at_min), "min_sat+{offset}={} did not build: {:?}", need.min_sat + offset, at_min.actions);
					}

					let target = target.unwrap();
					for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
						let at_rec = single_unit_eval(&unit, &open_claims, &[], estimates, config, change, &eligible, Some(need.recommended_sat + offset));
						let actual = unit_outcome_for(&unit, &at_rec);
						prop_assert!(
							actual.is_some_and(|o| o.meets_target(target, estimates.low_kwu)),
							"recommended_sat+{offset}={} gave {:?}, target {:?}",
							need.recommended_sat + offset,
							actual,
							target
						);
					}
				}
			}

			#[test]
			fn htlc_unit_funding_matches_real_planner(
				amounts in prop::collection::vec(prop_oneof![250u64..=3_000, 500u64..=100_000], 1..=5),
				covered_first in any::<bool>(),
				has_preimage in any::<bool>(),
				urgent in 253u32..=2_500,
				output in 253u32..=2_000,
				low in 253u32..=1_500,
				cap_opt in prop_oneof![Just(None), (253u32..=2_000).prop_map(Some)],
				allow_above in any::<bool>(),
				existing_vals in prop::collection::vec(200u64..=5_000, 0..=2),
			) {
				let count = amounts.len();
				let ch = ChannelId([9; 32]);
				let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
				let candidates: Vec<HtlcCandidate> = amounts
					.iter()
					.enumerate()
					.map(|(i, &amt)| make_htlc_candidate(i, 0x90, i as u32, amt * 1000, 100, has_preimage))
					.collect();
				let mut open_claims = HashMap::new();
				for (c, &amt) in candidates.iter().zip(&amounts) {
					open_claims.insert(
						c.outpoint,
						(
							ch,
							OpenBumpClaim {
								claim_id: Some(ClaimId([0xbb; 32])),
								outpoint: c.outpoint,
								kind: OpenBumpClaimKind::HolderHtlc {
									has_preimage,
									cltv_expiry: 100,
									amount_sat: amt,
								},
								confirmed_spend: None,
							},
						),
					);
				}
				let active_live = if covered_first && count > 1 {
					let wallet_in = outpoint(0x95, 0);
					vec![LiveBumpTx {
						txid: Txid::from_byte_array([0x96; 32]),
						tx: dummy_tx(&[candidates[0].outpoint], &[wallet_in], 1),
						wallet_inputs: vec![wallet_in],
						non_wallet_inputs: vec![candidates[0].outpoint],
						fee_sat: 400,
						weight_wu: 1000,
						rate_kwu: 400,
						child_rate_kwu: 400,
					}]
				} else {
					Vec::new()
				};
				let eligible = PlannerCoins {
					tier1: existing_vals
						.into_iter()
						.enumerate()
						.map(|(i, v)| coin_p2wpkh(0x91, i as u32, v))
						.collect(),
					..PlannerCoins::default()
				};
				let estimates = FeeEstimates::floored(urgent, output.min(urgent), low.min(output).min(urgent));
				let config = CloseBumpConfig {
					max_fee_rate_sat_per_kwu: cap_opt,
					allow_above_limit_for_claimed_htlcs: allow_above,
				};
				let unit = FundingClaimUnit::HtlcResolution {
					input: HtlcResolutionInput {
						channel_id: ch,
						channel_type: ch_type,
						candidates,
						commitment_htlc_count: count,
					},
					unit_id: 0,
					current_tip: 100,
				};
				let change = p2wpkh_change();

				let need = plan_close_bump_funding_needed(
					std::slice::from_ref(&unit),
					&open_claims,
					&active_live,
					&[],
					estimates,
					config,
					change,
					0,
					|_, _, _, _, _| eligible.clone(),
				);
				let base = single_unit_eval(&unit, &open_claims, &active_live, estimates, config, change, &eligible, None);
				let probe = single_unit_eval(&unit, &open_claims, &active_live, estimates, config, change, &eligible, Some(MAX_PROBE_SAT));
				let target = unit_outcome_for(&unit, &probe);

				prop_assert_eq!(need.is_none(), !base.actions.is_empty() || target.is_none());

				if let Some(need) = need {
					for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
						let at_min = single_unit_eval(&unit, &open_claims, &active_live, estimates, config, change, &eligible, Some(need.min_sat + offset));
						prop_assert!(plan_has_build(&at_min), "min_sat+{offset}={} did not build: {:?}", need.min_sat + offset, at_min.actions);
					}

					let target = target.unwrap();
					for offset in [0u64, 1, 10, 100, 1_000, 10_000] {
						let at_rec = single_unit_eval(&unit, &open_claims, &active_live, estimates, config, change, &eligible, Some(need.recommended_sat + offset));
						let actual = unit_outcome_for(&unit, &at_rec);
						prop_assert!(
							actual.is_some_and(|o| o.meets_target(target, estimates.low_kwu)),
							"recommended_sat+{offset}={} gave {:?}, target {:?}",
							need.recommended_sat + offset,
							actual,
							target
						);
					}
				}
			}
		}

		#[test]
		fn htlc_value_bound_truncates_each_htlc_before_summing() {
			let ch_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
			let change = p2wpkh_change();
			// Two 839,500-msat timeout HTLCs yield 839 + 839 = 1,678 sat on chain, not 1,679 sat.
			let h1 = htlc_candidate(0, 0xaa, 1, false, 839_500, 200);
			let h2 = htlc_candidate(1, 0xaa, 2, false, 839_500, 200);
			let c_large = coin(0x01, 0, 100_000);
			let w_change =
				htlc_tx_weight(&[&h1, &h2], &[&c_large], Some(change.output_weight_wu));
			let rate_1679 = (253u32..20_000)
				.find(|&r| fee_for_weight(r, w_change) == 1_679)
				.expect("rate producing 1,679 sat fee");
			let res = try_htlc_selection_at_rate(
				&ch_type,
				&[&h1, &h2],
				&[&c_large],
				rate_1679,
				rate_1679,
				ReplacementFloors {
					child_replaced_fee: None,
					package_replaced_fee: None,
					min_replace_rate: 0,
					min_child_rate: 0,
				},
				change,
			);
			assert!(
				res.is_none(),
				"must reject 1,679-sat fee for two 839,500-msat HTLCs (recoverable 1,678 sat), got {res:?}"
			);

			let rate_1678 = (253u32..rate_1679)
				.rev()
				.find(|&r| fee_for_weight(r, w_change) <= 1_678)
				.expect("rate producing <= 1,678 sat fee");
			let ok = try_htlc_selection_at_rate(
				&ch_type,
				&[&h1, &h2],
				&[&c_large],
				rate_1678,
				rate_1678,
				ReplacementFloors {
					child_replaced_fee: None,
					package_replaced_fee: None,
					min_replace_rate: 0,
					min_child_rate: 0,
				},
				change,
			);
			assert!(ok.is_some(), "fee <= 1,678 sat must still qualify");

			// Pin htlc_batch_ceiling directly: two 500,500-msat HTLCs truncate to 1,000 sat, not 1,001.
			let a = htlc_candidate(0, 0xab, 1, true, 500_500, 200);
			let b = htlc_candidate(1, 0xab, 2, true, 500_500, 200);
			let trunc_a = htlc_candidate(0, 0xab, 1, true, 500_000, 200);
			let trunc_b = htlc_candidate(1, 0xab, 2, true, 500_000, 200);
			let est = FeeEstimates::floored(50_000, 50_000, 253);
			let cfg = CloseBumpConfig {
				max_fee_rate_sat_per_kwu: None,
				allow_above_limit_for_claimed_htlcs: true,
			};
			let (_, ceil_frac) = htlc_batch_ceiling(&ch_type, &[&a, &b], 2, est, cfg);
			let (_, ceil_whole) = htlc_batch_ceiling(&ch_type, &[&trunc_a, &trunc_b], 2, est, cfg);
			assert_eq!(ceil_frac, ceil_whole);
		}
	}
}
