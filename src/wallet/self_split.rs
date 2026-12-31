// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashSet;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{FeeRate, OutPoint, Txid};
use lightning::impl_writeable_tlv_based;
use lightning::ln::msgs::DecodeError;
use lightning::util::ser::Readable;

use crate::liquidity::service::reservations::ConfirmedCoin;
use crate::Error;

/// Minimum allowed output value, in satoshis, for a self-split transaction.
pub const MIN_SPLIT_OUTPUT_SATS: u64 = 10_000;
/// Minimum allowed number of split outputs created by a self-split transaction.
pub const MIN_SPLIT_OUTPUT_COUNT: u32 = 2;
/// Maximum allowed number of split outputs created by a self-split transaction.
pub const MAX_SPLIT_OUTPUT_COUNT: u32 = 50;
/// Maximum allowed fee rate, in sat/vB, for a self-split transaction.
pub const MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB: u64 = 500;
/// Minimum allowed total fee cap, in satoshis, for a self-split transaction.
const MIN_SPLIT_TOTAL_FEE_SATS: u64 = 500;
/// Rolling window, in seconds, for [`SplitUtxosPolicy::max_daily_fee_sats`].
pub(crate) const ROLLING_24H_WINDOW_SECS: u64 = 86_400;

const SPLIT_BASE_VBYTES: u64 = 11;
const P2WPKH_INPUT_VBYTES: u64 = 68;
const P2WPKH_OUTPUT_VBYTES: u64 = 31;
// Bitcoin Core / BDK minimal non-dust output threshold for P2WPKH.
const P2WPKH_DUST_LIMIT_SATS: u64 = 294;

/// Summary of confirmed unlocked funding coins, active LSPS2 reservations, and self-split state
/// returned by [`crate::Node::funding_coins_details`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FundingCoinsDetails {
	/// Total value, in satoshis, of confirmed, mature, unlocked coins available for funding.
	pub confirmed_unlocked_sats: u64,
	/// Number of confirmed, mature, unlocked coins available for funding.
	pub confirmed_unlocked_count: u32,
	/// Value, in satoshis, of the largest confirmed, mature, unlocked coin.
	pub confirmed_unlocked_largest_sats: u64,
	/// Number of confirmed, mature, unlocked coins with value at least `min_utxo_sats`, when
	/// `min_utxo_sats` was supplied.
	pub confirmed_unlocked_count_at_least_min: Option<u32>,
	/// Number of confirmed, mature, unlocked coins strictly larger than `min_utxo_sats`, when
	/// `min_utxo_sats` was supplied.
	pub splittable_oversized_count: Option<u32>,
	/// Total value, in satoshis, of unlocked unconfirmed internal change outputs.
	pub unconfirmed_change_sats: u64,
	/// Total on-chain reserve, in satoshis, required for open anchor channels.
	pub total_anchor_channels_reserve_sats: u64,
	/// Number of currently active LSPS2 buy reservations.
	pub active_lsps2_buy_reservations_count: u32,
	/// Total satoshis accounted for by active LSPS2 buy reservations.
	pub active_lsps2_buy_reservations_sats: u64,
	/// Current on-chain payment fee rate estimate, in sat/kWu.
	pub onchain_payment_fee_rate_sat_per_kwu: u64,
	/// Transaction ID of an in-flight tracked self-split, if any.
	pub pending_self_split_txid: Option<Txid>,
	/// Age, in blocks, of the in-flight tracked self-split relative to the wallet tip.
	pub pending_self_split_age_blocks: Option<u32>,
	/// Age, in seconds, of the in-flight tracked self-split relative to current wall time.
	pub pending_self_split_age_secs: Option<u64>,
	/// Total fees, in satoshis, spent on tracked self-splits in the last 24 hours.
	pub rolling_24h_split_fees_sats: u64,
	/// Age, in seconds, of the oldest LSPS2 splice signed by `ldk-node` whose negotiation has not
	/// yet completed.
	pub oldest_signed_unnegotiated_splice_age_secs: Option<u64>,
}

/// Policy parameters for [`crate::payment::OnchainPayment::split_utxos`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SplitUtxosPolicy {
	/// Minimum desired count of confirmed coins at or above `target_utxo_sats` (must be in `1..=49`).
	pub min_utxo_count: u32,
	/// Target count of confirmed coins at or above `target_utxo_sats` (must be in
	/// `(min_utxo_count + 1)..=50`).
	pub target_utxo_count: u32,
	/// Target value, in satoshis, of each split output (must be `>= MIN_SPLIT_OUTPUT_SATS`).
	pub target_utxo_sats: u64,
	/// Maximum number of explicit split outputs per transaction (must be in `2..=50`).
	pub max_outputs: u32,
	/// Maximum allowed fee rate, in sat/vB (must be in `1..=500`).
	pub max_fee_rate_sat_per_vb: u64,
	/// Maximum allowed fee, in satoshis, for a single split transaction (must be `>= 500`).
	pub max_total_fee_sats: u64,
	/// Maximum allowed rolling 24-hour fee spend, in satoshis (must be `>= max_total_fee_sats`).
	pub max_daily_fee_sats: u64,
	/// Whether splitting the last confirmed coin (or dipping into the confirmed reserve set while
	/// preserving post-split total wallet value) is permitted.
	pub allow_split_last_confirmed_coin: bool,
	/// If `true`, evaluate the split plan without mutating wallet state or broadcasting.
	pub dry_run: bool,
}

/// Reason [`crate::payment::OnchainPayment::split_utxos`] skipped creating a split transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SplitSkipReason {
	/// At least `min_utxo_count` unreserved confirmed coins already meet `target_utxo_sats`.
	SufficientUtxos,
	/// Another tracked self-split transaction is already unconfirmed in flight.
	PendingSplitInFlight,
	/// Current on-chain payment fee rate exceeds `max_fee_rate_sat_per_vb`.
	FeeRateExceedsCap,
	/// Estimated or actual transaction fee exceeds `max_total_fee_sats`.
	TotalFeeExceedsCap,
	/// Rolling 24-hour split fee spend would exceed `max_daily_fee_sats`.
	DailyFeeBudgetExceeded,
	/// Splitting would consume confirmed coins needed to preserve the anchor channel reserve.
	ReservePreservationBlocksSplit,
	/// No net-expanding split is possible with the available unreserved oversized coins.
	InsufficientOversizedCoins,
	/// Splitting would consume the last confirmed coin and `allow_split_last_confirmed_coin` is `false`.
	LastConfirmedCoinProtected,
}

/// Outcome of [`crate::payment::OnchainPayment::split_utxos`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SplitUtxosOutcome {
	/// A self-split transaction was built, signed, persisted, and queued for broadcast.
	Broadcast {
		/// Transaction ID of the broadcast self-split.
		txid: Txid,
		/// Total outputs in the transaction (split outputs plus change, if any).
		outputs_created: u32,
		/// Outputs in the transaction with value at least `target_utxo_sats`.
		eligible_outputs_created: u32,
		/// Number of confirmed inputs consumed by the transaction.
		inputs_consumed: u32,
		/// Exact fee paid by the transaction, in satoshis.
		fee_sats: u64,
		/// Fee rate used to build the transaction, in sat/kWu.
		fee_rate_sat_per_kwu: u64,
		/// Confirmed unlocked UTXO count before the split.
		confirmed_utxos_before: u32,
		/// Whether the split relied on `allow_split_last_confirmed_coin`.
		used_last_coin_opt_in: bool,
	},
	/// Dry-run evaluation found a valid split that would be broadcast.
	DryRunWouldBroadcast {
		/// Planned total outputs (split outputs plus change, if any).
		outputs_to_create: u32,
		/// Planned outputs with value at least `target_utxo_sats`.
		eligible_outputs_to_create: u32,
		/// Planned number of confirmed inputs to consume.
		inputs_to_consume: u32,
		/// Estimated transaction fee, in satoshis.
		estimated_fee_sats: u64,
		/// Fee rate evaluated, in sat/kWu.
		fee_rate_sat_per_kwu: u64,
		/// Confirmed unlocked UTXO count before the split.
		confirmed_utxos_before: u32,
		/// Whether the planned split relies on `allow_split_last_confirmed_coin`.
		used_last_coin_opt_in: bool,
	},
	/// No split was broadcast for the given typed reason.
	Skipped {
		/// Why the split was skipped.
		reason: SplitSkipReason,
		/// Confirmed unlocked UTXO count at evaluation time.
		confirmed_utxos_before: u32,
		/// Human-readable diagnostic detail.
		detail: String,
	},
}

/// Internal result of [`crate::wallet::Wallet::split_utxos`], pairing the outcome with any
/// unestablished reservations that reconciliation removed for the caller to fail back outside
/// wallet locks.
pub(crate) struct SplitUtxosCallResult {
	pub(crate) result: Result<SplitUtxosOutcome, Error>,
	pub(crate) to_fail_back: Vec<(PublicKey, u128)>,
}

impl SplitUtxosCallResult {
	pub(crate) fn err(error: Error) -> Self {
		Self { result: Err(error), to_fail_back: Vec::new() }
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrackedSelfSplit {
	pub(crate) txid: Txid,
	pub(crate) inputs: Vec<OutPoint>,
	pub(crate) created_at_height: u32,
	pub(crate) created_at_unix_secs: u64,
	pub(crate) output_count: u32,
	pub(crate) output_amount_sats: u64,
	pub(crate) fee_sats: u64,
}

impl_writeable_tlv_based!(TrackedSelfSplit, {
	(1_000_002, txid, required),
	(1_000_004, inputs, required_vec),
	(1_000_006, created_at_height, required),
	(1_000_008, created_at_unix_secs, required),
	(1_000_010, output_count, required),
	(1_000_012, output_amount_sats, required),
	(1_000_014, fee_sats, required),
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SplitFeeSpend {
	pub(crate) txid: Txid,
	pub(crate) unix_secs: u64,
	pub(crate) fee_sats: u64,
}

impl_writeable_tlv_based!(SplitFeeSpend, {
	(1_000_002, txid, required),
	(1_000_004, unix_secs, required),
	(1_000_006, fee_sats, required),
});

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SelfSplitState {
	pub(crate) pending: Option<TrackedSelfSplit>,
	pub(crate) recent_24h_fees: Vec<SplitFeeSpend>,
}

impl_writeable_tlv_based!(SelfSplitState, {
	(1_000_002, pending, option),
	(1_000_004, recent_24h_fees, required_vec),
});

impl SelfSplitState {
	pub(crate) fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
		let mut cursor = bytes;
		let state = Self::read(&mut cursor)?;
		if !cursor.is_empty() {
			return Err(DecodeError::InvalidValue);
		}
		Ok(state)
	}

	pub(crate) fn prune_recent_fees(&mut self, now_unix_secs: u64) -> bool {
		let before = self.recent_24h_fees.len();
		self.recent_24h_fees.retain(|entry| {
			now_unix_secs.saturating_sub(entry.unix_secs) < ROLLING_24H_WINDOW_SECS
		});
		self.recent_24h_fees.len() != before
	}

	pub(crate) fn rolling_24h_fees_sats(&self, now_unix_secs: u64) -> u64 {
		self.recent_24h_fees
			.iter()
			.filter(|entry| now_unix_secs.saturating_sub(entry.unix_secs) < ROLLING_24H_WINDOW_SECS)
			.fold(0u64, |acc, entry| acc.saturating_add(entry.fee_sats))
	}

	pub(crate) fn record_pending(&mut self, tracked: TrackedSelfSplit, now_unix_secs: u64) {
		self.prune_recent_fees(now_unix_secs);
		self.recent_24h_fees.retain(|e| e.txid != tracked.txid);
		self.recent_24h_fees.push(SplitFeeSpend {
			txid: tracked.txid,
			unix_secs: tracked.created_at_unix_secs,
			fee_sats: tracked.fee_sats,
		});
		self.pending = Some(tracked);
	}

	pub(crate) fn clear_pending(&mut self, remove_from_recent_fees: bool) -> bool {
		let Some(pending) = self.pending.take() else {
			return false;
		};
		if remove_from_recent_fees {
			self.recent_24h_fees.retain(|e| e.txid != pending.txid);
		}
		true
	}
}

pub(crate) fn validate_split_policy(policy: &SplitUtxosPolicy) -> Result<(), Error> {
	if policy.min_utxo_count < 1 || policy.min_utxo_count >= MAX_SPLIT_OUTPUT_COUNT {
		return Err(Error::InvalidParams);
	}
	if policy.target_utxo_count <= policy.min_utxo_count
		|| policy.target_utxo_count > MAX_SPLIT_OUTPUT_COUNT
	{
		return Err(Error::InvalidParams);
	}
	if policy.target_utxo_sats < MIN_SPLIT_OUTPUT_SATS {
		return Err(Error::InvalidParams);
	}
	if policy.max_outputs < MIN_SPLIT_OUTPUT_COUNT || policy.max_outputs > MAX_SPLIT_OUTPUT_COUNT {
		return Err(Error::InvalidParams);
	}
	if policy.max_fee_rate_sat_per_vb < 1
		|| policy.max_fee_rate_sat_per_vb > MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB
	{
		return Err(Error::InvalidParams);
	}
	if policy.max_total_fee_sats < MIN_SPLIT_TOTAL_FEE_SATS {
		return Err(Error::InvalidParams);
	}
	if policy.max_daily_fee_sats < policy.max_total_fee_sats {
		return Err(Error::InvalidParams);
	}
	Ok(())
}

fn ceil_div(num: u64, den: u64) -> u64 {
	num.saturating_add(den - 1) / den
}

pub(crate) fn p2wpkh_input_fee_sats(rate: FeeRate) -> u64 {
	let weight = P2WPKH_INPUT_VBYTES.saturating_mul(4);
	ceil_div(weight.saturating_mul(rate.to_sat_per_kwu()), 1000)
}

pub(crate) fn estimate_split_tx_fee_sats(
	input_count: usize, split_outputs: u32, has_change: bool, rate: FeeRate,
) -> u64 {
	let total_outputs = u64::from(split_outputs) + u64::from(has_change);
	let vbytes = SPLIT_BASE_VBYTES
		.saturating_add(P2WPKH_INPUT_VBYTES.saturating_mul(input_count as u64))
		.saturating_add(P2WPKH_OUTPUT_VBYTES.saturating_mul(total_outputs));
	ceil_div(vbytes.saturating_mul(4).saturating_mul(rate.to_sat_per_kwu()), 1000)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SplitPlan {
	pub(crate) inputs: Vec<ConfirmedCoin>,
	pub(crate) actual_outputs: u32,
	pub(crate) outputs_to_create: u32,
	pub(crate) eligible_outputs_to_create: u32,
	pub(crate) estimated_fee_sats: u64,
	pub(crate) change_sats: u64,
	pub(crate) used_last_coin_opt_in: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SplitPlanOutcome {
	Plan(SplitPlan),
	Skipped { reason: SplitSkipReason, detail: String },
}

fn plan_net_expanding_split(
	candidates: &[ConfirmedCoin], max_inputs: usize, eligible_count: u32,
	policy: &SplitUtxosPolicy, split_rate: FeeRate,
) -> Option<SplitPlan> {
	if max_inputs == 0 {
		return None;
	}
	let mut oversized: Vec<ConfirmedCoin> =
		candidates.iter().copied().filter(|c| c.value_sats > policy.target_utxo_sats).collect();
	oversized
		.sort_by(|a, b| b.value_sats.cmp(&a.value_sats).then_with(|| b.outpoint.cmp(&a.outpoint)));
	if oversized.is_empty() {
		return None;
	}

	let limit = oversized.len().min(max_inputs);
	for m in 1..=limit {
		let selected = &oversized[..m];
		let sum_in: u64 = selected.iter().fold(0u64, |acc, c| acc.saturating_add(c.value_sats));
		let remaining_eligible = eligible_count.saturating_sub(m as u32);
		let max_needed = policy.target_utxo_count.saturating_sub(remaining_eligible);
		let upper = max_needed.min(policy.max_outputs).min(policy.target_utxo_count);
		if upper < MIN_SPLIT_OUTPUT_COUNT {
			continue;
		}
		for actual_outputs in (MIN_SPLIT_OUTPUT_COUNT..=upper).rev() {
			let outputs_total = u64::from(actual_outputs).saturating_mul(policy.target_utxo_sats);
			let fee_with_change = estimate_split_tx_fee_sats(m, actual_outputs, true, split_rate);
			let fee_no_change = estimate_split_tx_fee_sats(m, actual_outputs, false, split_rate);

			let (estimated_fee_sats, change_sats, has_change) = if sum_in
				>= outputs_total
					.saturating_add(fee_with_change)
					.saturating_add(P2WPKH_DUST_LIMIT_SATS)
			{
				(fee_with_change, sum_in - outputs_total - fee_with_change, true)
			} else if sum_in >= outputs_total.saturating_add(fee_no_change) {
				(sum_in - outputs_total, 0, false)
			} else {
				continue;
			};

			let eligible_outputs_to_create =
				actual_outputs + u32::from(change_sats >= policy.target_utxo_sats);
			if eligible_outputs_to_create > m as u32 {
				return Some(SplitPlan {
					inputs: selected.to_vec(),
					actual_outputs,
					outputs_to_create: actual_outputs + u32::from(has_change),
					eligible_outputs_to_create,
					estimated_fee_sats,
					change_sats,
					used_last_coin_opt_in: false,
				});
			}
		}
	}
	None
}

pub(crate) fn plan_split_utxos(
	policy: &SplitUtxosPolicy, unreserved: &[ConfirmedCoin], cur_anchor_reserve_sats: u64,
	split_rate: FeeRate, bump_rate: FeeRate, rolling_24h_used_sats: u64,
) -> SplitPlanOutcome {
	if rolling_24h_used_sats >= policy.max_daily_fee_sats {
		return SplitPlanOutcome::Skipped {
			reason: SplitSkipReason::DailyFeeBudgetExceeded,
			detail: format!(
				"rolling 24h split fees {} sat reached max_daily_fee_sats {} sat",
				rolling_24h_used_sats, policy.max_daily_fee_sats
			),
		};
	}

	let eligible_count =
		unreserved.iter().filter(|c| c.value_sats >= policy.target_utxo_sats).count() as u32;
	if eligible_count >= policy.min_utxo_count {
		return SplitPlanOutcome::Skipped {
			reason: SplitSkipReason::SufficientUtxos,
			detail: format!(
				"{} unreserved confirmed coins >= {} sat already meet min_utxo_count {}",
				eligible_count, policy.target_utxo_sats, policy.min_utxo_count
			),
		};
	}

	let input_fee_at_bump = p2wpkh_input_fee_sats(bump_rate);
	let (strict_splittable, strict_max_inputs) = if cur_anchor_reserve_sats > 0 {
		let mut by_eff: Vec<(u64, ConfirmedCoin)> = unreserved
			.iter()
			.copied()
			.filter_map(|c| {
				let eff = c.value_sats.saturating_sub(input_fee_at_bump);
				(eff > 0).then_some((eff, c))
			})
			.collect();
		by_eff.sort_by(|a, b| {
			a.0.cmp(&b.0)
				.then_with(|| a.1.value_sats.cmp(&b.1.value_sats))
				.then_with(|| a.1.outpoint.cmp(&b.1.outpoint))
		});
		let mut reserve_set = HashSet::new();
		let mut reserve_eff = 0u64;
		for (eff, coin) in by_eff {
			if reserve_eff >= cur_anchor_reserve_sats {
				break;
			}
			reserve_set.insert(coin.outpoint);
			reserve_eff = reserve_eff.saturating_add(eff);
		}
		if reserve_eff < cur_anchor_reserve_sats {
			(Vec::new(), 0)
		} else {
			let splittable: Vec<ConfirmedCoin> =
				unreserved.iter().copied().filter(|c| !reserve_set.contains(&c.outpoint)).collect();
			let max_inputs = splittable.len();
			(splittable, max_inputs)
		}
	} else {
		let splittable = unreserved.to_vec();
		let max_inputs = unreserved.len().saturating_sub(1);
		(splittable, max_inputs)
	};

	let plan = if let Some(plan) = plan_net_expanding_split(
		&strict_splittable,
		strict_max_inputs,
		eligible_count,
		policy,
		split_rate,
	) {
		plan
	} else {
		let Some(mut fallback) = plan_net_expanding_split(
			unreserved,
			unreserved.len(),
			eligible_count,
			policy,
			split_rate,
		) else {
			return SplitPlanOutcome::Skipped {
				reason: SplitSkipReason::InsufficientOversizedCoins,
				detail: format!(
					"no net-expanding split possible for target_utxo_sats {} sat across {} unreserved confirmed coins",
					policy.target_utxo_sats,
					unreserved.len()
				),
			};
		};

		if !policy.allow_split_last_confirmed_coin {
			let (reason, detail) = if unreserved.len() == 1 || cur_anchor_reserve_sats == 0 {
				(
					SplitSkipReason::LastConfirmedCoinProtected,
					"splitting would consume the last confirmed coin and allow_split_last_confirmed_coin is false".to_string(),
				)
			} else {
				(
					SplitSkipReason::ReservePreservationBlocksSplit,
					format!(
						"preserving confirmed anchor reserve {} sat at {} sat/kWu leaves no splittable oversized coins",
						cur_anchor_reserve_sats,
						bump_rate.to_sat_per_kwu()
					),
				)
			};
			return SplitPlanOutcome::Skipped { reason, detail };
		}

		let consumed: HashSet<OutPoint> = fallback.inputs.iter().map(|c| c.outpoint).collect();
		let untouched_sats: u64 = unreserved
			.iter()
			.filter(|c| !consumed.contains(&c.outpoint))
			.fold(0u64, |acc, c| acc.saturating_add(c.value_sats));
		let post_split_total_sats = untouched_sats
			.saturating_add(
				u64::from(fallback.actual_outputs).saturating_mul(policy.target_utxo_sats),
			)
			.saturating_add(fallback.change_sats);
		if post_split_total_sats < cur_anchor_reserve_sats {
			return SplitPlanOutcome::Skipped {
				reason: SplitSkipReason::ReservePreservationBlocksSplit,
				detail: format!(
					"post-split wallet total {} sat would fall below anchor reserve {} sat",
					post_split_total_sats, cur_anchor_reserve_sats
				),
			};
		}
		fallback.used_last_coin_opt_in = true;
		fallback
	};

	if plan.estimated_fee_sats > policy.max_total_fee_sats {
		return SplitPlanOutcome::Skipped {
			reason: SplitSkipReason::TotalFeeExceedsCap,
			detail: format!(
				"estimated fee {} sat exceeds max_total_fee_sats {} sat",
				plan.estimated_fee_sats, policy.max_total_fee_sats
			),
		};
	}

	if rolling_24h_used_sats.saturating_add(plan.estimated_fee_sats) > policy.max_daily_fee_sats {
		return SplitPlanOutcome::Skipped {
			reason: SplitSkipReason::DailyFeeBudgetExceeded,
			detail: format!(
				"rolling 24h split fees {} sat + estimated fee {} sat exceed max_daily_fee_sats {} sat",
				rolling_24h_used_sats, plan.estimated_fee_sats, policy.max_daily_fee_sats
			),
		};
	}

	SplitPlanOutcome::Plan(plan)
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;
	use lightning::util::ser::Writeable;

	use super::*;

	fn coin(id: u8, value_sats: u64) -> ConfirmedCoin {
		ConfirmedCoin {
			outpoint: OutPoint::new(Txid::from_byte_array([id; 32]), 0),
			value_sats,
			spliceable: true,
		}
	}

	fn default_policy() -> SplitUtxosPolicy {
		SplitUtxosPolicy {
			min_utxo_count: 4,
			target_utxo_count: 10,
			target_utxo_sats: 500_000,
			max_outputs: 10,
			max_fee_rate_sat_per_vb: 25,
			max_total_fee_sats: 50_000,
			max_daily_fee_sats: 250_000,
			allow_split_last_confirmed_coin: false,
			dry_run: false,
		}
	}

	#[test]
	fn self_split_state_tlv_round_trip_and_rolling_pruning() {
		let txid_old = Txid::from_byte_array([1; 32]);
		let txid_new = Txid::from_byte_array([2; 32]);
		let mut state = SelfSplitState {
			pending: None,
			recent_24h_fees: vec![SplitFeeSpend {
				txid: txid_old,
				unix_secs: 1_000,
				fee_sats: 900,
			}],
		};
		let tracked = TrackedSelfSplit {
			txid: txid_new,
			inputs: vec![OutPoint::new(Txid::from_byte_array([9; 32]), 1)],
			created_at_height: 120,
			created_at_unix_secs: 90_000,
			output_count: 8,
			output_amount_sats: 500_000,
			fee_sats: 1_500,
		};
		state.record_pending(tracked.clone(), 90_000);
		assert_eq!(state.pending, Some(tracked));
		assert_eq!(state.recent_24h_fees.len(), 1);
		assert_eq!(state.rolling_24h_fees_sats(90_000), 1_500);
		assert_eq!(state.rolling_24h_fees_sats(90_000 + ROLLING_24H_WINDOW_SECS), 0);

		let encoded = state.encode();
		let decoded = SelfSplitState::decode(&encoded).unwrap();
		assert_eq!(decoded, state);
		assert!(SelfSplitState::decode(&[&encoded[..], &[0u8]].concat()).is_err());

		let mut cleared = decoded;
		assert!(cleared.clear_pending(true));
		assert!(cleared.pending.is_none());
		assert!(cleared.recent_24h_fees.is_empty());
	}

	#[test]
	fn policy_validation_rejects_out_of_bounds_values() {
		assert_eq!(validate_split_policy(&default_policy()), Ok(()));

		let bad_cases = [
			SplitUtxosPolicy { min_utxo_count: 0, ..default_policy() },
			SplitUtxosPolicy { min_utxo_count: 50, target_utxo_count: 50, ..default_policy() },
			SplitUtxosPolicy { min_utxo_count: 4, target_utxo_count: 4, ..default_policy() },
			SplitUtxosPolicy { target_utxo_count: 51, ..default_policy() },
			SplitUtxosPolicy { target_utxo_sats: MIN_SPLIT_OUTPUT_SATS - 1, ..default_policy() },
			SplitUtxosPolicy { max_outputs: 1, ..default_policy() },
			SplitUtxosPolicy { max_outputs: 51, ..default_policy() },
			SplitUtxosPolicy { max_fee_rate_sat_per_vb: 0, ..default_policy() },
			SplitUtxosPolicy {
				max_fee_rate_sat_per_vb: MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB + 1,
				..default_policy()
			},
			SplitUtxosPolicy { max_total_fee_sats: 499, ..default_policy() },
			SplitUtxosPolicy {
				max_total_fee_sats: 10_000,
				max_daily_fee_sats: 9_999,
				..default_policy()
			},
		];
		for policy in bad_cases {
			assert_eq!(validate_split_policy(&policy), Err(Error::InvalidParams));
		}
	}

	#[test]
	fn refuses_non_expanding_two_600k_coins_for_500k_target() {
		let coins = vec![coin(1, 600_000), coin(2, 600_000), coin(3, 50_000)];
		let rate = FeeRate::from_sat_per_vb_u32(10);
		let out = plan_split_utxos(&default_policy(), &coins, 25_000, rate, rate, 0);
		assert!(matches!(
			out,
			SplitPlanOutcome::Skipped { reason: SplitSkipReason::InsufficientOversizedCoins, .. }
		));
	}

	#[test]
	fn effective_value_reserve_preservation_blocks_50k_allows_25k_and_ignores_dust() {
		let rate_10 = FeeRate::from_sat_per_vb_u32(10);

		// [5M, 20k, 20k] at 10 sat/vB: eff(20k) = 19_320, two 20k coins = 38_640.
		let coins = vec![coin(1, 5_000_000), coin(2, 20_000), coin(3, 20_000)];
		let blocked_50k = plan_split_utxos(&default_policy(), &coins, 50_000, rate_10, rate_10, 0);
		assert!(matches!(
			blocked_50k,
			SplitPlanOutcome::Skipped {
				reason: SplitSkipReason::ReservePreservationBlocksSplit,
				..
			}
		));

		let allowed_25k = plan_split_utxos(&default_policy(), &coins, 25_000, rate_10, rate_10, 0);
		match allowed_25k {
			SplitPlanOutcome::Plan(plan) => {
				assert_eq!(plan.inputs, vec![coin(1, 5_000_000)]);
				assert!(!plan.used_last_coin_opt_in);
				assert!(plan.eligible_outputs_to_create > 1);
			},
			other => panic!("expected split plan for 25k reserve, got {:?}", other),
		}

		// [5M, 600, 600] at 10 sat/vB: eff(600) = 0 (680 sat input fee), so dust is ignored.
		let dusty = vec![coin(1, 5_000_000), coin(2, 600), coin(3, 600)];
		let blocked_dusty =
			plan_split_utxos(&default_policy(), &dusty, 25_000, rate_10, rate_10, 0);
		assert!(matches!(
			blocked_dusty,
			SplitPlanOutcome::Skipped {
				reason: SplitSkipReason::ReservePreservationBlocksSplit,
				..
			}
		));
	}

	#[test]
	fn single_5m_coin_with_25k_reserve_respects_allow_split_last_confirmed_coin() {
		let rate_10 = FeeRate::from_sat_per_vb_u32(10);
		let coins = vec![coin(1, 5_000_000)];

		let blocked = plan_split_utxos(&default_policy(), &coins, 25_000, rate_10, rate_10, 0);
		assert!(matches!(
			blocked,
			SplitPlanOutcome::Skipped { reason: SplitSkipReason::LastConfirmedCoinProtected, .. }
		));

		let opt_in_policy =
			SplitUtxosPolicy { allow_split_last_confirmed_coin: true, ..default_policy() };
		let allowed = plan_split_utxos(&opt_in_policy, &coins, 25_000, rate_10, rate_10, 0);
		match allowed {
			SplitPlanOutcome::Plan(plan) => {
				assert_eq!(plan.inputs, vec![coin(1, 5_000_000)]);
				assert!(plan.used_last_coin_opt_in);
				assert!(plan.eligible_outputs_to_create > 1);
			},
			other => panic!("expected split plan under opt-in, got {:?}", other),
		}
	}
}
