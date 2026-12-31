// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::RwLock;

use bitcoin::FeeRate;
use lightning::chain::chaininterface::{
	ConfirmationTarget as LdkConfirmationTarget, FeeEstimator as LdkFeeEstimator,
	FEERATE_FLOOR_SATS_PER_KW,
};

use crate::fee_tiers::MIN_ONCHAIN_FEERATE_SAT_PER_KWU;

/// The highest fee rate we use for any confirmation target (2,000 sats/vB), in sats per 1000
/// weight units.
///
/// This is roughly twice the highest estimates seen on mainnet, so it should never bind in
/// practice.
pub(crate) const MAX_FEERATE_SATS_PER_KW: u64 = 2_000 * 250;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) enum ConfirmationTarget {
	/// The default target for onchain payments.
	OnchainPayment,
	/// The economical target for onchain payments.
	OnchainPaymentLow,
	/// The priority target for onchain payments.
	OnchainPaymentHigh,
	/// The target used for funding transactions.
	ChannelFunding,
	/// Targets used by LDK.
	Lightning(LdkConfirmationTarget),
}

pub(crate) trait FeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate;
}

impl From<LdkConfirmationTarget> for ConfirmationTarget {
	fn from(value: LdkConfirmationTarget) -> Self {
		Self::Lightning(value)
	}
}

pub(crate) struct OnchainFeeEstimator {
	fee_rate_cache: RwLock<HashMap<ConfirmationTarget, FeeRate>>,
}

impl OnchainFeeEstimator {
	pub(crate) fn new() -> Self {
		let fee_rate_cache = RwLock::new(HashMap::new());
		Self { fee_rate_cache }
	}

	// Updates the fee rate cache and returns if the new values changed.
	pub(crate) fn set_fee_rate_cache(
		&self, fee_rate_cache_update: HashMap<ConfirmationTarget, FeeRate>,
	) -> bool {
		let mut locked_fee_rate_cache = self.fee_rate_cache.write().expect("lock");
		if fee_rate_cache_update != *locked_fee_rate_cache {
			*locked_fee_rate_cache = fee_rate_cache_update;
			true
		} else {
			false
		}
	}
}

impl FeeEstimator for OnchainFeeEstimator {
	fn estimate_fee_rate(&self, confirmation_target: ConfirmationTarget) -> FeeRate {
		let locked_fee_rate_cache = self.fee_rate_cache.read().expect("lock");

		let fallback_sats_kwu = get_fallback_rate_for_target(confirmation_target);

		// We'll fall back on this, if we really don't have any other information.
		let fallback_rate = FeeRate::from_sat_per_kwu(fallback_sats_kwu as u64);

		let estimate = *locked_fee_rate_cache.get(&confirmation_target).unwrap_or(&fallback_rate);

		// LDK and peers require `FEERATE_FLOOR_SATS_PER_KW`, our own sends need only relay, and
		// the upper bound limits what a bad chain source can make us pay.
		let floor = match confirmation_target {
			ConfirmationTarget::OnchainPayment
			| ConfirmationTarget::OnchainPaymentLow
			| ConfirmationTarget::OnchainPaymentHigh => MIN_ONCHAIN_FEERATE_SAT_PER_KWU,
			ConfirmationTarget::ChannelFunding | ConfirmationTarget::Lightning(_) => {
				FEERATE_FLOOR_SATS_PER_KW as u64
			},
		};
		FeeRate::from_sat_per_kwu(estimate.to_sat_per_kwu().clamp(floor, MAX_FEERATE_SATS_PER_KW))
	}
}

impl LdkFeeEstimator for OnchainFeeEstimator {
	fn get_est_sat_per_1000_weight(&self, confirmation_target: LdkConfirmationTarget) -> u32 {
		self.estimate_fee_rate(confirmation_target.into())
			.to_sat_per_kwu()
			.try_into()
			.unwrap_or_else(|_| get_fallback_rate_for_ldk_target(confirmation_target))
	}
}

pub(crate) fn get_num_block_defaults_for_target(target: ConfirmationTarget) -> usize {
	match target {
		ConfirmationTarget::OnchainPayment => 6,
		ConfirmationTarget::OnchainPaymentLow => 144,
		ConfirmationTarget::OnchainPaymentHigh => 1,
		ConfirmationTarget::ChannelFunding => 12,
		ConfirmationTarget::Lightning(ldk_target) => match ldk_target {
			LdkConfirmationTarget::MaximumFeeEstimate => 1,
			LdkConfirmationTarget::UrgentOnChainSweep => 6,
			LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => 1008,
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => 144,
			LdkConfirmationTarget::AnchorChannelFee => 1008,
			LdkConfirmationTarget::NonAnchorChannelFee => 12,
			LdkConfirmationTarget::ChannelCloseMinimum => 144,
			LdkConfirmationTarget::OutputSpendingFee => 12,
		},
	}
}

pub(crate) fn get_fallback_rate_for_target(target: ConfirmationTarget) -> u32 {
	match target {
		ConfirmationTarget::OnchainPayment => 1000,
		ConfirmationTarget::OnchainPaymentLow => 250,
		ConfirmationTarget::OnchainPaymentHigh => 2000,
		ConfirmationTarget::ChannelFunding => 1000,
		ConfirmationTarget::Lightning(ldk_target) => get_fallback_rate_for_ldk_target(ldk_target),
	}
}

pub(crate) fn get_fallback_rate_for_ldk_target(target: LdkConfirmationTarget) -> u32 {
	match target {
		LdkConfirmationTarget::MaximumFeeEstimate => 8000,
		LdkConfirmationTarget::UrgentOnChainSweep => 5000,
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => FEERATE_FLOOR_SATS_PER_KW,
		LdkConfirmationTarget::AnchorChannelFee => 500,
		LdkConfirmationTarget::NonAnchorChannelFee => 1000,
		LdkConfirmationTarget::ChannelCloseMinimum => 500,
		LdkConfirmationTarget::OutputSpendingFee => 1000,
	}
}

pub(crate) fn get_all_conf_targets() -> [ConfirmationTarget; 12] {
	[
		ConfirmationTarget::OnchainPayment,
		ConfirmationTarget::OnchainPaymentLow,
		ConfirmationTarget::OnchainPaymentHigh,
		ConfirmationTarget::ChannelFunding,
		LdkConfirmationTarget::MaximumFeeEstimate.into(),
		LdkConfirmationTarget::UrgentOnChainSweep.into(),
		LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee.into(),
		LdkConfirmationTarget::AnchorChannelFee.into(),
		LdkConfirmationTarget::NonAnchorChannelFee.into(),
		LdkConfirmationTarget::ChannelCloseMinimum.into(),
		LdkConfirmationTarget::OutputSpendingFee.into(),
	]
}

pub(crate) fn apply_post_estimation_adjustments(
	target: ConfirmationTarget, estimated_rate: FeeRate,
) -> FeeRate {
	match target {
		ConfirmationTarget::Lightning(
			LdkConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
		) => {
			let slightly_less_than_background = estimated_rate
				.to_sat_per_kwu()
				.saturating_sub(250)
				.max(FEERATE_FLOOR_SATS_PER_KW as u64);
			FeeRate::from_sat_per_kwu(slightly_less_than_background)
		},
		ConfirmationTarget::Lightning(LdkConfirmationTarget::MaximumFeeEstimate) => {
			// MaximumFeeEstimate is mostly used for protection against fee-inflation attacks. As
			// users were previously impacted by this limit being too restrictive (read: too low),
			// we bump it here a bit to give them some leeway.
			let slightly_bump = estimated_rate
				.to_sat_per_kwu()
				.saturating_mul(11)
				.saturating_div(10)
				.saturating_add(2500);
			FeeRate::from_sat_per_kwu(slightly_bump)
		},
		_ => estimated_rate,
	}
}

/// 1.5 times `estimate`: the most a channel funding transaction may pay when the caller sets no
/// maximum.
pub(crate) fn max_funding_feerate(estimate: FeeRate) -> FeeRate {
	let sats_per_kwu = estimate.to_sat_per_kwu();
	FeeRate::from_sat_per_kwu(sats_per_kwu.saturating_add(sats_per_kwu / 2))
}

/// The most a splice may pay: `max_feerate`, or [`max_funding_feerate`] of `min_feerate` if unset.
/// `None` if `max_feerate` is below `min_feerate`.
pub(crate) fn splice_max_feerate(
	min_feerate: FeeRate, max_feerate: Option<FeeRate>,
) -> Option<FeeRate> {
	let max = max_feerate.unwrap_or_else(|| max_funding_feerate(min_feerate));
	(max >= min_feerate).then_some(max)
}

/// The feerate a new splice contribution bids: `min_feerate`, or the template's RBF minimum when
/// that is higher and within `max_feerate`.
pub(crate) fn splice_bid_feerate(
	min_feerate: FeeRate, max_feerate: FeeRate, min_rbf_feerate: Option<FeeRate>,
) -> FeeRate {
	match min_rbf_feerate {
		Some(min_rbf_feerate) if min_rbf_feerate <= max_feerate => min_feerate.max(min_rbf_feerate),
		_ => min_feerate,
	}
}

/// The feerate to pay for replacing a pending splice's in-flight funding transaction via RBF, or
/// `None` if the RBF can't be done within `max_feerate`.
///
/// It is `min_feerate`, or the template's RBF minimum if that is higher (required to replace the
/// transaction).
pub(crate) fn rbf_splice_feerate(
	min_feerate: FeeRate, max_feerate: FeeRate, min_rbf_feerate: FeeRate,
) -> Option<FeeRate> {
	let target = min_feerate.max(min_rbf_feerate);
	(target <= max_feerate).then_some(target)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn splice_max_feerate_defaults_to_one_and_a_half_times_the_minimum() {
		let kwu = FeeRate::from_sat_per_kwu;
		assert_eq!(splice_max_feerate(kwu(253), None), Some(kwu(253 * 3 / 2)));
		assert_eq!(splice_max_feerate(kwu(253), Some(kwu(253))), Some(kwu(253)));
		assert_eq!(splice_max_feerate(kwu(253), Some(kwu(1000))), Some(kwu(1000)));
		assert_eq!(splice_max_feerate(kwu(253), Some(kwu(252))), None);
	}

	#[test]
	fn splice_bid_feerate_takes_the_rbf_minimum_only_within_the_max() {
		let kwu = FeeRate::from_sat_per_kwu;
		assert_eq!(splice_bid_feerate(kwu(253), kwu(379), None), kwu(253));
		assert_eq!(splice_bid_feerate(kwu(253), kwu(379), Some(kwu(278))), kwu(278));
		assert_eq!(splice_bid_feerate(kwu(500), kwu(750), Some(kwu(278))), kwu(500));
		assert_eq!(splice_bid_feerate(kwu(253), kwu(253), Some(kwu(278))), kwu(253));
	}

	#[test]
	fn rbf_splice_feerate_target() {
		let kwu = FeeRate::from_sat_per_kwu;
		// Estimate below the RBF minimum but within the max: pay the minimum to replace the
		// transaction.
		assert_eq!(rbf_splice_feerate(kwu(253), kwu(253 * 3 / 2), kwu(278)), Some(kwu(278)));
		// Estimate risen above the RBF minimum: pay the higher estimate, not the stale minimum.
		assert_eq!(rbf_splice_feerate(kwu(500), kwu(500 * 3 / 2), kwu(278)), Some(kwu(500)));
		// RBF minimum above the max (1.5x a fallen estimate): we can't RBF within it.
		assert_eq!(rbf_splice_feerate(kwu(100), kwu(150), kwu(278)), None);
		// A caller's max below the estimate: we can't RBF within it either.
		assert_eq!(rbf_splice_feerate(kwu(500), kwu(400), kwu(278)), None);
	}
}
