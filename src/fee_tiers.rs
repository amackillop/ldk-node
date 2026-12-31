// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Fee rates for interactive on-chain payments, which only need to relay and so may go below the
//! floor LDK requires for channel transactions.

use bitcoin::FeeRate;

use crate::fee_estimator::ConfirmationTarget;
use crate::ffi::{maybe_wrap, FfiFeeRate};

/// Lowest fee rate of an on-chain payment: 100 sat/kvB (0.1 sat/vB), the default `minrelaytxfee`
/// of Bitcoin Core 29.1 and later.
pub const MIN_ONCHAIN_FEERATE_SAT_PER_KWU: u64 = 25;

/// What a splice-out fee bump adds to LDK's RBF minimum. LDK's step of at least 25 sat/kWu can
/// round to one satoshi under BIP125 rule 4; 27 clears it for splices of 598 WU and more.
pub const MIN_SPLICE_RBF_EXTRA_SAT_PER_KWU: u64 = 2;

/// Fee rate estimates for on-chain payments, with `low <= medium <= high`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "uniffi"), derive(Copy))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OnchainFeeEstimates {
	/// Economical: confirmation within 144 blocks, about a day.
	pub low: FfiFeeRate,
	/// Standard: confirmation within 6 blocks, about an hour.
	pub medium: FfiFeeRate,
	/// Priority: confirmation in the next block, about 10 minutes.
	pub high: FfiFeeRate,
}

/// Raises each tier to at least the one below it, as separate estimates can cross.
pub(crate) fn monotonic_estimates(
	low: FeeRate, medium: FeeRate, high: FeeRate,
) -> OnchainFeeEstimates {
	let medium = medium.max(low);
	let high = high.max(medium);
	OnchainFeeEstimates { low: maybe_wrap(low), medium: maybe_wrap(medium), high: maybe_wrap(high) }
}

/// The lowest feerate a splice-out fee bump may pay, given LDK's RBF minimum.
pub(crate) fn min_splice_bump_feerate(min_rbf_feerate: FeeRate) -> FeeRate {
	FeeRate::from_sat_per_kwu(
		min_rbf_feerate.to_sat_per_kwu().saturating_add(MIN_SPLICE_RBF_EXTRA_SAT_PER_KWU),
	)
}

/// Converts an Esplora estimate in sat/vB for `target`, using 1 sat/vB if there is none.
pub(crate) fn esplora_fee_rate(target: ConfirmationTarget, sat_per_vb: Option<f32>) -> FeeRate {
	match target {
		ConfirmationTarget::OnchainPayment
		| ConfirmationTarget::OnchainPaymentLow
		| ConfirmationTarget::OnchainPaymentHigh => {
			let sat_per_vb = sat_per_vb.map_or(1.0, |rate| rate.max(0.1));
			// Rounding up would add 1 sat/kWu to exact rates that `f32` holds inexactly.
			FeeRate::from_sat_per_kwu((f64::from(sat_per_vb) * 250.0).round() as u64)
		},
		ConfirmationTarget::ChannelFunding | ConfirmationTarget::Lightning(_) => {
			let sat_per_vb = sat_per_vb.map_or(1.0, |rate| rate.max(1.0));
			FeeRate::from_sat_per_kwu((sat_per_vb * 250.0) as u64)
		},
	}
}

#[cfg(test)]
mod tests {
	use std::collections::HashMap;

	use bitcoin::absolute::LockTime;
	use bitcoin::transaction::Version;
	use bitcoin::{ScriptBuf, Transaction};
	use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
	use lightning::util::ser::Writeable;

	use super::*;
	use crate::fee_estimator::{
		apply_post_estimation_adjustments, get_all_conf_targets, FeeEstimator, OnchainFeeEstimator,
	};
	use crate::ffi::maybe_map_fee_rate;
	use crate::wallet::prepared_tx::{
		PreparedOnchainTxRecord, PreparedSendKind, PreparedSendRequest,
	};

	fn kwu(rate: u64) -> FeeRate {
		FeeRate::from_sat_per_kwu(rate)
	}

	fn tiers(estimates: OnchainFeeEstimates) -> [u64; 3] {
		[estimates.low, estimates.medium, estimates.high]
			.map(|rate| maybe_map_fee_rate(rate).to_sat_per_kwu())
	}

	#[test]
	fn estimates_never_decrease_with_priority() {
		let of = |low, medium, high| tiers(monotonic_estimates(kwu(low), kwu(medium), kwu(high)));
		assert_eq!(of(25, 100, 500), [25, 100, 500]);
		assert_eq!(of(300, 100, 500), [300, 300, 500]);
		assert_eq!(of(100, 500, 200), [100, 500, 500]);
		assert_eq!(of(900, 500, 200), [900, 900, 900]);
	}

	#[test]
	fn only_the_maximum_estimate_inflates_the_next_block_rate() {
		let adjusted = |target| apply_post_estimation_adjustments(target, kwu(1_000));
		assert_eq!(adjusted(ConfirmationTarget::OnchainPaymentHigh), kwu(1_000));
		assert_eq!(adjusted(ConfirmationTarget::OnchainPayment), kwu(1_000));
		assert_eq!(adjusted(ConfirmationTarget::OnchainPaymentLow), kwu(1_000));
		assert_eq!(adjusted(LdkConfirmationTarget::MaximumFeeEstimate.into()), kwu(3_600));
	}

	#[test]
	fn only_onchain_payments_go_below_the_ldk_floor() {
		let estimator = OnchainFeeEstimator::new();
		estimator.set_fee_rate_cache(
			get_all_conf_targets()
				.into_iter()
				.map(|target| (target, kwu(1)))
				.collect::<HashMap<_, _>>(),
		);
		for target in get_all_conf_targets() {
			let floor = match target {
				ConfirmationTarget::OnchainPayment
				| ConfirmationTarget::OnchainPaymentLow
				| ConfirmationTarget::OnchainPaymentHigh => 25,
				ConfirmationTarget::ChannelFunding | ConfirmationTarget::Lightning(_) => 253,
			};
			assert_eq!(estimator.estimate_fee_rate(target), kwu(floor), "{target:?}");
		}
	}

	#[test]
	fn esplora_estimates_convert_to_the_nearest_sat_per_kwu() {
		let payment = |rate| esplora_fee_rate(ConfirmationTarget::OnchainPaymentLow, rate);
		assert_eq!(payment(Some(0.1)), kwu(25));
		assert_eq!(payment(Some(0.508)), kwu(127));
		assert_eq!(payment(Some(0.01)), kwu(25));
		assert_eq!(payment(None), kwu(250));

		let funding = |rate| esplora_fee_rate(ConfirmationTarget::ChannelFunding, rate);
		assert_eq!(funding(Some(0.1)), kwu(250));
		assert_eq!(funding(Some(2.0)), kwu(500));
		assert_eq!(funding(None), kwu(250));
	}

	#[test]
	fn a_minimum_splice_bump_clears_bip125_rule_4() {
		let fee = |rate: u64, weight: u64| (rate * weight).div_ceil(1000);
		for weight in 598..=4_000u64 {
			// Core's default `incrementalrelayfee` of 100 sat/kvB, on the replacement's vsize.
			let required = weight.div_ceil(4).div_ceil(10);
			for prev in 25..=1_000u64 {
				let ldk_minimum = (prev + 25).max(prev * 25 / 24);
				let bump = min_splice_bump_feerate(kwu(ldk_minimum)).to_sat_per_kwu();
				assert!(
					fee(bump, weight) - fee(prev, weight) >= required,
					"weight {weight}, previous rate {prev}"
				);
			}
		}
	}

	#[test]
	fn prepared_record_at_the_onchain_floor_round_trips() {
		let record = PreparedOnchainTxRecord {
			tx: Transaction {
				version: Version::TWO,
				lock_time: LockTime::ZERO,
				input: Vec::new(),
				output: Vec::new(),
			},
			request: PreparedSendRequest::new(
				ScriptBuf::new(),
				PreparedSendKind::All,
				Some(kwu(MIN_ONCHAIN_FEERATE_SAT_PER_KWU)),
				None,
			),
			amount_sats: 10_000,
			fee_sats: 3,
			feerate_sat_per_kwu: MIN_ONCHAIN_FEERATE_SAT_PER_KWU,
		};
		assert_eq!(PreparedOnchainTxRecord::decode(&record.encode()), Ok(record));
	}
}
