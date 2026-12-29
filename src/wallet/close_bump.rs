// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The economics of the claims a force-closed channel leaves for the on-chain wallet to fund.

use std::collections::HashMap;

use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
use lightning::chain::channelmonitor::{OpenBumpClaim, OpenBumpClaimKind};
use lightning::ln::chan_utils::{
	aggregated_htlc_success_input_output_pair_weight,
	aggregated_htlc_timeout_input_output_pair_weight, EMPTY_WITNESS_WEIGHT,
};
use lightning_types::features::ChannelTypeFeatures;

// Version, locktime, both counts and the segwit marker and flag.
const TX_OVERHEAD_WEIGHT: u64 = (4 + 4 + 1 + 1) * 4 + 2;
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
	let channel_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
	let pair_weight = if has_preimage {
		aggregated_htlc_success_input_output_pair_weight(&channel_type)
	} else {
		aggregated_htlc_timeout_input_output_pair_weight(&channel_type)
	};
	// Without change: the HTLC outputs already make the transaction standard.
	let claim_weight =
		TX_OVERHEAD_WEIGHT + P2WPKH_INPUT_WEIGHT + pair_weight * batch_htlc_count as u64;
	let close_weight = if has_preimage {
		let commitment_weight =
			COMMITMENT_BASE_WEIGHT + COMMITMENT_HTLC_WEIGHT * commitment_htlc_count as u64;
		let child_weight =
			TX_OVERHEAD_WEIGHT + P2A_INPUT_WEIGHT + P2WPKH_INPUT_WEIGHT + OP_RETURN_OUTPUT_WEIGHT;
		commitment_weight + child_weight
	} else {
		0
	};
	rate_from_budget(total_amount_sat, close_weight + claim_weight)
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
}
