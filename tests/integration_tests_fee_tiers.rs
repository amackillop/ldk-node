// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! On-chain payments below 1 sat/vB, against a `bitcoind` with the default relay fees.

mod common;

use bitcoin::{Amount, FeeRate, Txid};
use common::{
	expect_channel_ready_event, expect_splice_negotiated_event, generate_blocks_and_wait,
	open_channel, premine_and_distribute_funds, random_chain_source, setup_bitcoind_and_electrsd,
	setup_node, setup_two_nodes, wait_for_tx, TestNode,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::ElectrsD;
use ldk_node::payment::SpliceBumpOutcome;
use ldk_node::{Event, UserChannelId, UserSpliceId, MIN_ONCHAIN_FEERATE_SAT_PER_KWU};
use serde_json::{json, Value};

fn min_rate() -> FeeRate {
	FeeRate::from_sat_per_kwu(MIN_ONCHAIN_FEERATE_SAT_PER_KWU)
}

fn mempool(bitcoind: &BitcoinD) -> Vec<Txid> {
	bitcoind.client.call("getrawmempool", &[]).expect("getrawmempool")
}

/// Asserts that `txid` is in the mempool paying `sat_per_kwu`, give or take the rounding and the
/// signature lengths the wallet cannot know in advance.
fn assert_in_mempool_at(bitcoind: &BitcoinD, txid: Txid, sat_per_kwu: u64) {
	let entry: Value =
		bitcoind.client.call("getmempoolentry", &[json!(txid)]).expect("getmempoolentry");
	let fee = Amount::from_btc(entry["fees"]["base"].as_f64().unwrap()).unwrap().to_sat();
	let weight = entry["weight"].as_u64().unwrap();
	let expected = (weight * sat_per_kwu).div_ceil(1000);
	assert!(
		(expected..=expected + 2).contains(&fee),
		"{txid} pays {fee} sat over {weight} WU, expected about {expected}"
	);
}

/// Asserts that `txid`, which pays an address of `bitcoind`'s wallet, is in a block.
fn assert_confirmed(bitcoind: &BitcoinD, txid: Txid) {
	let transaction: Value =
		bitcoind.client.call("gettransaction", &[json!(txid)]).expect("gettransaction");
	assert!(transaction["confirmations"].as_i64().unwrap() > 0, "{transaction}");
}

async fn open_funded_channel(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, node_b: &TestNode,
) -> UserChannelId {
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(2_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(node_a, node_b, 1_000_000, false, electrsd).await;
	confirm_channel(bitcoind, electrsd, node_a, node_b).await;
	node_a.list_channels().remove(0).user_channel_id
}

async fn confirm_channel(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, node_b: &TestNode,
) {
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
}

/// Splices 100,000 sats out of `node_a`'s channel at the minimum rate.
async fn splice_out_at_min_rate(
	electrsd: &ElectrsD, bitcoind: &BitcoinD, node_a: &TestNode, node_b: &TestNode,
	user_channel_id: &UserChannelId,
) -> Txid {
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			user_channel_id,
			node_b.node_id(),
			&address,
			100_000,
			Some(min_rate().into()),
			Some(min_rate().into()),
			UserSpliceId(1),
		)
		.unwrap();
	// The acceptor contributes nothing, so only the initiator gets an event.
	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, txo.txid).await;
	txo.txid
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn direct_send_at_the_minimum_rate_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node = setup_node(&chain_source, common::random_config());
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	node.sync_wallets().unwrap();

	let address = bitcoind.client.new_address().unwrap();
	let txid = node
		.onchain_payment()
		.send_to_address(&address, 100_000, Some(min_rate().into()), None)
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	assert_in_mempool_at(&bitcoind, txid, MIN_ONCHAIN_FEERATE_SAT_PER_KWU);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node.sync_wallets().unwrap();
	assert_confirmed(&bitcoind, txid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_at_the_minimum_rate_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	let user_channel_id = open_funded_channel(&bitcoind, &electrsd, &node_a, &node_b).await;

	let txid =
		splice_out_at_min_rate(&electrsd, &bitcoind, &node_a, &node_b, &user_channel_id).await;
	assert_in_mempool_at(&bitcoind, txid, MIN_ONCHAIN_FEERATE_SAT_PER_KWU);

	confirm_channel(&bitcoind, &electrsd, &node_a, &node_b).await;
	assert_confirmed(&bitcoind, txid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_bump_from_the_minimum_rate_replaces_and_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	let user_channel_id = open_funded_channel(&bitcoind, &electrsd, &node_a, &node_b).await;
	let original =
		splice_out_at_min_rate(&electrsd, &bitcoind, &node_a, &node_b, &user_channel_id).await;

	let bump = |sat_per_kwu, user_splice_id| {
		node_a
			.bump_splice_out_fee(
				&user_channel_id,
				node_b.node_id(),
				vec![UserSpliceId(1)],
				FeeRate::from_sat_per_kwu(sat_per_kwu).into(),
				user_splice_id,
			)
			.unwrap()
	};
	assert_eq!(
		bump(50, UserSpliceId(2)),
		SpliceBumpOutcome::FeeRateTooLow { min_fee_rate_sat_per_kwu: 52 }
	);
	let outcome = bump(52, UserSpliceId(3));
	assert!(matches!(outcome, SpliceBumpOutcome::Bumped(_)), "{outcome:?}");

	let replacement = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	wait_for_tx(&electrsd.client, replacement).await;
	assert_in_mempool_at(&bitcoind, replacement, 52);
	assert!(!mempool(&bitcoind).contains(&original));

	confirm_channel(&bitcoind, &electrsd, &node_a, &node_b).await;
	assert_confirmed(&bitcoind, replacement);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_fee_estimates_never_decrease_with_priority() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node = setup_node(&chain_source, common::random_config());

	let estimates = node.onchain_fee_estimates();
	assert!(estimates.low <= estimates.medium, "{estimates:?}");
	assert!(estimates.medium <= estimates.high, "{estimates:?}");
}
