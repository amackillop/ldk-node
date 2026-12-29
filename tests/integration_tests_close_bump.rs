// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Regtest integration tests for unilateral close and HTLC fee-bumping.

#![cfg(all(not(feature = "uniffi"), feature = "chain-bitcoind"))]

mod common;

use std::collections::HashSet;
use std::time::Duration;

use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Transaction, Txid};
use common::{
	expect_channel_ready_event, expect_event, expect_payment_claimable_event,
	exponential_backoff_poll, generate_blocks_and_wait, open_channel_push_amt,
	premine_and_distribute_funds, random_config, setup_bitcoind_and_electrsd, setup_node,
	TestChainSource, TestConfig, TestNode,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::electrum_client::ElectrumApi;
use electrsd::ElectrsD;
use ldk_node::{Builder, CloseBumpConfig, CloseChannelError, Event};
use lightning_invoice::{Bolt11InvoiceDescription, Description};
use lightning_types::payment::{PaymentHash, PaymentPreimage};
use serde_json::json;

fn setup_bitcoind_node(
	bitcoind: &BitcoinD, config: TestConfig, close_bump_config: Option<CloseBumpConfig>,
) -> TestNode {
	let mut builder = Builder::from_config(config.node_config);
	let rpc_host = bitcoind.params.rpc_socket.ip().to_string();
	let rpc_port = bitcoind.params.rpc_socket.port();
	let values = bitcoind.params.get_cookie_values().unwrap().unwrap();
	builder.set_chain_source_bitcoind_rpc(
		rpc_host,
		rpc_port,
		values.user,
		values.password,
		config.wallet_rescan_from_height,
	);
	builder.set_filesystem_logger(None, None);
	if let Some(cfg) = close_bump_config {
		builder.set_close_bump_config(cfg);
	}
	let node = builder.build(config.node_entropy.into()).unwrap();
	node.start().unwrap();
	assert!(node.status().is_running);
	assert!(node.status().latest_fee_rate_cache_update_timestamp.is_some());
	node
}

fn mempool_txs(bitcoind: &BitcoinD) -> Vec<Transaction> {
	let mempool = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap().0;
	mempool
		.iter()
		.filter_map(|txid| {
			let raw: String =
				bitcoind.client.call("getrawtransaction", &[json!(txid.to_string())]).ok()?;
			bitcoin::consensus::encode::deserialize_hex(&raw).ok()
		})
		.collect()
}

fn find_tx_fee(bitcoind: &BitcoinD, electrsd: &ElectrsD, tx: &Transaction) -> u64 {
	let input_sat: u64 = tx
		.input
		.iter()
		.map(|txin| {
			let txid = txin.previous_output.txid;
			let prev = bitcoind
				.client
				.call::<String>("getrawtransaction", &[json!(txid.to_string())])
				.ok()
				.and_then(|raw| {
					bitcoin::consensus::encode::deserialize_hex::<Transaction>(&raw).ok()
				})
				.unwrap_or_else(|| electrsd.client.transaction_get(&txid).unwrap());
			prev.output[txin.previous_output.vout as usize].value.to_sat()
		})
		.sum();
	let output_sat: u64 = tx.output.iter().map(|out| out.value.to_sat()).sum();
	input_sat - output_sat
}

fn find_commitment_and_child(
	bitcoind: &BitcoinD, funding_txo: OutPoint,
) -> Option<(Transaction, Transaction)> {
	let txs = mempool_txs(bitcoind);
	let commitment = txs
		.iter()
		.find(|tx| tx.input.iter().any(|input| input.previous_output == funding_txo))?
		.clone();
	let commitment_txid = commitment.compute_txid();
	let child = txs
		.into_iter()
		.find(|tx| tx.input.iter().any(|input| input.previous_output.txid == commitment_txid))?;
	Some((commitment, child))
}

fn find_tx_spending_txid_and_coin(
	bitcoind: &BitcoinD, parent_txid: Txid, coin: OutPoint,
) -> Option<Transaction> {
	mempool_txs(bitcoind).into_iter().find(|tx| {
		tx.input.iter().any(|input| input.previous_output.txid == parent_txid)
			&& tx.input.iter().any(|input| input.previous_output == coin)
	})
}

fn wallet_inputs_of(tx: &Transaction, coins: &HashSet<OutPoint>) -> Vec<OutPoint> {
	tx.input
		.iter()
		.map(|input| input.previous_output)
		.filter(|outpoint| coins.contains(outpoint))
		.collect()
}

fn mine_empty_block(bitcoind: &BitcoinD, miner: &str) {
	let _: serde_json::Value =
		bitcoind.client.call("generateblock", &[json!(miner), json!([])]).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn one_coin_channel_close_is_fee_bumped() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let zero_fee_node = || {
		let mut config = random_config();
		config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
		setup_node(&chain_source, config)
	};
	let (node_a, node_b) = (zero_fee_node(), zero_fee_node());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let coins_b: HashSet<_> =
		node_b.onchain_payment().list_unspent().into_iter().map(|u| u.outpoint).collect();
	assert_eq!(coins_b.len(), 1);

	let funding_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, Some(200_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	let channel_type = node_b.list_channels()[0].channel_type.clone().unwrap();
	assert!(channel_type.requires_anchor_zero_fee_commitments());

	node_a.stop().unwrap();
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();
	expect_event!(node_b, ChannelClosed);

	let (_, first) =
		exponential_backoff_poll(|| find_commitment_and_child(&bitcoind, funding_txo)).await;
	let first_fee = find_tx_fee(&bitcoind, &electrsd, &first);
	let first_spent = wallet_inputs_of(&first, &coins_b);
	assert_eq!(first_spent.len(), 1);

	node_b.sync_wallets().unwrap();
	assert!(node_b.onchain_payment().list_unspent().iter().all(|u| u.outpoint != first_spent[0]));

	let miner = bitcoind.client.new_address().unwrap().to_string();
	let mut replaced = None;
	for _ in 0..6 {
		mine_empty_block(&bitcoind, &miner);
		node_b.sync_wallets().unwrap();
		for _ in 0..15 {
			if let Some((_, current)) = find_commitment_and_child(&bitcoind, funding_txo) {
				if current.compute_txid() != first.compute_txid() {
					replaced = Some(current);
					break;
				}
			}
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
		if replaced.is_some() {
			break;
		}
	}

	let second = replaced.expect("anchor child should be fee-bumped using the sole coin");
	let second_fee = find_tx_fee(&bitcoind, &electrsd, &second);
	assert!(second_fee > first_fee, "replacement fee {second_fee} must exceed {first_fee}");
	assert_eq!(wallet_inputs_of(&second, &coins_b), first_spent);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn one_coin_htlc_resolution_is_fee_bumped() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);

	let mut config_a = random_config();
	config_a.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	let node_a = setup_node(&chain_source, config_a);

	let mut config_b = random_config();
	config_b.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	config_b.node_config.manually_handle_unknown_bolt11_payments = true;
	let node_b = setup_node(&chain_source, config_b);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let funding_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, None, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	assert!(node_b.list_channels()[0]
		.channel_type
		.clone()
		.unwrap()
		.requires_anchor_zero_fee_commitments());

	let preimage = PaymentPreimage([7u8; 32]);
	let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
	let description = Bolt11InvoiceDescription::Direct(Description::new("held".into()).unwrap());
	let invoice = node_b
		.bolt11_payment()
		.receive_variable_amount_for_hash(&description.into(), 3600, hash)
		.unwrap();

	let amount_msat = 100_000_000;
	node_a.bolt11_payment().send_using_amount(&invoice, amount_msat, None).unwrap();
	let (payment_id, _) = expect_payment_claimable_event!(node_b, hash, amount_msat);

	// Stop the sender before claiming so the HTLC remains on the force-closed commitment.
	node_a.stop().unwrap();
	node_b.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();
	expect_event!(node_b, ChannelClosed);

	let (commitment, anchor_child) =
		exponential_backoff_poll(|| find_commitment_and_child(&bitcoind, funding_txo)).await;
	let commitment_txid = commitment.compute_txid();
	assert_eq!(anchor_child.output.len(), 1, "expected single change output on anchor child");
	let sole_coin = OutPoint::new(anchor_child.compute_txid(), 0);

	// Confirm the commitment and its anchor child so only the change coin remains.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();

	let mut first_claim = None;
	for _ in 0..150 {
		if let Some(tx) = find_tx_spending_txid_and_coin(&bitcoind, commitment_txid, sole_coin) {
			first_claim = Some(tx);
			break;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	let first_claim = first_claim.unwrap_or_else(|| {
		let mp = mempool_txs(&bitcoind);
		panic!(
			"timed out waiting for HTLC claim spending commitment {commitment_txid} and coin {sole_coin}; mempool has {} txs: {:?}",
			mp.len(),
			mp.iter().map(|t| (t.compute_txid(), t.input.iter().map(|i| i.previous_output).collect::<Vec<_>>())).collect::<Vec<_>>()
		)
	});
	let first_fee = find_tx_fee(&bitcoind, &electrsd, &first_claim);

	node_b.sync_wallets().unwrap();
	assert!(node_b.onchain_payment().list_unspent().iter().all(|u| u.outpoint != sole_coin));

	let miner = bitcoind.client.new_address().unwrap().to_string();
	let mut replaced = None;
	for _ in 0..6 {
		mine_empty_block(&bitcoind, &miner);
		node_b.sync_wallets().unwrap();
		for _ in 0..15 {
			if let Some(current) =
				find_tx_spending_txid_and_coin(&bitcoind, commitment_txid, sole_coin)
			{
				if current.compute_txid() != first_claim.compute_txid() {
					replaced = Some(current);
					break;
				}
			}
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
		if replaced.is_some() {
			break;
		}
	}

	let second_claim =
		replaced.expect("HTLC claim should be fee-bumped using the sole confirmed coin");
	let second_fee = find_tx_fee(&bitcoind, &electrsd, &second_claim);
	assert!(second_fee > first_fee, "replacement fee {second_fee} must exceed {first_fee}");
	assert!(second_claim.input.iter().any(|input| input.previous_output == sole_coin));

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn close_bump_config_fee_cap_rebroadcasts_stably_at_ceiling() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);

	let mut config_a = random_config();
	config_a.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	let node_a = setup_node(&chain_source, config_a);

	let mut config_b = random_config();
	config_b.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	let cap_kwu = 500u32;
	let node_b = setup_bitcoind_node(
		&bitcoind,
		config_b,
		Some(CloseBumpConfig {
			max_fee_rate_sat_per_kwu: Some(cap_kwu),
			allow_above_limit_for_claimed_htlcs: false,
		}),
	);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let funding_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, Some(200_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	node_a.stop().unwrap();
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();
	expect_event!(node_b, ChannelClosed);

	let (commitment, first_child) =
		exponential_backoff_poll(|| find_commitment_and_child(&bitcoind, funding_txo)).await;
	let first_txid = first_child.compute_txid();
	let commit_fee = find_tx_fee(&bitcoind, &electrsd, &commitment);
	let child_fee = find_tx_fee(&bitcoind, &electrsd, &first_child);
	let pkg_weight = commitment.weight().to_wu() + first_child.weight().to_wu();
	let max_pkg_fee = (u128::from(cap_kwu) * u128::from(pkg_weight)).div_ceil(1000) as u64;
	assert!(
		commit_fee + child_fee <= max_pkg_fee,
		"package fee {} exceeded capped ceiling {} for weight {}",
		commit_fee + child_fee,
		max_pkg_fee,
		pkg_weight
	);

	node_b.sync_wallets().unwrap();
	let miner = bitcoind.client.new_address().unwrap().to_string();
	for _ in 0..4 {
		mine_empty_block(&bitcoind, &miner);
		node_b.sync_wallets().unwrap();
		for _ in 0..10 {
			let (_, current) = find_commitment_and_child(&bitcoind, funding_txo)
				.expect("close package must remain in mempool");
			assert_eq!(
				current.compute_txid(),
				first_txid,
				"anchor child txid must not change while capped at ceiling"
			);
			tokio::time::sleep(Duration::from_millis(150)).await;
		}
	}

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	node_b.stop().unwrap();
}

async fn wait_for_channel_closed(
	node: &TestNode, expected_channel_id: ldk_node::lightning::ln::types::ChannelId,
) -> Option<ldk_node::lightning::events::ClosureReason> {
	loop {
		let event = node.next_event_async().await;
		node.event_handled().unwrap();
		if let Event::ChannelClosed { channel_id, reason, .. } = event {
			assert_eq!(channel_id, expected_channel_id);
			return reason;
		}
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn close_channel_detailed_coop_and_offline_force_close() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let zero_fee_node = || {
		let mut config = random_config();
		config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
		setup_node(&chain_source, config)
	};
	let (node_a, node_b) = (zero_fee_node(), zero_fee_node());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Channel 1: online cooperative close via close_channel_detailed.
	open_channel_push_amt(&node_a, &node_b, 300_000, Some(100_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let coop_channel_id = node_b.list_channels()[0].channel_id;
	node_b.close_channel_detailed(&coop_channel_id, node_a.node_id()).unwrap();
	let reason = tokio::time::timeout(
		Duration::from_secs(30),
		wait_for_channel_closed(&node_b, coop_channel_id),
	)
	.await
	.expect("timed out waiting for cooperative ChannelClosed");
	assert!(matches!(
		reason,
		Some(ldk_node::lightning::events::ClosureReason::LocallyInitiatedCooperativeClosure)
	));
	let reason_a = tokio::time::timeout(
		Duration::from_secs(30),
		wait_for_channel_closed(&node_a, coop_channel_id),
	)
	.await
	.expect("timed out waiting for node_a cooperative ChannelClosed");
	assert!(matches!(
		reason_a,
		Some(ldk_node::lightning::events::ClosureReason::CounterpartyInitiatedCooperativeClosure)
	));
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Channel 2: peer stopped -> PeerDisconnected on coop close, Ok on force-close.
	open_channel_push_amt(&node_a, &node_b, 300_000, Some(100_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let force_channel_id = node_b.list_channels()[0].channel_id;
	node_a.stop().unwrap();
	let peer_a = node_a.node_id();
	exponential_backoff_poll(|| {
		node_b
			.list_peers()
			.into_iter()
			.all(|peer| peer.node_id != peer_a || !peer.is_connected)
			.then_some(())
	})
	.await;
	assert_eq!(
		node_b.close_channel_detailed(&force_channel_id, peer_a),
		Err(CloseChannelError::PeerDisconnected)
	);
	node_b
		.force_close_channel_detailed(&force_channel_id, peer_a, Some("peer offline".to_owned()))
		.unwrap();
	let reason = tokio::time::timeout(
		Duration::from_secs(30),
		wait_for_channel_closed(&node_b, force_channel_id),
	)
	.await
	.expect("timed out waiting for force ChannelClosed");
	assert!(matches!(
		reason,
		Some(ldk_node::lightning::events::ClosureReason::HolderForceClosed { .. })
	));
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn zero_coin_force_close_reports_funding_needed_until_funded_and_broadcast() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let mut config_a = random_config();
	config_a.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	let node_a = setup_node(&chain_source, config_a);

	// per_channel_reserve_sats = 0 allows a zero-coin anchor channel without adding node_a
	// to trusted_peers_no_reserve (which would skip BumpTransactionEvent::ChannelClose).
	let mut config_b = random_config();
	config_b.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	config_b.node_config.anchor_channels_config.per_channel_reserve_sats = 0;
	let node_b = setup_node(&chain_source, config_b);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert!(node_b.onchain_payment().list_unspent().is_empty());
	assert_eq!(node_b.close_bump_status(), None);

	let funding_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, Some(200_000_000), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let channel_type = node_b.list_channels()[0].channel_type.clone().unwrap();
	assert!(
		channel_type.requires_anchor_zero_fee_commitments(),
		"expected zero-fee commitments, got {channel_type:?}"
	);
	let channel_id = node_b.list_channels()[0].channel_id;
	let peer_a = node_a.node_id();
	node_a.stop().unwrap();
	node_b.force_close_channel_detailed(&channel_id, peer_a, None).unwrap();
	let reason =
		tokio::time::timeout(Duration::from_secs(30), wait_for_channel_closed(&node_b, channel_id))
			.await
			.expect("timed out waiting for ChannelClosed");
	assert!(matches!(
		reason,
		Some(ldk_node::lightning::events::ClosureReason::HolderForceClosed { .. })
	));

	let initial_need = tokio::time::timeout(Duration::from_secs(15), async {
		loop {
			if let Some(status) = node_b.close_bump_status() {
				break status;
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.unwrap_or_else(|_| {
		let mp = mempool_txs(&bitcoind);
		panic!(
			"initial close_bump_status stayed None (has_open_bump_claims={}, unspent={:?}, mempool_len={}, funding_txo={})",
			node_b.has_open_bump_claims(),
			node_b.onchain_payment().list_unspent(),
			mp.len(),
			funding_txo
		)
	});
	assert!(initial_need.min_sat >= 546, "min_sat below dust floor: {initial_need:?}");
	assert!(
		initial_need.recommended_sat >= initial_need.min_sat,
		"recommended_sat below min_sat: {initial_need:?}"
	);
	assert_eq!(initial_need.unconfirmed_coins_sat, 0);

	let deposit_sat = initial_need.recommended_sat;
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	common::distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_b],
		Amount::from_sat(deposit_sat),
	)
	.await;
	node_b.sync_wallets().unwrap();
	let with_unconfirmed = tokio::time::timeout(Duration::from_secs(15), async {
		loop {
			if let Some(status) = node_b.close_bump_status() {
				if status.unconfirmed_coins_sat == deposit_sat {
					break status;
				}
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.unwrap_or_else(|_| {
		panic!(
			"unconfirmed deposit {deposit_sat} sat not reflected: status={:?}, unspent={:?}",
			node_b.close_bump_status(),
			node_b.onchain_payment().list_unspent()
		)
	});
	assert!(with_unconfirmed.min_sat >= 546);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	tokio::time::timeout(Duration::from_secs(30), async {
		loop {
			if find_commitment_and_child(&bitcoind, funding_txo).is_some()
				&& node_b.close_bump_status().is_none()
			{
				break;
			}
			tokio::time::sleep(Duration::from_millis(150)).await;
		}
	})
	.await
	.unwrap_or_else(|_| {
		panic!(
			"close not broadcast/cleared after confirm: status={:?}, has_pkg={}",
			node_b.close_bump_status(),
			find_commitment_and_child(&bitcoind, funding_txo).is_some()
		)
	});

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	assert_eq!(node_b.close_bump_status(), None);
	node_b.stop().unwrap();
}
