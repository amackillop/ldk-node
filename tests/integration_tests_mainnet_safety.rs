// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Regtest integration tests for recovering funds from the seed and refusing inbound channels.

#![cfg(all(not(feature = "uniffi"), feature = "chain-bitcoind", feature = "chain-esplora"))]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use bitcoin::{Amount, FeeRate, Txid};
use common::{
	expect_channel_ready_event, expect_event, generate_blocks_and_wait, open_channel_push_amt,
	premine_and_distribute_funds, random_config, setup_bitcoind_and_electrsd, setup_node,
	setup_node_on_esplora_url, wait_for_outpoint_spend, wait_for_tx, TestChainSource, TestConfig,
	TestNode, TestStoreType, TestSyncStore,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::ElectrsD;
use ldk_node::config::ZeroFeeCommitmentsPolicy;
use ldk_node::{Event, StaticRemoteSweepError, StaticRemoteSweepReport};

const FUNDS_SATS: u64 = 2_000_000;
const CHANNEL_SATS: u64 = 500_000;
const PUSH_MSAT: u64 = 100_000_000;

/// What the proxy does with a `POST /tx`.
#[derive(Clone, Copy)]
enum Broadcast {
	/// Sends it on.
	Forward,
	/// Answers 503 without sending it on: the sender cannot know whether it arrived.
	Lose,
	/// Answers 400, as a server whose mempool refuses the transaction does.
	Refuse,
}

/// An Esplora endpoint in front of `electrsd` which can rate limit scans and fail broadcasts.
struct FaultyEsplora {
	url: String,
	broadcast: Arc<Mutex<Broadcast>>,
	rate_limited_lookups: Arc<Mutex<u32>>,
}

impl FaultyEsplora {
	fn start(electrsd: &ElectrsD) -> Self {
		let server = electrsd.esplora_url.clone().unwrap();
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let broadcast = Arc::new(Mutex::new(Broadcast::Forward));
		let rate_limited_lookups = Arc::new(Mutex::new(0));
		let (mode, limited) = (Arc::clone(&broadcast), Arc::clone(&rate_limited_lookups));
		std::thread::spawn(move || {
			for client in listener.incoming().flatten() {
				let (server, mode) = (server.clone(), Arc::clone(&mode));
				let limited = Arc::clone(&limited);
				std::thread::spawn(move || serve(client, &server, &mode, &limited));
			}
		});
		Self { url, broadcast, rate_limited_lookups }
	}

	fn set_broadcast(&self, broadcast: Broadcast) {
		*self.broadcast.lock().unwrap() = broadcast;
	}
}

fn take_one(remaining: &Mutex<u32>) -> bool {
	let mut remaining = remaining.lock().unwrap();
	let left = *remaining > 0;
	*remaining = remaining.saturating_sub(1);
	left
}

/// Answers one request from `client` and closes the connection.
fn serve(mut client: TcpStream, server: &str, mode: &Mutex<Broadcast>, limited: &Mutex<u32>) {
	let mut request = Vec::new();
	let mut chunk = [0u8; 8192];
	let head_end = loop {
		let read = client.read(&mut chunk).unwrap_or(0);
		if read == 0 {
			return;
		}
		request.extend_from_slice(&chunk[..read]);
		if let Some(at) = request.windows(4).position(|window| window == b"\r\n\r\n") {
			break at + 4;
		}
	};
	let head = String::from_utf8_lossy(&request[..head_end]).into_owned();
	let body_len = head
		.lines()
		.filter_map(|line| line.split_once(':'))
		.find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
		.and_then(|(_, value)| value.trim().parse::<usize>().ok())
		.unwrap_or(0);
	while request.len() < head_end + body_len {
		let read = client.read(&mut chunk).unwrap_or(0);
		if read == 0 {
			return;
		}
		request.extend_from_slice(&chunk[..read]);
	}

	let request_line = head.lines().next().unwrap_or_default();
	let fault = if request_line.starts_with("POST /tx ") {
		match *mode.lock().unwrap() {
			Broadcast::Forward => None,
			Broadcast::Lose => Some("503 Service Unavailable"),
			Broadcast::Refuse => Some("400 Bad Request"),
		}
	} else if request_line.contains("/utxo ") && take_one(limited) {
		Some("429 Too Many Requests")
	} else {
		None
	};
	if let Some(status) = fault {
		let response =
			format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
		let _ = client.write_all(response.as_bytes());
		return;
	}

	let mut forwarded: String = head
		.lines()
		.filter(|line| !line.is_empty() && !line.to_ascii_lowercase().starts_with("connection:"))
		.map(|line| format!("{line}\r\n"))
		.collect();
	forwarded.push_str("Connection: close\r\n\r\n");
	let mut server = TcpStream::connect(server).unwrap();
	server.write_all(forwarded.as_bytes()).unwrap();
	server.write_all(&request[head_end..]).unwrap();
	let mut response = Vec::new();
	let _ = server.read_to_end(&mut response);
	let _ = client.write_all(&response);
}

fn zero_fee_config() -> TestConfig {
	let mut config = random_config();
	config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	config
}

async fn fund(bitcoind: &BitcoinD, electrsd: &ElectrsD, nodes: &[&TestNode]) {
	let addresses =
		nodes.iter().map(|node| node.onchain_payment().new_address().unwrap()).collect();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses,
		Amount::from_sat(FUNDS_SATS),
	)
	.await;
	for node in nodes {
		node.sync_wallets().unwrap();
	}
}

/// A node restored from the seed of one whose channels, a zero-fee one and a keyed-anchor one, the
/// peers force-closed while it was gone. The closes are left in the mempool.
struct Restored {
	node: TestNode,
	esplora: FaultyEsplora,
	// Kept so that the closes are not forgotten.
	_peers: [TestNode; 2],
}

async fn restore_after_force_closes(bitcoind: &BitcoinD, electrsd: &ElectrsD) -> Restored {
	let chain_source = TestChainSource::BitcoindRpcSync(bitcoind);
	let peers =
		[setup_node(&chain_source, zero_fee_config()), setup_node(&chain_source, random_config())];
	let victim_config = zero_fee_config();
	let entropy = victim_config.node_entropy;
	let victim = setup_node(&chain_source, victim_config);
	fund(bitcoind, electrsd, &[&victim, &peers[0], &peers[1]]).await;

	let mut channels = Vec::new();
	for peer in &peers {
		let funding_txo =
			open_channel_push_amt(&victim, peer, CHANNEL_SATS, Some(PUSH_MSAT), false, electrsd)
				.await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		victim.sync_wallets().unwrap();
		peer.sync_wallets().unwrap();
		expect_channel_ready_event!(victim, peer.node_id());
		let user_channel_id = expect_channel_ready_event!(peer, victim.node_id());
		channels.push((funding_txo, user_channel_id));
	}
	let zero_fee: Vec<bool> = peers
		.iter()
		.map(|peer| {
			let channel_type = peer.list_channels()[0].channel_type.clone().unwrap();
			channel_type.requires_anchor_zero_fee_commitments()
		})
		.collect();
	assert_eq!(zero_fee, [true, false], "one channel of each to_remote script kind");

	let victim_id = victim.node_id();
	victim.stop().unwrap();
	for (peer, (funding_txo, user_channel_id)) in peers.iter().zip(channels) {
		peer.force_close_channel(&user_channel_id, victim_id, None).unwrap();
		expect_event!(peer, ChannelClosed);
		wait_for_outpoint_spend(&electrsd.client, funding_txo).await;
	}

	let esplora = FaultyEsplora::start(electrsd);
	let mut config = random_config();
	config.node_entropy = entropy;
	let store = TestSyncStore::new(config.node_config.storage_dir_path.clone().into());
	let node = setup_node_on_esplora_url(electrsd, esplora.url.clone(), config, store);
	assert_eq!(node.node_id(), victim_id);
	assert!(node.list_channels().is_empty());
	node.sync_wallets().unwrap();
	Restored { node, esplora, _peers: peers }
}

fn sweep(node: &TestNode, sat_per_kwu: u64) -> Result<StaticRemoteSweepReport, String> {
	node.sweep_v2_static_remote_outputs(Some(FeeRate::from_sat_per_kwu(sat_per_kwu)), None, false)
		.map_err(|e| e.to_string())
}

fn preview(node: &TestNode) -> StaticRemoteSweepReport {
	node.sweep_v2_static_remote_outputs(Some(FeeRate::from_sat_per_kwu(500)), None, true).unwrap()
}

/// Mines one block and waits until the server indexes it.
async fn confirm(bitcoind: &BitcoinD, electrsd: &ElectrsD, node: &TestNode) {
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node.sync_wallets().unwrap();
}

fn assert_swept_into_wallet(node: &TestNode, txid: Txid, sats: u64) {
	let unspent = node.onchain_payment().list_unspent();
	let received: Vec<u64> =
		unspent.iter().filter(|u| u.outpoint.txid == txid).map(|u| u.value_sats).collect();
	assert_eq!(received, [sats]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_node_restored_from_seed_sweeps_force_closed_outputs_once() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let restored = restore_after_force_closes(&bitcoind, &electrsd).await;
	let node = &restored.node;

	let unconfirmed = preview(node);
	assert_eq!(unconfirmed.scanned_scripts, 2_000);
	assert_eq!((unconfirmed.outputs_found, unconfirmed.unconfirmed_outputs_count), (2, 2));
	assert!(unconfirmed.unconfirmed_sats > 0);
	assert_eq!(unconfirmed.previewed_sweeps, []);
	let report = sweep(node, 500).unwrap();
	assert_eq!((report.new_sweeps, report.unconfirmed_outputs_count), (vec![], 2));

	confirm(&bitcoind, &electrsd, node).await;
	let payments_before = node.list_payments(None).unwrap().payments.len();
	let previewed = preview(node);
	assert_eq!(previewed.unconfirmed_outputs_count, 0);
	assert_eq!(previewed.previewed_sweeps.len(), 1);
	let expected = previewed.previewed_sweeps[0];
	assert_eq!(expected.inputs, 2);
	assert_eq!(expected.swept_sats + expected.fee_sats, unconfirmed.unconfirmed_sats);
	assert_eq!((previewed.new_sweeps, previewed.pending_sweeps), (vec![], vec![]));
	assert_eq!(node.list_payments(None).unwrap().payments.len(), payments_before);

	let reports = std::thread::scope(|scope| {
		let calls = [scope.spawn(|| sweep(node, 500)), scope.spawn(|| sweep(node, 500))];
		calls.map(|call| call.join().unwrap().unwrap())
	});
	let new: Vec<_> = reports.iter().flat_map(|r| &r.new_sweeps).collect();
	let pending: Vec<_> = reports.iter().flat_map(|r| &r.pending_sweeps).collect();
	assert_eq!(new.len(), 1, "concurrent calls sweep once");
	assert_eq!(pending, new);
	let swept = new[0].clone();
	assert_eq!((swept.swept_sats, swept.fee_sats), (expected.swept_sats, expected.fee_sats));

	wait_for_tx(&electrsd.client, swept.txid).await;
	confirm(&bitcoind, &electrsd, node).await;
	assert_swept_into_wallet(node, swept.txid, swept.swept_sats);

	let rerun = sweep(node, 500).unwrap();
	assert_eq!(rerun, StaticRemoteSweepReport { scanned_scripts: 2_000, ..Default::default() });
	node.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_sweep_survives_rate_limits_and_failed_broadcasts_and_can_be_replaced() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let restored = restore_after_force_closes(&bitcoind, &electrsd).await;
	let (node, esplora) = (&restored.node, &restored.esplora);
	confirm(&bitcoind, &electrsd, node).await;

	let over_limit = node.sweep_v2_static_remote_outputs(
		Some(FeeRate::from_sat_per_kwu(501)),
		Some(FeeRate::from_sat_per_kwu(500)),
		false,
	);
	assert!(matches!(over_limit, Err(StaticRemoteSweepError::FeeRateOverLimit { .. })));

	esplora.set_broadcast(Broadcast::Refuse);
	let refused = node.sweep_v2_static_remote_outputs(None, None, false);
	assert!(matches!(refused, Err(StaticRemoteSweepError::BroadcastFailed { .. })));
	assert_eq!(preview(node).pending_sweeps, [], "a refused sweep is forgotten");

	esplora.set_broadcast(Broadcast::Lose);
	let lost_txid = match node.sweep_v2_static_remote_outputs(
		Some(FeeRate::from_sat_per_kwu(500)),
		None,
		false,
	) {
		Err(StaticRemoteSweepError::BroadcastAmbiguous { txid, .. }) => txid,
		other => panic!("expected an ambiguous broadcast, got {:?}", other),
	};

	esplora.set_broadcast(Broadcast::Forward);
	*esplora.rate_limited_lookups.lock().unwrap() = 3;
	let rebroadcast = node.sweep_v2_static_remote_outputs(None, None, false).unwrap();
	assert_eq!(*esplora.rate_limited_lookups.lock().unwrap(), 0);
	assert_eq!(rebroadcast.new_sweeps, []);
	assert_eq!(rebroadcast.pending_sweeps.len(), 1);
	let original = rebroadcast.pending_sweeps[0].clone();
	assert_eq!(original.txid, lost_txid);
	wait_for_tx(&electrsd.client, original.txid).await;

	let replaced = sweep(node, 2_000).unwrap();
	assert_eq!(replaced.pending_sweeps, []);
	assert_eq!(replaced.new_sweeps.len(), 1);
	let replacement = replaced.new_sweeps[0].clone();
	assert!(replacement.fee_sats > original.fee_sats);
	assert_eq!(
		replacement.swept_sats + replacement.fee_sats,
		original.swept_sats + original.fee_sats
	);
	wait_for_tx(&electrsd.client, replacement.txid).await;

	confirm(&bitcoind, &electrsd, node).await;
	assert_swept_into_wallet(node, replacement.txid, replacement.swept_sats);
	assert_eq!(sweep(node, 2_000).unwrap().pending_sweeps, []);
	node.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn outputs_a_channel_monitor_tracks_are_left_to_it() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let peer = setup_node(&TestChainSource::BitcoindRpcSync(&bitcoind), random_config());
	let node = setup_node(&TestChainSource::Esplora(&electrsd), random_config());
	fund(&bitcoind, &electrsd, &[&node, &peer]).await;
	let funding_txo =
		open_channel_push_amt(&node, &peer, CHANNEL_SATS, Some(PUSH_MSAT), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node.sync_wallets().unwrap();
	peer.sync_wallets().unwrap();
	expect_channel_ready_event!(node, peer.node_id());
	let user_channel_id = expect_channel_ready_event!(peer, node.node_id());

	peer.force_close_channel(&user_channel_id, node.node_id(), None).unwrap();
	expect_event!(peer, ChannelClosed);
	wait_for_outpoint_spend(&electrsd.client, funding_txo).await;
	confirm(&bitcoind, &electrsd, &node).await;

	let report = node.sweep_v2_static_remote_outputs(None, None, false).unwrap();
	assert_eq!(report, StaticRemoteSweepReport { scanned_scripts: 2_000, ..Default::default() });
	node.stop().unwrap();
}

/// Asks `funder` to open a channel to `acceptor` and returns once `acceptor` refused it.
async fn assert_refused(funder: &TestNode, acceptor: &TestNode) {
	let address = acceptor.listening_addresses().unwrap().first().unwrap().clone();
	funder.open_channel(acceptor.node_id(), address, CHANNEL_SATS, None, None, None).unwrap();
	expect_event!(funder, ChannelClosed);
	assert!(funder.list_channels().is_empty());
	assert!(acceptor.list_channels().is_empty());
}

async fn assert_accepted(
	funder: &TestNode, acceptor: &TestNode, electrsd: &ElectrsD, zero_fee: bool,
) {
	open_channel_push_amt(funder, acceptor, CHANNEL_SATS, None, false, electrsd).await;
	let channel_type = acceptor.list_channels()[0].channel_type.clone().unwrap();
	assert_eq!(channel_type.requires_anchor_zero_fee_commitments(), zero_fee);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn required_zero_fee_commitments_refuse_other_inbound_channels() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let mut config = random_config();
	config.node_config.zero_fee_commitments_policy = ZeroFeeCommitmentsPolicy::RequiredForInbound;
	let acceptor = setup_node(&chain_source, config);
	let keyed_anchor = setup_node(&chain_source, random_config());
	let zero_fee = setup_node(&chain_source, zero_fee_config());
	fund(&bitcoind, &electrsd, &[&acceptor, &keyed_anchor, &zero_fee]).await;

	assert_refused(&keyed_anchor, &acceptor).await;
	assert_accepted(&zero_fee, &acceptor, &electrsd, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_peer_allowlist_refuses_inbound_channels_from_other_peers() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let allowed = setup_node(&chain_source, zero_fee_config());
	let other = setup_node(&chain_source, zero_fee_config());
	let mut config = zero_fee_config();
	config.node_config.inbound_channel_peer_allowlist = Some(vec![allowed.node_id()]);
	let acceptor = setup_node(&chain_source, config);
	fund(&bitcoind, &electrsd, &[&acceptor, &allowed, &other]).await;

	assert_refused(&other, &acceptor).await;
	assert_accepted(&allowed, &acceptor, &electrsd, true).await;
}

/// The channel a node already has must load whatever it now requires of new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn requiring_zero_fee_commitments_keeps_a_keyed_anchor_channel() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let peer = setup_node(&chain_source, random_config());
	let mut config = random_config();
	config.store_type = TestStoreType::Sqlite;
	let node = setup_node(&chain_source, config.clone());
	fund(&bitcoind, &electrsd, &[&node, &peer]).await;
	assert_accepted(&peer, &node, &electrsd, false).await;
	let channel_type = node.list_channels()[0].channel_type.clone().unwrap();
	assert!(channel_type.requires_anchors_zero_fee_htlc_tx());
	node.stop().unwrap();
	drop(node);

	config.node_config.zero_fee_commitments_policy = ZeroFeeCommitmentsPolicy::RequiredForInbound;
	let node = setup_node(&chain_source, config);
	let channel_types: Vec<bool> = node
		.list_channels()
		.iter()
		.map(|c| c.channel_type.as_ref().unwrap().requires_anchors_zero_fee_htlc_tx())
		.collect();
	assert_eq!(channel_types, [true]);
	node.stop().unwrap();
}
