// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! A payment that must not be sent twice: numbered attempts of one record.

#![cfg(not(feature = "uniffi"))]

mod common;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::Amount;
use common::logging::{CollectingLogWriter, TestLogWriter};
use common::{
	expect_channel_ready_event, expect_payment_claimable_event, expect_payment_received_event,
	expect_payment_successful_event, generate_blocks_and_wait, open_channel,
	premine_and_distribute_funds, random_chain_source, random_config, setup_bitcoind_and_electrsd,
	setup_node, setup_node_with_store, InMemoryStore, TestConfig, TestNode, TestStoreType,
};
use electrsd::{corepc_node::Node as BitcoinD, ElectrsD};
use ldk_node::payment::{FailureProvenance, PaymentStatus};
use ldk_node::{Event, NodeError};
use lightning::events::{ClosureReason, PaymentFailureReason};
use lightning::io;
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::msgs::SocketAddress;
use lightning::util::persist::{
	KVStore, MigratableKVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
};
use lightning::util::ser::{BigSize, Readable};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescription, Description};
use lightning_types::payment::{PaymentHash, PaymentPreimage};
use tokio::sync::{watch, Notify};

/// The ID attempt `attempt` of the payment for `hash` is handed off under, as the node derives it.
fn attempt_id(hash: &PaymentHash, attempt: u32) -> PaymentId {
	if attempt == 0 {
		return PaymentId(hash.0);
	}
	let mut engine = Sha256Hash::engine();
	engine.input(b"ldk-node/attempt");
	engine.input(&hash.0);
	engine.input(&attempt.to_be_bytes());
	PaymentId(Sha256Hash::from_engine(engine).to_byte_array())
}

/// A payer with a 1M sat channel to a receiver that holds BOLT11 payments for manual claiming.
async fn payer_and_holder(bitcoind: &BitcoinD, electrsd: &ElectrsD) -> (TestNode, TestNode) {
	let mut config = random_config();
	config.node_config.listening_addresses = Some(vec![free_address()]);
	payer_and_holder_with_config(bitcoind, electrsd, config).await
}

/// Like [`payer_and_holder`], with the payer built from `payer_config`.
async fn payer_and_holder_with_config(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, payer_config: TestConfig,
) -> (TestNode, TestNode) {
	let chain_source = random_chain_source(bitcoind, electrsd);
	let payer = setup_node(&chain_source, payer_config);
	let holder = holder_with_channel_from(bitcoind, electrsd, &payer).await;
	(payer, holder)
}

/// A receiver that holds BOLT11 payments for manual claiming, with a 1M sat channel from `payer`.
async fn holder_with_channel_from(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, payer: &TestNode,
) -> TestNode {
	let chain_source = random_chain_source(bitcoind, electrsd);
	let mut config = random_config();
	config.node_config.listening_addresses = Some(vec![free_address()]);
	config.node_config.manually_handle_unknown_bolt11_payments = true;
	let holder = setup_node(&chain_source, config);

	let address = payer.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(2_125_000),
	)
	.await;
	payer.sync_wallets().unwrap();
	open_channel(payer, &holder, 1_000_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	payer.sync_wallets().unwrap();
	holder.sync_wallets().unwrap();
	expect_channel_ready_event!(payer, holder.node_id());
	expect_channel_ready_event!(holder, payer.node_id());
	holder
}

fn held_invoice(holder: &TestNode, preimage: PaymentPreimage) -> (PaymentHash, Bolt11Invoice) {
	let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
	let description = Bolt11InvoiceDescription::Direct(Description::new("held".into()).unwrap());
	let invoice = holder
		.bolt11_payment()
		.receive_variable_amount_for_hash(&description.into(), 3600, hash)
		.unwrap();
	(hash, invoice)
}

/// Takes the `PaymentFailed` a synchronous failure publishes for the record.
async fn expect_rollback(payer: &TestNode, record_id: PaymentId) {
	let event = tokio::time::timeout(Duration::from_secs(60), payer.next_event_async())
		.await
		.expect("no PaymentFailed");
	match event {
		Event::PaymentFailed { payment_id, .. } => assert_eq!(payment_id, record_id),
		other => panic!("expected PaymentFailed, got {:?}", other),
	}
	payer.event_handled().unwrap();
}

const AMOUNT_MSAT: u64 = 10_000_000;
// More than the channel holds, so routing fails before anything is handed to a peer.
const UNROUTABLE_MSAT: u64 = 5_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_attempt_after_the_first_binds_its_events_to_the_record() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder) = payer_and_holder(&bitcoind, &electrsd).await;

	let preimage = PaymentPreimage([0x61; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);

	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, UNROUTABLE_MSAT, None),
		Err(NodeError::RouteNotFound)
	);
	expect_rollback(&payer, record_id).await;
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Failed);

	let sent = payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	assert_eq!(sent, record_id);
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(payer.payment(&attempt_id(&hash, 2)).unwrap(), None);

	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);

	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);
	payer.stop().unwrap();
	payer.start().unwrap();
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	// Attempt 2 fails at the receiver instead: its failure releases the record by the record's ID.
	let preimage = PaymentPreimage([0x62; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, UNROUTABLE_MSAT, None),
		Err(NodeError::RouteNotFound)
	);
	expect_rollback(&payer, record_id).await;
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().fail_for_id(inbound_id).unwrap();
	let event = tokio::time::timeout(Duration::from_secs(60), payer.next_event_async())
		.await
		.expect("no PaymentFailed");
	match event {
		Event::PaymentFailed { payment_id, .. } => assert_eq!(payment_id, record_id),
		other => panic!("expected PaymentFailed, got {:?}", other),
	}
	payer.event_handled().unwrap();
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Failed);

	payer.stop().unwrap();
	holder.stop().unwrap();
}

/// Pays `invoice` after `failures` sends that fail to route, so on attempt `1 + failures`.
async fn pay_after_failures(
	payer: &TestNode, holder: &TestNode, hash: PaymentHash, invoice: &Bolt11Invoice,
	preimage: PaymentPreimage, failures: u32,
) {
	for _ in 0..failures {
		assert_eq!(
			payer.bolt11_payment().send_using_amount(invoice, UNROUTABLE_MSAT, None),
			Err(NodeError::RouteNotFound)
		);
		expect_rollback(payer, PaymentId(hash.0)).await;
	}
	payer.bolt11_payment().send_using_amount(invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, PaymentId(hash.0), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_removed_success_ldk_still_lists_refuses_the_next_send() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder) = payer_and_holder(&bitcoind, &electrsd).await;

	let mut removed = Vec::new();
	for (failures, byte) in [(0, 0x71), (1, 0x72)] {
		let preimage = PaymentPreimage([byte; 32]);
		let (hash, invoice) = held_invoice(&holder, preimage);
		let record_id = PaymentId(hash.0);
		pay_after_failures(&payer, &holder, hash, &invoice, preimage, failures).await;
		assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);

		payer.remove_payment(&record_id).unwrap();
		assert_eq!(
			payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
			Err(NodeError::DuplicatePayment)
		);
		assert_eq!(payer.payment(&record_id).unwrap(), None);
		removed.push((record_id, invoice));
	}

	// A stop and start keeps the same ChannelManager, so this checks no persistence.
	payer.stop().unwrap();
	payer.start().unwrap();
	for (record_id, invoice) in removed {
		assert_eq!(
			payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
			Err(NodeError::DuplicatePayment)
		);
		assert_eq!(payer.payment(&record_id).unwrap(), None);
	}

	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_held_send_survives_a_rebuild_and_settles_once() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// A store that outlives the node, to build the payer again from it.
	let mut payer_config = random_config();
	payer_config.node_config.listening_addresses = Some(vec![free_address()]);
	payer_config.store_type = TestStoreType::Sqlite;
	let (payer, holder) =
		payer_and_holder_with_config(&bitcoind, &electrsd, payer_config.clone()).await;

	let preimage = PaymentPreimage([0x81; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);

	// The build finds the attempt in the restored manager, and keeps its reservation (J0).
	payer.stop().unwrap();
	drop(payer);
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let payer = setup_node(&chain_source, payer_config);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	payer.stop().unwrap();
	holder.stop().unwrap();
}

/// What a [`FaultyStore`] does to a write it targets.
#[derive(Clone)]
enum Fault {
	/// The write fails without reaching the store.
	Fail,
	/// The write signals its arrival, then waits while the pause is held.
	Pause { arrived: Arc<Notify>, released: watch::Receiver<bool> },
}

/// A primary namespace, and a key in it or every key.
type Target = (&'static str, Option<&'static str>);

/// A pause a test armed on a [`FaultyStore`]. Dropping it fails the writes it holds.
struct Paused {
	arrived: Arc<Notify>,
	_held: watch::Sender<bool>,
}

impl Paused {
	async fn arrival(&self) {
		tokio::time::timeout(Duration::from_secs(60), self.arrived.notified())
			.await
			.expect("no paused write arrived");
	}
}

/// A store around [`InMemoryStore`] that fails or pauses the writes a test targets, and can be
/// copied whole, as a crash would leave it.
#[derive(Clone)]
struct FaultyStore {
	inner: Arc<InMemoryStore>,
	faults: Arc<Mutex<Vec<(Target, Fault)>>>,
	/// Completed writes, by primary namespace and key.
	writes: Arc<Mutex<HashMap<(String, String), usize>>>,
}

impl FaultyStore {
	fn new() -> Self {
		Self {
			inner: Arc::new(InMemoryStore::new()),
			faults: Arc::new(Mutex::new(Vec::new())),
			writes: Arc::new(Mutex::new(HashMap::new())),
		}
	}

	/// Fails every write to `targets` until [`Self::clear`].
	fn fail(&self, targets: &[Target]) {
		let mut faults = self.faults.lock().unwrap();
		faults.extend(targets.iter().map(|target| (*target, Fault::Fail)));
	}

	/// Pauses every write to `targets` while the returned pause is held.
	fn pause(&self, targets: &[Target]) -> Paused {
		let arrived = Arc::new(Notify::new());
		let (held, released) = watch::channel(false);
		let fault = Fault::Pause { arrived: Arc::clone(&arrived), released };
		let mut faults = self.faults.lock().unwrap();
		faults.extend(targets.iter().map(|target| (*target, fault.clone())));
		Paused { arrived, _held: held }
	}

	/// Removes every fault; a write already paused stays paused.
	fn clear(&self) {
		self.faults.lock().unwrap().clear();
	}

	fn writes(&self, primary_namespace: &str, key: &str) -> usize {
		let id = (primary_namespace.to_string(), key.to_string());
		self.writes.lock().unwrap().get(&id).copied().unwrap_or(0)
	}

	/// Only `NotFound` is absence; any other error fails the test.
	async fn read_raw(&self, primary_namespace: &str, key: &str) -> Option<Vec<u8>> {
		match KVStore::read(&*self.inner, primary_namespace, "", key).await {
			Ok(bytes) => Some(bytes),
			Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => None,
			Err(e) => panic!("reading {}/{}: {}", primary_namespace, key, e),
		}
	}

	async fn write_raw(&self, primary_namespace: &str, key: &str, bytes: Vec<u8>) {
		KVStore::write(&*self.inner, primary_namespace, "", key, bytes).await.unwrap();
	}

	/// A copy of everything written so far, without the faults.
	async fn snapshot(&self) -> FaultyStore {
		let copy = FaultyStore::new();
		for (primary, secondary, key) in self.inner.list_all_keys().await.unwrap() {
			let bytes = KVStore::read(&*self.inner, &primary, &secondary, &key).await.unwrap();
			KVStore::write(&*copy.inner, &primary, &secondary, &key, bytes).await.unwrap();
		}
		copy
	}
}

impl KVStore for FaultyStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		let fault = self.faults.lock().unwrap().iter().find_map(|((namespace, target), fault)| {
			(*namespace == primary_namespace && target.map_or(true, |k| k == key))
				.then(|| fault.clone())
		});
		// The inner store writes when asked, not when polled: an unpaused write keeps its order.
		let (eager, mut buf) = match fault {
			None => (
				Some(KVStore::write(
					&*self.inner,
					primary_namespace,
					secondary_namespace,
					key,
					buf,
				)),
				None,
			),
			Some(_) => (None, Some(buf)),
		};
		let inner = Arc::clone(&self.inner);
		let writes = Arc::clone(&self.writes);
		let (primary, secondary, key) =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		async move {
			match (eager, fault) {
				(Some(write), _) => write.await?,
				(None, Some(Fault::Fail)) => {
					return Err(io::Error::new(io::ErrorKind::Other, "injected write failure"))
				},
				(None, Some(Fault::Pause { arrived, mut released })) => {
					arrived.notify_one();
					if released.wait_for(|released| *released).await.is_err() {
						return Err(io::Error::new(io::ErrorKind::Other, "pause dropped"));
					}
					let buf = buf.take().expect("held for the paused write");
					KVStore::write(&*inner, &primary, &secondary, &key, buf).await?
				},
				(None, None) => unreachable!("an unfaulted write is eager"),
			}
			*writes.lock().unwrap().entry((primary, key)).or_default() += 1;
			Ok(())
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for FaultyStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send {
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

const PAYMENTS: &str = "payments";
const RESERVATIONS: &str = "outbound_reservations";
// LDK's `CHANNEL_MANAGER_PERSISTENCE_KEY` and monitor namespaces (`util/persist.rs:58-73`).
const MANAGER: Target = ("", Some("manager"));
const MONITORS: [Target; 2] = [("monitors", None), ("monitor_updates", None)];

fn key(id: &PaymentId) -> String {
	id.0.iter().map(|byte| format!("{:02x}", byte)).collect()
}

/// The attempt in a persisted payment record: its fork-private TLV 1_000_003, a big-endian `u32`.
fn stored_attempt(bytes: &[u8]) -> Option<u32> {
	let mut reader = bytes;
	BigSize::read(&mut reader).unwrap();
	while !reader.is_empty() {
		let BigSize(kind) = BigSize::read(&mut reader).unwrap();
		let BigSize(len) = BigSize::read(&mut reader).unwrap();
		let (value, rest) = reader.split_at(len as usize);
		if kind == 1_000_003 {
			return Some(u32::from_be_bytes(value.try_into().unwrap()));
		}
		reader = rest;
	}
	None
}

/// The persisted record's attempt, and whether its reservation is open.
async fn persisted(store: &FaultyStore, id: &PaymentId) -> (Option<u32>, bool) {
	let record = store.read_raw(PAYMENTS, &key(id)).await.expect("no record");
	(stored_attempt(&record), store.read_raw(RESERVATIONS, &key(id)).await.is_some())
}

/// A local address on a port the OS reports free. Other test binaries allocate from the same
/// fixed port base, so a port taken from it can be in use by another run.
fn free_address() -> SocketAddress {
	let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
	SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port }
}

/// A payer on a [`FaultyStore`], logging to the returned writer, with a channel to a holder.
async fn faulty_payer_and_holder(
	bitcoind: &BitcoinD, electrsd: &ElectrsD,
) -> (TestNode, TestNode, FaultyStore, TestConfig, Arc<CollectingLogWriter>) {
	let logs = Arc::new(CollectingLogWriter::new());
	let mut config = random_config();
	config.log_writer = TestLogWriter::Custom(logs.clone());
	// It only dials out, so its rebuilds bind nothing; an alias needs a listening address.
	config.node_config.listening_addresses = None;
	config.node_config.node_alias = None;
	let store = FaultyStore::new();
	let chain_source = random_chain_source(bitcoind, electrsd);
	let payer = setup_node_with_store(&chain_source, config.clone(), store.clone());
	let holder = holder_with_channel_from(bitcoind, electrsd, &payer).await;
	(payer, holder, store, config, logs)
}

/// The payer built again, from `store`, once the instance that wrote it has stopped.
fn rebuild(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, config: &TestConfig, store: &FaultyStore,
) -> TestNode {
	setup_node_with_store(&random_chain_source(bitcoind, electrsd), config.clone(), store.clone())
}

async fn next_event(node: &TestNode) -> Event {
	let event = tokio::time::timeout(Duration::from_secs(60), node.next_event_async())
		.await
		.expect("no event");
	node.event_handled().unwrap();
	event
}

/// Takes events until one matches, and returns it.
async fn event_until(node: &TestNode, matches: impl Fn(&Event) -> bool) -> Event {
	loop {
		let event = next_event(node).await;
		if matches(&event) {
			return event;
		}
	}
}

async fn no_event_for(node: &TestNode, wait: Duration) {
	if let Ok(event) = tokio::time::timeout(wait, node.next_event_async()).await {
		panic!("unexpected event {:?}", event);
	}
}

/// Waits until the payer has stopped itself after a fail-stop.
async fn fail_stopped(payer: &TestNode, logs: &CollectingLogWriter) {
	assert!(logs.wait_for("Shutdown after a fail-stop complete.").await, "never fail-stopped");
	assert!(payer.fail_stop().is_some());
}

async fn failure(payer: &TestNode, record_id: PaymentId) -> Option<PaymentFailureReason> {
	match event_until(payer, |event| matches!(event, Event::PaymentFailed { .. })).await {
		Event::PaymentFailed { payment_id, reason, .. } => {
			assert_eq!(payment_id, record_id);
			reason
		},
		_ => unreachable!(),
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_rebuild_from_a_cut_with_the_monitor_write_paused_keeps_the_send() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, config, _) = faulty_payer_and_holder(&bitcoind, &electrsd).await;
	let preimage = PaymentPreimage([0xa1; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);

	// LDK sends no commitment while the monitor update holding the HTLC is in progress.
	let paused = store.pause(&MONITORS);
	let managers = store.writes(MANAGER.0, MANAGER.1.unwrap());
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	paused.arrival().await;
	let deadline = Instant::now() + Duration::from_secs(60);
	while store.writes(MANAGER.0, MANAGER.1.unwrap()) == managers {
		assert!(Instant::now() < deadline, "the manager was never persisted after the send");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	let cut = store.snapshot().await;
	payer.stop().unwrap();
	drop(payer);

	// The manager holds the payment with a replayable update, so the build keeps it (J0).
	let payer = rebuild(&bitcoind, &electrsd, &config, &cut);
	assert_eq!(persisted(&cut, &record_id).await, (Some(1), true));
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(persisted(&cut, &record_id).await, (Some(1), false));

	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_rebuild_from_a_cut_before_ldk_persisted_the_send_releases_it() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, config, _) = faulty_payer_and_holder(&bitcoind, &electrsd).await;
	let preimage = PaymentPreimage([0xa2; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);

	// The reserve is durable and LDK took the attempt, but neither its manager nor its monitor
	// has been written since.
	let _paused = store.pause(&[MANAGER, MONITORS[0], MONITORS[1]]);
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let cut = store.snapshot().await;
	assert_eq!(persisted(&cut, &record_id).await, (Some(1), true));
	payer.stop().unwrap();
	drop(payer);

	let payer = rebuild(&bitcoind, &electrsd, &config, &cut);
	assert_eq!(persisted(&cut, &record_id).await, (Some(1), false));
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Failed);
	assert_eq!(failure(&payer, record_id).await, None);
	no_event_for(&holder, Duration::from_secs(5)).await;

	// The retry is the only payment the holder ever sees.
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(persisted(&cut, &record_id).await, (Some(2), false));
	no_event_for(&holder, Duration::from_secs(5)).await;

	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_held_send_survives_a_stale_channel_manager() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, config, _) = faulty_payer_and_holder(&bitcoind, &electrsd).await;
	let preimage = PaymentPreimage([0xb1; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	let stale = store.read_raw(MANAGER.0, MANAGER.1.unwrap()).await.unwrap();

	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	payer.stop().unwrap();
	drop(payer);
	store.write_raw(MANAGER.0, MANAGER.1.unwrap(), stale).await;

	// The manager behind its monitor force-closes the channel and rebuilds the payment from the
	// monitor, so the build keeps the reservation (J0).
	let payer = rebuild(&bitcoind, &electrsd, &config, &store);
	match event_until(&payer, |event| matches!(event, Event::ChannelClosed { .. })).await {
		Event::ChannelClosed { reason, .. } => {
			assert_eq!(reason, Some(ClosureReason::OutdatedChannelManager))
		},
		_ => unreachable!(),
	}
	assert_eq!(persisted(&store, &record_id).await, (Some(1), true));
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);
	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_send_fulfilled_before_its_event_was_handled_survives_a_stale_channel_manager() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, config, logs) = faulty_payer_and_holder(&bitcoind, &electrsd).await;
	let preimage = PaymentPreimage([0xb2; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	let stale = store.read_raw(MANAGER.0, MANAGER.1.unwrap()).await.unwrap();

	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	// PaymentSent's record write fails, so the payer stops before the event is handled.
	store.fail(&[(PAYMENTS, None)]);
	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	fail_stopped(&payer, &logs).await;
	assert_eq!(persisted(&store, &record_id).await, (Some(1), true));
	drop(payer);
	store.clear();
	store.write_raw(MANAGER.0, MANAGER.1.unwrap(), stale).await;

	// LDK queues PaymentSent on the fulfill without a monitor update holding the preimage, and the
	// fail-stop cut the commitment dance short, so only the chain can settle the send now.
	let payer = rebuild(&bitcoind, &electrsd, &config, &store);
	match next_event(&payer).await {
		Event::ChannelClosed { reason, .. } => {
			assert_eq!(reason, Some(ClosureReason::OutdatedChannelManager))
		},
		other => panic!("unexpected event {:?}", other),
	}
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(persisted(&store, &record_id).await, (Some(1), true));
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	// The holder claims the HTLC on chain with the preimage, which the payer's monitor then reads.
	let settled = async {
		loop {
			generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
			holder.sync_wallets().unwrap();
			payer.sync_wallets().unwrap();
			if let Ok(event) =
				tokio::time::timeout(Duration::from_secs(1), payer.next_event_async()).await
			{
				payer.event_handled().unwrap();
				return event;
			}
		}
	};
	match tokio::time::timeout(Duration::from_secs(120), settled).await.expect("never settled") {
		Event::PaymentSuccessful { payment_id, .. } => assert_eq!(payment_id, record_id),
		other => panic!("unexpected event {:?}", other),
	}
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(persisted(&store, &record_id).await, (Some(1), false));
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_failure_ldk_queued_before_a_rebuild_is_emitted_after_r3_releases_the_attempt() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, config, logs) = faulty_payer_and_holder(&bitcoind, &electrsd).await;
	let preimage = PaymentPreimage([0xc1; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);

	// LDK drops the attempt as it queues PaymentFailed, and r2's write never commits.
	store.fail(&[(PAYMENTS, None)]);
	holder.bolt11_payment().fail_for_id(inbound_id).unwrap();
	fail_stopped(&payer, &logs).await;
	assert_eq!(persisted(&store, &record_id).await, (Some(1), true));
	drop(payer);
	store.clear();

	// r3 releases the attempt the restored manager does not list, then r2 replays LDK's event.
	let payer = rebuild(&bitcoind, &electrsd, &config, &store);
	assert_eq!(failure(&payer, record_id).await, None);
	assert_eq!(failure(&payer, record_id).await, Some(PaymentFailureReason::RecipientRejected));
	no_event_for(&payer, Duration::from_secs(5)).await;
	let record = payer.payment_record(&record_id).unwrap().unwrap();
	assert_eq!(record.details.status, PaymentStatus::Failed);
	assert_eq!(
		record.failure,
		Some(FailureProvenance::Recorded(Some(PaymentFailureReason::RecipientRejected)))
	);
	assert_eq!(persisted(&store, &record_id).await, (Some(1), false));
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	assert_eq!(persisted(&store, &record_id).await, (Some(2), true));

	payer.stop().unwrap();
	holder.stop().unwrap();
}

// LDK prunes a fulfilled payment after `IDEMPOTENCY_TIMEOUT_TICKS = 7` ticks without HTLCs
// (`outbound_payment.rs:59`, `:2549-2550`), one per 60 s `FRESHNESS_TIMER` of its processor.
const PRUNED_WITHIN: Duration = Duration::from_secs(15 * 60);

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn once_ldk_prunes_a_success_a_removed_send_takes_the_next_attempt_and_a_kept_one_is_refused()
{
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder, store, _, _) = faulty_payer_and_holder(&bitcoind, &electrsd).await;

	let kept_preimage = PaymentPreimage([0xd1; 32]);
	let (kept_hash, kept_invoice) = held_invoice(&holder, kept_preimage);
	let kept_id = PaymentId(kept_hash.0);
	pay_after_failures(&payer, &holder, kept_hash, &kept_invoice, kept_preimage, 0).await;

	let removed_preimage = PaymentPreimage([0xd2; 32]);
	let (removed_hash, removed_invoice) = held_invoice(&holder, removed_preimage);
	let removed_id = PaymentId(removed_hash.0);
	pay_after_failures(&payer, &holder, removed_hash, &removed_invoice, removed_preimage, 1).await;
	payer.remove_payment(&removed_id).unwrap();

	// While LDK lists the success, the removed send is refused; once pruned, its tombstone gives
	// the next send attempt 3.
	let removed_at = Instant::now();
	let sent = loop {
		match payer.bolt11_payment().send_using_amount(&removed_invoice, AMOUNT_MSAT, None) {
			Err(NodeError::DuplicatePayment) => {
				assert!(removed_at.elapsed() < PRUNED_WITHIN, "LDK never pruned the success");
				assert_eq!(payer.payment(&removed_id).unwrap(), None);
				tokio::time::sleep(Duration::from_secs(15)).await;
			},
			sent => break sent,
		}
	};
	assert_eq!(sent, Ok(removed_id));
	assert_eq!(persisted(&store, &removed_id).await, (Some(3), true));
	let (inbound_id, _) = expect_payment_claimable_event!(holder, removed_hash, AMOUNT_MSAT);
	holder.bolt11_payment().fail_for_id(inbound_id).unwrap();
	assert!(failure(&payer, removed_id).await.is_some());
	match next_event(&holder).await {
		Event::PaymentReceiveFailed { payment_hash, .. } => assert_eq!(payment_hash, removed_hash),
		other => panic!("unexpected event {:?}", other),
	}

	// The kept success, pruned too, still refuses its send, and nothing reaches the holder.
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&kept_invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);
	assert_eq!(payer.payment(&kept_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(persisted(&store, &kept_id).await, (Some(1), false));
	no_event_for(&holder, Duration::from_secs(5)).await;

	payer.stop().unwrap();
	holder.stop().unwrap();
}
