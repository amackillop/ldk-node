// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

mod common;

use std::collections::HashSet;
use std::future::Future;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::hex::FromHex;
use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Amount, FeeRate, ScriptBuf, Transaction, Txid};
use common::logging::{
	init_log_logger, validate_log_entry, CollectingLogWriter, DedicatedRuntime, GateLogWriter,
	MarkerLogWriter, MultiNodeLogger, TestLogWriter,
};
use common::{
	bump_fee_and_broadcast, configure_chain_source, distribute_funds_unconfirmed,
	do_channel_full_cycle, expect_channel_pending_event, expect_channel_ready_event,
	expect_channel_ready_events, expect_event, expect_payment_claimable_event,
	expect_payment_received_event, expect_payment_successful_event, expect_splice_negotiated_event,
	generate_blocks_and_wait, generate_listening_addresses, invalidate_blocks, open_channel,
	open_channel_no_wait, open_channel_push_amt, open_channel_with_all,
	premine_and_distribute_funds, premine_blocks, prepare_rbf, random_chain_source, random_config,
	setup_bitcoind_and_electrsd, setup_bitcoind_and_electrsd_for_splice_rbf, setup_builder,
	setup_node, setup_node_on_esplora_url, setup_node_with_store, setup_two_nodes,
	splice_in_with_all, wait_for_block, wait_for_channel_ready_to_send, wait_for_outpoint_spend,
	wait_for_tx, InMemoryStore, NodePaymentExt, TestChainSource, TestConfig, TestNode,
	TestStoreType, TestSyncStore,
};
use electrsd::corepc_node::Node as BitcoinD;
use electrsd::electrum_client::ElectrumApi;
use electrsd::ElectrsD;
use ldk_node::config::{
	AnchorChannelsConfig, AsyncPaymentsRole, EsploraResponseLimits, EsploraSyncConfig,
	EsploraTxSource, ForwardedPaymentTrackingMode, ADDRESS_POOL_SIZE, DEFAULT_FULL_SCAN_STOP_GAP,
};
use ldk_node::entropy::NodeEntropy;
use ldk_node::liquidity::{LSPS2ExistingClientBuys, LSPS2ServiceConfig};
use ldk_node::payment::{
	ConfirmationStatus, DirectBumpOutcome, ForwardedPaymentId, InboundPaymentLookup,
	OnchainOperationId, OnchainTxStatus, PayerProofOptions, PaymentDetails, PaymentDirection,
	PaymentKind, PaymentStatus, PreparedBroadcastOutcome, SpliceBumpOutcome, TransactionType,
	UnifiedPaymentResult, UnspentOutput,
};
use ldk_node::{
	BuildError, Builder, ChannelDetails, Event, ExpectedSpliceInContribution, InputOwnersReport,
	LostRecord, Node, NodeError, OnchainSyncedTx, ReserveType, SpliceCandidateStatus,
	SpliceDiscardReason, SpliceFailureReason, SpliceOutRound, SpliceOutRoundState, SpliceOutput,
	SpliceParameters, SpliceTxStatus, UserChannelId, UserSpliceId,
};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::ln::channelmanager::{PaymentId, BREAKDOWN_TIMEOUT};
use lightning::ln::msgs::SocketAddress;
use lightning::routing::gossip::{NodeAlias, NodeId};
use lightning::routing::router::RouteParametersConfig;
use lightning::util::persist::{
	KVStore, PageToken, PaginatedKVStore, PaginatedListResponse, CHANNEL_MANAGER_PERSISTENCE_KEY,
	CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
};
use lightning_invoice::{Bolt11InvoiceDescription, Description};
use lightning_types::payment::{PaymentHash, PaymentPreimage};
use log::LevelFilter;
use serde_json::json;

/// Pops the next event, panicking unless it is a `SpliceNegotiationFailed` from the given
/// counterparty, and returns its reason and parameters.
macro_rules! expect_splice_negotiation_failed_event {
	($node:expr, $counterparty_node_id:expr) => {{
		let event = tokio::time::timeout(
			std::time::Duration::from_secs(crate::common::INTEROP_TIMEOUT_SECS),
			$node.next_event_async(),
		)
		.await
		.unwrap_or_else(|_| {
			panic!("{} timed out waiting for SpliceNegotiationFailed event", $node.node_id())
		});
		match event {
			ref e @ Event::SpliceNegotiationFailed {
				counterparty_node_id,
				ref reason,
				ref parameters,
				..
			} => {
				println!("{} got event {:?}", $node.node_id(), e);
				assert_eq!(counterparty_node_id, $counterparty_node_id);
				let reason = reason.clone();
				let parameters = parameters.clone();
				$node.event_handled().unwrap();
				(reason, parameters)
			},
			ref e => {
				panic!("{} got unexpected event!: {:?}", std::stringify!($node), e);
			},
		}
	}};
}

/// Asserts that `parameters` describe a splice-in of `requested_sats`. The event reports what the
/// contribution adds to the channel, which is the requested amount plus whatever the wallet
/// reserved for fees beyond the fee the splice pays: a sat or so per input, from the two fee
/// estimates rounding differently.
fn assert_splice_in_parameters(parameters: Option<SpliceParameters>, requested_sats: u64) {
	match parameters {
		Some(SpliceParameters::In { amount_sats }) => assert!(
			(requested_sats..requested_sats + 100).contains(&amount_sats),
			"expected a splice-in of {} sats, got {}",
			requested_sats,
			amount_sats,
		),
		other => panic!("expected a splice-in of {} sats, got {:?}", requested_sats, other),
	}
}

/// Waits until `node` has recorded the funding transaction `funding_txid` (a channel open or splice
/// round) as a payment carrying a `tx_type`, syncing its wallet until it has. The payment is
/// recorded when wallet sync first observes the transaction, which a sync can run too early for:
/// the chain source may lag the broadcast.
async fn wait_for_classified_funding_payment(node: &Node, funding_txid: Txid) {
	let poll = async {
		loop {
			// A sync that cannot reach the transaction yet is retried rather than reported: the
			// timeout below is what turns a transaction that never arrives into a failure.
			let _ = node.sync_wallets();
			let classified = node.list_all_payments().into_iter().any(|p| {
				matches!(
					p.kind,
					PaymentKind::Onchain { txid, tx_type: Some(_), .. } if txid == funding_txid
				)
			});
			if classified {
				return;
			}
			tokio::time::sleep(std::time::Duration::from_millis(100)).await;
		}
	};
	tokio::time::timeout(std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
		.await
		.unwrap_or_else(|_| {
			panic!("timed out waiting for funding broadcast {} to be classified", funding_txid)
		});
}

#[derive(Clone)]
struct ContendedStore {
	inner: Arc<InMemoryStore>,
	serializer: Arc<tokio::sync::RwLock<()>>,
	block_writes: Arc<AtomicBool>,
	wallet_write_started: Arc<tokio::sync::Notify>,
	/// When set, only writes to this primary namespace — and, when one is given, to this key — go
	/// through `serializer`; the rest bypass it.
	serialized: Option<(String, Option<String>)>,
	/// The writes going through `serializer` that have not returned yet, those held back included.
	serialized_in_flight: Arc<AtomicUsize>,
	hold: Arc<Mutex<Hold>>,
	/// The primary namespace, or a key in it, whose writes fail, if any.
	failing: Arc<Mutex<Option<(String, Option<String>)>>>,
	/// Whether the node crashed, see [`Self::crash`].
	crashed: Arc<AtomicBool>,
}

/// Whether the next write to a primary namespace takes a [`ContendedStore`]'s `serializer` write
/// lock, which places a hold between two writes of the node.
enum Hold {
	Off,
	/// On the next write to this primary namespace, which must not itself be serialized.
	Armed(String),
	Held {
		_guard: tokio::sync::OwnedRwLockWriteGuard<()>,
	},
}

impl ContendedStore {
	fn new(serialized: Option<(&str, Option<&str>)>) -> Self {
		Self::over(Arc::new(InMemoryStore::new()), serialized)
	}

	fn over(inner: Arc<InMemoryStore>, serialized: Option<(&str, Option<&str>)>) -> Self {
		Self {
			inner,
			serializer: Arc::new(tokio::sync::RwLock::new(())),
			block_writes: Arc::new(AtomicBool::new(false)),
			wallet_write_started: Arc::new(tokio::sync::Notify::new()),
			serialized: serialized
				.map(|(namespace, key)| (namespace.to_string(), key.map(str::to_string))),
			serialized_in_flight: Arc::new(AtomicUsize::new(0)),
			hold: Arc::new(Mutex::new(Hold::Off)),
			failing: Arc::new(Mutex::new(None)),
			crashed: Arc::new(AtomicBool::new(false)),
		}
	}

	/// Holds back the serialized writes from the next write to `namespace` on.
	fn hold_from_next_write_to(&self, namespace: &str) {
		*self.hold.lock().unwrap() = Hold::Armed(namespace.to_string());
	}

	/// Waits until the write a hold was armed for has started, which holds back every serialized
	/// write from then on.
	async fn wait_until_held(&self) {
		let poll = async {
			while !matches!(*self.hold.lock().unwrap(), Hold::Held { .. }) {
				tokio::time::sleep(Duration::from_millis(50)).await;
			}
		};
		tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
			.await
			.expect("timed out waiting for the write the hold was armed for");
	}

	fn release_hold(&self) {
		*self.hold.lock().unwrap() = Hold::Off;
	}

	/// Fails every write to this primary namespace, or to this key in it, from now on.
	fn fail_writes_to(&self, (namespace, key): (&str, Option<&str>)) {
		*self.failing.lock().unwrap() = Some((namespace.to_string(), key.map(str::to_string)));
	}

	/// Leaves the store as a crash of its node at this point would: no write reaches it any more,
	/// those held back included, though the node is told they did. Returns the store a restarted
	/// node reads.
	fn crash(&self) -> Self {
		self.crashed.store(true, Ordering::Release);
		Self::over(Arc::clone(&self.inner), None)
	}

	/// Waits until a channel monitor on disk, or an update to one, holds `txid`.
	async fn wait_for_monitor_with(&self, txid: Txid) {
		let needle = txid.to_byte_array();
		let holds = |bytes: Vec<u8>| bytes.windows(needle.len()).any(|window| window == needle);
		let poll = async {
			loop {
				for monitor in KVStore::list(&*self.inner, "monitors", "").await.unwrap() {
					let full = KVStore::read(&*self.inner, "monitors", "", &monitor).await;
					if full.is_ok_and(&holds) {
						return;
					}
					let updates =
						KVStore::list(&*self.inner, "monitor_updates", &monitor).await.unwrap();
					for update in updates {
						let update =
							KVStore::read(&*self.inner, "monitor_updates", &monitor, &update).await;
						if update.is_ok_and(&holds) {
							return;
						}
					}
				}
				tokio::time::sleep(Duration::from_millis(50)).await;
			}
		};
		tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
			.await
			.expect("timed out waiting for a monitor holding the transaction");
	}

	/// Waits until the channel manager on disk holds `txid`.
	async fn wait_for_channel_manager_with(&self, txid: Txid) {
		let needle = txid.to_byte_array();
		let deadline =
			tokio::time::Instant::now() + Duration::from_secs(common::INTEROP_TIMEOUT_SECS);
		loop {
			let manager = KVStore::read(
				&*self.inner,
				CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
				"",
				CHANNEL_MANAGER_PERSISTENCE_KEY,
			);
			let manager = manager.await.unwrap();
			if manager.windows(needle.len()).any(|window| window == needle) {
				return;
			}
			assert!(
				tokio::time::Instant::now() < deadline,
				"timed out waiting for a channel manager holding the transaction"
			);
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	}

	/// Waits for a write going through `serializer` to start — one a test holds back by holding
	/// the write lock, or one on its way through.
	async fn wait_for_serialized_write(&self) {
		let poll = async {
			while self.serialized_in_flight.load(Ordering::Acquire) == 0 {
				tokio::time::sleep(Duration::from_millis(50)).await;
			}
		};
		tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
			.await
			.expect("timed out waiting for a serialized write to start");
	}
}

impl KVStore for ContendedStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let inner = Arc::clone(&self.inner);
		let serializer = Arc::clone(&self.serializer);
		let block_writes = Arc::clone(&self.block_writes);
		let wallet_write_started = Arc::clone(&self.wallet_write_started);
		let serialized_in_flight = Arc::clone(&self.serialized_in_flight);
		let hold = Arc::clone(&self.hold);
		let failing = Arc::clone(&self.failing);
		let crashed = Arc::clone(&self.crashed);
		let serialized = self.serialized.as_ref().map_or(true, |(namespace, only_key)| {
			namespace == primary_namespace && only_key.as_deref().map_or(true, |k| k == key)
		});
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		async move {
			if block_writes.load(Ordering::Acquire) {
				wallet_write_started.notify_one();
			}
			let is_armed = matches!(
				&*hold.lock().unwrap(),
				Hold::Armed(namespace) if *namespace == primary_namespace
			);
			if is_armed {
				let guard = Arc::clone(&serializer).write_owned().await;
				*hold.lock().unwrap() = Hold::Held { _guard: guard };
			}
			let _guard = if serialized {
				serialized_in_flight.fetch_add(1, Ordering::AcqRel);
				Some(serializer.read().await)
			} else {
				None
			};
			let fails = failing.lock().unwrap().as_ref().is_some_and(|(namespace, only_key)| {
				*namespace == primary_namespace && only_key.as_ref().map_or(true, |k| *k == key)
			});
			let result = if crashed.load(Ordering::Acquire) {
				Ok(())
			} else if fails {
				Err(lightning::io::Error::new(lightning::io::ErrorKind::Other, "injected"))
			} else {
				KVStore::write(&*inner, &primary_namespace, &secondary_namespace, &key, buf).await
			};
			if serialized {
				serialized_in_flight.fetch_sub(1, Ordering::AcqRel);
			}
			result
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let removed = (!self.crashed.load(Ordering::Acquire)).then(|| {
			KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
		});
		async move {
			match removed {
				Some(removed) => removed.await,
				None => Ok(()),
			}
		}
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for ContendedStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

/// A node that stops drops the writes of its background tasks midway.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_dropped_store_change_still_ends_in_every_store() {
	async fn begin_and_drop<F: Future>(store: &TestSyncStore, change: F) {
		let held = store.hold_changes().await;
		{
			let mut change = std::pin::pin!(change);
			std::future::poll_fn(|cx| {
				assert!(change.as_mut().poll(cx).is_pending());
				std::task::Poll::Ready(())
			})
			.await;
		}
		drop(held);
	}

	let store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	// Every call compares the stores.
	begin_and_drop(&store, KVStore::write(&store, "a", "", "key", vec![1])).await;
	assert_eq!(KVStore::read(&store, "a", "", "key").await.unwrap(), vec![1]);
	begin_and_drop(&store, KVStore::write(&store, "a", "", "key", vec![2])).await;
	assert_eq!(KVStore::read(&store, "a", "", "key").await.unwrap(), vec![2]);
	begin_and_drop(&store, KVStore::remove(&store, "a", "", "key", false)).await;
	assert_eq!(KVStore::list(&store, "a", "").await.unwrap(), Vec::<String>::new());
}

#[test]
fn wallet_store_contention_does_not_stall_runtime() {
	let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
	let (result_sender, result_receiver) = mpsc::sync_channel(1);
	std::thread::spawn(move || {
		let runtime = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.enable_all()
			.build()
			.expect("test runtime");
		let result = runtime.block_on(async move {
			let test_config = random_config();
			let builder = Builder::from_config(test_config.node_config.clone());
			let store = ContendedStore::new(None);
			let node = builder
				.build_with_store(test_config.node_entropy.into(), store.clone())
				.map_err(|e| format!("failed to build node: {e:?}"))?;
			#[cfg(not(feature = "uniffi"))]
			let node = Arc::new(node);

			let serializer = Arc::clone(&store.serializer);
			let release_store = Arc::new(tokio::sync::Notify::new());
			let release_store_task = Arc::clone(&release_store);
			let (store_locked_sender, store_locked_receiver) = tokio::sync::oneshot::channel();
			tokio::spawn(async move {
				let _guard = serializer.write().await;
				let _ = store_locked_sender.send(());
				release_store_task.notified().await;
			});
			store_locked_receiver.await.map_err(|e| format!("store lock task failed: {e}"))?;
			store.block_writes.store(true, Ordering::Release);
			let _ = ready_sender.send(());

			let address_node = Arc::clone(&node);
			let (address_sender, address_receiver) = tokio::sync::oneshot::channel();
			std::thread::spawn(move || {
				let result = address_node.onchain_payment().new_address().map(|_| ());
				let _ = address_sender.send(result);
			});
			store.wallet_write_started.notified().await;

			let balances_node = Arc::clone(&node);
			let (balances_started_sender, balances_started_receiver) =
				tokio::sync::oneshot::channel();
			let balances_task = tokio::spawn(async move {
				let _ = balances_started_sender.send(());
				balances_node.list_balances()
			});
			balances_started_receiver
				.await
				.map_err(|e| format!("balance task failed to start: {e}"))?;
			std::thread::spawn(move || {
				std::thread::sleep(Duration::from_millis(100));
				release_store.notify_one();
			});
			balances_task.await.map_err(|e| format!("balance task failed: {e}"))?;
			address_receiver
				.await
				.map_err(|e| format!("address task failed: {e}"))?
				.map_err(|e| format!("address generation failed: {e}"))
		});
		let _ = result_sender.send(result);
	});

	ready_receiver
		.recv_timeout(Duration::from_secs(30))
		.expect("failed to set up wallet contention test");
	let result = result_receiver
		.recv_timeout(Duration::from_secs(3))
		.expect("wallet contention stalled the single-thread runtime");
	result.unwrap_or_else(|e| panic!("wallet contention test failed: {e}"));
}

#[derive(Clone)]
struct WalletPersistGatedStore {
	inner: Arc<InMemoryStore>,
	wallet_write_gate: Arc<tokio::sync::RwLock<()>>,
	gate_engaged: Arc<AtomicBool>,
	wallet_writes_completed: Arc<AtomicUsize>,
	/// Wallet writes that have reached the engaged gate.
	wallet_writes_held: Arc<AtomicUsize>,
}

impl WalletPersistGatedStore {
	fn new() -> Self {
		Self {
			inner: Arc::new(InMemoryStore::new()),
			wallet_write_gate: Arc::new(tokio::sync::RwLock::new(())),
			gate_engaged: Arc::new(AtomicBool::new(false)),
			wallet_writes_completed: Arc::new(AtomicUsize::new(0)),
			wallet_writes_held: Arc::new(AtomicUsize::new(0)),
		}
	}
}

impl KVStore for WalletPersistGatedStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let inner = Arc::clone(&self.inner);
		let wallet_write_gate = Arc::clone(&self.wallet_write_gate);
		let gate_engaged = Arc::clone(&self.gate_engaged);
		let wallet_writes_completed = Arc::clone(&self.wallet_writes_completed);
		let wallet_writes_held = Arc::clone(&self.wallet_writes_held);
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		async move {
			let is_wallet_write = primary_namespace == "bdk_wallet";
			if is_wallet_write && gate_engaged.load(Ordering::Acquire) {
				wallet_writes_held.fetch_add(1, Ordering::AcqRel);
				let _guard = wallet_write_gate.read().await;
			}
			let res =
				KVStore::write(&*inner, &primary_namespace, &secondary_namespace, &key, buf).await;
			if is_wallet_write && res.is_ok() {
				wallet_writes_completed.fetch_add(1, Ordering::AcqRel);
			}
			res
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for WalletPersistGatedStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

/// A store whose writes to one primary namespace, or only to one key in it, fail while the test
/// says so, for exercising how the node answers a failed write of one kind of record.
#[derive(Clone)]
struct NamespaceWriteFailingStore {
	inner: Arc<InMemoryStore>,
	primary_namespace: &'static str,
	/// When set, only writes to this key in `primary_namespace` fail.
	key: Option<&'static str>,
	failing: Arc<AtomicBool>,
	remaining_failures: Arc<AtomicUsize>,
	/// The number of writes the store targets that were attempted, failing or not.
	write_attempts: Arc<AtomicUsize>,
}

impl NamespaceWriteFailingStore {
	fn new(primary_namespace: &'static str) -> Self {
		Self {
			inner: Arc::new(InMemoryStore::new()),
			primary_namespace,
			key: None,
			failing: Arc::new(AtomicBool::new(false)),
			remaining_failures: Arc::new(AtomicUsize::new(0)),
			write_attempts: Arc::new(AtomicUsize::new(0)),
		}
	}

	/// Like [`Self::new`], but only writes to `key` in the namespace fail.
	fn new_for_key(primary_namespace: &'static str, key: &'static str) -> Self {
		Self { key: Some(key), ..Self::new(primary_namespace) }
	}

	/// Makes every write the store targets fail from now on, or lets them through again.
	fn fail_writes(&self, fail: bool) {
		self.failing.store(fail, Ordering::Release);
	}

	/// Makes the next `count` targeted writes fail, then lets subsequent writes succeed.
	fn fail_next_writes(&self, count: usize) {
		self.remaining_failures.store(count, Ordering::Release);
	}
}

impl KVStore for NamespaceWriteFailingStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		// The inner store writes as soon as it is asked, not when its future is polled, so a
		// failing write is never asked for.
		let targeted =
			primary_namespace == self.primary_namespace && self.key.map_or(true, |k| k == key);
		if targeted {
			self.write_attempts.fetch_add(1, Ordering::AcqRel);
		}
		let fail = targeted
			&& (self.failing.load(Ordering::Acquire)
				|| self
					.remaining_failures
					.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
					.is_ok());
		let write = (!fail).then(|| {
			KVStore::write(&*self.inner, primary_namespace, secondary_namespace, key, buf)
		});
		async move {
			match write {
				Some(write) => write.await,
				None => Err(lightning::io::Error::new(
					lightning::io::ErrorKind::Other,
					"write failed at the test's request",
				)),
			}
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for NamespaceWriteFailingStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

// LDK invokes the sync `SignerProvider::get_shutdown_scriptpubkey` callback on a runtime worker
// thread while holding channel locks when a node accepts (or opens) a channel. If deriving the
// shutdown script waits on wallet persistence, a contended wallet store wedges the event handler
// while it holds those locks, and other runtime tasks blocking on the same locks can capture the
// remaining workers, deadlocking the runtime. Gate node B's BDK wallet writes and assert the
// channel open still completes (served from the pre-persisted address pool), with the pool
// refill's persistence landing once the store recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_open_completes_while_wallet_persistence_is_stalled() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	let node_a = setup_node(&chain_source, config_a);

	let config_b = random_config();
	setup_builder!(builder_b, config_b.node_config);
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	builder_b.set_chain_source_esplora(esplora_url, Some(sync_config));
	let store = WalletPersistGatedStore::new();
	let node_b = builder_b.build_with_store(config_b.node_entropy.into(), store.clone()).unwrap();
	node_b.start().unwrap();

	// Fund both nodes so node B passes the anchor reserve check on the accept path.
	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Stall writes of node B's BDK wallet data before the channel open reaches the accept path.
	// The gate guard lives on a plain thread with a deadline: if the gated write wedges the
	// runtime (the bug under test captures all workers, so even timers stop firing), the gate
	// force-reopens after the event timeouts below have expired, letting them fail the test
	// cleanly instead of hanging it.
	let (release_gate_sender, release_gate_receiver) = mpsc::sync_channel::<()>(1);
	let (gate_held_sender, gate_held_receiver) = mpsc::sync_channel::<()>(1);
	let gate = Arc::clone(&store.wallet_write_gate);
	std::thread::spawn(move || {
		let _guard = gate.blocking_write();
		let _ = gate_held_sender.send(());
		let _ = release_gate_receiver.recv_timeout(Duration::from_secs(90));
	});
	gate_held_receiver.recv().unwrap();
	store.gate_engaged.store(true, Ordering::Release);
	let wallet_writes_before = store.wallet_writes_completed.load(Ordering::Acquire);

	// Accepting the channel must not wait on wallet persistence: `open_channel_no_wait` times out
	// waiting for the `ChannelPending` events otherwise.
	let funding_txo = open_channel_no_wait(&node_a, &node_b, 500_000, None, false).await;

	// Reopen the gate and verify the pool refill triggered by the handouts eventually persists
	// its newly revealed addresses.
	store.gate_engaged.store(false, Ordering::Release);
	// The watchdog thread may have force-released the gate already on a slow run.
	let _ = release_gate_sender.send(());
	let persisted = async {
		while store.wallet_writes_completed.load(Ordering::Acquire) <= wallet_writes_before {
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	};
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), persisted)
		.await
		.expect("timed out waiting for the address-pool refill to persist");

	// The channel and both nodes remain fully functional.
	wait_for_tx(&electrsd.client, funding_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
}

// The address pool's derivation indices are persisted alongside the wallet: a restart reloads
// the pooled addresses instead of revealing fresh ones, so restarts don't burn derivation
// indices (each of which incremental chain syncs would have to watch forever). Rebuild node B
// from the same store, assert the rebuild performs no wallet writes, and verify a channel open
// is served from the reloaded pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn address_pool_is_reloaded_on_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	let node_a = setup_node(&chain_source, config_a);

	// Trust node A with no reserve so unfunded node B accepts the channel; its wallet then sees
	// no activity besides the address pool itself.
	let mut config_b = random_config();
	config_b.node_config.anchor_channels_config.trusted_peers_no_reserve.push(node_a.node_id());
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	let store = WalletPersistGatedStore::new();

	setup_builder!(builder_b, config_b.node_config);
	builder_b.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let node_b = builder_b.build_with_store(config_b.node_entropy.into(), store.clone()).unwrap();
	node_b.start().unwrap();
	node_b.stop().unwrap();
	drop(node_b);

	// Rebuilding from the same store must reload the persisted pool rather than revealing (and
	// persisting) fresh addresses.
	let wallet_writes_before = store.wallet_writes_completed.load(Ordering::Acquire);
	setup_builder!(builder_b, config_b.node_config);
	builder_b.set_chain_source_esplora(esplora_url, Some(sync_config));
	let node_b = builder_b.build_with_store(config_b.node_entropy.into(), store.clone()).unwrap();
	assert_eq!(store.wallet_writes_completed.load(Ordering::Acquire), wallet_writes_before);
	node_b.start().unwrap();

	// The shutdown and destination scripts for the channel open are handed out of the reloaded
	// pool; an empty pool would fail the open.
	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let funding_txo = open_channel_no_wait(&node_a, &node_b, 500_000, None, false).await;

	wait_for_tx(&electrsd.client, funding_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		false,
		false,
		true,
		false,
	)
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_details_pending_htlcs() {
	use ldk_node::{InboundHTLCStateDetails, OutboundHTLCStateDetails};

	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	for node in [&node_a, &node_b] {
		let channel = node.list_channels().remove(0);
		assert!(channel.pending_inbound_htlcs.is_empty());
		assert!(channel.pending_outbound_htlcs.is_empty());
		assert_eq!(channel.current_dust_exposure_msat, Some(0));
	}
	let initial_splice_out_maximum_sat = node_a.list_channels()[0].next_splice_out_maximum_sat;
	assert!(initial_splice_out_maximum_sat > 0);
	assert!(initial_splice_out_maximum_sat < 500_000);

	// Keep both a dust and a non-dust HTLC pending until we explicitly resolve them.
	let amounts_msat = [1_000, 10_000_000];
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("pending HTLCs".to_owned()).unwrap());
	let mut payments = Vec::new();
	for (index, amount_msat) in amounts_msat.into_iter().enumerate() {
		let preimage = PaymentPreimage([index as u8 + 1; 32]);
		let payment_hash = PaymentHash::from(preimage);
		let invoice = node_b
			.bolt11_payment()
			.receive_for_hash(amount_msat, &description.clone().into(), 3600, payment_hash)
			.unwrap();
		let outbound_id = node_a.bolt11_payment().send(&invoice, None).unwrap();
		let (inbound_id, _) = expect_payment_claimable_event!(node_b, payment_hash, amount_msat);
		payments.push((outbound_id, inbound_id, payment_hash, preimage));
	}

	let outbound_channel = node_a.list_channels().remove(0);
	let inbound_channel = node_b.list_channels().remove(0);
	assert_eq!(outbound_channel.pending_outbound_htlcs.len(), 2);
	assert!(outbound_channel.pending_inbound_htlcs.is_empty());
	assert_eq!(inbound_channel.pending_inbound_htlcs.len(), 2);
	assert!(inbound_channel.pending_outbound_htlcs.is_empty());
	assert_eq!(outbound_channel.current_dust_exposure_msat, Some(amounts_msat[0]));
	assert_eq!(inbound_channel.current_dust_exposure_msat, Some(amounts_msat[0]));
	assert!(outbound_channel.next_splice_out_maximum_sat < initial_splice_out_maximum_sat);
	for (index, (_, _, payment_hash, _)) in payments.iter().enumerate() {
		let outbound = outbound_channel
			.pending_outbound_htlcs
			.iter()
			.find(|htlc| htlc.payment_hash == *payment_hash)
			.unwrap();
		let inbound = inbound_channel
			.pending_inbound_htlcs
			.iter()
			.find(|htlc| htlc.payment_hash == *payment_hash)
			.unwrap();
		assert_eq!(outbound.htlc_id, Some(inbound.htlc_id));
		assert_eq!(outbound.amount_msat, amounts_msat[index]);
		assert_eq!(inbound.amount_msat, amounts_msat[index]);
		assert_eq!(outbound.cltv_expiry, inbound.cltv_expiry);
		assert!(inbound.cltv_expiry > node_b.status().current_best_block.height);
		assert_eq!(outbound.state, Some(OutboundHTLCStateDetails::Committed));
		assert_eq!(inbound.state, Some(InboundHTLCStateDetails::Committed));
		assert_eq!(outbound.is_dust, index == 0);
		assert_eq!(inbound.is_dust, index == 0);
		assert_eq!(outbound.skimmed_fee_msat, None);
	}

	let (outbound_id, inbound_id, _, preimage) = payments[0];
	node_b.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(node_b, amounts_msat[0]);
	expect_payment_successful_event!(node_a, outbound_id, None);
	let (outbound_channel, inbound_channel) =
		tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
			loop {
				let outbound_channel = node_a.list_channels().remove(0);
				let inbound_channel = node_b.list_channels().remove(0);
				if outbound_channel.pending_outbound_htlcs.len() == 1
					&& inbound_channel.pending_inbound_htlcs.len() == 1
				{
					break (outbound_channel, inbound_channel);
				}
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("claimed dust HTLC should disappear from channel details");
	assert!(outbound_channel.pending_inbound_htlcs.is_empty());
	assert!(inbound_channel.pending_outbound_htlcs.is_empty());
	let outbound = &outbound_channel.pending_outbound_htlcs[0];
	let inbound = &inbound_channel.pending_inbound_htlcs[0];
	assert_eq!(outbound.payment_hash, payments[1].2);
	assert_eq!(inbound.payment_hash, payments[1].2);
	assert_eq!(outbound.state, Some(OutboundHTLCStateDetails::Committed));
	assert_eq!(inbound.state, Some(InboundHTLCStateDetails::Committed));
	assert!(!outbound.is_dust);
	assert!(!inbound.is_dust);
	assert_eq!(outbound_channel.current_dust_exposure_msat, Some(0));
	assert_eq!(inbound_channel.current_dust_exposure_msat, Some(0));

	node_b.bolt11_payment().fail_for_id(payments[1].1).unwrap();
	let event = tokio::time::timeout(
		Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
		node_a.next_event_async(),
	)
	.await
	.expect("timed out waiting for PaymentFailed event");
	match event {
		Event::PaymentFailed { payment_id, .. } => assert_eq!(payment_id, payments[1].0),
		event => panic!("unexpected event: {event:?}"),
	}
	node_a.event_handled().unwrap();

	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		loop {
			let channels = [node_a.list_channels().remove(0), node_b.list_channels().remove(0)];
			if channels.iter().all(|channel| {
				channel.pending_inbound_htlcs.is_empty()
					&& channel.pending_outbound_htlcs.is_empty()
			}) {
				for channel in channels {
					assert_eq!(channel.current_dust_exposure_msat, Some(0));
				}
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("resolved HTLCs should disappear from channel details");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn our_to_self_delay_below_ldks_minimum_is_refused() {
	let mut config = random_config();
	config.node_config.our_to_self_delay = Some(143);
	let builder = Builder::from_config(config.node_config);
	#[cfg(not(feature = "uniffi"))]
	let mut builder = builder;
	builder.set_chain_source_esplora("http://127.0.0.1:0".to_string(), None);
	assert!(matches!(
		builder.build_with_store(config.node_entropy.into(), InMemoryStore::new()),
		Err(BuildError::InvalidToSelfDelay)
	));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn our_to_self_delay_is_asked_of_the_peer() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let mut config_a = random_config();
	config_a.node_config.our_to_self_delay = Some(2016);
	let mut config_b = random_config();
	config_b.node_config.our_to_self_delay = Some(1008);
	let node_a = setup_node(&chain_source, config_a);
	let node_b = setup_node(&chain_source, config_b);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;

	assert_eq!(node_a.list_channels()[0].force_close_spend_delay, Some(1008));
	assert_eq!(node_b.list_channels()[0].force_close_spend_delay, Some(2016));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle_force_close() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		false,
		false,
		true,
		true,
	)
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle_force_close_trusted_no_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, true);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		false,
		false,
		true,
		true,
	)
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn peer_removed_when_counterparty_force_closes_last_channel() {
	// When we open a channel outbound, we persist the counterparty so the background
	// reconnection task can reach them. If the counterparty then force-closes what turns out
	// to be their last channel with us, the channel is terminal and there is nothing left for
	// `channel_reestablish` to recover, so the peer should be dropped from the store rather
	// than reconnected to forever.
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();

	// node_a opens the channel, so node_a persists node_b in its peer store.
	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(
		node_a.list_peers().iter().any(|p| p.node_id == node_b.node_id() && p.is_persisted),
		"node_a should persist node_b after opening a channel to it"
	);

	// The counterparty force-closes their last channel with us.
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();

	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);

	// node_a should have dropped node_b from its peer store. We assert on `is_persisted` rather
	// than peer presence so a lingering transient TCP connection doesn't mask the removal.
	assert!(
		!node_a.list_peers().iter().any(|p| p.node_id == node_b.node_id() && p.is_persisted),
		"node_a should drop node_b from its peer store after node_b force-closed the last channel"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_close_is_classified_for_a_channel_whose_facts_were_never_recorded() {
	// A node upgraded from a version that did not record channel facts, or one whose report of a
	// funding failed, has a live channel without facts on record. On start the node records the
	// outputs of its live channels, so the close of that channel is classified like any other.
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let config_a = random_config();
	let store_a = TestSyncStore::new(config_a.node_config.storage_dir_path.clone().into());
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	let funding_txo = open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Take node A back to the state of a node that never recorded the channel's facts.
	node_a.stop().unwrap();
	drop(node_a);
	let facts_keys = KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap();
	assert!(!facts_keys.is_empty(), "opening the channel recorded its funding");
	for key in facts_keys {
		KVStore::remove(&store_a, "channel_tx_facts", "", &key, false).await.unwrap();
	}

	let node_a = setup_node_with_store(&chain_source, config_a, store_a.clone());
	assert!(
		!KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap().is_empty(),
		"starting recorded the channel's funding from the node's channel state"
	);

	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_addr_b, false).unwrap();
	// Closing before channel reestablish completes fails with `ChannelClosingFailed`.
	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	let user_channel_id_a = node_a.list_channels().first().unwrap().user_channel_id;
	node_a.close_channel(&user_channel_id_a, node_b.node_id()).unwrap();
	expect_event!(node_a, ChannelClosed);
	expect_event!(node_b, ChannelClosed);
	wait_for_outpoint_spend(&electrsd.client, funding_txo).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let closes = node_a.list_payments_matching(|payment| {
		matches!(
			payment.kind,
			PaymentKind::Onchain { tx_type: Some(TransactionType::CooperativeClose { .. }), .. }
		)
	});
	assert_eq!(closes.len(), 1, "node_a classified the close of a channel it had no facts for");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

// Polling Bitcoin Core connects the blocks a node missed while it was down to its wallet as part
// of starting, before any background task runs. A sweep that confirmed in those blocks is
// classified then, so the node's channel outputs must be on record by then.
#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_sweep_confirmed_while_down_is_classified_for_a_channel_whose_facts_were_never_recorded()
{
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let config_a = random_config();
	let store_a = TestSyncStore::new(config_a.node_config.storage_dir_path.clone().into());
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	let funding_txo = open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Node B force-closes, and node A's balance comes back to it through its sweeper.
	let user_channel_id_b = node_b.list_channels().first().unwrap().user_channel_id;
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();
	let closed_a = events_until(&node_a, |event| matches!(event, Event::ChannelClosed { .. }))
		.await
		.pop()
		.unwrap();
	match closed_a {
		Event::ChannelClosed { last_local_balance_msat, channel_funding_txo, .. } => {
			assert!(
				last_local_balance_msat.is_some_and(|b| b > 0),
				"expected positive last_local_balance_msat, got {last_local_balance_msat:?}"
			);
			assert_eq!(channel_funding_txo, Some(funding_txo));
		},
		event => panic!("unexpected event {event:?}"),
	}
	let closed_b = events_until(&node_b, |event| matches!(event, Event::ChannelClosed { .. }))
		.await
		.pop()
		.unwrap();
	match closed_b {
		Event::ChannelClosed { last_local_balance_msat, channel_funding_txo, .. } => {
			assert_eq!(last_local_balance_msat, Some(0));
			assert_eq!(channel_funding_txo, Some(funding_txo));
		},
		event => panic!("unexpected event {event:?}"),
	}
	wait_for_outpoint_spend(&electrsd.client, funding_txo).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	if let Some(ldk_node::LightningBalance::ClaimableAwaitingConfirmations {
		confirmation_height,
		..
	}) = node_a.list_balances().lightning_balances.first()
	{
		let blocks_to_go = confirmation_height - node_a.status().current_best_block.height;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, blocks_to_go as usize).await;
		node_a.sync_wallets().unwrap();
	}
	for _ in 0..6 {
		if node_a.list_balances().lightning_balances.is_empty() {
			break;
		}
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		node_a.sync_wallets().unwrap();
	}
	let mut sweep_txid = None;
	for _ in 0..20 {
		node_a.sync_wallets().unwrap();
		match node_a.list_balances().pending_balances_from_channel_closures.first() {
			Some(ldk_node::PendingSweepBalance::BroadcastAwaitingConfirmation {
				latest_spending_txid,
				..
			}) => {
				sweep_txid = Some(*latest_spending_txid);
				break;
			},
			Some(ldk_node::PendingSweepBalance::PendingBroadcast { .. }) | None => {
				tokio::time::sleep(Duration::from_millis(500)).await;
			},
			Some(balance) => panic!("Unexpected balance state: {:?}", balance),
		}
	}
	let sweep_txid = sweep_txid.expect("the sweep was broadcast");
	wait_for_tx(&electrsd.client, sweep_txid).await;

	// Stop node A before the sweep confirms, and take it back to the state of a node that never
	// recorded the channel's facts and went down before its wallet saw the sweep. The wallet
	// polls every couple of seconds, so a poll may have caught the sweep in the moment between
	// broadcasting and stopping; such a node has no record of it, so that record goes with the
	// facts.
	node_a.stop().unwrap();
	drop(node_a);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 8).await;
	let facts_keys = KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap();
	assert!(!facts_keys.is_empty(), "the channel's funding and swept output were recorded");
	for key in facts_keys {
		KVStore::remove(&store_a, "channel_tx_facts", "", &key, false).await.unwrap();
	}
	let sweep_record_key = sweep_txid.to_byte_array().as_hex().to_string();
	for namespace in ["payments", "pending_payments"] {
		if KVStore::list(&store_a, namespace, "").await.unwrap().contains(&sweep_record_key) {
			KVStore::remove(&store_a, namespace, "", &sweep_record_key, false).await.unwrap();
		}
	}

	// Starting connects the blocks node A missed to its wallet, the sweep among them.
	let node_a = setup_node_with_store(&chain_source, config_a, store_a.clone());
	node_a.sync_wallets().unwrap();

	let sweeps = node_a.list_payments_matching(|payment| {
		matches!(
			payment.kind,
			PaymentKind::Onchain { txid, tx_type: Some(TransactionType::Sweep { .. }), .. }
				if txid == sweep_txid
		)
	});
	assert_eq!(sweeps.len(), 1, "node_a classified the sweep that confirmed while it was down");
	let sweep_tx = electrsd.client.transaction_get(&sweep_txid).unwrap();
	let input_sum_sats: u64 = sweep_tx
		.input
		.iter()
		.map(|txin| {
			electrsd.client.transaction_get(&txin.previous_output.txid).unwrap().output
				[txin.previous_output.vout as usize]
				.value
				.to_sat()
		})
		.sum();
	let sweep_out_sats: u64 = sweep_tx.output.iter().map(|txout| txout.value.to_sat()).sum();
	let exact_fee = input_sum_sats - sweep_out_sats;
	assert_eq!(
		node_a.onchain_payment().tx_wallet_delta(&sweep_txid),
		Some(ldk_node::WalletTxDelta {
			sent_sats: 0,
			received_sats: sweep_out_sats,
			fee_sats: Some(exact_fee),
			is_canonical: true,
		})
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle_0conf() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, true, false);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		true,
		false,
		true,
		false,
	)
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle_0reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		false,
		true,
		true,
		false,
	)
	.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_full_cycle_0conf_0reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, true, false);
	do_channel_full_cycle(
		node_a,
		node_b,
		&bitcoind.client,
		&electrsd.client,
		true,
		true,
		true,
		false,
	)
	.await;
}

// The handler answers a failed write of a channel's facts two ways. The funding this node
// generates is withheld from LDK until its facts are on record, since nothing may broadcast a
// transaction this node could not classify: the event is replayed. Every other report accompanies
// a transaction already released, so its failure is logged and the event proceeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_funding_is_withheld_until_its_facts_are_recorded() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let store_a = NamespaceWriteFailingStore::new("channel_tx_facts");
	let node_a = setup_node_with_store(&chain_source, random_config(), store_a.clone());
	let store_b = NamespaceWriteFailingStore::new("channel_tx_facts");
	let node_b = setup_node_with_store(&chain_source, random_config(), store_b.clone());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	store_a.fail_writes(true);
	store_b.fail_writes(true);
	let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.open_channel(node_b.node_id(), address_b, 1_000_000, None, None, None).unwrap();

	// While node A cannot record what the funding transaction is, the transaction stays with
	// node A: the channel becomes pending for neither node.
	let withheld = tokio::time::timeout(Duration::from_secs(3), node_a.next_event_async()).await;
	assert!(
		withheld.is_err(),
		"node_a released a funding transaction before recording its facts: {:?}",
		withheld
	);
	assert!(KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap().is_empty());

	// Once the facts can be recorded, the replayed event records them and hands the funding over.
	store_a.fail_writes(false);
	let funding_txo = expect_channel_pending_event!(node_a, node_b.node_id());
	assert_eq!(KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap().len(), 1);

	// Node B's reports of the funding output fail throughout and are only logged: the channel
	// becomes pending and ready for it all the same.
	expect_channel_pending_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, funding_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert!(KVStore::list(&store_b, "channel_tx_facts", "").await.unwrap().is_empty());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

// Broadcast-time self_role facts classify a monitor claim immediately on first sync, before
// SpendableOutputs matures at ANTI_REORG_DELAY, and the classification persists through graduation.
#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_claim_is_classified_at_broadcast() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(2_125_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let funding_txo = open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let channel_id = node_b.list_channels()[0].channel_id;

	// Node B holds the payment node A makes it, so the HTLC is still outstanding when node A
	// force-closes. Supplying the preimage then has node B's monitor claim the HTLC output of
	// node A's commitment transaction straight to node B's wallet.
	let preimage = PaymentPreimage([7u8; 32]);
	let payment_hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
	let amount_msat = 50_000_000;
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("held".to_string()).unwrap());
	let invoice = node_b
		.bolt11_payment()
		.receive_for_hash(amount_msat, &description.into(), 9217, payment_hash)
		.unwrap();
	node_a.bolt11_payment().send(&invoice, None).unwrap();
	let (payment_id, claimable_amount_msat) =
		expect_payment_claimable_event!(node_b, payment_hash, amount_msat);

	// A connected node A reconnects once after a force close, which makes node B broadcast its own
	// commitment, and either could confirm.
	node_a.disconnect(node_b.node_id()).unwrap();
	node_a.force_close_channel(&user_channel_id_a, node_b.node_id(), None).unwrap();
	expect_event!(node_a, ChannelClosed);

	let onchain_payments = |node: &TestNode| -> Vec<PaymentDetails> {
		node.list_all_payments()
			.into_iter()
			.filter(|payment| matches!(payment.kind, PaymentKind::Onchain { .. }))
			.collect()
	};
	let payment_of = |node: &TestNode, txid: Txid| -> PaymentDetails {
		onchain_payments(node)
			.into_iter()
			.find(
				|payment| matches!(payment.kind, PaymentKind::Onchain { txid: t, .. } if t == txid),
			)
			.unwrap()
	};

	// The claim is node B's first channel transaction on record: nothing of node A's commitment
	// transaction pays node B's wallet. Broadcast-time self_role facts classify it as a Claim
	// immediately, before SpendableOutputs matures at ANTI_REORG_DELAY.
	let before: Vec<PaymentId> = onchain_payments(&node_b).iter().map(|p| p.id).collect();
	wait_for_outpoint_spend(&electrsd.client, funding_txo).await;
	let inputs_of = |txid: &Txid| electrsd.client.transaction_get(txid).unwrap().input;
	let mempool = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	let commitment_txid = *mempool
		.0
		.iter()
		.find(|txid| inputs_of(txid).iter().any(|input| input.previous_output == funding_txo))
		.unwrap();
	assert_eq!(node_b.list_channels().len(), 1, "the commitment must be node A's");
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_event!(node_b, ChannelClosed);

	node_b.bolt11_payment().claim_for_id(payment_id, preimage).unwrap();
	expect_payment_received_event!(node_b, claimable_amount_msat);

	let expected_type =
		TransactionType::Claim { counterparty_node_id: node_a.node_id(), channel_id };
	let mut claim_txid = None;
	for _ in 0..5 {
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		let new: Vec<PaymentDetails> =
			onchain_payments(&node_b).into_iter().filter(|p| !before.contains(&p.id)).collect();
		if let Some(claim) = new.first() {
			assert_eq!(new.len(), 1, "node_b recorded more than its claim: {:?}", new);
			assert_eq!(claim.direction, PaymentDirection::Inbound);
			match &claim.kind {
				PaymentKind::Onchain { txid, tx_type: Some(tx_type), .. } => {
					assert_eq!(tx_type, &expected_type);
					claim_txid = Some(*txid);
				},
				kind => {
					panic!("node_b's claim was not classified at broadcast: {:?}", kind)
				},
			}
			break;
		}
	}
	let claim_txid = claim_txid.expect("node_b never recorded its claim");
	assert!(
		inputs_of(&claim_txid).iter().any(|input| input.previous_output.txid == commitment_txid),
		"the claim must spend node A's commitment"
	);

	for _ in 0..6 {
		if payment_of(&node_b, claim_txid).status == PaymentStatus::Succeeded {
			break;
		}
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
	}
	assert_eq!(payment_of(&node_b, claim_txid).status, PaymentStatus::Succeeded);
	assert!(matches!(
		payment_of(&node_b, claim_txid).kind,
		PaymentKind::Onchain { tx_type: Some(ref tx_type), .. } if tx_type == &expected_type
	));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn channel_open_fails_when_funds_insufficient() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 100_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	println!("\nA -- open_channel -> B");
	assert_eq!(
		Err(NodeError::InsufficientFunds),
		node_a.open_channel(
			node_b.node_id(),
			node_b.listening_addresses().unwrap().first().unwrap().clone(),
			120000,
			None,
			None,
			None,
		)
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn multi_hop_sending() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	// Setup and fund 5 nodes
	let mut nodes = Vec::new();
	for _ in 0..5 {
		let config = random_config();
		let mut sync_config = EsploraSyncConfig::default();
		sync_config.background_sync_config = None;
		setup_builder!(builder, config.node_config);
		builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
		let node = builder.build(config.node_entropy.into()).unwrap();
		node.start().unwrap();
		nodes.push(node);
	}

	let addresses = nodes.iter().map(|n| n.onchain_payment().new_address().unwrap()).collect();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses,
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	for n in &nodes {
		n.sync_wallets().unwrap();
		assert_eq!(n.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
		assert_eq!(n.next_event(), None);
	}

	// Setup channel topology:
	//                    (1M:0)- N2 -(1M:0)
	//                   /                  \
	//  N0 -(100k:0)-> N1                    N4
	//                   \                  /
	//                    (1M:0)- N3 -(1M:0)

	open_channel(&nodes[0], &nodes[1], 100_000, true, &electrsd).await;
	open_channel(&nodes[1], &nodes[2], 1_000_000, true, &electrsd).await;
	// The wallet learns of a funding transaction's change only from a sync, and the second
	// channel is funded from the change of the first.
	nodes[1].sync_wallets().unwrap();
	open_channel(&nodes[1], &nodes[3], 1_000_000, true, &electrsd).await;
	open_channel(&nodes[2], &nodes[4], 1_000_000, true, &electrsd).await;
	open_channel(&nodes[3], &nodes[4], 1_000_000, true, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	for n in &nodes {
		n.sync_wallets().unwrap();
	}

	expect_event!(nodes[0], ChannelReady);
	expect_event!(nodes[1], ChannelReady);
	expect_event!(nodes[1], ChannelReady);
	expect_event!(nodes[1], ChannelReady);
	expect_event!(nodes[2], ChannelReady);
	expect_event!(nodes[2], ChannelReady);
	expect_event!(nodes[3], ChannelReady);
	expect_event!(nodes[3], ChannelReady);
	expect_event!(nodes[4], ChannelReady);
	expect_event!(nodes[4], ChannelReady);

	// Sleep a bit for gossip to propagate.
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;

	let route_params = RouteParametersConfig {
		max_total_routing_fee_msat: Some(75_000),
		max_total_cltv_expiry_delta: 1000,
		max_path_count: 10,
		max_channel_saturation_power_of_half: 2,
	};

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let invoice = nodes[4]
		.bolt11_payment()
		.receive(2_500_000, &invoice_description.clone().into(), 9217)
		.unwrap();
	let outbound_payment_id = nodes[0].bolt11_payment().send(&invoice, Some(route_params)).unwrap();

	expect_event!(nodes[1], PaymentForwarded);

	// We expect that the payment goes through N2 or N3, so we check both for the PaymentForwarded event.
	let node_2_fwd_event = matches!(nodes[2].next_event(), Some(Event::PaymentForwarded { .. }));
	let node_3_fwd_event = matches!(nodes[3].next_event(), Some(Event::PaymentForwarded { .. }));
	assert!(node_2_fwd_event || node_3_fwd_event);

	expect_payment_received_event!(&nodes[4], 2_500_000);
	let fee_paid_msat = Some(2000);
	expect_payment_successful_event!(nodes[0], outbound_payment_id, Some(fee_paid_msat));

	// N1 forwarded the payment, so it records the forward against both of its channels: the one it
	// received on and the one it sent on. N0 only sent, so it records nothing.
	let forwarding = nodes[1].forwarding_analytics();
	assert_eq!(forwarding.tracking_mode(), ForwardedPaymentTrackingMode::Stats);

	let inbound_channel_id = nodes[1]
		.list_channels()
		.iter()
		.find(|c| c.counterparty.node_id == nodes[0].node_id())
		.unwrap()
		.channel_id;
	let inbound_stats = forwarding.channel_stats(&inbound_channel_id).unwrap().unwrap();
	assert_eq!(inbound_stats.inbound_payments_forwarded, 1);
	assert_eq!(inbound_stats.outbound_payments_forwarded, 0);
	assert_eq!(inbound_stats.counterparty_node_id, Some(nodes[0].node_id()));
	// Fees are attributed to the incoming channel, so all of N1's fee lands here.
	let fee_earned_msat = inbound_stats.total_fee_earned_msat.unwrap();
	assert!(fee_earned_msat > 0);
	assert_eq!(inbound_stats.total_outbound_amount_msat, 0);

	// Exactly one of N1's two outgoing channels carried the forward, since the payment took either
	// the N2 or the N3 route.
	let outbound_stats = forwarding
		.list_channel_stats(None)
		.unwrap()
		.stats
		.into_iter()
		.filter(|s| s.outbound_payments_forwarded > 0)
		.collect::<Vec<_>>();
	assert_eq!(outbound_stats.len(), 1);
	assert_eq!(outbound_stats[0].outbound_payments_forwarded, 1);
	assert_eq!(outbound_stats[0].inbound_payments_forwarded, 0);
	assert_ne!(outbound_stats[0].channel_id, inbound_channel_id);

	// N1 sends on more than the recipient gets, because the next hop takes a fee of its own too.
	// What N1 received is what it sent on plus the fee it kept.
	assert!(outbound_stats[0].total_outbound_amount_msat > 2_500_000);
	assert_eq!(
		inbound_stats.total_inbound_amount_msat,
		outbound_stats[0].total_outbound_amount_msat + fee_earned_msat
	);

	// `Stats` is the default mode, so no per-payment detail is kept.
	assert!(forwarding.list_payments(None).unwrap().payments.is_empty());

	assert!(nodes[0].forwarding_analytics().list_channel_stats(None).unwrap().stats.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn routing_fee_estimate_matches_the_fee_a_send_pays() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());
	let node_c = setup_node(&chain_source, random_config());

	let addresses =
		[&node_a, &node_b].iter().map(|n| n.onchain_payment().new_address().unwrap()).collect();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses,
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 1_000_000, true, &electrsd).await;
	open_channel(&node_b, &node_c, 1_000_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	for node in [&node_a, &node_b, &node_c] {
		node.sync_wallets().unwrap();
	}
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_events!(node_b, node_a.node_id(), node_c.node_id());
	expect_channel_ready_event!(node_c, node_b.node_id());

	// A can route to C only once gossip brought it B's policy for the B-C channel.
	let c_id = NodeId::from_pubkey(&node_c.node_id());
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		let graph = node_a.network_graph();
		while !graph.list_channels().iter().any(|scid| {
			graph.channel(*scid).is_some_and(|channel| {
				(channel.node_one == c_id || channel.node_two == c_id)
					&& channel.one_to_two.is_some()
					&& channel.two_to_one.is_some()
			})
		}) {
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("A never learned of the B-C channel");

	let description: Bolt11InvoiceDescription =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("fee")).unwrap());
	let amount_msat = 10_000_000;
	let fixed =
		node_c.bolt11_payment().receive(amount_msat, &description.clone().into(), 3600).unwrap();
	let open = node_c.bolt11_payment().receive_variable_amount(&description.into(), 3600).unwrap();
	let payments_before = node_a.list_payments(None).unwrap().payments;

	let fixed_fee = node_a.bolt11_payment().estimate_routing_fee(&fixed, None).unwrap();
	assert!(fixed_fee > 0);
	let open_fee = node_a
		.bolt11_payment()
		.estimate_routing_fee_using_amount(&open, amount_msat, None)
		.unwrap();

	let limit = |max_total_routing_fee_msat| {
		Some(RouteParametersConfig {
			max_total_routing_fee_msat: Some(max_total_routing_fee_msat),
			..Default::default()
		})
	};
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee(&fixed, limit(fixed_fee)),
		Ok(fixed_fee)
	);
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee(&fixed, limit(fixed_fee - 1)),
		Err(NodeError::RouteNotFound)
	);

	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee(&open, None),
		Err(NodeError::InvalidInvoice)
	);
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee_using_amount(&open, 0, None),
		Err(NodeError::InvalidAmount)
	);
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee_using_amount(&fixed, amount_msat - 1, None),
		Err(NodeError::InvalidAmount)
	);

	let mainnet = lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Bitcoin)
		.description("mainnet".to_owned())
		.payment_hash(PaymentHash([1; 32]))
		.payment_secret(lightning_types::payment::PaymentSecret([2; 32]))
		.amount_milli_satoshis(amount_msat)
		.current_timestamp()
		.min_final_cltv_expiry_delta(144)
		.build_signed(|hash| {
			let key = bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
			bitcoin::secp256k1::Secp256k1::new().sign_ecdsa_recoverable(hash, &key)
		})
		.unwrap();
	#[cfg(feature = "uniffi")]
	let mainnet = Arc::new(mainnet.into());
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee(&mainnet, None),
		Err(NodeError::InvalidNetwork)
	);

	assert_eq!(node_a.list_payments(None).unwrap().payments, payments_before);

	let fixed_id = node_a.bolt11_payment().send(&fixed, None).unwrap();
	expect_payment_successful_event!(node_a, fixed_id, Some(Some(fixed_fee)));
	expect_payment_received_event!(node_c, amount_msat);

	let open_id = node_a.bolt11_payment().send_using_amount(&open, amount_msat, None).unwrap();
	expect_payment_successful_event!(node_a, open_id, Some(Some(open_fee)));
	expect_payment_received_event!(node_c, amount_msat);

	node_a.stop().unwrap();
	assert_eq!(
		node_a.bolt11_payment().estimate_routing_fee(&fixed, None),
		Err(NodeError::NotRunning)
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn forwarding_to_unannounced_channels() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	for allow_forwarding in [false, true] {
		let node_a = setup_node(&chain_source, random_config());
		let mut router_config = random_config();
		if !allow_forwarding {
			router_config.node_config.node_alias = None;
		}
		let node_b = setup_node(&chain_source, router_config);
		let node_c = setup_node(&chain_source, random_config());

		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![
				node_a.onchain_payment().new_address().unwrap(),
				node_b.onchain_payment().new_address().unwrap(),
				node_c.onchain_payment().new_address().unwrap(),
			],
			Amount::from_sat(5_000_000),
		)
		.await;
		for node in [&node_a, &node_b, &node_c] {
			node.sync_wallets().unwrap();
		}

		// A -> B -> C uses only unannounced channels. B has no liquidity-provider or async role;
		// its alias and listening addresses determine whether it accepts the forward.
		open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
		open_channel(&node_b, &node_c, 1_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		for node in [&node_a, &node_b, &node_c] {
			node.sync_wallets().unwrap();
		}
		expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_events!(node_b, node_a.node_id(), node_c.node_id());
		expect_channel_ready_event!(node_c, node_b.node_id());

		let amount_msat = 2_500_000;
		let description = Bolt11InvoiceDescription::Direct(
			Description::new("Unannounced channel forwarding".to_string()).unwrap(),
		);
		let invoice =
			node_c.bolt11_payment().receive(amount_msat, &description.into(), 3600).unwrap();
		assert!(!invoice.route_hints().is_empty());
		let payment_id = node_a.bolt11_payment().send(&invoice, None).unwrap();

		if allow_forwarding {
			expect_event!(node_b, PaymentForwarded);
			expect_payment_received_event!(node_c, amount_msat);
			expect_payment_successful_event!(node_a, payment_id, Some(Some(1000)));
		} else {
			expect_event!(node_a, PaymentFailed);
			assert_eq!(node_a.payment(&payment_id).unwrap().unwrap().status, PaymentStatus::Failed);
			assert_eq!(node_b.next_event(), None);
			assert_eq!(node_c.next_event(), None);
		}
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn detailed_forwarded_payment_tracking() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let mut router_config = random_config();
	router_config.node_config.forwarded_payment_tracking_mode =
		ForwardedPaymentTrackingMode::Detailed;
	let node_b = setup_node(&chain_source, router_config);
	let node_c = setup_node(&chain_source, random_config());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let addr_c = node_c.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b, addr_c],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	for node in [&node_a, &node_b, &node_c] {
		node.sync_wallets().unwrap();
	}

	// A -> B -> C, announced so that A can find the route through B.
	open_channel(&node_a, &node_b, 1_000_000, true, &electrsd).await;
	open_channel(&node_b, &node_c, 1_000_000, true, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	for node in [&node_a, &node_b, &node_c] {
		node.sync_wallets().unwrap();
	}

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_events!(node_b, node_a.node_id(), node_c.node_id());
	expect_channel_ready_event!(node_c, node_b.node_id());

	// Sleep a bit for gossip to propagate.
	tokio::time::sleep(Duration::from_secs(1)).await;

	let forwarding = node_b.forwarding_analytics();
	assert_eq!(forwarding.tracking_mode(), ForwardedPaymentTrackingMode::Detailed);

	let amount_msat = 2_500_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("detailed")).unwrap());
	let invoice =
		node_c.bolt11_payment().receive(amount_msat, &invoice_description.into(), 3600).unwrap();
	let payment_id = node_a.bolt11_payment().send(&invoice, None).unwrap();

	expect_event!(node_b, PaymentForwarded);
	expect_payment_received_event!(node_c, amount_msat);
	expect_payment_successful_event!(node_a, payment_id, None);

	// In `Detailed` mode the forward is kept as an individual record until its bucket closes.
	let page = forwarding.list_payments(None).unwrap();
	assert_eq!(page.payments.len(), 1);
	assert!(page.next_page_token.is_none());
	let details = &page.payments[0];

	let inbound_channel_id = node_b
		.list_channels()
		.iter()
		.find(|c| c.counterparty.node_id == node_a.node_id())
		.unwrap()
		.channel_id;
	let outbound_channel_id = node_b
		.list_channels()
		.iter()
		.find(|c| c.counterparty.node_id == node_c.node_id())
		.unwrap()
		.channel_id;
	assert_eq!(details.prev_channel_id, inbound_channel_id);
	assert_eq!(details.next_channel_id, outbound_channel_id);
	assert_eq!(details.prev_node_id, Some(node_a.node_id()));
	assert_eq!(details.next_node_id, Some(node_c.node_id()));
	assert_eq!(details.outbound_amount_forwarded_msat, Some(amount_msat));
	assert!(!details.claim_from_onchain_tx);

	let fee_earned_msat = details.total_fee_earned_msat.unwrap();
	assert_eq!(details.inbound_amount_forwarded_msat, Some(amount_msat + fee_earned_msat));

	// The opaque id round-trips through the single-payment lookup.
	assert_eq!(forwarding.payment(&details.id).unwrap().as_ref(), Some(details));
	assert!(forwarding.payment(&ForwardedPaymentId([0; 32])).unwrap().is_none());

	// Channel statistics are recorded in both modes, so they agree with the detail record.
	let inbound_stats = forwarding.channel_stats(&inbound_channel_id).unwrap().unwrap();
	assert_eq!(inbound_stats.inbound_payments_forwarded, 1);
	assert_eq!(inbound_stats.total_fee_earned_msat, Some(fee_earned_msat));
	let outbound_stats = forwarding.channel_stats(&outbound_channel_id).unwrap().unwrap();
	assert_eq!(outbound_stats.outbound_payments_forwarded, 1);
	assert_eq!(outbound_stats.total_outbound_amount_msat, amount_msat);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn back_to_back_onchain_sends_before_sync() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// Without background sync, so that the wallet does not learn of the first send in between.
	let node = setup_node(&TestChainSource::Esplora(&electrsd), random_config());

	let funding_address = node.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![funding_address],
		Amount::from_sat(500_000),
	)
	.await;
	node.sync_wallets().unwrap();

	let first_address = bitcoind.client.new_address().unwrap();
	let second_address = bitcoind.client.new_address().unwrap();
	let first_txid =
		node.onchain_payment().send_to_address(&first_address, 100_000, None, None).unwrap();
	let second_txid =
		node.onchain_payment().send_to_address(&second_address, 100_000, None, None).unwrap();

	wait_for_tx(&electrsd.client, first_txid).await;
	wait_for_tx(&electrsd.client, second_txid).await;

	let mempool = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert!(
		mempool.0.contains(&first_txid) && mempool.0.contains(&second_txid),
		"both back-to-back transactions must coexist in the mempool"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn back_to_back_channel_opens_before_sync() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// Without background sync, so that the wallet does not learn of the first funding in between.
	let chain_source = TestChainSource::Esplora(&electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());

	let funding_address = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![funding_address],
		Amount::from_sat(500_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	let first_funding_txo = open_channel_no_wait(&node_a, &node_b, 100_000, None, false).await;

	// The wallet's only coin is spent by the first channel's funding transaction, and its change
	// is unknown to the wallet until the next sync.
	let node_b_address = node_b.listening_addresses().unwrap().first().unwrap().clone();
	assert_eq!(
		node_a.open_channel(node_b.node_id(), node_b_address, 100_000, None, None, None),
		Err(NodeError::InsufficientFunds)
	);

	wait_for_tx(&electrsd.client, first_funding_txo.txid).await;
	node_a.sync_wallets().unwrap();
	let second_funding_txo = open_channel_no_wait(&node_a, &node_b, 100_000, None, false).await;
	wait_for_tx(&electrsd.client, second_funding_txo.txid).await;

	let mempool = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	assert!(
		mempool.0.contains(&first_funding_txo.txid) && mempool.0.contains(&second_funding_txo.txid),
		"both funding transactions must coexist in the mempool"
	);
}

/// Logged by a node as it starts, for every wallet output it unlocks as nothing holds it.
const UNLOCKED_UNREFERENCED_OUTPUT: &str = "nothing holds it";

/// Funds `node_a` with two coins and opens a channel from it to `node_b`, returning `node_a`'s id
/// for the channel once it is ready.
async fn open_channel_keeping_a_coin(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, node_b: &TestNode,
) -> UserChannelId {
	let addresses_a = (0..2).map(|_| node_a.onchain_payment().new_address().unwrap()).collect();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses_a,
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	open_channel(node_a, node_b, 500_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	user_channel_id_a
}

/// A splice-out's versions are followed on chain: a bump's confirmation conflicts the version it
/// replaced, a reorg unconfirms it, and its status outlives a later splice of the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_tx_status_follows_a_splice_out_through_a_bump_a_reorg_and_a_later_splice() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let mut config_a = random_config();
	config_a.node_config.emit_splice_tx_status_changed_events = true;
	config_a.store_type = TestStoreType::Sqlite;
	let node_a = setup_node(&chain_source, config_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	// Reads node A's events until `txid`'s status changes to one `matches` accepts, handling the
	// splice's other events on the way.
	async fn status_changed(
		node: &TestNode, txid: Txid, matches: impl Fn(&SpliceTxStatus) -> bool,
	) -> SpliceTxStatus {
		loop {
			let event = tokio::time::timeout(Duration::from_secs(60), node.next_event_async())
				.await
				.expect("SpliceTxStatusChanged within 60s");
			node.event_handled().unwrap();
			match event {
				Event::SpliceTxStatusChanged { txid: changed } if changed == txid => {
					let status = node.splice_tx_status(&txid).expect("a followed splice-out");
					if matches(&status) {
						return status;
					}
				},
				Event::SpliceTxStatusChanged { .. }
				| Event::SpliceNegotiated { .. }
				| Event::ChannelReady { .. } => {},
				event => panic!("unexpected event {event:?}"),
			}
		}
	}
	async fn sync_until(
		node: &TestNode, txid: Txid, matches: impl Fn(&SpliceTxStatus) -> bool + Copy,
	) -> SpliceTxStatus {
		node.sync_wallets().unwrap();
		status_changed(node, txid, matches).await
	}
	fn confirmed(status: &SpliceTxStatus) -> Option<(u32, u32)> {
		match status {
			SpliceTxStatus::Confirmed { height, confirmations, .. } => {
				Some((*height, *confirmations))
			},
			_ => None,
		}
	}

	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	let first = loop {
		let event = tokio::time::timeout(Duration::from_secs(60), node_a.next_event_async())
			.await
			.expect("SpliceNegotiated within 60s");
		node_a.event_handled().unwrap();
		match event {
			Event::SpliceNegotiated { new_funding_txo, .. } => break new_funding_txo.txid,
			Event::SpliceTxStatusChanged { .. } => {},
			event => panic!("unexpected event {event:?}"),
		}
	};
	assert_eq!(node_a.splice_tx_status(&first), Some(SpliceTxStatus::Unconfirmed));
	assert_eq!(node_b.splice_tx_status(&first), None);
	wait_for_tx(&electrsd.client, first).await;

	node_a
		.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, None)
		.unwrap();
	let bump = loop {
		let event = tokio::time::timeout(Duration::from_secs(60), node_a.next_event_async())
			.await
			.expect("SpliceNegotiated within 60s");
		node_a.event_handled().unwrap();
		match event {
			Event::SpliceNegotiated { new_funding_txo, .. } => break new_funding_txo.txid,
			Event::SpliceTxStatusChanged { .. } => {},
			event => panic!("unexpected event {event:?}"),
		}
	};
	assert_ne!(bump, first);
	assert_eq!(node_a.splice_tx_status(&bump), Some(SpliceTxStatus::Unconfirmed));
	wait_for_tx(&electrsd.client, bump).await;

	// The bump confirms, which conflicts the version it replaced.
	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32 + 1;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	let status = sync_until(&node_a, bump, |status| confirmed(status).is_some()).await;
	assert_eq!(confirmed(&status), Some((height, 1)));
	assert_eq!(
		node_a.splice_tx_status(&first),
		Some(SpliceTxStatus::Conflicted { by: bump, height })
	);

	// A reorg that drops the bump's block unconfirms both versions, and mining confirms the bump
	// again on the new chain.
	invalidate_blocks(&bitcoind.client, 1);
	let replacement_address = bitcoind.client.new_address().unwrap();
	for _ in 0..2 {
		let _: serde_json::Value = bitcoind
			.client
			.call("generateblock", &[json!(replacement_address.to_string()), json!([])])
			.expect("failed to generate an empty block");
	}
	wait_for_block(&bitcoind.client, &electrsd.client, height as usize + 1).await;
	let status = sync_until(&node_a, bump, |status| *status == SpliceTxStatus::Unconfirmed).await;
	assert_eq!(status, SpliceTxStatus::Unconfirmed);
	assert_eq!(node_a.splice_tx_status(&first), Some(SpliceTxStatus::Unconfirmed));

	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32 + 1;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	let status = sync_until(&node_a, bump, |status| confirmed(status).is_some()).await;
	assert_eq!(confirmed(&status), Some((height, 1)));

	// The watch survives a restart and resumes from where it was.
	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node(&chain_source, config_a);
	assert_eq!(confirmed(&node_a.splice_tx_status(&bump).unwrap()), Some((height, 1)));
	assert_eq!(
		node_a.splice_tx_status(&first),
		Some(SpliceTxStatus::Conflicted { by: bump, height })
	);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	sync_until(&node_a, bump, |status| confirmed(status) == Some((height, 2))).await;

	// Once the bump locks, a later splice takes over the channel's funding, and the bump's status
	// keeps counting confirmations.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 4).await;
	sync_until(&node_a, bump, |status| confirmed(status) == Some((height, 6))).await;
	node_b.sync_wallets().unwrap();
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 100_000, None, None, UserSpliceId(2))
		.unwrap();
	let later = loop {
		let event = tokio::time::timeout(Duration::from_secs(60), node_a.next_event_async())
			.await
			.expect("SpliceNegotiated within 60s");
		node_a.event_handled().unwrap();
		match event {
			Event::SpliceNegotiated { new_funding_txo, .. } => break new_funding_txo.txid,
			Event::ChannelReady { .. } | Event::SpliceTxStatusChanged { .. } => {},
			event => panic!("unexpected event {event:?}"),
		}
	};
	assert_eq!(node_a.splice_tx_status(&later), None);
	wait_for_tx(&electrsd.client, later).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let channel = node_a.list_channels().remove(0);
	assert_eq!(channel.funding_txo.map(|txo| txo.txid), Some(later));
	let tip = bitcoind.client.get_blockchain_info().unwrap().blocks as u32;
	assert_eq!(
		confirmed(&node_a.splice_tx_status(&bump).unwrap()),
		Some((height, tip + 1 - height))
	);
	assert_eq!(
		node_a.splice_tx_status(&first),
		Some(SpliceTxStatus::Conflicted { by: bump, height })
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The inputs of a splice LDK still tracks when the node starts stay locked. Pinned to Esplora so
/// that node A's wallet syncs only on demand: it has not seen the splice transaction, and the
/// locks are all that keeps its inputs from being spent again.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn inputs_of_a_pending_splice_stay_locked_across_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let logs_a = Arc::new(CollectingLogWriter::new());
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	config_a.log_writer = TestLogWriter::Custom(logs_a.clone());
	let node_a = setup_node(&chain_source, config_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	let spendable_before_sats = node_a.list_balances().spendable_onchain_balance_sats;
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;
	let spendable_locked_sats = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(spendable_locked_sats <= spendable_before_sats - 300_000);

	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node(&chain_source, config_a);

	assert_eq!(logs_a.count(UNLOCKED_UNREFERENCED_OUTPUT), 0);
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, spendable_locked_sats);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_wallet_synced_reports_a_deposit_and_each_new_tip() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let mut config = random_config();
	config.node_config.emit_onchain_wallet_synced_events = true;
	let node = setup_node(&chain_source, config);
	premine_blocks(&bitcoind.client, &electrsd.client).await;

	// Background syncs may report a change first, so events are read until one matches, and the
	// one that matches may come from a background or a manual sync.
	async fn synced_until(
		node: &TestNode, matches: impl Fn(&[Txid], u32) -> bool,
	) -> (Vec<Txid>, u32, Vec<OnchainSyncedTx>) {
		loop {
			node.sync_wallets().unwrap();
			let event = tokio::time::timeout(Duration::from_secs(60), node.next_event_async())
				.await
				.expect("OnchainWalletSynced within 60s");
			node.event_handled().unwrap();
			match event {
				Event::OnchainWalletSynced { txids, tip_height, txs } => {
					if matches(&txids, tip_height) {
						return (txids, tip_height, txs);
					}
				},
				event => panic!("unexpected event {event:?}"),
			}
		}
	}

	let address = node.onchain_payment().new_address().unwrap();
	let deposit_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(100_000),
	)
	.await;
	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32;

	let expected_deposit = vec![OnchainSyncedTx {
		txid: deposit_txid,
		direction: PaymentDirection::Inbound,
		tx_type: None,
		payment_id: Some(PaymentId(deposit_txid.to_byte_array())),
	}];

	// A bitcoind chain source can apply the mempool before the wallet's blocks have caught up.
	let (txids, tip_height, txs) =
		synced_until(&node, |txids, _| txids.contains(&deposit_txid)).await;
	assert_eq!(txids, vec![deposit_txid]);
	assert_eq!(txs, expected_deposit);
	assert!(tip_height <= height);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	let (txids, tip_height, txs) =
		synced_until(&node, |txids, tip| txids.contains(&deposit_txid) && tip == height + 1).await;
	assert_eq!(txids, vec![deposit_txid]);
	assert_eq!(txs, expected_deposit);
	assert_eq!(tip_height, height + 1);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	let (txids, tip_height, txs) = synced_until(&node, |_, tip| tip == height + 2).await;
	assert_eq!((txids, tip_height, txs), (vec![], height + 2, vec![]));

	node.stop().unwrap();
}

#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn user_splice_id_is_carried_by_the_splice_and_its_events_across_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let node_a = setup_node(&chain_source, config_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	let splice_id = UserSpliceId(42);
	let contribution = node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, splice_id)
		.unwrap();
	assert_eq!(contribution.user_splice_id, Some(splice_id));
	match contribution.parameters {
		SpliceParameters::In { amount_sats } => assert!(amount_sats >= 300_000),
		ref parameters => panic!("unexpected parameters {parameters:?}"),
	}
	assert!(contribution.estimated_fee_sats > 0);

	async fn next_splice_negotiated(node: &TestNode) -> (bitcoin::OutPoint, Option<UserSpliceId>) {
		let event = tokio::time::timeout(Duration::from_secs(60), node.next_event_async())
			.await
			.expect("SpliceNegotiated within 60s");
		match event {
			Event::SpliceNegotiated { new_funding_txo, user_splice_id, .. } => {
				(new_funding_txo, user_splice_id)
			},
			event => panic!("unexpected event {event:?}"),
		}
	}

	// The event is read but not handled, so the restart delivers it again.
	let (splice_txo, event_splice_id) = next_splice_negotiated(&node_a).await;
	assert_eq!(event_splice_id, Some(splice_id));
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node(&chain_source, config_a);

	assert_eq!(next_splice_negotiated(&node_a).await, (splice_txo, Some(splice_id)));
	node_a.event_handled().unwrap();
	let details = node_a.list_channels().remove(0).splice_details.expect("a pending splice");
	let ids: Vec<_> = details
		.candidates
		.iter()
		.map(|candidate| candidate.contribution.as_ref().and_then(|c| c.user_splice_id))
		.collect();
	assert_eq!(ids, vec![Some(splice_id)]);

	let bump_id = UserSpliceId(43);
	let bump = node_a
		.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, Some(bump_id))
		.unwrap();
	assert_eq!(bump.user_splice_id, Some(bump_id));
	let (bump_txo, event_bump_id) = next_splice_negotiated(&node_a).await;
	node_a.event_handled().unwrap();
	assert_ne!(bump_txo, splice_txo);
	assert_eq!(event_bump_id, Some(bump_id));
	let details = node_a.list_channels().remove(0).splice_details.expect("a pending splice");
	let ids: Vec<_> = details
		.candidates
		.iter()
		.map(|candidate| candidate.contribution.as_ref().and_then(|c| c.user_splice_id))
		.collect();
	assert_eq!(ids, vec![Some(splice_id), Some(bump_id)]);

	// Without an id, a bump continues the bumped splice's.
	let rebump = node_a
		.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, None)
		.unwrap();
	assert_eq!(rebump.user_splice_id, Some(bump_id));
	let (rebump_txo, event_rebump_id) = next_splice_negotiated(&node_a).await;
	node_a.event_handled().unwrap();
	assert_ne!(rebump_txo, bump_txo);
	assert_eq!(event_rebump_id, Some(bump_id));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The inputs of a splice LDK no longer tracks when the node starts are unlocked. The splice is
/// initiated while disconnected, so LDK holds its contribution without negotiating or persisting
/// it, and drops it across the restart.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn inputs_of_a_splice_lost_across_restart_are_unlocked() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let logs_a = Arc::new(CollectingLogWriter::new());
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	config_a.log_writer = TestLogWriter::Custom(logs_a.clone());
	let node_a = setup_node(&chain_source, config_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	let spendable_before_sats = node_a.list_balances().spendable_onchain_balance_sats;
	node_a.disconnect(node_b.node_id()).unwrap();
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let spendable_locked_sats = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(spendable_locked_sats <= spendable_before_sats - 300_000);

	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node(&chain_source, config_a);

	// LDK also reports the contribution it dropped, which returns its inputs as well. The log
	// line tells that they were returned before that report was handled.
	assert!(logs_a.count(UNLOCKED_UNREFERENCED_OUTPUT) > 0);
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, spendable_before_sats);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Overwrites the record of who holds the wallet's locks with bytes that do not decode, in the
/// store of a stopped node.
async fn break_input_owners_record(store: &TestSyncStore) {
	KVStore::read(store, "input_owners", "", "input_owners").await.unwrap();
	KVStore::write(store, "input_owners", "", "input_owners", vec![0xff; 40]).await.unwrap();
}

/// A node whose lock-owner record is damaged splices in and out again from its next start. The
/// coin of a splice the restart dropped has no known owner then, and stays locked throughout.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_node_with_a_broken_owners_record_splices_in_and_out() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let store_a = TestSyncStore::new(config_a.node_config.storage_dir_path.clone().into());
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	node_a.disconnect(node_b.node_id()).unwrap();
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let locked = |node: &TestNode| {
		let unspent = node.onchain_payment().list_unspent().into_iter();
		let mut locked: Vec<_> = unspent.filter(|u| u.is_locked).map(|u| u.outpoint).collect();
		locked.sort();
		locked
	};
	let held = locked(&node_a);
	assert!(!held.is_empty());

	assert_eq!(node_a.input_owners_report(), InputOwnersReport { rebuilt: None, held: vec![] });

	node_a.stop().unwrap();
	drop(node_a);
	break_input_owners_record(&store_a).await;
	let node_a = setup_node_with_store(&chain_source, config_a, store_a);
	assert_eq!(locked(&node_a), held);
	let report = node_a.input_owners_report();
	assert!(matches!(report.rebuilt, Some(LostRecord::Undecodable { len: 40, .. })));
	assert_eq!(report.held, held);
	let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), address_b, true).unwrap();

	let before: Vec<_> =
		node_a.onchain_payment().list_unspent().into_iter().map(|u| u.outpoint).collect();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let mut unspent = node_a.onchain_payment().list_unspent().into_iter().map(|u| u.outpoint);
	let fresh = unspent.find(|outpoint| !before.contains(outpoint)).expect("the fresh deposit");

	async fn lock_splice(
		bitcoind: &BitcoinD, electrsd: &ElectrsD, nodes: [&TestNode; 2], splice_id: UserSpliceId,
	) -> Transaction {
		let splice_txo = loop {
			let event = tokio::time::timeout(Duration::from_secs(60), nodes[0].next_event_async())
				.await
				.expect("SpliceNegotiated within 60s");
			nodes[0].event_handled().unwrap();
			match event {
				Event::SpliceNegotiated { new_funding_txo, user_splice_id, .. }
					if user_splice_id == Some(splice_id) =>
				{
					break new_funding_txo
				},
				Event::SpliceNegotiationFailed { user_splice_id, .. } => {
					assert_eq!(user_splice_id, Some(UserSpliceId(0)))
				},
				Event::ChannelReady { .. } => {},
				event => panic!("unexpected event {event:?}"),
			}
		};
		let splice_tx = wait_for_transaction(bitcoind, electrsd, splice_txo.txid).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		for node in nodes {
			node.sync_wallets().unwrap();
		}
		let funding_txid =
			|| nodes[0].list_channels().first().and_then(|c| c.funding_txo).map(|txo| txo.txid);
		for _ in 0..60 {
			if funding_txid() == Some(splice_txo.txid) {
				break;
			}
			tokio::time::sleep(Duration::from_millis(500)).await;
		}
		assert_eq!(funding_txid(), Some(splice_txo.txid));
		splice_tx
	}

	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 3_000_000, None, None, UserSpliceId(1))
		.unwrap();
	let splice_in = lock_splice(&bitcoind, &electrsd, [&node_a, &node_b], UserSpliceId(1)).await;
	let spent: Vec<_> = splice_in.input.iter().map(|input| input.previous_output).collect();
	assert!(spent.contains(&fresh));
	assert!(held.iter().all(|outpoint| !spent.contains(outpoint)));
	assert_eq!(locked(&node_a), held);

	let address = node_b.onchain_payment().new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(2),
		)
		.unwrap();
	lock_splice(&bitcoind, &electrsd, [&node_a, &node_b], UserSpliceId(2)).await;
	assert_eq!(locked(&node_a), held);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Whether the store of a node lists `outpoint` as held by an owner, and as locked.
async fn owned_and_locked(store: &TestSyncStore, outpoint: bitcoin::OutPoint) -> (bool, bool) {
	let encoded = lightning::util::ser::Writeable::encode(&outpoint);
	let lists = |record: Vec<u8>| record.windows(encoded.len()).any(|window| window == encoded);
	let owners = KVStore::read(store, "input_owners", "", "input_owners").await.unwrap();
	let locks = KVStore::read(store, "bdk_wallet", "", "locked_outpoints").await.unwrap();
	(lists(owners), lists(locks))
}

/// A pending splice whose owner was lost with the record bumps its fee after the rebuild, and
/// nothing owns or locks its coins once the bump is deep.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_pending_splice_bumps_its_fee_after_its_owners_record_broke() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let store_a = TestSyncStore::new(config_a.node_config.storage_dir_path.clone().into());
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	let funding_txo = node_a.list_channels().remove(0).funding_txo;
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	let splice_tx = wait_for_transaction(&bitcoind, &electrsd, splice_txo.txid).await;
	let coins: Vec<_> = splice_tx
		.input
		.iter()
		.map(|input| input.previous_output)
		.filter(|outpoint| Some(*outpoint) != funding_txo)
		.collect();
	assert!(!coins.is_empty());

	node_a.stop().unwrap();
	drop(node_a);
	break_input_owners_record(&store_a).await;
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	for coin in &coins {
		assert_eq!(owned_and_locked(&store_a, *coin).await, (true, true));
	}
	let report = node_a.input_owners_report();
	assert!(report.rebuilt.is_some());
	assert!(report.held.is_empty(), "the pending splice owns its coins");
	let peer_usable = || node_a.list_channels().first().is_some_and(|c| c.is_usable);
	for _ in 0..60 {
		if peer_usable() {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
	node_a
		.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, None)
		.unwrap();
	let bump_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_ne!(bump_txo, splice_txo);
	wait_for_tx(&electrsd.client, bump_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	for coin in &coins {
		assert_eq!(owned_and_locked(&store_a, *coin).await, (true, true));
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());

	let freed = async {
		for coin in &coins {
			while owned_and_locked(&store_a, *coin).await != (false, false) {
				tokio::time::sleep(Duration::from_millis(100)).await;
			}
		}
	};
	tokio::time::timeout(Duration::from_secs(60), freed).await.expect("the coins are freed");
	node_a.stop().unwrap();
	drop(node_a);
	let node_a = setup_node_with_store(&chain_source, config_a, store_a.clone());
	for coin in &coins {
		assert_eq!(owned_and_locked(&store_a, *coin).await, (false, false));
	}
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A node with no owners on record and an outbound channel awaiting confirmation without a record
/// of the inputs its funding spends cannot tell that channel's locks from leftovers, and keeps
/// every lock when it starts, that of a splice LDK dropped across the restart included. Pinned to
/// Esplora so that node A's wallet syncs only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn locks_are_kept_across_restart_while_a_pending_funding_has_no_recorded_inputs() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let logs_a = Arc::new(CollectingLogWriter::new());
	let mut config_a = random_config();
	config_a.log_writer = TestLogWriter::Custom(logs_a.clone());
	let store_a = TestSyncStore::new(config_a.node_config.storage_dir_path.clone().into());
	let node_a = setup_node_with_store(&chain_source, config_a.clone(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let node_c = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	node_a.disconnect(node_b.node_id()).unwrap();
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let funding_txo = open_channel_no_wait(&node_a, &node_c, 200_000, None, false).await;
	wait_for_tx(&electrsd.client, funding_txo.txid).await;

	node_a.stop().unwrap();
	drop(node_a);
	let facts_keys = KVStore::list(&store_a, "channel_tx_facts", "").await.unwrap();
	assert!(!facts_keys.is_empty(), "opening the channel recorded its funding");
	for key in facts_keys {
		KVStore::remove(&store_a, "channel_tx_facts", "", &key, false).await.unwrap();
	}
	// Without its marker, a missing record reads as one that was never written.
	for key in ["input_owners", "input_owners_written"] {
		KVStore::remove(&store_a, "input_owners", "", key, false).await.unwrap();
	}
	let node_a = setup_node_with_store(&chain_source, config_a, store_a);

	assert_eq!(
		logs_a.count(UNLOCKED_UNREFERENCED_OUTPUT),
		0,
		"the start sweep unlocked the disconnected splice's leftover or the pending funding's inputs"
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
	node_c.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn split_underpaid_bolt11_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	let node_c = setup_node(&chain_source, random_config());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let addr_c = node_c.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b, addr_c],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	for node in [&node_a, &node_b, &node_c] {
		node.sync_wallets().unwrap();
		assert_eq!(node.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	}

	// The receiver opens both channels and pushes liquidity to both payers so each payer can send
	// half of the invoice back.
	let channel_amount_sat = 1_000_000;
	let push_amount_msat = Some(500_000_000);
	for payer in [&node_a, &node_b] {
		node_c
			.open_channel(
				payer.node_id(),
				payer.listening_addresses().unwrap().first().unwrap().clone(),
				channel_amount_sat,
				push_amount_msat,
				None,
				None,
			)
			.unwrap();

		let funding_txo_c = expect_channel_pending_event!(node_c, payer.node_id());
		let funding_txo_payer = expect_channel_pending_event!(payer, node_c.node_id());
		assert_eq!(funding_txo_c, funding_txo_payer);
		wait_for_tx(&electrsd.client, funding_txo_c.txid).await;

		node_c.sync_wallets().unwrap();
	}

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	for node in [&node_a, &node_b, &node_c] {
		node.sync_wallets().unwrap();
	}

	expect_channel_ready_events!(node_c, node_a.node_id(), node_b.node_id());
	expect_channel_ready_event!(node_a, node_c.node_id());
	expect_channel_ready_event!(node_b, node_c.node_id());

	let amount_msat = 100_000_000;
	let half_amount_msat = amount_msat / 2;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("split")).unwrap());
	let invoice =
		node_c.bolt11_payment().receive(amount_msat, &invoice_description.into(), 3600).unwrap();

	// Each payer sends only half the invoice amount, while declaring the full invoice amount as
	// the total MPP value. The receiver should claim only once both HTLCs arrive.
	let payment_id_a = node_a
		.bolt11_payment()
		.send_using_amount_underpaying(&invoice, half_amount_msat, None)
		.unwrap();
	let payment_id_b = node_b
		.bolt11_payment()
		.send_using_amount_underpaying(&invoice, half_amount_msat, None)
		.unwrap();

	let receiver_payment_id = expect_payment_received_event!(node_c, amount_msat);
	expect_payment_successful_event!(node_a, payment_id_a, None);
	expect_payment_successful_event!(node_b, payment_id_b, None);

	// The receiver records the full invoice amount; each payer records only its own half.
	let receiver_payments = node_c.list_payments_matching(|p| p.id == receiver_payment_id);
	assert_eq!(receiver_payments.len(), 1);
	assert_eq!(receiver_payments.first().unwrap().amount_msat, Some(amount_msat));

	let node_a_payments = node_a.list_payments_matching(|p| p.id == payment_id_a);
	assert_eq!(node_a_payments.len(), 1);
	assert_eq!(node_a_payments.first().unwrap().amount_msat, Some(half_amount_msat));

	let node_b_payments = node_b.list_payments_matching(|p| p.id == payment_id_b);
	assert_eq!(node_b_payments.len(), 1);
	assert_eq!(node_b_payments.first().unwrap().amount_msat, Some(half_amount_msat));
}

#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn startup_syncs_lightning_wallet_esplora() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	do_test_startup_syncs_lightning_wallet(
		TestChainSource::Esplora(&electrsd),
		&bitcoind,
		&electrsd,
	)
	.await;
}

#[cfg(feature = "chain-esplora")]
async fn do_test_startup_syncs_lightning_wallet(
	chain_source: TestChainSource<'_>, bitcoind: &BitcoinD, electrsd: &ElectrsD,
) {
	let config = random_config();
	setup_builder!(builder, config.node_config);
	// Disable background synchronization so only startup can advance the Lightning tip.
	configure_chain_source(&chain_source, &mut builder, &config);
	let node = builder.build(config.node_entropy.into()).unwrap();
	assert!(node.status().latest_lightning_wallet_sync_timestamp.is_none());
	assert!(node.status().latest_onchain_wallet_sync_timestamp.is_none());

	// Check both the first start and restarting the same node after the chain advances.
	for _ in 0..2 {
		let previous_tip = node.status().current_best_block;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		let chain_info = bitcoind.client.get_blockchain_info().unwrap();
		let expected_hash =
			bitcoind.client.get_block_hash(chain_info.blocks as u64).unwrap().block_hash().unwrap();
		assert_ne!(previous_tip.block_hash, expected_hash);

		node.start().unwrap();
		let status = node.status();
		assert_eq!(
			status.current_best_block.block_hash, expected_hash,
			"startup must synchronize the Lightning wallet before returning",
		);
		assert_eq!(status.current_best_block.height as i64, chain_info.blocks);
		assert!(status.latest_lightning_wallet_sync_timestamp.is_some());
		assert!(status.latest_fee_rate_cache_update_timestamp.is_some());
		assert!(
			status.latest_onchain_wallet_sync_timestamp.is_none(),
			"startup must leave the BDK wallet for background or manual synchronization",
		);
		node.stop().unwrap();
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn start_stop_reinit() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config = random_config();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let test_sync_store = TestSyncStore::new(config.node_config.storage_dir_path.clone().into());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));

	let node =
		builder.build_with_store(config.node_entropy.into(), test_sync_store.clone()).unwrap();
	node.start().unwrap();

	let expected_node_id = node.node_id();
	assert_eq!(node.start(), Err(NodeError::AlreadyRunning));

	let funding_address = node.onchain_payment().new_address().unwrap();

	assert_eq!(node.list_balances().total_onchain_balance_sats, 0);

	let expected_amount = Amount::from_sat(100000);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![funding_address],
		expected_amount,
	)
	.await;

	node.sync_wallets().unwrap();
	assert_eq!(node.list_balances().spendable_onchain_balance_sats, expected_amount.to_sat());

	let log_file = format!("{}/ldk_node.log", config.node_config.clone().storage_dir_path);
	assert!(std::path::Path::new(&log_file).exists());

	node.stop().unwrap();
	assert_eq!(node.stop(), Err(NodeError::NotRunning));

	node.start().unwrap();
	assert_eq!(node.start(), Err(NodeError::AlreadyRunning));

	node.stop().unwrap();
	assert_eq!(node.stop(), Err(NodeError::NotRunning));
	drop(node);

	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));

	let reinitialized_node =
		builder.build_with_store(config.node_entropy.into(), test_sync_store).unwrap();
	reinitialized_node.start().unwrap();
	assert_eq!(reinitialized_node.node_id(), expected_node_id);

	assert_eq!(
		reinitialized_node.list_balances().spendable_onchain_balance_sats,
		expected_amount.to_sat()
	);

	reinitialized_node.sync_wallets().unwrap();
	assert_eq!(
		reinitialized_node.list_balances().spendable_onchain_balance_sats,
		expected_amount.to_sat()
	);

	reinitialized_node.stop().unwrap();
}

// The scores-sync task runs alongside LDK's background processor, which claims the runtime's
// single background-processor slot; startup must not panic with both configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn start_stop_with_pathfinding_scores_sync() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config = random_config();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	setup_builder!(builder, config.node_config);
	builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	builder.set_pathfinding_scores_source(esplora_url);

	let node = builder.build(config.node_entropy.into()).unwrap();
	node.start().unwrap();
	node.stop().unwrap();
}

// A `start` that fails part-way through has to wind down whatever it already spawned. Here we take
// one of the node's listening addresses before starting, so binding it fails only after the
// wallet-sync, RGS and pathfinding-scores tasks have been spawned.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn failed_start_winds_down_background_tasks() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config = random_config();

	let listening_address =
		config.node_config.listening_addresses.as_ref().unwrap().first().unwrap().to_string();
	let squatter = std::net::TcpListener::bind(&listening_address).unwrap();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let log_writer = Arc::new(CollectingLogWriter::new());
	setup_builder!(builder, config.node_config);
	// Background syncing stays enabled, so the wallet-sync task is still running when binding
	// fails.
	builder.set_chain_source_esplora(esplora_url.clone(), None);
	builder.set_pathfinding_scores_source(esplora_url);
	// Nothing listens on port 1: the RGS task only needs to be spawned, not to succeed.
	builder.set_gossip_source_rgs("http://127.0.0.1:1".to_string());
	builder.set_custom_logger(log_writer.clone());

	let node = builder.build(config.node_entropy.into()).unwrap();

	assert_eq!(node.start(), Err(NodeError::InvalidSocketAddress));
	assert!(!node.status().is_running);
	assert_eq!(node.stop(), Err(NodeError::NotRunning));

	// The failed startup ran the full shutdown sequence, rather than leaving the tasks it had
	// already spawned running behind a node that never came up.
	assert!(log_writer.contains("Stopped all background tasks"));
	assert!(log_writer.contains("Disconnected all network peers."));
	// The wallet-sync task only exits on the shutdown signal, so this shows a task that was
	// still running got stopped.
	assert!(log_writer.contains("Stopping background syncing on-chain wallet."));

	// Having wound everything down, the node comes up cleanly once the address is free again.
	drop(squatter);
	node.start().unwrap();
	node.stop().unwrap();
}

// A background RGS sync only logs a failure; `sync_rgs` hands its outcome to the caller, joining
// one in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn sync_rgs_reports_its_outcome() {
	let (_bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	// No nodes or announcements, and one incremental update to an unknown channel, which is
	// skipped: an RGS client records a snapshot's timestamp only once it has an update.
	let seen = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
		as u32;
	let mut snapshot = b"LDK\x01".to_vec();
	snapshot.extend_from_slice(
		bitcoin::constants::ChainHash::using_genesis_block(bitcoin::Network::Regtest).as_bytes(),
	);
	snapshot.extend_from_slice(&seen.to_be_bytes());
	snapshot.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
	// The defaults for full updates, then SCID delta 1 and the incremental flag.
	snapshot.extend_from_slice(&[0; 26]);
	snapshot.extend_from_slice(&[1, 0b1000_0000]);
	// Answers every request with the snapshot after a second, so a sync started meanwhile waits.
	let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let server_url = format!("http://{}", server.local_addr().unwrap());
	let requests = Arc::new(AtomicUsize::new(0));
	let counted = Arc::clone(&requests);
	std::thread::spawn(move || {
		for stream in server.incoming() {
			let mut stream = stream.unwrap();
			let mut request = [0u8; 1024];
			let _ = std::io::Read::read(&mut stream, &mut request);
			counted.fetch_add(1, Ordering::SeqCst);
			std::thread::sleep(Duration::from_secs(1));
			let head = format!(
				"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
				snapshot.len()
			);
			let _ = std::io::Write::write_all(&mut stream, head.as_bytes());
			let _ = std::io::Write::write_all(&mut stream, &snapshot);
		}
	});

	let start = |rgs_url: String| {
		let config = random_config();
		setup_builder!(builder, config.node_config);
		builder.set_chain_source_esplora(esplora_url.clone(), None);
		builder.set_gossip_source_rgs(rgs_url);
		let node = builder.build(config.node_entropy.into()).unwrap();
		assert_eq!(node.sync_rgs(), Err(NodeError::NotRunning));
		node.start().unwrap();
		node
	};

	// Nothing listens on port 1.
	let unreachable = start("http://127.0.0.1:1".to_string());
	assert_eq!(unreachable.sync_rgs(), Err(NodeError::GossipUpdateTimeout));
	assert_eq!(unreachable.status().latest_rgs_snapshot_timestamp, None);
	unreachable.stop().unwrap();

	let served = start(server_url);
	// The background sync is waiting on the server; the manual one takes its outcome.
	std::thread::sleep(Duration::from_millis(300));
	served.sync_rgs().unwrap();
	assert_eq!(served.status().latest_rgs_snapshot_timestamp, Some(seen as u64));
	assert_eq!(requests.load(Ordering::SeqCst), 1);
	served.stop().unwrap();
}

#[cfg(feature = "chain-esplora")]
fn raw_esplora_config(response_limits: EsploraResponseLimits) -> TestConfig {
	let mut config = random_config();
	config.esplora_tx_source = EsploraTxSource::Raw;
	config.esplora_response_limits = response_limits;
	config
}

#[cfg(feature = "chain-esplora")]
fn bounded_esplora_limits() -> EsploraResponseLimits {
	EsploraResponseLimits {
		max_redirects: Some(0),
		max_raw_response_size: Some(4 * 1024 * 1024),
		max_response_size: None,
		max_error_message_len: Some(512),
		max_history_prevout_bytes: Some(4 * 1024 * 1024),
		max_history_page_prevout_bytes: Some(16 * 1024 * 1024),
	}
}

#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn raw_esplora_sync_under_limits_sees_receives_sends_and_a_channel() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let node_a = setup_node(&chain_source, raw_esplora_config(bounded_esplora_limits()));
	let node_b = setup_node(&chain_source, random_config());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 1_100_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b.clone()],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	let received = node_a.list_payments_matching(|p| p.direction == PaymentDirection::Inbound);
	assert_eq!(received.len(), 1);
	assert!(received[0].fee_paid_msat > Some(0));

	let txid = node_a.onchain_payment().send_to_address(&addr_b, 100_000, None, None).unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat + 100_000);
	let sent = node_a.list_payments_matching(|p| {
		p.direction == PaymentDirection::Outbound
			&& matches!(p.kind, PaymentKind::Onchain { txid: t, .. } if t == txid)
	});
	assert_eq!(sent.len(), 1);
	let fee_sat = sent[0].fee_paid_msat.unwrap() / 1000;
	assert!(fee_sat > 0);
	assert_eq!(
		node_a.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat - 100_000 - fee_sat
	);

	let before_open_sat = node_a.list_balances().total_onchain_balance_sats;
	let funding_txo = open_channel(&node_a, &node_b, 200_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let funding = node_a.list_payments_matching(
		|p| matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == funding_txo.txid),
	);
	assert_eq!(funding.len(), 1);
	let funding_fee_sat = funding[0].fee_paid_msat.unwrap() / 1000;
	assert!(funding_fee_sat > 0);
	assert_eq!(
		node_a.list_balances().total_onchain_balance_sats,
		before_open_sat - 200_000 - funding_fee_sat
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn raw_esplora_sync_goes_on_past_a_page_prevout_budget() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let limits = EsploraResponseLimits {
		max_history_page_prevout_bytes: Some(1),
		..bounded_esplora_limits()
	};
	let node = setup_node(&chain_source, raw_esplora_config(limits));

	let address = node.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(250_000),
	)
	.await;
	node.sync_wallets().unwrap();
	assert_eq!(node.list_balances().spendable_onchain_balance_sats, 250_000);
	// Without the payer's prevouts the wallet cannot tell the fee, which LDK Node records as 0.
	let received = node.list_payments_matching(|p| p.direction == PaymentDirection::Inbound);
	assert_eq!(received.len(), 1);
	assert_eq!(received[0].fee_paid_msat, Some(0));

	node.stop().unwrap();
}

#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn raw_esplora_sync_fails_on_a_transaction_over_the_prevout_limit() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let limits =
		EsploraResponseLimits { max_history_prevout_bytes: Some(1), ..bounded_esplora_limits() };
	let node = setup_node(&chain_source, raw_esplora_config(limits));

	let address = node.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(250_000),
	)
	.await;
	assert_eq!(node.sync_wallets(), Err(NodeError::WalletOperationFailed));
	assert_eq!(node.list_balances().spendable_onchain_balance_sats, 0);

	node.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_send_receive() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	// This is a Bitcoin Testnet address. Sending funds to this address from the Regtest network will fail
	let static_address = "tb1q0d40e5rta4fty63z64gztf8c3v20cvet6v2jdh";
	let unchecked_address = Address::<NetworkUnchecked>::from_str(static_address).unwrap();
	let addr_c = unchecked_address.assume_checked();

	let premine_amount_sat = 1_100_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a.clone(), addr_b.clone()],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	let node_a_payments = node_a.list_all_payments();
	let node_b_payments = node_b.list_all_payments();
	for payments in [&node_a_payments, &node_b_payments] {
		assert_eq!(payments.len(), 1)
	}
	for p in [node_a_payments.first().unwrap(), node_b_payments.first().unwrap()] {
		assert_eq!(p.amount_msat, Some(premine_amount_sat * 1000));
		assert_eq!(p.direction, PaymentDirection::Inbound);
		// We got only 1-conf here, so we're only pending for now.
		assert_eq!(p.status, PaymentStatus::Pending);
		match p.kind {
			PaymentKind::Onchain { status, .. } => {
				assert!(matches!(status, ConfirmationStatus::Confirmed { .. }));
			},
			_ => panic!("Unexpected payment kind"),
		}
	}

	let channel_amount_sat = 1_000_000;
	let reserve_amount_sat = 25_000;
	open_channel(&node_b, &node_a, channel_amount_sat, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let node_a_payments =
		node_a.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_a_payments.len(), 1);
	let node_b_payments =
		node_b.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_b_payments.len(), 2);

	let onchain_fee_buffer_sat = 1000;
	let expected_node_a_balance = premine_amount_sat - reserve_amount_sat;
	let expected_node_b_balance_lower =
		premine_amount_sat - channel_amount_sat - reserve_amount_sat - onchain_fee_buffer_sat;
	let expected_node_b_balance_upper =
		premine_amount_sat - channel_amount_sat - reserve_amount_sat;
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, expected_node_a_balance);
	assert!(node_b.list_balances().spendable_onchain_balance_sats > expected_node_b_balance_lower);
	assert!(node_b.list_balances().spendable_onchain_balance_sats < expected_node_b_balance_upper);

	assert_eq!(
		Err(NodeError::InsufficientFunds),
		node_a.onchain_payment().send_to_address(&addr_b, expected_node_a_balance + 1, None, None)
	);

	assert_eq!(
		Err(NodeError::InvalidAddress),
		node_a.onchain_payment().send_to_address(&addr_c, expected_node_a_balance + 1, None, None)
	);

	assert_eq!(
		Err(NodeError::InvalidAddress),
		node_a.onchain_payment().send_all_to_address(&addr_c, true, None, None)
	);

	let amount_to_send_sats = 54321;
	let txid =
		node_b.onchain_payment().send_to_address(&addr_a, amount_to_send_sats, None, None).unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let payment_id = PaymentId(txid.to_byte_array());
	let payment_a = node_a.payment(&payment_id).unwrap().unwrap();
	assert_eq!(payment_a.status, PaymentStatus::Pending);
	match payment_a.kind {
		PaymentKind::Onchain { status, tx_type, .. } => {
			assert!(matches!(status, ConfirmationStatus::Unconfirmed));
			assert_eq!(tx_type, None);
		},
		_ => panic!("Unexpected payment kind"),
	}
	assert!(payment_a.fee_paid_msat > Some(0));
	let payment_b = node_b.payment(&payment_id).unwrap().unwrap();
	assert_eq!(payment_b.status, PaymentStatus::Pending);
	match payment_b.kind {
		PaymentKind::Onchain { status, tx_type, .. } => {
			assert!(matches!(status, ConfirmationStatus::Unconfirmed));
			assert_eq!(tx_type, None);
		},
		_ => panic!("Unexpected payment kind"),
	}
	assert!(payment_b.fee_paid_msat > Some(0));
	assert_eq!(payment_a.amount_msat, Some(amount_to_send_sats * 1000));
	assert_eq!(payment_a.amount_msat, payment_b.amount_msat);
	assert_eq!(payment_a.fee_paid_msat, payment_b.fee_paid_msat);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let expected_node_a_balance = expected_node_a_balance + amount_to_send_sats;
	let expected_node_b_balance_lower = expected_node_b_balance_lower - amount_to_send_sats;
	let expected_node_b_balance_upper = expected_node_b_balance_upper - amount_to_send_sats;
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, expected_node_a_balance);
	assert!(node_b.list_balances().spendable_onchain_balance_sats > expected_node_b_balance_lower);
	assert!(node_b.list_balances().spendable_onchain_balance_sats < expected_node_b_balance_upper);

	let node_a_payments =
		node_a.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_a_payments.len(), 2);
	let node_b_payments =
		node_b.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_b_payments.len(), 3);

	let payment_a = node_a.payment(&payment_id).unwrap().unwrap();
	match payment_a.kind {
		PaymentKind::Onchain { txid: _txid, status, tx_type } => {
			assert_eq!(_txid, txid);
			assert!(matches!(status, ConfirmationStatus::Confirmed { .. }));
			assert_eq!(tx_type, None);
		},
		_ => panic!("Unexpected payment kind"),
	}

	let payment_b = node_b.payment(&payment_id).unwrap().unwrap();
	match payment_b.kind {
		PaymentKind::Onchain { txid: _txid, status, tx_type } => {
			assert_eq!(_txid, txid);
			assert!(matches!(status, ConfirmationStatus::Confirmed { .. }));
			assert_eq!(tx_type, None);
		},
		_ => panic!("Unexpected payment kind"),
	}

	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let txid = node_a.onchain_payment().send_all_to_address(&addr_b, true, None, None).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wait_for_tx(&electrsd.client, txid).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let expected_node_b_balance_lower = expected_node_b_balance_lower + expected_node_a_balance;
	let expected_node_b_balance_upper = expected_node_b_balance_upper + expected_node_a_balance;
	let expected_node_a_balance = 0;
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, expected_node_a_balance);
	assert_eq!(node_a.list_balances().total_onchain_balance_sats, reserve_amount_sat);
	assert!(node_b.list_balances().spendable_onchain_balance_sats > expected_node_b_balance_lower);
	assert!(node_b.list_balances().spendable_onchain_balance_sats < expected_node_b_balance_upper);

	let node_a_payments =
		node_a.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_a_payments.len(), 3);
	let node_b_payments =
		node_b.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_b_payments.len(), 4);

	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let txid = node_a.onchain_payment().send_all_to_address(&addr_b, false, None, None).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wait_for_tx(&electrsd.client, txid).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let expected_node_b_balance_lower = expected_node_b_balance_lower + reserve_amount_sat;
	let expected_node_b_balance_upper = expected_node_b_balance_upper + reserve_amount_sat;
	let expected_node_a_balance = 0;

	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, expected_node_a_balance);
	assert_eq!(node_a.list_balances().total_onchain_balance_sats, expected_node_a_balance);
	assert!(node_b.list_balances().spendable_onchain_balance_sats > expected_node_b_balance_lower);
	assert!(node_b.list_balances().spendable_onchain_balance_sats < expected_node_b_balance_upper);

	let node_a_payments =
		node_a.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_a_payments.len(), 4);
	let node_b_payments =
		node_b.list_payments_matching(|p| matches!(p.kind, PaymentKind::Onchain { .. }));
	assert_eq!(node_b_payments.len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn reorged_onchain_payment_returns_to_unconfirmed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 500_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let amount_to_send_sats = 100_000;
	let txid =
		node_b.onchain_payment().send_to_address(&addr_a, amount_to_send_sats, None, None).unwrap();
	wait_for_tx(&electrsd.client, txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let payment_id = PaymentId(txid.to_byte_array());
	for node in [&node_a, &node_b] {
		let payment = node.payment(&payment_id).unwrap().unwrap();
		assert_eq!(payment.status, PaymentStatus::Pending);
		match payment.kind {
			PaymentKind::Onchain { status, .. } => {
				assert!(matches!(status, ConfirmationStatus::Confirmed { .. }));
			},
			_ => panic!("Unexpected payment kind"),
		}
	}

	let original_height =
		bitcoind.client.get_blockchain_info().expect("failed to get blockchain info").blocks;
	invalidate_blocks(&bitcoind.client, 1);
	let replacement_address = bitcoind.client.new_address().expect("failed to get new address");
	for _ in 0..2 {
		let _res: serde_json::Value = bitcoind
			.client
			.call("generateblock", &[json!(replacement_address.to_string()), json!([])])
			.expect("failed to generate empty block");
	}
	wait_for_block(&bitcoind.client, &electrsd.client, original_height as usize + 1).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	for node in [&node_a, &node_b] {
		let payment = node.payment(&payment_id).unwrap().unwrap();
		assert_eq!(payment.status, PaymentStatus::Pending);
		match payment.kind {
			PaymentKind::Onchain { status, .. } => {
				assert!(matches!(status, ConfirmationStatus::Unconfirmed));
			},
			_ => panic!("Unexpected payment kind"),
		}
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_send_all_retains_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// Setup nodes
	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 1_000_000;
	let reserve_amount_sat = 25_000;
	let onchain_fee_buffer_sat = 1000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a.clone(), addr_b.clone()],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	// Send all over, with 0 reserve as we don't have any channels open.
	let txid = node_a.onchain_payment().send_all_to_address(&addr_b, true, None, None).unwrap();

	wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	// Check node a sent all and node b received it
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, 0);
	assert!(((premine_amount_sat * 2 - onchain_fee_buffer_sat)..=(premine_amount_sat * 2))
		.contains(&node_b.list_balances().spendable_onchain_balance_sats));

	// Refill to make sure we have enough reserve for the channel open.
	let txid = bitcoind
		.client
		.send_to_address(&addr_a, Amount::from_sat(reserve_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, reserve_amount_sat);

	// Open a channel.
	open_channel(&node_b, &node_a, premine_amount_sat, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Check node a sent all and node b received it
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, 0);
	assert!(((premine_amount_sat - reserve_amount_sat - onchain_fee_buffer_sat)
		..=premine_amount_sat)
		.contains(&node_b.list_balances().spendable_onchain_balance_sats));

	// Send all over again, this time ensuring the reserve is accounted for
	let txid = node_b.onchain_payment().send_all_to_address(&addr_a, true, None, None).unwrap();

	wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Check node b sent all and node a received it
	assert_eq!(node_b.list_balances().total_onchain_balance_sats, reserve_amount_sat);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, 0);
	assert!(((premine_amount_sat - reserve_amount_sat - onchain_fee_buffer_sat)
		..=premine_amount_sat)
		.contains(&node_a.list_balances().spendable_onchain_balance_sats));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_wallet_recovery() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();

	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let original_config = random_config();
	let original_node_entropy = original_config.node_entropy;
	let original_node = setup_node(&chain_source, original_config);

	let premine_amount_sat = 100_000;

	let addr_1 = original_node.onchain_payment().new_address().unwrap();

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_1],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	original_node.sync_wallets().unwrap();
	assert_eq!(original_node.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	let addr_2 = original_node.onchain_payment().new_address().unwrap();

	let txid = bitcoind
		.client
		.send_to_address(&addr_2, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	original_node.sync_wallets().unwrap();
	assert_eq!(
		original_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2
	);

	original_node.stop().unwrap();
	drop(original_node);

	// Now we start from scratch, only the seed remains the same.
	let mut recovered_config = random_config();
	recovered_config.node_entropy = original_node_entropy;
	recovered_config.wallet_rescan_from_height = Some(0);
	let recovered_node = setup_node(&chain_source, recovered_config);

	recovered_node.sync_wallets().unwrap();
	assert_eq!(
		recovered_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2
	);

	// Check we sync even when skipping some addresses.
	let _addr_3 = recovered_node.onchain_payment().new_address().unwrap();
	let _addr_4 = recovered_node.onchain_payment().new_address().unwrap();
	let _addr_5 = recovered_node.onchain_payment().new_address().unwrap();
	let addr_6 = recovered_node.onchain_payment().new_address().unwrap();

	let txid = bitcoind
		.client
		.send_to_address(&addr_6, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	recovered_node.sync_wallets().unwrap();
	assert_eq!(
		recovered_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 3
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_wallet_force_full_scan_rediscovers_esplora_funds() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	premine_blocks(&bitcoind.client, &electrsd.client).await;

	let address_source_config = random_config();
	let node_entropy = address_source_config.node_entropy;
	let address_source_node = setup_node(&chain_source, address_source_config);
	// Skip past the address pool every node with this seed reveals (and thus watches) on its
	// first start: the funded addresses must lie beyond it to be genuinely unknown to the stale
	// node's incremental sync.
	for _ in 0..ADDRESS_POOL_SIZE {
		address_source_node.onchain_payment().new_address().unwrap();
	}
	let addr_1 = address_source_node.onchain_payment().new_address().unwrap();
	let addr_2 = address_source_node.onchain_payment().new_address().unwrap();
	address_source_node.stop().unwrap();
	drop(address_source_node);

	let premine_amount_sat = 100_000;
	let mut stale_config = random_config();
	stale_config.node_entropy = node_entropy;
	stale_config.store_type = TestStoreType::Sqlite;
	let stale_node = setup_node(&chain_source, stale_config.clone());
	stale_node.sync_wallets().unwrap();
	assert_eq!(stale_node.list_balances().spendable_onchain_balance_sats, 0);
	stale_node.stop().unwrap();
	drop(stale_node);

	let txid_1 = bitcoind
		.client
		.send_to_address(&addr_1, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid_1).await;
	let txid_2 = bitcoind
		.client
		.send_to_address(&addr_2, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid_2).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	let normal_node = setup_node(&chain_source, stale_config.clone());
	normal_node.sync_wallets().unwrap();
	assert_eq!(
		normal_node.list_balances().spendable_onchain_balance_sats,
		0,
		"normal incremental sync should not rediscover previously-unknown addresses"
	);
	normal_node.stop().unwrap();
	drop(normal_node);

	stale_config.force_wallet_full_scan = true;
	let recovered_node = setup_node(&chain_source, stale_config);
	recovered_node.sync_wallets().unwrap();
	assert_eq!(
		recovered_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2,
		"forced full scan should rediscover funds sent to previously-unknown addresses"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_wallet_full_scan_stop_gap_recovers_far_esplora_funds() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	premine_blocks(&bitcoind.client, &electrsd.client).await;

	do_onchain_wallet_full_scan_stop_gap_recovers_far_funds(
		TestChainSource::Esplora(&electrsd),
		&bitcoind,
		&electrsd,
	)
	.await;
}

async fn do_onchain_wallet_full_scan_stop_gap_recovers_far_funds(
	chain_source: TestChainSource<'_>, bitcoind: &BitcoinD, electrsd: &ElectrsD,
) {
	// Fresh nodes reveal ADDRESS_POOL_SIZE scripts before syncing. BDK applies the stop gap
	// beyond that revealed range, so fund an address past both the pool and the default gap.
	// Leave room for Esplora's final batch of concurrent requests to overshoot the gap.
	let handout_count = ADDRESS_POOL_SIZE + DEFAULT_FULL_SCAN_STOP_GAP + 5;
	// Also cover older BDK clients, which count revealed-but-unused scripts toward the gap.
	let configured_stop_gap = handout_count;

	let address_source_config = random_config();
	let node_entropy = address_source_config.node_entropy;
	let address_source_node = setup_node(&chain_source, address_source_config);
	let mut far_address = None;
	for _ in 0..handout_count {
		far_address = Some(address_source_node.onchain_payment().new_address().unwrap());
	}
	address_source_node.stop().unwrap();
	drop(address_source_node);
	let far_address = far_address.unwrap();

	let premine_amount_sat = 100_000;
	let txid = bitcoind
		.client
		.send_to_address(&far_address, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	let mut default_gap_config = random_config();
	default_gap_config.node_entropy = node_entropy.clone();
	let default_gap_node = setup_node(&chain_source, default_gap_config);
	default_gap_node.sync_wallets().unwrap();
	assert_eq!(
		default_gap_node.list_balances().spendable_onchain_balance_sats,
		0,
		"default full-scan stop gap should not recover funds past its address gap"
	);
	default_gap_node.stop().unwrap();
	drop(default_gap_node);

	let mut configured_gap_config = random_config();
	configured_gap_config.node_entropy = node_entropy;
	configured_gap_config.full_scan_stop_gap = Some(configured_stop_gap);
	let configured_gap_node = setup_node(&chain_source, configured_gap_config);
	configured_gap_node.sync_wallets().unwrap();
	assert_eq!(
		configured_gap_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat,
		"configured full-scan stop gap should recover funds past the default address gap"
	);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_wallet_recovery_includes_rescan_height() {
	let birthday_margin = (ANTI_REORG_DELAY * 2) as usize;
	// End-to-end test for `wallet_rescan_from_height` against a bitcoind chain source. The
	// scenario:
	//
	// 1. Create a node at some "birthday" height and generate two receive addresses.
	// 2. Shut the node down and drop all persisted state except the seed.
	// 3. Advance the chain past the birthday.
	// 4. Send funds to both addresses and confirm both transactions in the same block.
	// 5. Restart a fresh node with just the seed and no rescan height. Its default scan window
	//    includes the funding block, so the node must see the funds.
	// 6. Move the funds outside the default window, restart with the original birthday as
	//    `wallet_rescan_from_height`, and confirm both transactions are found.
	// 7. Restart again with the funding block itself as `wallet_rescan_from_height` and confirm
	//    both transactions are found, proving that the configured height is inclusive.
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// We specifically exercise the bitcoind RPC backend because that's where
	// `rescan_from_height` selects a checkpoint via `get_block_hash_by_height`.
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);

	// Mine the initial 101 blocks so bitcoind's wallet can fund our later sends.
	premine_blocks(&bitcoind.client, &electrsd.client).await;

	// Step 1: bring up an "original" node at the birthday height and generate addresses.
	let original_config = random_config();
	let original_node_entropy = original_config.node_entropy;
	let original_node = setup_node(&chain_source, original_config);

	let premine_amount_sat = 100_000;

	let addr_1 = original_node.onchain_payment().new_address().unwrap();
	let addr_2 = original_node.onchain_payment().new_address().unwrap();
	let birthday_height: u32 = bitcoind
		.client
		.get_blockchain_info()
		.expect("failed to get blockchain info")
		.blocks
		.try_into()
		.unwrap();

	// Step 2: shut the node down and drop its state.
	original_node.stop().unwrap();
	drop(original_node);

	// Step 3: advance the chain past the original wallet birthday.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 10).await;

	// Step 4: queue both transactions before mining so they are confirmed in the same block.
	let txid_1 = bitcoind
		.client
		.send_to_address(&addr_1, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid_1).await;
	let txid_2 = bitcoind
		.client
		.send_to_address(&addr_2, Amount::from_sat(premine_amount_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, txid_2).await;
	let funding_height: u32 =
		(bitcoind.client.get_blockchain_info().expect("failed to get blockchain info").blocks + 1)
			.try_into()
			.unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	// Step 5: a fresh node without a rescan height scans the birthday margin, including
	// the block containing both funding transactions.
	let mut default_config = random_config();
	default_config.node_entropy = original_node_entropy;
	let default_node = setup_node(&chain_source, default_config);
	default_node.sync_wallets().unwrap();
	assert_eq!(
		default_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2,
		"the default scan window should include both recent funding transactions"
	);
	default_node.stop().unwrap();
	drop(default_node);

	// Put the funding block at the default checkpoint, outside the default scan window.
	// Finding these payments must now depend on the explicit, inclusive rescan height.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, birthday_margin).await;

	let mut outside_window_config = random_config();
	outside_window_config.node_entropy = original_node_entropy;
	let outside_window_node = setup_node(&chain_source, outside_window_config);
	outside_window_node.sync_wallets().unwrap();
	assert_eq!(outside_window_node.list_balances().total_onchain_balance_sats, 0);
	outside_window_node.stop().unwrap();
	drop(outside_window_node);

	// Step 6: recover from the original birthday and verify that both funding transactions are found.
	let mut birthday_recovery_config = random_config();
	birthday_recovery_config.node_entropy = original_node_entropy;
	birthday_recovery_config.wallet_rescan_from_height = Some(birthday_height);
	let birthday_recovered_node = setup_node(&chain_source, birthday_recovery_config);
	birthday_recovered_node.sync_wallets().unwrap();
	assert_eq!(
		birthday_recovered_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2,
		"node recovered from the wallet birthday should find both same-block transactions"
	);
	birthday_recovered_node.stop().unwrap();
	drop(birthday_recovered_node);

	// Step 7: recover from the funding block itself. Both transactions must still be found, proving
	// that `wallet_rescan_from_height` is inclusive.
	let mut funding_block_recovery_config = random_config();
	funding_block_recovery_config.node_entropy = original_node_entropy;
	funding_block_recovery_config.wallet_rescan_from_height = Some(funding_height);
	let funding_block_recovered_node = setup_node(&chain_source, funding_block_recovery_config);
	funding_block_recovered_node.sync_wallets().unwrap();
	assert_eq!(
		funding_block_recovered_node.list_balances().spendable_onchain_balance_sats,
		premine_amount_sat * 2,
		"node recovered from the funding block should find both transactions in that block"
	);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn build_reports_birthday_lookup_failure_as_chain_fetch_failure() {
	let mut core_config = corepc_node::Conf::default();
	// Allow fetching the current tip hash, but reject getblockhash for the wallet birthday hash.
	core_config.args.push(
		"-rpcwhitelist=__cookie__:getblockchaininfo,getblockheader,createwallet,loadwallet,stop",
	);
	let bitcoind =
		BitcoinD::with_conf(std::env::var("BITCOIND_EXE").unwrap(), &core_config).unwrap();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);
	for rescan_height in [None, Some(0)] {
		let mut config = random_config();
		config.wallet_rescan_from_height = rescan_height;
		setup_builder!(builder, config.node_config);
		configure_chain_source(&chain_source, &mut builder, &config);
		let logs = Arc::new(CollectingLogWriter::new());
		builder.set_custom_logger(logs.clone());
		let store = NamespaceWriteFailingStore::new("bdk_wallet");
		let result = builder.build_with_store(config.node_entropy.into(), store.clone());
		assert!(logs.contains("Failed to resolve the wallet birthday hash at height 0"));
		assert_eq!(result.map(|_| ()), Err(BuildError::ChainTipFetchFailed));
		assert_eq!(store.write_attempts.load(Ordering::Acquire), 0);
	}
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn build_fails_when_wallet_rescan_height_is_above_tip() {
	let (bitcoind, _electrsd) = setup_bitcoind_and_electrsd();
	let current_tip_height: u32 = bitcoind
		.client
		.get_blockchain_info()
		.expect("failed to get blockchain info")
		.blocks
		.try_into()
		.unwrap();

	let config = random_config();
	let entropy = config.node_entropy;

	setup_builder!(builder, config.node_config);
	let values = bitcoind.params.get_cookie_values().unwrap().unwrap();
	builder.set_chain_source_bitcoind_rpc(
		bitcoind.params.rpc_socket.ip().to_string(),
		bitcoind.params.rpc_socket.port(),
		values.user,
		values.password,
		Some(current_tip_height + 1),
	);

	let store = NamespaceWriteFailingStore::new("bdk_wallet");
	match builder.build_with_store(entropy.into(), store.clone()) {
		Err(err) => {
			assert_eq!(err, BuildError::WalletRescanHeightTooHigh);
			assert_eq!(err.to_string(), "Wallet rescan height is above the current chain tip.");
		},
		Ok(_) => panic!("expected build to fail for future wallet rescan height"),
	}

	// The rejected build must not leave a wallet behind that a later build would load.
	assert_eq!(store.write_attempts.load(Ordering::Acquire), 0);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn build_requires_bitcoind_tip_for_existing_wallets() {
	let mut core_config = corepc_node::Conf::default();
	core_config.args.push("-rest");
	let bitcoind =
		BitcoinD::with_conf(std::env::var("BITCOIND_EXE").unwrap(), &core_config).unwrap();
	let mining_address = bitcoind.client.new_address().unwrap();
	bitcoind.client.generate_to_address(40, &mining_address).unwrap();

	for chain_source in
		[TestChainSource::BitcoindRpcSync(&bitcoind), TestChainSource::BitcoindRestSync(&bitcoind)]
	{
		let config = random_config();
		let store = NamespaceWriteFailingStore::new("bdk_wallet");
		setup_builder!(builder, config.node_config);
		configure_chain_source(&chain_source, &mut builder, &config);

		// Build persists the wallet, but dropping the node before start leaves no ChannelManager.
		let node = builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap();
		assert_eq!(node.status().current_best_block.height, 40);
		drop(node);
		assert_eq!(
			KVStore::read(&store, "", "", "manager").await.unwrap_err().kind(),
			lightning::io::ErrorKind::NotFound
		);
		let chain_state = KVStore::read(&store, "bdk_wallet", "", "local_chain").await.unwrap();
		let writes = store.write_attempts.load(Ordering::Acquire);

		setup_builder!(offline_builder, config.node_config);
		// Port zero cannot have a listening server, so the tip fetch fails immediately.
		if matches!(&chain_source, TestChainSource::BitcoindRestSync(_)) {
			offline_builder.set_chain_source_bitcoind_rest(
				"127.0.0.1".into(),
				0,
				"127.0.0.1".into(),
				0,
				"user".into(),
				"password".into(),
				None,
			);
		} else {
			offline_builder.set_chain_source_bitcoind_rpc(
				"127.0.0.1".into(),
				0,
				"user".into(),
				"password".into(),
				None,
			);
		}
		assert!(matches!(
			offline_builder.build_with_store(config.node_entropy.into(), store.clone()),
			Err(BuildError::ChainTipFetchFailed)
		));
		assert_eq!(store.write_attempts.load(Ordering::Acquire), writes);
		assert_eq!(
			KVStore::read(&store, "bdk_wallet", "", "local_chain").await.unwrap(),
			chain_state
		);

		// Once the backend is reachable, retry with the same store and initialize at the tip.
		let node = builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap();
		assert_eq!(node.status().current_best_block.height, 40);
		node.start().unwrap();
		node.stop().unwrap();
		drop(node);
		assert!(!KVStore::read(&store, "", "", "manager").await.unwrap().is_empty());

		// A saved ChannelManager does not exempt the node from the build-time tip requirement.
		assert!(matches!(
			offline_builder.build_with_store(config.node_entropy.into(), store.clone()),
			Err(BuildError::ChainTipFetchFailed)
		));
		let node = builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap();
		assert_eq!(node.status().current_best_block.height, 40);
	}
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn build_aborts_on_first_startup_bitcoind_tip_fetch_failure() {
	let config = random_config();
	for use_rest in [false, true] {
		for rescan_height in [None, Some(0), Some(100)] {
			setup_builder!(builder, config.node_config);
			// Port zero cannot have a listening server, so the tip fetch fails immediately.
			if use_rest {
				builder.set_chain_source_bitcoind_rest(
					"127.0.0.1".into(),
					0,
					"127.0.0.1".into(),
					0,
					"user".into(),
					"password".into(),
					rescan_height,
				);
			} else {
				builder.set_chain_source_bitcoind_rpc(
					"127.0.0.1".into(),
					0,
					"user".into(),
					"password".into(),
					rescan_height,
				);
			}
			let store = NamespaceWriteFailingStore::new("bdk_wallet");
			assert!(matches!(
				builder.build_with_store(config.node_entropy.into(), store.clone()),
				Err(BuildError::ChainTipFetchFailed)
			));
			assert_eq!(store.write_attempts.load(Ordering::Acquire), 0);
		}
	}
}

#[cfg(all(feature = "chain-esplora", feature = "chain-bitcoind"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_rbf_via_mempool() {
	run_rbf_test(false).await;
}

#[cfg(all(feature = "chain-esplora", feature = "chain-bitcoind"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_rbf_via_direct_block_insertion() {
	run_rbf_test(true).await;
}

// `is_insert_block`:
// - `true`: transaction is mined immediately (no mempool), testing confirmed-Tx handling.
// - `false`: transaction stays in mempool until confirmation, testing unconfirmed-Tx handling.
#[cfg(all(feature = "chain-esplora", feature = "chain-bitcoind"))]
async fn run_rbf_test(is_insert_block: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source_bitcoind = TestChainSource::BitcoindRpcSync(&bitcoind);
	let chain_source_esplora = TestChainSource::Esplora(&electrsd);

	macro_rules! config_node {
		($chain_source:expr) => {{
			let config_a = random_config();
			let node = setup_node(&$chain_source, config_a);
			node
		}};
	}
	let nodes = vec![config_node!(chain_source_bitcoind), config_node!(chain_source_esplora)];

	let (bitcoind, electrs) = (&bitcoind.client, &electrsd.client);
	premine_blocks(bitcoind, electrs).await;

	// Helpers declaration before starting the test
	let all_addrs =
		nodes.iter().map(|node| node.onchain_payment().new_address().unwrap()).collect::<Vec<_>>();
	let amount_sat = 2_100_000;
	let mut txid;
	macro_rules! distribute_funds_all_nodes {
		() => {
			txid = distribute_funds_unconfirmed(
				bitcoind,
				electrs,
				all_addrs.clone(),
				Amount::from_sat(amount_sat),
			)
			.await;
		};
	}
	macro_rules! validate_balances {
		($expected_balance_sat:expr, $is_spendable:expr) => {
			let spend_balance = if $is_spendable { $expected_balance_sat } else { 0 };
			for node in &nodes {
				node.sync_wallets().unwrap();
				let balances = node.list_balances();
				assert_eq!(balances.spendable_onchain_balance_sats, spend_balance);
				assert_eq!(balances.total_onchain_balance_sats, $expected_balance_sat);
			}
		};
	}

	let scripts_buf: HashSet<ScriptBuf> =
		all_addrs.iter().map(|addr| addr.script_pubkey()).collect();
	let mut tx;
	let mut fee_output_index;

	// Modify the output to the nodes
	distribute_funds_all_nodes!();
	validate_balances!(amount_sat, false);
	(tx, fee_output_index) = prepare_rbf(electrs, txid, &scripts_buf);
	tx.output.iter_mut().for_each(|output| {
		if scripts_buf.contains(&output.script_pubkey) {
			let new_addr = bitcoind.new_address().unwrap();
			output.script_pubkey = new_addr.script_pubkey();
		}
	});
	bump_fee_and_broadcast(bitcoind, electrs, tx, fee_output_index, is_insert_block).await;
	validate_balances!(0, is_insert_block);

	// Not modifying the output scripts, but still bumping the fee.
	distribute_funds_all_nodes!();
	validate_balances!(amount_sat, false);
	(tx, fee_output_index) = prepare_rbf(electrs, txid, &scripts_buf);
	bump_fee_and_broadcast(bitcoind, electrs, tx, fee_output_index, is_insert_block).await;
	validate_balances!(amount_sat, is_insert_block);

	let mut final_amount_sat = amount_sat * 2;
	let value_sat = 21_000;

	// Increase the value of the nodes' outputs
	distribute_funds_all_nodes!();
	(tx, fee_output_index) = prepare_rbf(electrs, txid, &scripts_buf);
	tx.output.iter_mut().for_each(|output| {
		if scripts_buf.contains(&output.script_pubkey) {
			output.value = Amount::from_sat(output.value.to_sat() + value_sat);
		}
	});
	bump_fee_and_broadcast(bitcoind, electrs, tx, fee_output_index, is_insert_block).await;
	final_amount_sat += value_sat;
	validate_balances!(final_amount_sat, is_insert_block);

	// Decreases the value of the nodes' outputs
	distribute_funds_all_nodes!();
	final_amount_sat += amount_sat;
	(tx, fee_output_index) = prepare_rbf(electrs, txid, &scripts_buf);
	tx.output.iter_mut().for_each(|output| {
		if scripts_buf.contains(&output.script_pubkey) {
			output.value = Amount::from_sat(output.value.to_sat() - value_sat);
		}
	});
	bump_fee_and_broadcast(bitcoind, electrs, tx, fee_output_index, is_insert_block).await;
	final_amount_sat -= value_sat;
	validate_balances!(final_amount_sat, is_insert_block);

	if !is_insert_block {
		generate_blocks_and_wait(bitcoind, electrs, 1).await;
		validate_balances!(final_amount_sat, true);
	}

	// Check if it is possible to send all funds from the node
	let mut txids = Vec::new();
	let addr = bitcoind.new_address().unwrap();
	nodes.iter().for_each(|node| {
		let txid = node.onchain_payment().send_all_to_address(&addr, true, None, None).unwrap();
		txids.push(txid);
	});
	for txid in txids {
		wait_for_tx(electrs, txid).await;
	}
	generate_blocks_and_wait(bitcoind, electrs, 6).await;
	validate_balances!(0, true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn sign_verify_msg() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config = random_config();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node = setup_node(&chain_source, config);

	// Tests arbitrary message signing and later verification
	let msg = "OK computer".as_bytes();
	let sig = node.sign_message(msg).unwrap();
	let pkey = node.node_id();
	assert!(node.verify_signature(msg, sig.as_str(), &pkey));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn connection_multi_listen() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let node_id_b = node_b.node_id();

	let node_addrs_b = node_b.listening_addresses().unwrap();
	for node_addr_b in &node_addrs_b {
		node_a.connect(node_id_b, node_addr_b.clone(), false).unwrap();
		node_a.disconnect(node_id_b).unwrap();
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn connection_restart_behavior() {
	do_connection_restart_behavior(true).await;
	do_connection_restart_behavior(false).await;
}

async fn do_connection_restart_behavior(persist: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let node_id_a = node_a.node_id();
	let node_id_b = node_b.node_id();

	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_id_b, node_addr_b, persist).unwrap();

	let peer_details_a = node_a.list_peers().first().unwrap().clone();
	assert_eq!(peer_details_a.node_id, node_id_b);
	assert_eq!(peer_details_a.is_persisted, persist);
	assert!(peer_details_a.is_connected);

	// Wait for node B to register the inbound connection.
	common::exponential_backoff_poll(|| {
		node_b.list_peers().iter().any(|p| p.is_connected).then_some(())
	})
	.await;

	let peer_details_b = node_b.list_peers().first().unwrap().clone();
	assert_eq!(peer_details_b.node_id, node_id_a);
	assert_eq!(peer_details_b.is_persisted, false);
	assert!(peer_details_b.is_connected);

	// Restart nodes.
	node_a.stop().unwrap();
	node_b.stop().unwrap();
	node_b.start().unwrap();
	node_a.start().unwrap();

	if persist {
		// Wait for the reconnect to happen.
		common::exponential_backoff_poll(|| {
			let is_connected = |node: &TestNode| node.list_peers().iter().any(|p| p.is_connected);
			(is_connected(&node_a) && is_connected(&node_b)).then_some(())
		})
		.await;

		let peer_details_a = node_a.list_peers().first().unwrap().clone();
		assert_eq!(peer_details_a.node_id, node_id_b);
		assert_eq!(peer_details_a.is_persisted, persist);
		assert!(peer_details_a.is_connected);

		let peer_details_b = node_b.list_peers().first().unwrap().clone();
		assert_eq!(peer_details_b.node_id, node_id_a);
		assert_eq!(peer_details_b.is_persisted, false);
		assert!(peer_details_b.is_connected);
	} else {
		// Sleep a bit so that an unexpected reconnect would have had time to happen.
		tokio::time::sleep(std::time::Duration::from_secs(5)).await;

		assert!(node_a.list_peers().is_empty());
		assert!(node_b.list_peers().is_empty());
	}
}

#[cfg(feature = "storage-sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn connection_restart_with_lightning_connections_disabled() {
	for (listening_addresses, use_builder_setter) in [(None, true), (Some(Vec::new()), false)] {
		do_connection_restart_with_lightning_connections_disabled(
			listening_addresses,
			use_builder_setter,
		)
		.await;
	}
}

#[cfg(feature = "storage-sqlite")]
async fn do_connection_restart_with_lightning_connections_disabled(
	listening_addresses: Option<Vec<SocketAddress>>, use_builder_setter: bool,
) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let node_a = setup_node(&chain_source, config_a.clone());
	let node_b = setup_node(&chain_source, random_config());
	let node_id_a = node_a.node_id();
	let node_id_b = node_b.node_id();
	let node_addrs_a = node_a.listening_addresses().unwrap();
	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();

	// Persist the outbound peer while connections are still enabled.
	assert!(!node_a.config().disable_lightning_connections);
	node_a.connect(node_id_b, node_addr_b.clone(), true).unwrap();
	let peers = node_a.list_peers();
	assert_eq!(peers.len(), 1);
	assert_eq!(peers[0].node_id, node_id_b);
	assert!(peers[0].is_persisted);
	assert!(peers[0].is_connected);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
	drop(node_a);

	// Rebuild from the same storage and entropy with Lightning connections disabled. Node B
	// did not persist its inbound peer, so it cannot initiate a reconnect of its own.
	node_b.start().unwrap();
	assert!(node_b.list_peers().is_empty());
	config_a.node_config.listening_addresses = listening_addresses;
	config_a.node_config.node_alias = None;
	config_a.node_config.disable_lightning_connections = !use_builder_setter;
	setup_builder!(builder, config_a.node_config);
	configure_chain_source(&chain_source, &mut builder, &config_a);
	if use_builder_setter {
		builder.set_disable_lightning_connections(true);
	}
	let node_a = builder.build(config_a.node_entropy.into()).unwrap();
	assert!(node_a.config().disable_lightning_connections);
	node_a.start().unwrap();
	assert_eq!(node_a.node_id(), node_id_a);

	// Chain access remains available while Lightning peer networking is disabled.
	node_a.sync_wallets().unwrap();

	let peers = node_a.list_peers();
	assert_eq!(peers.len(), 1);
	assert_eq!(peers[0].node_id, node_id_b);
	assert_eq!(peers[0].address, node_addr_b);
	assert!(peers[0].is_persisted);
	assert!(!peers[0].is_connected);
	assert!(node_b.list_peers().is_empty());

	assert_eq!(node_a.connect(node_id_b, node_addr_b, true), Err(NodeError::ConnectionFailed));

	// The peer cannot reconnect inbound on any of the node's previous listening addresses.
	for node_addr_a in node_addrs_a {
		assert_eq!(node_b.connect(node_id_a, node_addr_a, false), Err(NodeError::ConnectionFailed));
	}
	assert!(!node_a.list_peers()[0].is_connected);
	assert!(node_b.list_peers().is_empty());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn connection_build_rejects_inbound_when_lightning_connections_disabled() {
	for use_builder_setter in [false, true] {
		let mut config = random_config();
		assert!(!config.node_config.listening_addresses.as_ref().unwrap().is_empty());
		config.node_config.disable_lightning_connections = !use_builder_setter;
		let builder = Builder::from_config(config.node_config);
		#[cfg(not(feature = "uniffi"))]
		let mut builder = builder;
		// Configuration rejection must not depend on reaching a chain source.
		builder.set_chain_source_esplora("http://127.0.0.1:0".to_string(), None);
		if use_builder_setter {
			builder.set_disable_lightning_connections(true);
		}
		assert!(matches!(
			builder.build_with_store(config.node_entropy.into(), InMemoryStore::new()),
			Err(BuildError::InvalidListeningAddresses)
		));
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn disconnect_reports_failure_to_remove_peer() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	// The peer list lives at `("", "", "peers")`, see `PEER_INFO_PERSISTENCE_*`.
	let store_a = NamespaceWriteFailingStore::new_for_key("", "peers");
	let node_a = setup_node_with_store(&chain_source, random_config(), store_a.clone());
	let node_b = setup_node(&chain_source, random_config());

	let node_id_b = node_b.node_id();
	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_id_b, node_addr_b, true).unwrap();

	// Node A would keep reconnecting to a peer it failed to remove, so the caller has to learn
	// about the failure. The current connection is closed regardless.
	store_a.fail_writes(true);
	assert_eq!(Err(NodeError::PersistenceFailed), node_a.disconnect(node_id_b));
	let peer_b = node_a.list_peers().into_iter().find(|p| p.node_id == node_id_b).unwrap();
	assert!(peer_b.is_persisted);
	assert!(!peer_b.is_connected);

	// Once the store recovers, a retry removes the peer.
	store_a.fail_writes(false);
	node_a.disconnect(node_id_b).unwrap();
	assert!(node_a.list_peers().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn concurrent_connections_succeed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let node_a = Arc::new(node_a);
	let node_b = Arc::new(node_b);

	let node_id_b = node_b.node_id();
	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();

	let mut handles = Vec::new();
	for _ in 0..10 {
		let thread_node = Arc::clone(&node_a);
		let thread_addr = node_addr_b.clone();
		let handle = std::thread::spawn(move || {
			thread_node.connect(node_id_b, thread_addr, false).unwrap();
		});
		handles.push(handle);
	}

	for h in handles {
		h.join().unwrap();
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_channel() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	assert_eq!(node_a.list_balances().total_onchain_balance_sats, premine_amount_sat);
	assert_eq!(node_b.list_balances().total_onchain_balance_sats, premine_amount_sat);

	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;

	// Open a channel with Node A contributing the funding
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let opening_transaction_fee_sat = 156;
	let channel = node_a.list_channels().into_iter().next().unwrap();
	let zero_fee_commitments =
		channel.channel_type.as_ref().map_or(false, |c| c.requires_anchor_zero_fee_commitments());
	let closing_transaction_fee_sat = if zero_fee_commitments { 0 } else { 614 };
	let anchor_output_sat = if zero_fee_commitments { 0 } else { 330 };

	assert_eq!(
		node_a.list_balances().total_onchain_balance_sats,
		premine_amount_sat - 4_000_000 - opening_transaction_fee_sat
	);
	assert_eq!(
		node_a.list_balances().total_lightning_balance_sats,
		4_000_000 - closing_transaction_fee_sat - anchor_output_sat
	);
	assert_eq!(node_b.list_balances().total_lightning_balance_sats, 0);

	let address = node_a.onchain_payment().new_address().unwrap();
	let excessive_splice_out_sats = node_a.list_channels()[0].next_splice_out_maximum_sat + 1;
	assert_eq!(
		node_a.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			excessive_splice_out_sats,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed),
	);

	// Test that splicing and payments fail when there are insufficient funds
	let address = node_b.onchain_payment().new_address().unwrap();
	let amount_msat = 400_000_000;

	assert_eq!(
		node_b.splice_in(
			&user_channel_id_b,
			node_b.node_id(),
			5_000_000,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed),
	);
	assert_eq!(
		node_b.splice_out(
			&user_channel_id_b,
			node_b.node_id(),
			&address,
			amount_msat / 1000,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed),
	);
	assert_eq!(
		node_b.spontaneous_payment().send(amount_msat, node_a.node_id(), None),
		Err(NodeError::RouteNotFound)
	);
	expect_event!(node_b, PaymentFailed);

	// Splice-in funds for Node B so that it has outbound liquidity to make a payment
	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 4_000_000, None, None, UserSpliceId(0))
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_b, node_a.node_id());

	wait_for_classified_funding_payment(&node_b, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let expected_splice_in_fee_sat = 251;
	let expected_splice_in_onchain_cost_sat = 253;

	// BDK 3.1.0 avoids the previous per-UTXO fee rounding during coin selection. Keep the
	// remaining 2-sat LDK/BDK fee-accounting drift explicit so a dependency change cannot silently
	// reintroduce the larger surplus. Rather than giving the extra sats to the miner, LDK sends
	// them to the channel balance since there may not be a change output.
	let expected_splice_in_lightning_balance_sat = 4_000_002;

	let payment = funding_payment(&node_b, txo.txid);
	assert_eq!(payment.fee_paid_msat, Some(expected_splice_in_fee_sat * 1_000));

	assert_eq!(
		node_b.list_balances().total_onchain_balance_sats,
		premine_amount_sat - 4_000_000 - expected_splice_in_onchain_cost_sat
	);
	assert_eq!(
		node_b.list_balances().total_lightning_balance_sats,
		expected_splice_in_lightning_balance_sat
	);

	let payment_id =
		node_b.spontaneous_payment().send(amount_msat, node_a.node_id(), None).unwrap();

	expect_payment_successful_event!(node_b, payment_id, None);
	expect_payment_received_event!(node_a, amount_msat);

	// Mine a block to give time for the HTLC to resolve
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	assert_eq!(
		node_a.list_balances().total_lightning_balance_sats,
		4_000_000 - closing_transaction_fee_sat - anchor_output_sat + amount_msat / 1000
	);
	assert_eq!(
		node_b.list_balances().total_lightning_balance_sats,
		expected_splice_in_lightning_balance_sat - amount_msat / 1000
	);

	// Splice-out funds for Node A from the payment sent by Node B
	let address = node_a.onchain_payment().new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			amount_msat / 1000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());

	wait_for_classified_funding_payment(&node_a, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let expected_splice_out_fee_sat = 183;

	let payment = funding_payment(&node_a, txo.txid);
	assert_eq!(payment.fee_paid_msat, Some(expected_splice_out_fee_sat * 1_000));
	// The splice-out graduated to a confirmed interactive-funding payment. Its `direction` is left
	// unasserted on purpose: the destination is our own address, so it is a self-transfer (channel
	// balance -> on-chain wallet) whose inbound/outbound sense is ambiguous.
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain {
			status: ConfirmationStatus::Confirmed { .. },
			tx_type: Some(TransactionType::InteractiveFunding { .. }),
			..
		}
	));

	assert_eq!(
		node_a.list_balances().total_onchain_balance_sats,
		premine_amount_sat - 4_000_000 - opening_transaction_fee_sat + amount_msat / 1000
	);
	assert_eq!(
		node_a.list_balances().total_lightning_balance_sats,
		4_000_000 - closing_transaction_fee_sat - anchor_output_sat - expected_splice_out_fee_sat
	);
}

/// Two splices of this node on a zero-conf channel — the second submitted right after the first
/// locked — are two payments: the second splice's round is recorded under an id of its own rather
/// than under the first splice's record. The splices themselves are not zero-conf: each locks
/// once it reaches the default splice minimum depth.
///
/// Pinned to Esplora, as the sibling below is: both wait for a record of a splice round that is
/// still unconfirmed, and wallet sync creates it from what the wallet has seen. A bitcoind chain
/// source learns an unconfirmed transaction from its mempool poll, which offers a mempool entry
/// to the wallet once, so a round that falls outside that one offer reaches the wallet only when
/// it confirms.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn zero_conf_channel_second_splice_is_recorded_as_its_own_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let node_a = setup_node(&chain_source, random_config());
	let mut config_b = random_config();
	config_b.node_config.trusted_peers_0conf.push(node_a.node_id());
	let node_b = setup_node(&chain_source, config_b);

	// Two coins, one for each splice-in.
	let address_a = node_a.onchain_payment().new_address().unwrap();
	let second_address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, second_address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 2_000_000, false, &electrsd).await;
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let first = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_classified_funding_payment(&node_a, first.txid).await;
	// The splice locks once confirmed, re-signaled as `ChannelReady`.
	wait_for_tx(&electrsd.client, first.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let second = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_classified_funding_payment(&node_a, second.txid).await;
	wait_for_tx(&electrsd.client, second.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let first_payment = funding_payment(&node_a, first.txid);
	let second_payment = funding_payment(&node_a, second.txid);
	assert_ne!(first_payment.id, second_payment.id, "each splice must have a record of its own");
	for payment in [&first_payment, &second_payment] {
		assert!(matches!(
			payment.kind,
			PaymentKind::Onchain { tx_type: Some(TransactionType::InteractiveFunding { .. }), .. }
		));
	}

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_max() {
	do_splice_out_max(false, None, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_max_funder_with_fee_rate() {
	// Also exercise the original channel funder, which must retain commitment fees and anchors.
	do_splice_out_max(true, Some(FeeRate::from_sat_per_kwu(2_500)), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn rbf_splice_out_max() {
	do_splice_out_max(false, None, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn rbf_splice_out_max_funder_with_fee_rate() {
	do_splice_out_max(true, Some(FeeRate::from_sat_per_kwu(2_500)), true).await;
}

async fn do_splice_out_max(is_funder: bool, fee_rate: Option<FeeRate>, bump_fee: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let push_msat = if is_funder { 0 } else { 5_300_000 };
	let original_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, Some(push_msat), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let (node, peer) = if is_funder { (&node_a, &node_b) } else { (&node_b, &node_a) };
	let address = node.onchain_payment().new_address().unwrap();
	let minimum_output_sat = address.script_pubkey().minimal_non_dust().to_sat();
	let initial = node.list_channels().remove(0);
	assert_eq!(
		node.splice_out_max(
			&UserChannelId(initial.user_channel_id.0.wrapping_add(1)),
			peer.node_id(),
			&address,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed)
	);
	let wrong_network_address =
		Address::from_script(&address.script_pubkey(), bitcoin::Network::Bitcoin).unwrap();
	assert_eq!(
		node.splice_out_max(
			&initial.user_channel_id,
			peer.node_id(),
			&wrong_network_address,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::InvalidAddress)
	);
	if !is_funder {
		// The balance covers a non-dust output alone, but fees would leave the output below dust.
		assert!(initial.next_splice_out_maximum_sat >= minimum_output_sat);
		assert_eq!(
			node.splice_out_max(
				&initial.user_channel_id,
				peer.node_id(),
				&address,
				None,
				None,
				UserSpliceId(0)
			),
			Err(NodeError::InsufficientFunds)
		);
		assert_eq!(
			node.max_splice_out_amount(
				&initial.user_channel_id,
				peer.node_id(),
				&address,
				None,
				None
			),
			Err(NodeError::InsufficientFunds)
		);
	}

	// Leave the funder 450,000 sats for a large withdrawal. For the non-funder, 5,472 sats
	// allows a 477-sat withdrawal: the 183-sat fee leaves exactly the 294-sat dust threshold.
	let payment_msat = if is_funder { 50_000_000 } else { 5_472_000 - push_msat };
	let payment_id =
		node_a.spontaneous_payment().send(payment_msat, node_b.node_id(), None).unwrap();
	expect_payment_successful_event!(node_a, payment_id, None);
	expect_payment_received_event!(node_b, payment_msat);
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		loop {
			if node_a.list_channels()[0].pending_outbound_htlcs.is_empty()
				&& node_b.list_channels()[0].pending_inbound_htlcs.is_empty()
			{
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("payment HTLC should settle before splicing");
	let before = node.list_channels().remove(0);
	let balance_before = node.list_balances();

	let estimate = node
		.estimate_splice_out(
			&before.user_channel_id,
			peer.node_id(),
			&address,
			fee_rate.map(Into::into),
			None,
		)
		.unwrap();
	assert!(estimate.fee_sats > 0);
	assert_eq!(estimate.amount_sats + estimate.fee_sats, before.next_splice_out_maximum_sat);

	// A fee that consumes the available balance must fail before submitting a contribution.
	assert_eq!(
		node.splice_out_max(
			&before.user_channel_id,
			peer.node_id(),
			&address,
			Some(FeeRate::from_sat_per_kwu(1_000_000).into()),
			None,
			UserSpliceId(0)
		),
		Err(NodeError::InsufficientFunds)
	);
	node.splice_out_max(
		&before.user_channel_id,
		peer.node_id(),
		&address,
		fee_rate.map(Into::into),
		None,
		UserSpliceId(0),
	)
	.unwrap();
	let txo = expect_splice_negotiated_event!(node, peer.node_id());
	// Repeating the request must not append another withdrawal to a pending contribution.
	assert_eq!(
		node.splice_out_max(
			&before.user_channel_id,
			peer.node_id(),
			&address,
			fee_rate.map(Into::into),
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed)
	);
	assert_eq!(
		node.max_splice_out_amount(
			&before.user_channel_id,
			peer.node_id(),
			&address,
			fee_rate.map(Into::into),
			None
		),
		Err(NodeError::ChannelSplicingFailed)
	);
	wait_for_classified_funding_payment(node, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;
	let tx = electrsd.client.transaction_get(&txo.txid).unwrap();
	assert_eq!(tx.input.len(), 1);
	assert_eq!(tx.input[0].previous_output, original_txo);
	assert_eq!(tx.output.len(), 2);
	let output = tx.output.iter().find(|o| o.script_pubkey == address.script_pubkey()).unwrap();
	let output_sat = output.value.to_sat();
	assert_eq!(output_sat, estimate.amount_sats);
	assert!(output.value >= output.script_pubkey.minimal_non_dust());
	let fee_sat =
		before.channel_value_sats - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
	assert!(fee_sat > 0);
	if !is_funder {
		// The observed fee confirms the earlier failure was a dust remainder, not fee underflow.
		assert!(initial.next_splice_out_maximum_sat > fee_sat);
		assert!(initial.next_splice_out_maximum_sat - fee_sat < minimum_output_sat);
		assert_eq!(output_sat, minimum_output_sat);
	} else {
		assert!(output_sat > before.outbound_capacity_msat / 1_000);
	}
	assert_eq!(output_sat + fee_sat, before.next_splice_out_maximum_sat);
	let new_channel_value = tx.output[txo.vout as usize].value.to_sat();
	assert_eq!(new_channel_value, before.channel_value_sats - before.next_splice_out_maximum_sat);

	if let Some(fee_rate) = fee_rate {
		assert_splice_pays_fee_rate(node, &electrsd.client, txo.txid, fee_rate);
	}

	if !bump_fee {
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node.sync_wallets().unwrap();
		peer.sync_wallets().unwrap();
		expect_channel_ready_event!(node, peer.node_id());
		expect_channel_ready_event!(peer, node.node_id());
		let after = node.list_channels().remove(0);
		assert_eq!(after.funding_txo, Some(txo));
		assert_eq!(peer.list_channels()[0].funding_txo, Some(txo));
		assert_eq!(after.channel_value_sats, new_channel_value);
		assert_eq!(after.next_splice_out_maximum_sat, 0);
		assert_eq!(
			node.list_balances().total_onchain_balance_sats,
			balance_before.total_onchain_balance_sats + output_sat
		);
		let payment = funding_payment(node, txo.txid);
		assert_eq!(payment.status, PaymentStatus::Succeeded);
		assert_eq!(payment.direction, PaymentDirection::Inbound);
		assert_eq!(payment.amount_msat, Some(before.next_splice_out_maximum_sat * 1000));
		assert_eq!(payment.fee_paid_msat, Some(fee_sat * 1000));

		// Draining the available balance still leaves the channel able to receive payments.
		let payment_id = peer.spontaneous_payment().send(1_000_000, node.node_id(), None).unwrap();
		expect_payment_successful_event!(peer, payment_id, None);
		expect_payment_received_event!(node, 1_000_000);
		return;
	}

	// Bump by 20%, within the original 1.5x ceiling. With no channel balance left for
	// fees, RBF currently preserves the withdrawal and funds it entirely from the wallet.
	let bump_fee_rate = FeeRate::from_sat_per_kwu(
		fee_rate.unwrap_or(FeeRate::from_sat_per_kwu(250)).to_sat_per_kwu() * 6 / 5,
	);
	node.sync_wallets().unwrap();
	peer.sync_wallets().unwrap();
	node.bump_channel_funding_fee(
		&before.user_channel_id,
		peer.node_id(),
		Some(bump_fee_rate.into()),
		None,
		None,
	)
	.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node, peer.node_id());
	assert_ne!(rbf_txo.txid, txo.txid);
	wait_for_classified_funding_payment(node, rbf_txo.txid).await;
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;
	let rbf_tx = electrsd.client.transaction_get(&rbf_txo.txid).unwrap();
	assert!(rbf_tx.input.len() > 1);
	assert!(rbf_tx.input.iter().any(|input| input.previous_output == original_txo));
	let withdrawal_outputs: Vec<_> =
		rbf_tx.output.iter().filter(|o| o.script_pubkey == address.script_pubkey()).collect();
	assert_eq!(withdrawal_outputs, vec![output]);
	let rbf_channel_value = rbf_tx.output[rbf_txo.vout as usize].value.to_sat();
	assert!(rbf_channel_value >= before.channel_value_sats);
	// If BDK reserves more for fees than LDK charges, the surplus goes into the channel
	// instead of wallet change. Account for this credit in both balances.
	let channel_credit_sat = rbf_channel_value - before.channel_value_sats;
	let input_sat = rbf_tx
		.input
		.iter()
		.map(|input| {
			let prevout = input.previous_output;
			electrsd.client.transaction_get(&prevout.txid).unwrap().output[prevout.vout as usize]
				.value
				.to_sat()
		})
		.sum::<u64>();
	let rbf_fee_sat = input_sat - rbf_tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
	assert!(rbf_fee_sat > fee_sat);
	let paid_sat_per_kwu = rbf_fee_sat * 1_000 / rbf_tx.weight().to_wu();
	assert!(
		paid_sat_per_kwu.abs_diff(bump_fee_rate.to_sat_per_kwu())
			<= bump_fee_rate.to_sat_per_kwu() / 100
	);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node.sync_wallets().unwrap();
	peer.sync_wallets().unwrap();
	expect_channel_ready_event!(node, peer.node_id());
	expect_channel_ready_event!(peer, node.node_id());
	let after = node.list_channels().remove(0);
	let balance_after = node.list_balances();
	assert_eq!(after.funding_txo, Some(rbf_txo));
	assert_eq!(peer.list_channels()[0].funding_txo, Some(rbf_txo));
	assert_eq!(after.channel_value_sats, rbf_channel_value);
	assert!(after.next_splice_out_maximum_sat >= before.next_splice_out_maximum_sat);
	assert_eq!(
		balance_after.total_lightning_balance_sats,
		balance_before.total_lightning_balance_sats + channel_credit_sat
	);
	// The withdrawal pays our own wallet, so only the fee and channel credit leave it.
	assert_eq!(
		balance_after.total_onchain_balance_sats,
		balance_before.total_onchain_balance_sats - rbf_fee_sat - channel_credit_sat
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_channel_with_fee_rate() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(5_000_000),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Ten times the feerate our chain source estimates on regtest, so a splice that ignored the
	// requested feerate would be easy to tell apart.
	let fee_rate = FeeRate::from_sat_per_kwu(2_500);

	let address = node_a.onchain_payment().new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_classified_funding_payment(&node_a, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert_splice_pays_fee_rate(&node_a, &electrsd.client, txo.txid, fee_rate);

	// A pending splice is fee-bumped to a requested feerate. Replacing it takes a feerate well above
	// our estimate, so the bump only succeeds at the requested one. Staying within 1.5 times the
	// pending splice's feerate lets the replacement reuse its inputs, paying the higher fee from
	// their change.
	node_a
		.splice_in(
			&user_channel_id_a,
			node_b.node_id(),
			100_000,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();

	let original_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_classified_funding_payment(&node_a, original_txo.txid).await;
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let bump_fee_rate = FeeRate::from_sat_per_kwu(3_000);
	node_a
		.bump_channel_funding_fee(
			&user_channel_id_a,
			node_b.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None,
		)
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_ne!(original_txo, txo, "RBF should produce a different funding txo");
	wait_for_classified_funding_payment(&node_a, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert_splice_pays_fee_rate(&node_a, &electrsd.client, txo.txid, bump_fee_rate);

	// The amount spliced in is determined at the requested feerate, so the splice would fail to
	// fund its fee if it were determined at our estimate instead.
	node_a
		.splice_in_with_all(
			&user_channel_id_a,
			node_b.node_id(),
			Some(fee_rate.into()),
			None,
			Vec::new(),
			UserSpliceId(0),
		)
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_classified_funding_payment(&node_a, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert_splice_pays_fee_rate(&node_a, &electrsd.client, txo.txid, fee_rate);
}

/// Asserts that the splice transaction `txid` we funded pays `fee_rate`. Our fee is determined from
/// an estimate of the transaction's weight, which may differ slightly from its actual weight.
///
/// The payment is looked up by transaction rather than by id, as a fee-bumped splice keeps the id
/// of its first candidate.
fn assert_splice_pays_fee_rate<E: ElectrumApi>(
	node: &Node, electrs: &E, txid: Txid, fee_rate: FeeRate,
) {
	let payment = node
		.list_all_payments()
		.into_iter()
		.find(|p| matches!(p.kind, PaymentKind::Onchain { txid: t, .. } if t == txid))
		.unwrap();
	let fee_paid_sat = payment.fee_paid_msat.unwrap() / 1_000;
	let weight_wu = electrs.transaction_get(&txid).unwrap().weight().to_wu();

	let paid_sat_per_kwu = fee_paid_sat * 1_000 / weight_wu;
	let requested_sat_per_kwu = fee_rate.to_sat_per_kwu();
	assert!(
		paid_sat_per_kwu.abs_diff(requested_sat_per_kwu) <= requested_sat_per_kwu / 100,
		"paid {} sat/kwu, requested {} sat/kwu",
		paid_sat_per_kwu,
		requested_sat_per_kwu
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn rbf_splice_channel() {
	run_rbf_splice_channel_test(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn rbf_splice_channel_original_candidate_confirms() {
	run_rbf_splice_channel_test(true).await;
}

async fn run_rbf_splice_channel_test(confirm_original: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// bump_channel_funding_fee should fail when there's no pending splice
	assert_eq!(
		node_b.bump_channel_funding_fee(&user_channel_id_b, node_a.node_id(), None, None, None),
		Err(NodeError::ChannelSplicingFailed),
	);

	// Initiate a splice-in to create a pending splice
	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();

	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());

	// Sync so the original splice candidate is recorded as a canonical wallet transaction before
	// the RBF below replaces it. The post-RBF sync then observes the original candidate being
	// replaced (a `WalletEvent::TxReplaced`), which must not drop the payment's durable funding
	// classification — the `tx_type` assertion below catches a regression deterministically.
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, original_txo.txid).await;
	// The record's random id is fixed at creation; capture it while the original candidate is
	// current so its stability can be asserted across the RBF rounds below.
	let splice_payment_id = funding_payment(&node_b, original_txo.txid).id;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// For `confirm_original`, capture the original candidate's fee and raw transaction now, before
	// the RBF replaces it, so it can be force-confirmed (instead of the RBF) further below.
	let original_candidate: Option<(Option<u64>, String)> = if confirm_original {
		let fee = node_b
			.payment(&splice_payment_id)
			.unwrap()
			.expect("splice payment exists")
			.fee_paid_msat;
		let raw_tx: String = bitcoind
			.client
			.call("getrawtransaction", &[json!(original_txo.txid.to_string())])
			.expect("failed to fetch the original splice transaction");
		Some((fee, raw_tx))
	} else {
		None
	};

	// Re-splicing the pending splice we already contributed to is rejected; the RBF guard points at
	// bump_channel_funding_fee instead.
	assert_eq!(
		node_b.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			1_000_000,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed),
	);

	// bump_channel_funding_fee should succeed when there's a pending splice
	node_b
		.bump_channel_funding_fee(&user_channel_id_b, node_a.node_id(), None, None, None)
		.unwrap();

	let rbf_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());

	assert_ne!(original_txo, rbf_txo, "RBF should produce a different funding txo");

	// Wait for the RBF transaction to replace the original in the mempool.
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, rbf_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// After RBF but before confirmation, node_b (the initiator) should have a single on-chain
	// payment covering both candidates: still under the id it was created with, `kind.txid`
	// pointing at the latest (RBF) candidate, and the durable interactive-funding `tx_type`
	// preserved across the replacement.
	let rbf_candidate_fee = {
		let payment = node_b.payment(&splice_payment_id).unwrap().expect("splice payment exists");
		match payment.kind {
			PaymentKind::Onchain {
				txid,
				status: ConfirmationStatus::Unconfirmed,
				tx_type: Some(TransactionType::InteractiveFunding { .. }),
			} => {
				assert_eq!(txid, rbf_txo.txid);
			},
			ref other => {
				panic!("expected Onchain Unconfirmed interactive-funding, got {:?}", other)
			},
		}
		assert_eq!(payment.status, PaymentStatus::Pending);
		// Only one Onchain Pending payment for this splice attempt (not one per candidate).
		let splice_payments = node_b.list_payments_matching(|p| {
			p.direction == PaymentDirection::Outbound
				&& matches!(p.kind, PaymentKind::Onchain { .. })
				&& p.status == PaymentStatus::Pending
		});
		assert_eq!(
			splice_payments.len(),
			1,
			"expected exactly one pending Onchain payment for the splice, got {}: {:#?}",
			splice_payments.len(),
			splice_payments,
		);

		// The fee recorded for the latest (RBF) candidate, which is the one that confirms below.
		assert!(payment.fee_paid_msat.is_some());
		payment.fee_paid_msat
	};

	// Confirm the splice. Normally the latest (RBF) candidate wins through the mempool; for
	// `confirm_original` we instead mine the original candidate directly into a block so an
	// earlier, lower-fee candidate is the one that confirms.
	let winning_txo = if confirm_original { original_txo } else { rbf_txo };
	if let Some((_, ref original_tx_hex)) = original_candidate {
		let address = bitcoind.client.new_address().expect("failed to get new address");
		let _: serde_json::Value = bitcoind
			.client
			.call("generateblock", &[json!(address.to_string()), json!([original_tx_hex])])
			.expect("failed to mine the original splice candidate");
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	} else {
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	}

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Verify the candidate that locked is the one that confirmed, not necessarily the last broadcast.
	match node_a.next_event_async().await {
		Event::ChannelReady { funding_txo, counterparty_node_id, .. } => {
			assert_eq!(counterparty_node_id, Some(node_b.node_id()));
			assert_eq!(funding_txo, Some(winning_txo));
			node_a.event_handled().unwrap();
		},
		ref e => panic!("node_a got unexpected event: {:?}", e),
	}
	match node_b.next_event_async().await {
		Event::ChannelReady { funding_txo, counterparty_node_id, .. } => {
			assert_eq!(counterparty_node_id, Some(node_a.node_id()));
			assert_eq!(funding_txo, Some(winning_txo));
			node_b.event_handled().unwrap();
		},
		ref e => panic!("node_b got unexpected event: {:?}", e),
	}

	// The splice payment graduates to `Succeeded` purely from wallet sync reaching
	// `ANTI_REORG_DELAY` confirmations — the `ChannelReady` events above are a separate
	// channel-lifecycle signal, not what drives payment status. Its `kind.txid` reflects the
	// winning RBF candidate, and `fee_paid_msat` carries this node's `FundingContribution` fee.
	{
		let payment =
			node_b.payment(&splice_payment_id).unwrap().expect("splice payment graduated");
		assert_eq!(payment.status, PaymentStatus::Succeeded);
		match payment.kind {
			PaymentKind::Onchain { txid, status: ConfirmationStatus::Confirmed { .. }, .. } => {
				assert_eq!(txid, winning_txo.txid);
			},
			ref other => panic!("expected Onchain Confirmed, got {:?}", other),
		}
		// Graduation stamps the economics of the candidate that actually confirmed. For
		// `confirm_original` that is the earlier, lower-fee candidate, whose fee differs from the
		// last-broadcast (RBF) candidate's — so this would fail if the payment kept the
		// last-broadcast figures instead of the confirmed candidate's.
		let expected_fee = match original_candidate {
			Some((original_fee, _)) => {
				assert_ne!(original_fee, rbf_candidate_fee);
				original_fee
			},
			None => rbf_candidate_fee,
		};
		assert!(expected_fee.is_some());
		assert_eq!(payment.fee_paid_msat, expected_fee);
	}

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_fee_does_not_spend_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let premine_amount_sat = 1_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so node_b's premine stays untouched for the splice-in.
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let anchor_reserve_sat = 25_000;
	let balances = node_b.list_balances();
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sat);
	assert_eq!(balances.total_onchain_balance_sats, premine_amount_sat);

	// The amount fits in what we can spend next to the anchor reserve, but at 50 sat/vB the splice
	// transaction's fee of about 12,500 sats would have to come out of the reserve.
	let splice_amount_sat = balances.spendable_onchain_balance_sats - 5_000;
	let fee_rate = FeeRate::from_sat_per_vb(50).unwrap();
	assert_eq!(
		Err(NodeError::ChannelSplicingFailed),
		node_b.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			splice_amount_sat,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0)
		)
	);

	// Coin selection locked the inputs of the rejected contribution, which must be released again.
	assert_eq!(
		node_b.list_balances().spendable_onchain_balance_sats,
		balances.spendable_onchain_balance_sats
	);

	// Leaving about 3,000 sats next to the fee isn't enough either: we may pay up to 1.5 times the
	// feerate, about 6,250 sats more, from our change.
	assert_eq!(
		Err(NodeError::ChannelSplicingFailed),
		node_b.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			balances.spendable_onchain_balance_sats - 15_500,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0)
		)
	);
	assert_eq!(
		node_b.list_balances().spendable_onchain_balance_sats,
		balances.spendable_onchain_balance_sats
	);

	// At the ~1 sat/vB the estimator yields on regtest, the fee fits next to the reserve.
	node_b
		.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			splice_amount_sat,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_classified_funding_payment(&node_b, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let balances = node_b.list_balances();
	assert!(
		balances.total_onchain_balance_sats >= anchor_reserve_sat,
		"the splice transaction left {}sats on-chain, less than the {}sats anchor reserve",
		balances.total_onchain_balance_sats,
		anchor_reserve_sat,
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_bump_fee_does_not_spend_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so node_b's premine stays untouched for the splice-in.
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let anchor_reserve_sat = 25_000;
	let balances = node_b.list_balances();
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sat);

	// At 50 sat/vB the splice transaction's fee is about 12,500 sats, so splicing in all but 22,000
	// sats of what we can spend next to the anchor reserve leaves about 9,500 sats of change beyond
	// the reserve. That covers paying up to 1.5 times the feerate, about 6,250 sats more.
	let fee_rate = FeeRate::from_sat_per_vb(50).unwrap();
	let splice_amount_sat = balances.spendable_onchain_balance_sats - 22_000;
	node_b
		.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			splice_amount_sat,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;

	// node_b pays the whole fee of the splice transaction and gets its one other output as change.
	let original_tx = electrsd.client.transaction_get(&original_txo.txid).unwrap();
	assert_eq!(original_tx.output.len(), 2);
	let input_sat: u64 = original_tx
		.input
		.iter()
		.map(|input| {
			let prevout = input.previous_output;
			electrsd.client.transaction_get(&prevout.txid).unwrap().output[prevout.vout as usize]
				.value
				.to_sat()
		})
		.sum();
	let output_sat: u64 = original_tx.output.iter().map(|output| output.value.to_sat()).sum();
	let fee_sat = input_sat - output_sat;
	let change_sat = original_tx.output[1 - original_txo.vout as usize].value.to_sat();

	// A bump to 1.5 times the feerate pays half the fee more from the change, and may in turn pay
	// up to 1.5 times its own feerate, which the change can't cover beyond the reserve.
	assert!(
		change_sat.saturating_sub(fee_sat * 5 / 4) < anchor_reserve_sat,
		"{change_sat} sats of change after a splice fee of {fee_sat} sats"
	);

	// We don't sync node_b's wallet before bumping, so depending on the chain source it may not
	// have seen the splice transaction yet. The check doesn't depend on that, see
	// `confirmed_unlocked_amount_does_not_depend_on_seeing_a_splice`.
	let max_fee_rate = FeeRate::from_sat_per_kwu(fee_rate.to_sat_per_kwu() * 3 / 2);
	assert_eq!(
		node_b.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			Some(max_fee_rate.into()),
			None,
			None
		),
		Err(NodeError::ChannelSplicingFailed)
	);

	// At the original feerate, the bump is raised to the RBF minimum, which the room held back for
	// paying up to 1.5 times the original feerate covers.
	node_b
		.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			None,
		)
		.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(rbf_txo, original_txo, "RBF should produce a different funding txo");
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;

	// The bump was paid from the splice's change, spending the same inputs.
	let rbf_tx = electrsd.client.transaction_get(&rbf_txo.txid).unwrap();
	let sorted_inputs = |tx: &Transaction| {
		let mut inputs: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
		inputs.sort();
		inputs
	};
	assert_eq!(sorted_inputs(&rbf_tx), sorted_inputs(&original_tx));

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_channels()[0].funding_txo, Some(rbf_txo));

	let balances = node_b.list_balances();
	assert!(
		balances.total_onchain_balance_sats >= anchor_reserve_sat,
		"the splice transaction left {}sats on-chain, less than the {}sats anchor reserve",
		balances.total_onchain_balance_sats,
		anchor_reserve_sat,
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn max_fee_rate_bounds_a_splice_and_its_bump() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// No block is mined below, so the estimates stay where they are read here.
	let estimate = FeeRate::from_sat_per_kwu(node_b.funding_fee_rate().to_sat_per_kwu());
	let below_estimate = FeeRate::from_sat_per_kwu(estimate.to_sat_per_kwu() - 1);
	let estimate_a = FeeRate::from_sat_per_kwu(node_a.funding_fee_rate().to_sat_per_kwu());
	let below_estimate_a = FeeRate::from_sat_per_kwu(estimate_a.to_sat_per_kwu() - 1);
	let address = node_a.onchain_payment().new_address().unwrap();

	// Without `min_fee_rate`, the minimum is the funding estimate, so a maximum below it is refused
	// before any splice is attempted. node_a funded the channel, so it has the balance to splice
	// out.
	assert_eq!(
		node_b.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			100_000,
			None,
			Some(below_estimate.into()),
			UserSpliceId(0)
		),
		Err(NodeError::InvalidFeeRate)
	);
	assert_eq!(
		node_a.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			Some(below_estimate_a.into()),
			UserSpliceId(0)
		),
		Err(NodeError::InvalidFeeRate)
	);

	node_b
		.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			100_000,
			None,
			Some(estimate.into()),
			UserSpliceId(0),
		)
		.unwrap();
	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;

	// Replacing the splice needs more than its feerate, so a bump capped at it is refused.
	assert_eq!(
		node_b.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			None,
			Some(estimate.into()),
			None
		),
		Err(NodeError::ChannelSplicingFailed)
	);
	assert_eq!(
		node_b.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			None,
			Some(below_estimate.into()),
			None
		),
		Err(NodeError::InvalidFeeRate)
	);

	// Unset, the maximum is 1.5 times the estimate, which covers the RBF minimum.
	node_b
		.bump_channel_funding_fee(&user_channel_id_b, node_a.node_id(), None, None, None)
		.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(rbf_txo, original_txo);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_of_the_reported_maximum_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let address = node_a.onchain_payment().new_address().unwrap();
	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	let maximum_sat = node_a
		.max_splice_out_amount(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			Some(fee_rate.into()),
			None,
		)
		.unwrap();
	let channel = node_a.list_channels().remove(0);
	assert!(maximum_sat < channel.next_splice_out_maximum_sat);

	let higher_fee_rate = FeeRate::from_sat_per_vb(20).unwrap();
	let maximum_at_higher_rate_sat = node_a
		.max_splice_out_amount(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			Some(higher_fee_rate.into()),
			None,
		)
		.unwrap();
	assert!(maximum_at_higher_rate_sat < maximum_sat);

	assert_eq!(
		node_a.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			maximum_sat + 1,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0)
		),
		Err(NodeError::ChannelSplicingFailed)
	);

	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			maximum_sat,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	let splice_tx = electrsd.client.transaction_get(&splice_txo.txid).unwrap();
	let paid_sat: Vec<u64> = splice_tx
		.output
		.iter()
		.filter(|output| output.script_pubkey == address.script_pubkey())
		.map(|output| output.value.to_sat())
		.collect();
	assert_eq!(paid_sat, vec![maximum_sat]);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_a.list_channels()[0].funding_txo, Some(splice_txo));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_leaves_out_excluded_coins() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, true);

	let coin_sat = 1_000_000;
	let kept_address = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
			kept_address.clone(),
		],
		Amount::from_sat(coin_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_balances().total_anchor_channels_reserve_sats, 0);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, 2 * coin_sat);

	let coin_outpoint = |address: &Address| {
		let unspent = electrsd.client.script_list_unspent(&address.script_pubkey()).unwrap();
		assert_eq!(unspent.len(), 1);
		bitcoin::OutPoint { txid: unspent[0].tx_hash, vout: unspent[0].tx_pos as u32 }
	};
	let kept = coin_outpoint(&kept_address);

	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			vec![kept],
			UserSpliceId(0),
		)
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	let splice_tx = electrsd.client.transaction_get(&splice_txo.txid).unwrap();
	assert!(splice_tx.input.iter().all(|input| input.previous_output != kept));
	// node_a contributes nothing to the splice.
	assert_eq!(splice_tx.input.len(), 2);
	assert_eq!(splice_tx.output.len(), 1);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, coin_sat);

	assert_eq!(
		node_b.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			vec![kept],
			UserSpliceId(0),
		),
		Err(NodeError::InsufficientFunds)
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_inputs_spends_only_named_coins_and_refuses_invalid_outpoints() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, true);

	let coin_sat = 1_000_000;
	let included_address = node_b.onchain_payment().new_address().unwrap();
	let kept_address = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			included_address.clone(),
			kept_address.clone(),
		],
		Amount::from_sat(coin_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_balances().total_anchor_channels_reserve_sats, 0);

	// Fund an unconfirmed coin as well, so we verify unconfirmed outpoints are refused.
	let unconf_address = node_b.onchain_payment().new_address().unwrap();
	let unconf_txid = bitcoind
		.client
		.send_to_address(&unconf_address, Amount::from_sat(coin_sat))
		.unwrap()
		.0
		.parse()
		.unwrap();
	wait_for_tx(&electrsd.client, unconf_txid).await;
	node_b.sync_wallets().unwrap();

	let coin_outpoint = |address: &Address| {
		let unspent = electrsd.client.script_list_unspent(&address.script_pubkey()).unwrap();
		assert_eq!(unspent.len(), 1);
		bitcoin::OutPoint { txid: unspent[0].tx_hash, vout: unspent[0].tx_pos as u32 }
	};
	let included = coin_outpoint(&included_address);
	let kept = coin_outpoint(&kept_address);
	let unconf = coin_outpoint(&unconf_address);
	let unknown = bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0xab; 32]), vout: 0 };

	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	for bad in
		[vec![], vec![included, included], vec![unknown], vec![unconf], vec![included, unconf]]
	{
		assert_eq!(
			node_b.splice_in_with_inputs(
				&user_channel_id_b,
				node_a.node_id(),
				bad,
				Some(fee_rate.into()),
				Some(fee_rate.into()),
				None,
				UserSpliceId(1),
			),
			Err(NodeError::InvalidOutpoint)
		);
	}

	// Mismatched expected contribution bounds are refused before locking inputs or calling LDK.
	for bad_expected in [
		ExpectedSpliceInContribution { total_input_sats: coin_sat - 1, max_fee_sats: 10_000 },
		ExpectedSpliceInContribution { total_input_sats: coin_sat, max_fee_sats: 1 },
	] {
		assert_eq!(
			node_b.splice_in_with_inputs(
				&user_channel_id_b,
				node_a.node_id(),
				vec![included],
				Some(fee_rate.into()),
				Some(fee_rate.into()),
				Some(bad_expected),
				UserSpliceId(2),
			),
			Err(NodeError::SpliceContributionMismatch)
		);
	}
	assert!(
		node_b
			.onchain_payment()
			.list_unspent()
			.iter()
			.all(|u| u.outpoint != included || !u.is_locked),
		"mismatched expected contribution must not lock inputs"
	);

	assert!(!node_b.splice_request_pending(UserSpliceId(7)));

	let contribution = node_b
		.splice_in_with_inputs(
			&user_channel_id_b,
			node_a.node_id(),
			vec![included],
			Some(fee_rate.into()),
			Some(fee_rate.into()),
			Some(ExpectedSpliceInContribution { total_input_sats: coin_sat, max_fee_sats: 435 }),
			UserSpliceId(7),
		)
		.unwrap();
	assert_eq!(contribution.user_splice_id, Some(UserSpliceId(7)));
	assert!(node_b.splice_request_pending(UserSpliceId(7)));
	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	let splice_tx = electrsd.client.transaction_get(&splice_txo.txid).unwrap();
	assert!(splice_tx.input.iter().any(|input| input.previous_output == included));
	assert!(splice_tx.input.iter().all(|input| input.previous_output != kept));
	assert!(splice_tx.input.iter().all(|input| input.previous_output != unconf));
	assert_eq!(splice_tx.input.len(), 2);
	assert_eq!(splice_tx.output.len(), 1);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert!(!node_b.splice_request_pending(UserSpliceId(7)));
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, 2 * coin_sat);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_list_unspent_follows_a_coin_through_confirmation_and_splice_in() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, true);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	assert!(node_b.onchain_payment().list_unspent().is_empty());

	let deposit_sats = 250_000;
	let deposit_addr = node_b.onchain_payment().new_address().unwrap();
	let deposit_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![deposit_addr],
		Amount::from_sat(deposit_sats),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let unspent = node_b.onchain_payment().list_unspent();
	assert_eq!(unspent.len(), 1);
	let outpoint = unspent[0].outpoint;
	assert_eq!(outpoint.txid, deposit_txid);
	assert_eq!(
		unspent[0],
		UnspentOutput {
			outpoint,
			value_sats: deposit_sats,
			confirmation_status: ConfirmationStatus::Unconfirmed,
			is_locked: false,
			is_internal: false,
		}
	);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();

	let tip_height = node_b.status().current_best_block.height;
	let confirmed = node_b.onchain_payment().list_unspent();
	assert_eq!(confirmed.len(), 1);
	assert_eq!(confirmed[0].outpoint, outpoint);
	assert_eq!(confirmed[0].value_sats, deposit_sats);
	assert!(!confirmed[0].is_locked);
	assert!(matches!(
		confirmed[0].confirmation_status,
		ConfirmationStatus::Confirmed { height, .. } if height == tip_height
	));

	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			Vec::new(),
			UserSpliceId(0),
		)
		.unwrap();

	// Must run before wallet sync observes the splice transaction and drops the spent coin.
	let locked = node_b.onchain_payment().list_unspent();
	assert_eq!(locked.len(), 1);
	assert_eq!(locked[0].outpoint, outpoint);
	assert!(locked[0].is_locked);

	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(node_b.onchain_payment().list_unspent().is_empty());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Waits, without syncing the wallet, until `node`'s unspent outputs satisfy `done`.
async fn wait_for_unspent(node: &TestNode, done: impl Fn(&[UnspentOutput]) -> bool) {
	let poll = async {
		while !done(&node.onchain_payment().list_unspent()) {
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	};
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
		.await
		.expect("timed out waiting for the wallet's unspent outputs");
}

/// The node's pending outbound on-chain payments.
fn pending_onchain_sends(node: &TestNode) -> Vec<PaymentDetails> {
	node.list_payments_matching(|p| {
		p.direction == PaymentDirection::Outbound
			&& matches!(p.kind, PaymentKind::Onchain { .. })
			&& p.status == PaymentStatus::Pending
	})
}

/// Channel A to B, with B holding one confirmed coin of `coin_sats` and nothing else on chain.
/// The test Esplora with background sync off, so the wallet learns of a transaction only from a
/// `sync_wallets` call or from its own broadcast.
async fn channel_and_one_coin(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, coin_sats: u64,
) -> (TestNode, TestNode, UserChannelId, bitcoin::OutPoint) {
	let chain_source = TestChainSource::Esplora(electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let coin_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![node_b.onchain_payment().new_address().unwrap()],
		Amount::from_sat(coin_sats),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	let unspent = node_b.onchain_payment().list_unspent();
	assert_eq!(unspent.len(), 1);
	assert_eq!(unspent[0].outpoint.txid, coin_txid);
	(node_a, node_b, user_channel_id_b, unspent[0].outpoint)
}

/// A splice-in's coin leaves the wallet's unspent outputs once the splice is broadcast, with no
/// wallet sync in between, and the splice is filed under its one funding payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_inputs_leave_the_wallet_at_broadcast_before_any_sync() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, node_b, user_channel_id_b, coin) =
		channel_and_one_coin(&bitcoind, &electrsd, 250_000).await;
	// With no anchor reserve to keep back, the splice spends the whole coin and has no change.
	assert_eq!(node_b.list_balances().total_anchor_channels_reserve_sats, 0);

	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(FeeRate::from_sat_per_vb(2).unwrap().into()),
			None,
			Vec::new(),
			UserSpliceId(0),
		)
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_unspent(&node_b, |unspent| unspent.iter().all(|u| u.outpoint != coin)).await;
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	assert!(node_b.onchain_payment().list_unspent().is_empty());
	assert_eq!(node_b.list_balances().total_onchain_balance_sats, 0);
	let sends = pending_onchain_sends(&node_b);
	assert_eq!(sends.len(), 1);
	assert!(matches!(
		sends[0].kind,
		PaymentKind::Onchain {
			txid,
			status: ConfirmationStatus::Unconfirmed,
			tx_type: Some(TransactionType::InteractiveFunding { .. }),
		} if txid == splice_txo.txid
	));
	let splice_payment_id = sends[0].id;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(pending_onchain_sends(&node_b).is_empty());
	let payment = node_b.payment(&splice_payment_id).unwrap().expect("the splice's payment");
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert!(node_b.onchain_payment().list_unspent().is_empty());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A fee bump of a splice-in replaces the first round in the wallet as soon as it is broadcast:
/// the bump's change is listed and the first round's is not, before any wallet sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_rbf_splice_round_replaces_the_first_in_the_wallet_before_any_sync() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let (node_a, node_b, user_channel_id_b, coin) =
		channel_and_one_coin(&bitcoind, &electrsd, 1_000_000).await;
	let has_change_of =
		|unspent: &[UnspentOutput], txid: Txid| unspent.iter().any(|u| u.outpoint.txid == txid);

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let first = expect_splice_negotiated_event!(node_b, node_a.node_id()).txid;
	wait_for_unspent(&node_b, |unspent| has_change_of(unspent, first)).await;
	wait_for_tx(&electrsd.client, first).await;

	node_b
		.bump_channel_funding_fee(&user_channel_id_b, node_a.node_id(), None, None, None)
		.unwrap();
	let bump = expect_splice_negotiated_event!(node_b, node_a.node_id()).txid;
	assert_ne!(first, bump);
	wait_for_unspent(&node_b, |unspent| has_change_of(unspent, bump)).await;
	wait_for_tx(&electrsd.client, bump).await;

	let unspent = node_b.onchain_payment().list_unspent();
	assert_eq!(unspent.len(), 1);
	assert!(!has_change_of(&unspent, first));
	assert!(unspent.iter().all(|u| u.outpoint != coin));
	// The wallet holds both rounds, neither confirmed, without having synced since the coin.
	assert_eq!(node_b.onchain_payment().tx_status(&first), Some(OnchainTxStatus::Unconfirmed));
	assert_eq!(node_b.onchain_payment().tx_status(&bump), Some(OnchainTxStatus::Unconfirmed));
	let sends = pending_onchain_sends(&node_b);
	assert_eq!(sends.len(), 1);
	assert!(matches!(
		sends[0].kind,
		PaymentKind::Onchain { txid, status: ConfirmationStatus::Unconfirmed, .. } if txid == bump
	));
	let splice_payment_id = sends[0].id;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(matches!(
		node_b.onchain_payment().tx_status(&bump),
		Some(OnchainTxStatus::Confirmed { .. })
	));
	assert!(matches!(
		node_b.onchain_payment().tx_status(&first),
		Some(OnchainTxStatus::Conflicted { by, .. }) if by == bump
	));
	let payment = node_b.payment(&splice_payment_id).unwrap().expect("the splice's payment");
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert!(matches!(payment.kind, PaymentKind::Onchain { txid, .. } if txid == bump));
	let unspent = node_b.onchain_payment().list_unspent();
	assert_eq!(unspent.len(), 1);
	assert_eq!(unspent[0].outpoint.txid, bump);
	assert!(matches!(unspent[0].confirmation_status, ConfirmationStatus::Confirmed { .. }));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// An Esplora endpoint that sends broadcasts to one server and reads to another.
struct SplitEsplora {
	url: String,
	reads: Arc<std::sync::Mutex<String>>,
}

impl SplitEsplora {
	fn start(server: &ElectrsD) -> Self {
		let broadcasts = server.esplora_url.clone().unwrap();
		let reads = Arc::new(std::sync::Mutex::new(broadcasts.clone()));
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let read_target = Arc::clone(&reads);
		std::thread::spawn(move || {
			for client in listener.incoming().flatten() {
				let broadcasts = broadcasts.clone();
				let reads = read_target.lock().unwrap().clone();
				std::thread::spawn(move || forward_one_request(client, &broadcasts, &reads));
			}
		});
		Self { url, reads }
	}

	fn read_from(&self, server: &ElectrsD) {
		*self.reads.lock().unwrap() = server.esplora_url.clone().unwrap();
	}
}

/// Forwards one request from `client`, a `POST` to `broadcasts` and anything else to `reads`,
/// and closes the connection once the answer is back.
fn forward_one_request(mut client: std::net::TcpStream, broadcasts: &str, reads: &str) {
	use std::io::{Read, Write};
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
	let target = if head.starts_with("POST ") { broadcasts } else { reads };
	let mut forwarded: String = head
		.lines()
		.filter(|line| !line.is_empty() && !line.to_ascii_lowercase().starts_with("connection:"))
		.map(|line| format!("{line}\r\n"))
		.collect();
	forwarded.push_str("Connection: close\r\n\r\n");
	let mut server = std::net::TcpStream::connect(target).unwrap();
	server.write_all(forwarded.as_bytes()).unwrap();
	server.write_all(&request[head_end..]).unwrap();
	let mut response = Vec::new();
	let _ = server.read_to_end(&mut response);
	let _ = client.write_all(&response);
}

/// A second bitcoind and Esplora server holding `bitcoind`'s chain and none of its mempool: a
/// backend that has not yet seen a fresh broadcast. The two bitcoinds share no peer.
async fn lagging_backend(bitcoind: &BitcoinD) -> (BitcoinD, ElectrsD) {
	let (lagging, lagging_electrsd) = setup_bitcoind_and_electrsd();
	let tip = bitcoind.client.get_blockchain_info().unwrap().blocks;
	for height in 1..=tip {
		let hash = bitcoind.client.get_block_hash(height as u64).unwrap().block_hash().unwrap();
		let block: String =
			bitcoind.client.call("getblock", &[json!(hash.to_string()), json!(0)]).unwrap();
		let _: Option<String> = lagging.client.call("submitblock", &[json!(block)]).unwrap();
	}
	assert_eq!(lagging.client.get_blockchain_info().unwrap().blocks, tip);
	wait_for_block(&lagging.client, &lagging_electrsd.client, tip as usize).await;
	(lagging, lagging_electrsd)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_send_cannot_spend_a_broadcast_rounds_change_before_a_sync_sees_the_round() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora = SplitEsplora::start(&electrsd);
	let node_a = setup_node(&TestChainSource::Esplora(&electrsd), random_config());
	let config_b = random_config();
	let store_b = TestSyncStore::new(config_b.node_config.storage_dir_path.clone().into());
	let node_b = setup_node_on_esplora_url(&electrsd, esplora.url.clone(), config_b, store_b);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_b.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	assert_eq!(node_b.onchain_payment().list_unspent().len(), 2);

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let round = expect_splice_negotiated_event!(node_b, node_a.node_id()).txid;
	wait_for_unspent(&node_b, |unspent| unspent.iter().any(|u| u.outpoint.txid == round)).await;
	wait_for_tx(&electrsd.client, round).await;
	let other_coin = node_b
		.onchain_payment()
		.list_unspent()
		.into_iter()
		.find(|u| u.outpoint.txid != round && !u.is_locked)
		.expect("the coin the round left")
		.outpoint;

	let address = node_a.onchain_payment().new_address().unwrap();
	assert_eq!(
		node_b.onchain_payment().send_to_address(&address, 1_200_000, None, None),
		Err(NodeError::InsufficientFunds)
	);
	let send = node_b.onchain_payment().send_to_address(&address, 50_000, None, None).unwrap();
	wait_for_tx(&electrsd.client, send).await;
	let inputs: serde_json::Value =
		bitcoind.client.call("getrawtransaction", &[json!(send.to_string()), json!(true)]).unwrap();
	let spent: Vec<(String, u64)> = inputs["vin"]
		.as_array()
		.unwrap()
		.iter()
		.map(|input| (input["txid"].as_str().unwrap().to_string(), input["vout"].as_u64().unwrap()))
		.collect();
	assert_eq!(spent, [(other_coin.txid.to_string(), u64::from(other_coin.vout))]);

	let (_lagging, lagging_electrsd) = lagging_backend(&bitcoind).await;
	esplora.read_from(&lagging_electrsd);
	node_b.sync_wallets().unwrap();
	let unspent = node_b.onchain_payment().list_unspent();
	assert!(unspent.iter().all(|u| u.outpoint != other_coin && u.outpoint.txid != round));

	// bdk keeps a transaction evicted if seen again within its eviction's second
	// (`crates/chain/src/tx_graph.rs:1225` at `1028b3f`).
	esplora.read_from(&electrsd);
	tokio::time::sleep(Duration::from_secs(1)).await;
	node_b.sync_wallets().unwrap();
	assert!(node_b.onchain_payment().list_unspent().iter().any(|u| u.outpoint.txid == round));
	node_b.onchain_payment().send_to_address(&address, 1_200_000, None, None).unwrap();
}

/// A locked inbound splice a lagging sync evicted keeps its inputs locked across a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_restart_keeps_the_inputs_of_a_locked_splice_a_lagging_sync_evicted_locked() {
	do_test_a_restart_keeps_an_evicted_locked_splices_inputs(false).await;
}

/// The same splice, when the restart also finds the record of who holds the locks broken: nothing
/// LDK lists names its inputs any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_promoted_unconfirmed_splice_keeps_its_inputs_through_a_rebuild() {
	do_test_a_restart_keeps_an_evicted_locked_splices_inputs(true).await;
}

async fn do_test_a_restart_keeps_an_evicted_locked_splices_inputs(break_record: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora = SplitEsplora::start(&electrsd);
	let mut config_a = random_config();
	config_a.node_config.inbound_splice_min_depth = Some(0);
	let node_a = setup_node(&TestChainSource::Esplora(&electrsd), config_a);
	let mut config_b = random_config();
	config_b.node_config.outbound_splice_min_depth = Some(0);
	let store_b = TestSyncStore::new(config_b.node_config.storage_dir_path.clone().into());
	let node_b = setup_node_on_esplora_url(
		&electrsd,
		esplora.url.clone(),
		config_b.clone(),
		store_b.clone(),
	);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![node_b.onchain_payment().new_address().unwrap()],
		Amount::from_sat(1_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	let unspent = node_b.onchain_payment().list_unspent();
	assert_eq!(unspent.len(), 1);
	let deposit = unspent[0].outpoint;

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 300_000, None, None, UserSpliceId(0))
		.unwrap();
	let round = expect_splice_negotiated_event!(node_b, node_a.node_id()).txid;
	wait_for_tx(&electrsd.client, round).await;
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	wait_for_unspent(&node_b, |unspent| unspent.iter().any(|u| u.outpoint.txid == round)).await;

	let (_lagging, lagging_electrsd) = lagging_backend(&bitcoind).await;
	esplora.read_from(&lagging_electrsd);
	node_b.sync_wallets().unwrap();
	let listed = |node: &TestNode| {
		node.onchain_payment().list_unspent().into_iter().find(|u| u.outpoint == deposit)
	};
	assert!(listed(&node_b).expect("the evicted round's deposit").is_locked);

	node_b.stop().unwrap();
	drop(node_b);
	if break_record {
		break_input_owners_record(&store_b).await;
	}
	let node_b = setup_node_on_esplora_url(&electrsd, esplora.url.clone(), config_b, store_b);

	assert!(listed(&node_b).expect("the evicted round's deposit").is_locked);
	assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, 0);
	let address = node_a.onchain_payment().new_address().unwrap();
	assert_eq!(
		node_b.onchain_payment().send_to_address(&address, 100_000, None, None),
		Err(NodeError::InsufficientFunds)
	);

	esplora.read_from(&electrsd);
	tokio::time::sleep(Duration::from_secs(1)).await;
	node_b.sync_wallets().unwrap();
	assert!(listed(&node_b).is_none());
	assert!(node_b.onchain_payment().list_unspent().iter().any(|u| u.outpoint.txid == round));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_details_report_a_pending_splice_and_its_confirmations() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, true);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 500_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_channels()[0].splice_details, None);

	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	node_b
		.splice_in(
			&user_channel_id_b,
			node_a.node_id(),
			200_000,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	let details = node_b.list_channels().remove(0).splice_details.expect("a pending splice");
	assert_eq!(details.confirmed_candidate, None);
	assert_eq!(details.received_splice_locked_txid, None);
	assert_eq!(details.candidates.len(), 1);
	let candidate = &details.candidates[0];
	match &candidate.status {
		SpliceCandidateStatus::Negotiated { txid, .. } => assert_eq!(*txid, splice_txo.txid),
		status => panic!("unexpected status {status:?}"),
	}
	let contribution = candidate.contribution.as_ref().expect("node_b contributed");
	match contribution.parameters {
		SpliceParameters::In { amount_sats } => assert!(amount_sats >= 200_000),
		ref parameters => panic!("unexpected parameters {parameters:?}"),
	}
	assert_eq!(contribution.feerate_sat_per_kwu, fee_rate.to_sat_per_kwu());
	assert!(contribution.estimated_fee_sats > 0);

	let details_a = node_a.list_channels().remove(0).splice_details.expect("a pending splice");
	assert_eq!(details_a.candidates.len(), 1);
	assert_eq!(details_a.candidates[0].contribution, None);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let details = node_b.list_channels().remove(0).splice_details.expect("a pending splice");
	let confirmed = details.confirmed_candidate.expect("the splice confirmed");
	assert_eq!(confirmed.txid, splice_txo.txid);
	assert_eq!(confirmed.confirmations, 1);
	assert!(confirmed.confirmations_required > 1);
	assert!(!confirmed.splice_locked_sent);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_b.list_channels()[0].funding_txo, Some(splice_txo));
	assert_eq!(node_b.list_channels()[0].splice_details, None);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_bump_fee_does_not_spend_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// node_b needs on-chain funds of its own to accept an anchor channel.
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Funding the channel with all of its funds leaves node_a with only the anchor reserve
	// on-chain, less 1 sat of fee rounding, which is all of the reserve `list_balances` reports.
	open_channel_with_all(&node_a, &node_b, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let anchor_reserve_sat = 25_000;
	let balances = node_a.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, anchor_reserve_sat - 1);
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sat - 1);

	// Give node_a a coin half the anchor reserve short of all the channel lets us withdraw, fee
	// included. Together with the reserve, it can fund the withdrawal from the wallet, but only by
	// spending half of the reserve.
	let withdrawal_budget_sat = node_a.list_channels()[0].next_splice_out_maximum_sat;
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(withdrawal_budget_sat - anchor_reserve_sat / 2),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Withdrawing the maximum leaves no channel balance for a higher fee, so a bump funds the
	// withdrawal and fees from node_a's wallet instead.
	let fee_rate = FeeRate::from_sat_per_kwu(1_000);
	let address = bitcoind.client.new_address().expect("failed to get new address");
	node_a
		.splice_out_max(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			Some(fee_rate.into()),
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let original_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let original_tx = electrsd.client.transaction_get(&original_txo.txid).unwrap();
	assert_eq!(original_tx.input.len(), 1, "the splice-out spent wallet inputs");
	let withdrawal = original_tx
		.output
		.iter()
		.find(|output| output.script_pubkey == address.script_pubkey())
		.expect("the splice-out pays the address")
		.clone();
	let spendable_sat = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(
		spendable_sat < withdrawal.value.to_sat(),
		"{spendable_sat} sats spendable fund a withdrawal of {} sats",
		withdrawal.value.to_sat()
	);

	let bump_fee_rate = FeeRate::from_sat_per_kwu(1_200);
	assert_eq!(
		node_a.bump_channel_funding_fee(
			&user_channel_id_a,
			node_b.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None
		),
		Err(NodeError::ChannelSplicingFailed)
	);

	// Coin selection locked the inputs of the rejected replacement, which must be released again.
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, spendable_sat);

	// Once another coin confirms, while the splice transaction stays in the mempool, the same bump
	// fits next to the reserve.
	let coin_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		Amount::from_sat(anchor_reserve_sat),
	)
	.await;
	let coin_tx_hex: String = bitcoind
		.client
		.call::<serde_json::Value>("getrawtransaction", &[json!(coin_txid.to_string())])
		.unwrap()
		.as_str()
		.unwrap()
		.to_string();
	mine_block_with(&bitcoind, &electrsd, &[coin_tx_hex]).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	node_a
		.bump_channel_funding_fee(
			&user_channel_id_a,
			node_b.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None,
		)
		.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_ne!(rbf_txo, original_txo, "RBF should produce a different funding txo");
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;

	// The replacement pays the same withdrawal, now from node_a's wallet.
	let rbf_tx = electrsd.client.transaction_get(&rbf_txo.txid).unwrap();
	assert!(rbf_tx.input.len() > 1, "the replacement spent no wallet inputs");
	assert!(rbf_tx.output.contains(&withdrawal));

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_a.list_channels()[0].funding_txo, Some(rbf_txo));

	let balances = node_a.list_balances();
	assert!(
		balances.total_onchain_balance_sats >= anchor_reserve_sat,
		"the splice transaction left {}sats on-chain, less than the {}sats anchor reserve",
		balances.total_onchain_balance_sats,
		anchor_reserve_sat,
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_bump_fee_retains_anchor_reserve() {
	let default_reserve_sats = AnchorChannelsConfig::default().per_channel_reserve_sats;
	run_splice_in_with_all_bump_fee_test(Some(default_reserve_sats)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_bump_fee_retains_dust_limit_anchor_reserve() {
	run_splice_in_with_all_bump_fee_test(Some(546)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_bump_fee_without_anchor_reserve() {
	run_splice_in_with_all_bump_fee_test(None).await;
}

/// Splices all of node_b's on-chain funds into a channel and then fee-bumps the splice. The
/// contribution spends every confirmed UTXO in full, so the bump is paid by adding less to the
/// channel: with an anchor reserve of `per_channel_reserve_sats`, the reserve stays on-chain
/// untouched; without one, the bump still succeeds even though there is no change output to pay
/// it from.
async fn run_splice_in_with_all_bump_fee_test(per_channel_reserve_sats: Option<u64>) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = match per_channel_reserve_sats {
		Some(reserve_sats) => {
			let node_a = setup_node(&chain_source, random_config());
			let mut config_b = random_config();
			config_b.node_config.anchor_channels_config.per_channel_reserve_sats = reserve_sats;
			let node_b = setup_node(&chain_source, config_b);
			(node_a, node_b)
		},
		None => setup_two_nodes(&chain_source, false, true),
	};

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so node_b's premine stays untouched for the splice-in.
	let channel_amount_sat = 1_000_000;
	open_channel(&node_a, &node_b, channel_amount_sat, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let balances_before = node_b.list_balances();
	let anchor_reserve_sats = balances_before.total_anchor_channels_reserve_sats;
	assert_eq!(anchor_reserve_sats, per_channel_reserve_sats.unwrap_or(0));
	assert_eq!(balances_before.total_onchain_balance_sats, premine_amount_sat);

	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			None,
			None,
			Vec::new(),
			UserSpliceId(0),
		)
		.unwrap();

	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, original_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Everything but the anchor reserve and the fee was added to the channel.
	let payment_id = funding_payment(&node_b, original_txo.txid).id;
	let original = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	assert_eq!(original.direction, PaymentDirection::Outbound);
	let original_amount_msat = original.amount_msat.expect("splice payment has an amount");
	let original_fee_msat = original.fee_paid_msat.expect("splice payment has a fee");
	assert_eq!(
		original_amount_msat + original_fee_msat,
		(premine_amount_sat - anchor_reserve_sats) * 1000,
	);

	node_b
		.bump_channel_funding_fee(&user_channel_id_b, node_a.node_id(), None, None, None)
		.unwrap();

	let rbf_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(original_txo, rbf_txo, "RBF should produce a different funding txo");
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, rbf_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// The higher fee is paid by adding less to the channel, not out of the anchor reserve.
	let bumped = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	let bumped_amount_msat = bumped.amount_msat.expect("splice payment has an amount");
	let bumped_fee_msat = bumped.fee_paid_msat.expect("splice payment has a fee");
	assert!(bumped_fee_msat > original_fee_msat, "RBF should pay a higher fee");
	assert_eq!(original_amount_msat - bumped_amount_msat, bumped_fee_msat - original_fee_msat);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let channels = node_b.list_channels();
	assert_eq!(channels.len(), 1);
	assert_eq!(channels[0].funding_txo, Some(rbf_txo));
	assert_eq!(channels[0].channel_value_sats, channel_amount_sat + bumped_amount_msat / 1000);

	let payment = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert_eq!(payment.amount_msat, Some(bumped_amount_msat));
	assert_eq!(payment.fee_paid_msat, Some(bumped_fee_msat));

	// The anchor reserve is all that remains on-chain, in full.
	let balances = node_b.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, anchor_reserve_sats);
	assert_eq!(balances.spendable_onchain_balance_sats, 0);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Splices all of node_b's on-chain funds into a channel from a coin that covers the fee with
/// little more than dust to spare, then fee-bumps the splice after a new coin confirmed in the
/// meantime. Paid from the same inputs, the bump would leave less than dust to add to the channel,
/// so it has to be rebuilt from all confirmed funds: the first round's inputs and the new coin.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_bump_fee_leaving_dust_adds_new_coins() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// Sized as in `splice_in_with_all_bump_fee_leaving_dust_fails`: beyond the anchor reserve,
	// node_b's first coin leaves about 1_000 sats to splice in at `fee_rate`, while a bump to 1.5
	// times `fee_rate` paid from it would leave only a few.
	let anchor_reserve_sats = node_b.config().anchor_channels_config.per_channel_reserve_sats;
	let fee_rate = FeeRate::from_sat_per_kwu(2_000);
	let first_coin_amount_sat = anchor_reserve_sats + 3_050;

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![address_b],
		Amount::from_sat(first_coin_amount_sat),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so node_b's coin stays untouched for the splice-in, and pushes
	// node_b a balance above the channel reserve, which the little the splice adds would not reach.
	let channel_amount_sat = 1_000_000;
	open_channel_push_amt(
		&node_a,
		&node_b,
		channel_amount_sat,
		Some(100_000_000),
		false,
		&electrsd,
	)
	.await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let balances = node_b.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, first_coin_amount_sat);
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sats);

	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			Vec::new(),
			UserSpliceId(5),
		)
		.unwrap();

	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, original_txo.txid).await;

	// A new coin confirms while the splice transaction stays in the mempool.
	let coin_amount_sat = 200_000;
	let coin_address = node_b.onchain_payment().new_address().unwrap();
	let coin_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![coin_address],
		Amount::from_sat(coin_amount_sat),
	)
	.await;
	let coin_tx_hex: String = bitcoind
		.client
		.call::<serde_json::Value>("getrawtransaction", &[json!(coin_txid.to_string())])
		.unwrap()
		.as_str()
		.unwrap()
		.to_string();
	mine_block_with(&bitcoind, &electrsd, &[coin_tx_hex]).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let payment_id = funding_payment(&node_b, original_txo.txid).id;
	let original = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	let original_amount_msat = original.amount_msat.expect("splice payment has an amount");
	let original_fee_msat = original.fee_paid_msat.expect("splice payment has a fee");
	assert_eq!(
		original_amount_msat + original_fee_msat,
		(first_coin_amount_sat - anchor_reserve_sats) * 1000,
	);

	// At the pending splice's maximum feerate, paying the bump from the same inputs would leave
	// less than dust to add to the channel.
	let bump_fee_rate = FeeRate::from_sat_per_kwu(3_000);
	let bump = node_b
		.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None,
		)
		.unwrap();
	// The rebuilt splice continues the bumped splice's id.
	assert_eq!(bump.user_splice_id, Some(UserSpliceId(5)));

	let rbf_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(original_txo, rbf_txo, "RBF should produce a different funding txo");
	wait_for_tx(&electrsd.client, rbf_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, rbf_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// The bump spends the new coin on top of the first round's inputs, so it adds more to the
	// channel despite the higher fee.
	let rbf_tx = electrsd.client.transaction_get(&rbf_txo.txid).unwrap();
	assert!(
		rbf_tx.input.iter().any(|input| input.previous_output.txid == coin_txid),
		"the bump did not spend the new coin"
	);
	let bumped = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	let bumped_amount_msat = bumped.amount_msat.expect("splice payment has an amount");
	let bumped_fee_msat = bumped.fee_paid_msat.expect("splice payment has a fee");
	assert!(bumped_fee_msat > original_fee_msat, "RBF should pay a higher fee");
	assert!(bumped_amount_msat > original_amount_msat, "the new coin was not added");
	assert_eq!(
		bumped_amount_msat + bumped_fee_msat,
		(first_coin_amount_sat + coin_amount_sat - anchor_reserve_sats) * 1000,
	);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let channels = node_b.list_channels();
	assert_eq!(channels.len(), 1);
	assert_eq!(channels[0].funding_txo, Some(rbf_txo));
	assert_eq!(channels[0].channel_value_sats, channel_amount_sat + bumped_amount_msat / 1000);
	assert_splice_pays_fee_rate(&node_b, &electrsd.client, rbf_txo.txid, bump_fee_rate);

	let payment = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert_eq!(payment.amount_msat, Some(bumped_amount_msat));
	assert_eq!(payment.fee_paid_msat, Some(bumped_fee_msat));

	// The anchor reserve is all that remains on-chain, in full.
	let balances = node_b.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, anchor_reserve_sats);
	assert_eq!(balances.spendable_onchain_balance_sats, 0);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Splices all of node_b's on-chain funds into a channel from a coin that covers the fee with
/// little more than dust to spare, then fee-bumps the splice to its maximum feerate. Paid from the
/// same inputs, the bump would leave less than dust to add to the channel, which LDK does not
/// check for: the bump fails instead, and the pending splice confirms as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_bump_fee_leaving_dust_fails() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// The splice transaction weighs about 1_000 weight units, so at `fee_rate` it pays about
	// 2_000 sats in fees. Beyond the anchor reserve for the one channel, node_b's coin then leaves
	// about 1_000 sats to splice in, above dust, while a bump to 1.5 times `fee_rate`, the most a
	// bump may pay, would leave only a few.
	let anchor_reserve_sats = node_b.config().anchor_channels_config.per_channel_reserve_sats;
	let fee_rate = FeeRate::from_sat_per_kwu(2_000);
	let coin_amount_sat = anchor_reserve_sats + 3_050;

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![address_b],
		Amount::from_sat(coin_amount_sat),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so node_b's coin stays untouched for the splice-in, and pushes
	// node_b a balance above the channel reserve, which the little the splice adds would not reach.
	let channel_amount_sat = 1_000_000;
	open_channel_push_amt(
		&node_a,
		&node_b,
		channel_amount_sat,
		Some(100_000_000),
		false,
		&electrsd,
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let balances = node_b.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, coin_amount_sat);
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sats);

	node_b
		.splice_in_with_all(
			&user_channel_id_b,
			node_a.node_id(),
			Some(fee_rate.into()),
			None,
			Vec::new(),
			UserSpliceId(0),
		)
		.unwrap();
	let original_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, original_txo.txid).await;
	wait_for_classified_funding_payment(&node_b, original_txo.txid).await;

	let payment_id = funding_payment(&node_b, original_txo.txid).id;
	let original = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	let original_amount_sat = original.amount_msat.expect("splice payment has an amount") / 1000;
	let original_fee_sat = original.fee_paid_msat.expect("splice payment has a fee") / 1000;
	assert_eq!(original_amount_sat + original_fee_sat, coin_amount_sat - anchor_reserve_sats);
	// The same inputs can pay half the fee more only by adding less than dust to the channel.
	assert!(original_amount_sat >= 546, "the splice added dust: {original_amount_sat} sats");
	assert!(
		original_amount_sat < 546 + original_fee_sat / 2,
		"the bump could still add dust: {original_amount_sat} sats after a fee of {original_fee_sat}"
	);

	// At the pending splice's maximum feerate, LDK pays the bump from the same inputs.
	let bump_fee_rate = FeeRate::from_sat_per_kwu(3_000);
	assert_eq!(
		node_b.bump_channel_funding_fee(
			&user_channel_id_b,
			node_a.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None
		),
		Err(NodeError::InsufficientFunds)
	);
	let payment = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	assert_eq!(payment.status, PaymentStatus::Pending);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let channels = node_b.list_channels();
	assert_eq!(channels.len(), 1);
	assert_eq!(channels[0].funding_txo, Some(original_txo));
	assert_eq!(channels[0].channel_value_sats, channel_amount_sat + original_amount_sat);

	let payment = node_b.payment(&payment_id).unwrap().expect("splice payment exists");
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert_eq!(payment.amount_msat, Some(original_amount_sat * 1000));

	// The anchor reserve is all that remains on-chain, in full.
	let balances = node_b.list_balances();
	assert_eq!(balances.total_onchain_balance_sats, anchor_reserve_sats);
	assert_eq!(balances.spendable_onchain_balance_sats, 0);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn funding_payment_graduates_without_channel_ready() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a funds the channel, so it holds the funding payment. `open_channel` drains only the
	// `ChannelPending` events, leaving any `ChannelReady` queued and undrained.
	let funding_txo = open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;

	// Mine past `ANTI_REORG_DELAY` and sync only node_a. node_b stays behind, so it cannot yet
	// send `channel_ready` and node_a therefore cannot have emitted a `ChannelReady` event — any
	// graduation below must come from wallet sync alone.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();

	// The funding payment is `Succeeded` purely from wallet sync reaching `ANTI_REORG_DELAY`
	// confirmations, asserted before draining any LDK event — so graduation is not driven by the
	// Lightning `ChannelReady` signal.
	let payment = funding_payment(&node_a, funding_txo.txid);
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	match payment.kind {
		PaymentKind::Onchain {
			txid,
			status: ConfirmationStatus::Confirmed { .. },
			tx_type: Some(TransactionType::Funding { .. }),
		} => assert_eq!(txid, funding_txo.txid),
		ref other => panic!("expected Onchain Confirmed funding payment, got {:?}", other),
	}

	// Let node_b catch up so the channel completes; the `ChannelReady` events follow the
	// already-`Succeeded` payment rather than driving it.
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_payment_reorged_to_unconfirmed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// node_b splices in, recording a funding payment it contributed to.
	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;
	// node_b recorded what the splice's transaction is when signing it, so the sync below files it
	// as a funding payment and exercises a funding payment's reorg rather than a generic on-chain
	// payment's.
	wait_for_classified_funding_payment(&node_b, splice_txo.txid).await;

	// Confirm the splice with a single block — confirmed, but short of `ANTI_REORG_DELAY`, so the
	// payment is `Confirmed`/`Pending` rather than graduated.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();

	let payment = funding_payment(&node_b, splice_txo.txid);
	let payment_id = payment.id;
	assert_eq!(payment.status, PaymentStatus::Pending);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain { status: ConfirmationStatus::Confirmed { .. }, .. }
	));

	// Reorg the splice transaction out by replacing its block with a longer, transaction-free chain.
	let original_height =
		bitcoind.client.get_blockchain_info().expect("failed to get blockchain info").blocks;
	invalidate_blocks(&bitcoind.client, 1);
	let replacement_address = bitcoind.client.new_address().expect("failed to get new address");
	for _ in 0..2 {
		let _res: serde_json::Value = bitcoind
			.client
			.call("generateblock", &[json!(replacement_address.to_string()), json!([])])
			.expect("failed to generate empty block");
	}
	wait_for_block(&bitcoind.client, &electrsd.client, original_height as usize + 1).await;
	node_b.sync_wallets().unwrap();

	// The funding payment returns to `Unconfirmed` and stays `Pending`, exercising the
	// `TxUnconfirmed` arm for a funding payment.
	let payment = node_b.payment(&payment_id).unwrap().expect("splice payment still exists");
	assert_eq!(payment.status, PaymentStatus::Pending);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain { status: ConfirmationStatus::Unconfirmed, .. }
	));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_rbf_joins_counterparty_splice() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// node_b (which didn't fund the channel open, so holds the on-chain balance) initiates a
	// splice-in; node_a does not contribute to this first candidate.
	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let counterparty_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, counterparty_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// node_a contributes to the pending splice via RBF. Before honoring the funding template's RBF
	// minimum feerate, this was rejected with FeeRateBelowRbfMinimum because node_a's funding
	// feerate estimate sat below the minimum required to replace the in-flight transaction.
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 100_000, None, None, UserSpliceId(0))
		.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(counterparty_txo, rbf_txo, "node_a's RBF should produce a different funding txo");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Builds and starts a node over a [`ContendedStore`], whose writes — all of them, or only those
/// to the primary namespace in `serialized` and, when it has one, its key — a test holds back
/// by taking the store's `serializer` write lock, logging into a [`CollectingLogWriter`].
fn setup_contended_node(
	chain_source: &TestChainSource, config: TestConfig, serialized: Option<(&str, Option<&str>)>,
) -> (TestNode, ContendedStore, Arc<CollectingLogWriter>) {
	let store = ContendedStore::new(serialized);
	let (node, logs) = build_contended_node(chain_source, config, &store);
	node.start().unwrap();
	(node, store, logs)
}

/// Builds a node over `store` without starting it, logging into a [`CollectingLogWriter`].
fn build_contended_node(
	chain_source: &TestChainSource, mut config: TestConfig, store: &ContendedStore,
) -> (TestNode, Arc<CollectingLogWriter>) {
	let logs = Arc::new(CollectingLogWriter::new());
	config.log_writer = TestLogWriter::Custom(logs.clone());
	setup_builder!(builder, config.node_config);
	common::configure_chain_source(chain_source, &mut builder, &config);
	if let TestLogWriter::Custom(writer) = &config.log_writer {
		builder.set_custom_logger(Arc::clone(writer));
	}
	(builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap(), logs)
}

/// Has `node_b` fund a channel to `node_a` and a splice into it, leaving `node_a` to join that
/// pending splice. `node_a` gets one small UTXO and `node_b` one large one; `node_b` opens the
/// channel and splices in from its change. A `splice_in` by `node_a` then joins the pending splice
/// as an RBF round it initiates, whose contributed input value — the shared funding, which the
/// initiator counts as its own, plus `node_a`'s UTXO — is the smaller, so `node_a` sends its
/// `tx_signatures` first. The same holds for a `splice_out` by `node_a`, which needs `push_msat` to
/// leave it a balance. Returns `node_a`'s id for the channel and the txid of `node_b`'s round.
async fn open_and_splice_from_counterparty(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, node_b: &TestNode,
	push_msat: Option<u64>,
) -> (UserChannelId, Txid) {
	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(1_000_000),
	)
	.await;
	let address_b = node_b.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![address_b],
		Amount::from_sat(10_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel_push_amt(node_b, node_a, 500_000, push_msat, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let counterparty_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, counterparty_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	(user_channel_id_a, counterparty_txo.txid)
}

/// Reconnects `node_b` to `node_a` without persisting `node_a` as a peer, so that `node_b` stays
/// disconnected once `node_a` disconnects it. A node persists a peer it opens a channel to, and
/// reconnects to a persisted peer on its own every `PEER_RECONNECTION_INTERVAL`.
async fn reconnect_unpersisted(node_a: &TestNode, node_b: &TestNode) {
	node_b.disconnect(node_a.node_id()).unwrap();
	let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
	while node_a
		.list_peers()
		.iter()
		.any(|peer| peer.node_id == node_b.node_id() && peer.is_connected)
	{
		assert!(tokio::time::Instant::now() < deadline, "node A still lists node B as connected");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	let node_addr_a = node_a.listening_addresses().unwrap().first().unwrap().clone();
	node_b.connect(node_a.node_id(), node_addr_a, false).unwrap();
	assert!(
		node_b
			.list_peers()
			.iter()
			.all(|peer| peer.node_id != node_a.node_id() || !peer.is_persisted),
		"node B would reconnect to node A on its own"
	);
}

/// The transaction of the only splice round `logs` show the node having recorded at signing. A
/// round is recorded before it is signed, so this identifies the round before it is broadcast or
/// seen by any wallet — before there is a payment record to read it from. A round the node did
/// not contribute to is not recorded and so does not appear here.
fn only_signed_round_txid(logs: &CollectingLogWriter) -> Txid {
	let prefix = format!("{} ", RECORDED_SIGNED_ROUND);
	let mut txids = logs.lines().into_iter().filter_map(|line| {
		let rest = line.strip_prefix(&prefix)?;
		Txid::from_str(rest.split(' ').next()?).ok()
	});
	let txid = txids.next().expect("no signed splice round recorded");
	assert_eq!(txids.next(), None, "more than one signed splice round recorded");
	txid
}

/// `node`'s payment for the funding transaction `funding_txid`, which it must have recorded.
/// Funding records are keyed by a random id generated at creation, so they are found through their
/// transaction history rather than by deriving an id from a txid.
fn funding_payment(node: &TestNode, funding_txid: Txid) -> PaymentDetails {
	node.list_all_payments()
		.into_iter()
		.find(|p| matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == funding_txid))
		.unwrap_or_else(|| panic!("no payment recorded for funding transaction {}", funding_txid))
}

/// The transaction `txid` once bitcoind accepted it and electrs serves it.
async fn wait_for_transaction(bitcoind: &BitcoinD, electrsd: &ElectrsD, txid: Txid) -> Transaction {
	wait_for_tx(&electrsd.client, txid).await;
	decode_transaction(&raw_transaction_hex(bitcoind, txid))
		.expect("bitcoind served bytes that do not encode a transaction")
}

/// The transaction `hex` encodes, if it encodes one.
fn decode_transaction(hex: &str) -> Option<Transaction> {
	Vec::<u8>::from_hex(hex)
		.ok()
		.and_then(|bytes| bitcoin::consensus::encode::deserialize::<Transaction>(&bytes).ok())
}

/// A commitment transaction of the channel funded by `funding_txo`, once it is in bitcoind's
/// mempool. A splice round spending the same funding may sit there, which the commitment replaces
/// only once that round is deprioritised, see [`deprioritise_transaction`].
async fn wait_for_commitment(bitcoind: &BitcoinD, funding_txo: bitcoin::OutPoint) -> Transaction {
	let poll = async {
		loop {
			let mempool: Vec<String> =
				bitcoind.client.call("getrawmempool", &[]).expect("failed to list the mempool");
			for txid in mempool {
				// The transaction may leave the mempool between the two calls.
				let hex: Result<String, _> =
					bitcoind.client.call("getrawtransaction", &[json!(txid)]);
				if let Some(tx) = hex
					.ok()
					.and_then(|hex| decode_transaction(&hex))
					.filter(|tx| is_commitment(tx, funding_txo))
				{
					return tx;
				}
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	};
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
		.await
		.unwrap_or_else(|_| panic!("timed out waiting for the commitment to be broadcast"))
}

/// Has bitcoind count the fee of the mempool transaction `txid` as far below zero, so that a
/// transaction conflicting with it replaces it however little it pays: the replacement checks
/// compare against the modified fee. Lets a test take a transaction from the mempool that bitcoind
/// would otherwise refuse — a commitment transaction while a splice round spending the same funding
/// sits there, or a splice round paying little more than the round it joins.
fn deprioritise_transaction(bitcoind: &BitcoinD, txid: Txid) {
	let _: bool = bitcoind
		.client
		.call("prioritisetransaction", &[json!(txid.to_string()), json!(0), json!(-100_000_000i64)])
		.expect("failed to deprioritise the transaction");
}

/// Whether `tx` spends `outpoint`.
fn spends(tx: &Transaction, outpoint: bitcoin::OutPoint) -> bool {
	tx.input.iter().any(|input| input.previous_output == outpoint)
}

/// Whether `tx` is a commitment transaction of the channel funded by `funding_txo`: it spends the
/// funding, and the upper byte of its locktime is the 0x20 BOLT 3 prescribes, where a splice round
/// spending the same funding carries a block height.
fn is_commitment(tx: &Transaction, funding_txo: bitcoin::OutPoint) -> bool {
	spends(tx, funding_txo) && tx.lock_time.to_consensus_u32() >> 24 == 0x20
}

/// Mines a block containing `tx`, whatever is in the mempool — a transaction conflicting with it
/// may sit there, which the block then evicts.
fn mine_transaction(bitcoind: &BitcoinD, tx: &Transaction) {
	let address = bitcoind.client.new_address().expect("failed to get new address");
	let hex = bitcoin::consensus::encode::serialize_hex(tx);
	let _: serde_json::Value = bitcoind
		.client
		.call("generateblock", &[json!(address.to_string()), json!([hex])])
		.expect("failed to mine the transaction");
}

/// The raw transaction `txid`, as bitcoind has it.
fn raw_transaction_hex(bitcoind: &BitcoinD, txid: Txid) -> String {
	bitcoind
		.client
		.call("getrawtransaction", &[json!(txid.to_string())])
		.expect("failed to fetch the transaction")
}

/// Mines a block containing the transactions `hexes` encode and nothing else — an empty block
/// for none — whatever is in the mempool, and waits for electrs to see it.
async fn mine_block_with(bitcoind: &BitcoinD, electrsd: &ElectrsD, hexes: &[String]) {
	let height =
		bitcoind.client.get_blockchain_info().expect("failed to get blockchain info").blocks
			as usize;
	let address = bitcoind.client.new_address().expect("failed to get new address");
	let _: serde_json::Value = bitcoind
		.client
		.call("generateblock", &[json!(address.to_string()), json!(hexes)])
		.expect("failed to mine the block");
	wait_for_block(&bitcoind.client, &electrsd.client, height + 1).await;
}

/// Waits for `node` to have no peer left, connected or known: a peer's leaving is handled after
/// the connection drops.
async fn wait_for_no_peers(node: &TestNode) {
	let poll = async {
		while !node.list_peers().is_empty() {
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	};
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), poll)
		.await
		.expect("timed out waiting for the node's peers to leave");
}

/// A channel with two broadcast rounds of one splice, as [`open_and_join_counterparty_splice`]
/// leaves it.
struct TwoRoundSplice {
	user_channel_id_a: UserChannelId,
	/// The round node B initiated, which node A did not contribute to.
	first_txid: Txid,
	first_tx: Transaction,
	/// The round node A initiated to join the splice, replacing the first.
	rbf_txid: Txid,
	rbf_tx: Transaction,
}

/// Funds both nodes, has `node_a` open a channel to `node_b`, `node_b` splice into it, and `node_a`
/// join that splice with a fee-bumping round of its own, as
/// [`splice_in_rbf_joins_counterparty_splice`] does. Both rounds are broadcast, so both are in
/// `node_a`'s record of the splice, and both are returned in full so either can be mined: the first
/// round is deprioritised so that the mempool takes the joining round, which pays little more.
async fn open_and_join_counterparty_splice(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, node_b: &TestNode,
) -> TwoRoundSplice {
	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(node_a, node_b, 4_000_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let first_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	let first_tx = wait_for_transaction(bitcoind, electrsd, first_txo.txid).await;
	wait_for_classified_funding_payment(node_b, first_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	deprioritise_transaction(bitcoind, first_txo.txid);
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 100_000, None, None, UserSpliceId(0))
		.unwrap();
	let rbf_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_ne!(first_txo, rbf_txo, "node A's round should replace node B's");
	let rbf_tx = wait_for_transaction(bitcoind, electrsd, rbf_txo.txid).await;
	wait_for_classified_funding_payment(node_a, rbf_txo.txid).await;
	wait_for_classified_funding_payment(node_b, rbf_txo.txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	TwoRoundSplice {
		user_channel_id_a,
		first_txid: first_txo.txid,
		first_tx,
		rbf_txid: rbf_txo.txid,
		rbf_tx,
	}
}

/// Builds and starts a node logging into a [`CollectingLogWriter`].
fn setup_logged_node(
	chain_source: &TestChainSource, mut config: TestConfig,
) -> (TestNode, Arc<CollectingLogWriter>) {
	let logs = Arc::new(CollectingLogWriter::new());
	config.log_writer = TestLogWriter::Custom(logs.clone());
	(setup_node(chain_source, config), logs)
}

/// Logged by a node once it has signed a splice round of its own.
const SIGNED_FUNDING: &str = "Signed funding transaction for channel";
/// Logged by a node as it records a splice round it is about to sign, followed by the round's
/// transaction id.
const RECORDED_SIGNED_ROUND: &str = "Recorded signed splice funding";
/// Logged by a node once LDK reports a splice round it recorded when signing negotiated, and the
/// round's funding payment no longer awaits its broadcast.
const ROUND_MARKED_BROADCAST: &str = "Marked splice round";
/// Logged by LDK's channel manager as it hands a fully signed splice round to the broadcaster.
const BROADCAST_FUNDING: &str = "Broadcasting interactively funded transaction with txid";
/// Logged by LDK's peer handler when the counterparty's `tx_signatures` arrive.
const RECEIVED_TX_SIGNATURES: &str = "Received message TxSignatures";
/// Logged by LDK's peer handler when the counterparty's `commitment_signed` arrives.
const RECEIVED_COMMITMENT_SIGNED: &str = "Received message CommitmentSigned";
/// Logged by a node as it leaves a funding payment on a round of its own that can still confirm
/// while resolving the channel's funding payments, at a promotion or at the close.
const ROUND_CAN_STILL_CONFIRM: &str = "of ours can still confirm";
/// Logged by a node as it fails a funding payment none of whose rounds can confirm anymore.
const NO_ROUND_CAN_CONFIRM: &str = "no round of ours can confirm";
/// Logged by a node as it drops a signed round that was never broadcast.
const DROPPED_ABANDONED_ROUND: &str = "Dropped abandoned splice round(s)";
/// Logged by a node as it resolves a funding payment of a closed channel by the rounds the
/// channel's monitor watches, however it does: at `ChannelClosed`, and for a round LDK discards
/// after the close.
const CLOSED_CHANNEL_PAYMENT_RESOLVED: &str = "of closed channel";
/// Logged by a node as it resolves a funding payment of an open channel by the rounds LDK still
/// tracks once it promoted a splice round to the channel's funding, however it does.
const PROMOTED_ROUND_PAYMENT_RESOLVED: &str = "once splice round";
/// Logged by a node as it returns the addresses of a contribution LDK discarded to the wallet.
const RECLAIMED_ADDRESSES: &str = "Reclaiming unused wallet state from channel";
/// Logged by a node once it has decided the funding payments of a closed channel by the rounds the
/// channel's monitor watches, at `ChannelClosed` and for a round LDK discards after the close.
/// Unlike [`CLOSED_CHANNEL_PAYMENT_RESOLVED`], logged whatever was found, so also when no payment
/// of the channel is left to resolve.
const CLOSED_CHANNEL_ROUNDS_RESOLVED: &str = "round(s) its monitor watches";

/// A splice round this node signed keeps its place in the channel's recorded splice history when
/// the channel closes before the counterparty's `tx_signatures` arrive, if the channel's monitor
/// watches the round. The monitor does so from the counterparty's `commitment_signed` on, and this
/// node's signatures cannot have left before that message, so the counterparty may have the fully
/// signed transaction and broadcast it. Taking the round back at `ChannelClosed` — as the handler
/// did for every round but the channel's last funding — left such a broadcast to resurface as an
/// untyped payment. The sibling
/// [`signed_splice_round_the_monitor_does_not_watch_is_dropped_at_close`] shows the same close
/// dropping a round the monitor never watched, so this is a decision the close makes, not one it
/// never reaches.
///
/// The state is reached by holding back store writes, which each node's event handler makes
/// before it signs: node A's provenance writes first, so it signs only after node B has
/// signed and sent its `commitment_signed` — its other writes go through, so a pending monitor
/// update cannot freeze the channel's own messages; then all of node B's, so the monitor update
/// its copy of node A's `commitment_signed` needs never completes and node B withholds its
/// `tx_signatures` on receiving node A's. Node A sends its `tx_signatures` first, see
/// [`open_and_splice_from_counterparty`]. Pinned to Esplora so node A's wallet syncs only on
/// demand.
///
/// The round survives the close settling too: node A's commitment transaction confirms and its
/// `to_self_delay` passes, and the monitor stops watching the round and reports it discarded. LDK
/// reports `SpliceNegotiated` for this round after `ChannelClosed`, node A having sent its
/// `tx_signatures`, so the node clears the round's awaiting-broadcast mark and the round is not
/// dropped at maturity as a round that was never broadcast. The test's own tail shows node B does
/// broadcast the round, which is why keeping it is right. No payment record is written for a round
/// that has not been broadcast — wallet sync creates one when it observes the transaction — so what
/// is kept is the round's place in the record, which the mark cleared after the close reports.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn signed_splice_round_the_monitor_watches_is_kept_at_close() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, random_config(), Some(("channel_tx_facts", None)));
	let (node_b, store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (user_channel_id_a, counterparty_round) =
		open_and_splice_from_counterparty(&bitcoind, &electrsd, &node_a, &node_b, None).await;
	// Node B must stay disconnected once node A disconnects it to close the channel below:
	// reconnected after that, node B would be made to close its side of the channel before its held
	// writes resume and it broadcasts the round.
	reconnect_unpersisted(&node_a, &node_b).await;
	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	wait_for_channel_ready_to_send(&node_b, &node_a, 0).await;

	// Both nodes signed and exchanged signatures for node B's splice already; count from here.
	let signed_a = logs_a.count(SIGNED_FUNDING);
	let signed_b = logs_b.count(SIGNED_FUNDING);
	let received_a = logs_a.count(RECEIVED_TX_SIGNATURES);
	let received_b = logs_b.count(RECEIVED_TX_SIGNATURES);
	let broadcast_b = logs_b.count(BROADCAST_FUNDING);
	let resolved_a = logs_a.count(CLOSED_CHANNEL_ROUNDS_RESOLVED);

	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	// Recording the round writes what the transaction is before the round is signed, so node A does
	// not sign while those writes are held, and node B's `commitment_signed` is stashed until it
	// has.
	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	assert!(logs_b.wait_for_count(SIGNED_FUNDING, signed_b + 1).await, "node B never signed");
	// Node B has sent its `commitment_signed`. Its next write is the monitor update for node A's,
	// which it needs before it releases its own `tx_signatures`.
	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	drop(hold_a);
	assert!(logs_a.wait_for_count(SIGNED_FUNDING, signed_a + 1).await, "node A never signed");
	assert!(
		logs_b.wait_for_count(RECEIVED_TX_SIGNATURES, received_b + 1).await,
		"node A's signatures never reached node B"
	);
	assert_eq!(
		logs_a.count(RECEIVED_TX_SIGNATURES),
		received_a,
		"node B did not withhold its signatures"
	);
	let rbf_txid = only_signed_round_txid(&logs_a);
	let funding_txo = node_a
		.list_channels()
		.into_iter()
		.find(|channel| channel.user_channel_id == user_channel_id_a)
		.and_then(|channel| channel.funding_txo)
		.expect("the channel has a funding");

	// Node B's round, which spends the same funding, sits in the mempool: let the commitment
	// replace it rather than be refused.
	deprioritise_transaction(&bitcoind, counterparty_round);
	node_a.disconnect(node_b.node_id()).unwrap();
	node_a.force_close_channel(&user_channel_id_a, node_b.node_id(), None).unwrap();
	expect_event!(node_a, ChannelClosed);
	let new_funding_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_eq!(new_funding_txo.txid, rbf_txid, "LDK reported a different round negotiated");
	// The mark is cleared in the record that lists the round, so clearing it is itself evidence
	// that the closed channel's record still lists the round.
	let round_marked = format!("{} {} of channel", ROUND_MARKED_BROADCAST, rbf_txid);
	assert!(
		logs_a.wait_for(&round_marked).await,
		"the round's awaiting-broadcast mark was not cleared"
	);

	// The close resolves the channel's rounds by the ones its monitor watches, and leaves the
	// signed round where it is: the monitor watches it, so the counterparty can still release it.
	let round_dropped = format!("{} [{}]", DROPPED_ABANDONED_ROUND, rbf_txid);
	assert!(
		logs_a.wait_for_count(CLOSED_CHANNEL_ROUNDS_RESOLVED, resolved_a + 1).await,
		"the close did not resolve the channel's splice rounds"
	);
	assert!(!logs_a.contains(&round_dropped), "the signed round was taken back with the channel");

	// The close settles next: node A's commitment transaction, which replaced node B's first
	// round in the mempool, is mined. The monitor settles a close by node A's own commitment only
	// once the `to_self_delay` on its balance has passed, not after the six blocks that settle a
	// counterparty's; it then reports the rounds it watched as discarded and the channel's rounds
	// are resolved once more — and the round stays, its awaiting-broadcast mark having been
	// cleared, so it is not a round that was never broadcast.
	let commitment = wait_for_commitment(&bitcoind, funding_txo).await;
	mine_transaction(&bitcoind, &commitment);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, BREAKDOWN_TIMEOUT as usize).await;
	node_a.sync_wallets().unwrap();
	assert!(
		logs_a.wait_for_count(CLOSED_CHANNEL_ROUNDS_RESOLVED, resolved_a + 2).await,
		"the matured close did not resolve the channel's splice rounds again"
	);
	assert!(!logs_a.contains(&round_dropped), "a round node B could broadcast was dropped");

	// With its monitor update through, node B has both signature sets and hands the round to its
	// broadcaster on its own — too late to confirm, the commitment having spent the funding — so
	// the kept record described a round the counterparty could release without this node.
	drop(hold_b);
	assert!(
		logs_b.wait_for_count(BROADCAST_FUNDING, broadcast_b + 1).await,
		"node B never broadcast the round it had both signature sets for"
	);
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice round this node broadcast dies with the channel when the close confirms instead: once
/// the close settles — for a commitment of the node's own, when its `to_self_delay` has passed —
/// the channel's monitor reports the round discarded, and its funding payment is failed: a
/// transaction that existed and lost, unlike a round that was never broadcast, whose record is
/// dropped. Pinned to Esplora so the wallet syncs only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn broadcast_splice_round_lost_to_a_close_fails_its_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, logs_a) = setup_logged_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let funding_txo = node_a
		.list_channels()
		.into_iter()
		.find(|channel| channel.user_channel_id == user_channel_id_a)
		.and_then(|channel| channel.funding_txo)
		.expect("the channel has a funding");

	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 500_000, None, None, UserSpliceId(0))
		.unwrap();
	let splice_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;
	wait_for_classified_funding_payment(&node_a, splice_txo.txid).await;
	node_a.sync_wallets().unwrap();
	assert_eq!(funding_payment(&node_a, splice_txo.txid).status, PaymentStatus::Pending);

	// The splice round spends the funding too and sits in the mempool: let the commitment replace
	// it rather than be refused. The close settles once the `to_self_delay` on node A's balance
	// passes.
	deprioritise_transaction(&bitcoind, splice_txo.txid);
	node_a.force_close_channel(&user_channel_id_a, node_b.node_id(), None).unwrap();
	expect_event!(node_a, ChannelClosed);
	let commitment = wait_for_commitment(&bitcoind, funding_txo).await;
	mine_transaction(&bitcoind, &commitment);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, BREAKDOWN_TIMEOUT as usize).await;
	node_a.sync_wallets().unwrap();

	assert!(logs_a.wait_for(NO_ROUND_CAN_CONFIRM).await, "the lost round's payment was not failed");
	let payment = funding_payment(&node_a, splice_txo.txid);
	assert_eq!(payment.status, PaymentStatus::Failed);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain {
			status: ConfirmationStatus::Unconfirmed,
			tx_type: Some(TransactionType::InteractiveFunding { .. }),
			..
		}
	));
	assert!(matches!(
		node_a.next_event_async().await,
		Event::SpliceDiscarded {
			txid: Some(txid),
			reason: SpliceDiscardReason::ChannelClosed,
			user_splice_id: Some(UserSpliceId(0)),
			..
		} if txid == splice_txo.txid
	));
	node_a.event_handled().unwrap();

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice round of ours that confirms after the channel closed keeps its payment when the
/// monitor discards the splice's other rounds: the confirmed round became the closed channel's
/// funding, and the payment reports it. Node A joined node B's splice with a fee-bumping round,
/// then force-closed; its round is mined ahead of the commitment transaction. Pinned to Esplora so
/// the wallet syncs only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_round_confirmed_after_a_close_keeps_its_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, logs_a) = setup_logged_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());
	let splice = open_and_join_counterparty_splice(&bitcoind, &electrsd, &node_a, &node_b).await;
	assert_eq!(funding_payment(&node_a, splice.rbf_txid).status, PaymentStatus::Pending);

	node_a.force_close_channel(&splice.user_channel_id_a, node_b.node_id(), None).unwrap();
	expect_event!(node_a, ChannelClosed);
	mine_transaction(&bitcoind, &splice.rbf_tx);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();

	// The close kept the payment, its round watched; the other round's discard, which the monitor
	// queues as the round of ours settles, is handled while the sync graduates the payment: before
	// the sync records the confirmation, between that and the graduation, or once the graduation
	// has removed the pending entry, when the handler finds no payment to leave a line for. The
	// decision is logged in every case, once at the close and once for the discard.
	assert!(
		logs_a.wait_for_count(CLOSED_CHANNEL_ROUNDS_RESOLVED, 2).await,
		"the other round's discard was not handled"
	);
	assert!(!logs_a.contains(NO_ROUND_CAN_CONFIRM), "the confirmed round's payment was failed");
	let payment = funding_payment(&node_a, splice.rbf_txid);
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain { status: ConfirmationStatus::Confirmed { .. }, .. }
	));
	assert!(
		!node_a.list_all_payments().iter().any(
			|p| matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == splice.first_txid)
		),
		"a round node A did not contribute to got a payment of its own"
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice round of ours that loses to a sibling round on a channel that stays open has its
/// payment failed as the sibling's lock is handled: LDK tracks the sibling alone by then, so our
/// round cannot confirm anymore, and the discard LDK queues with the lock returns what our round
/// reserved. Node A joined node B's splice with a fee-bumping round; node B's round is mined
/// instead. Node B, which contributed to both rounds, keeps its payment, which reports the round
/// that confirmed. Pinned to Esplora so the wallets sync only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_round_superseded_on_an_open_channel_fails_its_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, logs_a) = setup_logged_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());
	let splice = open_and_join_counterparty_splice(&bitcoind, &electrsd, &node_a, &node_b).await;

	mine_transaction(&bitcoind, &splice.first_tx);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(logs_a.wait_for(NO_ROUND_CAN_CONFIRM).await, "the superseded round was not failed");
	assert!(
		logs_a.lines().iter().any(|line| line.contains(NO_ROUND_CAN_CONFIRM)
			&& line.contains(PROMOTED_ROUND_PAYMENT_RESOLVED)),
		"the promotion did not fail the payment"
	);
	assert!(
		logs_a.wait_for(RECLAIMED_ADDRESSES).await,
		"the discarded round's addresses were not reclaimed"
	);
	let payment = funding_payment(&node_a, splice.rbf_txid);
	assert_eq!(payment.status, PaymentStatus::Failed);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain { status: ConfirmationStatus::Unconfirmed, .. }
	));
	let channel = node_a
		.list_channels()
		.into_iter()
		.find(|channel| channel.user_channel_id == splice.user_channel_id_a)
		.expect("the channel stays open");
	assert_eq!(channel.funding_txo.map(|txo| txo.txid), Some(splice.first_txid));

	let payment_b = funding_payment(&node_b, splice.first_txid);
	assert_eq!(payment_b.status, PaymentStatus::Succeeded);
	assert!(matches!(
		payment_b.kind,
		PaymentKind::Onchain { status: ConfirmationStatus::Confirmed { .. }, .. }
	));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice round this node signed is taken back at `ChannelClosed` when the counterparty's
/// `commitment_signed` never arrived. The round is recorded at signing, which LDK triggers at
/// `tx_complete`, before that message, and the monitor watches no round that message never
/// reached; this node's signatures cannot have left for such a round, so it can never be broadcast.
/// Node B's writes are held from before the join: recording a round precedes signing it, so node B
/// never signs, never sends its `commitment_signed`, and node A's monitor never learns of the
/// round.
///
/// LDK reports the round itself after `ChannelClosed`: a `DiscardFunding` for node A's
/// contribution, whose handling reclaims its addresses, and a `SpliceNegotiationFailed` the node
/// reports with reason `ChannelClosing` and the splice-in's amount.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn signed_splice_round_the_monitor_does_not_watch_is_dropped_at_close() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, _store_a, logs_a) = setup_contended_node(&chain_source, random_config(), None);
	let (node_b, store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (user_channel_id_a, _) =
		open_and_splice_from_counterparty(&bitcoind, &electrsd, &node_a, &node_b, None).await;

	let signed_a = logs_a.count(SIGNED_FUNDING);
	let signed_b = logs_b.count(SIGNED_FUNDING);
	let committed_a = logs_a.count(RECEIVED_COMMITMENT_SIGNED);
	let reclaimed_a = logs_a.count(RECLAIMED_ADDRESSES);

	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	assert!(logs_a.wait_for_count(SIGNED_FUNDING, signed_a + 1).await, "node A never signed");
	let rbf_txid = only_signed_round_txid(&logs_a);
	assert_eq!(logs_b.count(SIGNED_FUNDING), signed_b, "node B signed with its writes held");
	assert_eq!(
		logs_a.count(RECEIVED_COMMITMENT_SIGNED),
		committed_a,
		"node B's commitment_signed reached node A"
	);

	node_a.disconnect(node_b.node_id()).unwrap();
	node_a.force_close_channel(&user_channel_id_a, node_b.node_id(), None).unwrap();
	expect_event!(node_a, ChannelClosed);
	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::ChannelClosing));
	assert_splice_in_parameters(parameters, 200_000);
	assert!(
		logs_a.wait_for_count(RECLAIMED_ADDRESSES, reclaimed_a + 1).await,
		"node A's contribution to the discarded round was not reclaimed"
	);

	// The round is taken back from the channel's record: the monitor never watched it, so node
	// B's `commitment_signed` never arrived, this node's signatures never left it, and nothing
	// can broadcast it.
	assert!(
		logs_a.wait_for(&format!("{} [{}]", DROPPED_ABANDONED_ROUND, rbf_txid)).await,
		"the round the monitor never watched was kept"
	);
	assert!(
		node_a
			.list_all_payments()
			.iter()
			.all(|p| !matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == rbf_txid)),
		"a payment was left behind for a round that can no longer be broadcast"
	);

	drop(hold_b);
	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The primary namespace a node writes a splice-out's round to before it signs it.
const SPLICE_WATCH_NAMESPACE: &str = "splice_watch";

/// The primary namespace of the updates to a channel's monitor.
const MONITOR_UPDATES_NAMESPACE: &str = "monitor_updates";

/// The primary namespace of what a channel's transactions are, which a node writes before it follows
/// and signs a splice round.
#[cfg(feature = "chain-esplora")]
const TX_FACTS_NAMESPACE: &str = "channel_tx_facts";

/// Logged by a node once it stopped itself after a fail-stop.
#[cfg(feature = "chain-esplora")]
const FAIL_STOP_COMPLETE: &str = "Shutdown after a fail-stop complete";

/// Logged by a node whose signatures LDK refuses, as it dropped the splice round meanwhile.
#[cfg(feature = "chain-esplora")]
const LDK_REFUSED_SIGNATURES: &str = "LDK refused the signed funding transaction";

/// Logged by a node before it waits to hand LDK a splice contribution.
#[cfg(feature = "chain-esplora")]
const HANDING_OVER: &str = "Handing LDK a contribution to splice channel";

/// Logged by LDK once it has taken a splice contribution.
#[cfg(feature = "chain-esplora")]
const GOT_CONTRIBUTION: &str = "Attempting to initiate quiescence";

/// Logged by a node that asked LDK to cancel a splice LDK does not have.
#[cfg(feature = "chain-esplora")]
const FAILED_TO_CANCEL: &str = "Failed to cancel the splice on channel";

/// Selects the writes of the channel manager in [`setup_contended_node`].
const MANAGER_WRITES: Option<(&str, Option<&str>)> =
	Some((CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE, Some(CHANNEL_MANAGER_PERSISTENCE_KEY)));

const RECEIVED_CHANNEL_REESTABLISH: &str = "Received message ChannelReestablish";

fn round_states(node: &TestNode, ids: &[u128]) -> Vec<SpliceOutRoundState> {
	let ids = ids.iter().copied().map(UserSpliceId).collect();
	node.splice_out_rounds(ids).into_iter().map(|round| round.state).collect()
}

/// `node`'s rounds of the splice-outs under `ids` once their states are `expected`.
async fn wait_for_rounds(
	node: &TestNode, ids: &[u128], expected: &[SpliceOutRoundState],
) -> Vec<SpliceOutRound> {
	let ids: Vec<UserSpliceId> = ids.iter().copied().map(UserSpliceId).collect();
	let deadline = tokio::time::Instant::now() + Duration::from_secs(common::INTEROP_TIMEOUT_SECS);
	loop {
		let rounds = node.splice_out_rounds(ids.clone());
		if rounds.iter().map(|round| &round.state).eq(expected) {
			return rounds;
		}
		assert!(
			tokio::time::Instant::now() < deadline,
			"rounds {rounds:?} never reached {expected:?}"
		);
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}

/// Handles `node`'s queued events, which must all be status changes of `txid`, and returns how many
/// there were.
fn handle_status_changes(node: &TestNode, txid: Txid) -> usize {
	std::iter::from_fn(|| {
		let event = node.next_event()?;
		assert_eq!(event, Event::SpliceTxStatusChanged { txid });
		node.event_handled().unwrap();
		Some(())
	})
	.count()
}

/// Force-closes `node`'s `channel` and expects LDK to report the splice-out negotiated on it as
/// failed.
async fn close_failing_the_splice_out(node: &TestNode, channel: &ChannelDetails) {
	let counterparty_node_id = channel.counterparty.node_id;
	node.force_close_channel(&channel.user_channel_id, counterparty_node_id, None).unwrap();
	expect_event!(node, ChannelClosed);
	let (reason, parameters) = expect_splice_negotiation_failed_event!(node, counterparty_node_id);
	assert_eq!(reason, Some(SpliceFailureReason::ChannelClosing));
	assert!(matches!(parameters, Some(SpliceParameters::Out { .. })), "got {parameters:?}");
}

/// Mines the commitment `node` broadcast for `channel`, which beats the splice-out `round` under id
/// 1 to the channel's funding, and expects the round to be [`SpliceOutRoundState::Dead`] only once
/// the commitment is [`ANTI_REORG_DELAY`] deep, and an event then.
async fn expect_round_dead_once_the_close_settles(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node: &TestNode, channel: &ChannelDetails,
	round: Txid,
) {
	let commitment = wait_for_commitment(bitcoind, channel.funding_txo.unwrap()).await;
	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32 + 1;
	mine_transaction(bitcoind, &commitment);
	wait_for_block(&bitcoind.client, &electrsd.client, height as usize).await;
	node.sync_wallets().unwrap();
	let status = SpliceTxStatus::Conflicted { by: commitment.compute_txid(), height };
	let expected = |state| vec![SpliceOutRound { txid: round, status: status.clone(), state }];
	assert_eq!(
		node.splice_out_rounds(vec![UserSpliceId(1)]),
		expected(SpliceOutRoundState::Signed)
	);
	assert_eq!(handle_status_changes(node, round), 1);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, ANTI_REORG_DELAY as usize - 2)
		.await;
	node.sync_wallets().unwrap();
	assert_eq!(
		node.splice_out_rounds(vec![UserSpliceId(1)]),
		expected(SpliceOutRoundState::Signed)
	);
	assert_eq!(handle_status_changes(node, round), 0);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node.sync_wallets().unwrap();
	assert_eq!(node.splice_out_rounds(vec![UserSpliceId(1)]), expected(SpliceOutRoundState::Dead));
	assert_eq!(handle_status_changes(node, round), 1);
}

/// Has node A crash right after its signatures for a splice-out under id 1 and node B's crossed,
/// with a channel manager on disk from before node B's arrived, and close the channel after the
/// restart. LDK then reports a failure for a splice-out that node B broadcast. Returns node A, its
/// channel as it was and the round.
///
/// Node A initiates, so its contributed input value counts the channel's funding and node B signs
/// first. Node B's writes are held until node A's monitor holds the round, which keeps node B's
/// signatures back, and node A's channel manager from that monitor write on.
#[cfg(feature = "chain-esplora")]
async fn fail_a_broadcast_splice_out(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, round_wins: bool,
) -> (TestNode, ChannelDetails, Txid) {
	let chain_source = TestChainSource::Esplora(electrsd);
	let mut config_a = random_config();
	config_a.node_config.emit_splice_tx_status_changed_events = true;
	let (node_a, store_a, _logs_a) =
		setup_contended_node(&chain_source, config_a.clone(), MANAGER_WRITES);
	let (node_b, store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let user_channel_id_a = open_channel_keeping_a_coin(bitcoind, electrsd, &node_a, &node_b).await;
	let channel = node_a.list_channels().remove(0);

	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	store_a.hold_from_next_write_to(MONITOR_UPDATES_NAMESPACE);
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	store_a.wait_until_held().await;
	let round = wait_for_rounds(&node_a, &[1], &[SpliceOutRoundState::Signed]).await[0].txid;
	store_a.wait_for_monitor_with(round).await;
	assert_eq!(handle_status_changes(&node_a, round), 1);
	// Any change makes node A write its channel manager, and its event handler wait for that write.
	node_a.update_channel_config(&user_channel_id_a, node_b.node_id(), channel.config).unwrap();
	store_a.wait_for_serialized_write().await;

	assert_eq!(logs_b.count(RECEIVED_TX_SIGNATURES), 0, "node A signed before node B");
	drop(hold_b);
	assert!(
		logs_b.wait_for(RECEIVED_TX_SIGNATURES).await,
		"node A's signatures never reached node B"
	);
	wait_for_tx(&electrsd.client, round).await;
	assert_eq!(node_a.next_event(), None, "node A handled an event while its writes were held");

	let store_a_on_disk = store_a.crash();
	node_b.stop().unwrap();
	store_a.release_hold();
	node_a.stop().unwrap();
	drop(node_a);

	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a_on_disk);
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Signed]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));
	node_a.start().unwrap();
	if !round_wins {
		// Let the commitment replace the round in the mempool rather than be refused.
		deprioritise_transaction(bitcoind, round);
	}
	close_failing_the_splice_out(&node_a, &channel).await;
	assert_eq!(
		node_a.splice_out_rounds(vec![UserSpliceId(1)]),
		vec![SpliceOutRound {
			txid: round,
			status: SpliceTxStatus::Unconfirmed,
			state: SpliceOutRoundState::Signed,
		}]
	);
	assert!(!node_a.splice_request_pending(UserSpliceId(1)));
	(node_a, channel, round)
}

/// A splice-out LDK reports as failed can still pay. Pinned to Esplora so node A's wallet syncs only
/// on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_reported_failed_after_a_crash_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, _channel, round) = fail_a_broadcast_splice_out(&bitcoind, &electrsd, true).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, ANTI_REORG_DELAY as usize).await;
	node_a.sync_wallets().unwrap();
	let rounds = node_a.splice_out_rounds(vec![UserSpliceId(1)]);
	assert!(
		matches!(
			rounds[..],
			[SpliceOutRound {
				txid,
				status: SpliceTxStatus::Confirmed { confirmations: ANTI_REORG_DELAY, .. },
				state: SpliceOutRoundState::Signed,
			}] if txid == round
		),
		"got {rounds:?}"
	);
	node_a.stop().unwrap();
}

/// The same splice-out as in [`splice_out_reported_failed_after_a_crash_confirms`], when the close
/// confirms instead.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_reported_failed_after_a_crash_dies_once_the_close_settles() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, channel, round) = fail_a_broadcast_splice_out(&bitcoind, &electrsd, false).await;
	expect_round_dead_once_the_close_settles(&bitcoind, &electrsd, &node_a, &channel, round).await;
	node_a.stop().unwrap();
}

/// A splice-out signed before a force-close is still reported as signed at the next start, when LDK
/// has nothing pending for it and the application has yet to see its events.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_signed_before_a_close_is_known_before_the_node_starts() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let (node_a, store_a, _logs_a) = setup_contended_node(&chain_source, config_a.clone(), None);
	let (node_b, _store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	let round = wait_for_rounds(&node_a, &[1], &[SpliceOutRoundState::Signed]).await[0].txid;
	assert!(
		logs_b.wait_for(RECEIVED_TX_SIGNATURES).await,
		"node A's signatures never reached node B"
	);
	node_a.force_close_channel(&user_channel_id_a, node_b.node_id(), None).unwrap();
	node_a.stop().unwrap();
	drop(node_a);

	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a);
	assert!(!node_a.splice_request_pending(UserSpliceId(1)));
	assert_eq!(
		node_a.splice_out_rounds(vec![UserSpliceId(1)]),
		vec![SpliceOutRound {
			txid: round,
			status: SpliceTxStatus::Unconfirmed,
			state: SpliceOutRoundState::Signed,
		}]
	);
	node_b.stop().unwrap();
}

/// A splice-out whose counterparty keeps its own signatures back and broadcasts the round is
/// reported by its id, though LDK never reports it as negotiated. Node B's writes are held from its
/// `commitment_signed` on, as in [`signed_splice_round_the_monitor_watches_is_kept_at_close`].
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_round_broadcast_by_a_withholding_peer_is_found_by_its_id() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, random_config(), Some((SPLICE_WATCH_NAMESPACE, None)));
	let (node_b, store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (user_channel_id_a, counterparty_round) = open_and_splice_from_counterparty(
		&bitcoind,
		&electrsd,
		&node_a,
		&node_b,
		Some(200_000_000),
	)
	.await;
	// Reconnected, node B would complete the exchange instead of only broadcasting.
	reconnect_unpersisted(&node_a, &node_b).await;
	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	wait_for_channel_ready_to_send(&node_b, &node_a, 0).await;

	let signed_b = logs_b.count(SIGNED_FUNDING);
	let received_a = logs_a.count(RECEIVED_TX_SIGNATURES);
	let received_b = logs_b.count(RECEIVED_TX_SIGNATURES);
	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	assert!(logs_b.wait_for_count(SIGNED_FUNDING, signed_b + 1).await, "node B never signed");
	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	drop(hold_a);
	assert!(
		logs_b.wait_for_count(RECEIVED_TX_SIGNATURES, received_b + 1).await,
		"node A's signatures never reached node B"
	);
	let round = wait_for_rounds(&node_a, &[1], &[SpliceOutRoundState::Signed]).await[0].txid;

	node_a.disconnect(node_b.node_id()).unwrap();
	deprioritise_transaction(&bitcoind, counterparty_round);
	drop(hold_b);
	wait_for_tx(&electrsd.client, round).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	let rounds = node_a.splice_out_rounds(vec![UserSpliceId(1)]);
	assert!(
		matches!(
			rounds[..],
			[SpliceOutRound {
				txid,
				status: SpliceTxStatus::Confirmed { confirmations: 1, .. },
				state: SpliceOutRoundState::Signed,
			}] if txid == round
		),
		"got {rounds:?}"
	);
	assert_eq!(logs_a.count(RECEIVED_TX_SIGNATURES), received_a);
	assert_eq!(node_a.next_event(), None, "LDK reported the splice-out");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// This node's signatures for a splice-out leave only once the channel manager that holds the
/// counterparty's commitment is on disk, and until then the round is undecided. Node A's channel
/// manager is held from the write that records the round on.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_round_is_undecided_until_the_channel_manager_is_written() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, random_config(), MANAGER_WRITES);
	let (node_b, _store_b, logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	store_a.hold_from_next_write_to(SPLICE_WATCH_NAMESPACE);
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	store_a.wait_until_held().await;
	assert!(
		logs_a.wait_for(RECEIVED_TX_SIGNATURES).await,
		"node B never sent the signatures that follow its commitment"
	);
	assert!(logs_a.contains(RECEIVED_COMMITMENT_SIGNED));
	// Long enough for signatures that wrongly left to arrive.
	tokio::time::sleep(Duration::from_secs(2)).await;
	assert_eq!(logs_b.count(RECEIVED_TX_SIGNATURES), 0, "node A's signatures left early");
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Undecided]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	store_a.release_hold();
	assert!(logs_b.wait_for(RECEIVED_TX_SIGNATURES).await, "node A's signatures never left");
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Signed]);
	expect_splice_negotiated_event!(node_a, node_b.node_id());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Disconnects `node_b` from `node_a` and connects it again, both by `node_a`, as `node_b`'s writes
/// may be held and it persists its peers.
async fn reconnect_from(node_a: &TestNode, node_b: &TestNode) {
	node_a.disconnect(node_b.node_id()).unwrap();
	let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
	while node_b
		.list_peers()
		.iter()
		.any(|peer| peer.node_id == node_a.node_id() && peer.is_connected)
	{
		assert!(tokio::time::Instant::now() < deadline, "node B still lists node A as connected");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_addr_b, false).unwrap();
}

/// A bump of a splice-out that outlives the versions it replaces is followed. Node A joins node B's
/// splice with a withdrawal of all it can, and bumps it, which the on-chain wallet then funds, with
/// a surplus too small for change that goes to the channel, so the bump reads as a splice-in. Node
/// B's own round confirms and locks before the bump is negotiated, which node A's being
/// disconnected puts off. LDK drops the withdrawal's first version with that lock and carries the
/// bump over to the new funding, where it still pays the recipient.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_bump_carried_over_to_a_new_funding_is_found_by_its_id() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let node_b = setup_node(&chain_source, random_config());
	let (user_channel_id_a, counterparty_round) = open_and_splice_from_counterparty(
		&bitcoind,
		&electrsd,
		&node_a,
		&node_b,
		Some(200_000_000),
	)
	.await;
	let counterparty_tx = raw_transaction_hex(&bitcoind, counterparty_round);

	// Leave node A the anchor reserve alone, so that only the coin below can fund the bump.
	let elsewhere = bitcoind.client.new_address().unwrap();
	let sent = node_a.onchain_payment().send_all_to_address(&elsewhere, true, None, None).unwrap();
	wait_for_tx(&electrsd.client, sent).await;
	let sent = raw_transaction_hex(&bitcoind, sent);
	mine_block_with(&bitcoind, &electrsd, &[sent]).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let recipient = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out_max(
			&user_channel_id_a,
			node_b.node_id(),
			&recipient,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	let first = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	let first_tx = wait_for_transaction(&bitcoind, &electrsd, first).await;
	let withdrawal = first_tx
		.output
		.iter()
		.find(|output| output.script_pubkey == recipient.script_pubkey())
		.expect("the splice-out pays the recipient");

	// A little over what the bump weighs with one wallet input and no change, and a surplus that
	// change would cost more than it returns.
	const BUMP_WEIGHT: u64 = 1_000;
	const SURPLUS_SAT: u64 = 1_000;
	let bump_fee_rate = FeeRate::from_sat_per_kwu(20_000);
	let bump_fee_sat = (BUMP_WEIGHT * bump_fee_rate.to_sat_per_kwu()).div_ceil(1_000);
	let coin = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![node_a.onchain_payment().new_address().unwrap()],
		withdrawal.value + Amount::from_sat(bump_fee_sat + SURPLUS_SAT),
	)
	.await;
	let coin = raw_transaction_hex(&bitcoind, coin);
	mine_block_with(&bitcoind, &electrsd, &[coin]).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	reconnect_unpersisted(&node_a, &node_b).await;
	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	node_a.disconnect(node_b.node_id()).unwrap();
	let bump = node_a
		.bump_channel_funding_fee(
			&user_channel_id_a,
			node_b.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None,
		)
		.unwrap();
	assert!(
		matches!(bump.parameters, SpliceParameters::In { amount_sats } if amount_sats > 0),
		"the bump leaves no surplus: {bump:?}"
	);

	mine_block_with(&bitcoind, &electrsd, &[counterparty_tx]).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, ANTI_REORG_DELAY as usize - 1)
		.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	// The only round is beaten for good, and the recipient is paid all the same: the bump waits.
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Dead]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));
	let details = node_a.list_channels().remove(0).splice_details.unwrap();
	let queued = details.candidates.last().unwrap();
	assert_eq!(queued.contribution.as_ref().unwrap().user_splice_id, Some(UserSpliceId(1)));
	assert!(
		matches!(
			queued.status,
			SpliceCandidateStatus::WaitingOnLock | SpliceCandidateStatus::WaitingOnQuiescence
		),
		"got {queued:?}"
	);

	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_addr_b, false).unwrap();
	let carried_over = loop {
		let event = tokio::time::timeout(
			Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
			node_a.next_event_async(),
		)
		.await
		.expect("the bump was not negotiated");
		node_a.event_handled().unwrap();
		match event {
			Event::SpliceNegotiated { new_funding_txo, user_splice_id, .. } => {
				assert_eq!(user_splice_id, Some(UserSpliceId(1)));
				break new_funding_txo.txid;
			},
			// LDK has dropped the beaten round with the lock, so only the bump is left to be pending.
			Event::ChannelReady { .. } => {
				assert!(node_a.splice_request_pending(UserSpliceId(1)));
			},
			Event::SpliceDiscarded { .. } => {},
			event => panic!("unexpected event {event:?}"),
		}
	};
	let carried_over_tx = wait_for_transaction(&bitcoind, &electrsd, carried_over).await;
	assert!(carried_over_tx.output.contains(withdrawal), "the bump pays the recipient");
	assert!(carried_over_tx
		.input
		.iter()
		.any(|input| { input.previous_output.txid == counterparty_round }));

	let rounds: Vec<_> = node_a
		.splice_out_rounds(vec![UserSpliceId(1)])
		.into_iter()
		.map(|round| (round.txid, round.state))
		.collect();
	assert_eq!(rounds.len(), 2, "got {rounds:?}");
	assert!(rounds.contains(&(first, SpliceOutRoundState::Dead)), "got {rounds:?}");
	assert!(rounds.contains(&(carried_over, SpliceOutRoundState::Signed)), "got {rounds:?}");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Sets up a splice-out by node A under id 1 that node B never commits to: node B contributed to
/// the splice it joins, so node B records the round before it signs, and its writes are held.
/// Returns node A's channel, the round and the hold.
async fn splice_out_without_a_commitment(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node_a: &TestNode, logs_a: &CollectingLogWriter,
	node_b: &TestNode, store_b: &ContendedStore,
) -> (ChannelDetails, Txid, tokio::sync::OwnedRwLockWriteGuard<()>) {
	let (user_channel_id_a, _) =
		open_and_splice_from_counterparty(bitcoind, electrsd, node_a, node_b, Some(200_000_000))
			.await;
	let channel = node_a.list_channels().remove(0);
	let committed_a = logs_a.count(RECEIVED_COMMITMENT_SIGNED);
	let signed_a = logs_a.count(SIGNED_FUNDING);
	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	assert!(logs_a.wait_for_count(SIGNED_FUNDING, signed_a + 1).await, "node A never signed");
	assert_eq!(logs_a.count(RECEIVED_COMMITMENT_SIGNED), committed_a, "node B committed");
	let rounds = node_a.splice_out_rounds(vec![UserSpliceId(1)]);
	assert_eq!(rounds.len(), 1);
	assert_eq!(rounds[0].state, SpliceOutRoundState::Undecided);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));
	(channel, rounds[0].txid, hold_b)
}

/// A splice-out the counterparty drops before it commits, here by a crash, is dead at once, and
/// another splice-out goes through.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_aborted_before_the_peer_commits_is_dead_and_can_be_retried() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, _store_a, logs_a) = setup_contended_node(&chain_source, random_config(), None);
	let config_b = random_config();
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, config_b.clone(), None);
	let (channel, first, hold_b) =
		splice_out_without_a_commitment(&bitcoind, &electrsd, &node_a, &logs_a, &node_b, &store_b)
			.await;

	let store_b_on_disk = store_b.crash();
	node_a.disconnect(node_b.node_id()).unwrap();
	drop(hold_b);
	node_b.stop().unwrap();
	drop(node_b);
	let (node_b, _logs_b) = build_contended_node(&chain_source, config_b, &store_b_on_disk);
	node_b.start().unwrap();
	let node_addr_a = node_a.listening_addresses().unwrap().first().unwrap().clone();
	node_b.connect(node_a.node_id(), node_addr_a, false).unwrap();
	expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(
		node_a.splice_out_rounds(vec![UserSpliceId(1)]),
		vec![SpliceOutRound {
			txid: first,
			status: SpliceTxStatus::Unconfirmed,
			state: SpliceOutRoundState::Dead,
		}]
	);
	assert!(!node_a.splice_request_pending(UserSpliceId(1)));

	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&channel.user_channel_id,
			node_b.node_id(),
			&address,
			90_000,
			None,
			None,
			UserSpliceId(2),
		)
		.unwrap();
	let second = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	let rounds: Vec<_> = node_a
		.splice_out_rounds(vec![UserSpliceId(2), UserSpliceId(1)])
		.into_iter()
		.map(|round| (round.txid, round.state))
		.collect();
	assert_eq!(
		rounds,
		vec![(first, SpliceOutRoundState::Dead), (second, SpliceOutRoundState::Signed)]
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// Has node B drop node A's splice-out of 100,000 sat under id 1 while node A, which was asked to
/// sign it, is held in its first write to `namespace`. It pays node A's own wallet, as node A
/// records nothing but the watch of a splice-out that pays another. Returns node A, its logs, node B, node A's
/// channel and the hold.
///
/// Node B crashes with nothing of the splice on disk, so it answers node A's `channel_reestablish`
/// with a `tx_abort`.
#[cfg(feature = "chain-esplora")]
async fn drop_a_splice_out_being_recorded(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, namespace: &str,
) -> (
	TestNode,
	Arc<CollectingLogWriter>,
	TestNode,
	ChannelDetails,
	tokio::sync::OwnedRwLockWriteGuard<()>,
) {
	let chain_source = TestChainSource::Esplora(electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, random_config(), Some((namespace, None)));
	let config_b = random_config();
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, config_b.clone(), None);
	let user_channel_id_a = open_channel_keeping_a_coin(bitcoind, electrsd, &node_a, &node_b).await;
	let channel = node_a.list_channels().remove(0);

	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	let address = node_a.onchain_payment().new_address().unwrap();
	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	wait_until("node A is asked to sign", || {
		pending_splice_statuses(&node_a)
			.iter()
			.any(|status| matches!(status, SpliceCandidateStatus::AwaitingSignatures { .. }))
	})
	.await;
	store_a.wait_for_serialized_write().await;

	let store_b_on_disk = store_b.crash();
	node_a.disconnect(node_b.node_id()).unwrap();
	drop(hold_b);
	node_b.stop().unwrap();
	drop(node_b);
	let (node_b, _logs_b) = build_contended_node(&chain_source, config_b, &store_b_on_disk);
	node_b.start().unwrap();
	let node_addr_a = node_a.listening_addresses().unwrap().first().unwrap().clone();
	node_b.connect(node_a.node_id(), node_addr_a, false).unwrap();
	wait_until("node A drops the round", || pending_splice_statuses(&node_a).is_empty()).await;
	wait_for_channel_ready_to_send(&node_a, &node_b, 0).await;
	(node_a, logs_a, node_b, channel, hold_a)
}

fn pending_splice_statuses(node: &TestNode) -> Vec<SpliceCandidateStatus> {
	let details = node.list_channels().into_iter().filter_map(|channel| channel.splice_details);
	details.flat_map(|details| details.candidates).map(|candidate| candidate.status).collect()
}

async fn wait_until(what: &str, holds: impl Fn() -> bool) {
	let deadline = tokio::time::Instant::now() + Duration::from_secs(common::INTEROP_TIMEOUT_SECS);
	while !holds() {
		assert!(tokio::time::Instant::now() < deadline, "timed out waiting until {what}");
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}

/// A round recorded for one splice-out can never be signed for another: LDK gets no contribution
/// from the time the round's id is read until it has the signatures, or has refused them.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_waits_while_a_round_is_recorded_and_signed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, logs_a, node_b, channel, hold_a) =
		drop_a_splice_out_being_recorded(&bitcoind, &electrsd, SPLICE_WATCH_NAMESPACE).await;

	let address = bitcoind.client.new_address().unwrap();
	let splice_out = || {
		node_a.splice_out(
			&channel.user_channel_id,
			node_b.node_id(),
			&address,
			90_000,
			None,
			None,
			UserSpliceId(2),
		)
	};
	// Lets the runtime's only worker go on with the nodes' tasks.
	tokio::task::block_in_place(|| {
		std::thread::scope(|scope| {
			let second = scope.spawn(splice_out);
			let deadline = std::time::Instant::now() + Duration::from_secs(60);
			while logs_a.count(HANDING_OVER) < 2 {
				assert!(std::time::Instant::now() < deadline, "node A never got the splice-out");
				std::thread::sleep(Duration::from_millis(10));
			}
			// Long enough for a contribution that wrongly did not wait to reach LDK.
			std::thread::sleep(Duration::from_secs(1));
			let waited = !second.is_finished() && pending_splice_statuses(&node_a).is_empty();
			drop(hold_a);
			second.join().unwrap().unwrap();
			assert!(waited, "the splice-out did not wait for the round");
		})
	});
	expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	let round = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Dead]);
	let rounds = wait_for_rounds(&node_a, &[2], &[SpliceOutRoundState::Signed]).await;
	assert_eq!(rounds[0].txid, round);
	// LDK refused the dropped round's signatures, and there was nothing left to cancel. It got the
	// second contribution only after that.
	let lines = logs_a.lines();
	let refused = lines.iter().position(|line| line.contains(LDK_REFUSED_SIGNATURES));
	let contributed = lines.iter().rposition(|line| line.contains(GOT_CONTRIBUTION));
	assert!(refused < contributed, "LDK got the splice-out before it refused the round");
	assert_eq!(logs_a.count(LDK_REFUSED_SIGNATURES), 1);
	assert_eq!(logs_a.count(FAILED_TO_CANCEL), 0);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The counterparty's replacement of a splice-out belongs to the splice-out, also if the node dies
/// right after it signed it: LDK then has the signatures on disk and asks for them no more.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_replaced_by_the_counterparty_is_found_by_its_id_after_a_crash() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	// Node A handles no event LDK raises once it has the signatures.
	let event_writes = Some(("", Some("events")));
	let (node_a, store_a, _logs_a) =
		setup_contended_node(&chain_source, config_a.clone(), event_writes);
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let sats = Amount::from_sat(1_000_000);
	distribute_funds_unconfirmed(&bitcoind.client, &electrsd.client, vec![address_b], sats).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let recipient = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&recipient,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	let first = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	wait_for_tx(&electrsd.client, first).await;
	node_b.sync_wallets().unwrap();
	wait_for_channel_ready_to_send(&node_b, &node_a, 0).await;

	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	let user_channel_id_b = node_b.list_channels().remove(0).user_channel_id;
	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 200_000, None, None, UserSpliceId(9))
		.unwrap();
	let replacement = expect_splice_negotiated_event!(node_b, node_a.node_id()).txid;
	store_a.wait_for_monitor_with(replacement).await;
	let store_a_on_disk = store_a.crash();
	drop(hold_a);
	node_a.stop().unwrap();
	drop(node_a);

	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a_on_disk);
	let rounds = node_a.splice_out_rounds(vec![UserSpliceId(1)]);
	assert_eq!(rounds.iter().map(|round| round.txid).collect::<Vec<_>>(), [first, replacement]);
	assert_eq!(rounds[1].state, SpliceOutRoundState::Signed);

	node_a.start().unwrap();
	let replacement_tx = wait_for_transaction(&bitcoind, &electrsd, replacement).await;
	assert!(replacement_tx.output.iter().any(|output| {
		output.script_pubkey == recipient.script_pubkey() && output.value.to_sat() == 100_000
	}));
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	let rounds = node_a.splice_out_rounds(vec![UserSpliceId(1)]);
	assert!(matches!(rounds[1].status, SpliceTxStatus::Confirmed { .. }), "got {rounds:?}");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A round this node will not sign is cancelled. Node A's coins are spent by another node with the
/// same seed after node A put them into a splice, and before it gets to sign.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_splice_round_whose_coin_is_spent_elsewhere_is_cancelled() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let mut config_twin = random_config();
	config_twin.node_entropy = config_a.node_entropy.clone();
	let (node_a, store_a, _logs_a) = setup_contended_node(&chain_source, config_a, MANAGER_WRITES);
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	let config = node_a.list_channels().remove(0).config;

	// Node A handles no event while a write of its channel manager is held.
	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	node_a.update_channel_config(&user_channel_id_a, node_b.node_id(), config).unwrap();
	store_a.wait_for_serialized_write().await;
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 200_000, None, None, UserSpliceId(1))
		.unwrap();
	wait_until("node A is asked to sign", || {
		pending_splice_statuses(&node_a)
			.iter()
			.any(|status| matches!(status, SpliceCandidateStatus::AwaitingSignatures { .. }))
	})
	.await;

	let twin = setup_node(&chain_source, config_twin);
	twin.sync_wallets().unwrap();
	let elsewhere = bitcoind.client.new_address().unwrap();
	let spend = twin.onchain_payment().send_all_to_address(&elsewhere, false, None, None).unwrap();
	wait_for_tx(&electrsd.client, spend).await;
	twin.stop().unwrap();
	node_a.sync_wallets().unwrap();

	drop(hold_a);
	let (reason, _) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::LocallyCanceled));
	assert!(pending_splice_statuses(&node_a).is_empty());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A node that fail-stops while it records a splice-out's round does not sign it any more. A new
/// build goes on with it under the same id.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_round_is_not_signed_once_the_node_fail_stopped() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let watch_writes = Some((SPLICE_WATCH_NAMESPACE, None));
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, config_a.clone(), watch_writes);
	let node_b = setup_node(&chain_source, random_config());
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;

	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	store_a.wait_for_serialized_write().await;
	// Any payment stops the node if its reservation cannot be written.
	store_a.fail_writes_to(("outbound_reservations", None));
	node_a.spontaneous_payment().send(1_000, node_b.node_id(), None).unwrap_err();
	assert!(node_a.fail_stop().is_some());
	drop(hold_a);
	assert!(logs_a.wait_for(FAIL_STOP_COMPLETE).await, "the node never stopped");
	assert_eq!(logs_a.count(SIGNED_FUNDING), 0, "the node signed after its fail-stop");
	drop(node_a);

	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a.crash());
	node_a.start().unwrap();
	let round = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	let rounds = wait_for_rounds(&node_a, &[1], &[SpliceOutRoundState::Signed]).await;
	assert_eq!(rounds[0].txid, round);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A round LDK dropped before this node came to sign it is neither signed nor cancelled, as LDK
/// would cancel the splice-out that has taken its place.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_dropped_round_leaves_a_later_splice_out_alone() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, logs_a, node_b, channel, hold_a) =
		drop_a_splice_out_being_recorded(&bitcoind, &electrsd, TX_FACTS_NAMESPACE).await;

	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&channel.user_channel_id,
			node_b.node_id(),
			&address,
			90_000,
			None,
			None,
			UserSpliceId(2),
		)
		.unwrap();
	drop(hold_a);
	expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	let round = expect_splice_negotiated_event!(node_a, node_b.node_id()).txid;
	assert_eq!(logs_a.count(LDK_REFUSED_SIGNATURES), 0);
	assert_eq!(round_states(&node_a, &[1]), vec![]);
	let rounds = wait_for_rounds(&node_a, &[2], &[SpliceOutRoundState::Signed]).await;
	assert_eq!(rounds[0].txid, round);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice-out the counterparty never commits to stays undecided across a reconnect and a restart,
/// and a force-close ends it at once.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_stalled_before_the_commitment_is_dead_once_the_channel_is_closed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let (node_a, store_a, logs_a) = setup_contended_node(&chain_source, config_a.clone(), None);
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (channel, round, hold_b) =
		splice_out_without_a_commitment(&bitcoind, &electrsd, &node_a, &logs_a, &node_b, &store_b)
			.await;

	let reestablished_a = logs_a.count(RECEIVED_CHANNEL_REESTABLISH);
	reconnect_from(&node_a, &node_b).await;
	assert!(
		logs_a.wait_for_count(RECEIVED_CHANNEL_REESTABLISH, reestablished_a + 1).await,
		"the channel was not reestablished"
	);
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Undecided]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	node_a.stop().unwrap();
	drop(node_a);
	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a);
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Undecided]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	node_a.start().unwrap();
	close_failing_the_splice_out(&node_a, &channel).await;
	assert_eq!(
		node_a.splice_out_rounds(vec![UserSpliceId(1)]),
		vec![SpliceOutRound {
			txid: round,
			status: SpliceTxStatus::Unconfirmed,
			state: SpliceOutRoundState::Dead,
		}]
	);

	node_a.stop().unwrap();
	drop(hold_b);
	node_b.stop().unwrap();
}

/// LDK still has a splice-out pending after its channel closed, until this node has handled the
/// failure LDK reports for it. Node A's event queue is held so that the failure waits in LDK.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_of_a_closed_channel_is_pending_until_its_failure_is_handled() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, random_config(), Some(("", Some("events"))));
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (channel, _round, hold_b) =
		splice_out_without_a_commitment(&bitcoind, &electrsd, &node_a, &logs_a, &node_b, &store_b)
			.await;

	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	node_a.force_close_channel(&channel.user_channel_id, node_b.node_id(), None).unwrap();
	store_a.wait_for_serialized_write().await;
	assert!(node_a.list_channels().is_empty());
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Dead]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	drop(hold_a);
	expect_event!(node_a, ChannelClosed);
	expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	wait_until("LDK drops the failure", || !node_a.splice_request_pending(UserSpliceId(1))).await;

	node_a.stop().unwrap();
	drop(hold_b);
	node_b.stop().unwrap();
}

/// Has node A drop a splice-out under id 1 while it writes a channel manager that still has it, and
/// holds back the next write of one, which then is the first without it. LDK takes a new failure to
/// the application between the two. `drop_splice_out` gets node A and has it drop the splice-out.
/// Returns the hold.
#[cfg(feature = "chain-esplora")]
async fn drop_during_a_channel_manager_write<F: Future>(
	node_a: &TestNode, store_a: &ContendedStore, channel: &ChannelDetails, round: Txid,
	drop_splice_out: F,
) -> (tokio::sync::OwnedRwLockWriteGuard<()>, F::Output) {
	store_a.wait_for_channel_manager_with(round).await;
	let hold = Arc::clone(&store_a.serializer).write_owned().await;
	// Any change makes node A write its channel manager.
	let config = channel.config.clone();
	node_a
		.update_channel_config(&channel.user_channel_id, channel.counterparty.node_id, config)
		.unwrap();
	store_a.wait_for_serialized_write().await;
	let dropped = drop_splice_out.await;
	wait_until("node A drops the splice-out", || {
		round_states(node_a, &[1]) == [SpliceOutRoundState::Dead]
	})
	.await;
	// Waits behind the write under way and ahead of the next.
	let mut next_hold = std::pin::pin!(Arc::clone(&store_a.serializer).write_owned());
	std::future::poll_fn(|cx| {
		assert!(next_hold.as_mut().poll(cx).is_pending());
		std::task::Poll::Ready(())
	})
	.await;
	drop(hold);
	(next_hold.await, dropped)
}

/// Has node A drop a splice-out under id 1 as in [`drop_during_a_channel_manager_write`], because
/// node B comes back from a crash without it.
#[cfg(feature = "chain-esplora")]
async fn drop_a_saved_splice_out(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, config_a: &TestConfig,
) -> (
	TestNode,
	ContendedStore,
	Arc<CollectingLogWriter>,
	TestNode,
	tokio::sync::OwnedRwLockWriteGuard<()>,
) {
	let chain_source = TestChainSource::Esplora(electrsd);
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, config_a.clone(), MANAGER_WRITES);
	let config_b = random_config();
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, config_b.clone(), None);
	let (channel, round, hold_b) =
		splice_out_without_a_commitment(bitcoind, electrsd, &node_a, &logs_a, &node_b, &store_b)
			.await;
	let crash_b = async {
		let store_b_on_disk = store_b.crash();
		node_a.disconnect(node_b.node_id()).unwrap();
		drop(hold_b);
		node_b.stop().unwrap();
		drop(node_b);
		let (node_b, _logs_b) = build_contended_node(&chain_source, config_b, &store_b_on_disk);
		node_b.start().unwrap();
		let node_addr_a = node_a.listening_addresses().unwrap().first().unwrap().clone();
		node_b.connect(node_a.node_id(), node_addr_a, false).unwrap();
		node_b
	};
	let (hold_a, node_b) =
		drop_during_a_channel_manager_write(&node_a, &store_a, &channel, round, crash_b).await;
	(node_a, store_a, logs_a, node_b, hold_a)
}

/// Logged by a node each time it sends a splice's failure back to LDK, to be offered again once it
/// is written.
#[cfg(feature = "chain-esplora")]
const HOLDING_BACK_FAILURE: &str = "Holding back a splice's failure until LDK has written it";

/// Waits until LDK has offered `node` the failure of its splice-out under id 1, and expects that the
/// node has not reported it and still calls the splice-out pending.
#[cfg(feature = "chain-esplora")]
async fn expect_splice_out_failure_held_back(node: &TestNode, logs: &CollectingLogWriter) {
	assert!(logs.wait_for(HOLDING_BACK_FAILURE).await, "LDK never offered the failure");
	assert_eq!(node.next_event(), None);
	assert!(node.splice_request_pending(UserSpliceId(1)));
}

/// Expects that LDK has the splice-out under id 1 again in what `store` holds, as after a crash, so
/// that a failure reported before it would have been wrong.
#[cfg(feature = "chain-esplora")]
fn expect_splice_out_back(electrsd: &ElectrsD, config: TestConfig, store: &ContendedStore) {
	let chain_source = TestChainSource::Esplora(electrsd);
	let (node, _logs) = build_contended_node(&chain_source, config, store);
	assert!(node.splice_request_pending(UserSpliceId(1)));
	assert_eq!(round_states(&node, &[1]), vec![SpliceOutRoundState::Undecided]);
	assert_eq!(node.list_channels().len(), 1);
	assert_eq!(node.next_event(), None);
}

/// The failure of a splice-out is reported only once LDK has written that it dropped it. It holds up
/// no payment for good: one sent meanwhile arrives.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_failure_is_reported_once_ldk_has_written_it() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (node_a, _store_a, logs_a, node_b, hold_a) =
		drop_a_saved_splice_out(&bitcoind, &electrsd, &random_config()).await;
	expect_splice_out_failure_held_back(&node_a, &logs_a).await;

	wait_for_channel_ready_to_send(&node_b, &node_a, 1_000).await;
	let description =
		Bolt11InvoiceDescription::Direct(Description::new("meanwhile".to_string()).unwrap());
	let invoice = node_a.bolt11_payment().receive(1_000, &description.into(), 3600).unwrap();
	node_b.bolt11_payment().send(&invoice, None).unwrap();

	drop(hold_a);
	expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	wait_until("LDK drops the failure", || !node_a.splice_request_pending(UserSpliceId(1))).await;
	expect_event!(node_a, PaymentReceived);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// If the node dies before LDK has written that it dropped a splice-out, the splice-out is back, and
/// the application was never told that it failed.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_failure_a_crash_undoes_is_never_reported() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config_a = random_config();
	let (node_a, store_a, logs_a, node_b, hold_a) =
		drop_a_saved_splice_out(&bitcoind, &electrsd, &config_a).await;
	expect_splice_out_failure_held_back(&node_a, &logs_a).await;

	let store_a_on_disk = store_a.crash();
	drop(hold_a);
	node_a.stop().unwrap();
	drop(node_a);
	expect_splice_out_back(&electrsd, config_a, &store_a_on_disk);
	node_b.stop().unwrap();
}

/// A failed write of the channel manager ends LDK's event processing, so the failure of a splice-out
/// it would have saved is not reported either, however long the node is left running.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_failure_ldk_could_not_write_is_never_reported() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let config_a = random_config();
	let (node_a, store_a, logs_a, node_b, hold_a) =
		drop_a_saved_splice_out(&bitcoind, &electrsd, &config_a).await;
	store_a.fail_writes_to(MANAGER_WRITES.unwrap());
	drop(hold_a);
	expect_splice_out_failure_held_back(&node_a, &logs_a).await;

	// The background processor panics on the failed write, so stop reports non-quiescence.
	let store_a_on_disk = store_a.crash();
	let quiescent = node_a.stop_with_quiescence().unwrap();
	assert!(!quiescent, "the channel manager was written");
	assert_eq!(node_a.next_event(), None, "the failure was reported before LDK had written it");
	drop(node_a);
	expect_splice_out_back(&electrsd, config_a, &store_a_on_disk);
	node_b.stop().unwrap();
}

/// The same for a splice-out that fails with its channel, whose close is lost in the crash too.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_failure_of_a_close_a_crash_undoes_is_never_reported() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let config_a = random_config();
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, config_a.clone(), MANAGER_WRITES);
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let (channel, round, hold_b) =
		splice_out_without_a_commitment(&bitcoind, &electrsd, &node_a, &logs_a, &node_b, &store_b)
			.await;
	let close = async {
		node_a.force_close_channel(&channel.user_channel_id, node_b.node_id(), None).unwrap();
	};
	let (hold_a, ()) =
		drop_during_a_channel_manager_write(&node_a, &store_a, &channel, round, close).await;
	expect_event!(node_a, ChannelClosed);
	expect_splice_out_failure_held_back(&node_a, &logs_a).await;

	let store_a_on_disk = store_a.crash();
	drop(hold_a);
	node_a.stop().unwrap();
	drop(node_a);
	expect_splice_out_back(&electrsd, config_a, &store_a_on_disk);
	drop(hold_b);
	node_b.stop().unwrap();
}

/// A splice-out the counterparty commits to but never signs stays signed across a reconnect, a
/// restart and a force-close, as node B may have what it needs to broadcast it, until the close
/// settles. Node B's held writes keep its signatures back.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_out_stalled_after_the_commitment_is_dead_once_the_close_settles() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let mut config_a = random_config();
	config_a.node_config.emit_splice_tx_status_changed_events = true;
	let (node_a, store_a, logs_a) = setup_contended_node(&chain_source, config_a.clone(), None);
	let (node_b, store_b, _logs_b) = setup_contended_node(&chain_source, random_config(), None);
	let user_channel_id_a =
		open_channel_keeping_a_coin(&bitcoind, &electrsd, &node_a, &node_b).await;
	let channel = node_a.list_channels().remove(0);

	let hold_b = Arc::clone(&store_b.serializer).write_owned().await;
	let address = bitcoind.client.new_address().unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&address,
			100_000,
			None,
			None,
			UserSpliceId(1),
		)
		.unwrap();
	let round = wait_for_rounds(&node_a, &[1], &[SpliceOutRoundState::Signed]).await[0].txid;
	assert_eq!(handle_status_changes(&node_a, round), 1);

	let reestablished_a = logs_a.count(RECEIVED_CHANNEL_REESTABLISH);
	reconnect_from(&node_a, &node_b).await;
	assert!(
		logs_a.wait_for_count(RECEIVED_CHANNEL_REESTABLISH, reestablished_a + 1).await,
		"the channel was not reestablished"
	);
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Signed]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	store_a.wait_for_monitor_with(round).await;
	node_a.stop().unwrap();
	drop(node_a);
	let (node_a, _logs_a) = build_contended_node(&chain_source, config_a, &store_a);
	assert_eq!(round_states(&node_a, &[1]), vec![SpliceOutRoundState::Signed]);
	assert!(node_a.splice_request_pending(UserSpliceId(1)));

	node_a.start().unwrap();
	close_failing_the_splice_out(&node_a, &channel).await;
	assert_eq!(logs_a.count(RECEIVED_TX_SIGNATURES), 0, "node B signed");
	expect_round_dead_once_the_close_settles(&bitcoind, &electrsd, &node_a, &channel, round).await;

	node_a.stop().unwrap();
	drop(hold_b);
	node_b.stop().unwrap();
}

/// A splice on a zero-conf channel is only zero-conf for a node that trusts the contributing
/// peer: node B accepts node A's channel as zero-conf, but node A does not trust node B, so node
/// B's splice only locks once it reaches LDK's default splice minimum depth of six. Pinned to
/// Esplora so the wallet syncs only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn zero_conf_splice_from_untrusted_peer_requires_confirmations() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let mut config_b = random_config();
	config_b.node_config.trusted_peers_0conf.push(node_a.node_id());
	let node_b = setup_node(&chain_source, config_b);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b],
		Amount::from_sat(5_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// The channel itself is zero-conf, so it is ready before its funding confirms.
	open_channel(&node_a, &node_b, 2_000_000, false, &electrsd).await;
	expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	node_b
		.splice_in(&user_channel_id_b, node_a.node_id(), 1_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let splice = expect_splice_negotiated_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, splice.txid).await;

	// One confirmation short of the default splice minimum depth, the splice does not lock.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	tokio::time::sleep(std::time::Duration::from_secs(2)).await;
	assert_eq!(node_a.next_event(), None);
	assert_eq!(node_b.next_event(), None);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// The monitor's `DiscardFunding` events for the rounds of a closed channel's splice reach the
/// handler ahead of the channel's `ChannelClosed` when one sync delivers the close and its
/// maturity: the channel manager polls the monitor's report of the close at the start of each event
/// pass and on peer traffic, and the monitor's own events are handled right after the manager's.
/// Each event then finds the channel listed and, both rounds having been broadcast, only returns
/// the round's contribution, leaving the payment to the `ChannelClosed` that follows, which fails
/// it, no round of ours being watched anymore. Node A splices into its channel with node B,
/// leaving no change, and, once another coin has confirmed, bumps the round's fee, which coin
/// selection draws from that coin, so the two rounds are contributions of their own; node B
/// closes while node A's event handler sits in a blocked event-queue write — for a channel node C
/// opened to it — until the close and its maturity are synced. Pinned to Esplora so the wallet
/// syncs only on demand.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_rounds_discarded_while_the_channel_is_listed_fail_at_close() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);
	let node_b = setup_node(&chain_source, random_config());
	// Keeping no anchor reserve back from node B, node A's splice-in can take nearly its whole
	// balance into the funding, with no output of its own.
	let mut config_a = random_config();
	config_a.node_config.anchor_channels_config.trusted_peers_no_reserve.push(node_b.node_id());
	let (node_a, store_a, logs_a) =
		setup_contended_node(&chain_source, config_a, Some(("", Some("events"))));
	let node_c = setup_node(&chain_source, random_config());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let address_b = node_b.onchain_payment().new_address().unwrap();
	let address_c = node_c.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a, address_b, address_c],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	node_c.sync_wallets().unwrap();
	let funding_txo = open_channel(&node_a, &node_b, 600_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// Node B contributes nothing to either round, so only node A hears of them. The splice-in
	// spends node A's only coin, leaving less than dust over its fee of about 220 sats, which goes
	// to the fee rather than to change.
	let splice_amount_sat = node_a.list_balances().spendable_onchain_balance_sats - 400;
	node_a
		.splice_in(
			&user_channel_id_a,
			node_b.node_id(),
			splice_amount_sat,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let first_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	let first_round = wait_for_transaction(&bitcoind, &electrsd, first_txo.txid).await;
	wait_for_classified_funding_payment(&node_a, first_txo.txid).await;
	assert_eq!(first_round.output.len(), 1, "the splice-in left change");
	// The wallet learns the round from the sync and gets a fresh coin. With no change to pay the
	// bump's higher fee from, coin selection runs again and funds the bump from the coin alone, the
	// round's own input being spent by the round.
	node_a.sync_wallets().unwrap();
	let coin_address = node_a.onchain_payment().new_address().unwrap();
	let coin_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![coin_address],
		Amount::from_sat(3_000_000),
	)
	.await;
	mine_block_with(&bitcoind, &electrsd, &[raw_transaction_hex(&bitcoind, coin_txid)]).await;
	node_a.sync_wallets().unwrap();

	let bump_fee_rate = FeeRate::from_sat_per_kwu(1_000);
	node_a
		.bump_channel_funding_fee(
			&user_channel_id_a,
			node_b.node_id(),
			Some(bump_fee_rate.into()),
			None,
			None,
		)
		.unwrap();
	let bump_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_ne!(first_txo, bump_txo, "the bump produced the same funding");
	wait_for_classified_funding_payment(&node_a, bump_txo.txid).await;
	let bump_round = wait_for_transaction(&bitcoind, &electrsd, bump_txo.txid).await;
	let first_inputs: Vec<_> =
		first_round.input.iter().map(|input| input.previous_output).collect();
	let bump_inputs: Vec<_> = bump_round.input.iter().map(|input| input.previous_output).collect();
	// Both rounds spend the channel's funding output; beyond it, the bump swaps the round's input
	// for the coin.
	assert!(bump_inputs.contains(&funding_txo), "the bump did not spend the funding output");
	let dropped_inputs: Vec<_> =
		first_inputs.iter().filter(|outpoint| !bump_inputs.contains(outpoint)).collect();
	assert_eq!(dropped_inputs.len(), 1, "the bump kept the round's own input");
	let added_inputs: Vec<_> =
		bump_inputs.iter().filter(|outpoint| !first_inputs.contains(outpoint)).collect();
	assert_eq!(added_inputs.len(), 1, "the bump added more than the coin");
	assert_eq!(added_inputs[0].txid, coin_txid, "the bump did not spend the coin");
	let payment = funding_payment(&node_a, bump_txo.txid);
	assert_eq!(payment.status, PaymentStatus::Pending);
	let payment_id = payment.id;

	// Neither node reconnects to the other: node B closes on its own and node A learns of the
	// close from the chain alone. The commitment conflicts with the bump in the mempool: let it
	// replace the bump rather than be refused; it is mined in a block of the test's own, below.
	deprioritise_transaction(&bitcoind, bump_txo.txid);
	node_a.disconnect(node_b.node_id()).unwrap();
	node_b.disconnect(node_a.node_id()).unwrap();
	node_b.force_close_channel(&user_channel_id_b, node_a.node_id(), None).unwrap();
	expect_event!(node_b, ChannelClosed);
	let commitment = wait_for_commitment(&bitcoind, funding_txo).await;
	node_b.stop().unwrap();

	// Node A's event handler is blocked in the write queueing node C's channel for the user, so
	// nothing polls the monitor's report of the close until it is released. Node C leaves before
	// the close is mined: a peer's messages, or its leaving, would have node A poll too.
	let hold_a = Arc::clone(&store_a.serializer).write_owned().await;
	let listening_address = node_a.listening_addresses().unwrap().first().unwrap().clone();
	node_c.open_channel(node_a.node_id(), listening_address, 500_000, None, None, None).unwrap();
	expect_channel_pending_event!(node_c, node_a.node_id());
	store_a.wait_for_serialized_write().await;
	node_c.stop().unwrap();
	wait_for_no_peers(&node_a).await;
	let kept_before = logs_a.count(ROUND_CAN_STILL_CONFIRM);
	let commitment_hex = bitcoin::consensus::encode::serialize_hex(&commitment);
	mine_block_with(&bitcoind, &electrsd, &[commitment_hex]).await;
	for _ in 1..ANTI_REORG_DELAY {
		mine_block_with(&bitcoind, &electrsd, &[]).await;
	}
	node_a.sync_wallets().unwrap();
	drop(hold_a);

	expect_channel_pending_event!(node_a, node_c.node_id());
	expect_event!(node_a, ChannelClosed);
	assert!(logs_a.wait_for(NO_ROUND_CAN_CONFIRM).await, "the payment was not failed");
	assert!(
		logs_a.lines().iter().any(|line| line.contains(NO_ROUND_CAN_CONFIRM)
			&& line.contains(CLOSED_CHANNEL_PAYMENT_RESOLVED)),
		"the close did not fail the payment"
	);
	assert_eq!(
		logs_a.count(ROUND_CAN_STILL_CONFIRM),
		kept_before,
		"a discard while the channel was listed resolved the payment"
	);
	// The bump spends the coin in place of the round's input, so each round's discard carries a
	// contribution of its own to return.
	assert_eq!(
		logs_a.count(RECLAIMED_ADDRESSES),
		2,
		"the monitor's events did not each return the round's contribution"
	);
	// The record points at the round the wallet last heard of: the sync that delivered the close
	// saw the mempool drop the first round, and moved the record from the bump to it.
	let payment = node_a.payment(&payment_id).unwrap().expect("the splice has a payment");
	assert_eq!(payment.status, PaymentStatus::Failed);
	assert!(
		matches!(
			payment.kind,
			PaymentKind::Onchain {
				txid,
				status: ConfirmationStatus::Unconfirmed,
				tx_type: Some(TransactionType::InteractiveFunding { .. }),
			} if txid == first_txo.txid || txid == bump_txo.txid
		),
		"unexpected kind {:?} for rounds {} and {}",
		payment.kind,
		first_txo.txid,
		bump_txo.txid
	);
	node_a.stop().unwrap();
}

/// A mid-negotiation failure is surfaced to the user exactly once: the initiator disconnects
/// while the interactive negotiation is in flight, LDK fails the splice with `PeerDisconnected`,
/// and one `SpliceNegotiationFailed` — carrying the reason and the splice-in's amount — reports
/// it. The splice is not retried automatically; the application initiates a
/// new one, which completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_failure_surfaced_after_disconnect_mid_negotiation() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// The negotiation is synchronized through a log marker: LDK's peer handler logs every received
	// message, and the counterparty's `splice_ack` is the earliest point where a disconnect fails
	// the splice — any sooner and the contribution is still queued, which LDK resumes on reconnect
	// by itself and no failure occurs.
	let logger_a = Arc::new(CollectingLogWriter::new());
	let splice_ack_seen = Arc::new(tokio::sync::Notify::new());
	let mut config_a = random_config();
	config_a.log_writer = TestLogWriter::Custom(Arc::new(MarkerLogWriter::new(
		logger_a.clone(),
		"Received message SpliceAck",
		splice_ack_seen.clone(),
	)));
	// `Node::disconnect` persists a peer-store removal before severing the connection, and the
	// negotiation keeps running during that write. The default composite test store turns it into
	// several fsyncs plus a cross-store comparison, wide enough to lose the race below; a plain
	// SQLite store keeps it to a single quick write.
	config_a.store_type = TestStoreType::Sqlite;
	let node_a = setup_node(&chain_source, config_a);
	let node_b = setup_node(&chain_source, random_config());

	// Fund Node A with many small UTXOs: every input the splice contributes adds an interactive-tx
	// round trip, stretching the negotiation so the disconnect below reliably lands inside it.
	let addresses_a: Vec<Address> =
		(0..240).map(|_| node_a.onchain_payment().new_address().unwrap()).collect();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses_a,
		Amount::from_sat(32_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// The 3M target forces roughly 95 of the 32k-sat UTXOs into the contribution.
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 3_000_000, None, None, UserSpliceId(0))
		.unwrap();

	// Disconnect as soon as the negotiation is in flight. The negotiation keeps running while the
	// disconnect is processed — `Node::disconnect` first persists a peer-store removal on the
	// node's own runtime, which the negotiation is keeping busy — so in principle the negotiation
	// could still complete first, the disconnect would then not fail the splice (a signed round is
	// resumed on reconnect rather than failed) and the failure-event assert below would trip. The
	// ~95 remaining per-input round trips make that window wide enough to survive a heavily loaded
	// machine; if this ever flakes, widen the contribution further.
	tokio::time::timeout(std::time::Duration::from_secs(10), splice_ack_seen.notified())
		.await
		.expect("node A never received splice_ack");
	node_a.disconnect(node_b.node_id()).unwrap();

	// ... which fails it with `PeerDisconnected`. The failure is surfaced with the reason and the
	// splice-in's amount, and is not retried automatically.
	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::PeerDisconnected));
	assert_splice_in_parameters(parameters, 3_000_000);

	let node_addr_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_addr_b, false).unwrap();

	// The failed splice's inputs were released; the application initiates a new splice, which
	// completes. A second copy of the failure event would pop here instead and panic: the failure
	// is reported exactly once.
	node_a
		.splice_in(&user_channel_id_a, node_b.node_id(), 3_000_000, None, None, UserSpliceId(0))
		.unwrap();
	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());

	wait_for_classified_funding_payment(&node_a, txo.txid).await;
	wait_for_tx(&electrsd.client, txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let payment = funding_payment(&node_a, txo.txid);
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain {
			status: ConfirmationStatus::Confirmed { .. },
			tx_type: Some(TransactionType::InteractiveFunding { .. }),
			..
		}
	));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice LDK dropped without ever persisting it — initiated while disconnected, then the node
/// restarts — is reported once, through the failure LDK itself persisted at shutdown and replays
/// at startup: `PeerDisconnected`, with the output the splice-out would have paid. A further
/// restart stays silent, and a new splice initiated by the application completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_loss_surfaced_after_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Set up node_a manually so it can be restarted with the same config.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let config_b = random_config();
	let node_b = setup_node(&chain_source, config_b);

	let (onchain_balance_before_sat, splice_out_address, user_channel_id_a) = {
		let node_a = setup_node(&chain_source, config_a.clone());

		let address_a = node_a.onchain_payment().new_address().unwrap();
		let address_b = node_b.onchain_payment().new_address().unwrap();
		let premine_amount_sat = 5_000_000;
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![address_a, address_b],
			Amount::from_sat(premine_amount_sat),
		)
		.await;

		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		// Initiate a splice-out while disconnected: LDK accepts the contribution but cannot make
		// progress before the restart below drops it, having neither negotiated nor persisted
		// the splice itself — only the failure event it queues for it at shutdown.
		node_a.disconnect(node_b.node_id()).unwrap();
		let address = node_a.onchain_payment().new_address().unwrap();
		node_a
			.splice_out(
				&user_channel_id_a,
				node_b.node_id(),
				&address,
				500_000,
				None,
				None,
				UserSpliceId(0),
			)
			.unwrap();

		let onchain_balance_before_sat = node_a.list_balances().total_onchain_balance_sats;
		node_a.stop().unwrap();
		(onchain_balance_before_sat, address, user_channel_id_a)
	};

	// The one failure surfaced is LDK's replay of the event it persisted at shutdown for the
	// dropped contribution, describing the splice-out it was for.
	let node_a = setup_node(&chain_source, config_a.clone());
	node_a.sync_wallets().unwrap();

	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::PeerDisconnected));
	assert_eq!(
		parameters,
		Some(SpliceParameters::Out {
			outputs: vec![SpliceOutput {
				amount_sats: 500_000,
				script_pubkey: splice_out_address.script_pubkey(),
			}],
		})
	);

	// The replayed failure was consumed, so another restart must not report it again.
	node_a.stop().unwrap();
	let node_a = setup_node(&chain_source, config_a);
	node_a.sync_wallets().unwrap();
	tokio::time::sleep(std::time::Duration::from_secs(3)).await;
	assert!(node_a.next_event().is_none(), "a consumed splice failure must not be reported again");

	// The application initiates a new splice-out, which completes.
	let node_b_addr = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_b_addr, false).unwrap();
	node_a
		.splice_out(
			&user_channel_id_a,
			node_b.node_id(),
			&splice_out_address,
			500_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();

	let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());

	wait_for_tx(&electrsd.client, txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	assert!(
		node_a.list_balances().total_onchain_balance_sats > onchain_balance_before_sat + 400_000,
		"the new splice-out should have moved ~500k sats to the on-chain balance",
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice-in of all available funds keeps the anchor reserve back as an output to this node's
/// own wallet. Its failure is still reported as a splice-in, of the amount the contribution adds,
/// not as a splice-out paying that reserve output.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_failure_reports_the_amount_added() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Set up node_a manually so it can be restarted with the same config.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let node_b = setup_node(&chain_source, random_config());

	let onchain_balance_sats = {
		let node_a = setup_node(&chain_source, config_a.clone());

		let address_a = node_a.onchain_payment().new_address().unwrap();
		let address_b = node_b.onchain_payment().new_address().unwrap();
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![address_a, address_b],
			Amount::from_sat(5_000_000),
		)
		.await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		// An anchor channel, so that the splice-in of all funds below keeps the anchor reserve.
		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		// Initiate the splice while disconnected and restart before it is negotiated: LDK drops
		// the contribution and replays the failure it persisted for it at shutdown.
		let onchain_balance_sats = node_a.list_balances().total_onchain_balance_sats;
		node_a.disconnect(node_b.node_id()).unwrap();
		node_a
			.splice_in_with_all(
				&user_channel_id_a,
				node_b.node_id(),
				None,
				None,
				Vec::new(),
				UserSpliceId(0),
			)
			.unwrap();
		node_a.stop().unwrap();
		onchain_balance_sats
	};

	let node_a = setup_node(&chain_source, config_a);
	node_a.sync_wallets().unwrap();
	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::PeerDisconnected));
	match parameters {
		Some(SpliceParameters::In { amount_sats }) => assert!(
			amount_sats > 0 && amount_sats < onchain_balance_sats,
			"a splice-in of all funds adds less than the {} sats on hand, got {}",
			onchain_balance_sats,
			amount_sats,
		),
		other => panic!("expected a splice-in, got {:?}", other),
	}

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A fee bump initiated while disconnected and dropped by a restart leaves LDK tracking the
/// negotiated splice at the original feerate. The failure LDK persisted at shutdown for the
/// dropped bump is replayed at startup and describes the splice the bump meant to replace. A new
/// bump initiated by the application replaces the funding transaction, and once the negotiated
/// splice carries the bump, further restarts stay silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_rbf_loss_surfaced_after_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd_for_splice_rbf();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Set up node_a manually so it can be restarted with the same config.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let config_b = random_config();
	let node_b = setup_node(&chain_source, config_b);

	let (original_txo, user_channel_id_a) = {
		let node_a = setup_node(&chain_source, config_a.clone());

		let address_a = node_a.onchain_payment().new_address().unwrap();
		let address_b = node_b.onchain_payment().new_address().unwrap();
		let premine_amount_sat = 5_000_000;
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![address_a, address_b],
			Amount::from_sat(premine_amount_sat),
		)
		.await;

		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		// Negotiate a splice but leave its transaction unconfirmed so it can be fee-bumped.
		node_a
			.splice_in(&user_channel_id_a, node_b.node_id(), 500_000, None, None, UserSpliceId(0))
			.unwrap();
		let original_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
		wait_for_tx(&electrsd.client, original_txo.txid).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		// Bump the fee while disconnected and restart before anything could be negotiated: LDK
		// drops the queued bump, keeping the negotiated splice at the original feerate.
		node_a.disconnect(node_b.node_id()).unwrap();
		node_a
			.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, None)
			.unwrap();
		node_a.stop().unwrap();
		(original_txo, user_channel_id_a)
	};

	// On restart, the failure LDK persisted at shutdown for the dropped bump is replayed. The bump
	// rebuilt the splice-in's contribution at a higher feerate, so the failure reports the
	// splice-in's amount.
	let node_a = setup_node(&chain_source, config_a.clone());
	node_a.sync_wallets().unwrap();

	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::PeerDisconnected));
	assert_splice_in_parameters(parameters, 500_000);

	// The application initiates a new fee bump, which replaces the funding transaction.
	let node_b_addr = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_b_addr.clone(), false).unwrap();
	node_a
		.bump_channel_funding_fee(&user_channel_id_a, node_b.node_id(), None, None, None)
		.unwrap();

	let rbf_txo = expect_splice_negotiated_event!(node_a, node_b.node_id());
	assert_ne!(original_txo, rbf_txo, "the new fee bump should produce a different funding txo");

	// Restarting again must stay silent: the negotiated splice now carries the bump at the
	// intended feerate.
	node_a.stop().unwrap();
	let node_a = setup_node(&chain_source, config_a.clone());
	node_a.sync_wallets().unwrap();
	node_a.connect(node_b.node_id(), node_b_addr.clone(), false).unwrap();
	tokio::time::sleep(std::time::Duration::from_secs(3)).await;
	assert!(node_a.next_event().is_none(), "a carried fee bump must not be reported as lost");

	wait_for_tx(&electrsd.client, rbf_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// A locked splice leaves nothing to fail, so a further restart must stay silent.
	node_a.stop().unwrap();
	let node_a = setup_node(&chain_source, config_a);
	node_a.sync_wallets().unwrap();
	node_a.connect(node_b.node_id(), node_b_addr, false).unwrap();
	tokio::time::sleep(std::time::Duration::from_secs(3)).await;
	assert!(node_a.next_event().is_none(), "a locked fee bump must produce no events");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice queued behind a pending splice of this node on a confirmed channel — accepted once
/// the pending round has a confirmation — is a splice of its own: a restart fails the queued
/// contribution LDK never got to negotiate, and the replayed failure carries the queued splice's
/// amount, not the pending one's. The pending splice's payment, which graduated before the
/// restart, stays that splice's one record through its lock.
///
/// Pinned to Esplora so the nodes sync only when told to: the pending splice's lock needs the
/// counterparty's `splice_locked`, which it sends only once it has seen the confirmations.
#[cfg(feature = "chain-esplora")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn queued_splice_failure_surfaced_after_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	// Set up node_a manually so it can be restarted with the same config.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let node_b = setup_node(&chain_source, random_config());

	let (pending_txid, pending_payment_id, node_b_addr) = {
		let node_a = setup_node(&chain_source, config_a.clone());

		// Two coins for node_a: the queued splice-in cannot spend the pending one's unconfirmed
		// change.
		let address_a = node_a.onchain_payment().new_address().unwrap();
		let second_address_a = node_a.onchain_payment().new_address().unwrap();
		let address_b = node_b.onchain_payment().new_address().unwrap();
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![address_a, second_address_a, address_b],
			Amount::from_sat(5_000_000),
		)
		.await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		node_a
			.splice_in(&user_channel_id_a, node_b.node_id(), 500_000, None, None, UserSpliceId(0))
			.unwrap();
		let pending = expect_splice_negotiated_event!(node_a, node_b.node_id());
		wait_for_classified_funding_payment(&node_a, pending.txid).await;

		// With one confirmation, seen by node_a alone, LDK takes a further splice-in as a splice
		// of its own, queued until the pending one locks. Queueing it starts a quiescence
		// handshake LDK breaks off with a warning until then, disconnecting the peers.
		wait_for_tx(&electrsd.client, pending.txid).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		node_a.sync_wallets().unwrap();
		node_a
			.splice_in(&user_channel_id_a, node_b.node_id(), 300_000, None, None, UserSpliceId(0))
			.unwrap();

		// Five more confirmations graduate the pending splice's payment on node_a, removing its
		// record, while its lock still waits on node_b.
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
		node_a.sync_wallets().unwrap();
		let pending_payment = funding_payment(&node_a, pending.txid);
		assert_eq!(pending_payment.status, PaymentStatus::Succeeded);

		let node_b_addr = node_b.listening_addresses().unwrap().first().unwrap().clone();
		node_a.stop().unwrap();
		(pending.txid, pending_payment.id, node_b_addr)
	};

	// LDK failed the queued contribution when it was last persisted and replays the failure at
	// startup, with the queued splice's amount.
	let node_a = setup_node(&chain_source, config_a);
	node_a.sync_wallets().unwrap();
	let (reason, parameters) = expect_splice_negotiation_failed_event!(node_a, node_b.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::PeerDisconnected));
	assert_splice_in_parameters(parameters, 300_000);

	// The pending splice locks once node_b catches up, under its one record: the one that
	// graduated before the restart, not a second one the lock or the sync created.
	node_a.connect(node_b.node_id(), node_b_addr, false).unwrap();
	node_b.sync_wallets().unwrap();
	node_a.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	let pending_payments = node_a.list_payments_matching(
		|p| matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == pending_txid),
	);
	assert_eq!(pending_payments.len(), 1);
	assert_eq!(pending_payments[0].id, pending_payment_id);
	assert_eq!(pending_payments[0].status, PaymentStatus::Succeeded);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

/// A splice confirmed while its node was offline keeps exactly one payment record, under the id
/// recorded when the round was signed, across the restart, whether or not wallet sync had
/// observed the transaction before the node stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_payment_tracked_across_restart_before_lock() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Set up node_a manually so it can be restarted with the same config.
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;
	let config_b = random_config();
	let node_b = setup_node(&chain_source, config_b);

	let splice_txid = {
		let node_a = setup_node(&chain_source, config_a.clone());

		let address_a = node_a.onchain_payment().new_address().unwrap();
		let address_b = node_b.onchain_payment().new_address().unwrap();
		let premine_amount_sat = 5_000_000;
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![address_a, address_b],
			Amount::from_sat(premine_amount_sat),
		)
		.await;

		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		open_channel(&node_a, &node_b, 4_000_000, false, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		node_a
			.splice_in(&user_channel_id_a, node_b.node_id(), 500_000, None, None, UserSpliceId(0))
			.unwrap();
		let txo = expect_splice_negotiated_event!(node_a, node_b.node_id());

		// Stop node_a as soon as the splice is negotiated. node_b broadcasts the transaction
		// either way, so it reaches the chain while node_a is offline. node_a recorded the round
		// when it signed the funding transaction; depending on timing, its wallet sync may or may
		// not also have observed the transaction before stopping — the assertions below must hold
		// in both cases.
		node_a.stop().unwrap();
		txo.txid
	};

	// Confirm the splice while node_a is offline, but keep it short of the depth at which it
	// locks, so node_a restarts with the splice still pending.
	wait_for_tx(&electrsd.client, splice_txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

	// After the restart, wallet sync must file the confirmed transaction under the `PaymentId`
	// recorded when the round was signed, whether or not it had observed the transaction before
	// the stop: exactly one payment record, and not one keyed by a txid-derived id.
	let node_a = setup_node(&chain_source, config_a);
	node_a.sync_wallets().unwrap();

	let splice_payments = |node: &Node| {
		node.list_payments_matching(
			|p| matches!(p.kind, PaymentKind::Onchain { txid, .. } if txid == splice_txid),
		)
	};
	let payments = splice_payments(&node_a);
	assert_eq!(
		payments.len(),
		1,
		"expected exactly one payment record for the splice, got {}: {:#?}",
		payments.len(),
		payments,
	);
	assert_ne!(
		payments[0].id,
		PaymentId(splice_txid.to_byte_array()),
		"the splice payment must keep the id recorded at signing, not a txid-derived fallback",
	);
	assert_eq!(payments[0].status, PaymentStatus::Pending);

	// Reconnect and let the splice lock: the single record graduates instead of gaining a
	// duplicate.
	let node_b_addr = node_b.listening_addresses().unwrap().first().unwrap().clone();
	node_a.connect(node_b.node_id(), node_b_addr, false).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 5).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let payments = splice_payments(&node_a);
	assert_eq!(
		payments.len(),
		1,
		"expected exactly one payment record after the splice locked, got {}: {:#?}",
		payments.len(),
		payments,
	);
	assert_eq!(payments[0].status, PaymentStatus::Succeeded);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn simple_bolt12_send_receive() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 4_000_000, true, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Sleep until we broadcasted a node announcement.
	while node_b.status().latest_node_announcement_broadcast_timestamp.is_none() {
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}

	// Sleep one more sec to make sure the node announcement propagates.
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;

	let expected_amount_msat = 100_000_000;
	let offer =
		node_b.bolt12_payment().receive(expected_amount_msat, "asdf", None, Some(1)).unwrap();
	let expected_quantity = Some(1);
	let expected_payer_note = Some("Test".to_string());
	let payment_id = node_a
		.bolt12_payment()
		.send(&offer, expected_quantity, expected_payer_note.clone(), None)
		.unwrap();

	let event = node_a.next_event_async().await;
	let (invoice, payment_preimage) = match event {
		ref e @ Event::PaymentSuccessful {
			payment_id: ref evt_id,
			ref bolt12_invoice,
			ref payment_preimage,
			..
		} => {
			println!("{} got event {:?}", node_a.node_id(), e);
			assert_eq!(*evt_id, payment_id);
			assert!(
				bolt12_invoice.is_some(),
				"bolt12_invoice should be present for BOLT12 payments"
			);
			let invoice = bolt12_invoice.as_ref().unwrap().bolt12_invoice().unwrap().clone();
			let captured = (invoice, payment_preimage.unwrap());
			node_a.event_handled().unwrap();
			captured
		},
		ref e => panic!("{} got unexpected event!: {:?}", "node_a", e),
	};

	// The payer proof is built purely from what the event handed us -- nothing is read back out
	// of the payment store.
	let expected_proof_note = "Paid in full".to_string();
	let options = PayerProofOptions {
		note: Some(expected_proof_note.clone()),
		include_offer_description: true,
		include_invoice_amount: true,
		..Default::default()
	};
	let payer_proof = node_a
		.bolt12_payment()
		.create_payer_proof(payment_id, payment_preimage, &invoice, Some(options))
		.unwrap();
	assert_eq!(payer_proof.payment_preimage(), payment_preimage);
	assert_eq!(payer_proof.invoice_amount_msats(), Some(expected_amount_msat));
	assert_eq!(payer_proof.proof_note().map(|n| n.to_string()), Some(expected_proof_note));
	assert!(payer_proof.offer_description().is_some());
	// Fields we didn't ask to disclose stay absent.
	assert!(payer_proof.offer_issuer().is_none());
	assert!(payer_proof.invoice_created_at().is_none());
	let node_a_payments =
		node_a.list_payments_matching(|p| matches!(p.kind, PaymentKind::Bolt12Offer { .. }));
	assert_eq!(node_a_payments.len(), 1);
	match node_a_payments.first().unwrap().kind {
		PaymentKind::Bolt12Offer {
			hash,
			preimage,
			secret: _,
			counterparty_skimmed_fee_msat,
			offer_id,
			quantity: ref qty,
			payer_note: ref note,
		} => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert_eq!(counterparty_skimmed_fee_msat, None);
			assert_eq!(offer_id, offer.id());
			assert_eq!(&expected_quantity, qty);
			assert_eq!(expected_payer_note.unwrap(), note.clone().unwrap().0);
			// TODO: We should eventually set and assert the secret sender-side, too, but the BOLT12
			// API currently doesn't allow to do that.
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	}
	assert_eq!(node_a_payments.first().unwrap().amount_msat, Some(expected_amount_msat));

	expect_payment_received_event!(node_b, expected_amount_msat);
	let node_b_payments =
		node_b.list_payments_matching(|p| matches!(p.kind, PaymentKind::Bolt12Offer { .. }));
	assert_eq!(node_b_payments.len(), 1);
	match node_b_payments.first().unwrap().kind {
		PaymentKind::Bolt12Offer { hash, preimage, secret, offer_id, .. } => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert!(secret.is_some());
			assert_eq!(offer_id, offer.id());
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	}
	assert_eq!(node_b_payments.first().unwrap().amount_msat, Some(expected_amount_msat));

	// Test send_using_amount
	let offer_amount_msat = 100_000_000;
	let less_than_offer_amount = offer_amount_msat - 10_000;
	let expected_amount_msat = offer_amount_msat + 10_000;
	let offer = node_b.bolt12_payment().receive(offer_amount_msat, "asdf", None, Some(1)).unwrap();
	let expected_quantity = Some(1);
	let expected_payer_note = Some("Test".to_string());
	assert!(node_a
		.bolt12_payment()
		.send_using_amount(&offer, less_than_offer_amount, None, None, None)
		.is_err());
	let payment_id = node_a
		.bolt12_payment()
		.send_using_amount(
			&offer,
			expected_amount_msat,
			expected_quantity,
			expected_payer_note.clone(),
			None,
		)
		.unwrap();

	expect_payment_successful_event!(node_a, payment_id, None);
	let node_a_payments = node_a.list_payments_matching(|p| {
		matches!(p.kind, PaymentKind::Bolt12Offer { .. }) && p.id == payment_id
	});
	assert_eq!(node_a_payments.len(), 1);
	match node_a_payments.first().unwrap().kind {
		PaymentKind::Bolt12Offer {
			hash,
			preimage,
			secret: _,
			counterparty_skimmed_fee_msat,
			offer_id,
			quantity: ref qty,
			payer_note: ref note,
		} => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert_eq!(counterparty_skimmed_fee_msat, None);
			assert_eq!(offer_id, offer.id());
			assert_eq!(&expected_quantity, qty);
			assert_eq!(expected_payer_note.unwrap(), note.clone().unwrap().0);
			// TODO: We should eventually set and assert the secret sender-side, too, but the BOLT12
			// API currently doesn't allow to do that.
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	};
	assert_eq!(node_a_payments.first().unwrap().amount_msat, Some(expected_amount_msat));

	let node_b_payment_id = expect_payment_received_event!(node_b, expected_amount_msat);
	let node_b_payments = node_b.list_payments_matching(|p| {
		matches!(p.kind, PaymentKind::Bolt12Offer { .. }) && p.id == node_b_payment_id
	});
	assert_eq!(node_b_payments.len(), 1);
	match node_b_payments.first().unwrap().kind {
		PaymentKind::Bolt12Offer { hash, preimage, secret, offer_id, .. } => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert!(secret.is_some());
			assert_eq!(offer_id, offer.id());
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	}
	assert_eq!(node_b_payments.first().unwrap().amount_msat, Some(expected_amount_msat));

	// Now node_b refunds the amount node_a just overpaid.
	let overpaid_amount = expected_amount_msat - offer_amount_msat;
	let expected_quantity = Some(1);
	let expected_payer_note = Some("Test".to_string());
	let refund = node_b
		.bolt12_payment()
		.initiate_refund(
			overpaid_amount,
			3600,
			expected_quantity,
			expected_payer_note.clone(),
			None,
		)
		.unwrap();
	let _invoice = node_a.bolt12_payment().request_refund_payment(&refund).unwrap();
	let node_a_payment_id = expect_payment_received_event!(node_a, overpaid_amount);

	let node_b_payment_id = node_b
		.list_payments_matching(|p| {
			matches!(p.kind, PaymentKind::Bolt12Refund { .. })
				&& p.amount_msat == Some(overpaid_amount)
		})
		.first()
		.unwrap()
		.id;
	expect_payment_successful_event!(node_b, node_b_payment_id, None);

	let node_b_payments = node_b.list_payments_matching(|p| {
		matches!(p.kind, PaymentKind::Bolt12Refund { .. }) && p.id == node_b_payment_id
	});
	assert_eq!(node_b_payments.len(), 1);
	match node_b_payments.first().unwrap().kind {
		PaymentKind::Bolt12Refund {
			hash,
			preimage,
			secret: _,
			quantity: ref qty,
			payer_note: ref note,
		} => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert_eq!(&expected_quantity, qty);
			assert_eq!(expected_payer_note.unwrap(), note.clone().unwrap().0)
			// TODO: We should eventually set and assert the secret sender-side, too, but the BOLT12
			// API currently doesn't allow to do that.
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	}
	assert_eq!(node_b_payments.first().unwrap().amount_msat, Some(overpaid_amount));

	let node_a_payments = node_a.list_payments_matching(|p| {
		matches!(p.kind, PaymentKind::Bolt12Refund { .. }) && p.id == node_a_payment_id
	});
	assert_eq!(node_a_payments.len(), 1);
	match node_a_payments.first().unwrap().kind {
		PaymentKind::Bolt12Refund { hash, preimage, secret, .. } => {
			assert!(hash.is_some());
			assert!(preimage.is_some());
			assert!(secret.is_some());
		},
		_ => {
			panic!("Unexpected payment kind");
		},
	}
	assert_eq!(node_a_payments.first().unwrap().amount_msat, Some(overpaid_amount));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn bolt12_send_with_quantity_records_total_amount() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 4_000_000, true, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Wait until node_b broadcasted a node announcement and node_a received it.
	let has_node_announcement = |node: &ldk_node::Node, node_id: bitcoin::secp256k1::PublicKey| {
		node.network_graph()
			.node(&NodeId::from_pubkey(&node_id))
			.map_or(false, |info| info.announcement_info.is_some())
	};
	while node_b.status().latest_node_announcement_broadcast_timestamp.is_none()
		|| !has_node_announcement(&node_a, node_b.node_id())
	{
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}

	// Paying for two items of a per-item offer must pay and record the total, not the unit price.
	let unit_amount_msat = 100_000_000;
	let quantity = 2;
	let expected_amount_msat = unit_amount_msat * quantity;
	let offer = node_b
		.bolt12_payment()
		.receive(unit_amount_msat, "multi-item", None, Some(quantity))
		.unwrap();

	// Quantities the offer doesn't support are rejected up front, leaving no payment record.
	for invalid_quantity in [0, quantity + 1] {
		assert_eq!(
			node_a.bolt12_payment().send(&offer, Some(invalid_quantity), None, None),
			Err(NodeError::InvalidQuantity)
		);
		assert_eq!(
			node_a.bolt12_payment().send_using_amount(
				&offer,
				expected_amount_msat,
				Some(invalid_quantity),
				None,
				None
			),
			Err(NodeError::InvalidQuantity)
		);
	}
	assert!(node_a
		.list_payments_matching(|p| matches!(p.kind, PaymentKind::Bolt12Offer { .. }))
		.is_empty());

	let payment_id = node_a.bolt12_payment().send(&offer, Some(quantity), None, None).unwrap();

	expect_payment_successful_event!(node_a, payment_id, None);
	expect_payment_received_event!(node_b, expected_amount_msat);

	let node_a_payment = node_a.payment(&payment_id).unwrap().unwrap();
	assert_eq!(node_a_payment.amount_msat, Some(expected_amount_msat));
	assert!(matches!(
		node_a_payment.kind,
		PaymentKind::Bolt12Offer { quantity: Some(q), .. } if q == quantity
	));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn async_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let mut config_sender = random_config();
	config_sender.node_config.listening_addresses = None;
	config_sender.node_config.node_alias = None;
	config_sender.log_writer =
		TestLogWriter::Custom(Arc::new(MultiNodeLogger::new("sender      ".to_string())));
	config_sender.async_payments_role = Some(AsyncPaymentsRole::Client);
	let node_sender = setup_node(&chain_source, config_sender);

	let mut config_sender_lsp = random_config();
	config_sender_lsp.log_writer =
		TestLogWriter::Custom(Arc::new(MultiNodeLogger::new("sender_lsp  ".to_string())));
	config_sender_lsp.async_payments_role = Some(AsyncPaymentsRole::Server);
	let node_sender_lsp = setup_node(&chain_source, config_sender_lsp);

	let mut config_receiver_lsp = random_config();
	config_receiver_lsp.log_writer =
		TestLogWriter::Custom(Arc::new(MultiNodeLogger::new("receiver_lsp".to_string())));
	config_receiver_lsp.async_payments_role = Some(AsyncPaymentsRole::Server);

	let node_receiver_lsp = setup_node(&chain_source, config_receiver_lsp);

	let mut config_receiver = random_config();
	config_receiver.node_config.listening_addresses = None;
	config_receiver.node_config.node_alias = None;
	config_receiver.log_writer =
		TestLogWriter::Custom(Arc::new(MultiNodeLogger::new("receiver    ".to_string())));
	let node_receiver = setup_node(&chain_source, config_receiver);

	let address_sender = node_sender.onchain_payment().new_address().unwrap();
	let address_sender_lsp = node_sender_lsp.onchain_payment().new_address().unwrap();
	let address_receiver_lsp = node_receiver_lsp.onchain_payment().new_address().unwrap();
	let address_receiver = node_receiver.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 4_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_sender, address_sender_lsp, address_receiver_lsp, address_receiver],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_sender.sync_wallets().unwrap();
	node_sender_lsp.sync_wallets().unwrap();
	node_receiver_lsp.sync_wallets().unwrap();
	node_receiver.sync_wallets().unwrap();

	open_channel(&node_sender, &node_sender_lsp, 400_000, false, &electrsd).await;
	open_channel(&node_sender_lsp, &node_receiver_lsp, 400_000, true, &electrsd).await;
	open_channel_push_amt(
		&node_receiver,
		&node_receiver_lsp,
		400_000,
		Some(200_000_000),
		false,
		&electrsd,
	)
	.await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_sender.sync_wallets().unwrap();
	node_sender_lsp.sync_wallets().unwrap();
	node_receiver_lsp.sync_wallets().unwrap();
	node_receiver.sync_wallets().unwrap();

	expect_channel_ready_event!(node_sender, node_sender_lsp.node_id());
	expect_channel_ready_events!(
		node_sender_lsp,
		node_sender.node_id(),
		node_receiver_lsp.node_id()
	);
	expect_channel_ready_events!(
		node_receiver_lsp,
		node_sender_lsp.node_id(),
		node_receiver.node_id()
	);
	expect_channel_ready_event!(node_receiver, node_receiver_lsp.node_id());

	let has_node_announcements = |node: &ldk_node::Node| {
		node.network_graph()
			.list_nodes()
			.iter()
			.filter(|n| {
				node.network_graph().node(n).map_or(false, |info| info.announcement_info.is_some())
			})
			.count() >= 2
	};

	// Wait for everyone to see all channels and node announcements.
	while node_sender.network_graph().list_channels().len() < 1
		|| node_sender_lsp.network_graph().list_channels().len() < 1
		|| node_receiver_lsp.network_graph().list_channels().len() < 1
		|| node_receiver.network_graph().list_channels().len() < 1
		|| !has_node_announcements(&node_sender)
		|| !has_node_announcements(&node_sender_lsp)
		|| !has_node_announcements(&node_receiver_lsp)
		|| !has_node_announcements(&node_receiver)
	{
		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	}

	let recipient_id = vec![1, 2, 3];
	let blinded_paths =
		node_receiver_lsp.bolt12_payment().blinded_paths_for_async_recipient(recipient_id).unwrap();
	node_receiver.bolt12_payment().set_paths_to_static_invoice_server(blinded_paths).unwrap();

	let offer = loop {
		if let Ok(offer) = node_receiver.bolt12_payment().receive_async() {
			break offer;
		}

		tokio::time::sleep(std::time::Duration::from_millis(100)).await;
	};

	node_receiver.stop().unwrap();

	let payment_id =
		node_sender.bolt12_payment().send_using_amount(&offer, 5_000, None, None, None).unwrap();

	// Sleep to allow the payment reach a state where the htlc is held and waiting for the receiver to come online.
	tokio::time::sleep(std::time::Duration::from_millis(3000)).await;

	node_receiver.start().unwrap();

	expect_payment_successful_event!(node_sender, payment_id, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_node_announcement_propagation() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Node A will use both listening and announcement addresses
	let mut config_a = random_config();
	let node_a_alias_string = "ldk-node-a".to_string();
	let mut node_a_alias_bytes = [0u8; 32];
	node_a_alias_bytes[..node_a_alias_string.as_bytes().len()]
		.copy_from_slice(node_a_alias_string.as_bytes());
	let node_a_node_alias = Some(NodeAlias(node_a_alias_bytes));
	let node_a_announcement_addresses = generate_listening_addresses();
	config_a.node_config.node_alias = node_a_node_alias.clone();
	config_a.node_config.listening_addresses = Some(generate_listening_addresses());
	config_a.node_config.announcement_addresses = Some(node_a_announcement_addresses.clone());

	// Node B will only use listening addresses
	let mut config_b = random_config();
	let node_b_alias_string = "ldk-node-b".to_string();
	let mut node_b_alias_bytes = [0u8; 32];
	node_b_alias_bytes[..node_b_alias_string.as_bytes().len()]
		.copy_from_slice(node_b_alias_string.as_bytes());
	let node_b_node_alias = Some(NodeAlias(node_b_alias_bytes));
	let node_b_listening_addresses = generate_listening_addresses();
	config_b.node_config.node_alias = node_b_node_alias.clone();
	config_b.node_config.listening_addresses = Some(node_b_listening_addresses.clone());
	config_b.node_config.announcement_addresses = None;

	let node_a = setup_node(&chain_source, config_a);
	let node_b = setup_node(&chain_source, config_b);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();

	// Open an announced channel from node_a to node_b
	open_channel(&node_a, &node_b, 4_000_000, true, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let has_node_announcement = |node: &ldk_node::Node, node_id: bitcoin::secp256k1::PublicKey| {
		node.network_graph()
			.node(&NodeId::from_pubkey(&node_id))
			.map_or(false, |info| info.announcement_info.is_some())
	};

	while node_a.status().latest_node_announcement_broadcast_timestamp.is_none()
		|| node_b.status().latest_node_announcement_broadcast_timestamp.is_none()
		|| !has_node_announcement(&node_b, node_a.node_id())
		|| !has_node_announcement(&node_a, node_b.node_id())
	{
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}

	// Get node info from the other node's perspective
	let node_a_info = node_b.network_graph().node(&NodeId::from_pubkey(&node_a.node_id())).unwrap();
	let node_a_announcement_info = node_a_info.announcement_info.as_ref().unwrap();

	let node_b_info = node_a.network_graph().node(&NodeId::from_pubkey(&node_b.node_id())).unwrap();
	let node_b_announcement_info = node_b_info.announcement_info.as_ref().unwrap();

	// Assert that the aliases and addresses match the expected values
	#[cfg(not(feature = "uniffi"))]
	assert_eq!(node_a_announcement_info.alias(), &node_a_node_alias.unwrap());
	#[cfg(feature = "uniffi")]
	assert_eq!(node_a_announcement_info.alias, node_a_alias_string);

	#[cfg(not(feature = "uniffi"))]
	assert_eq!(node_a_announcement_info.addresses(), &node_a_announcement_addresses);
	#[cfg(feature = "uniffi")]
	assert_eq!(node_a_announcement_info.addresses, node_a_announcement_addresses);

	#[cfg(not(feature = "uniffi"))]
	assert_eq!(node_b_announcement_info.alias(), &node_b_node_alias.unwrap());
	#[cfg(feature = "uniffi")]
	assert_eq!(node_b_announcement_info.alias, node_b_alias_string);

	#[cfg(not(feature = "uniffi"))]
	assert_eq!(node_b_announcement_info.addresses(), &node_b_listening_addresses);
	#[cfg(feature = "uniffi")]
	assert_eq!(node_b_announcement_info.addresses, node_b_listening_addresses);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn generate_bip21_uri() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premined_sats = 5_000_000;

	let expected_amount_sats = 100_000;
	let expiry_sec = 4_000;

	// Test 1: Verify URI generation (on-chain + BOLT11) works
	// even before any channels are opened. This checks the graceful fallback behavior.
	let initial_uni_payment = node_b
		.unified_payment()
		.receive(expected_amount_sats, "asdf", expiry_sec)
		.expect("Failed to generate URI");
	println!("Initial URI (no channels): {}", initial_uni_payment);

	assert!(initial_uni_payment.contains("bitcoin:"));
	assert!(initial_uni_payment.contains("lightning="));
	assert!(!initial_uni_payment.contains("lno=")); // BOLT12 requires channels

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premined_sats),
	)
	.await;

	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 4_000_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Test 2: Verify URI generation (on-chain + BOLT11 + BOLT12) works after channels are established.
	let uni_payment = node_b
		.unified_payment()
		.receive(expected_amount_sats, "asdf", expiry_sec)
		.expect("Failed to generate URI");

	println!("Generated URI: {}", uni_payment);
	assert!(uni_payment.contains("bitcoin:"));
	assert!(uni_payment.contains("lightning="));
	assert!(uni_payment.contains("lno="));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn unified_receive_rejects_msat_overflow() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node = setup_node(&chain_source, random_config());

	assert_eq!(
		Err(NodeError::InvalidAmount),
		node.unified_payment().receive(u64::MAX, "asdf", 4_000)
	);
}

/// A [`KVStore`] that fails every `write` to the payments namespace once `fail_writes` is set,
/// while keeping everything else operational. Used to arm a `PersistenceFailed` regression case
/// on top of an otherwise-normal node, without needing a dedicated node/channel fixture.
struct PaymentFailingStore {
	inner: Arc<InMemoryStore>,
	fail_writes: Arc<AtomicBool>,
}

impl KVStore for PaymentFailingStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, lightning::io::Error>> + 'static + Send {
		KVStore::read(&*self.inner, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		let inner = Arc::clone(&self.inner);
		let fail_writes = Arc::clone(&self.fail_writes);
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		async move {
			// Only fail payment-store writes. Failing every write (e.g. channel monitor
			// updates) would crash the background processor, defeating the test.
			if fail_writes.load(Ordering::Acquire) && primary_namespace == "payments" {
				return Err(lightning::io::Error::new(
					lightning::io::ErrorKind::Other,
					"injected payment persistence failure",
				));
			}
			KVStore::write(&*inner, &primary_namespace, &secondary_namespace, &key, buf).await
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), lightning::io::Error>> + 'static + Send {
		KVStore::remove(&*self.inner, primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, lightning::io::Error>> + 'static + Send {
		KVStore::list(&*self.inner, primary_namespace, secondary_namespace)
	}
}

impl PaginatedKVStore for PaymentFailingStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, lightning::io::Error>> + 'static + Send
	{
		PaginatedKVStore::list_paginated(
			&*self.inner,
			primary_namespace,
			secondary_namespace,
			page_token,
		)
	}
}

/// Builds `node_a` on a [`PaymentFailingStore`] the caller can arm later via `fail_writes`, and
/// `node_b` on the default store — otherwise identical to `setup_two_nodes`. Lets a single test
/// flow cover the `PersistenceFailed` fallback hazard on top of the fixture it already needs for
/// the normal unified-payment paths, instead of duplicating that fixture in a standalone test.
fn setup_two_nodes_with_failing_store_a(
	chain_source: &TestChainSource, fail_writes: Arc<AtomicBool>,
) -> (TestNode, TestNode) {
	let config_a = random_config();
	setup_builder!(builder_a, config_a.node_config);
	configure_chain_source(chain_source, &mut builder_a, &config_a);
	builder_a.set_async_payments_role(config_a.async_payments_role).unwrap();
	let failing_store = PaymentFailingStore { inner: Arc::new(InMemoryStore::new()), fail_writes };
	let node_a = builder_a.build_with_store(config_a.node_entropy.into(), failing_store).unwrap();
	node_a.start().unwrap();

	let mut config_b = random_config();
	config_b.node_config.manually_handle_unknown_bolt11_payments = true;
	let node_b = setup_node(chain_source, config_b);

	(node_a, node_b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn unified_send_receive_bip21_uri() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let fail_writes = Arc::new(AtomicBool::new(false));
	let (node_a, node_b) =
		setup_two_nodes_with_failing_store_a(&chain_source, Arc::clone(&fail_writes));

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premined_sats = 5_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premined_sats),
	)
	.await;

	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 4_000_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Sleep until we broadcast a node announcement.
	while node_b.status().latest_node_announcement_broadcast_timestamp.is_none() {
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}

	// Sleep one more sec to make sure the node announcement propagates.
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;

	let expected_amount_sats = 100_000;
	let expiry_sec = 4_000;

	let uni_payment = node_b.unified_payment().receive(expected_amount_sats, "asdf", expiry_sec);
	let uri_str = uni_payment.clone().unwrap();

	// The offer must expire together with the rest of the URI.
	let offer_str = uri_str.split("&lno=").nth(1).unwrap().split('&').next().unwrap();
	let offer = offer_str.to_lowercase().parse::<lightning::offers::offer::Offer>().unwrap();
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
	let offer_expiry = offer.absolute_expiry().expect("unified offer must honor the URI expiry");
	assert!(offer_expiry > now);
	assert!(offer_expiry <= now + Duration::from_secs(expiry_sec as u64));

	let offer_payment_id: PaymentId =
		match node_a.unified_payment().send(&uri_str, None, None).await {
			Ok(UnifiedPaymentResult::Bolt12 { payment_id }) => {
				println!("\nBolt12 payment sent successfully with PaymentID: {:?}", payment_id);
				payment_id
			},
			Ok(UnifiedPaymentResult::Bolt11 { payment_id: _ }) => {
				panic!("Expected Bolt12 payment but got Bolt11");
			},
			Ok(UnifiedPaymentResult::Onchain { txid: _ }) => {
				panic!("Expected Bolt12 payment but got On-chain transaction");
			},
			Err(e) => {
				panic!("Expected Bolt12 payment but got error: {:?}", e);
			},
		};

	expect_payment_successful_event!(node_a, offer_payment_id, None);

	// Cut off the BOLT12 part to fallback to BOLT11.
	let uri_str_without_offer = uri_str.split("&lno=").next().unwrap();
	let invoice_payment_id: PaymentId =
		match node_a.unified_payment().send(uri_str_without_offer, None, None).await {
			Ok(UnifiedPaymentResult::Bolt12 { payment_id: _ }) => {
				panic!("Expected Bolt11 payment but got Bolt12");
			},
			Ok(UnifiedPaymentResult::Bolt11 { payment_id }) => {
				println!("\nBolt11 payment sent successfully with PaymentID: {:?}", payment_id);
				payment_id
			},
			Ok(UnifiedPaymentResult::Onchain { txid: _ }) => {
				panic!("Expected Bolt11 payment but got on-chain transaction");
			},
			Err(e) => {
				panic!("Expected Bolt11 payment but got error: {:?}", e);
			},
		};
	expect_payment_successful_event!(node_a, invoice_payment_id, None);

	// Regression test for https://github.com/lightningdevkit/ldk-node/issues/1033: retrying
	// the same BOLT11 invoice must return DuplicatePayment, not fall back to on-chain.
	let duplicate_result = node_a.unified_payment().send(uri_str_without_offer, None, None).await;
	match duplicate_result {
		Err(NodeError::DuplicatePayment) => {
			// Expected — this is the fix for #1033.
		},
		Ok(UnifiedPaymentResult::Onchain { txid }) => {
			panic!(
				"Regression: duplicate BOLT11 payment fell back to on-chain. txid={}. See #1033",
				txid
			);
		},
		other => panic!("Expected DuplicatePayment error on retry, got: {:?}", other),
	}

	let expect_onchain_amount_sats = 800_000;
	let onchain_uni_payment =
		node_b.unified_payment().receive(expect_onchain_amount_sats, "asdf", 4_000).unwrap();

	// Cut off any lightning part to fallback to on-chain only.
	let uri_str_without_lightning = onchain_uni_payment.split("&lightning=").next().unwrap();
	let txid = match node_a.unified_payment().send(&uri_str_without_lightning, None, None).await {
		Ok(UnifiedPaymentResult::Bolt12 { payment_id: _ }) => {
			panic!("Expected on-chain payment but got Bolt12")
		},
		Ok(UnifiedPaymentResult::Bolt11 { payment_id: _ }) => {
			panic!("Expected on-chain payment but got Bolt11");
		},
		Ok(UnifiedPaymentResult::Onchain { txid }) => {
			println!("\nOn-chain transaction successful with Txid: {}", txid);
			txid
		},
		Err(e) => {
			panic!("Expected on-chain payment but got error: {:?}", e);
		},
	};

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	wait_for_tx(&electrsd.client, txid).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	assert_eq!(node_b.list_balances().total_onchain_balance_sats, 800_000);
	assert_eq!(node_b.list_balances().total_lightning_balance_sats, 200_000);

	// Regression test: a payment-store persistence failure on the BOLT11 leg — which can occur
	// after the Lightning payment has already been initiated with the ChannelManager — must also
	// abort rather than fall back to on-chain. Arm node_a's store and send a fresh BOLT11-only
	// URI to isolate the BOLT11 leg from the BOLT12/on-chain legs already exercised above.
	fail_writes.store(true, Ordering::Release);

	let fresh_amount_sats = 50_000;
	let fresh_uri = node_b.unified_payment().receive(fresh_amount_sats, "asdf", 4_000).unwrap();
	let fresh_uri_bolt11_only = fresh_uri.split("&lno=").next().unwrap();

	let persistence_result = node_a.unified_payment().send(fresh_uri_bolt11_only, None, None).await;
	match persistence_result {
		Err(NodeError::PersistenceFailed) => {
			// Expected — the unified payment must abort, not fall back to on-chain.
		},
		Ok(UnifiedPaymentResult::Onchain { txid }) => {
			panic!("Regression: PersistenceFailed fell back to on-chain. txid={}", txid);
		},
		other => panic!("Expected PersistenceFailed error, got: {:?}", other),
	}

	let onchain_payments = node_a.list_all_payments().into_iter().any(|p| {
		matches!(p.kind, PaymentKind::Onchain { .. })
			&& p.amount_msat == Some(fresh_amount_sats as u64 * 1000)
	});
	assert!(
		!onchain_payments,
		"An on-chain payment for the fresh amount was broadcast despite PersistenceFailed"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_client_service_integration() {
	do_lsps2_client_service_integration(true).await;
	do_lsps2_client_service_integration(false).await;
}

async fn do_lsps2_client_service_integration(client_trusts_lsp: bool) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	// Setup three nodes: service, client, and payer
	let channel_opening_fee_ppm = 10_000;
	let channel_over_provisioning_ppm = 100_000;
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm,
		channel_over_provisioning_ppm,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 1_000,
		max_client_to_self_delay: 1024,
		client_trusts_lsp,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();

	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let mut client_config = random_config();
	client_config.node_config.manually_handle_unknown_bolt11_payments = true;
	client_config.node_config.inbound_splice_min_depth = Some(0);
	client_config.node_config.outbound_splice_min_depth = Some(0);
	let client_seed = [42; 64];
	#[cfg(not(feature = "uniffi"))]
	{
		client_config.node_entropy = NodeEntropy::from_seed_bytes(client_seed);
	}
	#[cfg(feature = "uniffi")]
	{
		client_config.node_entropy = NodeEntropy::from_seed_bytes(client_seed.to_vec()).unwrap();
	}
	let client_master_key =
		bitcoin::bip32::Xpriv::new_master(client_config.node_config.network, &client_seed).unwrap();
	let client_keys = lightning::sign::KeysManager::new(
		&client_master_key.private_key.secret_bytes(),
		0,
		0,
		true,
	);
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr, None, true);
	let client_store =
		TestSyncStore::new(client_config.node_config.storage_dir_path.clone().into());
	let client_node = client_builder
		.build_with_store(client_config.node_entropy.into(), client_store.clone())
		.unwrap();
	client_node.start().unwrap();

	let fee_test_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("fee limit")).unwrap())
			.into();
	// Distinguish client fee rejection from the LSP's LiquidityRequestFailed.
	for (amount, expected) in [
		(999, Err(NodeError::LiquidityFeeTooHigh)),
		(1_000, Err(NodeError::LiquidityRequestFailed)),
		(1_001, Ok(())),
	] {
		assert_eq!(
			client_node
				.bolt11_payment()
				.receive_via_jit_channel(amount, &fee_test_description, 1024)
				.map(|_| ()),
			expected
		);
	}

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	// The service opens four JIT channels below without syncing in between. Each needs a coin of
	// its own: the wallet learns of a funding transaction's change only from a sync, and the
	// inputs of a funding transaction withheld for an unclaimed payment stay locked.
	let mut funded_addrs: Vec<_> =
		(0..4).map(|_| service_node.onchain_payment().new_address().unwrap()).collect();
	let client_addr = client_node.onchain_payment().new_address().unwrap();
	let payer_addr = payer_node.onchain_payment().new_address().unwrap();

	funded_addrs.extend([client_addr, payer_addr]);

	let premine_amount_sat = 10_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		funded_addrs,
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	// Open a channel payer -> service that will allow paying the JIT invoice
	println!("Opening channel payer_node -> service_node!");
	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;

	println!("Generating JIT invoice!");
	let offer = client_node.bolt11_payment().lsps2_offers().unwrap().pop().unwrap();
	assert_eq!(offer.lsp_node_id, service_node_id);
	assert_eq!(offer.opening_fee_params.proportional, channel_opening_fee_ppm);
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel_with_offer(
			jit_amount_msat,
			&invoice_description.into(),
			1024,
			offer,
		)
		.unwrap();

	// Have the payer_node pay the invoice, therby triggering channel open service_node -> client_node.
	println!("Paying JIT invoice!");
	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());

	let service_fee_msat = (jit_amount_msat * channel_opening_fee_ppm as u64) / 1_000_000;
	let expected_received_amount_msat = jit_amount_msat - service_fee_msat;
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	let client_payment_id =
		expect_payment_received_event!(client_node, expected_received_amount_msat);
	let client_payment = client_node.payment(&client_payment_id).unwrap().unwrap();
	match client_payment.kind {
		PaymentKind::Bolt11 { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(service_fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}

	let expected_channel_overprovisioning_msat =
		(expected_received_amount_msat * channel_over_provisioning_ppm as u64) / 1_000_000;
	let expected_channel_size_sat =
		(expected_received_amount_msat + expected_channel_overprovisioning_msat) / 1000;
	let channel_value_sats = client_node.list_channels().first().unwrap().channel_value_sats;
	assert_eq!(channel_value_sats, expected_channel_size_sat);

	println!("Generating regular invoice!");
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap()).into();
	let amount_msat = 5_000_000;
	let invoice =
		client_node.bolt11_payment().receive(amount_msat, &invoice_description, 1024).unwrap();

	// Have the payer_node pay the invoice, to check regular forwards service_node -> client_node
	// are working as expected.
	println!("Paying regular invoice!");
	let payment_id = payer_node.bolt11_payment().send(&invoice, None).unwrap();
	expect_payment_successful_event!(payer_node, payment_id, None);
	expect_event!(service_node, PaymentForwarded);
	expect_payment_received_event!(client_node, amount_msat);

	// Bypass the intercept SCID using the existing service -> client channel. Re-signing a
	// smaller invoice only bypasses the sending API's amount check; the recipient gets the
	// original payment hash, secret, and metadata, as it would from a malicious payer.
	for payment_hash in [None, Some(PaymentHash::from(PaymentPreimage([44; 32])))] {
		let invoice = match payment_hash {
			None => client_node.bolt11_payment().receive_via_jit_channel(
				jit_amount_msat,
				&invoice_description,
				1024,
			),
			Some(hash) => client_node.bolt11_payment().receive_via_jit_channel_for_hash(
				jit_amount_msat,
				&invoice_description,
				1024,
				hash,
			),
		}
		.unwrap();
		let invoice: &lightning_invoice::Bolt11Invoice = &invoice;
		let underpayment = lightning_invoice::InvoiceBuilder::new(invoice.currency())
			.description("Underpay JIT invoice".to_owned())
			.payment_hash(invoice.payment_hash())
			.payment_secret(*invoice.payment_secret())
			.payment_metadata(invoice.payment_metadata().unwrap().clone())
			.amount_milli_satoshis(1_000_000)
			.current_timestamp()
			.min_final_cltv_expiry_delta(invoice.min_final_cltv_expiry_delta())
			.build_signed(|hash| {
				bitcoin::secp256k1::Secp256k1::new()
					.sign_ecdsa_recoverable(hash, &client_keys.get_node_secret_key())
			})
			.unwrap();
		assert_eq!(underpayment.recover_payee_pub_key(), client_node.node_id());
		#[cfg(feature = "uniffi")]
		let underpayment = Arc::new(underpayment.into());
		let payment_id = service_node.bolt11_payment().send(&underpayment, None).unwrap();
		expect_event!(service_node, PaymentFailed);
		assert_eq!(
			service_node.payment(&payment_id).unwrap().unwrap().status,
			PaymentStatus::Failed
		);
		match client_node.next_event_async().await {
			Event::PaymentReceiveFailed { payment_hash: failed_hash, .. }
				if failed_hash == invoice.payment_hash() =>
			{
				client_node.event_handled().unwrap();
			},
			event => panic!(
				"JIT invoice accepted an underpayment (custom hash: {}): {:?}",
				payment_hash.is_some(),
				event
			),
		}
	}

	////////////////////////////////////////////////////////////////////////////
	// receive_via_jit_channel_for_hash and claim_for_id
	////////////////////////////////////////////////////////////////////////////
	println!("Generating JIT invoice!");
	// Increase the amount to make sure it does not fit into the existing channels.
	let jit_amount_msat = 200_000_000;
	let manual_preimage = PaymentPreimage([42u8; 32]);
	let manual_payment_hash: PaymentHash = manual_preimage.into();
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel_for_hash(
			jit_amount_msat,
			&invoice_description,
			1024,
			manual_payment_hash,
		)
		.unwrap();

	// Have the payer_node pay the invoice. It is over the client's channel, so the service splices
	// into it, unless the client trusts the LSP, whose funding a splice can't withhold.
	println!("Paying JIT invoice!");
	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	if client_trusts_lsp {
		expect_channel_pending_event!(service_node, client_node.node_id());
	} else {
		expect_splice_negotiated_event!(service_node, client_node.node_id());
	}
	expect_channel_ready_event!(service_node, client_node.node_id());
	if client_trusts_lsp {
		expect_channel_pending_event!(client_node, service_node.node_id());
	}
	expect_channel_ready_event!(client_node, service_node.node_id());

	let service_fee_msat = (jit_amount_msat * channel_opening_fee_ppm as u64) / 1_000_000;
	let expected_received_amount_msat = jit_amount_msat - service_fee_msat;
	let (client_payment_id, _) = expect_payment_claimable_event!(
		client_node,
		manual_payment_hash,
		expected_received_amount_msat
	);
	assert_ne!(client_payment_id.0, manual_payment_hash.0);
	assert_eq!(
		client_node.payment(&client_payment_id).unwrap().unwrap().amount_msat,
		Some(expected_received_amount_msat)
	);
	println!("Claiming payment!");
	client_node.bolt11_payment().claim_for_id(client_payment_id, manual_preimage).unwrap();

	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	let received_payment_id =
		expect_payment_received_event!(client_node, expected_received_amount_msat);
	assert_eq!(received_payment_id, client_payment_id);
	let client_payment = client_node.payment(&client_payment_id).unwrap().unwrap();
	match client_payment.kind {
		PaymentKind::Bolt11 { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(service_fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}

	////////////////////////////////////////////////////////////////////////////
	// receive_via_jit_channel_for_hash and fail_for_id
	////////////////////////////////////////////////////////////////////////////
	println!("Generating JIT invoice!");
	// Increase the amount to make sure it does not fit into the existing channels.
	let jit_amount_msat = 400_000_000;
	let manual_preimage = PaymentPreimage([43u8; 32]);
	let manual_payment_hash: PaymentHash = manual_preimage.into();
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel_for_hash(
			jit_amount_msat,
			&invoice_description,
			1024,
			manual_payment_hash,
		)
		.unwrap();

	// Have the payer_node pay the invoice. It is over the client's channel, so the service splices
	// into it, unless the client trusts the LSP, whose funding a splice can't withhold.
	println!("Paying JIT invoice!");
	let _payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	if client_trusts_lsp {
		expect_channel_pending_event!(service_node, client_node.node_id());
	} else {
		expect_splice_negotiated_event!(service_node, client_node.node_id());
	}
	expect_channel_ready_event!(service_node, client_node.node_id());
	if client_trusts_lsp {
		expect_channel_pending_event!(client_node, service_node.node_id());
	}
	expect_channel_ready_event!(client_node, service_node.node_id());

	let service_fee_msat = (jit_amount_msat * channel_opening_fee_ppm as u64) / 1_000_000;
	let expected_received_amount_msat = jit_amount_msat - service_fee_msat;
	let (client_payment_id, _) = expect_payment_claimable_event!(
		client_node,
		manual_payment_hash,
		expected_received_amount_msat
	);
	assert_ne!(client_payment_id.0, manual_payment_hash.0);
	println!("Failing payment!");
	client_node.bolt11_payment().fail_for_id(client_payment_id).unwrap();

	expect_event!(payer_node, PaymentFailed);
	expect_event!(client_node, PaymentReceiveFailed);
	assert_eq!(
		client_node.payment(&client_payment_id).unwrap().unwrap().status,
		PaymentStatus::Failed
	);

	// Variable-amount fees must be computed from the gross payment.
	let variable_invoice = client_node
		.bolt11_payment()
		.receive_variable_amount_via_jit_channel(&invoice_description, 1024)
		.unwrap();
	let variable_amount_msat = 20_000_000;
	let variable_fee_msat = (variable_amount_msat * channel_opening_fee_ppm as u64) / 1_000_000;
	let channel_count = client_node.list_channels().len();
	let variable_payment_id = payer_node
		.bolt11_payment()
		.send_using_amount(&variable_invoice, variable_amount_msat, None)
		.unwrap();
	// The client's channels can carry it, so it is spliced into one rather than opening another,
	// unless the client trusts the LSP, whose funding a splice can't withhold.
	if client_trusts_lsp {
		expect_channel_pending_event!(service_node, client_node.node_id());
	} else {
		expect_splice_negotiated_event!(service_node, client_node.node_id());
	}
	expect_channel_ready_event!(service_node, client_node.node_id());
	if client_trusts_lsp {
		expect_channel_pending_event!(client_node, service_node.node_id());
	}
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_received_event!(client_node, variable_amount_msat - variable_fee_msat);
	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, variable_payment_id, None);
	let new_channels = usize::from(client_trusts_lsp);
	assert_eq!(client_node.list_channels().len(), channel_count + new_channels);

	// BOLT11 receives are one-off, so none of the above may leave a replacement lease behind.
	assert!(KVStore::list(&client_store, "lsps2_leases", "").await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn bolt12_lsps2_client_service_integration() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	let channel_opening_fee_ppm = 10_000;
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: true,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();

	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let client_config = random_config();
	let client_store =
		TestSyncStore::new(client_config.node_config.storage_dir_path.clone().into());
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder
		.build_with_store(client_config.node_entropy.into(), client_store.clone())
		.unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	let client_addr = client_node.listening_addresses().unwrap().first().unwrap().clone();
	payer_node.connect(client_node.node_id(), client_addr, false).unwrap();

	// The service opens three JIT channels below without mining or syncing in between. Each
	// needs a coin of its own: a funding transaction's inputs stay locked until the wallet sees
	// it confirm, and the wallet learns of its change only from a sync.
	let mut funded_addrs: Vec<_> =
		(0..3).map(|_| service_node.onchain_payment().new_address().unwrap()).collect();
	let client_onchain_addr = client_node.onchain_payment().new_address().unwrap();
	let payer_onchain_addr = payer_node.onchain_payment().new_address().unwrap();
	funded_addrs.extend([client_onchain_addr, payer_onchain_addr]);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		funded_addrs,
		Amount::from_sat(10_000_000),
	)
	.await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());
	while payer_node.status().latest_node_announcement_broadcast_timestamp.is_none() {
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;

	let fixed_amount_msat = 100_000_000;
	// A unified URI's offer must register a lease target as well, so that its first payer need not
	// wait for an on-demand negotiation. The client has no channel yet, so a lease is negotiated
	// in the background right away.
	assert!(client_node.list_channels().is_empty());
	assert!(KVStore::list(&client_store, "lsps2_leases", "").await.unwrap().is_empty());
	let unified_uri =
		client_node.unified_payment().receive(fixed_amount_msat / 1_000, "unified", 3_600).unwrap();
	assert!(unified_uri.to_lowercase().contains("lno="), "unified URI should carry an offer");
	tokio::time::timeout(std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while KVStore::list(&client_store, "lsps2_leases", "").await.unwrap().is_empty() {
			tokio::time::sleep(std::time::Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("unified offer should pre-negotiate a lease");

	// The recipient has no channel yet, but the connected payer gives the default message router a
	// peer through which it can construct an offer path. This keeps the long-lived offer addressed
	// by a blinded node path; the single-use intercept SCID is introduced only in the invoice.
	assert!(client_node.list_channels().is_empty());
	let fixed_offer =
		client_node.bolt12_payment().receive(fixed_amount_msat, "fixed", None, None).unwrap();
	assert!(!fixed_offer.paths().is_empty());
	assert_ne!(fixed_offer.issuer_signing_pubkey(), Some(client_node.node_id()));
	let fixed_payment_id =
		payer_node.bolt12_payment().send(&fixed_offer, None, None, None).unwrap();

	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, fixed_payment_id, None);
	let fixed_fee_msat = fixed_amount_msat * channel_opening_fee_ppm as u64 / 1_000_000;
	let fixed_received_msat = fixed_amount_msat - fixed_fee_msat;
	let fixed_receiver_payment_id =
		expect_payment_received_event!(client_node, fixed_received_msat);
	match client_node.payment(&fixed_receiver_payment_id).unwrap().unwrap().kind {
		PaymentKind::Bolt12Offer { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(fixed_fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}

	// The over-provisioned part of the first JIT channel can receive this payment in full. The
	// offers flow must therefore keep the ordinary blinded path and avoid negotiating or exposing a
	// second intercept SCID.
	let client_channel_count = client_node.list_channels().len();
	let service_channel_count = service_node.list_channels().len();
	let ordinary_amount_msat = 5_000_000;
	let ordinary_offer = client_node
		.bolt12_payment()
		.receive(ordinary_amount_msat, "existing inbound", None, None)
		.unwrap();
	let ordinary_payment_id =
		payer_node.bolt12_payment().send(&ordinary_offer, None, None, None).unwrap();

	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, ordinary_payment_id, None);
	let ordinary_receiver_payment_id =
		expect_payment_received_event!(client_node, ordinary_amount_msat);
	match client_node.payment(&ordinary_receiver_payment_id).unwrap().unwrap().kind {
		PaymentKind::Bolt12Offer { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, None);
		},
		_ => panic!("Unexpected payment kind"),
	}
	assert_eq!(client_node.list_channels().len(), client_channel_count);
	assert_eq!(service_node.list_channels().len(), service_channel_count);

	let persisted_lease_key =
		tokio::time::timeout(std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
			loop {
				let keys = KVStore::list(&client_store, "lsps2_leases", "").await.unwrap();
				if let Some(key) = keys.first() {
					return key.clone();
				}
				tokio::time::sleep(std::time::Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("replacement lease should be persisted");
	assert!(KVStore::read(&client_store, "lsps2_leases", "", &persisted_lease_key).await.is_ok());

	let client_node_id = client_node.node_id();
	client_node.stop().unwrap();
	drop(client_node);
	tokio::time::timeout(std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while payer_node.list_peers().iter().any(|peer| peer.node_id == client_node_id)
			|| service_node.list_peers().iter().any(|peer| peer.node_id == client_node_id)
		{
			tokio::time::sleep(std::time::Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("peers should observe the stopped client");

	setup_builder!(restarted_client_builder, client_config.node_config);
	restarted_client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	restarted_client_builder.add_liquidity_source(
		service_node_id,
		service_addr.clone(),
		None,
		true,
	);
	let client_node = restarted_client_builder
		.build_with_store(client_config.node_entropy.into(), client_store.clone())
		.unwrap();
	assert_eq!(client_node.node_id(), client_node_id);
	assert!(KVStore::read(&client_store, "lsps2_leases", "", &persisted_lease_key).await.is_ok());
	client_node.start().unwrap();
	let client_addr = client_node.listening_addresses().unwrap().first().unwrap().clone();
	payer_node.connect(client_node.node_id(), client_addr, false).unwrap();

	let restored_payment_id =
		payer_node.bolt12_payment().send(&fixed_offer, None, None, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	loop {
		let event = tokio::time::timeout(
			std::time::Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
			client_node.next_event_async(),
		)
		.await
		.expect("restored client should receive a payment event");
		match event {
			Event::ChannelPending { counterparty_node_id, .. } => {
				assert_eq!(counterparty_node_id, service_node.node_id());
				client_node.event_handled().unwrap();
				break;
			},
			Event::PaymentReceived { payment_id, amount_msat, .. } => {
				assert_eq!(payment_id, ordinary_receiver_payment_id);
				assert_eq!(amount_msat, ordinary_amount_msat);
				client_node.event_handled().unwrap();
			},
			unexpected => panic!("Unexpected event after restoring client: {unexpected:?}"),
		}
	}
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, restored_payment_id, None);
	let restored_receiver_payment_id =
		expect_payment_received_event!(client_node, fixed_received_msat);
	match client_node.payment(&restored_receiver_payment_id).unwrap().unwrap().kind {
		PaymentKind::Bolt12Offer { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(fixed_fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}
	assert!(
		KVStore::read(&client_store, "lsps2_leases", "", &persisted_lease_key).await.is_err(),
		"the restored lease must be consumed instead of renegotiating"
	);

	// The fixed JIT channels cannot carry this larger variable payment. The variable offer disables
	// MPP, so the payer must use the fresh JIT path rather than splitting across the existing paths.
	let variable_amount_msat = 200_000_000;
	let variable_offer =
		client_node.bolt12_payment().receive_variable_amount("variable", None).unwrap();
	let variable_payment_id = payer_node
		.bolt12_payment()
		.send_using_amount(&variable_offer, variable_amount_msat, None, None, None)
		.unwrap();

	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, variable_payment_id, None);
	let variable_fee_msat = variable_amount_msat * channel_opening_fee_ppm as u64 / 1_000_000;
	let variable_received_msat = variable_amount_msat - variable_fee_msat;
	let variable_receiver_payment_id =
		expect_payment_received_event!(client_node, variable_received_msat);
	match client_node.payment(&variable_receiver_payment_id).unwrap().unwrap().kind {
		PaymentKind::Bolt12Offer { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(variable_fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn facade_logging() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let logger = init_log_logger(LevelFilter::Trace);
	let mut config = random_config();
	config.log_writer = TestLogWriter::LogFacade;

	println!("== Facade logging starts ==");
	let _node = setup_node(&chain_source, config);

	assert!(!logger.retrieve_logs().is_empty());
	for (_, entry) in logger.retrieve_logs().iter().enumerate() {
		validate_log_entry(entry);
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn spontaneous_send_with_custom_preimage() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	let premine_sat = 1_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(premine_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 500_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let seed = b"test_payment_preimage";
	let bytes: Sha256Hash = Sha256Hash::hash(seed);
	let custom_bytes = bytes.to_byte_array();
	let custom_preimage = PaymentPreimage(custom_bytes);

	let amount_msat = 100_000;
	let payment_id = node_a
		.spontaneous_payment()
		.send_with_preimage(amount_msat, node_b.node_id(), custom_preimage, None)
		.unwrap();

	// check payment status and verify stored preimage
	expect_payment_successful_event!(node_a, payment_id, None);
	let details: PaymentDetails =
		node_a.list_payments_matching(|p| p.id == payment_id).first().unwrap().clone();
	assert_eq!(details.status, PaymentStatus::Succeeded);
	if let PaymentKind::Spontaneous { preimage: Some(pi), .. } = details.kind {
		assert_eq!(pi.0, custom_bytes);
	} else {
		panic!("Expected a spontaneous PaymentKind with a preimage");
	}

	// Verify receiver side (node_b)
	expect_payment_received_event!(node_b, amount_msat);
	let receiver_payments: Vec<PaymentDetails> = node_b.list_payments_matching(|p| {
		p.direction == PaymentDirection::Inbound
			&& matches!(p.kind, PaymentKind::Spontaneous { .. })
	});

	assert_eq!(receiver_payments.len(), 1);
	let receiver_details = &receiver_payments[0];
	assert_eq!(receiver_details.status, PaymentStatus::Succeeded);
	assert_eq!(receiver_details.amount_msat, Some(amount_msat));
	assert_eq!(receiver_details.direction, PaymentDirection::Inbound);

	// Verify receiver also has the same preimage
	if let PaymentKind::Spontaneous { preimage: Some(pi), .. } = &receiver_details.kind {
		assert_eq!(pi.0, custom_bytes);
	} else {
		panic!("Expected receiver to have spontaneous PaymentKind with preimage");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn live_node_apis_return_not_running_after_stop() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();

	let description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("test")).unwrap());
	let invoice = node_b.bolt11_payment().receive(1_000_000, &description.clone().into(), 3600);
	let invoice = invoice.unwrap();
	let node_b_id = node_b.node_id();
	let node_b_addr = node_b.listening_addresses().unwrap().first().unwrap().clone();
	let btc_address = node_b.onchain_payment().new_address().unwrap();

	node_a.stop().unwrap();

	let payment_id = PaymentId([0; 32]);
	let preimage = PaymentPreimage([0; 32]);
	let user_channel_id = ldk_node::UserChannelId(0);

	// On-chain.
	assert_eq!(
		node_a.onchain_payment().send_to_address(&btc_address, 10_000, None, None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.onchain_payment().send_all_to_address(&btc_address, true, None, None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(node_a.onchain_payment().bump_fee_rbf(payment_id, None), Err(NodeError::NotRunning));

	// Channels.
	assert_eq!(
		node_a.open_channel(node_b_id, node_b_addr.clone(), 100_000, None, None, None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.splice_in(&user_channel_id, node_b_id, 10_000, None, None, UserSpliceId(0)),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.splice_out(
			&user_channel_id,
			node_b_id,
			&btc_address,
			10_000,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.splice_out_max(
			&user_channel_id,
			node_b_id,
			&btc_address,
			None,
			None,
			UserSpliceId(0)
		),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.bump_channel_funding_fee(&user_channel_id, node_b_id, None, None, None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(node_a.close_channel(&user_channel_id, node_b_id), Err(NodeError::NotRunning));
	assert_eq!(
		node_a.force_close_channel(&user_channel_id, node_b_id, None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.update_channel_config(&user_channel_id, node_b_id, Default::default()),
		Err(NodeError::NotRunning)
	);
	assert_eq!(node_a.connect(node_b_id, node_b_addr.clone(), false), Err(NodeError::NotRunning));
	assert_eq!(node_a.sync_wallets(), Err(NodeError::NotRunning));

	// Payments.
	assert_eq!(node_a.bolt11_payment().send(&invoice, None), Err(NodeError::NotRunning));
	assert_eq!(
		node_a.bolt11_payment().claim_for_id(payment_id, preimage),
		Err(NodeError::NotRunning)
	);
	assert_eq!(node_a.bolt11_payment().fail_for_id(payment_id), Err(NodeError::NotRunning));
	assert_eq!(
		node_a.bolt11_payment().receive_via_jit_channel(1_000_000, &description.into(), 3600),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).map(|_| ()),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_a.spontaneous_payment().send(1_000, node_b_id, None),
		Err(NodeError::NotRunning)
	);

	// Liquidity.
	assert_eq!(
		node_a.liquidity().add_liquidity_source(node_b_id, node_b_addr, None, false),
		Err(NodeError::NotRunning)
	);

	// The node is fully functional again after a restart.
	node_a.start().unwrap();
	node_a.sync_wallets().unwrap();
	assert!(node_a.onchain_payment().send_to_address(&btc_address, 10_000, None, None).is_ok());

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn drop_in_async_context() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let config = random_config();
	let node = setup_node(&chain_source, config);
	node.stop().unwrap();
}

/// The LSPS2 service only opens a JIT channel if the client's `to_self_delay` stays within the
/// `max_client_to_self_delay` agreed upon in the selected opening fee parameters. The client uses
/// LDK's default of `BREAKDOWN_TIMEOUT`, so a limit one block below it aborts the open, while a
/// limit equal to it lets the open go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_enforces_max_client_to_self_delay() {
	do_lsps2_service_enforces_max_client_to_self_delay(BREAKDOWN_TIMEOUT as u32 - 1, false).await;
	do_lsps2_service_enforces_max_client_to_self_delay(BREAKDOWN_TIMEOUT as u32, true).await;
}

async fn do_lsps2_service_enforces_max_client_to_self_delay(
	max_client_to_self_delay: u32, expect_open: bool,
) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 1_000,
		max_client_to_self_delay,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();

	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let client_config = random_config();
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr, None, false);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	let service_addr = service_node.onchain_payment().new_address().unwrap();
	let payer_addr = payer_node.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr, payer_addr],
		Amount::from_sat(10_000_000),
	)
	.await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_invoice = client_node.bolt11_payment().receive_via_jit_channel(
		100_000_000,
		&invoice_description.into(),
		1024,
	);
	if !expect_open {
		// bLIP-52 requires our `to_self_delay` within the offer's `max_client_to_self_delay`, so
		// our client refuses the offer.
		assert_eq!(jit_invoice, Err(NodeError::LiquidityToSelfDelayTooHigh));
		service_node.stop().unwrap();
		client_node.stop().unwrap();
		payer_node.stop().unwrap();
		return;
	}
	payer_node.bolt11_payment().send(&jit_invoice.unwrap(), None).unwrap();

	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());

	service_node.stop().unwrap();
	client_node.stop().unwrap();
	payer_node.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_client_trusts_lsp() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	// Setup three nodes: service, client, and payer
	let channel_opening_fee_ppm = 10_000;
	let channel_over_provisioning_ppm = 100_000;
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm,
		channel_over_provisioning_ppm,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: true,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();
	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let mut client_config = random_config();
	client_config.node_config.manually_handle_unknown_bolt11_payments = true;
	client_config.node_config.inbound_splice_min_depth = Some(0);
	client_config.node_config.outbound_splice_min_depth = Some(0);
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();
	let client_node_id = client_node.node_id();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	let service_addr_onchain = service_node.onchain_payment().new_address().unwrap();
	let client_addr_onchain = client_node.onchain_payment().new_address().unwrap();
	let payer_addr_onchain = payer_node.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 10_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr_onchain, client_addr_onchain, payer_addr_onchain],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	println!("Premine complete!");
	// Open a channel payer -> service that will allow paying the JIT invoice
	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;

	println!("Generating JIT invoice!");
	let manual_preimage = PaymentPreimage([42u8; 32]);
	let manual_payment_hash: PaymentHash = manual_preimage.into();
	let res = client_node
		.bolt11_payment()
		.receive_via_jit_channel_for_hash(
			jit_amount_msat,
			&invoice_description.into(),
			1024,
			manual_payment_hash,
		)
		.unwrap();

	// Have the payer_node pay the invoice, therby triggering channel open service_node -> client_node.
	println!("Paying JIT invoice!");
	let payer_payment_id = payer_node.bolt11_payment().send(&res, None).unwrap();
	println!("Payment ID: {:?}", payer_payment_id);
	let funding_txo = expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());

	// Check the funding transaction hasn't been broadcasted yet and nodes aren't seeing it.
	println!("Try to find funding tx... It won't be found yet, as the client has not claimed it.");
	tokio::time::sleep(std::time::Duration::from_secs(3)).await;
	let mempool = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap();
	let funding_tx_found = mempool.0.iter().any(|txid| *txid == funding_txo.txid);
	assert!(!funding_tx_found, "Funding transaction should NOT be broadcast yet");

	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	assert_eq!(
		client_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == service_node_id)
			.unwrap()
			.confirmations,
		Some(0)
	);
	assert_eq!(
		service_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == client_node_id)
			.unwrap()
			.confirmations,
		Some(0)
	);

	// Now claim the JIT payment, which should release the funding transaction
	let service_fee_msat = (jit_amount_msat * channel_opening_fee_ppm as u64) / 1_000_000;
	let expected_received_amount_msat = jit_amount_msat - service_fee_msat;

	let (client_payment_id, _) = expect_payment_claimable_event!(
		client_node,
		manual_payment_hash,
		expected_received_amount_msat
	);

	client_node.bolt11_payment().claim_for_id(client_payment_id, manual_preimage).unwrap();

	expect_payment_successful_event!(payer_node, payer_payment_id, None);

	let received_payment_id =
		expect_payment_received_event!(client_node, expected_received_amount_msat);
	assert_eq!(received_payment_id, client_payment_id);

	// Check the nodes pick up on the confirmed funding tx now.
	wait_for_tx(&electrsd.client, funding_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	assert_eq!(
		client_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == service_node_id)
			.unwrap()
			.confirmations,
		Some(6)
	);
	assert_eq!(
		service_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == client_node_id)
			.unwrap()
			.confirmations,
		Some(6)
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_lsp_trusts_client_but_client_does_not_claim() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	// Setup three nodes: service, client, and payer
	let channel_opening_fee_ppm = 10_000;
	let channel_over_provisioning_ppm = 100_000;
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm,
		channel_over_provisioning_ppm,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();

	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let mut client_config = random_config();
	client_config.node_config.manually_handle_unknown_bolt11_payments = true;
	client_config.node_config.inbound_splice_min_depth = Some(0);
	client_config.node_config.outbound_splice_min_depth = Some(0);
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	let client_node_id = client_node.node_id();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	let service_addr_onchain = service_node.onchain_payment().new_address().unwrap();
	let client_addr_onchain = client_node.onchain_payment().new_address().unwrap();
	let payer_addr_onchain = payer_node.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 10_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr_onchain, client_addr_onchain, payer_addr_onchain],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	println!("Premine complete!");
	// Open a channel payer -> service that will allow paying the JIT invoice
	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;

	println!("Generating JIT invoice!");
	let manual_preimage = PaymentPreimage([42u8; 32]);
	let manual_payment_hash: PaymentHash = manual_preimage.into();
	let res = client_node
		.bolt11_payment()
		.receive_via_jit_channel_for_hash(
			jit_amount_msat,
			&invoice_description.into(),
			1024,
			manual_payment_hash,
		)
		.unwrap();

	// Have the payer_node pay the invoice, therby triggering channel open service_node -> client_node.
	println!("Paying JIT invoice!");
	let _payment_id = payer_node.bolt11_payment().send(&res, None).unwrap();
	let funding_txo = expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	println!("Waiting for funding transaction to be broadcast...");

	// Check the nodes pick up on the confirmed funding tx now.
	wait_for_tx(&electrsd.client, funding_txo.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	assert_eq!(
		client_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == service_node_id)
			.unwrap()
			.confirmations,
		Some(6)
	);
	assert_eq!(
		service_node
			.list_channels()
			.iter()
			.find(|c| c.counterparty.node_id == client_node_id)
			.unwrap()
			.confirmations,
		Some(6)
	);
}

/// Sets up an LSPS2 service around `service_store`, a client of it, and a payer with a channel to
/// the service. The service's on-chain wallet is funded with the given amount, and the client
/// accepts the service's channels without confirmations if `client_trusts_0conf` is set.
async fn setup_lsps2_nodes<S: PaginatedKVStore + Send + Sync + 'static>(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_store: S, service_funds_sat: u64,
	client_trusts_0conf: bool,
) -> (TestNode, TestNode, TestNode) {
	setup_lsps2_nodes_with(
		bitcoind,
		electrsd,
		service_store,
		service_funds_sat,
		client_trusts_0conf,
		Lsps2Channels::Anchors,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	)
	.await
}

/// The channels an LSPS2 service opens to its client.
#[derive(Clone, Copy)]
enum Lsps2Channels {
	/// Anchor channels with a client reserve, as the service opens by default.
	Anchors,
	/// Zero-fee commitment channels with no client reserve, as an LSP serving buys by splicing
	/// them into one channel per client would. They need a chain source that submits packages,
	/// which the test Esplora lacks, so both ends sync from bitcoind RPC.
	#[cfg(feature = "chain-bitcoind")]
	Spliceable,
}

impl Lsps2Channels {
	#[cfg_attr(not(feature = "chain-bitcoind"), allow(unused_variables))]
	fn chain_source<'a>(
		self, bitcoind: &'a BitcoinD, electrsd: &'a ElectrsD,
	) -> TestChainSource<'a> {
		match self {
			Self::Anchors => TestChainSource::Esplora(electrsd),
			#[cfg(feature = "chain-bitcoind")]
			Self::Spliceable => TestChainSource::BitcoindRpcSync(bitcoind),
		}
	}

	fn spliceable(self) -> bool {
		!matches!(self, Self::Anchors)
	}
}

/// Like [`setup_lsps2_nodes`], with the service opening `channels` to the client and logging to
/// `service_logs` if given.
async fn setup_lsps2_nodes_with<S: PaginatedKVStore + Send + Sync + 'static>(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_store: S, service_funds_sat: u64,
	client_trusts_0conf: bool, channels: Lsps2Channels,
	existing_client_buys: LSPS2ExistingClientBuys, service_logs: Option<Arc<CollectingLogWriter>>,
) -> (TestNode, TestNode, TestNode) {
	let (service_node, client_node, payer_node, _) = setup_lsps2_nodes_with_client_config(
		bitcoind,
		electrsd,
		service_store,
		service_funds_sat,
		client_trusts_0conf,
		channels,
		existing_client_buys,
		service_logs,
	)
	.await;
	(service_node, client_node, payer_node)
}

/// Like [`setup_lsps2_nodes_with`], also returning the client's config.
async fn setup_lsps2_nodes_with_client_config<S: PaginatedKVStore + Send + Sync + 'static>(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_store: S, service_funds_sat: u64,
	client_trusts_0conf: bool, channels: Lsps2Channels,
	existing_client_buys: LSPS2ExistingClientBuys, service_logs: Option<Arc<CollectingLogWriter>>,
) -> (TestNode, TestNode, TestNode, TestConfig) {
	let spliceable = channels.spliceable();

	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: spliceable,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys,
	};

	let mut service_config = random_config();
	service_config.node_config.anchor_channels_config.enable_zero_fee_commitments |= spliceable;
	setup_builder!(service_builder, service_config.node_config);
	configure_chain_source(
		&channels.chain_source(bitcoind, electrsd),
		&mut service_builder,
		&service_config,
	);
	service_builder.enable_liquidity_provider(lsps2_service_config);
	if let Some(service_logs) = service_logs {
		service_builder.set_custom_logger(service_logs);
	}
	let service_node = service_builder
		.build_with_store(service_config.node_entropy.into(), service_store)
		.unwrap();
	service_node.start().unwrap();
	let (client_node, client_config) = build_lsps2_client_with_config(
		bitcoind,
		electrsd,
		&service_node,
		client_trusts_0conf,
		channels,
	);

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for (node, funds_sat) in
		[(&service_node, service_funds_sat), (&client_node, 10_000_000), (&payer_node, 10_000_000)]
	{
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(funds_sat),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	(service_node, client_node, payer_node, client_config)
}

/// Starts a client of the LSPS2 service run by `service_node`, with no on-chain funds, accepting
/// `channels` from it.
fn build_lsps2_client(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_node: &TestNode, client_trusts_0conf: bool,
	channels: Lsps2Channels,
) -> TestNode {
	build_lsps2_client_with_config(bitcoind, electrsd, service_node, client_trusts_0conf, channels)
		.0
}

/// Like [`build_lsps2_client`], also returning the client's config.
fn build_lsps2_client_with_config(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_node: &TestNode, client_trusts_0conf: bool,
	channels: Lsps2Channels,
) -> (TestNode, TestConfig) {
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	let mut client_config = random_config();
	client_config.node_config.anchor_channels_config.enable_zero_fee_commitments |=
		channels.spliceable();
	if client_trusts_0conf {
		client_config.node_config.inbound_splice_min_depth = Some(0);
		client_config.node_config.outbound_splice_min_depth = Some(0);
	}
	setup_builder!(client_builder, client_config.node_config);
	configure_chain_source(
		&channels.chain_source(bitcoind, electrsd),
		&mut client_builder,
		&client_config,
	);
	client_builder.add_liquidity_source(
		service_node.node_id(),
		service_addr,
		None,
		client_trusts_0conf,
	);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();
	(client_node, client_config)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_prunes_closed_channel_state() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) =
		setup_lsps2_nodes(&bitcoind, &electrsd, service_store.clone(), 10_000_000, true).await;

	let list_lsps2_peer_states = || async {
		KVStore::list(&service_store, "lightning_liquidity_state", "lsps2_service").await.unwrap()
	};

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	let client_user_channel_id = expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);

	assert_eq!(list_lsps2_peer_states().await, vec![client_node.node_id().to_string()]);

	// The client may still be persisting the monitor updates for the claim it just made, and LDK
	// won't begin a cooperative shutdown while one is in flight.
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while client_node.close_channel(&client_user_channel_id, service_node.node_id()).is_err() {
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("the client should be able to close the channel");
	expect_event!(client_node, ChannelClosed);
	expect_event!(service_node, ChannelClosed);

	// The service drops the client's state once it holds no channel anymore, which happens in the
	// background.
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !list_lsps2_peer_states().await.is_empty() {
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("the service should prune the state of the closed JIT channel");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_payment_if_it_cannot_open_channel() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	// Enough to admit the 100k sat buy initially, then drained before the HTLC arrives.
	let (service_node, client_node, payer_node) =
		setup_lsps2_nodes(&bitcoind, &electrsd, service_store, 200_000, true).await;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	let drain_addr = payer_node.onchain_payment().new_address().unwrap();
	service_node.onchain_payment().send_to_address(&drain_addr, 120_000, None, None).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();

	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_event!(payer_node, PaymentFailed);

	// Once the service can open the channel, a retry of the payment succeeds.
	let service_addr = service_node.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr],
		Amount::from_sat(10_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_payment_if_client_is_disconnected() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) =
		setup_lsps2_nodes(&bitcoind, &electrsd, service_store, 10_000_000, true).await;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	client_node.stop().unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while service_node
			.list_peers()
			.iter()
			.any(|p| p.node_id == client_node.node_id() && p.is_connected)
		{
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("the service should notice the client disconnecting");

	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_event!(payer_node, PaymentFailed);

	// Once the client is reachable again, a retry of the payment succeeds.
	client_node.start().unwrap();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr, false).unwrap();

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_client_receives_jit_payment_before_discovering_lsp() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node, client_config) =
		setup_lsps2_nodes_with_client_config(
			&bitcoind,
			&electrsd,
			service_store,
			10_000_000,
			true,
			Lsps2Channels::Anchors,
			LSPS2ExistingClientBuys::SpliceOrOpen,
			None,
		)
		.await;
	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	let client_node_id = client_node.node_id();
	let client_addr = client_node.listening_addresses().unwrap().first().unwrap().clone();

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_amount_msat = 100_000_000;
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.clone().into(), 1024)
		.unwrap();

	// Restart the client while the service is down, so that it cannot learn which protocols its
	// LSP supports.
	client_node.stop().unwrap();
	drop(client_node);
	service_node.stop().unwrap();

	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url, Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	// Protocol discovery is retried with a growing delay, first after 5 and then after another
	// 10 seconds. Bring the service back right after the first retry failed, so that the payment
	// below reaches the client before the second one.
	tokio::time::sleep(Duration::from_secs(6)).await;
	service_node.start().unwrap();
	service_node.connect(client_node_id, client_addr, false).unwrap();
	payer_node.connect(service_node_id, service_addr, false).unwrap();
	wait_for_channel_ready_to_send(&payer_node, &service_node, jit_amount_msat).await;

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(client_node, service_node.node_id());

	// Requesting another JIT channel only fails this way while the client doesn't know of any LSP
	// supporting LSPS2, i.e., the channel above was accepted before discovery succeeded.
	assert_eq!(
		client_node.bolt11_payment().receive_via_jit_channel(
			jit_amount_msat,
			&invoice_description.into(),
			1024
		),
		Err(NodeError::LiquiditySourceUnavailable)
	);

	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_payment_if_channel_closes_before_ready() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client doesn't trust the service's unconfirmed channels, leaving the JIT channel pending
	// until its funding confirms.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) =
		setup_lsps2_nodes(&bitcoind, &electrsd, service_store, 10_000_000, false).await;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &invoice_description.into(), 1024)
		.unwrap();

	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());

	let client_user_channel_id = client_node.list_channels().first().unwrap().user_channel_id;
	client_node.force_close_channel(&client_user_channel_id, service_node.node_id(), None).unwrap();
	expect_event!(client_node, ChannelClosed);
	expect_event!(service_node, ChannelClosed);
	expect_event!(payer_node, PaymentFailed);
}

/// Pays a JIT invoice the client issues for `amount_msat`, returning the payer's payment id.
#[cfg(feature = "chain-bitcoind")]
fn pay_jit_invoice(client_node: &TestNode, payer_node: &TestNode, amount_msat: u64) -> PaymentId {
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("splice")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();
	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap()
}

/// The service's first buy for the client, which opens the client's channel.
#[cfg(feature = "chain-bitcoind")]
async fn open_first_jit_channel(
	service_node: &TestNode, client_node: &TestNode, payer_node: &TestNode, amount_msat: u64,
) {
	let payer_payment_id = pay_jit_invoice(client_node, payer_node, amount_msat);
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_pending_event!(client_node, service_node.node_id());
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
}

/// The liquidity the service provides for a buy of `amount_msat`: the payment less the 1% fee,
/// over-provisioned by 10%, in satoshis.
#[cfg(feature = "chain-bitcoind")]
fn jit_liquidity_sats(amount_msat: u64) -> u64 {
	amount_msat * 99 / 100 * 110 / 100 / 1000
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_later_buys_into_the_clients_channel() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		true,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	)
	.await;

	open_first_jit_channel(&service_node, &client_node, &payer_node, 100_000_000).await;
	let opened_sats = client_node.list_channels().first().unwrap().channel_value_sats;

	// Each later buy is spliced into the one channel, locking with no block mined after it, and
	// skims its own fee once.
	let mut channel_sats = opened_sats;
	for amount_msat in [50_000_000, 20_000_000] {
		// A splice spends confirmed coins only, and the last funding left the service's unconfirmed.
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
		service_node.sync_wallets().unwrap();
		let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
		expect_splice_negotiated_event!(service_node, client_node.node_id());
		expect_channel_ready_event!(service_node, client_node.node_id());
		expect_event!(service_node, PaymentForwarded);
		expect_channel_ready_event!(client_node, service_node.node_id());
		expect_payment_successful_event!(payer_node, payer_payment_id, None);
		expect_payment_received_event!(client_node, amount_msat * 99 / 100);

		// LDK leaves a change output that would be dust in the channel.
		let channels = client_node.list_channels();
		assert_eq!(channels.len(), 1);
		let added_sats = channels[0].channel_value_sats - channel_sats;
		assert!(added_sats >= jit_liquidity_sats(amount_msat), "{}", added_sats);
		assert!(added_sats < jit_liquidity_sats(amount_msat) + 330, "{}", added_sats);
		channel_sats = channels[0].channel_value_sats;
	}
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_payment_if_it_cannot_fund_a_splice() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// Enough to open the first JIT channel and admit the second buy, then drained before payment.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		400_000,
		true,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("splice")).unwrap());
	let jit_amount_msat = 100_000_000;
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	let drain_addr = payer_node.onchain_payment().new_address().unwrap();
	service_node.onchain_payment().send_to_address(&drain_addr, 200_000, None, None).unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();

	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_event!(payer_node, PaymentFailed);

	// Once the service can fund the splice, a retry of the payment is spliced in.
	let service_addr = service_node.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr],
		Amount::from_sat(10_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_splice_negotiated_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_a_buy_above_the_channels_opening_value() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		true,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrFail,
		None,
	)
	.await;
	open_first_jit_channel(&service_node, &client_node, &payer_node, 100_000_000).await;

	// The client's in-flight limit follows the channel's value, so the splice carries a payment
	// larger than the channel opened with.
	let amount_msat = 300_000_000;
	let opened = client_node.list_channels().remove(0);
	assert!(opened.channel_value_sats < amount_msat / 1000);
	assert!(opened.inbound_htlc_maximum_msat.unwrap() < amount_msat);
	// A splice spends confirmed coins only, and the open left the service's unconfirmed.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	expect_splice_negotiated_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_forwards_a_spliced_buy_after_restarting_before_the_lock() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client doesn't trust the service's unconfirmed funding, so the splice locks only once
	// it confirms.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	)
	.await;

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let amount_msat = 50_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	let splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	// The buy's binding to the splice survives the restart.
	service_node.stop().unwrap();
	service_node.start().unwrap();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr, false).unwrap();

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

/// The next `count` events of `node`, in the order they arrive.
#[cfg(feature = "chain-bitcoind")]
async fn next_events(node: &TestNode, count: usize) -> Vec<Event> {
	let mut events = Vec::with_capacity(count);
	for _ in 0..count {
		let event = tokio::time::timeout(
			Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
			node.next_event_async(),
		)
		.await
		.unwrap_or_else(|_| panic!("{} timed out waiting for an event", node.node_id()));
		println!("{} got event {:?}", node.node_id(), event);
		node.event_handled().unwrap();
		events.push(event);
	}
	events
}

/// The events of `node` up to and including the first that `is_last`.
#[cfg(feature = "chain-bitcoind")]
async fn events_until(node: &TestNode, is_last: impl Fn(&Event) -> bool) -> Vec<Event> {
	let mut events = Vec::new();
	while !events.last().is_some_and(&is_last) {
		events.extend(next_events(node, 1).await);
	}
	events
}

#[cfg(feature = "chain-bitcoind")]
fn count_events(events: &[Event], is_kind: impl Fn(&Event) -> bool) -> usize {
	events.iter().filter(|event| is_kind(event)).count()
}

/// Waits for the service to log `text`, failing with its LSPS2 log lines if it doesn't.
#[cfg(feature = "chain-bitcoind")]
async fn assert_logged(service_logs: &CollectingLogWriter, text: &str) {
	assert!(
		service_logs.wait_for(text).await,
		"{:?} not logged: {:?}",
		text,
		service_logs.lines().iter().filter(|line| line.contains("LSPS2")).collect::<Vec<_>>()
	);
}

/// The transaction of the one splice negotiated among `events`.
#[cfg(feature = "chain-bitcoind")]
fn negotiated_splice_txid(events: &[Event]) -> Txid {
	let txids: Vec<Txid> = events
		.iter()
		.filter_map(|event| match event {
			Event::SpliceNegotiated { new_funding_txo, .. } => Some(new_funding_txo.txid),
			_ => None,
		})
		.collect();
	assert_eq!(txids.len(), 1, "{:?}", events);
	txids[0]
}

/// Mines enough blocks to lock a channel or splice awaiting confirmations, and syncs `nodes`.
#[cfg(feature = "chain-bitcoind")]
async fn confirm_and_sync(bitcoind: &BitcoinD, electrsd: &ElectrsD, nodes: &[&TestNode]) {
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	nodes.iter().for_each(|node| node.sync_wallets().unwrap());
}

/// The service's first buy for a client that awaits confirmations, which opens its channel.
#[cfg(feature = "chain-bitcoind")]
async fn open_first_confirmed_jit_channel(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_node: &TestNode, client_node: &TestNode,
	payer_node: &TestNode, amount_msat: u64,
) {
	let payer_payment_id = pay_jit_invoice(client_node, payer_node, amount_msat);
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());
	confirm_and_sync(bitcoind, electrsd, &[service_node, client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
}

/// The payment ids of the next `count` events of the payer, each a `PaymentSuccessful`.
#[cfg(feature = "chain-bitcoind")]
async fn next_successful_payments(payer_node: &TestNode, count: usize) -> HashSet<PaymentId> {
	next_events(payer_node, count)
		.await
		.into_iter()
		.map(|event| match event {
			Event::PaymentSuccessful { payment_id, .. } => payment_id,
			e => panic!("unexpected event {:?}", e),
		})
		.collect()
}

/// Asserts a client whose channel is spliced once per buy received each of `amounts_msat` less
/// the 1% fee, and the payer saw each of `payment_ids` succeed.
#[cfg(feature = "chain-bitcoind")]
async fn assert_spliced_buys_paid(
	client_node: &TestNode, payer_node: &TestNode, amounts_msat: &[u64],
	payment_ids: &HashSet<PaymentId>,
) {
	let client_events = next_events(client_node, 2 * amounts_msat.len()).await;
	let mut received_msat: Vec<u64> = client_events
		.iter()
		.filter_map(|event| match event {
			Event::PaymentReceived { amount_msat, .. } => Some(*amount_msat),
			_ => None,
		})
		.collect();
	received_msat.sort_unstable();
	let mut expected_msat: Vec<u64> =
		amounts_msat.iter().map(|amount_msat| amount_msat * 99 / 100).collect();
	expected_msat.sort_unstable();
	assert_eq!(received_msat, expected_msat, "{:?}", client_events);
	assert_eq!(
		count_events(&client_events, |e| matches!(e, Event::ChannelReady { .. })),
		amounts_msat.len(),
		"{:?}",
		client_events
	);
	assert_eq!(&next_successful_payments(payer_node, payment_ids.len()).await, payment_ids);
}

#[cfg(feature = "chain-bitcoind")]
async fn fund_confirmed_utxo(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, node: &Node, amount_sat: u64,
) {
	let addr = node.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![addr],
		Amount::from_sat(amount_sat),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node.sync_wallets().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_concurrent_buys_of_a_client_one_at_a_time() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client awaits confirmations, so a splice stays pending until the test mines.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;
	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;
	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	let amounts_msat = [30_000_000, 20_000_000];
	let payment_ids: HashSet<PaymentId> = amounts_msat
		.iter()
		.map(|&amount_msat| pay_jit_invoice(&client_node, &payer_node, amount_msat))
		.collect();
	let first_splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;
	wait_for_tx(&electrsd.client, first_splice_txo.txid).await;

	// The first splice locking frees the channel for the second buy's.
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = next_events(&service_node, 3).await;
	assert!(matches!(events[0], Event::ChannelReady { .. }), "{:?}", events);
	assert_eq!(count_events(&events, |e| matches!(e, Event::PaymentForwarded { .. })), 1);
	let second_splice_txid = negotiated_splice_txid(&events);
	wait_for_tx(&electrsd.client, second_splice_txid).await;
	// A fresh splice of the locked funding, not an RBF of the first.
	let second_splice_tx = electrsd.client.transaction_get(&second_splice_txid).unwrap();
	assert!(second_splice_tx.input.iter().any(|input| input.previous_output == first_splice_txo));

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	assert_spliced_buys_paid(&client_node, &payer_node, &amounts_msat, &payment_ids).await;
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_serves_a_buy_after_the_operators_pending_splice() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client awaits confirmations, so a splice stays pending until the test mines.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;
	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	let user_channel_id = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap()
		.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	let operator_splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	let amount_msat = 30_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;
	wait_for_tx(&electrsd.client, operator_splice_txo.txid).await;

	// The operator's splice locking frees the channel for the buy's.
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = next_events(&service_node, 2).await;
	assert!(matches!(events[0], Event::ChannelReady { .. }), "{:?}", events);
	let buy_splice_txid = negotiated_splice_txid(&events);
	wait_for_tx(&electrsd.client, buy_splice_txid).await;
	let buy_splice_tx = electrsd.client.transaction_get(&buy_splice_txid).unwrap();
	assert!(buy_splice_tx.input.iter().any(|input| input.previous_output == operator_splice_txo));

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	assert_spliced_buys_paid(&client_node, &payer_node, &[amount_msat], &[payer_payment_id].into())
		.await;
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_keeps_a_buy_for_an_offline_client_until_it_reconnects() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client awaits confirmations, so a splice stays pending until the test mines.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	// The buy waits for the operator's splice.
	let existing_channel = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap();
	let closed_channel_id = existing_channel.channel_id;
	let user_channel_id = existing_channel.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	expect_splice_negotiated_event!(service_node, client_node.node_id());
	let amount_msat = 30_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;

	client_node.stop().unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while service_node
			.list_peers()
			.iter()
			.any(|p| p.node_id == client_node.node_id() && p.is_connected)
		{
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("the service should notice the client disconnecting");

	// The close asks for the buy to be served while its client is offline.
	service_node.force_close_channel(&user_channel_id, client_node.node_id(), None).unwrap();
	events_until(&service_node, |e| matches!(e, Event::ChannelClosed { .. })).await;
	assert_logged(&service_logs, "reconnects").await;

	// Once the client is back, the buy gets a channel of its own. The operator's splice and the
	// close's anchor spend took the service's confirmed coins.
	let service_addr = service_node.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![service_addr],
		Amount::from_sat(1_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.start().unwrap();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr, false).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	// Closing now preempts the unpromoted splice's coin immediately, so the force-close confirms
	// at the first block and reaches conflict depth during confirm_and_sync.
	let mut saw_channel_ready = false;
	let mut saw_payment_forwarded = false;
	while !(saw_channel_ready && saw_payment_forwarded) {
		let event = tokio::time::timeout(
			Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
			service_node.next_event_async(),
		)
		.await
		.expect("timed out waiting for new JIT channel ready and payment forwarded");
		match event {
			Event::SpliceDiscarded {
				channel_id,
				reason: SpliceDiscardReason::Conflicted,
				user_splice_id: Some(UserSpliceId(0)),
				..
			} if channel_id == closed_channel_id => {
				service_node.event_handled().unwrap();
			},
			Event::ChannelReady { counterparty_node_id, .. }
				if !saw_channel_ready && counterparty_node_id == Some(client_node.node_id()) =>
			{
				saw_channel_ready = true;
				service_node.event_handled().unwrap();
			},
			Event::PaymentForwarded { .. } if saw_channel_ready && !saw_payment_forwarded => {
				saw_payment_forwarded = true;
				service_node.event_handled().unwrap();
			},
			other => panic!("service_node got unexpected event!: {other:?}"),
		}
	}
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	let client_events =
		events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	assert!(
		matches!(
			client_events.last(),
			Some(Event::PaymentReceived { amount_msat: received_msat, .. })
				if *received_msat == amount_msat * 99 / 100
		),
		"{:?}",
		client_events
	);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_a_buy_made_while_the_jit_channel_is_pending() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The client awaits confirmations, so the JIT channel stays pending until the test mines.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	let opening_amount_msat = 100_000_000;
	let opening_payment_id = pay_jit_invoice(&client_node, &payer_node, opening_amount_msat);
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());

	// The second buy waits for the pending channel rather than opening another.
	// Small enough to fit beside the opening payment, whether or not it is still in flight.
	let amount_msat = 5_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	assert_logged(&service_logs, ": WaitFor(").await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = next_events(&service_node, 3).await;
	assert!(matches!(events[0], Event::ChannelReady { .. }), "{:?}", events);
	assert_eq!(count_events(&events, |e| matches!(e, Event::PaymentForwarded { .. })), 1);
	wait_for_tx(&electrsd.client, negotiated_splice_txid(&events)).await;
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_received_event!(client_node, opening_amount_msat * 99 / 100);
	expect_payment_successful_event!(payer_node, opening_payment_id, None);

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	assert_spliced_buys_paid(
		&client_node,
		&payer_node,
		&[amount_msat],
		&HashSet::from([payer_payment_id]),
	)
	.await;
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_two_clients_at_once_from_disjoint_inputs() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// The clients await confirmations, so both splices stay pending until the test mines.
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let (service_node, client_a, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	)
	.await;
	let client_b =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);

	// A coin for each splice, and the anchor reserve without which client_b rejects the channel.
	let addrs = vec![
		service_node.onchain_payment().new_address().unwrap(),
		client_b.onchain_payment().new_address().unwrap(),
	];
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		addrs,
		Amount::from_sat(10_000_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_b.sync_wallets().unwrap();
	for client_node in [&client_a, &client_b] {
		open_first_confirmed_jit_channel(
			&bitcoind,
			&electrsd,
			&service_node,
			client_node,
			&payer_node,
			100_000_000,
		)
		.await;
	}

	let amount_msat = 30_000_000;
	let payment_ids: HashSet<PaymentId> = [&client_a, &client_b]
		.into_iter()
		.map(|client_node| pay_jit_invoice(client_node, &payer_node, amount_msat))
		.collect();
	let mut splices = Vec::new();
	for event in next_events(&service_node, 2).await {
		let Event::SpliceNegotiated { counterparty_node_id, new_funding_txo, .. } = event else {
			panic!("unexpected event {:?}", event);
		};
		wait_for_tx(&electrsd.client, new_funding_txo.txid).await;
		let splice_tx = electrsd.client.transaction_get(&new_funding_txo.txid).unwrap();
		splices.push((counterparty_node_id, splice_tx));
	}
	let counterparties: HashSet<_> = splices.iter().map(|(node_id, _)| *node_id).collect();
	assert_eq!(counterparties, HashSet::from([client_a.node_id(), client_b.node_id()]));
	let inputs = |tx: &Transaction| -> HashSet<bitcoin::OutPoint> {
		tx.input.iter().map(|input| input.previous_output).collect()
	};
	assert!(inputs(&splices[0].1).is_disjoint(&inputs(&splices[1].1)));

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_a, &client_b]).await;
	let events = next_events(&service_node, 4).await;
	let ready: HashSet<_> = events
		.iter()
		.filter_map(|event| match event {
			Event::ChannelReady { counterparty_node_id, .. } => *counterparty_node_id,
			_ => None,
		})
		.collect();
	assert_eq!(ready, counterparties, "{:?}", events);
	assert_eq!(count_events(&events, |e| matches!(e, Event::PaymentForwarded { .. })), 2);
	for client_node in [&client_a, &client_b] {
		expect_channel_ready_event!(client_node, service_node.node_id());
		expect_payment_received_event!(client_node, amount_msat * 99 / 100);
		assert_eq!(client_node.list_channels().len(), 1);
	}
	assert_eq!(next_successful_payments(&payer_node, 2).await, payment_ids);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_payment_if_its_coins_are_unconfirmed() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		true,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	// The service's only coin is now its funding's unconfirmed change, which the sync shows it.
	open_first_jit_channel(&service_node, &client_node, &payer_node, 100_000_000).await;
	service_node.sync_wallets().unwrap();
	let channel_sats = client_node.list_channels().first().unwrap().channel_value_sats;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("splice")).unwrap());
	let jit_amount_msat = 50_000_000;
	// With only unconfirmed change left, the service refuses the buy before invoice creation.
	assert_eq!(
		client_node
			.bolt11_payment()
			.receive_via_jit_channel(jit_amount_msat, &invoice_description.clone().into(), 1024)
			.unwrap_err(),
		NodeError::LiquidityRequestFailed,
	);
	assert_eq!(service_node.next_event(), None);
	assert_eq!(client_node.list_channels().first().unwrap().channel_value_sats, channel_sats);

	// Once the change confirms, a fresh JIT invoice succeeds and is spliced in.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
		.unwrap();
	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_splice_negotiated_event!(service_node, client_node.node_id());
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
fn build_lsps2_service_node<S: PaginatedKVStore + Send + Sync + 'static>(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, service_config: &TestConfig, service_store: S,
	channels: Lsps2Channels, existing_client_buys: LSPS2ExistingClientBuys,
	service_logs: Option<Arc<CollectingLogWriter>>,
) -> TestNode {
	let spliceable = channels.spliceable();
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: spliceable,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: true,
		existing_client_buys,
	};

	let mut config = service_config.clone();
	config.node_config.anchor_channels_config.enable_zero_fee_commitments |= spliceable;
	setup_builder!(service_builder, config.node_config);
	configure_chain_source(
		&channels.chain_source(bitcoind, electrsd),
		&mut service_builder,
		&config,
	);
	service_builder.enable_liquidity_provider(lsps2_service_config);
	if let Some(service_logs) = service_logs {
		service_builder.set_custom_logger(service_logs);
	}
	let service_node =
		service_builder.build_with_store(config.node_entropy.into(), service_store).unwrap();
	service_node.start().unwrap();
	service_node
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_replays_event_on_persistence_failure() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new("lightning_liquidity_state");
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store.clone(),
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let amount_msat = 50_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("replay")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	// Fail LSPS2 persistence twice during `HTLCIntercepted` so LDK replays the event until writes
	// succeed again.
	service_store.fail_next_writes(2);
	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	assert!(
		service_logs.count("LSPS2 service failed to handle HTLCIntercepted event") >= 2,
		"{:?}",
		service_logs.lines().iter().filter(|l| l.contains("LSPS2")).collect::<Vec<_>>()
	);
	let splice_txid = negotiated_splice_txid(&events);
	wait_for_tx(&electrsd.client, splice_txid).await;

	// Fail LSPS2 persistence twice again during `ChannelReady` so LDK replays forwarding on
	// recovery.
	service_store.fail_next_writes(2);
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let _ = events_until(&service_node, |e| matches!(e, Event::ChannelReady { .. })).await;
	assert!(
		service_logs.count("LSPS2 service failed to handle ChannelReady event") >= 2,
		"{:?}",
		service_logs.lines().iter().filter(|l| l.contains("LSPS2")).collect::<Vec<_>>()
	);
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_reconciles_orphaned_pending_splice_on_startup() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = WalletPersistGatedStore::new();
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	// Hold `bdk_wallet` writes so `initiate_splice` suspends during `select_confirmed_utxos`
	// after `splice_initiated` has persisted `PendingSplice` to `lightning_liquidity_state`,
	// before `funding_contributed` touches `ChannelManager`.
	let gate_guard = service_store.wallet_write_gate.write().await;
	service_store.gate_engaged.store(true, Ordering::Release);

	let amount_msat = 30_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	assert_logged(&service_logs, ": Splice(").await;
	tokio::time::sleep(Duration::from_millis(200)).await;

	// Stopping cancels `serve_requested_buys` before `funding_contributed` runs, leaving an
	// orphaned `PendingSplice` in `lightning_liquidity_state` with no splice in `ChannelManager`.
	service_node.stop().unwrap();
	drop(service_node);
	service_store.gate_engaged.store(false, Ordering::Release);
	drop(gate_guard);

	// Reload from the store: `reconcile_on_startup` reverts the orphaned `PendingSplice` to
	// `PendingChannelOpen`, allowing a fresh splice once peers reconnect.
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr.clone(), false).unwrap();
	payer_node.connect(service_node.node_id(), service_addr, false).unwrap();

	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	let buy_splice_txid = negotiated_splice_txid(&events);
	wait_for_tx(&electrsd.client, buy_splice_txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let _ = events_until(&service_node, |e| matches!(e, Event::PaymentForwarded { .. })).await;
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	let _ = events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_forwards_queued_channel_ready_after_restart_while_client_offline() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new("lightning_liquidity_state");
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let amount_msat = 50_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	let splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	// Hold `ChannelReady` in `ChannelManager`'s event queue by failing LSPS2 persistence.
	service_store.fail_writes(true);
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	assert_logged(&service_logs, "LSPS2 service failed to handle ChannelReady event").await;

	// Stop the client and reload the service with persistence restored so `ChannelReady` executes
	// `forward_intercepted_htlc` while the client is offline (H1).
	client_node.stop().unwrap();
	service_node.stop().unwrap();
	drop(service_node);
	service_store.fail_writes(false);

	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	);
	expect_channel_ready_event!(service_node, client_node.node_id());

	// Reconnect the client and payer: the held forward drains on `channel_reestablish`.
	client_node.start().unwrap();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr.clone(), false).unwrap();
	payer_node.connect(service_node.node_id(), service_addr, false).unwrap();

	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	let _ = events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_replayed_channel_closed_does_not_fail_retried_payment() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new_for_key("", "events");
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store.clone(),
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;

	let amount_msat = 100_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("h3-replay")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());

	// Fail `event_queue` writes so `ChannelClosed(C1)` runs `handle_channel_closed` and then
	// replays while a retry opens `C2`.
	service_store.fail_writes(true);
	let client_user_channel_id = client_node.list_channels().first().unwrap().user_channel_id;
	client_node.force_close_channel(&client_user_channel_id, service_node.node_id(), None).unwrap();
	expect_event!(client_node, ChannelClosed);
	assert_logged(&service_logs, "Failed to push to event queue").await;
	expect_event!(payer_node, PaymentFailed);

	// Retry the same JIT invoice while `ChannelClosed(C1)` is still pending replay, then re-enable
	// `event_queue` writes: `ChannelClosed(C1)` replays first and must not disturb `C2`.
	let retry_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	service_store.fail_writes(false);
	let events = events_until(&service_node, |e| matches!(e, Event::ChannelPending { .. })).await;
	assert!(events.iter().any(|e| matches!(e, Event::ChannelClosed { .. })), "{:?}", events);
	expect_channel_pending_event!(client_node, service_node.node_id());
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, retry_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_splices_a_buy_while_a_direct_payment_is_in_flight() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	let mut client_config = random_config();
	client_config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	client_config.node_config.manually_handle_unknown_bolt11_payments = true;
	setup_builder!(client_builder, client_config.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut client_builder,
		&client_config,
	);
	client_builder.add_liquidity_source(service_node.node_id(), service_addr, None, false);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	// Move balance to the service side so the service can send a direct HTLC to the client.
	let desc = Bolt11InvoiceDescription::Direct(Description::new(String::from("rebal")).unwrap());
	let rebalance_invoice =
		service_node.bolt11_payment().receive(85_000_000, &desc.into(), 1024).unwrap();
	let rebalance_id = client_node.bolt11_payment().send(&rebalance_invoice, None).unwrap();
	expect_payment_successful_event!(client_node, rebalance_id, None);
	expect_payment_received_event!(service_node, 85_000_000);

	// Hold an 80k sat direct payment from service to client in flight. The client's in-flight
	// limit follows the channel's value, so it does not defer a 40k sat JIT buy.
	let hold_preimage = PaymentPreimage([77u8; 32]);
	let hold_hash: PaymentHash = hold_preimage.into();
	let hold_desc =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("hold")).unwrap());
	let hold_invoice = client_node
		.bolt11_payment()
		.receive_for_hash(80_000_000, &hold_desc.into(), 1024, hold_hash)
		.unwrap();
	let _direct_payment_id = service_node.bolt11_payment().send(&hold_invoice, None).unwrap();
	let (client_hold_id, _) = expect_payment_claimable_event!(client_node, hold_hash, 80_000_000);

	let jit_amount_msat = 40_000_000;
	let jit_payment_id = pay_jit_invoice(&client_node, &payer_node, jit_amount_msat);
	assert_logged(&service_logs, ": Splice(").await;
	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	wait_for_tx(&electrsd.client, negotiated_splice_txid(&events)).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, jit_payment_id, None);
	expect_payment_received_event!(client_node, jit_amount_msat * 99 / 100);

	client_node.bolt11_payment().fail_for_id(client_hold_id).unwrap();
	expect_event!(client_node, PaymentReceiveFailed);
	expect_event!(service_node, PaymentFailed);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_defers_buy_on_operator_splice_out_race_and_unlocks_utxo() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = WalletPersistGatedStore::new();
	let service_logs = Arc::new(CollectingLogWriter::new());
	// Fund the service with a single 250k sat UTXO so that after opening the first 100k sat JIT
	// channel, only one ~135k sat change UTXO remains. If a synchronous `funding_contributed`
	// error leaked its BDK lock, the subsequent splice for the deferred buy would fail.
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store.clone(),
		250_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	// Move balance to the service side so the operator can `splice_out` from the channel.
	let desc = Bolt11InvoiceDescription::Direct(Description::new(String::from("rebal")).unwrap());
	let rebalance_invoice =
		service_node.bolt11_payment().receive(80_000_000, &desc.into(), 1024).unwrap();
	let rebalance_id = client_node.bolt11_payment().send(&rebalance_invoice, None).unwrap();
	expect_payment_successful_event!(client_node, rebalance_id, None);
	expect_payment_received_event!(service_node, 80_000_000);

	// Generate the splice-out destination before holding `bdk_wallet` writes so `new_address`
	// does not block on the gate.
	let dest_addr = service_node.onchain_payment().new_address().unwrap();

	// Hold `bdk_wallet` writes so the buy's `initiate_splice` suspends during coin selection after
	// locking the service's single UTXO, while an operator `splice_out` (which needs no wallet
	// inputs) takes the channel first.
	let gate_guard = service_store.wallet_write_gate.write().await;
	service_store.gate_engaged.store(true, Ordering::Release);

	let amount_msat = 50_000_000;
	let payer_payment_id = pay_jit_invoice(&client_node, &payer_node, amount_msat);
	assert_logged(&service_logs, ": Splice(").await;
	tokio::time::timeout(Duration::from_secs(30), async {
		while service_store.wallet_writes_held.load(Ordering::Acquire) == 0 {
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("the buy's coin selection never wrote the wallet");

	let user_channel_id = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap()
		.user_channel_id;
	service_node
		.splice_out(
			&user_channel_id,
			client_node.node_id(),
			&dest_addr,
			30_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();

	// Release coin selection immediately while `splice_out` is still queued/negotiating so
	// `funding_contributed` synchronously fails with `ContributionPending`, `splice_abandoned`
	// defers the buy, and `DiscardFunding` unlocks the service's single UTXO.
	service_store.gate_engaged.store(false, Ordering::Release);
	drop(gate_guard);
	assert_logged(&service_logs, "took another splice first").await;
	let operator_splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, operator_splice_txo.txid).await;

	// Once the operator's `splice_out` locks, the deferred buy splices using the unlocked UTXO.
	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	let buy_splice_txid = negotiated_splice_txid(&events);
	wait_for_tx(&electrsd.client, buy_splice_txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	let _ = events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_queues_buy_behind_client_splice_and_executes_automatically() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);

	// Client uses a `ContendedStore` gating `channel_tx_facts` so we can pause its
	// `FundingTransactionReadyForSigning` before signing while queueing an LSPS2 buy behind the
	// client's counterparty-only splice.
	let client_store = ContendedStore::new(Some(("channel_tx_facts", None)));
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	let mut client_config = random_config();
	client_config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	setup_builder!(client_builder, client_config.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut client_builder,
		&client_config,
	);
	client_builder.add_liquidity_source(service_node.node_id(), service_addr, None, false);
	let client_node = client_builder
		.build_with_store(client_config.node_entropy.into(), client_store.clone())
		.unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let amount_msat = 30_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("behind-client")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	// Hold client's `channel_tx_facts` write while initiating a client `splice_in` so its
	// counterparty-only round pauses in `AwaitingSignatures` on the service before signing.
	let client_user_channel_id = client_node.list_channels().first().unwrap().user_channel_id;
	let hold_client = Arc::clone(&client_store.serializer).write_owned().await;
	client_node
		.splice_in(
			&client_user_channel_id,
			service_node.node_id(),
			200_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	client_store.wait_for_serialized_write().await;

	// Pay the JIT invoice while the client's round is under negotiation: `splice_initiated` allows
	// queueing behind a counterparty-only round without rejecting it.
	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	assert_logged(&service_logs, "Splicing ").await;

	// Let the client finish signing its splice, then confirm it so it locks. The buy's queued
	// splice executes automatically once the client's splice locks.
	drop(hold_client);
	let client_splice_txo = expect_splice_negotiated_event!(client_node, service_node.node_id());
	wait_for_tx(&electrsd.client, client_splice_txo.txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	let buy_splice_txid = negotiated_splice_txid(&events);
	assert_ne!(buy_splice_txid, client_splice_txo.txid);
	wait_for_tx(&electrsd.client, buy_splice_txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	let _ = events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_cancels_unnegotiated_splice_on_stage_0_disconnect() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = WalletPersistGatedStore::new();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store.clone(),
		250_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let amount_msat = 30_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("stage0-disc")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	// Hold coin selection in `select_confirmed_utxos` while the client disconnects.
	let gate_guard = service_store.wallet_write_gate.write().await;
	service_store.gate_engaged.store(true, Ordering::Release);
	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	assert_logged(&service_logs, ": Splice(").await;
	tokio::time::sleep(Duration::from_millis(200)).await;

	client_node.disconnect(service_node.node_id()).unwrap();
	for _ in 0..50 {
		if !service_node
			.list_peers()
			.iter()
			.any(|p| p.node_id == client_node.node_id() && p.is_connected)
		{
			break;
		}
		tokio::time::sleep(Duration::from_millis(50)).await;
	}

	// Releasing coin selection runs `funding_contributed` and immediately cancels the contribution
	// because the peer is offline, failing the payment back right away instead of waiting on CLTV.
	service_store.gate_engaged.store(false, Ordering::Release);
	drop(gate_guard);
	let (reason, _) = expect_splice_negotiation_failed_event!(service_node, client_node.node_id());
	assert_eq!(reason, Some(SpliceFailureReason::LocallyCanceled));
	expect_event!(payer_node, PaymentFailed);

	// Reconnecting lets a retry of the same invoice splice in cleanly with the unlocked UTXO.
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	client_node.connect(service_node.node_id(), service_addr, false).unwrap();
	let retry_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	let splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, splice_txo.txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	expect_channel_ready_event!(client_node, service_node.node_id());
	expect_payment_successful_event!(payer_node, retry_payment_id, None);
	expect_payment_received_event!(client_node, amount_msat * 99 / 100);
	assert_eq!(client_node.list_channels().len(), 1);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_cancels_unnegotiated_splice_on_peer_disconnect_mid_negotiation() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = InMemoryStore::new();
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let tx_complete_received = Arc::new(tokio::sync::Notify::new());
	let service_runtime = DedicatedRuntime::new();
	// Hazard: matches LDK's log_trace!(logger, "Received message {:?}", message) in
	// PeerManager::do_handle_message_without_peer_lock; a rewording fails the wait below.
	let (service_log_gate, release_tx) = GateLogWriter::new(
		Arc::clone(&service_logs),
		"Received message TxComplete",
		Arc::clone(&tx_complete_received),
		Duration::from_secs(common::INTEROP_TIMEOUT_SECS),
	);

	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: true,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};
	let mut cfg = service_config.clone();
	cfg.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	setup_builder!(service_builder, cfg.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut service_builder,
		&cfg,
	);
	service_builder.enable_liquidity_provider(lsps2_service_config);
	service_builder.set_custom_logger(Arc::new(service_log_gate));
	service_builder.set_runtime(service_runtime.handle()).unwrap();
	let service_node =
		service_builder.build_with_store(cfg.node_entropy.into(), service_store).unwrap();
	service_node.start().unwrap();
	// Declared after the service, so a panic drops it first and releases the gate before stop()
	// waits on the lock the gated thread holds.
	let release_service = release_tx;
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		500_000_000,
	)
	.await;

	let amount_msat = 400_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("mid-neg-disc")).unwrap());
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(amount_msat, &invoice_description.into(), 1024)
		.unwrap();

	let gate_reached = tx_complete_received.notified();
	payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), gate_reached)
		.await
		.expect("service never logged \"Received message TxComplete\"; did LDK reword the log?");
	client_node.disconnect(service_node.node_id()).unwrap();
	assert!(!client_node
		.list_peers()
		.iter()
		.any(|peer| peer.node_id == service_node.node_id() && peer.is_connected));
	release_service.send(()).expect("the gate timed out before the disconnect");

	expect_splice_negotiation_failed_event!(service_node, client_node.node_id());
	expect_event!(payer_node, PaymentFailed);
	assert_eq!(service_logs.count("Received message TxComplete"), 1);
	assert_eq!(service_logs.count("Received message TxAdd"), 0);
}

#[cfg(feature = "chain-bitcoind")]
fn rewrite_rfc3339_timestamps_in_place(
	buf: &mut [u8], new_dt: chrono::DateTime<chrono::Utc>,
) -> usize {
	let mut replaced = 0;
	let mut i = 0;
	while i + 20 <= buf.len() {
		// Match `YYYY-MM-DDTHH:MM:SS`
		let is_prefix = buf[i..i + 4].iter().all(u8::is_ascii_digit)
			&& buf[i + 4] == b'-'
			&& buf[i + 5..i + 7].iter().all(u8::is_ascii_digit)
			&& buf[i + 7] == b'-'
			&& buf[i + 8..i + 10].iter().all(u8::is_ascii_digit)
			&& buf[i + 10] == b'T'
			&& buf[i + 11..i + 13].iter().all(u8::is_ascii_digit)
			&& buf[i + 13] == b':'
			&& buf[i + 14..i + 16].iter().all(u8::is_ascii_digit)
			&& buf[i + 16] == b':'
			&& buf[i + 17..i + 19].iter().all(u8::is_ascii_digit);
		if !is_prefix {
			i += 1;
			continue;
		}
		let mut end = i + 19;
		let mut frac_digits = 0usize;
		if end < buf.len() && buf[end] == b'.' {
			end += 1;
			while end < buf.len() && buf[end].is_ascii_digit() {
				frac_digits += 1;
				end += 1;
			}
		}
		let use_z = if end < buf.len() && buf[end] == b'Z' {
			end += 1;
			true
		} else if end + 6 <= buf.len() && &buf[end..end + 6] == b"+00:00" {
			end += 6;
			false
		} else {
			i += 1;
			continue;
		};
		let secs_fmt = match frac_digits {
			0 => chrono::SecondsFormat::Secs,
			3 => chrono::SecondsFormat::Millis,
			6 => chrono::SecondsFormat::Micros,
			9 => chrono::SecondsFormat::Nanos,
			_ => {
				i = end;
				continue;
			},
		};
		let formatted = new_dt.to_rfc3339_opts(secs_fmt, use_z);
		assert_eq!(formatted.len(), end - i);
		buf[i..end].copy_from_slice(formatted.as_bytes());
		replaced += 1;
		i = end;
	}
	replaced
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_fails_deferred_buy_past_valid_until_with_unknown_next_peer() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new("unused");
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	// Defer a second buy behind an operator splice, then stop the service and shorten the
	// persisted `valid_until` timestamps to expire in 2 seconds.
	let user_channel_id = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap()
		.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	let operator_splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, operator_splice_txo.txid).await;

	let _payer_payment_id = pay_jit_invoice(&client_node, &payer_node, 30_000_000);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;

	service_node.stop().unwrap();
	drop(service_node);

	let keys =
		KVStore::list(&service_store, "lightning_liquidity_state", "lsps2_service").await.unwrap();
	assert_eq!(keys.len(), 1);
	let mut peer_bytes =
		KVStore::read(&service_store, "lightning_liquidity_state", "lsps2_service", &keys[0])
			.await
			.unwrap();
	let soon = chrono::Utc::now() + chrono::Duration::seconds(2);
	let count = rewrite_rfc3339_timestamps_in_place(&mut peer_bytes, soon);
	assert!(count >= 2, "expected timestamps for open and deferred buys, found {}", count);
	KVStore::write(
		&service_store,
		"lightning_liquidity_state",
		"lsps2_service",
		&keys[0],
		peer_bytes,
	)
	.await
	.unwrap();

	// Restart with the client still offline and the operator splice still unconfirmed: the
	// buy-serving task wakes on the `valid_until` deadline and fails the buy with UnknownNextPeer.
	let service_logs_after = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs_after)),
	);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	payer_node.connect(service_node.node_id(), service_addr, false).unwrap();

	assert_logged(&service_logs_after, "Failing expired LSPS2 buy").await;
	expect_event!(payer_node, PaymentFailed);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_expires_channel_less_deferred_buy_after_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new("unused");
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	// Defer a second buy behind an operator splice.
	let client_node_id = client_node.node_id();
	let user_channel_id = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node_id)
		.unwrap()
		.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node_id, 200_000, None, None, UserSpliceId(0))
		.unwrap();
	let operator_splice_txo = expect_splice_negotiated_event!(service_node, client_node_id);
	wait_for_tx(&electrsd.client, operator_splice_txo.txid).await;

	let _payer_payment_id = pay_jit_invoice(&client_node, &payer_node, 30_000_000);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;

	// Take the client offline and close its only channel so the deferred buy remains queued
	// with zero channels for this counterparty in `list_channels()`.
	client_node.stop().unwrap();
	for _ in 0..50 {
		if !service_node.list_peers().iter().any(|p| p.node_id == client_node_id && p.is_connected)
		{
			break;
		}
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	service_node.force_close_channel(&user_channel_id, client_node_id, None).unwrap();
	expect_event!(service_node, ChannelClosed);
	assert!(
		service_node.list_channels().iter().all(|c| c.counterparty.node_id != client_node_id),
		"expected zero channels for client after force close"
	);
	assert_logged(&service_logs, "Deferring LSPS2 buy").await;

	service_node.stop().unwrap();
	drop(service_node);

	let keys =
		KVStore::list(&service_store, "lightning_liquidity_state", "lsps2_service").await.unwrap();
	assert_eq!(keys.len(), 1);
	let mut peer_bytes =
		KVStore::read(&service_store, "lightning_liquidity_state", "lsps2_service", &keys[0])
			.await
			.unwrap();
	let soon = chrono::Utc::now() + chrono::Duration::seconds(2);
	let count = rewrite_rfc3339_timestamps_in_place(&mut peer_bytes, soon);
	assert!(count >= 1, "expected valid_until timestamp for deferred buy, found {}", count);
	KVStore::write(
		&service_store,
		"lightning_liquidity_state",
		"lsps2_service",
		&keys[0],
		peer_bytes,
	)
	.await
	.unwrap();

	// Restart with zero channels for the offline client: startup must still track the peer
	// via `counterparties_awaiting_channel` and expire its buy with `UnknownNextPeer`.
	let service_logs_after = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs_after)),
	);
	assert!(
		service_node.list_channels().iter().all(|c| c.counterparty.node_id != client_node_id),
		"expected zero channels for client after restart"
	);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	payer_node.connect(service_node.node_id(), service_addr, false).unwrap();

	assert_logged(&service_logs_after, "Failing expired LSPS2 buy").await;
	expect_event!(payer_node, PaymentFailed);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_retries_expired_buy_after_persistence_failure() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = NamespaceWriteFailingStore::new("lightning_liquidity_state");
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	let user_channel_id = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap()
		.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	let operator_splice_txo = expect_splice_negotiated_event!(service_node, client_node.node_id());
	wait_for_tx(&electrsd.client, operator_splice_txo.txid).await;

	let _payer_payment_id = pay_jit_invoice(&client_node, &payer_node, 30_000_000);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;

	client_node.stop().unwrap();
	service_node.stop().unwrap();
	drop(service_node);

	let keys =
		KVStore::list(&service_store, "lightning_liquidity_state", "lsps2_service").await.unwrap();
	assert_eq!(keys.len(), 1);
	let mut peer_bytes =
		KVStore::read(&service_store, "lightning_liquidity_state", "lsps2_service", &keys[0])
			.await
			.unwrap();
	let soon = chrono::Utc::now() + chrono::Duration::seconds(4);
	let count = rewrite_rfc3339_timestamps_in_place(&mut peer_bytes, soon);
	assert!(count >= 2, "expected timestamps for open and deferred buys, found {}", count);
	KVStore::write(
		&service_store,
		"lightning_liquidity_state",
		"lsps2_service",
		&keys[0],
		peer_bytes,
	)
	.await
	.unwrap();

	// Restart, let startup and held-HTLC replay finish, then inject persistence failure so the
	// first `fail_expired_buys()` attempt fails. The peer must stay tracked in `deferred_peers`,
	// back off without spinning, and succeed on retry once writes recover.
	let service_logs_after = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs_after)),
	);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	payer_node.connect(service_node.node_id(), service_addr, false).unwrap();

	assert_logged(&service_logs_after, "Deferring LSPS2 buy").await;
	tokio::time::sleep(Duration::from_millis(500)).await;
	service_store.fail_writes(true);

	assert_logged(
		&service_logs_after,
		"LSPS2 service failed to handle failed channel open: PersistenceFailed",
	)
	.await;
	// Backoff prevents tight-loop spinning while writes keep failing.
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert_eq!(
		service_logs_after
			.count("LSPS2 service failed to handle failed channel open: PersistenceFailed"),
		1,
		"expected persistence retry backoff to avoid busy-spinning"
	);
	service_store.fail_writes(false);

	expect_event!(payer_node, PaymentFailed);
	assert!(
		service_logs_after.count("Failing expired LSPS2 buy") >= 2,
		"expected initial failed expiry attempt plus retry, got {}",
		service_logs_after.count("Failing expired LSPS2 buy")
	);
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_opens_a_channel_beside_when_configured_not_to_splice() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());

	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 0,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: true,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::Open,
	};
	let mut service_config = random_config();
	service_config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	setup_builder!(service_builder, service_config.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut service_builder,
		&service_config,
	);
	service_builder.enable_liquidity_provider(lsps2_service_config);
	service_builder.set_custom_logger(service_logs.clone());
	let service_node = service_builder
		.build_with_store(service_config.node_entropy.into(), service_store)
		.unwrap();
	service_node.start().unwrap();
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		30_000_000,
	)
	.await;
	assert_logged(&service_logs, "ConfiguredToOpen").await;
	assert_eq!(client_node.list_channels().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn payment_persistence_after_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Setup nodes manually so we can restart node_a with the same config
	println!("== Node A ==");
	let mut config_a = random_config();
	config_a.store_type = TestStoreType::Sqlite;

	let num_payments = 200;
	let payment_amount_msat = 1_000_000; // 1000 sats per payment

	{
		let node_a = setup_node(&chain_source, config_a.clone());

		println!("\n== Node B ==");
		let config_b = random_config();
		let node_b = setup_node(&chain_source, config_b);

		let addr_a = node_a.onchain_payment().new_address().unwrap();
		let addr_b = node_b.onchain_payment().new_address().unwrap();

		// Premine sufficient funds for a large channel and many payments
		let premine_amount_sat = 10_000_000;
		premine_and_distribute_funds(
			&bitcoind.client,
			&electrsd.client,
			vec![addr_a, addr_b],
			Amount::from_sat(premine_amount_sat),
		)
		.await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
		assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

		// Open a large channel from node_a to node_b
		let channel_amount_sat = 5_000_000;
		open_channel(&node_a, &node_b, channel_amount_sat, true, &electrsd).await;
		generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		expect_channel_ready_event!(node_a, node_b.node_id());
		expect_channel_ready_event!(node_b, node_a.node_id());

		// Send 200 payments from node_a to node_b
		println!("\nSending {} payments from A to B...", num_payments);
		let invoice_description =
			Bolt11InvoiceDescription::Direct(Description::new(String::from("test")).unwrap());

		for i in 0..num_payments {
			let invoice = node_b
				.bolt11_payment()
				.receive(payment_amount_msat, &invoice_description.clone().into(), 3600)
				.unwrap();
			let payment_id = node_a.bolt11_payment().send(&invoice, None).unwrap();
			expect_event!(node_a, PaymentSuccessful);
			expect_event!(node_b, PaymentReceived);

			if (i + 1) % 50 == 0 {
				println!("Completed {} payments", i + 1);
			}

			// Verify payment succeeded
			assert_eq!(
				node_a.payment(&payment_id).unwrap().unwrap().status,
				PaymentStatus::Succeeded
			);
		}
		println!("All {} payments completed successfully", num_payments);

		// Verify node_a has 200 outbound Bolt11 payments before shutdown
		let outbound_payments_before = node_a.list_payments_matching(|p| {
			p.direction == PaymentDirection::Outbound
				&& matches!(p.kind, PaymentKind::Bolt11 { .. })
		});
		assert_eq!(outbound_payments_before.len(), num_payments);

		// Shut down both nodes
		println!("\nShutting down nodes...");
		node_a.stop().unwrap();
		node_b.stop().unwrap();
	}

	// Restart node_a with the same config
	println!("\nRestarting node A...");
	let restarted_node_a = setup_node(&chain_source, config_a);

	// Assert all 200 payments are still in the store
	let outbound_payments_after = restarted_node_a.list_payments_matching(|p| {
		p.direction == PaymentDirection::Outbound && matches!(p.kind, PaymentKind::Bolt11 { .. })
	});
	assert_eq!(
		outbound_payments_after.len(),
		num_payments,
		"Expected {} payments after restart, found {}",
		num_payments,
		outbound_payments_after.len()
	);

	// Verify all payments have the correct status
	for payment in &outbound_payments_after {
		assert_eq!(
			payment.status,
			PaymentStatus::Succeeded,
			"Payment {:?} has unexpected status {:?}",
			payment.id,
			payment.status
		);
		assert_eq!(payment.amount_msat, Some(payment_amount_msat));
	}

	println!(
		"Successfully verified {} payments persisted after restart",
		outbound_payments_after.len()
	);

	restarted_node_a.stop().unwrap();
}

enum OldLdkVersion {
	V0_6_2,
	V0_7_0,
}

async fn build_0_6_2_node(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, storage_path: String, esplora_url: String,
	seed_bytes: [u8; 64],
) -> (u64, bitcoin::secp256k1::PublicKey, Txid) {
	let mut builder_old = ldk_node_062::Builder::new();
	builder_old.set_network(bitcoin::Network::Regtest);
	builder_old.set_storage_dir_path(storage_path);
	builder_old.set_entropy_seed_bytes(seed_bytes);
	builder_old.set_chain_source_esplora(esplora_url, None);
	let node_old = builder_old.build().unwrap();

	node_old.start().unwrap();
	let addr_old = node_old.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_old],
		Amount::from_sat(100_000),
	)
	.await;
	node_old.sync_wallets().unwrap();

	// Pay ourselves so the upgraded node holds funds on both the external and internal keychains.
	let self_addr = node_old.onchain_payment().new_address().unwrap();
	let self_send_txid =
		node_old.onchain_payment().send_to_address(&self_addr, 50_000, None).unwrap();
	wait_for_tx(&electrsd.client, self_send_txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_old.sync_wallets().unwrap();

	let balance = node_old.list_balances().spendable_onchain_balance_sats;
	assert!(balance > 0);
	let node_id = node_old.node_id();

	// Workaround necessary as v0.6.2's runtime wasn't dropsafe in a tokio context.
	tokio::task::block_in_place(move || {
		node_old.stop().unwrap();
		drop(node_old);
	});

	(balance, node_id, self_send_txid)
}

async fn build_0_7_0_node(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, esplora_url: String, seed_bytes: [u8; 64],
	config: &TestConfig,
) -> (u64, bitcoin::secp256k1::PublicKey, Txid) {
	let mut builder_old = ldk_node_070::Builder::new();
	builder_old.set_network(bitcoin::Network::Regtest);
	builder_old.set_storage_dir_path(config.node_config.storage_dir_path.clone());
	builder_old.set_entropy_seed_bytes(seed_bytes);
	builder_old.set_chain_source_esplora(esplora_url, None);
	let node_old = match config.store_type {
		#[cfg(feature = "storage-filesystem")]
		TestStoreType::FilesystemStore => builder_old.build_with_fs_store().unwrap(),
		#[cfg(feature = "storage-sqlite")]
		TestStoreType::Sqlite => builder_old.build().unwrap(),
		TestStoreType::TestSyncStore => panic!("TestSyncStore not supported in v0.7.0 builder"),
	};

	node_old.start().unwrap();
	let addr_old = node_old.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_old],
		Amount::from_sat(100_000),
	)
	.await;
	node_old.sync_wallets().unwrap();

	// Pay ourselves so the upgraded node holds funds on both the external and internal keychains.
	let self_addr = node_old.onchain_payment().new_address().unwrap();
	let self_send_txid =
		node_old.onchain_payment().send_to_address(&self_addr, 50_000, None).unwrap();
	wait_for_tx(&electrsd.client, self_send_txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_old.sync_wallets().unwrap();

	let balance = node_old.list_balances().spendable_onchain_balance_sats;
	assert!(balance > 0);
	let node_id = node_old.node_id();

	node_old.stop().unwrap();

	(balance, node_id, self_send_txid)
}

async fn do_persistence_backwards_compatibility(version: OldLdkVersion) {
	let (bitcoind, electrsd) = common::setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let storage_path = common::random_storage_path().to_str().unwrap().to_owned();
	let seed_bytes = [42u8; 64];

	let (old_balance, old_node_id, self_send_txid) = match version {
		OldLdkVersion::V0_6_2 => {
			build_0_6_2_node(
				&bitcoind,
				&electrsd,
				storage_path.clone(),
				esplora_url.clone(),
				seed_bytes,
			)
			.await
		},
		OldLdkVersion::V0_7_0 => {
			let mut config = TestConfig::default();
			config.store_type = TestStoreType::Sqlite;
			config.node_config.storage_dir_path = storage_path.clone();
			build_0_7_0_node(&bitcoind, &electrsd, esplora_url.clone(), seed_bytes, &config).await
		},
	};

	// Now ensure we can still reinit from the same backend.
	#[cfg(feature = "uniffi")]
	let builder_new = Builder::new();
	#[cfg(not(feature = "uniffi"))]
	let mut builder_new = Builder::new();
	builder_new.set_network(bitcoin::Network::Regtest);
	builder_new.set_storage_dir_path(storage_path);
	builder_new.set_chain_source_esplora(esplora_url, None);

	#[cfg(feature = "uniffi")]
	let node_entropy = NodeEntropy::from_seed_bytes(seed_bytes.to_vec()).unwrap();
	#[cfg(not(feature = "uniffi"))]
	let node_entropy = NodeEntropy::from_seed_bytes(seed_bytes);
	let node_new = builder_new.build(node_entropy.into()).unwrap();

	node_new.start().unwrap();
	node_new.sync_wallets().unwrap();

	let new_balance = node_new.list_balances().spendable_onchain_balance_sats;
	let new_node_id = node_new.node_id();

	assert_eq!(old_node_id, new_node_id);
	assert_eq!(old_balance, new_balance);

	// Spending both outputs of the self-payment requires signing for both keychains with the
	// keys derived by the upgraded node.
	let sweep_addr = bitcoind.client.new_address().unwrap();
	let sweep_txid =
		node_new.onchain_payment().send_all_to_address(&sweep_addr, false, None, None).unwrap();
	wait_for_tx(&electrsd.client, sweep_txid).await;
	let sweep_tx = electrsd.client.transaction_get(&sweep_txid).unwrap();
	let mut spent_vouts: Vec<u32> = sweep_tx
		.input
		.iter()
		.map(|input| {
			assert_eq!(input.previous_output.txid, self_send_txid);
			input.previous_output.vout
		})
		.collect();
	spent_vouts.sort();
	assert_eq!(spent_vouts, vec![0, 1]);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_new.sync_wallets().unwrap();
	assert_eq!(node_new.list_balances().total_onchain_balance_sats, 0);

	node_new.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn persistence_backwards_compatibility() {
	do_persistence_backwards_compatibility(OldLdkVersion::V0_6_2).await;
	do_persistence_backwards_compatibility(OldLdkVersion::V0_7_0).await;
}

#[cfg(feature = "storage-filesystem")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn fs_store_persistence_backwards_compatibility() {
	let (bitcoind, electrsd) = common::setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let storage_path = common::random_storage_path().to_str().unwrap().to_owned();
	let seed_bytes = [42u8; 64];

	// Build a node using v0.7.0's build_with_fs_store (FilesystemStore v1).
	let mut config = TestConfig::default();
	config.node_config.storage_dir_path = storage_path.clone();
	config.store_type = TestStoreType::FilesystemStore;
	let (old_balance, old_node_id, _) =
		build_0_7_0_node(&bitcoind, &electrsd, esplora_url.clone(), seed_bytes, &config).await;

	// Now reopen with current code's build_with_fs_store, which should
	// auto-migrate from FilesystemStore v1 to FilesystemStoreV2.
	#[cfg(feature = "uniffi")]
	let builder_new = Builder::new();
	#[cfg(not(feature = "uniffi"))]
	let mut builder_new = Builder::new();
	builder_new.set_network(bitcoin::Network::Regtest);
	builder_new.set_storage_dir_path(storage_path);
	builder_new.set_chain_source_esplora(esplora_url, None);

	#[cfg(feature = "uniffi")]
	let node_entropy = NodeEntropy::from_seed_bytes(seed_bytes.to_vec()).unwrap();
	#[cfg(not(feature = "uniffi"))]
	let node_entropy = NodeEntropy::from_seed_bytes(seed_bytes);
	let node_new = builder_new.build_with_fs_store(node_entropy.into()).unwrap();

	node_new.start().unwrap();
	node_new.sync_wallets().unwrap();

	let new_balance = node_new.list_balances().spendable_onchain_balance_sats;
	let new_node_id = node_new.node_id();

	assert_eq!(old_node_id, new_node_id);
	assert_eq!(old_balance, new_balance);

	node_new.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_fee_bump_rbf_twice_before_sync() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a.clone(), addr_b],
		Amount::from_sat(500_000),
	)
	.await;
	node_b.sync_wallets().unwrap();
	let txid = node_b.onchain_payment().send_to_address(&addr_a, 100_000, None, None).unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	node_b.sync_wallets().unwrap();
	let payment_id = PaymentId(txid.to_byte_array());
	let first_fee = node_b.payment(&payment_id).unwrap().unwrap().fee_paid_msat.unwrap();

	let first_replacement = node_b.onchain_payment().bump_fee_rbf(payment_id, None).unwrap();
	let second_replacement = node_b.onchain_payment().bump_fee_rbf(payment_id, None).unwrap();
	assert_ne!(first_replacement, second_replacement);
	let payment = node_b.payment(&payment_id).unwrap().unwrap();
	assert!(payment.fee_paid_msat.unwrap() > first_fee);
	assert!(
		matches!(payment.kind, PaymentKind::Onchain { txid, .. } if txid == second_replacement)
	);
	wait_for_tx(&electrsd.client, second_replacement).await;
	node_b.sync_wallets().unwrap();
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_b.sync_wallets().unwrap();
	assert_eq!(node_b.payment(&payment_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_fee_bump_rbf() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// Fund both nodes
	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 500_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a.clone(), addr_b.clone()],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Send a transaction from node_b to node_a that we'll later bump
	let amount_to_send_sats = 100_000;
	let txid =
		node_b.onchain_payment().send_to_address(&addr_a, amount_to_send_sats, None, None).unwrap();
	let payment_id = PaymentId(txid.to_byte_array());
	let original_payment = node_b
		.payment(&payment_id)
		.expect("payment lookup must succeed")
		.expect("outbound payment must be recorded before wallet sync");
	let original_fee = original_payment.fee_paid_msat.unwrap();

	wait_for_tx(&electrsd.client, txid).await;
	// Give the chain source time to index the unconfirmed transaction before syncing.
	// Without this, Esplora may not yet have the tx, causing sync to miss it and
	// leaving the BDK wallet graph empty.
	tokio::time::sleep(std::time::Duration::from_secs(5)).await;
	node_a.sync_wallets().unwrap();

	// Non-existent payment id
	let fake_txid =
		Txid::from_str("0000000000000000000000000000000000000000000000000000000000000000").unwrap();
	let invalid_payment_id = PaymentId(fake_txid.to_byte_array());
	assert_eq!(
		Err(NodeError::InvalidPaymentId),
		node_b.onchain_payment().bump_fee_rbf(invalid_payment_id, None)
	);

	// Bump an inbound payment
	assert_eq!(
		Err(NodeError::InvalidPaymentId),
		node_a.onchain_payment().bump_fee_rbf(payment_id, None)
	);

	// Successful fee bump
	let new_txid = node_b.onchain_payment().bump_fee_rbf(payment_id, None).unwrap();
	wait_for_tx(&electrsd.client, new_txid).await;
	// Give the chain source time to index the unconfirmed transaction before syncing.
	// Without this, Esplora may not yet have the tx, causing sync to miss it and
	// leaving the BDK wallet graph empty.
	tokio::time::sleep(std::time::Duration::from_secs(5)).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Verify fee increased and txid updated for node_b
	let new_payment = node_b.payment(&payment_id).unwrap().unwrap();
	assert!(
		new_payment.fee_paid_msat > Some(original_fee),
		"Fee should increase after RBF bump. Original: {}, New: {}",
		original_fee,
		new_payment.fee_paid_msat.unwrap()
	);
	match &new_payment.kind {
		PaymentKind::Onchain { txid, .. } => {
			assert_eq!(
				*txid, new_txid,
				"node_b payment txid should be updated to the replacement txid"
			);
		},
		_ => panic!("Unexpected payment kind"),
	}

	// Multiple consecutive bumps
	let second_bump_txid = node_b.onchain_payment().bump_fee_rbf(payment_id, None).unwrap();
	wait_for_tx(&electrsd.client, second_bump_txid).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// Verify second bump payment exists and txid updated for node_b
	let second_payment = node_b.payment(&payment_id).unwrap().unwrap();
	assert!(
		second_payment.fee_paid_msat > new_payment.fee_paid_msat,
		"Second bump should have higher fee than first bump"
	);
	match &second_payment.kind {
		PaymentKind::Onchain { txid, .. } => {
			assert_eq!(
				*txid, second_bump_txid,
				"node_b payment txid should be updated to the second replacement txid"
			);
		},
		_ => panic!("Unexpected payment kind"),
	}

	// Confirm the transaction and try to bump again (should fail)
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	assert_eq!(
		Err(NodeError::InvalidPaymentId),
		node_b.onchain_payment().bump_fee_rbf(payment_id, None)
	);

	// Verify final payment is confirmed
	let final_payment = node_b.payment(&payment_id).unwrap().unwrap();
	assert_eq!(final_payment.status, PaymentStatus::Succeeded);
	match final_payment.kind {
		PaymentKind::Onchain { status, .. } => {
			assert!(matches!(status, ConfirmationStatus::Confirmed { .. }));
		},
		_ => panic!("Unexpected payment kind"),
	}

	// Verify node A received the funds correctly
	let node_a_received_payment = node_a.list_payments_matching(|p| {
		p.id == payment_id && matches!(p.kind, PaymentKind::Onchain { .. })
	});

	assert_eq!(node_a_received_payment.len(), 1);
	match &node_a_received_payment[0].kind {
		PaymentKind::Onchain { txid: inbound_txid, .. } => {
			assert_eq!(
				*inbound_txid, second_bump_txid,
				"node_a inbound payment txid should be updated to the second replacement txid"
			);
		},
		_ => panic!("Unexpected payment kind"),
	}
	assert_eq!(node_a_received_payment[0].amount_msat, Some(amount_to_send_sats * 1000));
	assert_eq!(node_a_received_payment[0].status, PaymentStatus::Succeeded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_tx_status_reports_a_direct_send_its_bump_conflict_and_reorg() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_b],
		Amount::from_sat(500_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let unknown_txid = Txid::from_byte_array([7; 32]);
	assert_eq!(node_b.onchain_payment().tx_status(&unknown_txid), None);

	let first_txid = node_b
		.onchain_payment()
		.send_to_address(&addr_a, 100_000, Some(FeeRate::from_sat_per_vb(2).unwrap()), None)
		.unwrap();
	assert_eq!(node_b.onchain_payment().tx_status(&first_txid), Some(OnchainTxStatus::Unconfirmed));
	wait_for_tx(&electrsd.client, first_txid).await;

	let payment_id = PaymentId(first_txid.to_byte_array());
	let bump_txid = node_b
		.onchain_payment()
		.bump_fee_rbf(payment_id, Some(FeeRate::from_sat_per_vb(10).unwrap()))
		.unwrap();
	assert_ne!(bump_txid, first_txid);
	assert_eq!(node_b.onchain_payment().tx_status(&first_txid), Some(OnchainTxStatus::Unconfirmed));
	assert_eq!(node_b.onchain_payment().tx_status(&bump_txid), Some(OnchainTxStatus::Unconfirmed));
	wait_for_tx(&electrsd.client, bump_txid).await;

	let height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32 + 1;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();

	let block_hash = bitcoind.client.get_block_hash(height as u64).unwrap().block_hash().unwrap();
	assert_eq!(
		node_b.onchain_payment().tx_status(&bump_txid),
		Some(OnchainTxStatus::Confirmed { height, block_hash, confirmations: 1 })
	);
	assert_eq!(
		node_b.onchain_payment().tx_status(&first_txid),
		Some(OnchainTxStatus::Conflicted { by: bump_txid, height })
	);

	invalidate_blocks(&bitcoind.client, 1);
	let replacement_address = bitcoind.client.new_address().unwrap();
	for _ in 0..2 {
		let _: serde_json::Value = bitcoind
			.client
			.call("generateblock", &[json!(replacement_address.to_string()), json!([])])
			.expect("failed to generate an empty block");
	}
	wait_for_block(&bitcoind.client, &electrsd.client, height as usize + 1).await;
	node_b.sync_wallets().unwrap();

	assert_eq!(node_b.onchain_payment().tx_status(&bump_txid), Some(OnchainTxStatus::Unconfirmed));
	assert_eq!(node_b.onchain_payment().tx_status(&first_txid), Some(OnchainTxStatus::Unconfirmed));

	let reconfirmed_height = bitcoind.client.get_blockchain_info().unwrap().blocks as u32 + 1;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 2).await;
	node_b.sync_wallets().unwrap();

	let reconfirmed_hash =
		bitcoind.client.get_block_hash(reconfirmed_height as u64).unwrap().block_hash().unwrap();
	assert_eq!(
		node_b.onchain_payment().tx_status(&bump_txid),
		Some(OnchainTxStatus::Confirmed {
			height: reconfirmed_height,
			block_hash: reconfirmed_hash,
			confirmations: 2,
		})
	);
	assert_eq!(
		node_b.onchain_payment().tx_status(&first_txid),
		Some(OnchainTxStatus::Conflicted { by: bump_txid, height: reconfirmed_height })
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_max_send_amount_matches_send_all_and_exact_send_bound() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	let higher_rate = FeeRate::from_sat_per_vb(20).unwrap();

	assert_eq!(
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), None),
		Err(NodeError::InsufficientFunds)
	);

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_b],
		Amount::from_sat(200_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let mainnet_addr =
		Address::from_script(&addr_a.script_pubkey(), bitcoin::Network::Bitcoin).unwrap();
	assert_eq!(
		node_b.onchain_payment().max_send_amount(&mainnet_addr, true, Some(fee_rate), None),
		Err(NodeError::InvalidAddress)
	);

	let max_sats =
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), None).unwrap();
	let max_at_higher_rate =
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(higher_rate), None).unwrap();
	assert!(max_sats < 200_000);
	assert!(max_at_higher_rate < max_sats);

	assert_eq!(
		node_b.onchain_payment().send_to_address(&addr_a, max_sats + 1, Some(fee_rate), None),
		Err(NodeError::InsufficientFunds)
	);

	let estimate =
		node_b.onchain_payment().estimate_send_all(&addr_a, true, Some(fee_rate), None).unwrap();
	assert_eq!(estimate.amount_sats, max_sats);
	let txid =
		node_b.onchain_payment().send_all_to_address(&addr_a, true, Some(fee_rate), None).unwrap();
	assert_eq!(
		node_b.onchain_payment().tx_wallet_delta(&txid).unwrap().fee_sats,
		Some(estimate.fee_sats)
	);
	wait_for_tx(&electrsd.client, txid).await;
	let tx = electrsd.client.transaction_get(&txid).unwrap();
	let paid_sats: Vec<u64> = tx
		.output
		.iter()
		.filter(|output| output.script_pubkey == addr_a.script_pubkey())
		.map(|output| output.value.to_sat())
		.collect();
	assert_eq!(paid_sats, vec![max_sats]);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), None),
		Err(NodeError::InsufficientFunds)
	);

	let return_addr = node_b.onchain_payment().new_address().unwrap();
	let return_max =
		node_a.onchain_payment().max_send_amount(&return_addr, true, Some(fee_rate), None).unwrap();
	assert_eq!(
		node_a.onchain_payment().send_to_address(
			&return_addr,
			return_max + 1,
			Some(fee_rate),
			None
		),
		Err(NodeError::InsufficientFunds)
	);
	let return_fee = node_a
		.onchain_payment()
		.estimate_send_fee(&return_addr, return_max, true, Some(fee_rate), None)
		.unwrap();
	let return_txid = node_a
		.onchain_payment()
		.send_to_address(&return_addr, return_max, Some(fee_rate), None)
		.unwrap();
	assert_eq!(
		node_a.onchain_payment().tx_wallet_delta(&return_txid).unwrap().fee_sats,
		Some(return_fee)
	);
	wait_for_tx(&electrsd.client, return_txid).await;
	let return_tx = electrsd.client.transaction_get(&return_txid).unwrap();
	let returned_sats: Vec<u64> = return_tx
		.output
		.iter()
		.filter(|output| output.script_pubkey == return_addr.script_pubkey())
		.map(|output| output.value.to_sat())
		.collect();
	assert_eq!(returned_sats, vec![return_max]);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
	assert_eq!(
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_b.onchain_payment().estimate_send_all(&addr_a, true, Some(fee_rate), None),
		Err(NodeError::NotRunning)
	);
	assert_eq!(
		node_b.onchain_payment().estimate_send_fee(&addr_a, 10_000, true, Some(fee_rate), None),
		Err(NodeError::NotRunning)
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_send_with_min_confirmations_skips_unconfirmed_coins() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let conf_addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![conf_addr_b],
		Amount::from_sat(200_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let unconf_addr_b = node_b.onchain_payment().new_address().unwrap();
	let unconf_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![unconf_addr_b],
		Amount::from_sat(150_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	assert_eq!(
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), None),
		Err(NodeError::InsufficientFunds)
	);

	let confirmed_max =
		node_b.onchain_payment().max_send_amount(&addr_a, true, Some(fee_rate), Some(1)).unwrap();
	assert!(confirmed_max < 200_000);
	assert_eq!(
		node_b.onchain_payment().max_send_amount(&addr_a, false, Some(fee_rate), Some(1)).unwrap(),
		confirmed_max
	);
	assert_eq!(
		node_b.onchain_payment().send_to_address(
			&addr_a,
			confirmed_max + 1,
			Some(fee_rate),
			Some(1)
		),
		Err(NodeError::InsufficientFunds)
	);

	let txid = node_b
		.onchain_payment()
		.send_all_to_address(&addr_a, true, Some(fee_rate), Some(1))
		.unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	let tx = electrsd.client.transaction_get(&txid).unwrap();
	let paid_sats: Vec<u64> = tx
		.output
		.iter()
		.filter(|output| output.script_pubkey == addr_a.script_pubkey())
		.map(|output| output.value.to_sat())
		.collect();
	assert_eq!(paid_sats, vec![confirmed_max]);

	let remaining = node_b.onchain_payment().list_unspent();
	assert_eq!(remaining.len(), 1);
	assert_eq!(remaining[0].outpoint.txid, unconf_txid);
	assert_eq!(remaining[0].value_sats, 150_000);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn onchain_fee_bump_rbf_respects_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 1_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a.clone(), addr_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_b, &node_a, 200_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_b, node_a.node_id());

	let balances_before = node_b.list_balances();
	let reserve = balances_before.total_anchor_channels_reserve_sats;
	assert!(reserve > 0, "Anchor reserve should be non-zero after channel open");
	let spendable_before = balances_before.spendable_onchain_balance_sats;

	let buffer_sats = 5_000;
	assert!(spendable_before > buffer_sats);
	let amount_to_send_sats = spendable_before - buffer_sats;
	let txid =
		node_b.onchain_payment().send_to_address(&addr_a, amount_to_send_sats, None, None).unwrap();
	wait_for_tx(&electrsd.client, txid).await;
	tokio::time::sleep(std::time::Duration::from_secs(5)).await;
	node_b.sync_wallets().unwrap();

	let payment_id = PaymentId(txid.to_byte_array());
	let high_fee_rate = bitcoin::FeeRate::from_sat_per_kwu(20_000);
	assert_eq!(
		Err(NodeError::InsufficientFunds),
		node_b.onchain_payment().bump_fee_rbf(payment_id, Some(high_fee_rate.into()))
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn open_channel_with_all_with_anchors() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 1_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	let funding_txo = open_channel_with_all(&node_a, &node_b, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let _user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	// After opening a channel with all balance, the remaining on-chain balance should only
	// be the anchor reserve (25k sats by default) plus a small margin for change
	let anchor_reserve_sat = 25_000;
	let remaining_balance = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(
		remaining_balance < anchor_reserve_sat + 500,
		"Remaining balance {remaining_balance} should be close to the anchor reserve {anchor_reserve_sat}"
	);

	// Verify a channel was opened with most of the funds
	let channels = node_a.list_channels();
	assert_eq!(channels.len(), 1);
	let channel = &channels[0];
	assert!(channel.channel_value_sats > premine_amount_sat - anchor_reserve_sat - 500);
	assert_eq!(channel.counterparty.node_id, node_b.node_id());
	assert_eq!(channel.funding_txo.unwrap(), funding_txo);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[derive(Clone, Copy)]
enum OpenChannelVariant {
	Standard,
	Announced,
	ZeroReserve,
	StandardWithAll,
	AnnouncedWithAll,
	ZeroReserveWithAll,
}

impl OpenChannelVariant {
	fn label(&self) -> &'static str {
		match self {
			Self::Standard => "open_channel",
			Self::Announced => "open_announced_channel",
			Self::ZeroReserve => "open_0reserve_channel",
			Self::StandardWithAll => "open_channel_with_all",
			Self::AnnouncedWithAll => "open_announced_channel_with_all",
			Self::ZeroReserveWithAll => "open_0reserve_channel_with_all",
		}
	}
}

fn open_channel_variant(
	variant: OpenChannelVariant, node_a: &Node, node_b: &Node, channel_amount_sats: u64,
) -> Result<(), NodeError> {
	let address = node_b.listening_addresses().unwrap().first().unwrap().clone();
	match variant {
		OpenChannelVariant::Standard => node_a
			.open_channel(node_b.node_id(), address, channel_amount_sats, None, None, None)
			.map(|_| ()),
		OpenChannelVariant::Announced => node_a
			.open_announced_channel(
				node_b.node_id(),
				address,
				channel_amount_sats,
				None,
				None,
				None,
			)
			.map(|_| ()),
		OpenChannelVariant::ZeroReserve => node_a
			.open_0reserve_channel(node_b.node_id(), address, channel_amount_sats, None, None, None)
			.map(|_| ()),
		OpenChannelVariant::StandardWithAll => {
			node_a.open_channel_with_all(node_b.node_id(), address, None, None, None).map(|_| ())
		},
		OpenChannelVariant::AnnouncedWithAll => node_a
			.open_announced_channel_with_all(node_b.node_id(), address, None, None, None)
			.map(|_| ()),
		OpenChannelVariant::ZeroReserveWithAll => node_a
			.open_0reserve_channel_with_all(node_b.node_id(), address, None, None, None)
			.map(|_| ()),
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn open_channel_variants_reserve_funds_for_anchor_peers() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	// Each node pair covers one exact-amount and one all-funds variant, as every node holds
	// connections to bitcoind, which only accepts a limited number of HTTP clients.
	let variants = [
		(OpenChannelVariant::Standard, OpenChannelVariant::StandardWithAll),
		(OpenChannelVariant::Announced, OpenChannelVariant::AnnouncedWithAll),
		(OpenChannelVariant::ZeroReserve, OpenChannelVariant::ZeroReserveWithAll),
	];

	let premine_amount_sat = 1_000_000;
	let exact_channel_amount_sat = premine_amount_sat - 10_000;
	let anchor_reserve_sat = 25_000;

	let mut addresses = Vec::new();
	let mut cases = Vec::new();
	for (exact_variant, with_all_variant) in variants {
		let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
		addresses.push(node_a.onchain_payment().new_address().unwrap());
		addresses.push(node_b.onchain_payment().new_address().unwrap());
		cases.push((exact_variant, with_all_variant, node_a, node_b));
	}

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		addresses,
		Amount::from_sat(premine_amount_sat),
	)
	.await;

	for (_, _, node_a, node_b) in cases.iter() {
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();
		assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
		assert_eq!(node_b.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	}

	for (exact_variant, _, node_a, node_b) in cases.iter() {
		assert_eq!(
			Err(NodeError::InsufficientFunds),
			open_channel_variant(*exact_variant, node_a, node_b, exact_channel_amount_sat),
			"{} should require funds for the channel amount plus anchor reserve",
			exact_variant.label()
		);
		assert!(node_a.list_channels().is_empty());
		assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);
	}

	let mut opened_with_all_cases = Vec::new();
	for (_, variant, node_a, node_b) in cases {
		open_channel_variant(variant, &node_a, &node_b, 0)
			.unwrap_or_else(|e| panic!("{} failed: {e:?}", variant.label()));

		let funding_txo_a = expect_channel_pending_event!(node_a, node_b.node_id());
		let funding_txo_b = expect_channel_pending_event!(node_b, node_a.node_id());
		assert_eq!(funding_txo_a, funding_txo_b, "{} funding txo mismatch", variant.label());
		wait_for_tx(&electrsd.client, funding_txo_a.txid).await;

		opened_with_all_cases.push((variant, node_a, node_b, funding_txo_a));
	}

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	for (variant, node_a, node_b, funding_txo) in opened_with_all_cases {
		node_a.sync_wallets().unwrap();
		node_b.sync_wallets().unwrap();

		let _user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
		let _user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

		let balances = node_a.list_balances();
		assert_eq!(balances.total_onchain_balance_sats, anchor_reserve_sat - 1);
		assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sat - 1);
		assert_eq!(balances.spendable_onchain_balance_sats, 0);

		let channels = node_a.list_channels();
		assert_eq!(channels.len(), 1, "{} should have one channel", variant.label());
		let channel = &channels[0];
		// Also subtract the fees spent to open the channel
		assert_eq!(channel.channel_value_sats, premine_amount_sat - anchor_reserve_sat - 155);
		assert_eq!(channel.counterparty.node_id, node_b.node_id());
		assert!(channel.counterparty.features.supports_anchors_zero_fee_htlc_tx());
		assert!(!channel.counterparty.features.requires_anchors_zero_fee_htlc_tx());
		assert_eq!(channel.funding_txo.unwrap(), funding_txo);
		assert_eq!(channel.reserve_type, Some(ReserveType::Adaptive));

		node_a.stop().unwrap();
		node_b.stop().unwrap();
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn splice_in_with_all_balance() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();

	let premine_amount_sat = 5_000_000;
	let channel_amount_sat = 1_000_000;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a, addr_b],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	// Open a channel with a fixed amount first
	let funding_txo = open_channel(&node_a, &node_b, channel_amount_sat, false, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let user_channel_id_a = expect_channel_ready_event!(node_a, node_b.node_id());
	let _user_channel_id_b = expect_channel_ready_event!(node_b, node_a.node_id());

	let channels = node_a.list_channels();
	assert_eq!(channels.len(), 1);
	assert_eq!(channels[0].channel_value_sats, channel_amount_sat);
	assert_eq!(channels[0].funding_txo.unwrap(), funding_txo);

	let balance_before_splice = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(balance_before_splice > 0);

	// Splice in with all remaining on-chain funds
	splice_in_with_all(&node_a, &node_b, &user_channel_id_a, &electrsd).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;

	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let _user_channel_id_a2 = expect_channel_ready_event!(node_a, node_b.node_id());
	let _user_channel_id_b2 = expect_channel_ready_event!(node_b, node_a.node_id());

	// After splicing with all balance, channel value should be close to the premined amount
	// minus fees and anchor reserve
	let anchor_reserve_sat = 25_000;
	let channels = node_a.list_channels();
	assert_eq!(channels.len(), 1);
	let channel = &channels[0];
	assert!(
		channel.channel_value_sats > premine_amount_sat - anchor_reserve_sat - 1000,
		"Channel value {} should be close to premined amount {} minus anchor reserve {} and fees",
		channel.channel_value_sats,
		premine_amount_sat,
		anchor_reserve_sat,
	);

	// Remaining on-chain balance should be close to just the anchor reserve
	let remaining_balance = node_a.list_balances().spendable_onchain_balance_sats;
	assert!(
		remaining_balance < anchor_reserve_sat + 500,
		"Remaining balance {remaining_balance} should be close to the anchor reserve {anchor_reserve_sat}"
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_multi_lsp_picks_cheapest() {
	do_lsps2_multi_lsp_picks_cheapest(false, None).await;
	do_lsps2_multi_lsp_picks_cheapest(true, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_multi_lsp_rejects_fees_above_limit() {
	do_lsps2_multi_lsp_picks_cheapest(false, Some(999_999)).await;
}

async fn do_lsps2_multi_lsp_picks_cheapest(
	reverse_order: bool, max_total_lsp_fee_limit_msat: Option<u64>,
) {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	// Cheap LSP: 10_000 ppm.
	let cheap_opening_fee_ppm = 10_000;
	let cheap_cfg = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: cheap_opening_fee_ppm,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 10,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: true,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};
	let cheap_node_config = random_config();
	setup_builder!(cheap_builder, cheap_node_config.node_config);
	cheap_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	cheap_builder.enable_liquidity_provider(cheap_cfg);
	let cheap = cheap_builder.build(cheap_node_config.node_entropy.into()).unwrap();
	cheap.start().unwrap();
	let cheap_id = cheap.node_id();
	let cheap_addr = cheap.listening_addresses().unwrap().first().unwrap().clone();

	// Expensive LSP: 20_000 ppm.
	let expensive_cfg = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 20_000,
		channel_over_provisioning_ppm: 200_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 5,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: true,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};
	let expensive_node_config = random_config();
	setup_builder!(expensive_builder, expensive_node_config.node_config);
	expensive_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	expensive_builder.enable_liquidity_provider(expensive_cfg);
	let expensive = expensive_builder.build(expensive_node_config.node_entropy.into()).unwrap();
	expensive.start().unwrap();
	let expensive_id = expensive.node_id();
	let expensive_addr = expensive.listening_addresses().unwrap().first().unwrap().clone();

	// Client knows both LSPs. Registration order is varied to confirm selection isn't order-based.
	let mut client_config = random_config();
	client_config.node_config.lsps2_max_total_lsp_fee_limit_msat = max_total_lsp_fee_limit_msat;
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	if reverse_order {
		client_builder.add_liquidity_source(expensive_id, expensive_addr, None, true);
		client_builder.add_liquidity_source(cheap_id, cheap_addr, None, true);
	} else {
		client_builder.add_liquidity_source(cheap_id, cheap_addr, None, true);
		client_builder.add_liquidity_source(expensive_id, expensive_addr, None, true);
	}
	let client = client_builder.build(client_config.node_entropy.into()).unwrap();
	client.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer.start().unwrap();

	let client_addr = client.listening_addresses().unwrap().first().unwrap().clone();
	payer.connect(client.node_id(), client_addr, false).unwrap();

	let cheap_onchain_addr = cheap.onchain_payment().new_address().unwrap();
	let client_onchain_addr = client.onchain_payment().new_address().unwrap();
	let payer_onchain_addr = payer.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![cheap_onchain_addr, client_onchain_addr, payer_onchain_addr],
		Amount::from_sat(10_000_000),
	)
	.await;
	cheap.sync_wallets().unwrap();
	client.sync_wallets().unwrap();
	payer.sync_wallets().unwrap();

	open_channel(&payer, &cheap, 5_000_000, true, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	cheap.sync_wallets().unwrap();
	payer.sync_wallets().unwrap();
	expect_channel_ready_event!(payer, cheap.node_id());
	expect_channel_ready_event!(cheap, payer.node_id());
	while payer.status().latest_node_announcement_broadcast_timestamp.is_none() {
		tokio::time::sleep(std::time::Duration::from_millis(10)).await;
	}
	tokio::time::sleep(std::time::Duration::from_secs(1)).await;

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("asdf")).unwrap()).into();
	let jit_invoice_result =
		client.bolt11_payment().receive_via_jit_channel(100_000_000, &invoice_description, 1024);
	if max_total_lsp_fee_limit_msat.is_some() {
		assert!(matches!(jit_invoice_result, Err(NodeError::LiquidityFeeTooHigh)));
		let offer = client.bolt12_payment().receive(100_000_000, "multi LSP", None, None).unwrap();
		let payment_id = payer.bolt12_payment().send(&offer, None, None, None).unwrap();
		expect_event!(payer, PaymentFailed);
		assert_eq!(payer.payment(&payment_id).unwrap().unwrap().status, PaymentStatus::Failed);
		assert!(client.list_channels().is_empty());
		payer.stop().unwrap();
		client.stop().unwrap();
		cheap.stop().unwrap();
		expensive.stop().unwrap();
		return;
	}
	let jit_invoice = jit_invoice_result.unwrap();

	// The route hint's src_node_id is the LSP the client picked.
	let route_hints = jit_invoice.route_hints();
	let first_hint = route_hints.first().expect("JIT invoice should have a route hint");
	#[cfg(feature = "uniffi")]
	let first_hop = first_hint.first();
	#[cfg(not(feature = "uniffi"))]
	let first_hop = first_hint.0.first();
	let route_hint_src = first_hop.expect("route hint should have at least one hop").src_node_id;
	assert_eq!(route_hint_src, cheap_id, "expected cheaper LSP to be selected.");

	// The BOLT11 receive leaves no lease behind. The BOLT12 flow negotiates its own and must
	// retain the same cheapest-LSP selection regardless of registration order.
	let payment_amount_msat = 100_000_000;
	let offer =
		client.bolt12_payment().receive(payment_amount_msat, "multi LSP", None, None).unwrap();
	let payment_id = payer.bolt12_payment().send(&offer, None, None, None).unwrap();

	expect_channel_pending_event!(cheap, client.node_id());
	expect_channel_ready_event!(cheap, client.node_id());
	expect_event!(cheap, PaymentForwarded);
	expect_channel_pending_event!(client, cheap.node_id());
	expect_channel_ready_event!(client, cheap.node_id());
	expect_payment_successful_event!(payer, payment_id, None);
	let fee_msat = payment_amount_msat * cheap_opening_fee_ppm as u64 / 1_000_000;
	let receiver_payment_id =
		expect_payment_received_event!(client, payment_amount_msat - fee_msat);
	match client.payment(&receiver_payment_id).unwrap().unwrap().kind {
		PaymentKind::Bolt12Offer { counterparty_skimmed_fee_msat, .. } => {
			assert_eq!(counterparty_skimmed_fee_msat, Some(fee_msat));
		},
		_ => panic!("Unexpected payment kind"),
	}

	payer.stop().unwrap();
	client.stop().unwrap();
	cheap.stop().unwrap();
	expensive.stop().unwrap();
}

fn tx_fee_rate_sat_per_vb<E: ElectrumApi>(electrs: &E, txid: Txid) -> f64 {
	let tx = electrs.transaction_get(&txid).unwrap();
	let input_sats: u64 = tx
		.input
		.iter()
		.map(|txin| {
			let prev_tx = electrs.transaction_get(&txin.previous_output.txid).unwrap();
			prev_tx.output[txin.previous_output.vout as usize].value.to_sat()
		})
		.sum();
	let output_sats: u64 = tx.output.iter().map(|txout| txout.value.to_sat()).sum();
	(input_sats - output_sats) as f64 / (tx.weight().to_wu() as f64 / 4.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn open_channel_with_fee_rate_override() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	let (node_c, node_d) = setup_two_nodes(&chain_source, false, false);

	let premine_amount_sat = 1_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_c.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_c.sync_wallets().unwrap();

	// Well above the ~1 sat/vB the estimator yields on regtest.
	let fee_rate_sat_per_vb = 25;
	let fee_rate = bitcoin::FeeRate::from_sat_per_vb(fee_rate_sat_per_vb).unwrap();

	// Exact amount.
	node_a
		.open_channel(
			node_b.node_id(),
			node_b.listening_addresses().unwrap().first().unwrap().clone(),
			500_000,
			None,
			Some(fee_rate.into()),
			None,
		)
		.unwrap();
	let funding_txo_a = expect_channel_pending_event!(node_a, node_b.node_id());
	expect_channel_pending_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, funding_txo_a.txid).await;
	let actual = tx_fee_rate_sat_per_vb(&electrsd.client, funding_txo_a.txid);
	assert!(
		(actual - fee_rate_sat_per_vb as f64).abs() < 0.5,
		"funding tx paid {actual} sat/vB, expected {fee_rate_sat_per_vb} sat/vB"
	);

	// Max amount: the amount must be computed at the overridden rate, otherwise funding fails.
	node_c
		.open_channel_with_all(
			node_d.node_id(),
			node_d.listening_addresses().unwrap().first().unwrap().clone(),
			None,
			Some(fee_rate.into()),
			None,
		)
		.unwrap();
	let funding_txo_c = expect_channel_pending_event!(node_c, node_d.node_id());
	expect_channel_pending_event!(node_d, node_c.node_id());
	wait_for_tx(&electrsd.client, funding_txo_c.txid).await;
	let actual = tx_fee_rate_sat_per_vb(&electrsd.client, funding_txo_c.txid);
	assert!(
		(actual - fee_rate_sat_per_vb as f64).abs() < 0.5,
		"funding tx paid {actual} sat/vB, expected {fee_rate_sat_per_vb} sat/vB"
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
	node_c.stop().unwrap();
	node_d.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn open_channel_fee_does_not_spend_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	// Node B needs funds of its own to retain an anchor reserve, otherwise it rejects the anchor
	// channel and we fall back to a channel type without one.
	let premine_amount_sat = 1_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	// The channel amount and the anchor reserve fit in our funds, but at 100 sat/vB the funding
	// transaction's fee of about 15,000 sats would have to come out of the reserve.
	let anchor_reserve_sat = 25_000;
	let channel_amount_sat = premine_amount_sat - anchor_reserve_sat - 5_000;
	let fee_rate = bitcoin::FeeRate::from_sat_per_vb(100).unwrap();
	let address_b = node_b.listening_addresses().unwrap().first().unwrap().clone();
	assert_eq!(
		Err(NodeError::InsufficientFunds),
		node_a.open_channel(
			node_b.node_id(),
			address_b.clone(),
			channel_amount_sat,
			None,
			Some(fee_rate.into()),
			None,
		)
	);
	assert!(node_a.list_channels().is_empty());

	// At the ~1 sat/vB the estimator yields on regtest, the fee fits next to the reserve.
	node_a.open_channel(node_b.node_id(), address_b, channel_amount_sat, None, None, None).unwrap();
	let funding_txo = expect_channel_pending_event!(node_a, node_b.node_id());
	expect_channel_pending_event!(node_b, node_a.node_id());
	wait_for_tx(&electrsd.client, funding_txo.txid).await;

	node_a.sync_wallets().unwrap();
	let balances = node_a.list_balances();
	assert!(
		balances.total_onchain_balance_sats >= anchor_reserve_sat,
		"the funding transaction left {}sats on-chain, less than the {}sats anchor reserve",
		balances.total_onchain_balance_sats,
		anchor_reserve_sat,
	);
	assert_eq!(balances.total_anchor_channels_reserve_sats, anchor_reserve_sat);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_funding_fee_does_not_spend_anchor_reserve() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	let channel_opening_fee_ppm = 10_000;
	let channel_over_provisioning_ppm = 100_000;
	let lsps2_service_config = LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm,
		channel_over_provisioning_ppm,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 1_000,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		inbound_splice_min_depth: 6,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	setup_builder!(service_builder, service_config.node_config);
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(lsps2_service_config);
	service_builder.set_custom_logger(service_logs.clone());
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();
	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let client_config = random_config();
	setup_builder!(client_builder, client_config.node_config);
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr, None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	// The service opens a channel for the payment minus the opening fee, plus over-provisioning.
	let jit_amount_msat = 100_000_000;
	let opening_fee_msat = jit_amount_msat * channel_opening_fee_ppm as u64 / 1_000_000;
	let amt_to_forward_msat = jit_amount_msat - opening_fee_msat;
	let over_provisioning_msat =
		amt_to_forward_msat * channel_over_provisioning_ppm as u64 / 1_000_000;
	let channel_amount_sat = (amt_to_forward_msat + over_provisioning_msat) / 1000;

	// The service's funds cover the channel and the anchor reserves of both the payer's channel
	// and the new one, but not the funding transaction's fee on top.
	let anchor_reserve_sat = 25_000;
	let service_funds_sat = channel_amount_sat + 2 * anchor_reserve_sat + 100;

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![payer_node.onchain_payment().new_address().unwrap()],
		Amount::from_sat(10_000_000),
	)
	.await;
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![service_node.onchain_payment().new_address().unwrap()],
		Amount::from_sat(service_funds_sat),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("reserve")).unwrap());
	assert_eq!(
		client_node
			.bolt11_payment()
			.receive_via_jit_channel(jit_amount_msat, &invoice_description.into(), 1024)
			.unwrap_err(),
		NodeError::LiquidityRequestFailed,
	);
	assert!(service_node
		.list_channels()
		.iter()
		.all(|channel| channel.counterparty.node_id != client_node.node_id()));
	assert_eq!(
		service_node.list_balances().spendable_onchain_balance_sats,
		service_funds_sat - anchor_reserve_sat
	);

	service_node.stop().unwrap();
	client_node.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_reversed_payment_order_500k_100k_and_single_utxo_buy_rejection() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_1, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		500_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	let client_2 =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);

	// Add the second confirmed coin (100k) so the pool is [500k, 100k] with cold bootstrap,
	// plus anchor reserve funds for client_2 so it accepts the inbound channel open.
	let addr_100k = service_node.onchain_payment().new_address().unwrap();
	let addr_client_2 = client_2.onchain_payment().new_address().unwrap();
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_100k, addr_client_2],
		Amount::from_sat(100_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_2.sync_wallets().unwrap();

	let desc = Bolt11InvoiceDescription::Direct(Description::new(String::from("order")).unwrap());
	// Buy 1 (250k sat -> ~272k sat JIT) pins 500k; Buy 2 (60k sat -> ~65k sat JIT) pins 100k.
	let inv_1 = client_1
		.bolt11_payment()
		.receive_via_jit_channel(250_000_000, &desc.clone().into(), 1024)
		.unwrap();
	let inv_2 = client_2
		.bolt11_payment()
		.receive_via_jit_channel(60_000_000, &desc.clone().into(), 1024)
		.unwrap();

	// Pay Buy 2 BEFORE Buy 1 with zero mining between them: spend-time exclusion keeps 500k free.
	let pid_2 = payer_node.bolt11_payment().send(&inv_2, None).unwrap();
	expect_channel_pending_event!(service_node, client_2.node_id());
	expect_channel_pending_event!(client_2, service_node.node_id());

	let pid_1 = payer_node.bolt11_payment().send(&inv_1, None).unwrap();
	expect_channel_pending_event!(service_node, client_1.node_id());
	expect_channel_pending_event!(client_1, service_node.node_id());

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_1, &client_2]).await;
	let svc_events = next_events(&service_node, 4).await;
	assert_eq!(count_events(&svc_events, |e| matches!(e, Event::ChannelReady { .. })), 2);
	assert_eq!(count_events(&svc_events, |e| matches!(e, Event::PaymentForwarded { .. })), 2);
	expect_channel_ready_event!(client_2, service_node.node_id());
	expect_payment_received_event!(client_2, 60_000_000 * 99 / 100);
	expect_channel_ready_event!(client_1, service_node.node_id());
	expect_payment_received_event!(client_1, 250_000_000 * 99 / 100);
	assert_eq!(next_successful_payments(&payer_node, 2).await, HashSet::from([pid_1, pid_2]));

	service_node.stop().unwrap();
	client_1.stop().unwrap();
	client_2.stop().unwrap();
	payer_node.stop().unwrap();

	// Single confirmed UTXO: pre-fetch c_b's offer, then c_a pins the lone coin, so c_b sends
	// lsps2.buy directly and is rejected with code = 1 before invoice creation.
	let service_store_2 = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let svc_2_logs = Arc::new(CollectingLogWriter::new());
	let (svc_2, c_a, _payer_2) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store_2,
		500_000,
		true,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&svc_2_logs)),
	)
	.await;
	let c_b = build_lsps2_client(&bitcoind, &electrsd, &svc_2, true, Lsps2Channels::Spliceable);
	let offer_b = c_b.bolt11_payment().lsps2_offers().unwrap().into_iter().next().unwrap();
	let _inv_a = c_a
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &desc.clone().into(), 1024)
		.unwrap();
	assert_eq!(
		c_b.bolt11_payment()
			.receive_via_jit_channel_with_offer(100_000_000, &desc, 1024, offer_b)
			.unwrap_err(),
		NodeError::LiquidityRequestFailed,
	);
	assert!(
		svc_2_logs.contains("Rejecting LSPS2 buy request")
			&& svc_2_logs.contains("InsufficientConfirmedCoins"),
		"{:?}",
		svc_2_logs.lines().iter().filter(|l| l.contains("LSPS2")).collect::<Vec<_>>()
	);
	assert!(c_b.bolt11_payment().lsps2_offers().unwrap().is_empty());
	svc_2.stop().unwrap();
	c_a.stop().unwrap();
	c_b.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_crash_after_channel_pending_skips_listed_channel_on_restart() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_config = random_config();
	let service_store =
		TestSyncStore::new(service_config.node_config.storage_dir_path.clone().into());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	);
	let client_node =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, false, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for (node, funds_sat) in
		[(&service_node, 500_000), (&client_node, 10_000_000), (&payer_node, 10_000_000)]
	{
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(funds_sat),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let desc = Bolt11InvoiceDescription::Direct(Description::new(String::from("restart")).unwrap());
	let inv_1 = client_node
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &desc.clone().into(), 1024)
		.unwrap();
	let _pid_1 = payer_node.bolt11_payment().send(&inv_1, None).unwrap();
	expect_channel_pending_event!(service_node, client_node.node_id());
	expect_channel_pending_event!(client_node, service_node.node_id());

	// Stop both nodes before channel_ready, then restart service while client stays offline.
	let svc_id = service_node.node_id();
	client_node.stop().unwrap();
	service_node.stop().unwrap();

	let restarted = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		None,
	);
	assert_eq!(restarted.node_id(), svc_id);

	// Confirm the pending open so change confirms; no phantom reservation blocks a new client.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	restarted.sync_wallets().unwrap();

	let client_2 =
		build_lsps2_client(&bitcoind, &electrsd, &restarted, true, Lsps2Channels::Spliceable);
	let inv_2 = client_2
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &desc.into(), 1024)
		.unwrap();
	assert_eq!(inv_2.amount_milli_satoshis(), Some(100_000_000));

	restarted.stop().unwrap();
	client_2.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_expires_persistent_offline_buy_at_120s() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let (service_node, client_node, payer_node) = setup_lsps2_nodes_with(
		&bitcoind,
		&electrsd,
		service_store,
		10_000_000,
		false,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	)
	.await;
	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 1_000_000).await;

	let existing_channel = service_node
		.list_channels()
		.into_iter()
		.find(|channel| channel.counterparty.node_id == client_node.node_id())
		.unwrap();
	let user_channel_id = existing_channel.user_channel_id;
	service_node
		.splice_in(&user_channel_id, client_node.node_id(), 200_000, None, None, UserSpliceId(0))
		.unwrap();
	expect_splice_negotiated_event!(service_node, client_node.node_id());

	let _payer_payment_id = pay_jit_invoice(&client_node, &payer_node, 30_000_000);
	assert_logged(&service_logs, "already has a negotiated splice or local splice contribution")
		.await;

	client_node.stop().unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while service_node
			.list_peers()
			.iter()
			.any(|p| p.node_id == client_node.node_id() && p.is_connected)
		{
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	})
	.await
	.expect("the service should notice the client disconnecting");

	service_node.force_close_channel(&user_channel_id, client_node.node_id(), None).unwrap();
	events_until(&service_node, |e| matches!(e, Event::ChannelClosed { .. })).await;
	assert_logged(&service_logs, "reconnects").await;

	tokio::time::timeout(Duration::from_secs(150), async {
		loop {
			if matches!(payer_node.next_event_async().await, Event::PaymentFailed { .. }) {
				payer_node.event_handled().unwrap();
				break;
			}
			payer_node.event_handled().unwrap();
		}
	})
	.await
	.expect("persistent offline buy should fail back after 120 s");
	assert!(service_logs.contains("Failing timed-out LSPS2 buy"));

	service_node.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_releases_pin_at_120s_during_client_splice_and_completes_on_lock() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_store = TestSyncStore::new(random_config().node_config.storage_dir_path.into());
	let service_config = random_config();
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);

	let client_store = ContendedStore::new(Some(("channel_tx_facts", None)));
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();
	let mut client_config = random_config();
	client_config.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	setup_builder!(client_builder, client_config.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut client_builder,
		&client_config,
	);
	client_builder.add_liquidity_source(service_node.node_id(), service_addr, None, false);
	let client_node = client_builder
		.build_with_store(client_config.node_entropy.into(), client_store.clone())
		.unwrap();
	client_node.start().unwrap();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for node in [&service_node, &client_node, &payer_node] {
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(10_000_000),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&client_node,
		&payer_node,
		100_000_000,
	)
	.await;

	let desc = Bolt11InvoiceDescription::Direct(
		Description::new(String::from("client-splice-120s")).unwrap(),
	);
	let jit_invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(30_000_000, &desc.into(), 1024)
		.unwrap();

	let client_user_channel_id = client_node.list_channels().first().unwrap().user_channel_id;
	let hold_client = Arc::clone(&client_store.serializer).write_owned().await;
	client_node
		.splice_in(
			&client_user_channel_id,
			service_node.node_id(),
			200_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	client_store.wait_for_serialized_write().await;

	let payer_payment_id = payer_node.bolt11_payment().send(&jit_invoice, None).unwrap();
	assert_logged(&service_logs, "Splicing ").await;

	drop(hold_client);
	let client_splice_txo = expect_splice_negotiated_event!(client_node, service_node.node_id());
	wait_for_tx(&electrsd.client, client_splice_txo.txid).await;

	assert!(client_node.bolt11_payment().lsps2_offers().unwrap().is_empty());

	tokio::time::timeout(Duration::from_secs(150), async {
		loop {
			if !client_node.bolt11_payment().lsps2_offers().unwrap().is_empty() {
				break;
			}
			tokio::time::sleep(Duration::from_secs(2)).await;
		}
	})
	.await
	.expect("soft pin should release at 120 s while client splice awaits confirmation");
	assert!(service_logs.contains("Releasing soft pin for timed-out LSPS2 splice"));
	assert!(payer_node.next_event().is_none(), "HTLC must remain held during pin release");

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	let events = events_until(&service_node, |e| matches!(e, Event::SpliceNegotiated { .. })).await;
	let buy_splice_txid = negotiated_splice_txid(&events);
	assert_ne!(buy_splice_txid, client_splice_txo.txid);
	wait_for_tx(&electrsd.client, buy_splice_txid).await;

	confirm_and_sync(&bitcoind, &electrsd, &[&service_node, &client_node]).await;
	expect_channel_ready_event!(service_node, client_node.node_id());
	expect_event!(service_node, PaymentForwarded);
	let _ = events_until(&client_node, |e| matches!(e, Event::PaymentReceived { .. })).await;
	expect_payment_successful_event!(payer_node, payer_payment_id, None);
	assert_eq!(client_node.list_channels().len(), 1);

	service_node.stop().unwrap();
	client_node.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_token_gated_zero_fee_concurrent_buys_and_token_rotation() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_config = random_config();
	let service_store =
		TestSyncStore::new(service_config.node_config.storage_dir_path.clone().into());

	let build_token_service =
		|token: &str, store: TestSyncStore, logs: Option<Arc<CollectingLogWriter>>| {
			setup_builder!(builder, service_config.node_config);
			if let Some(writer) = logs {
				builder.set_custom_logger(writer);
			}
			configure_chain_source(
				&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
				&mut builder,
				&service_config,
			);
			builder.enable_liquidity_provider(LSPS2ServiceConfig {
				require_token: Some(token.to_string()),
				advertise_service: false,
				channel_opening_fee_ppm: 0,
				channel_over_provisioning_ppm: 100_000,
				min_channel_opening_fee_msat: 0,
				min_channel_lifetime: 100,
				max_client_to_self_delay: 1000,
				min_payment_size_msat: 5_000_000,
				max_payment_size_msat: 1_000_000_000,
				client_trusts_lsp: false,
				disable_client_reserve: false,
				inbound_splice_min_depth: 1,
				contribute_only_to_own_splices: true,
				existing_client_buys: LSPS2ExistingClientBuys::Open,
			});
			let node = builder
				.build_with_store(service_config.node_entropy.clone().into(), store)
				.unwrap();
			node.start().unwrap();
			node
		};

	let service_node = build_token_service("pilot-token-1", service_store.clone(), None);
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let build_client_with_token = |token: &str| {
		let mut cfg = random_config();
		cfg.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
		setup_builder!(builder, cfg.node_config);
		configure_chain_source(
			&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
			&mut builder,
			&cfg,
		);
		builder.add_liquidity_source(
			service_node.node_id(),
			service_addr.clone(),
			Some(token.to_string()),
			true,
		);
		let node = builder.build(cfg.node_entropy.into()).unwrap();
		node.start().unwrap();
		node
	};

	let client_1 = build_client_with_token("pilot-token-1");
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for (node, amount) in
		[(&service_node, 500_000), (&client_1, 1_000_000), (&payer_node, 10_000_000)]
	{
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(amount),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_1.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 100_000).await;

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	let desc =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("token-gated")).unwrap());
	let inv_1 = client_1
		.bolt11_payment()
		.receive_via_jit_channel(250_000_000, &desc.clone().into(), 1024)
		.unwrap();
	let inv_2 = client_1
		.bolt11_payment()
		.receive_via_jit_channel(60_000_000, &desc.clone().into(), 1024)
		.unwrap();

	let pid_2 = payer_node.bolt11_payment().send(&inv_2, None).unwrap();
	let pid_1 = payer_node.bolt11_payment().send(&inv_1, None).unwrap();
	assert_eq!(next_successful_payments(&payer_node, 2).await, HashSet::from([pid_1, pid_2]));
	let client_events = next_events(&client_1, 6).await;
	assert_eq!(count_events(&client_events, |e| matches!(e, Event::PaymentReceived { .. })), 2);

	fund_confirmed_utxo(&bitcoind, &electrsd, &service_node, 500_000).await;
	let offer_before_rotation =
		client_1.bolt11_payment().lsps2_offers().unwrap().into_iter().next().unwrap();

	service_node.stop().unwrap();
	drop(service_node);
	let rotated_logs = Arc::new(CollectingLogWriter::new());
	let rotated_service =
		build_token_service("pilot-token-2", service_store, Some(Arc::clone(&rotated_logs)));
	let rotated_addr = rotated_service.listening_addresses().unwrap().first().unwrap().clone();

	client_1.connect(rotated_service.node_id(), rotated_addr.clone(), false).unwrap();
	assert_eq!(
		client_1
			.bolt11_payment()
			.receive_via_jit_channel_with_offer(
				60_000_000,
				&desc.clone(),
				1024,
				offer_before_rotation,
			)
			.unwrap_err(),
		NodeError::LiquidityRequestFailed,
	);
	assert!(!rotated_logs.contains("Rejecting LSPS2 buy request"));

	let mut cfg_2 = random_config();
	cfg_2.node_config.anchor_channels_config.enable_zero_fee_commitments = true;
	setup_builder!(builder_2, cfg_2.node_config);
	configure_chain_source(
		&Lsps2Channels::Spliceable.chain_source(&bitcoind, &electrsd),
		&mut builder_2,
		&cfg_2,
	);
	builder_2.add_liquidity_source(
		rotated_service.node_id(),
		rotated_addr,
		Some("pilot-token-2".to_string()),
		true,
	);
	let client_2 = builder_2.build(cfg_2.node_entropy.into()).unwrap();
	client_2.start().unwrap();
	let inv_3 = client_2
		.bolt11_payment()
		.receive_via_jit_channel(60_000_000, &desc.into(), 1024)
		.unwrap();
	assert_eq!(inv_3.amount_milli_satoshis(), Some(60_000_000));

	rotated_service.stop().unwrap();
	client_1.stop().unwrap();
	client_2.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_service_open_access_established_peers_persistence_and_unestablished_caps() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let service_config = random_config();
	let service_store =
		TestSyncStore::new(service_config.node_config.storage_dir_path.clone().into());
	let service_logs = Arc::new(CollectingLogWriter::new());
	let service_node = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store.clone(),
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&service_logs)),
	);
	let merchant =
		build_lsps2_client(&bitcoind, &electrsd, &service_node, true, Lsps2Channels::Spliceable);
	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	configure_chain_source(&TestChainSource::Esplora(&electrsd), &mut payer_builder, &payer_config);
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();

	premine_blocks(&bitcoind.client, &electrsd.client).await;
	for (node, amount) in
		[(&service_node, 1_000_000), (&merchant, 1_000_000), (&payer_node, 10_000_000)]
	{
		let addr = node.onchain_payment().new_address().unwrap();
		distribute_funds_unconfirmed(
			&bitcoind.client,
			&electrsd.client,
			vec![addr],
			Amount::from_sat(amount),
		)
		.await;
	}
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	merchant.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	open_channel(&payer_node, &service_node, 5_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node.node_id());
	expect_channel_ready_event!(service_node, payer_node.node_id());

	open_first_confirmed_jit_channel(
		&bitcoind,
		&electrsd,
		&service_node,
		&merchant,
		&payer_node,
		100_000_000,
	)
	.await;

	service_node.stop().unwrap();
	drop(service_node);
	let restarted_logs = Arc::new(CollectingLogWriter::new());
	let restarted = build_lsps2_service_node(
		&bitcoind,
		&electrsd,
		&service_config,
		service_store,
		Lsps2Channels::Spliceable,
		LSPS2ExistingClientBuys::SpliceOrOpen,
		Some(Arc::clone(&restarted_logs)),
	);
	let restarted_addr = restarted.listening_addresses().unwrap().first().unwrap().clone();
	merchant.connect(restarted.node_id(), restarted_addr.clone(), false).unwrap();
	payer_node.connect(restarted.node_id(), restarted_addr.clone(), false).unwrap();

	for _ in 0..3 {
		fund_confirmed_utxo(&bitcoind, &electrsd, &restarted, 1_000_000).await;
	}

	let sybil_1 =
		build_lsps2_client(&bitcoind, &electrsd, &restarted, true, Lsps2Channels::Spliceable);
	let sybil_2 =
		build_lsps2_client(&bitcoind, &electrsd, &restarted, true, Lsps2Channels::Spliceable);
	let desc =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("open-access")).unwrap());

	let sybil_2_offer =
		sybil_2.bolt11_payment().lsps2_offers().unwrap().into_iter().next().unwrap();
	let _sybil_1_inv = sybil_1
		.bolt11_payment()
		.receive_via_jit_channel(50_000_000, &desc.clone().into(), 1024)
		.unwrap();
	assert_eq!(
		sybil_2
			.bolt11_payment()
			.receive_via_jit_channel_with_offer(50_000_000, &desc, 1024, sybil_2_offer)
			.unwrap_err(),
		NodeError::LiquidityRequestFailed,
	);
	assert!(restarted_logs.contains("UnestablishedBudgetExhausted"));
	assert!(sybil_2.bolt11_payment().lsps2_offers().unwrap().is_empty());

	let _merchant_inv_1 = merchant
		.bolt11_payment()
		.receive_via_jit_channel(50_000_000, &desc.clone().into(), 1024)
		.unwrap();
	let _merchant_inv_2 = merchant
		.bolt11_payment()
		.receive_via_jit_channel(50_000_000, &desc.into(), 1024)
		.unwrap();

	restarted.stop().unwrap();
	merchant.stop().unwrap();
	sybil_1.stop().unwrap();
	sybil_2.stop().unwrap();
	payer_node.stop().unwrap();
}

/// Verifies the splice minimum-depth policy across new and restarted channels:
/// - `LSPS2ServiceConfig`'s inbound splice depth, and the service's outbound depth of 0, apply
///   strictly to LSPS2 client channels (non-client routing channels keep `(6, 6)`), both at open
///   and on restart via `Node::start`, which also resets a client channel persisted at another
///   outbound depth.
/// - An LSP-funded splice locks at 0-conf without mining a block on both a restarted pre-existing
///   channel and a newly opened channel.
/// - A client-contributed splice waits for the LSP's `inbound_splice_min_depth` confirmations.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lsps2_splice_min_depth_policy() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;

	let make_lsps2_cfg = |inbound_splice_min_depth| LSPS2ServiceConfig {
		require_token: None,
		advertise_service: false,
		channel_opening_fee_ppm: 10_000,
		channel_over_provisioning_ppm: 100_000,
		max_payment_size_msat: 1_000_000_000,
		min_payment_size_msat: 0,
		min_channel_lifetime: 100,
		min_channel_opening_fee_msat: 1_000,
		max_client_to_self_delay: 1024,
		client_trusts_lsp: false,
		disable_client_reserve: false,
		inbound_splice_min_depth,
		contribute_only_to_own_splices: false,
		existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
	};

	// Start with an inbound depth of 6 on the service. The client sets none, so it takes the
	// zero-conf depths.
	let service_config = random_config();
	setup_builder!(service_builder, service_config.node_config.clone());
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(make_lsps2_cfg(6));
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();
	let service_node_id = service_node.node_id();
	let service_addr = service_node.listening_addresses().unwrap().first().unwrap().clone();

	let mut client_config = random_config();
	setup_builder!(client_builder, client_config.node_config.clone());
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();
	let client_node_id = client_node.node_id();

	let payer_config = random_config();
	setup_builder!(payer_builder, payer_config.node_config);
	payer_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	let payer_node = payer_builder.build(payer_config.node_entropy.into()).unwrap();
	payer_node.start().unwrap();
	let payer_node_id = payer_node.node_id();

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			service_node.onchain_payment().new_address().unwrap(),
			service_node.onchain_payment().new_address().unwrap(),
			service_node.onchain_payment().new_address().unwrap(),
			client_node.onchain_payment().new_address().unwrap(),
			payer_node.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(5_000_000),
	)
	.await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();

	// Non-client routing channel between payer and service.
	open_channel(&payer_node, &service_node, 3_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	service_node.sync_wallets().unwrap();
	payer_node.sync_wallets().unwrap();
	expect_channel_ready_event!(payer_node, service_node_id);
	expect_channel_ready_event!(service_node, payer_node_id);

	let desc = Bolt11InvoiceDescription::Direct(Description::new("preexisting".into()).unwrap());
	let invoice = client_node
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &desc.into(), 1024)
		.unwrap();
	let payment_id = payer_node.bolt11_payment().send(&invoice, None).unwrap();
	expect_channel_pending_event!(service_node, client_node_id);
	expect_channel_ready_event!(service_node, client_node_id);
	expect_channel_pending_event!(client_node, service_node_id);
	expect_channel_ready_event!(client_node, service_node_id);
	expect_payment_received_event!(client_node, 99_000_000);
	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, payment_id, None);

	// Confirm the funding tx so the channel can be spliced after restart.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();

	let svc_lsps2_chan = service_node
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == client_node_id)
		.unwrap();
	assert_eq!(svc_lsps2_chan.config.inbound_splice_min_depth, 6);
	assert_eq!(svc_lsps2_chan.config.outbound_splice_min_depth, 0);

	let mut legacy_config = svc_lsps2_chan.config;
	legacy_config.outbound_splice_min_depth = 6;
	service_node
		.update_channel_config(&svc_lsps2_chan.user_channel_id, client_node_id, legacy_config)
		.unwrap();
	let svc_lsps2_chan = service_node
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == client_node_id)
		.unwrap();
	assert_eq!(svc_lsps2_chan.config.outbound_splice_min_depth, 6);

	let cli_chan = client_node.list_channels().into_iter().next().unwrap();
	assert_eq!(cli_chan.config.inbound_splice_min_depth, 0);
	assert_eq!(cli_chan.config.outbound_splice_min_depth, 0);
	assert!(cli_chan.config.accept_underpaying_htlcs);

	// Restart the service with an inbound depth of 2 and the client with (0, 0).
	service_node.stop().unwrap();
	client_node.stop().unwrap();
	drop(service_node);
	drop(client_node);

	setup_builder!(service_builder, service_config.node_config.clone());
	service_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	service_builder.enable_liquidity_provider(make_lsps2_cfg(2));
	let service_node = service_builder.build(service_config.node_entropy.into()).unwrap();
	service_node.start().unwrap();

	client_config.node_config.inbound_splice_min_depth = Some(0);
	client_config.node_config.outbound_splice_min_depth = Some(0);
	setup_builder!(client_builder, client_config.node_config.clone());
	client_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client_node = client_builder.build(client_config.node_entropy.into()).unwrap();
	client_node.start().unwrap();

	// Node::start updated only the LSPS2 client channel on the LSP, leaving the payer channel at (6, 6).
	let svc_payer_chan = service_node
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == payer_node_id)
		.unwrap();
	assert_eq!(svc_payer_chan.config.inbound_splice_min_depth, 6);
	assert_eq!(svc_payer_chan.config.outbound_splice_min_depth, 6);

	let svc_lsps2_chan = service_node
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == client_node_id)
		.unwrap();
	assert_eq!(svc_lsps2_chan.config.inbound_splice_min_depth, 2);
	assert_eq!(svc_lsps2_chan.config.outbound_splice_min_depth, 0);

	let cli_chan = client_node.list_channels().into_iter().next().unwrap();
	assert_eq!(cli_chan.config.inbound_splice_min_depth, 0);
	assert_eq!(cli_chan.config.outbound_splice_min_depth, 0);
	assert!(cli_chan.config.accept_underpaying_htlcs);

	// Wait for client <-> service to reconnect after restart.
	client_node.connect(service_node_id, service_addr.clone(), true).unwrap();
	while !client_node.list_channels().iter().all(|c| c.is_usable)
		|| !service_node
			.list_channels()
			.iter()
			.any(|c| c.counterparty.node_id == client_node_id && c.is_usable)
	{
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	assert_eq!(client_node.next_event(), None);

	// 1) LSP-funded splice on the restarted pre-existing channel locks at 0-conf without mining.
	service_node
		.splice_in(
			&svc_lsps2_chan.user_channel_id,
			client_node_id,
			50_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	let lsp_splice = expect_splice_negotiated_event!(service_node, client_node_id);
	expect_channel_ready_event!(service_node, client_node_id);
	expect_channel_ready_event!(client_node, service_node_id);

	// Confirm the LSP splice before testing a client-contributed splice.
	wait_for_tx(&electrsd.client, lsp_splice.txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();

	// 2) Client-contributed splice waits for LSP's inbound_splice_min_depth (2 confirmations).
	client_node
		.splice_in(&cli_chan.user_channel_id, service_node_id, 50_000, None, None, UserSpliceId(0))
		.unwrap();
	let client_splice = expect_splice_negotiated_event!(client_node, service_node_id);
	wait_for_tx(&electrsd.client, client_splice.txid).await;

	// Still not locked at 0-conf or 1-conf.
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert!(service_node.next_event().is_none());
	assert!(client_node.next_event().is_none());

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert!(service_node.next_event().is_none());
	assert!(client_node.next_event().is_none());

	// 2nd confirmation satisfies LSP's inbound_splice_min_depth = 2 and locks the splice.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	service_node.sync_wallets().unwrap();
	client_node.sync_wallets().unwrap();
	expect_channel_ready_event!(service_node, client_node_id);
	expect_channel_ready_event!(client_node, service_node_id);

	// 3) Newly opened LSPS2 channel gets (2, 0) immediately and locks an LSP splice at 0-conf. The
	// client's configured outbound depth outlasts the zero-conf depths applied once it is pending.
	payer_node.connect(service_node_id, service_addr.clone(), true).unwrap();
	while !payer_node.list_channels().iter().all(|c| c.is_usable) {
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
	let mut client2_config = random_config();
	client2_config.node_config.inbound_splice_min_depth = Some(0);
	client2_config.node_config.outbound_splice_min_depth = Some(1);
	setup_builder!(client2_builder, client2_config.node_config);
	client2_builder.set_chain_source_esplora(esplora_url.clone(), Some(sync_config));
	client2_builder.add_liquidity_source(service_node_id, service_addr.clone(), None, true);
	let client2_node = client2_builder.build(client2_config.node_entropy.into()).unwrap();
	client2_node.start().unwrap();
	let client2_node_id = client2_node.node_id();

	let desc2 = Bolt11InvoiceDescription::Direct(Description::new("new-lsps2".into()).unwrap());
	let invoice2 = client2_node
		.bolt11_payment()
		.receive_via_jit_channel(100_000_000, &desc2.into(), 1024)
		.unwrap();
	let payment_id2 = payer_node.bolt11_payment().send(&invoice2, None).unwrap();
	expect_channel_pending_event!(service_node, client2_node_id);
	expect_channel_ready_event!(service_node, client2_node_id);
	expect_channel_pending_event!(client2_node, service_node_id);
	expect_channel_ready_event!(client2_node, service_node_id);
	expect_payment_received_event!(client2_node, 99_000_000);
	expect_event!(service_node, PaymentForwarded);
	expect_payment_successful_event!(payer_node, payment_id2, None);

	let svc_c2_chan = service_node
		.list_channels()
		.into_iter()
		.find(|c| c.counterparty.node_id == client2_node_id)
		.unwrap();
	assert_eq!(svc_c2_chan.config.inbound_splice_min_depth, 2);
	assert_eq!(svc_c2_chan.config.outbound_splice_min_depth, 0);
	let cli2_chan = client2_node.list_channels().into_iter().next().unwrap();
	assert_eq!(cli2_chan.config.inbound_splice_min_depth, 0);
	assert_eq!(cli2_chan.config.outbound_splice_min_depth, 1);

	service_node
		.splice_in(
			&svc_c2_chan.user_channel_id,
			client2_node_id,
			50_000,
			None,
			None,
			UserSpliceId(0),
		)
		.unwrap();
	expect_splice_negotiated_event!(service_node, client2_node_id);
	expect_channel_ready_event!(service_node, client2_node_id);
	expect_channel_ready_event!(client2_node, service_node_id);

	client2_node.stop().unwrap();
	service_node.stop().unwrap();
	client_node.stop().unwrap();
	payer_node.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn wallet_birthday_survives_restart_before_first_sync() {
	let birthday_margin = (ANTI_REORG_DELAY * 2) as usize;
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);

	// Learn one of the wallet's addresses via a throwaway node sharing the entropy.
	let helper_config = random_config();
	let node_entropy = helper_config.node_entropy;
	let helper_node = setup_node(&chain_source, helper_config);
	let addr = helper_node.onchain_payment().new_address().unwrap();
	helper_node.stop().unwrap();

	// Pay before the default scan window of the nodes under test.
	let premine_amount_sat = 100_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	// Put the payment before the default checkpoint, outside the birthday margin.
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, birthday_margin + 6).await;

	let tip_height: u32 = bitcoind.client.get_blockchain_info().unwrap().blocks.try_into().unwrap();
	for chain_source in
		[TestChainSource::BitcoindRpcSync(&bitcoind), TestChainSource::BitcoindRestSync(&bitcoind)]
	{
		for rescan_height in [None, Some(tip_height), Some(0)] {
			let mut config = random_config();
			config.node_entropy = node_entropy;
			config.wallet_rescan_from_height = rescan_height;
			let store = NamespaceWriteFailingStore::new_for_key("bdk_wallet", "local_chain");
			let build_node = || {
				setup_builder!(builder, config.node_config);
				configure_chain_source(&chain_source, &mut builder, &config);
				builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap()
			};

			// Build the node for the first time, but drop it before it ever syncs. Its birthday
			// must be part of the first write of the wallet's chain state, as a wallet persisted
			// without it would reload at genesis.
			drop(build_node());
			assert_eq!(store.write_attempts.load(Ordering::Acquire), 1);

			generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;

			let node = build_node();
			assert_eq!(store.write_attempts.load(Ordering::Acquire), 1);
			node.start().unwrap();
			node.sync_wallets().unwrap();

			// Only a wallet asked to rescan from genesis sees the earlier payment.
			let expected_balance_sat =
				if rescan_height == Some(0) { premine_amount_sat } else { 0 };
			assert_eq!(node.list_balances().total_onchain_balance_sats, expected_balance_sat);
			node.stop().unwrap();
		}
	}
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn wallet_birthday_margin_survives_reorg() {
	let birthday_margin = (ANTI_REORG_DELAY * 2) as usize;
	let tip_height = (50 + birthday_margin) as u32;
	for use_rest in [false, true] {
		for (start_before_reorg, rescan_height) in
			[(false, None), (true, None), (false, Some(tip_height)), (true, Some(tip_height))]
		{
			let mut core_config = corepc_node::Conf::default();
			core_config.network = "regtest";
			core_config.args.push("-rest");
			let bitcoind = BitcoinD::with_conf(
				std::env::var("BITCOIND_EXE").expect("set BITCOIND_EXE"),
				&core_config,
			)
			.unwrap();
			let mining_address = bitcoind.client.new_address().unwrap();
			let chain_source = if use_rest {
				TestChainSource::BitcoindRestSync(&bitcoind)
			} else {
				TestChainSource::BitcoindRpcSync(&bitcoind)
			};
			let mut config = random_config();
			setup_builder!(builder, config.node_config);
			configure_chain_source(&chain_source, &mut builder, &config);

			// Learn addresses without leaving wallet state for the node under test.
			let helper =
				builder.build_with_store(config.node_entropy.into(), InMemoryStore::new()).unwrap();
			let old_address = helper.onchain_payment().new_address().unwrap();
			let replacement_address = helper.onchain_payment().new_address().unwrap();
			drop(helper);
			bitcoind.client.generate_to_address(49, &mining_address).unwrap();
			// Height 50 must be excluded; height 51 must be scanned.
			bitcoind.client.generate_to_address(1, &old_address).unwrap();
			let old_blocks = bitcoind.client.generate_to_address(1, &old_address).unwrap();
			bitcoind.client.generate_to_address(birthday_margin - 1, &mining_address).unwrap();
			// Even an explicit rescan from the tip must retain the birthday margin.
			config.wallet_rescan_from_height = rescan_height;
			configure_chain_source(&chain_source, &mut builder, &config);
			let store = NamespaceWriteFailingStore::new_for_key("bdk_wallet", "local_chain");
			let build_node =
				|| builder.build_with_store(config.node_entropy.into(), store.clone()).unwrap();
			let mut node = build_node();
			assert_eq!(store.write_attempts.load(Ordering::Acquire), 1);
			if start_before_reorg {
				node.start().unwrap();
				node.sync_wallets().unwrap();
				assert_eq!(node.list_balances().total_onchain_balance_sats, 50 * 100_000_000);
			}

			// Replace the entire birthday margin, keeping the checkpoint at height 50. The first
			// replacement block pays the wallet, so skipping any replayed blocks loses funds.
			bitcoind.client.invalidate_block(old_blocks.0[0].parse().unwrap()).unwrap();
			let replacement_blocks =
				bitcoind.client.generate_to_address(1, &replacement_address).unwrap();
			let replacement_block =
				bitcoind.client.get_block(replacement_blocks.0[0].parse().unwrap()).unwrap();
			let replacement_txid = replacement_block.txdata[0].compute_txid();
			bitcoind.client.generate_to_address(birthday_margin, &mining_address).unwrap();
			if !start_before_reorg {
				// Reload the original checkpoint, rather than choosing a new birthday at 51.
				drop(node);
				node = build_node();
				assert_eq!(store.write_attempts.load(Ordering::Acquire), 1);
				node.start().unwrap();
			}
			node.sync_wallets().unwrap();
			assert_eq!(node.list_balances().total_onchain_balance_sats, 50 * 100_000_000);
			assert!(
				node.list_all_payments().iter().any(|payment| matches!(
					payment.kind,
					PaymentKind::Onchain {
						txid,
						status: ConfirmationStatus::Confirmed { height: 51, .. },
						..
					} if txid == replacement_txid
				)),
				"replacement payment must be confirmed, REST={use_rest}, started={start_before_reorg}, rescan={rescan_height:?}"
			);
			node.stop().unwrap();
			drop(node);
			let node = build_node();
			node.start().unwrap();
			node.sync_wallets().unwrap();
			assert_eq!(node.list_balances().total_onchain_balance_sats, 50 * 100_000_000);
			assert!(
				node.list_all_payments().iter().any(|payment| matches!(
					payment.kind,
					PaymentKind::Onchain {
						txid,
						status: ConfirmationStatus::Confirmed { height: 51, .. },
						..
					} if txid == replacement_txid
				)),
				"replacement payment must be confirmed, REST={use_rest}, started={start_before_reorg}, rescan={rescan_height:?}"
			);
			node.stop().unwrap();
		}
	}
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn wallet_birthday_margin_handles_short_chains() {
	let birthday_margin = (ANTI_REORG_DELAY * 2) as usize;
	for use_rest in [false, true] {
		for height in [0, 1, birthday_margin - 1, birthday_margin, birthday_margin + 1] {
			let mut core_config = corepc_node::Conf::default();
			core_config.network = "regtest";
			core_config.args.push("-rest");
			let bitcoind = BitcoinD::with_conf(
				std::env::var("BITCOIND_EXE").expect("set BITCOIND_EXE"),
				&core_config,
			)
			.unwrap();
			let chain_source = if use_rest {
				TestChainSource::BitcoindRestSync(&bitcoind)
			} else {
				TestChainSource::BitcoindRpcSync(&bitcoind)
			};
			let mut config = random_config();
			setup_builder!(builder, config.node_config);
			configure_chain_source(&chain_source, &mut builder, &config);
			let helper =
				builder.build_with_store(config.node_entropy.into(), InMemoryStore::new()).unwrap();
			let address = helper.onchain_payment().new_address().unwrap();
			drop(helper);
			if height > 0 {
				bitcoind.client.generate_to_address(1, &address).unwrap();
			}
			if height > 1 {
				let mining_address = bitcoind.client.new_address().unwrap();
				bitcoind.client.generate_to_address(height - 1, &mining_address).unwrap();
			}
			for rescan_height in [None, Some(height as u32), Some(0)] {
				config.wallet_rescan_from_height = rescan_height;
				configure_chain_source(&chain_source, &mut builder, &config);
				let node = builder
					.build_with_store(config.node_entropy.into(), InMemoryStore::new())
					.unwrap();
				node.start().unwrap();
				node.sync_wallets().unwrap();
				let expected =
					if height > 0 && (height <= birthday_margin || rescan_height == Some(0)) {
						50 * 100_000_000
					} else {
						0
					};
				assert_eq!(
					node.list_balances().total_onchain_balance_sats,
					expected,
					"REST={use_rest}, tip={height}, rescan={rescan_height:?}"
				);
				node.stop().unwrap();
			}
		}
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn inbound_payment_by_hash_tracks_bolt11_receive_across_restart_and_removal() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);

	let node_a = setup_node(&chain_source, random_config());
	let config_b = random_config();
	let store_b = TestSyncStore::new(config_b.node_config.storage_dir_path.clone().into());
	let node_b = setup_node_with_store(&chain_source, config_b.clone(), store_b.clone());

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let premine_amount_sat = 5_000_000;
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a],
		Amount::from_sat(premine_amount_sat),
	)
	.await;
	node_a.sync_wallets().unwrap();
	assert_eq!(node_a.list_balances().spendable_onchain_balance_sats, premine_amount_sat);

	open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let amount_msat = 50_000_000;
	let invoice_description =
		Bolt11InvoiceDescription::Direct(Description::new(String::from("hash-index")).unwrap());
	let invoice =
		node_b.bolt11_payment().receive(amount_msat, &invoice_description.into(), 3600).unwrap();
	let payment_hash = invoice.payment_hash();

	assert_eq!(node_b.inbound_payment_by_hash(&payment_hash).unwrap(), InboundPaymentLookup::None);

	let payer_payment_id = node_a.bolt11_payment().send(&invoice, None).unwrap();
	let received_id = expect_payment_received_event!(node_b, amount_msat);
	expect_payment_successful_event!(node_a, payer_payment_id, None);
	assert_ne!(received_id, PaymentId(payment_hash.0));

	match node_b.inbound_payment_by_hash(&payment_hash).unwrap() {
		InboundPaymentLookup::Claimed { details } => {
			assert_eq!(details.id, received_id);
			assert_eq!(details.direction, PaymentDirection::Inbound);
			assert_eq!(details.status, PaymentStatus::Succeeded);
			assert_eq!(details.amount_msat, Some(amount_msat));
		},
		other => panic!("expected Claimed after receive, got {:?}", other),
	}

	node_b.stop().unwrap();
	drop(node_b);

	setup_builder!(builder_b, config_b.node_config);
	configure_chain_source(&chain_source, &mut builder_b, &config_b);
	let restarted_b = builder_b.build_with_store(config_b.node_entropy.into(), store_b).unwrap();
	match restarted_b.inbound_payment_by_hash(&payment_hash).unwrap() {
		InboundPaymentLookup::Claimed { details } => {
			assert_eq!(details.id, received_id);
			assert_eq!(details.status, PaymentStatus::Succeeded);
		},
		other => panic!("expected Claimed before start after restart, got {:?}", other),
	}

	// Start and settle a follow-up payment so `ChannelManager::read`'s replayed `PaymentClaimed`
	// has drained (without emitting a duplicate `PaymentReceived`) before removal.
	restarted_b.start().unwrap();
	node_a
		.connect(
			restarted_b.node_id(),
			restarted_b.listening_addresses().unwrap().first().unwrap().clone(),
			false,
		)
		.unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !restarted_b.list_channels().iter().all(|c| c.is_usable)
			|| !node_a.list_channels().iter().all(|c| c.is_usable)
		{
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await
	.expect("channel should become usable after restart");
	let drain_desc = Bolt11InvoiceDescription::Direct(Description::new("drain".into()).unwrap());
	let drain_invoice =
		restarted_b.bolt11_payment().receive(1_000, &drain_desc.into(), 3600).unwrap();
	let drain_send = node_a.bolt11_payment().send(&drain_invoice, None).unwrap();
	let drain_received = expect_payment_received_event!(restarted_b, 1_000);
	expect_payment_successful_event!(node_a, drain_send, None);
	assert_ne!(drain_received, received_id);

	restarted_b.remove_payment(&received_id).unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		loop {
			match restarted_b.inbound_payment_by_hash(&payment_hash).unwrap() {
				InboundPaymentLookup::None => break,
				InboundPaymentLookup::ClaimInProgress { payment_id: None } => {
					tokio::time::sleep(Duration::from_millis(50)).await;
				},
				other => panic!("unexpected lookup after remove_payment: {:?}", other),
			}
		}
	})
	.await
	.expect("inbound_payment_by_hash did not settle to None after remove_payment");

	restarted_b.stop().unwrap();
	node_a.stop().unwrap();
}

#[cfg(feature = "chain-bitcoind")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn inbound_htlc_claim_consistent_across_holding_cell_and_async_monitor_write() {
	use ldk_node::{InboundHTLCStateDetails, LightningBalance};

	let pending_inbound_msat = |chan: &ChannelDetails| -> u64 {
		chan.pending_inbound_htlcs
			.iter()
			.filter(|htlc| {
				matches!(
					htlc.state,
					Some(
						InboundHTLCStateDetails::AwaitingRemoteRevokeToAdd
							| InboundHTLCStateDetails::Committed
							| InboundHTLCStateDetails::AwaitingCommitmentToRemoveFulfill
					)
				)
			})
			.map(|htlc| htlc.amount_msat)
			.sum()
	};

	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::BitcoindRpcSync(&bitcoind);

	let config_a = random_config();
	setup_builder!(builder_a, config_a.node_config);
	configure_chain_source(&chain_source, &mut builder_a, &config_a);
	let node_a = builder_a.build(config_a.node_entropy.into()).unwrap();
	node_a.start().unwrap();

	let mut config_b = random_config();
	config_b.node_config.manually_handle_unknown_bolt11_payments = true;
	let store_b = ContendedStore::new(Some((
		CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
		Some(CHANNEL_MANAGER_PERSISTENCE_KEY),
	)));
	setup_builder!(builder_b, config_b.node_config);
	configure_chain_source(&chain_source, &mut builder_b, &config_b);
	let node_b = builder_b.build_with_store(config_b.node_entropy.into(), store_b.clone()).unwrap();
	node_b.start().unwrap();

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_a],
		Amount::from_sat(2_125_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	// Exceed node_b's 1% channel reserve (10,000 sat) so claims move outbound_capacity 1:1.
	let warmup_desc = Bolt11InvoiceDescription::Direct(Description::new("warmup".into()).unwrap());
	let warmup = node_b.bolt11_payment().receive(20_000_000, &warmup_desc.into(), 3600).unwrap();
	let warmup_id = node_a.bolt11_payment().send(&warmup, None).unwrap();
	expect_payment_received_event!(node_b, 20_000_000);
	expect_payment_successful_event!(node_a, warmup_id, None);
	let base_outbound = node_b.list_channels()[0].outbound_capacity_msat;
	assert!(base_outbound > 0);

	let preimage_1 = PaymentPreimage([0x11; 32]);
	let hash_1 = PaymentHash(Sha256Hash::hash(&preimage_1.0).to_byte_array());
	let amount_1 = 10_000_000;
	let desc_1 = Bolt11InvoiceDescription::Direct(Description::new("held-1".into()).unwrap());
	let inv_1 =
		node_b.bolt11_payment().receive_for_hash(amount_1, &desc_1.into(), 3600, hash_1).unwrap();
	let send_1 = node_a.bolt11_payment().send(&inv_1, None).unwrap();
	let (pay_id_1, _) = expect_payment_claimable_event!(node_b, hash_1, amount_1);

	let chan = &node_b.list_channels()[0];
	assert_eq!(chan.outbound_capacity_msat, base_outbound);
	assert_eq!(pending_inbound_msat(chan), amount_1);
	assert_eq!(chan.pending_inbound_htlcs[0].state, Some(InboundHTLCStateDetails::Committed));

	node_a.disconnect(node_b.node_id()).unwrap();
	node_b.disconnect(node_a.node_id()).unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while node_b.list_channels()[0].is_usable {
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await
	.expect("channel did not become unusable after disconnect");

	node_b.bolt11_payment().claim_for_id(pay_id_1, preimage_1).unwrap();
	expect_payment_received_event!(node_b, amount_1);
	let chan = &node_b.list_channels()[0];
	assert_eq!(chan.outbound_capacity_msat, base_outbound);
	assert_eq!(
		chan.pending_inbound_htlcs[0].state,
		Some(InboundHTLCStateDetails::AwaitingCommitmentToRemoveFulfill),
	);
	assert_eq!(pending_inbound_msat(chan), amount_1);
	assert_eq!(chan.outbound_capacity_msat + pending_inbound_msat(chan), base_outbound + amount_1);

	node_a
		.connect(
			node_b.node_id(),
			node_b.listening_addresses().unwrap().first().unwrap().clone(),
			false,
		)
		.unwrap();
	expect_payment_successful_event!(node_a, send_1, None);
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !node_b.list_channels()[0].pending_inbound_htlcs.is_empty() {
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await
	.expect("holding-cell claim did not clear after reconnect");
	let after_1 = base_outbound + amount_1;
	assert_eq!(node_b.list_channels()[0].outbound_capacity_msat, after_1);

	// Background persistence flushes deferred ChainMonitor ops only after writing ChannelManager
	// (lightning-background-processor/src/lib.rs), holding the stale monitor balance window open.
	let preimage_2 = PaymentPreimage([0x22; 32]);
	let hash_2 = PaymentHash(Sha256Hash::hash(&preimage_2.0).to_byte_array());
	let amount_2 = 15_000_000;
	let desc_2 = Bolt11InvoiceDescription::Direct(Description::new("held-2".into()).unwrap());
	let inv_2 =
		node_b.bolt11_payment().receive_for_hash(amount_2, &desc_2.into(), 3600, hash_2).unwrap();
	let send_2 = node_a.bolt11_payment().send(&inv_2, None).unwrap();
	let (pay_id_2, _) = expect_payment_claimable_event!(node_b, hash_2, amount_2);

	let manager_write_guard = store_b.serializer.write().await;
	node_b.bolt11_payment().claim_for_id(pay_id_2, preimage_2).unwrap();
	store_b.wait_for_serialized_write().await;

	let chan = &node_b.list_channels()[0];
	let balances = node_b.list_balances();
	assert!(
		balances.lightning_balances.iter().any(|bal| matches!(
			bal,
			LightningBalance::MaybePreimageClaimableHTLC { amount_satoshis, .. }
				if *amount_satoshis == amount_2 / 1000
		)),
		"expected stale MaybePreimageClaimableHTLC while deferred monitor flush is held, got {:?}",
		balances.lightning_balances,
	);
	assert_eq!(chan.outbound_capacity_msat, after_1 + amount_2);
	assert_eq!(chan.pending_inbound_htlcs.len(), 1);
	assert_eq!(
		chan.pending_inbound_htlcs[0].state,
		Some(InboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFulfill),
	);
	assert_eq!(pending_inbound_msat(chan), 0);
	assert_eq!(chan.outbound_capacity_msat + pending_inbound_msat(chan), after_1 + amount_2);

	drop(manager_write_guard);
	expect_payment_received_event!(node_b, amount_2);
	expect_payment_successful_event!(node_a, send_2, None);
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !node_b.list_channels()[0].pending_inbound_htlcs.is_empty() {
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await
	.expect("fulfilled HTLC did not clear after monitor flush completed");
	assert_eq!(node_b.list_channels()[0].outbound_capacity_msat, after_1 + amount_2);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn clean_restart_does_not_requeue_payment_received_while_monitor_holds_preimage() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = TestChainSource::Esplora(&electrsd);

	let config_a = random_config();
	let node_a = setup_node(&chain_source, config_a);
	let config_b = random_config();
	let build_node_b = || {
		let logs = Arc::new(CollectingLogWriter::new());
		setup_builder!(builder_b, config_b.node_config.clone());
		builder_b.set_custom_logger(logs.clone());
		configure_chain_source(&chain_source, &mut builder_b, &config_b);
		let node = builder_b.build(config_b.node_entropy.into()).unwrap();
		node.start().unwrap();
		(node, logs)
	};
	let (node_b, logs_b_before) = build_node_b();

	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	open_channel(&node_a, &node_b, 200_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let amount_1 = 20_000_000;
	let desc_1 = Bolt11InvoiceDescription::Direct(Description::new("first".into()).unwrap());
	let inv_1 = node_b.bolt11_payment().receive(amount_1, &desc_1.into(), 3600).unwrap();
	let send_1 = node_a.bolt11_payment().send(&inv_1, None).unwrap();
	let pay_id_1 = expect_payment_received_event!(node_b, amount_1);
	expect_payment_successful_event!(node_a, send_1, None);
	assert_eq!(node_b.payment(&pay_id_1).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(logs_b_before.count("Claimed payment with ID"), 1);

	// Clean restart with no subsequent commitment updates, so node_b's ChannelMonitor still holds
	// the preimage and ChannelManager::read re-queues LdkEvent::PaymentClaimed on load.
	node_b.stop().unwrap();
	let (node_b, logs_b_after) = build_node_b();
	node_b
		.connect(node_a.node_id(), node_a.listening_addresses().unwrap().remove(0), true)
		.unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !node_b.list_channels().iter().all(|c| c.is_usable)
			|| !node_a.list_channels().iter().all(|c| c.is_usable)
		{
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	})
	.await
	.expect("channel should become usable after restart");

	// Prove ChannelManager::read actually replayed PaymentClaimed after restart and deduped it.
	assert!(
		logs_b_after.wait_for("Skipping duplicate PaymentReceived").await,
		"expected replayed PaymentClaimed to be skipped after restart"
	);
	assert_eq!(
		logs_b_after.count("Skipping duplicate PaymentReceived"),
		1,
		"expected exactly one skipped PaymentReceived replay after restart"
	);
	assert_eq!(
		logs_b_after.count("Claimed payment with ID"),
		1,
		"expected ChannelManager::read to replay PaymentClaimed once after restart"
	);

	// Any replayed PaymentReceived for inv_1 would precede inv_2's PaymentReceived.
	let amount_2 = 15_000_000;
	let desc_2 = Bolt11InvoiceDescription::Direct(Description::new("second".into()).unwrap());
	let inv_2 = node_b.bolt11_payment().receive(amount_2, &desc_2.into(), 3600).unwrap();
	let send_2 = node_a.bolt11_payment().send(&inv_2, None).unwrap();
	let pay_id_2 = expect_payment_received_event!(node_b, amount_2);
	expect_payment_successful_event!(node_a, send_2, None);
	assert_ne!(pay_id_2, pay_id_1);
	assert_eq!(node_b.next_event(), None);
	assert_eq!(
		logs_b_after.count("Claimed payment with ID"),
		2,
		"expected one replayed inv_1 and one fresh inv_2 PaymentClaimed after restart"
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

// `fail_for_id` fails an inbound BOLT11 payment only. An outbound record sharing an inbound
// HTLC's hash is refused before `fail_htlc_backwards`, which would fail that HTLC.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn fail_for_id_refuses_an_outbound_id() {
	use lightning::util::ser::Writeable;

	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node_a = setup_node(&chain_source, random_config());
	let mut config_b = random_config();
	config_b.node_config.manually_handle_unknown_bolt11_payments = true;
	let store_b = TestSyncStore::new(config_b.node_config.storage_dir_path.clone().into());
	let node_b = setup_node_with_store(&chain_source, config_b, store_b.clone());

	let address_a = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address_a],
		Amount::from_sat(2_125_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	open_channel(&node_a, &node_b, 1_000_000, false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let preimage = PaymentPreimage([0x5a; 32]);
	let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
	let amount_msat = 10_000_000;
	let description = Bolt11InvoiceDescription::Direct(Description::new("held".into()).unwrap());
	let invoice = node_b
		.bolt11_payment()
		.receive_for_hash(amount_msat, &description.into(), 3600, hash)
		.unwrap();
	let sent_id = node_a.bolt11_payment().send(&invoice, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(node_b, hash, amount_msat);

	for (id, status) in [
		(PaymentId(hash.0), PaymentStatus::Pending),
		(PaymentId([0xab; 32]), PaymentStatus::Succeeded),
	] {
		assert_ne!(id, inbound_id);
		let outbound = PaymentDetails {
			id,
			kind: PaymentKind::Bolt11 {
				hash,
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			},
			amount_msat: Some(amount_msat),
			fee_paid_msat: None,
			direction: PaymentDirection::Outbound,
			status,
			latest_update_timestamp: 1,
		};
		KVStore::write(&store_b, "payments", "", &id.0.to_lower_hex_string(), outbound.encode())
			.await
			.unwrap();

		assert_eq!(node_b.bolt11_payment().fail_for_id(id), Err(NodeError::InvalidPaymentId));
		assert_eq!(node_b.payment(&id).unwrap(), Some(outbound));
	}

	// The inbound HTLC was never failed back, so it can still be claimed.
	node_b.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(node_b, amount_msat);
	expect_payment_successful_event!(node_a, sent_id, None);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn prepared_onchain_send_exact_and_all_confirm_on_chain() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let esplora_url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
	let config_a = random_config();
	let config_b = random_config();
	let store_b = TestSyncStore::new(config_b.node_config.storage_dir_path.clone().into());

	let mut sync_config = EsploraSyncConfig::default();
	sync_config.background_sync_config = None;
	setup_builder!(builder_a, config_a.node_config);
	builder_a.set_chain_source_esplora(esplora_url.clone(), Some(sync_config.clone()));
	let node_a = builder_a.build(config_a.node_entropy.into()).unwrap();
	node_a.start().unwrap();

	let build_b = || {
		let mut builder_b = Builder::from_config(config_b.node_config.clone());
		builder_b.set_log_facade_logger();
		builder_b.set_chain_source_esplora(esplora_url.clone(), Some(sync_config.clone()));
		builder_b.build_with_store(config_b.node_entropy.into(), store_b.clone()).unwrap()
	};
	let node_b = build_b();
	node_b.start().unwrap();

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let conf_addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![conf_addr_b],
		Amount::from_sat(200_000),
	)
	.await;
	node_b.sync_wallets().unwrap();
	let tip_height = bitcoind.client.get_block_count().unwrap().0 as u32;
	assert_eq!(node_b.onchain_payment().best_block_height(), tip_height);

	let unconf_addr_b = node_b.onchain_payment().new_address().unwrap();
	let unconf_txid = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![unconf_addr_b],
		Amount::from_sat(150_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let op_exact = OnchainOperationId { payment_id: PaymentId([0x41; 32]), version: 0 };
	let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
	let prepared_exact = node_b
		.onchain_payment()
		.prepare_send_to_address(op_exact, &addr_a, 60_000, Some(fee_rate.into()), Some(1))
		.unwrap();
	assert_eq!(prepared_exact.amount_sats, 60_000);
	assert_eq!(
		node_b.onchain_payment().prepared_onchain_tx(op_exact).unwrap(),
		Some(prepared_exact)
	);
	assert!(electrsd.client.transaction_get(&prepared_exact.txid).is_err());

	let prepared_again = node_b
		.onchain_payment()
		.prepare_send_to_address(op_exact, &addr_a, 60_000, Some(fee_rate.into()), Some(1))
		.unwrap();
	assert_eq!(prepared_again, prepared_exact);

	node_b.stop().unwrap();
	drop(node_b);

	let node_b = build_b();
	assert_eq!(
		node_b.onchain_payment().prepared_onchain_tx(op_exact).unwrap(),
		Some(prepared_exact)
	);
	assert_eq!(
		node_b.onchain_payment().broadcast_prepared_onchain_tx(op_exact).unwrap(),
		PreparedBroadcastOutcome::Broadcast { txid: prepared_exact.txid }
	);
	node_b.start().unwrap();

	wait_for_tx(&electrsd.client, prepared_exact.txid).await;
	let exact_tx = electrsd.client.transaction_get(&prepared_exact.txid).unwrap();
	let exact_paid: Vec<u64> = exact_tx
		.output
		.iter()
		.filter(|output| output.script_pubkey == addr_a.script_pubkey())
		.map(|output| output.value.to_sat())
		.collect();
	assert_eq!(exact_paid, vec![60_000]);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	assert!(matches!(
		node_b.onchain_payment().tx_status(&prepared_exact.txid),
		Some(OnchainTxStatus::Confirmed { confirmations: 1, .. })
	));
	assert!(exact_tx.input.iter().all(|input| input.previous_output.txid != unconf_txid));

	let unconf_addr_b_2 = node_b.onchain_payment().new_address().unwrap();
	let unconf_txid_2 = distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![unconf_addr_b_2],
		Amount::from_sat(120_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let op_all = OnchainOperationId { payment_id: PaymentId([0x42; 32]), version: 0 };
	let prepared_all = node_b
		.onchain_payment()
		.prepare_send_all_to_address(op_all, &addr_a, Some(fee_rate.into()), Some(1))
		.unwrap();
	assert_eq!(
		node_b.onchain_payment().broadcast_prepared_onchain_tx(op_all).unwrap(),
		PreparedBroadcastOutcome::Broadcast { txid: prepared_all.txid }
	);
	wait_for_tx(&electrsd.client, prepared_all.txid).await;
	let remaining = node_b.onchain_payment().list_unspent();
	assert_eq!(remaining.len(), 1);
	assert_eq!(remaining[0].outpoint.txid, unconf_txid_2);
	assert_eq!(remaining[0].value_sats, 120_000);

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	assert!(matches!(
		node_b.onchain_payment().tx_status(&prepared_all.txid),
		Some(OnchainTxStatus::Confirmed { confirmations: 1, .. })
	));

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn prepared_bump_fee_rbf_replaces_and_confirms() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);

	let addr_a = node_a.onchain_payment().new_address().unwrap();
	let addr_b = node_b.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_b],
		Amount::from_sat(300_000),
	)
	.await;
	node_b.sync_wallets().unwrap();

	let op_v0 = OnchainOperationId { payment_id: PaymentId([0x61; 32]), version: 0 };
	let v0 = node_b
		.onchain_payment()
		.prepare_send_to_address(
			op_v0,
			&addr_a,
			60_000,
			Some(FeeRate::from_sat_per_vb(2).unwrap().into()),
			Some(1),
		)
		.unwrap();
	assert_eq!(
		node_b.onchain_payment().broadcast_prepared_onchain_tx(op_v0).unwrap(),
		PreparedBroadcastOutcome::Broadcast { txid: v0.txid }
	);
	wait_for_tx(&electrsd.client, v0.txid).await;

	let op_v1 = OnchainOperationId { payment_id: PaymentId([0x61; 32]), version: 1 };
	let bump_rate = FeeRate::from_sat_per_vb(10).unwrap();
	let DirectBumpOutcome::Prepared(v1) = node_b
		.onchain_payment()
		.prepare_bump_fee_rbf(op_v1, vec![v0.txid], &addr_a, 60_000, bump_rate.into(), Some(1))
		.unwrap()
	else {
		panic!("expected prepared bump");
	};
	assert_ne!(v1.txid, v0.txid);
	assert_eq!(v1.amount_sats, 60_000);
	assert!(v1.fee_sats > v0.fee_sats);
	assert!(electrsd.client.transaction_get(&v1.txid).is_err());

	assert_eq!(
		node_b.onchain_payment().broadcast_prepared_onchain_tx(op_v1).unwrap(),
		PreparedBroadcastOutcome::Broadcast { txid: v1.txid }
	);
	wait_for_tx(&electrsd.client, v1.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_b.sync_wallets().unwrap();
	assert!(matches!(
		node_b.onchain_payment().tx_status(&v1.txid),
		Some(OnchainTxStatus::Confirmed { confirmations: 1, .. })
	));
	assert!(matches!(
		node_b.onchain_payment().tx_status(&v0.txid),
		Some(OnchainTxStatus::Conflicted { by, .. }) if by == v1.txid
	));
	assert_eq!(
		node_b.onchain_payment().broadcast_prepared_onchain_tx(op_v0).unwrap(),
		PreparedBroadcastOutcome::Skipped { txid: v0.txid }
	);

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn bump_splice_out_fee_channel_only_and_outcomes() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let (node_a, node_b) = setup_two_nodes(&chain_source, false, false);
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![
			node_a.onchain_payment().new_address().unwrap(),
			node_b.onchain_payment().new_address().unwrap(),
		],
		Amount::from_sat(1_000_000),
	)
	.await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();

	let push_msat = 5_300_000;
	let _original_txo =
		open_channel_push_amt(&node_a, &node_b, 500_000, Some(push_msat), false, &electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let chan_b = node_b.list_channels().remove(0);
	let chan_a = node_a.list_channels().remove(0);
	let high_rate = FeeRate::from_sat_per_kwu(2_000);

	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&chan_b.user_channel_id,
				node_a.node_id(),
				Vec::new(),
				high_rate.into(),
				UserSpliceId(1),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);
	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&UserChannelId(chan_b.user_channel_id.0.wrapping_add(1)),
				node_a.node_id(),
				Vec::new(),
				high_rate.into(),
				UserSpliceId(2),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);

	let payment_msat = 5_472_000 - push_msat;
	let payment_id =
		node_a.spontaneous_payment().send(payment_msat, node_b.node_id(), None).unwrap();
	expect_payment_successful_event!(node_a, payment_id, None);
	expect_payment_received_event!(node_b, payment_msat);
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		loop {
			if node_a.list_channels()[0].pending_outbound_htlcs.is_empty()
				&& node_b.list_channels()[0].pending_inbound_htlcs.is_empty()
			{
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.expect("payment HTLC should settle before splicing");

	let out_addr_b = node_b.onchain_payment().new_address().unwrap();
	let low_rate = FeeRate::from_sat_per_kwu(253);
	node_b
		.splice_out_max(
			&chan_b.user_channel_id,
			node_a.node_id(),
			&out_addr_b,
			Some(low_rate.into()),
			Some(low_rate.into()),
			UserSpliceId(3),
		)
		.unwrap();
	let _txo_b = expect_splice_negotiated_event!(node_b, node_a.node_id());

	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&chan_b.user_channel_id,
				node_a.node_id(),
				vec![UserSpliceId(999)],
				high_rate.into(),
				UserSpliceId(4),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);

	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&chan_b.user_channel_id,
				node_a.node_id(),
				vec![UserSpliceId(3)],
				low_rate.into(),
				UserSpliceId(5),
			)
			.unwrap(),
		SpliceBumpOutcome::FeeRateTooLow { min_fee_rate_sat_per_kwu: 280 }
	);

	assert!(node_b.onchain_payment().list_unspent().iter().any(|u| !u.is_locked));
	assert_eq!(
		node_b.bump_splice_out_fee(
			&chan_b.user_channel_id,
			node_a.node_id(),
			vec![UserSpliceId(3)],
			high_rate.into(),
			UserSpliceId(6),
		),
		Err(NodeError::InsufficientFunds)
	);
	assert!(node_b.onchain_payment().list_unspent().iter().all(|u| !u.is_locked));

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&chan_b.user_channel_id,
				node_a.node_id(),
				vec![UserSpliceId(3)],
				high_rate.into(),
				UserSpliceId(7),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);

	node_b
		.splice_in(
			&chan_b.user_channel_id,
			node_a.node_id(),
			50_000,
			Some(low_rate.into()),
			Some(low_rate.into()),
			UserSpliceId(8),
		)
		.unwrap();
	let _splice_in_txo = expect_splice_negotiated_event!(node_b, node_a.node_id());
	assert_eq!(
		node_b
			.bump_splice_out_fee(
				&chan_b.user_channel_id,
				node_a.node_id(),
				vec![UserSpliceId(8)],
				high_rate.into(),
				UserSpliceId(9),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());

	let out_addr_a = node_a.onchain_payment().new_address().unwrap();
	node_a
		.splice_out(
			&chan_a.user_channel_id,
			node_b.node_id(),
			&out_addr_a,
			100_000,
			Some(low_rate.into()),
			Some(low_rate.into()),
			UserSpliceId(10),
		)
		.unwrap();
	let txo_a_v0 = expect_splice_negotiated_event!(node_a, node_b.node_id());
	wait_for_tx(&electrsd.client, txo_a_v0.txid).await;

	let preimage_1 = PaymentPreimage([0x71; 32]);
	let hash_1 = PaymentHash(Sha256Hash::hash(&preimage_1.0).to_byte_array());
	let desc_1 = Bolt11InvoiceDescription::Direct(Description::new("hold-1".into()).unwrap());
	let inv_1 =
		node_b.bolt11_payment().receive_for_hash(1_000_000, &desc_1.into(), 3600, hash_1).unwrap();
	let sent_1 = node_a.bolt11_payment().send(&inv_1, None).unwrap();
	let (inbound_1, _) = expect_payment_claimable_event!(node_b, hash_1, 1_000_000);

	let SpliceBumpOutcome::Bumped(contrib_1) = node_a
		.bump_splice_out_fee(
			&chan_a.user_channel_id,
			node_b.node_id(),
			vec![UserSpliceId(10)],
			high_rate.into(),
			UserSpliceId(11),
		)
		.unwrap()
	else {
		panic!("expected Bumped");
	};
	assert_eq!(contrib_1.user_splice_id, Some(UserSpliceId(11)));

	assert_eq!(
		node_a
			.bump_splice_out_fee(
				&chan_a.user_channel_id,
				node_b.node_id(),
				vec![UserSpliceId(10), UserSpliceId(11)],
				FeeRate::from_sat_per_kwu(3_000).into(),
				UserSpliceId(12),
			)
			.unwrap(),
		SpliceBumpOutcome::NegotiationInProgress
	);

	node_b.bolt11_payment().claim_for_id(inbound_1, preimage_1).unwrap();
	expect_payment_received_event!(node_b, 1_000_000);

	let mut saw_payment_successful = false;
	let mut txo_a_v1 = None;
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		while !saw_payment_successful || txo_a_v1.is_none() {
			let event = node_a.next_event_async().await;
			node_a.event_handled().unwrap();
			match event {
				Event::PaymentSuccessful { payment_id, .. } if payment_id == sent_1 => {
					saw_payment_successful = true;
				},
				Event::SpliceNegotiated {
					counterparty_node_id,
					new_funding_txo,
					user_splice_id,
					..
				} => {
					assert_eq!(counterparty_node_id, node_b.node_id());
					assert_eq!(user_splice_id, Some(UserSpliceId(11)));
					txo_a_v1 = Some(new_funding_txo);
				},
				_ => {},
			}
		}
	})
	.await
	.expect("timed out waiting for PaymentSuccessful and SpliceNegotiated with bump_id");
	let txo_a_v1 = txo_a_v1.unwrap();
	assert_ne!(txo_a_v1.txid, txo_a_v0.txid);
	wait_for_tx(&electrsd.client, txo_a_v1.txid).await;

	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	node_a.sync_wallets().unwrap();
	node_b.sync_wallets().unwrap();
	expect_channel_ready_event!(node_a, node_b.node_id());
	expect_channel_ready_event!(node_b, node_a.node_id());
	assert_eq!(node_a.list_channels()[0].funding_txo, Some(txo_a_v1));
	assert_eq!(
		node_a
			.bump_splice_out_fee(
				&chan_a.user_channel_id,
				node_b.node_id(),
				vec![UserSpliceId(10), UserSpliceId(11)],
				FeeRate::from_sat_per_kwu(3_000).into(),
				UserSpliceId(13),
			)
			.unwrap(),
		SpliceBumpOutcome::NotBumpable
	);

	node_a
		.splice_out(
			&chan_a.user_channel_id,
			node_b.node_id(),
			&out_addr_a,
			50_000,
			Some(low_rate.into()),
			Some(low_rate.into()),
			UserSpliceId(20),
		)
		.unwrap();
	let _txo_a_2 = expect_splice_negotiated_event!(node_a, node_b.node_id());

	let preimage_2 = PaymentPreimage([0x72; 32]);
	let hash_2 = PaymentHash(Sha256Hash::hash(&preimage_2.0).to_byte_array());
	let desc_2 = Bolt11InvoiceDescription::Direct(Description::new("hold-2".into()).unwrap());
	let inv_2 =
		node_b.bolt11_payment().receive_for_hash(1_000_000, &desc_2.into(), 3600, hash_2).unwrap();
	let _sent_2 = node_a.bolt11_payment().send(&inv_2, None).unwrap();
	let _ = expect_payment_claimable_event!(node_b, hash_2, 1_000_000);

	assert!(matches!(
		node_a
			.bump_splice_out_fee(
				&chan_a.user_channel_id,
				node_b.node_id(),
				vec![UserSpliceId(20)],
				high_rate.into(),
				UserSpliceId(21),
			)
			.unwrap(),
		SpliceBumpOutcome::Bumped(contrib) if contrib.user_splice_id == Some(UserSpliceId(21))
	));

	node_a.force_close_channel(&chan_a.user_channel_id, node_b.node_id(), None).unwrap();
	tokio::time::timeout(Duration::from_secs(common::INTEROP_TIMEOUT_SECS), async {
		loop {
			let event = node_a.next_event_async().await;
			node_a.event_handled().unwrap();
			if let Event::SpliceNegotiationFailed {
				counterparty_node_id,
				reason,
				user_splice_id,
				..
			} = event
			{
				assert_eq!(counterparty_node_id, node_b.node_id());
				assert_eq!(reason, Some(SpliceFailureReason::ChannelClosing));
				assert_eq!(user_splice_id, Some(UserSpliceId(21)));
				return;
			}
		}
	})
	.await
	.expect("timed out waiting for SpliceNegotiationFailed with bump_id");

	node_a.stop().unwrap();
	node_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn utxo_pool_funding_coins_details_and_split_utxos_end_to_end() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let node_a = setup_node(&chain_source, random_config());

	let addr_1 = node_a.onchain_payment().new_address().unwrap();
	let addr_2 = node_a.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_1],
		Amount::from_sat(5_000_000),
	)
	.await;
	distribute_funds_unconfirmed(
		&bitcoind.client,
		&electrsd.client,
		vec![addr_2],
		Amount::from_sat(100_000),
	)
	.await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();

	let details_before = node_a.funding_coins_details(Some(500_000)).unwrap();
	assert_eq!(details_before.confirmed_unlocked_count, 2);
	assert_eq!(details_before.confirmed_unlocked_sats, 5_100_000);
	assert_eq!(details_before.confirmed_unlocked_largest_sats, 5_000_000);
	assert_eq!(details_before.confirmed_unlocked_count_at_least_min, Some(1));
	assert_eq!(details_before.splittable_oversized_count, Some(1));
	assert_eq!(details_before.pending_self_split_txid, None);
	assert_eq!(details_before.rolling_24h_split_fees_sats, 0);

	let dry_policy = ldk_node::SplitUtxosPolicy {
		min_utxo_count: 4,
		target_utxo_count: 6,
		target_utxo_sats: 500_000,
		max_outputs: 6,
		max_fee_rate_sat_per_vb: 50,
		max_total_fee_sats: 50_000,
		max_daily_fee_sats: 250_000,
		allow_split_last_confirmed_coin: false,
		dry_run: true,
	};
	match node_a.onchain_payment().split_utxos(dry_policy).unwrap() {
		ldk_node::SplitUtxosOutcome::DryRunWouldBroadcast {
			inputs_to_consume,
			eligible_outputs_to_create,
			used_last_coin_opt_in,
			..
		} => {
			assert_eq!(inputs_to_consume, 1);
			assert!(eligible_outputs_to_create >= 6);
			assert!(!used_last_coin_opt_in);
		},
		other => panic!("expected DryRunWouldBroadcast, got {:?}", other),
	}
	assert_eq!(node_a.funding_coins_details(None).unwrap().pending_self_split_txid, None);

	let live_policy = ldk_node::SplitUtxosPolicy { dry_run: false, ..dry_policy };
	let (split_txid, fee_sats) = match node_a.onchain_payment().split_utxos(live_policy).unwrap() {
		ldk_node::SplitUtxosOutcome::Broadcast {
			txid,
			inputs_consumed,
			eligible_outputs_created,
			fee_sats,
			used_last_coin_opt_in,
			..
		} => {
			assert_eq!(inputs_consumed, 1);
			assert!(eligible_outputs_created >= 6);
			assert!(!used_last_coin_opt_in);
			(txid, fee_sats)
		},
		other => panic!("expected Broadcast, got {:?}", other),
	};

	let details_pending = node_a.funding_coins_details(Some(500_000)).unwrap();
	assert_eq!(details_pending.pending_self_split_txid, Some(split_txid));
	assert_eq!(details_pending.pending_self_split_age_blocks, Some(0));
	assert_eq!(details_pending.rolling_24h_split_fees_sats, fee_sats);

	assert!(matches!(
		node_a.onchain_payment().split_utxos(live_policy).unwrap(),
		ldk_node::SplitUtxosOutcome::Skipped {
			reason: ldk_node::SplitSkipReason::PendingSplitInFlight,
			..
		}
	));

	let split_payment_id = PaymentId(split_txid.to_byte_array());
	assert_eq!(
		node_a.onchain_payment().bump_fee_rbf(split_payment_id, None),
		Err(NodeError::InvalidPaymentId)
	);

	let payment = node_a.payment(&split_payment_id).unwrap().expect("split payment recorded");
	assert!(matches!(
		payment.kind,
		PaymentKind::Onchain { txid, tx_type: None, .. } if txid == split_txid
	));

	wait_for_tx(&electrsd.client, split_txid).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 1).await;
	node_a.sync_wallets().unwrap();

	let details_after = node_a.funding_coins_details(Some(500_000)).unwrap();
	assert_eq!(details_after.pending_self_split_txid, None);
	assert_eq!(details_after.pending_self_split_age_blocks, None);
	assert!(details_after.confirmed_unlocked_count >= 7);
	assert!(details_after.confirmed_unlocked_count_at_least_min.unwrap() >= 6);
	assert_eq!(details_after.rolling_24h_split_fees_sats, fee_sats);

	assert!(matches!(
		node_a.onchain_payment().split_utxos(live_policy).unwrap(),
		ldk_node::SplitUtxosOutcome::Skipped {
			reason: ldk_node::SplitSkipReason::SufficientUtxos,
			..
		}
	));

	node_a.stop().unwrap();
}
