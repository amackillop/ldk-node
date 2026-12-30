// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::Network;
use lightning::io::{self, ErrorKind};
use lightning::util::persist::KVStore;
use prost::Message;
use vss_client::headers::FixedHeaders;
use vss_client::types::{
	AcquireLeaseRequest, AcquireLeaseResponse, DeleteObjectRequest, DeleteObjectResponse,
	ErrorCode, ErrorResponse, GetLeaseResponse, GetObjectRequest, GetObjectResponse, KeyValue,
	LeaseState, ListKeyVersionsRequest, ListKeyVersionsResponse, PutObjectRequest,
	PutObjectResponse, ReleaseLeaseRequest, ReleaseLeaseResponse, RenewLeaseResponse,
};

use crate::entropy::NodeEntropy;
use crate::io::vss_store::local_server_tests::{read_request, write_response_on};
use crate::io::vss_store::{
	LeasePolicy, PersistentDeviceId, VssLeaseLost, VssOptions, VssReleaseError, VssStartMode,
	VssStore, VssStoreBuildError,
};
use crate::logger::Logger;

/// The answers of a server whose store is empty and whose lease is free.
pub(super) fn free_lease_response(path: &str) -> Option<Vec<u8>> {
	match path {
		"/getLease" => Some(GetLeaseResponse::default().encode_to_vec()),
		"/acquireLease" => {
			Some(AcquireLeaseResponse { lease_epoch: 1, initialized: false }.encode_to_vec())
		},
		"/renewLease" => Some(RenewLeaseResponse {}.encode_to_vec()),
		"/releaseLease" => Some(ReleaseLeaseResponse {}.encode_to_vec()),
		_ => None,
	}
}

#[derive(Clone, Copy)]
pub(super) enum Fault {
	Refuse(ErrorCode),
	/// What a server without the route answers.
	UnknownRoute,
	/// Applies the request, then answers with more than a small client accepts.
	Oversized,
}

#[derive(Default)]
pub(super) struct Script {
	observed: GetLeaseResponse,
	faults: HashMap<&'static str, Fault>,
	/// How many more requests to a route fail with a server error.
	transient: HashMap<&'static str, usize>,
	delays: HashMap<&'static str, Duration>,
	pub(super) objects: HashMap<String, KeyValue>,
	requests: Vec<(String, Vec<u8>)>,
}

impl Script {
	pub(super) fn clear_faults(&mut self) {
		self.faults.clear();
	}
}

pub(super) struct MockVss {
	url: String,
	pub(super) script: Mutex<Script>,
}

impl MockVss {
	pub(super) fn start() -> Arc<Self> {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let server = Arc::new(Self { url, script: Mutex::default() });
		let serving = Arc::clone(&server);
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let serving = Arc::clone(&serving);
				std::thread::spawn(move || serving.serve(stream.unwrap()));
			}
		});
		server
	}

	fn serve(&self, mut stream: TcpStream) {
		while stream.peek(&mut [0]).is_ok_and(|bytes| bytes > 0) {
			let (path, body) = read_request(&mut stream);
			let delay = {
				let mut script = self.script.lock().unwrap();
				script.requests.push((path.clone(), body.clone()));
				script.delays.get(path.as_str()).copied()
			};
			if let Some(delay) = delay {
				std::thread::sleep(delay);
			}
			let (status, body) = self.answer(&path, &body);
			write_response_on(&mut stream, status, body, "keep-alive");
		}
	}

	fn answer(&self, path: &str, body: &[u8]) -> (&'static str, Vec<u8>) {
		let refusal = |error_code: ErrorCode| {
			let status = match error_code {
				ErrorCode::NoSuchKeyException => "404 Not Found",
				ErrorCode::AuthException => "401 Unauthorized",
				ErrorCode::InternalServerException => "500 Internal Server Error",
				_ => "409 Conflict",
			};
			let response =
				ErrorResponse { error_code: error_code.into(), message: "refused".to_string() };
			(status, response.encode_to_vec())
		};
		let mut script = self.script.lock().unwrap();
		let oversized = matches!(script.faults.get(path), Some(Fault::Oversized));
		match script.faults.get(path) {
			Some(Fault::Refuse(error_code)) => return refusal(*error_code),
			Some(Fault::UnknownRoute) => {
				return ("400 Bad Request", b"Invalid request path.".to_vec())
			},
			Some(Fault::Oversized) | None => {},
		}
		if let Some(left) = script.transient.get_mut(path).filter(|left| **left > 0) {
			*left -= 1;
			return refusal(ErrorCode::InternalServerException);
		}
		let body = match path {
			"/getLease" => script.observed.encode_to_vec(),
			"/acquireLease" => {
				let request = AcquireLeaseRequest::decode(body).unwrap();
				AcquireLeaseResponse {
					lease_epoch: request.expected_epoch + 1,
					initialized: script.observed.initialized,
				}
				.encode_to_vec()
			},
			"/getObject" => {
				let request = GetObjectRequest::decode(body).unwrap();
				match script.objects.get(&request.key) {
					Some(value) => GetObjectResponse { value: Some(value.clone()) }.encode_to_vec(),
					None => return refusal(ErrorCode::NoSuchKeyException),
				}
			},
			"/listKeyVersions" => {
				let request = ListKeyVersionsRequest::decode(body).unwrap();
				let prefix = request.key_prefix.unwrap_or_default();
				let after = request.page_token;
				// Descending, so that a longer key is listed before the key it extends.
				let mut matching: Vec<_> = script
					.objects
					.values()
					.filter(|kv| kv.key.starts_with(&prefix))
					.filter(|kv| after.as_ref().map_or(true, |after| kv.key < *after))
					.cloned()
					.collect();
				matching.sort_by(|a, b| b.key.cmp(&a.key));
				let size = request.page_size.map_or(matching.len(), |size| size as usize);
				let next_page_token =
					(matching.len() > size).then(|| matching[size - 1].key.clone());
				matching.truncate(size);
				ListKeyVersionsResponse {
					key_versions: matching,
					next_page_token,
					..Default::default()
				}
				.encode_to_vec()
			},
			"/putObjects" => {
				let request = PutObjectRequest::decode(body).unwrap();
				for removed in &request.delete_items {
					script.objects.remove(&removed.key);
				}
				let written = request.transaction_items.into_iter();
				script.objects.extend(
					written.map(|kv| (kv.key.clone(), KeyValue { version: kv.version + 1, ..kv })),
				);
				PutObjectResponse::default().encode_to_vec()
			},
			"/deleteObject" => {
				let request = DeleteObjectRequest::decode(body).unwrap();
				script.objects.remove(&request.key_value.unwrap().key);
				DeleteObjectResponse::default().encode_to_vec()
			},
			_ => free_lease_response(path).expect("unexpected VSS endpoint"),
		};
		let body = if oversized { vec![0; 4096] } else { body };
		("200 OK", body)
	}

	pub(super) fn observed(&self, state: LeaseState, lease_epoch: i64, initialized: bool) {
		self.script.lock().unwrap().observed = GetLeaseResponse {
			state: state.into(),
			lease_epoch,
			last_heartbeat_secs: Some(1_000),
			initialized,
		};
	}

	pub(super) fn fault(&self, path: &'static str, fault: Fault) {
		self.script.lock().unwrap().faults.insert(path, fault);
	}

	fn fail_once(&self, path: &'static str) {
		self.script.lock().unwrap().transient.insert(path, 1);
	}

	pub(super) fn delay(&self, path: &'static str, delay: Duration) {
		self.script.lock().unwrap().delays.insert(path, delay);
	}

	fn paths(&self) -> Vec<String> {
		self.script.lock().unwrap().requests.iter().map(|(path, _)| path.clone()).collect()
	}

	pub(super) fn count(&self, path: &str) -> usize {
		self.paths().iter().filter(|p| *p == path).count()
	}

	pub(super) fn requests<M: Message + Default>(&self, path: &str) -> Vec<M> {
		let script = self.script.lock().unwrap();
		let matching = script.requests.iter().filter(|(p, _)| p == path);
		matching.map(|(_, body)| M::decode(&body[..]).unwrap()).collect()
	}

	pub(super) async fn wait_for(&self, path: &str, count: usize) {
		let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
		while self.count(path) < count {
			assert!(tokio::time::Instant::now() < deadline, "no {count} requests to {path}");
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	}
}

pub(super) fn open(server: &MockVss, options: VssOptions) -> Result<VssStore, VssStoreBuildError> {
	VssStore::new(
		server.url.clone(),
		"store".to_string(),
		[42; 32],
		Arc::new(FixedHeaders::new(HashMap::new())),
		Arc::new(Logger::new_log_facade()),
		options,
	)
}

pub(super) fn start_mode(start_mode: VssStartMode) -> VssOptions {
	let mut options = VssOptions::default();
	options.lease.start_mode = start_mode;
	options
}

pub(super) fn refused(server: &MockVss, options: VssOptions) -> VssStoreBuildError {
	open(server, options).map(|_| ()).expect_err("the store should be refused")
}

fn timed(
	renew_interval: Duration, drain_timeout: Duration,
) -> (VssOptions, Receiver<VssLeaseLost>) {
	let (sender, receiver) = std::sync::mpsc::channel();
	let mut options = VssOptions::default();
	options.lease.renew_interval = renew_interval;
	options.lease.drain_timeout = drain_timeout;
	options.lease.on_lease_lost = Some(Arc::new(move |lost| sender.send(lost).unwrap()));
	(options, receiver)
}

/// Options under which only the test's own requests can find the lease lost.
pub(super) fn no_renewal() -> (VssOptions, Receiver<VssLeaseLost>) {
	timed(Duration::from_secs(3600), Duration::from_secs(5))
}

pub(super) async fn write(store: &VssStore, key: &str) -> io::Result<()> {
	KVStore::write(store, "namespace", "", key, vec![1]).await
}

pub(super) async fn remove(store: &VssStore, key: &str, lazy: bool) -> io::Result<()> {
	KVStore::remove(store, "namespace", "", key, lazy).await
}

fn assert_lease_lost(result: io::Result<()>, lease_epoch: u64) {
	let error = result.expect_err("the lease is lost");
	assert_eq!(error.kind(), ErrorKind::BrokenPipe, "{error}");
	let lost = error.get_ref().and_then(|e| e.downcast_ref::<VssLeaseLost>());
	assert_eq!(lost, Some(&VssLeaseLost { lease_epoch }), "{error}");
}

#[tokio::test]
async fn an_empty_store_is_leased_then_given_the_v1_schema() {
	let server = MockVss::start();
	let _store = open(&server, start_mode(VssStartMode::InitializeEmpty)).unwrap();

	assert_eq!(
		server.paths(),
		["/getLease", "/acquireLease", "/getObject", "/listKeyVersions", "/putObjects"]
	);
	let acquire = &server.requests::<AcquireLeaseRequest>("/acquireLease")[0];
	assert_eq!(acquire.owner_id.len(), 32);
	assert_eq!(acquire.expected_state, i32::from(LeaseState::Empty));
	assert_eq!(acquire.expected_epoch, 0);
	assert!(acquire.allow_create);
	assert!(acquire.force_takeover);
	assert_eq!(acquire.device_id, None);
	let put = &server.requests::<PutObjectRequest>("/putObjects")[0];
	assert_eq!(put.lease_epoch, Some(1));
	assert_eq!(put.transaction_items[0].key_seq, Some(1));
}

#[tokio::test]
async fn every_write_and_removal_carries_the_epoch_and_a_new_key_seq() {
	let server = MockVss::start();
	server.observed(LeaseState::Held, 4, false);
	let store = open(&server, VssOptions::default()).unwrap();
	assert!(!server.requests::<AcquireLeaseRequest>("/acquireLease")[0].allow_create);

	write(&store, "key").await.unwrap();
	write(&store, "key").await.unwrap();
	remove(&store, "key", false).await.unwrap();

	let puts = server.requests::<PutObjectRequest>("/putObjects");
	let stamps: Vec<_> =
		puts[1..].iter().map(|p| (p.lease_epoch, p.transaction_items[0].key_seq)).collect();
	assert_eq!(stamps, [(Some(5), Some(2)), (Some(5), Some(3))]);
	let delete = &server.requests::<DeleteObjectRequest>("/deleteObject")[0];
	assert_eq!(delete.lease_epoch, Some(5));
	assert_eq!(delete.key_value.as_ref().unwrap().key_seq, Some(4));
}

#[tokio::test]
async fn a_device_id_is_sent_and_does_not_force_a_takeover() {
	let server = MockVss::start();
	server.observed(LeaseState::Released, 2, false);
	let mut options = VssOptions::default();
	options.lease.policy = LeasePolicy::DeviceId(PersistentDeviceId([7; 32]));
	let _store = open(&server, options).unwrap();

	let acquire = &server.requests::<AcquireLeaseRequest>("/acquireLease")[0];
	assert!(!acquire.force_takeover);
	assert_eq!(acquire.device_id, Some(vec![7; 32]));
}

#[tokio::test]
async fn a_forced_takeover_never_reads_the_lease() {
	let server = MockVss::start();
	server.observed(LeaseState::Held, 9, false);
	let mut options = start_mode(VssStartMode::ForceTakeover { expected_epoch: 7 });
	options.lease.policy = LeasePolicy::Strict;
	let _store = open(&server, options).unwrap();

	assert_eq!(server.count("/getLease"), 0);
	let acquire = &server.requests::<AcquireLeaseRequest>("/acquireLease")[0];
	assert_eq!(acquire.expected_state, i32::from(LeaseState::Held));
	assert_eq!(acquire.expected_epoch, 7);
	assert!(acquire.force_takeover);
}

#[tokio::test]
async fn strict_refuses_a_held_lease_without_acquiring() {
	let server = MockVss::start();
	server.observed(LeaseState::Held, 3, true);
	let mut options = VssOptions::default();
	options.lease.policy = LeasePolicy::Strict;

	assert_eq!(
		refused(&server, options),
		VssStoreBuildError::KVStoreAlreadyInUse {
			lease_epoch: Some(3),
			last_heartbeat_secs: Some(1_000)
		}
	);
	assert_eq!(server.paths(), ["/getLease"]);
}

#[tokio::test]
async fn each_refused_negotiation_has_its_own_error() {
	let unsupported =
		VssStoreBuildError::UnsupportedServer { message: "Invalid request path.".to_string() };
	let cases = [
		("/getLease", Fault::UnknownRoute, unsupported.clone()),
		("/acquireLease", Fault::UnknownRoute, unsupported),
		(
			"/acquireLease",
			Fault::Refuse(ErrorCode::LeaseHeldException),
			VssStoreBuildError::KVStoreAlreadyInUse {
				lease_epoch: None,
				last_heartbeat_secs: None,
			},
		),
		(
			"/getLease",
			Fault::Refuse(ErrorCode::AuthException),
			VssStoreBuildError::AuthFailed { message: "refused".to_string() },
		),
		(
			"/getLease",
			Fault::Refuse(ErrorCode::ConflictException),
			VssStoreBuildError::TransportFailed {
				operation: "GetLease",
				message: "Potential version conflict in write operation: refused".to_string(),
			},
		),
	];
	for (path, fault, expected) in cases {
		let server = MockVss::start();
		server.fault(path, fault);
		assert_eq!(refused(&server, VssOptions::default()), expected);
	}

	let server = MockVss::start();
	server.fault("/acquireLease", Fault::Refuse(ErrorCode::NoSuchKeyException));
	assert_eq!(
		refused(&server, VssOptions::default()),
		VssStoreBuildError::RemoteStoreNotFound {
			endpoint: server.url.clone(),
			store_id: "store".to_string()
		}
	);
}

#[tokio::test]
async fn data_without_a_schema_version_is_refused_and_the_lease_released() {
	let server = MockVss::start();
	server.observed(LeaseState::UnleasedNonEmpty, 0, true);
	let legacy = KeyValue { key: "bdk_wallet#x".to_string(), ..Default::default() };
	server.script.lock().unwrap().objects.insert(legacy.key.clone(), legacy);

	assert_eq!(
		refused(&server, VssOptions::default()),
		VssStoreBuildError::UnsupportedSchemaVersion {
			found: "data without a schema version".to_string()
		}
	);
	assert_eq!(server.count("/putObjects"), 0);
	assert_eq!(server.requests::<ReleaseLeaseRequest>("/releaseLease")[0].lease_epoch, 1);
}

#[tokio::test]
async fn a_damaged_schema_version_is_refused_and_the_lease_released() {
	let server = MockVss::start();
	drop(open(&server, start_mode(VssStartMode::InitializeEmpty)).unwrap());
	for value in server.script.lock().unwrap().objects.values_mut() {
		value.value = vec![0xff; 8];
	}

	let error = refused(&server, VssOptions::default());
	assert!(matches!(error, VssStoreBuildError::UnsupportedSchemaVersion { .. }), "{error}");
	assert_eq!(server.count("/releaseLease"), 1);
}

#[tokio::test]
async fn an_initialized_store_that_is_empty_is_refused_and_the_lease_released() {
	let server = MockVss::start();
	server.observed(LeaseState::Released, 2, true);

	assert_eq!(
		refused(&server, VssOptions::default()),
		VssStoreBuildError::MissingInitializedState
	);
	assert_eq!(server.count("/putObjects"), 0);
	assert_eq!(server.requests::<ReleaseLeaseRequest>("/releaseLease")[0].lease_epoch, 3);
}

#[tokio::test]
async fn a_renewal_alone_reports_the_lost_lease_of_an_idle_store() {
	let server = MockVss::start();
	let (options, lost) = timed(Duration::from_millis(10), Duration::from_secs(5));
	let store = open(&server, options).unwrap();
	assert_eq!(store.lease_lost(), None);

	server.fault("/renewLease", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));
	let expected = VssLeaseLost { lease_epoch: 1 };
	assert_eq!(lost.recv_timeout(Duration::from_secs(5)), Ok(expected));
	assert_eq!(store.lease_lost(), Some(expected));

	let sent = server.count("/putObjects");
	assert_lease_lost(write(&store, "key").await, 1);
	assert_lease_lost(remove(&store, "key", false).await, 1);
	assert_lease_lost(remove(&store, "key", true).await, 1);
	assert_eq!(server.count("/putObjects"), sent);
	assert_eq!(server.count("/deleteObject"), 0);
	assert_eq!(store.release_if_quiescent(true).await, Err(VssReleaseError::LeaseLost(expected)));
	assert_eq!(server.count("/releaseLease"), 0);
	assert_eq!(lost.try_recv(), Err(TryRecvError::Empty));
}

#[tokio::test]
async fn a_failed_renewal_keeps_the_lease_and_is_tried_once_per_interval() {
	let server = MockVss::start();
	let (options, lost) = timed(Duration::from_millis(200), Duration::from_secs(5));
	let store = open(&server, options).unwrap();
	server.fault("/renewLease", Fault::Refuse(ErrorCode::InternalServerException));

	server.wait_for("/renewLease", 1).await;
	tokio::time::sleep(Duration::from_millis(100)).await;
	assert_eq!(server.count("/renewLease"), 1);
	server.wait_for("/renewLease", 2).await;
	assert_eq!(store.lease_lost(), None);
	assert_eq!(lost.try_recv(), Err(TryRecvError::Empty));
	write(&store, "key").await.unwrap();
}

#[tokio::test]
async fn a_fenced_write_reply_loses_the_lease() {
	let server = MockVss::start();
	let (options, lost) = no_renewal();
	let store = open(&server, options).unwrap();
	server.fault("/putObjects", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));

	assert_lease_lost(write(&store, "key").await, 1);
	assert_eq!(lost.try_recv(), Ok(VssLeaseLost { lease_epoch: 1 }));
	assert_lease_lost(write(&store, "other").await, 1);
	assert_eq!(server.count("/putObjects"), 2);
}

#[tokio::test]
async fn a_fenced_lazy_removal_reply_loses_the_lease() {
	let server = MockVss::start();
	let (options, lost) = no_renewal();
	let store = open(&server, options).unwrap();
	server.fault("/deleteObject", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));

	remove(&store, "key", true).await.unwrap();
	let expected = VssLeaseLost { lease_epoch: 1 };
	assert_eq!(lost.recv_timeout(Duration::from_secs(5)), Ok(expected));
	assert_eq!(store.lease_lost(), Some(expected));
}

#[tokio::test]
async fn an_unquiescent_node_keeps_its_lease() {
	let server = MockVss::start();
	let store = open(&server, no_renewal().0).unwrap();

	assert_eq!(store.release_if_quiescent(false).await, Err(VssReleaseError::NotQuiescent));
	assert_eq!(server.count("/releaseLease"), 0);
	write(&store, "key").await.unwrap();
}

#[tokio::test]
async fn a_release_ends_renewal_and_refuses_later_writes() {
	let server = MockVss::start();
	let (options, _lost) = timed(Duration::from_millis(10), Duration::from_secs(5));
	let store = open(&server, options).unwrap();
	server.wait_for("/renewLease", 1).await;
	// Never polled, so dropping it has to give its place back.
	drop(KVStore::write(&store, "namespace", "", "key", vec![1]));

	assert_eq!(store.clone().release_if_quiescent(true).await, Ok(()));

	let acquire = &server.requests::<AcquireLeaseRequest>("/acquireLease")[0];
	let release = &server.requests::<ReleaseLeaseRequest>("/releaseLease")[0];
	assert_eq!(release.owner_id, acquire.owner_id);
	assert_eq!(release.lease_epoch, 1);
	tokio::time::sleep(Duration::from_millis(50)).await;
	let sent = server.paths();
	tokio::time::sleep(Duration::from_millis(50)).await;
	for result in [
		write(&store, "key").await,
		remove(&store, "key", false).await,
		remove(&store, "key", true).await,
	] {
		assert_eq!(result.unwrap_err().kind(), ErrorKind::BrokenPipe);
	}
	assert_eq!(server.paths(), sent);
}

#[tokio::test]
async fn a_release_waits_for_a_write_whose_caller_gave_up() {
	let server = MockVss::start();
	let store = open(&server, no_renewal().0).unwrap();
	server.delay("/putObjects", Duration::from_millis(300));
	let writer = store.clone();
	let caller = tokio::spawn(async move { write(&writer, "key").await });
	server.wait_for("/putObjects", 2).await;
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());

	let started = tokio::time::Instant::now();
	assert_eq!(store.release_if_quiescent(true).await, Ok(()));
	assert!(started.elapsed() >= Duration::from_millis(200), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_drain_that_times_out_keeps_the_lease() {
	let server = MockVss::start();
	let (options, _lost) = timed(Duration::from_secs(3600), Duration::from_millis(50));
	let store = open(&server, options).unwrap();
	server.delay("/putObjects", Duration::from_secs(2));
	let writer = store.clone();
	tokio::spawn(async move { write(&writer, "key").await });
	server.wait_for("/putObjects", 2).await;

	assert_eq!(
		store.release_if_quiescent(true).await,
		Err(VssReleaseError::DrainTimedOut { lease_epoch: 1, in_flight: 1 })
	);
	assert_eq!(server.count("/releaseLease"), 0);
}

#[tokio::test]
async fn a_release_sends_the_running_lazy_removal_and_drops_the_queued_ones() {
	let server = MockVss::start();
	let store = open(&server, no_renewal().0).unwrap();
	server.delay("/deleteObject", Duration::from_millis(300));
	for key in ["a", "b", "c"] {
		remove(&store, key, true).await.unwrap();
	}
	server.wait_for("/deleteObject", 1).await;

	assert_eq!(store.release_if_quiescent(true).await, Ok(()));
	tokio::time::sleep(Duration::from_millis(100)).await;
	assert_eq!(server.count("/deleteObject"), 1);
	assert_eq!(server.paths().last().map(String::as_str), Some("/releaseLease"));
}

#[tokio::test]
async fn a_held_lease_is_named_only_to_a_start_that_would_not_take_it_over() {
	let held = |options: VssOptions| {
		let server = MockVss::start();
		server.observed(LeaseState::Held, 3, true);
		server.fault("/acquireLease", Fault::Refuse(ErrorCode::LeaseHeldException));
		refused(&server, options)
	};
	let mut device = VssOptions::default();
	device.lease.policy = LeasePolicy::DeviceId(PersistentDeviceId([7; 32]));

	assert_eq!(
		held(device),
		VssStoreBuildError::KVStoreAlreadyInUse {
			lease_epoch: Some(3),
			last_heartbeat_secs: Some(1_000)
		}
	);
	for options in
		[VssOptions::default(), start_mode(VssStartMode::ForceTakeover { expected_epoch: 3 })]
	{
		assert_eq!(
			held(options),
			VssStoreBuildError::KVStoreAlreadyInUse {
				lease_epoch: None,
				last_heartbeat_secs: None
			}
		);
	}
}

#[tokio::test]
async fn a_negative_observed_epoch_is_refused() {
	let server = MockVss::start();
	server.observed(LeaseState::Held, -1, true);

	assert_eq!(
		refused(&server, VssOptions::default()),
		VssStoreBuildError::TransportFailed {
			operation: "GetLease",
			message: "Invalid lease epoch -1".to_string()
		}
	);
	assert_eq!(server.paths(), ["/getLease"]);
}

#[tokio::test]
async fn a_setup_that_was_superseded_does_not_release() {
	let server = MockVss::start();
	server.fault("/putObjects", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));

	assert_eq!(
		refused(&server, start_mode(VssStartMode::InitializeEmpty)),
		VssStoreBuildError::KVStoreAlreadyInUse { lease_epoch: None, last_heartbeat_secs: None }
	);
	assert_eq!(server.count("/releaseLease"), 0);
}

#[tokio::test]
async fn a_release_during_an_outage_is_tried_three_times() {
	let server = MockVss::start();
	let store = open(&server, no_renewal().0).unwrap();
	server.fault("/releaseLease", Fault::Refuse(ErrorCode::InternalServerException));

	let result = store.release_if_quiescent(true).await;
	assert!(
		matches!(result, Err(VssReleaseError::ReleaseFailed { lease_epoch: 1, .. })),
		"{result:?}"
	);
	assert_eq!(server.count("/releaseLease"), 3);
}

#[tokio::test]
async fn a_release_refused_for_its_epoch_records_the_loss_without_panicking() {
	let server = MockVss::start();
	let (options, lost) = no_renewal();
	let store = open(&server, options).unwrap();
	server.fault("/releaseLease", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));
	let expected = VssLeaseLost { lease_epoch: 1 };

	assert_eq!(store.release_if_quiescent(true).await, Err(VssReleaseError::LeaseLost(expected)));
	assert_eq!(store.lease_lost(), Some(expected));
	assert_eq!(lost.try_recv(), Err(TryRecvError::Empty));
}

#[tokio::test]
async fn a_release_of_a_lost_lease_does_not_wait_for_running_writes() {
	let server = MockVss::start();
	let (options, lost) = timed(Duration::from_millis(10), Duration::from_secs(30));
	let store = open(&server, options).unwrap();
	server.delay("/putObjects", Duration::from_secs(3));
	let writer = store.clone();
	tokio::spawn(async move { write(&writer, "key").await });
	server.wait_for("/putObjects", 2).await;
	server.fault("/renewLease", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));
	let expected = VssLeaseLost { lease_epoch: 1 };
	assert_eq!(lost.recv_timeout(Duration::from_secs(5)), Ok(expected));

	let started = tokio::time::Instant::now();
	assert_eq!(store.release_if_quiescent(true).await, Err(VssReleaseError::LeaseLost(expected)));
	assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_retried_acquire_keeps_its_owner_id_and_observation() {
	let server = MockVss::start();
	server.fail_once("/acquireLease");
	let _store = open(&server, start_mode(VssStartMode::InitializeEmpty)).unwrap();

	assert_eq!(server.count("/getLease"), 1);
	let acquires = server.requests::<AcquireLeaseRequest>("/acquireLease");
	assert_eq!(acquires.len(), 2);
	assert_eq!(acquires[0], acquires[1]);
}

#[tokio::test]
async fn a_fenced_removal_reply_loses_the_lease() {
	let server = MockVss::start();
	let (options, lost) = no_renewal();
	let store = open(&server, options).unwrap();
	server.fault("/deleteObject", Fault::Refuse(ErrorCode::LeaseEpochMismatchException));

	assert_lease_lost(remove(&store, "key", false).await, 1);
	assert_eq!(lost.try_recv(), Ok(VssLeaseLost { lease_epoch: 1 }));
}

#[tokio::test]
async fn the_builder_bounds_response_bodies() {
	let server = MockVss::start();
	let entropy = NodeEntropy::from_seed_bytes([42; 64]);
	let mut builder =
		VssStore::builder(entropy, server.url.clone(), "store".to_string(), Network::Regtest);
	builder.set_start_mode(VssStartMode::InitializeEmpty).set_max_response_body_size(1024);
	let store = builder.build_with_fixed_headers(HashMap::new()).unwrap();
	KVStore::write(&store, "namespace", "", "key", vec![1; 4096]).await.unwrap();

	let error = KVStore::read(&store, "namespace", "", "key").await.unwrap_err();
	assert_eq!(error.kind(), ErrorKind::Other);
	assert!(error.to_string().contains("exceeded 1024 bytes"), "{error}");
}
