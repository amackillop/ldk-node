// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Objects related to [`VssStore`] live here.

use std::boxed::Box;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
#[cfg(test)]
use std::panic::RefUnwindSafe;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use bitcoin::key::Secp256k1;
use bitcoin::Network;
use lightning::impl_writeable_tlv_based_enum;
use lightning::io::{self, Error, ErrorKind};
use lightning::sign::{EntropySource as LdkEntropySource, RandomBytes};
use lightning::util::persist::{
	KVStore, MigratableKVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
};
use lightning::util::ser::{Readable, Writeable};
use prost::Message;
use vss_client::client::VssClient;
use vss_client::error::VssError;
use vss_client::headers::sigs_auth::SigsAuthProvider;
use vss_client::headers::{FixedHeaders, LnurlAuthToJwtProvider, VssHeaderProvider};
use vss_client::types::{
	DeleteObjectRequest, GetObjectRequest, KeyValue, ListKeyVersionsRequest, PutObjectRequest,
	Storable,
};
use vss_client::util::key_obfuscator::KeyObfuscator;
use vss_client::util::retry::{
	ExponentialBackoffRetryPolicy, FilteredRetryPolicy, JitteredRetryPolicy,
	MaxAttemptsRetryPolicy, MaxTotalDelayRetryPolicy, RetryPolicy,
};
use vss_client::util::storable_builder::{EntropySource, StorableBuilder};

use crate::builder::optionally_install_rustls_cryptoprovider;
use crate::entropy::NodeEntropy;
use crate::io::freshness::FreshnessOptions;
pub use crate::io::freshness::{
	FreshnessCell, FreshnessCellError, FreshnessCellState, FreshnessHandoffState, FreshnessMark,
	FreshnessMismatch, FreshnessStartMode, KeyMismatch, StoreIdentity,
};
use crate::io::utils::check_namespace_key_validity;
use crate::io::vss_lease::{setup_error, AcquiredLease, LeaseOptions, LeaseSession};
pub use crate::io::vss_lease::{
	LeasePolicy, PersistentDeviceId, VssLeaseLost, VssReleaseError, VssStartMode,
};
use crate::io::vss_manifest::{Freshness, SendState, Slot, MANIFEST_KEY};
use crate::io::vss_versions::{check_sealed, Mutation, VersionCache, VersionMismatch};
use crate::lnurl_auth::LNURL_AUTH_HARDENED_CHILD_INDEX;
use crate::logger::{log_error, LdkLogger, Logger};
use crate::runtime::StoreRuntime;

pub(super) type CustomRetryPolicy = FilteredRetryPolicy<
	JitteredRetryPolicy<
		MaxTotalDelayRetryPolicy<MaxAttemptsRetryPolicy<ExponentialBackoffRetryPolicy<VssError>>>,
	>,
	Box<dyn Fn(&VssError) -> bool + 'static + Send + Sync>,
>;

#[derive(Debug, PartialEq)]
enum VssSchemaVersion {
	// The initial schema version.
	// This used an empty `aad` and unobfuscated `primary_namespace`/`secondary_namespace`s in the
	// stored key.
	V0,
	// The second deployed schema version.
	// Here we started to obfuscate the primary and secondary namespaces and the obfuscated `store_key` (`obfuscate(primary_namespace#secondary_namespace)#obfuscate(key)`) is now used as `aad` for encryption, ensuring that the encrypted blobs commit to the key they're stored under.
	V1,
}

impl_writeable_tlv_based_enum!(VssSchemaVersion,
	(0, V0) => {},
	(1, V1) => {},
);

const PAGE_SIZE: i32 = 50;

// `key_seq` 1 belongs to the writes made during setup.
const FIRST_WRITE_VERSION: u64 = 2;

const VSS_HARDENED_CHILD_INDEX: u32 = 877;
const VSS_SIGS_AUTH_HARDENED_CHILD_INDEX: u32 = 139;
const VSS_SCHEMA_VERSION_KEY: &str = "vss_schema_version";

// We set this to a small number of threads that would still allow to make some progress if one
// would hit a blocking case
const INTERNAL_RUNTIME_WORKERS: usize = 2;

/// A [`KVStore`] implementation that writes to and reads from a [VSS] backend.
///
/// Building a store takes a lease on it, which fences off every earlier instance. See
/// [`LeasePolicy`] and [`Self::release_if_quiescent`]. Clones share one lease.
///
/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
#[derive(Clone)]
pub struct VssStore {
	pub(super) inner: Arc<VssStoreInner>,
	// A VSS-internal runtime that drives VSS I/O independently from the node runtime.
	internal_runtime: Option<Arc<StoreRuntime>>,
	logger: Arc<Logger>,
}

impl VssStore {
	pub(crate) fn new(
		base_url: String, store_id: String, vss_seed: [u8; 32],
		header_provider: Arc<dyn VssHeaderProvider>, logger: Arc<Logger>, options: VssOptions,
	) -> Result<Self, VssStoreBuildError> {
		let internal_runtime = Arc::new(
			StoreRuntime::new("ldk-node-vss-runtime", INTERNAL_RUNTIME_WORKERS, "VSS").map_err(
				|e| {
					log_error!(logger, "{}", e);
					VssStoreBuildError::StoreSetupFailed
				},
			)?,
		);

		let (data_encryption_key, obfuscation_master_key) =
			derive_data_encryption_and_obfuscation_keys(&vss_seed);
		let key_obfuscator = KeyObfuscator::new(obfuscation_master_key);

		let mut entropy_seed = [0u8; 32];
		getrandom::fill(&mut entropy_seed).expect("Failed to generate random bytes");
		let entropy_source = RandomBytes::new(entropy_seed);

		let new_client = |retry_policy| {
			let client = VssClient::new_with_headers(
				base_url.clone(),
				retry_policy,
				Arc::clone(&header_provider),
			);
			match options.max_response_body_size {
				Some(limit) => client.with_max_response_body_size(limit),
				None => client,
			}
		};
		let setup_client = new_client(retry_policy());
		let data_client = new_client(retry_policy());
		let lazy_removal_client = new_client(lazy_removal_retry_policy());
		// Shutdown and a failed setup wait for the release, so an outage must not hold it for long.
		let release_client = new_client(lazy_removal_retry_policy());
		let renew_client = new_client(renew_retry_policy());

		let runtime_handle = internal_runtime.handle().clone();
		let setup_logger = Arc::clone(&logger);
		let setup = async move {
			let freshness = Freshness::read_cell(options.freshness, &base_url, &store_id).await?;
			let lease = AcquiredLease::acquire(
				&setup_client,
				&base_url,
				&store_id,
				&options.lease,
				&|observed, store_epoch| freshness.check_before_acquire(observed, store_epoch),
			)
			.await?;
			let (initialized, store_epoch) = (lease.initialized, lease.store_epoch);
			let lease = LeaseSession::new(lease, options.lease, Arc::clone(&setup_logger));
			let inner = VssStoreInner::new(
				release_client,
				data_client,
				lazy_removal_client,
				lease,
				store_id,
				data_encryption_key,
				key_obfuscator,
				entropy_source,
				freshness,
			);
			if let Err(e) = inner.open(&setup_client, initialized, store_epoch).await {
				// Nothing has started that could still write. A store in use has a successor,
				// which the server would not let us release.
				if !matches!(e, VssStoreBuildError::KVStoreAlreadyInUse { .. }) {
					if let Err(release_error) = inner.lease.release(&inner.release_client).await {
						log_error!(
							setup_logger,
							"Failed to release the VSS lease after a failed setup: {}",
							release_error
						);
					}
				}
				return Err(e);
			}
			// Started here so that a takeover during `open` fails the build instead of losing
			// the lease of a store that no host holds yet.
			inner.lease.start_renewal(renew_client, &tokio::runtime::Handle::current());
			Ok(inner)
		};
		let inner =
			std::thread::scope(|scope| scope.spawn(|| runtime_handle.block_on(setup)).join())
				.map_err(|_| {
					log_error!(logger, "VSS setup task panicked");
					VssStoreBuildError::StoreSetupFailed
				})??;

		Ok(Self { inner: Arc::new(inner), internal_runtime: Some(internal_runtime), logger })
	}

	/// Returns the loss of this store's lease, after which the node must halt.
	pub fn lease_lost(&self) -> Option<VssLeaseLost> {
		self.inner.lease.lost()
	}

	/// Whether this start showed the store not to be rolled back: it created the store, or matched
	/// it against a [`FreshnessCell`] that had already seen it.
	pub fn is_freshness_proven(&self) -> bool {
		self.inner.freshness.proven()
	}

	/// Releases the lease, so that the next instance can acquire it without a takeover.
	///
	/// Pass `true` only if nothing can start another write, e.g.
	/// [`Node::quiescent_for_lease_release`] after [`Node::stop`]. With `false` this does nothing
	/// and returns [`VssReleaseError::NotQuiescent`].
	///
	/// Otherwise every later write and removal fails with [`ErrorKind::BrokenPipe`], lazy removals
	/// still waiting their turn are dropped, and the lease is released once the running writes and
	/// removals have ended. If they outlast the drain timeout, the lease stays held.
	///
	/// [`Node::stop`]: crate::Node::stop
	/// [`Node::quiescent_for_lease_release`]: crate::Node::quiescent_for_lease_release
	pub async fn release_if_quiescent(&self, quiescent: bool) -> Result<(), VssReleaseError> {
		if !quiescent {
			return Err(VssReleaseError::NotQuiescent);
		}
		let inner = Arc::clone(&self.inner);
		let task = self
			.internal_runtime()
			.spawn(async move { inner.lease.release(&inner.release_client).await });
		task.await.map_err(|e| VssReleaseError::TaskFailed { message: e.to_string() })?
	}

	fn internal_runtime(&self) -> Arc<StoreRuntime> {
		Arc::clone(self.internal_runtime.as_ref().expect("VSS runtime must be available"))
	}
	/// Returns a [`VssStoreBuilder`] allowing to build a [`VssStore`].
	pub fn builder(
		node_entropy: NodeEntropy, vss_url: String, store_id: String, network: Network,
	) -> VssStoreBuilder {
		VssStoreBuilder::new(node_entropy, vss_url, store_id, network)
	}

	// Same logic as for the obfuscated keys below, but just for locking, using the plaintext keys
	fn build_locking_key(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> String {
		if primary_namespace.is_empty() {
			key.to_owned()
		} else {
			format!("{}#{}#{}", primary_namespace, secondary_namespace, key)
		}
	}

	fn get_new_version_and_lock_ref(
		&self, locking_key: String,
	) -> (Arc<tokio::sync::Mutex<u64>>, u64) {
		let version = self.inner.next_version();

		// Get a reference to the inner lock. We do this early so that the arc can double as an in-flight counter for
		// cleaning up unused locks.
		let inner_lock_ref = self.inner.get_inner_lock_ref(locking_key);

		(inner_lock_ref, version)
	}
}

impl KVStore for VssStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		let locking_key = self.build_locking_key(&primary_namespace, &secondary_namespace, &key);
		let inner = Arc::clone(&self.inner);
		let runtime = self.internal_runtime();
		async move {
			let task = runtime.spawn(async move {
				inner
					.read_verified(
						&inner.data_client,
						primary_namespace,
						secondary_namespace,
						key,
						locking_key,
					)
					.await
			});
			task.await.map_err(|e| {
				io::Error::new(io::ErrorKind::Other, format!("VSS runtime task failed: {}", e))
			})?
		}
	}
	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		self.inner.freshness.unpin(primary_namespace, secondary_namespace, key);
		let prepared = self.inner.lease.admit().map(|in_flight| {
			let locking_key = self.build_locking_key(primary_namespace, secondary_namespace, key);
			let (inner_lock_ref, version) = self.get_new_version_and_lock_ref(locking_key.clone());
			(in_flight, inner_lock_ref, locking_key, version)
		});
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = self.internal_runtime();
		async move {
			let (in_flight, inner_lock_ref, locking_key, version) = prepared?;
			let lease = Arc::clone(&inner.lease);
			let pending = inner.freshness.pending_ack();
			let send = pending.state();
			let task = runtime.spawn(async move {
				let _in_flight = in_flight;
				inner
					.write_internal(
						&inner.data_client,
						inner_lock_ref,
						locking_key,
						version,
						primary_namespace,
						secondary_namespace,
						key,
						buf,
						&send,
					)
					.await
			});
			let result = task.await;
			pending.acknowledge();
			result.map_err(|e| lease.task_error(e))?
		}
	}
	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		// A lazy removal is admitted only once it has its turn, so that a release drops it.
		self.inner.freshness.unpin(primary_namespace, secondary_namespace, key);
		let admitted = if lazy {
			self.inner.lease.check_open().map(|()| None)
		} else {
			self.inner.lease.admit().map(Some)
		};
		let prepared = admitted.map(|in_flight| {
			let locking_key = self.build_locking_key(primary_namespace, secondary_namespace, key);
			let (inner_lock_ref, version) = self.get_new_version_and_lock_ref(locking_key.clone());
			let primary_namespace = primary_namespace.to_string();
			let secondary_namespace = secondary_namespace.to_string();
			let key = key.to_string();
			let inner = Arc::clone(&self.inner);
			let pending = inner.freshness.pending_ack();
			let send = pending.state();
			let removal = async move {
				// Taken before the key's lock, so that a removal waiting its turn never holds up a
				// write.
				let _permit =
					if lazy { Some(inner.lazy_removal_permit.lock().await) } else { None };
				let _in_flight = match in_flight {
					Some(in_flight) => in_flight,
					None => match inner.lease.admit() {
						Ok(in_flight) => in_flight,
						// A release drops the lazy removals still waiting.
						Err(_) if inner.lease.lost().is_none() => return Ok(()),
						Err(e) => return Err(e),
					},
				};
				let client = if lazy { &inner.lazy_removal_client } else { &inner.data_client };
				inner
					.remove_internal(
						client,
						inner_lock_ref,
						locking_key,
						version,
						primary_namespace,
						secondary_namespace,
						key,
						lazy,
						&send,
					)
					.await
			};
			(removal, pending)
		});
		let lease = Arc::clone(&self.inner.lease);
		let runtime = self.internal_runtime();
		let logger = Arc::clone(&self.logger);
		async move {
			let (fut, pending) = prepared?;
			if lazy {
				runtime.spawn(async move {
					if let Err(e) = fut.await {
						log_error!(logger, "Gave up on a lazy removal, its key stays: {}", e);
					}
				});
				Ok(())
			} else {
				let task = runtime.spawn(fut);
				let result = task.await;
				pending.acknowledge();
				result.map_err(|e| lease.task_error(e))?
			}
		}
	}
	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = self.internal_runtime();
		async move {
			let task = runtime.spawn(async move {
				inner
					.list_internal(&inner.data_client, primary_namespace, secondary_namespace)
					.await
			});
			task.await.map_err(|e| {
				io::Error::new(io::ErrorKind::Other, format!("VSS runtime task failed: {}", e))
			})?
		}
	}
}

impl PaginatedKVStore for VssStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = self.internal_runtime();
		async move {
			let task = runtime.spawn(async move {
				inner
					.list_paginated_internal(
						&inner.data_client,
						primary_namespace,
						secondary_namespace,
						page_token,
					)
					.await
			});
			task.await.map_err(|e| {
				io::Error::new(io::ErrorKind::Other, format!("VSS runtime task failed: {}", e))
			})?
		}
	}
}

impl MigratableKVStore for VssStore {
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<(String, String, String)>, io::Error>> + 'static + Send
	{
		let inner = Arc::clone(&self.inner);
		let runtime = self.internal_runtime();
		async move {
			let task = runtime
				.spawn(async move { inner.list_all_keys_internal(&inner.data_client).await });
			task.await.map_err(|e| {
				io::Error::new(io::ErrorKind::Other, format!("VSS runtime task failed: {}", e))
			})?
		}
	}
}

impl Drop for VssStore {
	fn drop(&mut self) {
		if let Some(runtime) = self.internal_runtime.take() {
			if let Ok(runtime) = Arc::try_unwrap(runtime) {
				runtime.shutdown_background();
			}
		}
	}
}

pub(super) struct VssStoreInner {
	schema_version: VssSchemaVersion,
	release_client: VssClient<CustomRetryPolicy>,
	data_client: VssClient<CustomRetryPolicy>,
	// Used by lazy removals alone. A client sends everything over one connection, on which a write
	// waits for the answers to all earlier requests.
	lazy_removal_client: VssClient<CustomRetryPolicy>,
	pub(super) lease: Arc<LeaseSession>,
	pub(super) store_id: String,
	data_encryption_key: [u8; 32],
	key_obfuscator: KeyObfuscator,
	entropy_source: RandomBytes,
	// Per-key locks that ensures that we don't have concurrent writes to the same namespace/key.
	// The lock also encapsulates the latest written version per key.
	locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<u64>>>>,
	pub(super) versions: VersionCache,
	pub(super) freshness: Freshness,
	// Version counter to ensure that writes are applied in the correct order. It is assumed that
	// read and list operations aren't sensitive to the order of execution.
	#[cfg(target_has_atomic = "64")]
	next_version: AtomicU64,
	#[cfg(not(target_has_atomic = "64"))]
	next_version: Mutex<u64>,
	// Held by the one lazy removal that may run at a time.
	lazy_removal_permit: tokio::sync::Mutex<()>,
}

impl VssStoreInner {
	fn new(
		release_client: VssClient<CustomRetryPolicy>, data_client: VssClient<CustomRetryPolicy>,
		lazy_removal_client: VssClient<CustomRetryPolicy>, lease: Arc<LeaseSession>,
		store_id: String, data_encryption_key: [u8; 32], key_obfuscator: KeyObfuscator,
		entropy_source: RandomBytes, freshness: Freshness,
	) -> Self {
		let locks = Mutex::new(HashMap::new());
		#[cfg(target_has_atomic = "64")]
		let next_version = AtomicU64::new(FIRST_WRITE_VERSION);
		#[cfg(not(target_has_atomic = "64"))]
		let next_version = Mutex::new(FIRST_WRITE_VERSION);
		Self {
			// A store in any other schema is refused when it is opened.
			schema_version: VssSchemaVersion::V1,
			release_client,
			data_client,
			lazy_removal_client,
			lease,
			store_id,
			data_encryption_key,
			key_obfuscator,
			entropy_source,
			locks,
			versions: VersionCache::default(),
			freshness,
			next_version,
			lazy_removal_permit: tokio::sync::Mutex::new(()),
		}
	}

	fn next_version(&self) -> u64 {
		#[cfg(target_has_atomic = "64")]
		let version = self.next_version.fetch_add(1, Ordering::Relaxed);
		#[cfg(not(target_has_atomic = "64"))]
		let version = {
			let mut counter = self.next_version.lock().unwrap();
			let next = counter.wrapping_add(1);
			std::mem::replace(&mut *counter, next)
		};
		if version == u64::MAX {
			panic!("VssStore version counter overflowed");
		}
		version
	}

	pub(super) fn next_key_seq(&self) -> i64 {
		key_seq(self.next_version())
	}

	pub(super) fn get_inner_lock_ref(&self, locking_key: String) -> Arc<tokio::sync::Mutex<u64>> {
		let mut outer_lock = self.locks.lock().expect("lock");
		Arc::clone(&outer_lock.entry(locking_key).or_default())
	}

	pub(super) fn build_obfuscated_key(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> String {
		if self.schema_version == VssSchemaVersion::V1 {
			let obfuscated_prefix =
				self.build_obfuscated_prefix(primary_namespace, secondary_namespace);
			let obfuscated_key = self.key_obfuscator.obfuscate(key);
			format!("{}#{}", obfuscated_prefix, obfuscated_key)
		} else {
			// Default to V0 schema
			let obfuscated_key = self.key_obfuscator.obfuscate(key);
			if primary_namespace.is_empty() {
				obfuscated_key
			} else {
				format!("{}#{}#{}", primary_namespace, secondary_namespace, obfuscated_key)
			}
		}
	}

	fn build_obfuscated_prefix(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> String {
		if self.schema_version == VssSchemaVersion::V1 {
			let prefix = format!("{}#{}", primary_namespace, secondary_namespace);
			self.key_obfuscator.obfuscate(&prefix)
		} else {
			// Default to V0 schema
			format!("{}#{}", primary_namespace, secondary_namespace)
		}
	}

	fn extract_obfuscated_key<'a>(&self, unified_key: &'a str) -> io::Result<&'a str> {
		let mut parts = if self.schema_version == VssSchemaVersion::V1 {
			let mut parts = unified_key.splitn(2, '#');
			let _obfuscated_namespace = parts.next();
			parts
		} else {
			// Default to V0 schema
			let mut parts = unified_key.splitn(3, '#');
			let (_primary_namespace, _secondary_namespace) = (parts.next(), parts.next());
			parts
		};
		match parts.next() {
			Some(obfuscated_key) => Ok(obfuscated_key),
			None => Err(Error::new(ErrorKind::InvalidData, "Invalid key format")),
		}
	}

	fn extract_key(&self, unified_key: &str) -> io::Result<String> {
		let obfuscated_key = self.extract_obfuscated_key(unified_key)?;
		let actual_key = self.key_obfuscator.deobfuscate(obfuscated_key)?;
		Ok(actual_key)
	}

	fn extract_namespaces(&self, unified_key: &str) -> io::Result<(String, String)> {
		if self.schema_version == VssSchemaVersion::V1 {
			let mut parts = unified_key.splitn(2, '#');
			let obfuscated_namespace = parts.next();
			let _obfuscated_key = parts.next();
			match (obfuscated_namespace, _obfuscated_key) {
				(Some(obfuscated_namespace), Some(_obfuscated_key)) => {
					let namespace = self.key_obfuscator.deobfuscate(obfuscated_namespace)?;
					let mut namespace_parts = namespace.splitn(2, '#');
					let primary_namespace = namespace_parts.next();
					let secondary_namespace = namespace_parts.next();
					match (primary_namespace, secondary_namespace) {
						(Some(primary_namespace), Some(secondary_namespace)) => {
							Ok((primary_namespace.to_string(), secondary_namespace.to_string()))
						},
						_ => Err(Error::new(ErrorKind::InvalidData, "Invalid namespace format")),
					}
				},
				_ => Err(Error::new(ErrorKind::InvalidData, "Invalid key format")),
			}
		} else {
			// Default to V0 schema.
			let mut parts = unified_key.splitn(3, '#');
			let primary_namespace = parts.next();
			let secondary_namespace = parts.next();
			match (primary_namespace, secondary_namespace) {
				(Some(_obfuscated_key), None) => Ok(("".to_string(), "".to_string())),
				(Some(primary_namespace), Some(secondary_namespace)) => {
					Ok((primary_namespace.to_string(), secondary_namespace.to_string()))
				},
				_ => Err(Error::new(ErrorKind::InvalidData, "Invalid key format")),
			}
		}
	}

	async fn list_keys(
		&self, client: &VssClient<CustomRetryPolicy>, primary_namespace: &str,
		secondary_namespace: &str, key_prefix: String, page_token: Option<String>,
		page_size: Option<i32>,
	) -> io::Result<(Vec<String>, Option<String>)> {
		let page_token_was_supplied = page_token.is_some();
		let request = ListKeyVersionsRequest {
			store_id: self.store_id.clone(),
			key_prefix: Some(key_prefix),
			page_token,
			page_size,
		};

		let response = client.list_key_versions(&request).await.map_err(|e| {
			let msg = format!(
				"Failed to list keys in {}/{}: {}",
				primary_namespace, secondary_namespace, e
			);
			let kind = if page_token_was_supplied && matches!(e, VssError::InvalidRequestError(..))
			{
				ErrorKind::InvalidInput
			} else {
				ErrorKind::Other
			};
			Error::new(kind, msg)
		})?;

		let mut keys = Vec::with_capacity(response.key_versions.len());
		for kv in response.key_versions {
			let key = self.extract_key(&kv.key)?;
			if is_manifest_key(primary_namespace, secondary_namespace, &key) {
				continue;
			}
			keys.push(key);
		}

		// VSS may return an empty string instead of None to signal the last page.
		let next_page_token = response.next_page_token.filter(|t| !t.is_empty());
		Ok((keys, next_page_token))
	}

	pub(super) async fn read_internal(
		&self, client: &VssClient<CustomRetryPolicy>, primary_namespace: String,
		secondary_namespace: String, key: String,
	) -> io::Result<Vec<u8>> {
		check_namespace_key_validity(&primary_namespace, &secondary_namespace, Some(&key), "read")?;

		let store_key = self.build_obfuscated_key(&primary_namespace, &secondary_namespace, &key);
		match self.fetch(client, &store_key).await {
			Ok((plaintext, _)) => Ok(plaintext),
			Err(e) => {
				Err(e.into_io(&format!("{}/{}/{}", primary_namespace, secondary_namespace, key)))
			},
		}
	}

	/// Returns the value of `store_key` and the version it was served and sealed at.
	pub(super) async fn fetch(
		&self, client: &VssClient<CustomRetryPolicy>, store_key: &str,
	) -> Result<(Vec<u8>, i64), FetchError> {
		let request =
			GetObjectRequest { store_id: self.store_id.clone(), key: store_key.to_string() };
		let resp = client.get_object(&request).await.map_err(FetchError::Request)?;

		// unwrap safety: resp.value must be always present for a non-erroneous VSS response, otherwise
		// it is an API-violation which is converted to [`VssError::InternalServerError`] in [`VssClient`]
		let value = resp.value.expect("VSS response must contain a value");
		let storable = Storable::decode(&value.value[..]).map_err(FetchError::Decode)?;

		let storable_builder = StorableBuilder::new(VssEntropySource(&self.entropy_source));
		let aad =
			if self.schema_version == VssSchemaVersion::V1 { store_key.as_bytes() } else { &[] };
		let (decrypted, sealed) = storable_builder
			.deconstruct(storable, &self.data_encryption_key, aad)
			.map_err(FetchError::Decrypt)?;
		check_sealed(value.version, sealed).map_err(FetchError::Version)?;
		Ok((decrypted, value.version))
	}

	/// Encrypts `plaintext` as the value of `store_key` at `version`.
	pub(super) fn seal(&self, store_key: &str, version: i64, plaintext: Vec<u8>) -> Vec<u8> {
		let storable_builder = StorableBuilder::new(VssEntropySource(&self.entropy_source));
		let aad =
			if self.schema_version == VssSchemaVersion::V1 { store_key.as_bytes() } else { &[] };
		storable_builder.build(plaintext, version, &self.data_encryption_key, aad).encode_to_vec()
	}

	/// The version a write to or removal of `store_key` has to name, asking the server if unknown.
	/// The caller must hold the key's lock.
	pub(super) async fn expected_version(
		&self, client: &VssClient<CustomRetryPolicy>, store_key: &str,
	) -> io::Result<Option<i64>> {
		if let Some(version) = self.versions.get(store_key) {
			return Ok(version);
		}
		let mut request = ListKeyVersionsRequest {
			store_id: self.store_id.clone(),
			key_prefix: Some(store_key.to_string()),
			page_token: None,
			page_size: Some(1),
		};
		loop {
			let response = client.list_key_versions(&request).await.map_err(|e| {
				let msg = format!("Failed to look up the version of {}: {}", store_key, e);
				Error::new(ErrorKind::Other, msg)
			})?;
			// The prefix also matches longer keys, which may come first.
			if let Some(found) = response.key_versions.iter().find(|kv| kv.key == store_key) {
				if found.version < 1 {
					let msg = format!("Key {} is at version {}", store_key, found.version);
					return Err(Error::new(ErrorKind::InvalidData, msg));
				}
				return Ok(Some(found.version));
			}
			request.page_token = response.next_page_token.filter(|t| !t.is_empty());
			if request.page_token.is_none() || response.key_versions.is_empty() {
				return Ok(None);
			}
		}
	}

	async fn write_internal(
		&self, client: &VssClient<CustomRetryPolicy>, inner_lock_ref: Arc<tokio::sync::Mutex<u64>>,
		locking_key: String, version: u64, primary_namespace: String, secondary_namespace: String,
		key: String, buf: Vec<u8>, send: &SendState,
	) -> io::Result<()> {
		check_namespace_key_validity(
			&primary_namespace,
			&secondary_namespace,
			Some(&key),
			"write",
		)?;

		let store_key = self.build_obfuscated_key(&primary_namespace, &secondary_namespace, &key);
		let slot = Slot::route(&primary_namespace, &secondary_namespace, &key)?;
		let claim = self.freshness.claim(slot, false).await;
		let claimed = claim.as_ref().map(|claim| &claim.slot);
		self.execute_locked_write(inner_lock_ref, locking_key, version, async move || {
			if let Some(slot) = claimed {
				let name = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
				let key_seq = key_seq(version);
				return self
					.commit_money_state(client, slot, store_key, name, Some(buf), key_seq, send)
					.await;
			}
			self.lease.check_held()?;
			let expected = self.expected_version(client, &store_key).await?;
			let sealed = expected.unwrap_or(0).checked_add(1).ok_or_else(|| {
				let msg = format!("The version of key {} is exhausted", store_key);
				Error::new(ErrorKind::InvalidData, msg)
			})?;
			let value = self.seal(&store_key, sealed, buf);
			let request = PutObjectRequest {
				store_id: self.store_id.clone(),
				global_version: None,
				transaction_items: vec![KeyValue {
					key: store_key.clone(),
					version: expected.unwrap_or(0),
					value,
					key_seq: Some(key_seq(version)),
				}],
				delete_items: vec![],
				lease_epoch: Some(self.lease.epoch()),
			};

			self.lease.check_held()?;
			let result = client.put_object(&request).await;
			self.versions.settle(&store_key, expected, Mutation::Put, &result);
			result.map_err(|e| {
				let context = format!(
					"Failed to write to key {}/{}/{}",
					primary_namespace, secondary_namespace, key
				);
				self.lease.mutation_error(e, context)
			})?;

			Ok(())
		})
		.await
	}

	async fn remove_internal(
		&self, client: &VssClient<CustomRetryPolicy>, inner_lock_ref: Arc<tokio::sync::Mutex<u64>>,
		locking_key: String, version: u64, primary_namespace: String, secondary_namespace: String,
		key: String, lazy: bool, send: &SendState,
	) -> io::Result<()> {
		check_namespace_key_validity(
			&primary_namespace,
			&secondary_namespace,
			Some(&key),
			"remove",
		)?;

		let store_key = self.build_obfuscated_key(&primary_namespace, &secondary_namespace, &key);
		let slot = Slot::route(&primary_namespace, &secondary_namespace, &key)?;
		let claim = if lazy { None } else { self.freshness.claim(slot.clone(), true).await };
		let claimed = claim.as_ref().map(|claim| &claim.slot);

		self.execute_locked_write(inner_lock_ref, locking_key, version, async move || {
			let name = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
			if let Some(slot) = claimed {
				let key_seq = key_seq(version);
				return self
					.commit_money_state(client, slot, store_key, name, None, key_seq, send)
					.await;
			}
			// Removing a key the manifest requires would leave a store that no start accepts.
			if lazy && slot.is_some_and(|slot| self.freshness.requires(&slot)) {
				return Ok(());
			}
			self.lease.check_held()?;
			let expected = self.expected_version(client, &store_key).await?;
			self.delete_target(client, store_key, name, expected, key_seq(version)).await
		})
		.await
	}

	pub(super) async fn delete_target(
		&self, client: &VssClient<CustomRetryPolicy>, store_key: String, name: String,
		expected: Option<i64>, key_seq: i64,
	) -> io::Result<()> {
		// Sent even for an absent key: the server then records `key_seq`, which refuses an
		// earlier write that is still on its way.
		let request = DeleteObjectRequest {
			store_id: self.store_id.clone(),
			key_value: Some(KeyValue {
				key: store_key.clone(),
				version: expected.unwrap_or(0),
				value: vec![],
				key_seq: Some(key_seq),
			}),
			lease_epoch: Some(self.lease.epoch()),
		};

		self.lease.check_held()?;
		let result = client.delete_object(&request).await;
		self.versions.settle(&store_key, expected, Mutation::Delete, &result);
		result.map_err(|e| {
			let context = format!("Failed to delete key {}", name);
			self.lease.mutation_error(e, context)
		})?;

		Ok(())
	}

	pub(super) async fn list_internal(
		&self, client: &VssClient<CustomRetryPolicy>, primary_namespace: String,
		secondary_namespace: String,
	) -> io::Result<Vec<String>> {
		check_namespace_key_validity(&primary_namespace, &secondary_namespace, None, "list")?;

		if let Some(keys) = self.freshness.pinned_list(&primary_namespace, &secondary_namespace) {
			return Ok(keys);
		}
		let key_prefix = self.build_obfuscated_prefix(&primary_namespace, &secondary_namespace);
		let mut page_token: Option<String> = None;
		let mut keys = vec![];
		loop {
			let (page_keys, next_page_token) = self
				.list_keys(
					client,
					&primary_namespace,
					&secondary_namespace,
					key_prefix.clone(),
					page_token,
					None,
				)
				.await?;
			keys.extend(page_keys);
			match next_page_token {
				Some(t) => page_token = Some(t),
				None => break,
			}
		}
		Ok(keys)
	}

	async fn list_paginated_internal(
		&self, client: &VssClient<CustomRetryPolicy>, primary_namespace: String,
		secondary_namespace: String, page_token: Option<PageToken>,
	) -> io::Result<PaginatedListResponse> {
		check_namespace_key_validity(
			&primary_namespace,
			&secondary_namespace,
			None,
			"list_paginated",
		)?;

		let key_prefix = self.build_obfuscated_prefix(&primary_namespace, &secondary_namespace);
		let vss_page_token = page_token.map(|t| t.to_string());
		let (keys, next_page_token) = self
			.list_keys(
				client,
				&primary_namespace,
				&secondary_namespace,
				key_prefix,
				vss_page_token,
				Some(PAGE_SIZE),
			)
			.await?;

		let next_page_token = next_page_token.map(PageToken::new);

		Ok(PaginatedListResponse { keys, next_page_token })
	}

	async fn list_all_keys_internal(
		&self, client: &VssClient<CustomRetryPolicy>,
	) -> io::Result<Vec<(String, String, String)>> {
		let mut page_token: Option<String> = None;
		let mut keys = vec![];
		loop {
			let request = ListKeyVersionsRequest {
				store_id: self.store_id.clone(),
				key_prefix: None,
				page_token,
				page_size: Some(PAGE_SIZE),
			};

			let response = client.list_key_versions(&request).await.map_err(|e| {
				let msg = format!("Failed to list all keys: {}", e);
				Error::new(ErrorKind::Other, msg)
			})?;

			for kv in response.key_versions {
				let (primary_namespace, secondary_namespace) = self.extract_namespaces(&kv.key)?;
				let key = match self.extract_key(&kv.key) {
					Ok(key) => key,
					Err(_)
						if self.schema_version == VssSchemaVersion::V0 && !kv.key.contains('#') =>
					{
						self.key_obfuscator.deobfuscate(&kv.key)?
					},
					Err(e) => return Err(e),
				};
				if is_manifest_key(&primary_namespace, &secondary_namespace, &key)
					|| (primary_namespace.is_empty()
						&& secondary_namespace.is_empty()
						&& key == VSS_SCHEMA_VERSION_KEY)
				{
					continue;
				}
				keys.push((primary_namespace, secondary_namespace, key));
			}

			match response.next_page_token.filter(|t| !t.is_empty()) {
				Some(t) => page_token = Some(t),
				None => break,
			}
		}
		Ok(keys)
	}

	async fn execute_locked_write<
		F: Future<Output = Result<(), lightning::io::Error>>,
		FN: FnOnce() -> F,
	>(
		&self, inner_lock_ref: Arc<tokio::sync::Mutex<u64>>, locking_key: String, version: u64,
		callback: FN,
	) -> Result<(), lightning::io::Error> {
		let res = {
			let mut last_written_version = inner_lock_ref.lock().await;

			// Check if we already have a newer version written/removed. This is used in async contexts to realize eventual
			// consistency.
			let is_stale_version = version <= *last_written_version;

			// If the version is not stale, we execute the callback. Otherwise we can and must skip writing.
			if is_stale_version {
				Ok(())
			} else {
				callback().await.map(|_| {
					*last_written_version = version;
				})
			}
		};

		self.clean_locks(inner_lock_ref, locking_key);

		res
	}

	pub(super) fn clean_locks(
		&self, inner_lock_ref: Arc<tokio::sync::Mutex<u64>>, locking_key: String,
	) {
		// If there no arcs in use elsewhere, this means that there are no in-flight writes. We can remove the map entry
		// to prevent leaking memory. The outer lock is obtained first, to avoid a new arc being cloned after we've already
		// counted. Our own arc is dropped before counting, so two operations finishing at the same time can't each count
		// the other's arc and both keep the entry.
		let mut outer_lock = self.locks.lock().expect("lock");
		debug_assert!(Arc::strong_count(&inner_lock_ref) >= 2, "Unexpected VssStore strong count");
		drop(inner_lock_ref);

		if outer_lock.get(&locking_key).is_some_and(|lock| Arc::strong_count(lock) == 1) {
			outer_lock.remove(&locking_key);
		}
	}
}

pub(super) fn derive_data_encryption_and_obfuscation_keys(
	vss_seed: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
	let hkdf = |initial_key_material: &[u8], salt: &[u8]| -> [u8; 32] {
		let mut engine = HmacEngine::<sha256::Hash>::new(salt);
		engine.input(initial_key_material);
		Hmac::from_engine(engine).to_byte_array()
	};

	let prk = hkdf(vss_seed, b"pseudo_random_key");
	let k1 = hkdf(&prk, b"data_encryption_key");
	let k2 = hkdf(&prk, &[&k1[..], b"obfuscation_key"].concat());
	(k1, k2)
}

fn key_seq(version: u64) -> i64 {
	i64::try_from(version).expect("VssStore version counter overflowed")
}

fn retry_policy() -> CustomRetryPolicy {
	retry_policy_of(Duration::from_millis(10), 100, Duration::from_secs(180))
}

/// Tries three times, 0.5 and 1.5 seconds apart. The caller of a lazy removal must cope with one
/// that is lost, and all others wait while one is retried.
fn lazy_removal_retry_policy() -> CustomRetryPolicy {
	retry_policy_of(Duration::from_millis(500), 3, Duration::from_secs(3))
}

/// Tries once. The next renewal is the retry.
fn renew_retry_policy() -> CustomRetryPolicy {
	retry_policy_of(Duration::ZERO, 1, Duration::ZERO)
}

fn retry_policy_of(
	base_delay: Duration, max_attempts: u32, max_total_delay: Duration,
) -> CustomRetryPolicy {
	ExponentialBackoffRetryPolicy::new(base_delay)
		.with_max_attempts(max_attempts)
		.with_max_total_delay(max_total_delay)
		.with_max_jitter(Duration::from_millis(100))
		.skip_retry_on_error(Box::new(|e: &VssError| {
			matches!(
				e,
				VssError::NoSuchKeyError(..)
					| VssError::InvalidRequestError(..)
					| VssError::ConflictError(..)
					| VssError::VSSVersionMismatchError { .. }
					| VssError::LeaseHeldError(..)
					| VssError::LeaseEpochMismatchError(..)
					| VssError::AuthError(..)
					| VssError::ResponseBodyTooLarge { .. }
			)
		}) as _)
}

fn is_manifest_key(primary_namespace: &str, secondary_namespace: &str, key: &str) -> bool {
	primary_namespace.is_empty() && secondary_namespace.is_empty() && key == MANIFEST_KEY
}

/// What a store says about its schema.
pub(super) enum StoredSchema {
	V1,
	/// The store holds no data.
	Absent,
}

impl VssStoreInner {
	fn schema_key(&self) -> String {
		self.build_obfuscated_key("", "", VSS_SCHEMA_VERSION_KEY)
	}

	/// The first write of the schema version to an empty store.
	pub(super) fn schema_item(&self) -> KeyValue {
		let key = self.schema_key();
		let value = self.seal(&key, 1, VssSchemaVersion::V1.encode());
		KeyValue { key, version: 0, value, key_seq: Some(1) }
	}

	/// Accepts a `V1` store and an empty one.
	pub(super) async fn stored_schema(
		&self, client: &VssClient<CustomRetryPolicy>,
	) -> Result<StoredSchema, VssStoreBuildError> {
		let unsupported = |found: String| VssStoreBuildError::UnsupportedSchemaVersion { found };
		let decrypted = match self.fetch(client, &self.schema_key()).await {
			Ok((decrypted, _)) => Some(decrypted),
			Err(FetchError::Request(VssError::NoSuchKeyError(..))) => None,
			Err(FetchError::Request(e)) => return Err(setup_error("GetObject", e)),
			Err(FetchError::Decode(e)) => {
				return Err(unsupported(format!("an undecodable version: {}", e)))
			},
			Err(FetchError::Decrypt(e)) => {
				return Err(unsupported(format!("an undecryptable version: {}", e)))
			},
			Err(FetchError::Version(e)) => return Err(unsupported(format!("a version {}", e))),
		};

		if let Some(decrypted) = decrypted {
			return match Readable::read(&mut &*decrypted) {
				Ok(VssSchemaVersion::V1) => Ok(StoredSchema::V1),
				Ok(VssSchemaVersion::V0) => Err(unsupported("version V0".to_string())),
				Err(e) => Err(unsupported(format!("an unknown version: {}", e))),
			};
		}

		// Two, so that a manifest alone does not read as data.
		let request = ListKeyVersionsRequest {
			store_id: self.store_id.clone(),
			key_prefix: None,
			page_token: None,
			page_size: Some(2),
		};
		let response = client
			.list_key_versions(&request)
			.await
			.map_err(|e| setup_error("ListKeyVersions", e))?;
		let manifest_key = self.build_obfuscated_key("", "", MANIFEST_KEY);
		if response.key_versions.iter().any(|kv| kv.key != manifest_key) {
			return Err(unsupported("data without a schema version".to_string()));
		}
		Ok(StoredSchema::Absent)
	}
}

/// Why a value could not be read.
pub(super) enum FetchError {
	Request(VssError),
	Decode(prost::DecodeError),
	Decrypt(std::io::Error),
	Version(VersionMismatch),
}

impl fmt::Display for FetchError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::Request(e) => write!(f, "{}", e),
			Self::Decode(e) => write!(f, "it does not decode: {}", e),
			Self::Decrypt(e) => write!(f, "it does not decrypt: {}", e),
			Self::Version(e) => write!(f, "it is {}", e),
		}
	}
}

impl FetchError {
	pub(super) fn into_io(self, name: &str) -> io::Error {
		match self {
			Self::Request(e) => {
				let msg = format!("Failed to read from key {}: {}", name, e);
				match e {
					VssError::NoSuchKeyError(..) => Error::new(ErrorKind::NotFound, msg),
					_ => Error::new(ErrorKind::Other, msg),
				}
			},
			Self::Decode(e) => {
				let msg = format!("Failed to decode data read from key {}: {}", name, e);
				Error::new(ErrorKind::InvalidData, msg)
			},
			Self::Decrypt(e) => e.into(),
			Self::Version(e) => {
				let msg = format!("Refusing key {}: {}", name, e);
				Error::new(ErrorKind::InvalidData, msg)
			},
		}
	}
}

/// A thin wrapper bridging LDK's [`RandomBytes`] to the vss-client [`EntropySource`] trait.
struct VssEntropySource<'a>(&'a RandomBytes);

impl EntropySource for VssEntropySource<'_> {
	fn fill_bytes(&self, buffer: &mut [u8]) {
		let mut offset = 0;
		while offset < buffer.len() {
			let random = self.0.get_secure_random_bytes();
			let to_copy = (buffer.len() - offset).min(32);
			buffer[offset..offset + to_copy].copy_from_slice(&random[..to_copy]);
			offset += to_copy;
		}
	}
}

#[cfg(test)]
impl RefUnwindSafe for VssStore {}

/// An error that could arise during [`VssStore`] building.
#[derive(Debug, Clone, PartialEq)]
pub enum VssStoreBuildError {
	/// Key derivation failed
	KeyDerivationFailed,
	/// Store setup failed
	StoreSetupFailed,
	/// Another instance holds the lease, or the store's lease changed during setup.
	KVStoreAlreadyInUse {
		/// The epoch expected to be held, if known.
		lease_epoch: Option<u64>,
		/// When the holder last renewed, in seconds since the Unix epoch, if the server said.
		last_heartbeat_secs: Option<i64>,
	},
	/// The store is empty and was not to be created. See [`VssStartMode::InitializeEmpty`].
	RemoteStoreNotFound {
		/// The VSS server's URL.
		endpoint: String,
		/// The store's id.
		store_id: String,
	},
	/// The store has been written to before, and is now empty.
	MissingInitializedState,
	/// The store is not the one the [`FreshnessCell`] saw, or does not match its own manifest.
	///
	/// It is left as it was, and so is the cell.
	FreshnessMismatch {
		/// What the cell held, if one is attached and has seen the store.
		cell: Option<FreshnessCellState>,
		/// What differs.
		mismatch: FreshnessMismatch,
	},
	/// The [`FreshnessCell`] could not be read or written.
	FreshnessCellFailed {
		/// The call.
		operation: &'static str,
		/// The cause.
		error: FreshnessCellError,
	},
	/// The store holds data and no freshness manifest.
	///
	/// Such a store is never adopted, under any [`FreshnessStartMode`].
	MissingFreshnessManifest,
	/// The server does not implement leases.
	UnsupportedServer {
		/// The server's answer.
		message: String,
	},
	/// The server rejected the credentials.
	AuthFailed {
		/// The server's answer.
		message: String,
	},
	/// The store's data is not in the `V1` schema.
	UnsupportedSchemaVersion {
		/// What was found instead.
		found: String,
	},
	/// A setup request failed.
	TransportFailed {
		/// The request.
		operation: &'static str,
		/// The cause.
		message: String,
	},
	/// No `rustls` [`CryptoProvider`] is installed, and the `aws-lc-rs` feature that installs one
	/// is disabled.
	///
	/// [`CryptoProvider`]: rustls::crypto::CryptoProvider
	TlsCryptoProviderMissing,
}

impl fmt::Display for VssStoreBuildError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::KeyDerivationFailed => write!(f, "Key derivation failed"),
			Self::StoreSetupFailed => write!(f, "Store setup failed"),
			Self::KVStoreAlreadyInUse { lease_epoch, last_heartbeat_secs } => {
				write!(f, "The VSS store is in use by another instance")?;
				if let Some(lease_epoch) = lease_epoch {
					write!(f, " at lease epoch {}", lease_epoch)?;
				}
				if let Some(secs) = last_heartbeat_secs {
					write!(f, ", last renewed at Unix time {}", secs)?;
				}
				Ok(())
			},
			Self::RemoteStoreNotFound { endpoint, store_id } => {
				write!(f, "No VSS store {} exists at {}", store_id, endpoint)
			},
			Self::MissingInitializedState => {
				write!(f, "The VSS store was written to before and is now empty")
			},
			Self::FreshnessMismatch { cell, mismatch } => {
				write!(f, "The VSS store is not fresh: {}", mismatch)?;
				if let Some(FreshnessCellState { mark, .. }) = cell {
					write!(
						f,
						", the cell is at epoch {} and sequence {}",
						mark.lease_epoch, mark.freshness_seq
					)?;
				}
				Ok(())
			},
			Self::FreshnessCellFailed { operation, error } => {
				write!(f, "Failed to {} the freshness cell: {}", operation, error)
			},
			Self::MissingFreshnessManifest => {
				write!(f, "The VSS store has data and no freshness manifest")
			},
			Self::UnsupportedServer { message } => {
				write!(f, "The VSS server does not support leases: {}", message)
			},
			Self::AuthFailed { message } => write!(f, "VSS authentication failed: {}", message),
			Self::UnsupportedSchemaVersion { found } => {
				write!(f, "Unsupported VSS schema, found {}", found)
			},
			Self::TransportFailed { operation, message } => {
				write!(f, "VSS {} failed: {}", operation, message)
			},
			Self::TlsCryptoProviderMissing => write!(f, "No rustls CryptoProvider is installed"),
		}
	}
}

impl std::error::Error for VssStoreBuildError {}

#[derive(Clone, Default)]
pub(crate) struct VssOptions {
	pub(crate) lease: LeaseOptions,
	pub(crate) max_response_body_size: Option<usize>,
	pub(crate) freshness: Option<FreshnessOptions>,
}

/// A builder for a [`VssStore`] instance.
pub struct VssStoreBuilder {
	node_entropy: NodeEntropy,
	vss_url: String,
	store_id: String,
	network: Network,
	logger: Arc<Logger>,
	options: VssOptions,
}

impl VssStoreBuilder {
	/// Create a new [`VssStoreBuilder`].
	pub fn new(
		node_entropy: NodeEntropy, vss_url: String, store_id: String, network: Network,
	) -> Self {
		let logger = Arc::new(Logger::new_log_facade());
		let options = VssOptions::default();
		Self { node_entropy, vss_url, store_id, network, logger, options }
	}

	/// Sets the largest response body accepted from the server, in bytes. Defaults to 16 MiB.
	pub fn set_max_response_body_size(&mut self, max_response_body_size: usize) -> &mut Self {
		self.options.max_response_body_size = Some(max_response_body_size);
		self
	}

	/// Sets how startup treats a lease that may still be held.
	pub fn set_lease_policy(&mut self, policy: LeasePolicy) -> &mut Self {
		self.options.lease.policy = policy;
		self
	}

	/// Sets what the caller asserts about the store. Defaults to [`VssStartMode::Normal`], which
	/// refuses an empty store.
	pub fn set_start_mode(&mut self, start_mode: VssStartMode) -> &mut Self {
		self.options.lease.start_mode = start_mode;
		self
	}

	/// Sets a callback run once, on one of the store's threads, if the lease is lost.
	///
	/// The store then panics on that thread. A host that does not build with `panic = "abort"` must
	/// halt or reset the device from this callback. A loss that
	/// [`VssStore::release_if_quiescent`] finds is only returned from it.
	pub fn set_on_lease_lost(
		&mut self, on_lease_lost: Arc<dyn Fn(VssLeaseLost) + Send + Sync>,
	) -> &mut Self {
		self.options.lease.on_lease_lost = Some(on_lease_lost);
		self
	}

	/// Attaches a record kept on this device, with which a rolled-back store is refused.
	///
	/// Without one the server is trusted to serve the latest state. See
	/// [`VssStore::is_freshness_proven`].
	pub fn set_freshness_cell(
		&mut self, cell: Arc<dyn FreshnessCell>, start_mode: FreshnessStartMode,
	) -> &mut Self {
		self.options.freshness = Some(FreshnessOptions { cell, mode: start_mode });
		self
	}

	/// Has the store log to `logger` instead of the `log` facade.
	pub(crate) fn with_logger(self, logger: Arc<Logger>) -> Self {
		Self { logger, ..self }
	}

	/// Builds a [`VssStore`] with the simple signature-based authentication scheme.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth
	/// server.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental. Using VSS (or any
	/// remote persistence) may cause LDK to panic if persistence failures are unrecoverable, i.e.,
	/// if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn build_with_sigs_auth(
		&self, fixed_headers: HashMap<String, String>,
	) -> Result<VssStore, VssStoreBuildError> {
		let secp_ctx = Secp256k1::new();
		let seed_bytes = self.node_entropy.to_seed_bytes();
		let vss_xprv = Xpriv::new_master(self.network, &seed_bytes)
			.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			.and_then(|master| {
				master
					.derive_priv(
						&secp_ctx,
						&[ChildNumber::Hardened { index: VSS_HARDENED_CHILD_INDEX }],
					)
					.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			})?;

		let sigs_auth_xprv = vss_xprv
			.derive_priv(
				&secp_ctx,
				&[ChildNumber::Hardened { index: VSS_SIGS_AUTH_HARDENED_CHILD_INDEX }],
			)
			.map_err(|_| VssStoreBuildError::KeyDerivationFailed)?;

		let auth_provider = SigsAuthProvider::new(sigs_auth_xprv.private_key, fixed_headers);
		self.build_with_header_provider(Arc::new(auth_provider))
	}

	/// Builds a [`VssStore`] with [LNURL-auth] based authentication scheme as default method for
	/// authentication/authorization.
	///
	/// The LNURL challenge will be retrieved by making a request to the given
	/// `lnurl_auth_server_url`. The returned JWT token in response to the signed LNURL request,
	/// will be used for authentication/authorization of all the requests made to VSS.
	///
	/// `fixed_headers` are included as it is in all the requests made to VSS and LNURL auth
	/// server.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental. Using VSS (or any
	/// remote persistence) may cause LDK to panic if persistence failures are unrecoverable, i.e.,
	/// if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn build_with_lnurl(
		&self, lnurl_auth_server_url: String, fixed_headers: HashMap<String, String>,
	) -> Result<VssStore, VssStoreBuildError> {
		let secp_ctx = Secp256k1::new();
		let seed_bytes = self.node_entropy.to_seed_bytes();
		let vss_xprv = Xpriv::new_master(self.network, &seed_bytes)
			.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			.and_then(|master| {
				master
					.derive_priv(
						&secp_ctx,
						&[ChildNumber::Hardened { index: VSS_HARDENED_CHILD_INDEX }],
					)
					.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			})?;

		let lnurl_auth_xprv = vss_xprv
			.derive_priv(
				&secp_ctx,
				&[ChildNumber::Hardened { index: LNURL_AUTH_HARDENED_CHILD_INDEX }],
			)
			.map_err(|_| VssStoreBuildError::KeyDerivationFailed)?;

		let lnurl_auth_jwt_provider =
			LnurlAuthToJwtProvider::new(lnurl_auth_xprv, lnurl_auth_server_url, fixed_headers);

		let header_provider = Arc::new(lnurl_auth_jwt_provider);

		self.build_with_header_provider(header_provider)
	}

	/// Builds a [`VssStore`] with [`FixedHeaders`] as default method for
	/// authentication/authorization.
	///
	/// Given `fixed_headers` are included as it is in all the requests made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental. Using VSS (or any
	/// remote persistence) may cause LDK to panic if persistence failures are unrecoverable, i.e.,
	/// if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_fixed_headers(
		&self, fixed_headers: HashMap<String, String>,
	) -> Result<VssStore, VssStoreBuildError> {
		let header_provider = Arc::new(FixedHeaders::new(fixed_headers));
		self.build_with_header_provider(header_provider)
	}

	/// Builds a [`VssStore`] with [`VssHeaderProvider`].
	///
	/// Any headers provided by `header_provider` will be attached to every request made to VSS.
	///
	/// **Caution**: VSS support is in **alpha** and is considered experimental.
	/// Using VSS (or any remote persistence) may cause LDK to panic if persistence failures are
	/// unrecoverable, i.e., if they remain unresolved after internal retries are exhausted.
	///
	/// [VSS]: https://github.com/lightningdevkit/vss-server/blob/main/README.md
	pub fn build_with_header_provider(
		&self, header_provider: Arc<dyn VssHeaderProvider>,
	) -> Result<VssStore, VssStoreBuildError> {
		let seed_bytes = self.node_entropy.to_seed_bytes();
		let vss_xprv = Xpriv::new_master(self.network, &seed_bytes)
			.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			.and_then(|master| {
				master
					.derive_priv(
						&Secp256k1::new(),
						&[ChildNumber::Hardened { index: VSS_HARDENED_CHILD_INDEX }],
					)
					.map_err(|_| VssStoreBuildError::KeyDerivationFailed)
			})?;

		let vss_seed_bytes: [u8; 32] = vss_xprv.private_key.secret_bytes();

		// Setting up the store already issues requests to the VSS server, which requires a
		// `CryptoProvider` to be available for TLS connections.
		optionally_install_rustls_cryptoprovider()
			.ok_or(VssStoreBuildError::TlsCryptoProviderMissing)?;

		VssStore::new(
			self.vss_url.clone(),
			self.store_id.clone(),
			vss_seed_bytes,
			header_provider,
			Arc::clone(&self.logger),
			self.options.clone(),
		)
	}
}

#[cfg(test)]
pub(super) mod local_server_tests {
	use std::io::{Read, Write};
	use std::net::{TcpListener, TcpStream};

	use vss_client::types::{
		DeleteObjectResponse, ErrorCode, ErrorResponse, GetObjectResponse, ListKeyVersionsResponse,
		PutObjectResponse,
	};

	use super::*;
	use crate::io::vss_lease_tests::free_lease_response;
	use crate::logger::{LogRecord, LogWriter};

	pub(in crate::io) fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
		let mut request = Vec::new();
		let header_end = loop {
			let mut buffer = [0; 1024];
			let bytes_read = stream.read(&mut buffer).unwrap();
			assert!(bytes_read > 0, "HTTP request ended before its headers");
			request.extend_from_slice(&buffer[..bytes_read]);
			if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
				break header_end + 4;
			}
		};

		let headers = std::str::from_utf8(&request[..header_end]).unwrap();
		let path = headers.split_whitespace().nth(1).unwrap().to_string();
		let content_length = headers
			.lines()
			.filter_map(|line| line.split_once(':'))
			.find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
			.map(|(_, value)| value.trim().parse::<usize>().unwrap())
			.unwrap_or(0);
		while request.len() < header_end + content_length {
			let mut buffer = [0; 1024];
			let bytes_read = stream.read(&mut buffer).unwrap();
			assert!(bytes_read > 0, "HTTP request ended before its body");
			request.extend_from_slice(&buffer[..bytes_read]);
		}

		(path, request[header_end..header_end + content_length].to_vec())
	}

	fn write_response(stream: &mut TcpStream, status: &str, body: Vec<u8>) {
		write_response_on(stream, status, body, "close");
	}

	pub(in crate::io) fn write_response_on(
		stream: &mut TcpStream, status: &str, body: Vec<u8>, connection: &str,
	) {
		let headers = format!(
			"HTTP/1.1 {status}\r\ncontent-length: {}\r\nvss-protocol-version: 0\r\nconnection: {connection}\r\n\r\n",
			body.len()
		);
		stream.write_all(headers.as_bytes()).unwrap();
		stream.write_all(&body).unwrap();
	}

	fn serve_empty_vss(listener: TcpListener) -> Vec<PutObjectRequest> {
		let mut put_requests = Vec::new();
		while put_requests.len() < 2 {
			let (mut stream, _) = listener.accept().unwrap();
			let (path, body) = read_request(&mut stream);
			match path.as_str() {
				"/getObject" => {
					let response = ErrorResponse {
						error_code: ErrorCode::NoSuchKeyException.into(),
						message: "missing".to_string(),
					};
					write_response(&mut stream, "404 Not Found", response.encode_to_vec());
				},
				"/listKeyVersions" => write_response(
					&mut stream,
					"200 OK",
					ListKeyVersionsResponse::default().encode_to_vec(),
				),
				"/putObjects" => {
					put_requests.push(PutObjectRequest::decode(&body[..]).unwrap());
					write_response(
						&mut stream,
						"200 OK",
						PutObjectResponse::default().encode_to_vec(),
					);
				},
				_ => {
					let response = free_lease_response(&path).expect("unexpected VSS endpoint");
					write_response(&mut stream, "200 OK", response);
				},
			}
		}
		put_requests
	}

	fn nonce(request: &PutObjectRequest) -> Vec<u8> {
		let storable = Storable::decode(&request.transaction_items[0].value[..]).unwrap();
		storable.encryption_metadata.unwrap().nonce
	}

	#[tokio::test]
	async fn schema_and_main_writes_use_unique_nonces() {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let base_url = format!("http://{}", listener.local_addr().unwrap());
		let server = std::thread::spawn(move || serve_empty_vss(listener));

		let store = VssStore::new(
			base_url,
			"store".to_string(),
			[42; 32],
			Arc::new(FixedHeaders::new(HashMap::new())),
			Arc::new(Logger::new_log_facade()),
			VssOptions::default(),
		)
		.unwrap();
		KVStore::write(&store, "namespace", "", "key", vec![42]).await.unwrap();

		let put_requests = server.join().unwrap();
		assert_ne!(
			nonce(&put_requests[0]),
			nonce(&put_requests[1]),
			"schema setup and the first store write reused an encryption nonce"
		);
	}

	/// A VSS that keeps objects in memory, and connections open.
	#[derive(Default)]
	struct InMemoryVss {
		objects: Mutex<HashMap<String, KeyValue>>,
		removals: Mutex<Removals>,
	}

	#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
	struct Removals {
		/// How long each takes.
		duration: Duration,
		/// How many more are refused.
		refused: usize,
		in_flight: usize,
		most_in_flight: usize,
		done: usize,
	}

	impl InMemoryVss {
		/// Serves requests in the background, each connection on a thread of its own, and returns a
		/// store set up on them.
		fn start(removals: Removals, logger: Logger) -> (Arc<Self>, VssStore) {
			let server =
				Arc::new(Self { removals: Mutex::new(removals), ..InMemoryVss::default() });
			let listener = TcpListener::bind("127.0.0.1:0").unwrap();
			let base_url = format!("http://{}", listener.local_addr().unwrap());
			let serving = Arc::clone(&server);
			std::thread::spawn(move || {
				for stream in listener.incoming() {
					let serving = Arc::clone(&serving);
					std::thread::spawn(move || serving.serve(stream.unwrap()));
				}
			});
			let header_provider = Arc::new(FixedHeaders::new(HashMap::new()));
			let store_id = "store".to_string();
			let logger = Arc::new(logger);
			let options = VssOptions::default();
			let store =
				VssStore::new(base_url, store_id, [42; 32], header_provider, logger, options);
			(server, store.unwrap())
		}

		fn serve(&self, mut stream: TcpStream) {
			while stream.peek(&mut [0]).is_ok_and(|bytes| bytes > 0) {
				let (path, body) = read_request(&mut stream);
				let (status, body) = match self.answer(&path, &body[..]) {
					Ok(body) => ("200 OK", body),
					Err((status, error_code)) => {
						let error_code = error_code.into();
						let response = ErrorResponse { error_code, message: "refused".to_string() };
						(status, response.encode_to_vec())
					},
				};
				write_response_on(&mut stream, status, body, "keep-alive");
			}
		}

		fn answer(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, (&'static str, ErrorCode)> {
			match path {
				"/deleteObject" => {
					let request = DeleteObjectRequest::decode(body).unwrap();
					self.remove(&request.key_value.unwrap().key)?;
					Ok(DeleteObjectResponse::default().encode_to_vec())
				},
				"/getObject" => {
					let request = GetObjectRequest::decode(body).unwrap();
					let value = self.objects.lock().unwrap().get(&request.key).cloned();
					value
						.map(|value| GetObjectResponse { value: Some(value) }.encode_to_vec())
						.ok_or(("404 Not Found", ErrorCode::NoSuchKeyException))
				},
				"/listKeyVersions" => Ok(ListKeyVersionsResponse::default().encode_to_vec()),
				"/putObjects" => {
					let request = PutObjectRequest::decode(body).unwrap();
					let written = request.transaction_items.into_iter();
					self.objects
						.lock()
						.unwrap()
						.extend(written.map(|kv| {
							(kv.key.clone(), KeyValue { version: kv.version + 1, ..kv })
						}));
					Ok(PutObjectResponse::default().encode_to_vec())
				},
				_ => Ok(free_lease_response(path).expect("unexpected VSS endpoint")),
			}
		}

		fn remove(&self, key: &str) -> Result<(), (&'static str, ErrorCode)> {
			let duration = {
				let mut removals = self.removals.lock().unwrap();
				if removals.refused > 0 {
					removals.refused -= 1;
					let error_code = ErrorCode::InternalServerException;
					return Err(("500 Internal Server Error", error_code));
				}
				removals.in_flight += 1;
				removals.most_in_flight = removals.most_in_flight.max(removals.in_flight);
				removals.duration
			};
			std::thread::sleep(duration);
			self.objects.lock().unwrap().remove(key);
			let mut removals = self.removals.lock().unwrap();
			removals.in_flight -= 1;
			removals.done += 1;
			Ok(())
		}

		async fn wait_for_removals(&self, expected: impl Fn(&Removals) -> bool) -> Removals {
			let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
			loop {
				let removals = *self.removals.lock().unwrap();
				if expected(&removals) {
					return removals;
				}
				assert!(tokio::time::Instant::now() < deadline, "stuck at {removals:?}");
				tokio::time::sleep(Duration::from_millis(5)).await;
			}
		}
	}

	#[derive(Default)]
	struct CollectingLogger(Mutex<Vec<String>>);

	impl LogWriter for CollectingLogger {
		fn log(&self, record: LogRecord) {
			self.0.lock().unwrap().push(format!("{} {}", record.level, record.args));
		}
	}

	/// Awaits a store call that must not wait for the lazy removals.
	async fn promptly<T>(call: impl Future<Output = io::Result<T>>) -> T {
		let result = tokio::time::timeout(Duration::from_secs(5), call).await;
		result.expect("the call waited for a lazy removal").unwrap()
	}

	#[tokio::test]
	async fn lazy_removals_run_one_at_a_time() {
		let slow = Removals { duration: Duration::from_millis(20), ..Removals::default() };
		let (server, store) = InMemoryVss::start(slow, Logger::new_log_facade());
		for i in 0..20 {
			KVStore::remove(&store, "namespace", "", &format!("key_{i}"), true).await.unwrap();
		}
		let removals = server.wait_for_removals(|removals| removals.done == 20).await;
		assert_eq!(removals.most_in_flight, 1);
	}

	#[tokio::test]
	async fn a_write_gets_through_while_lazy_removals_run() {
		let slow = Removals { duration: Duration::from_secs(8), ..Removals::default() };
		let (server, store) = InMemoryVss::start(slow, Logger::new_log_facade());
		promptly(KVStore::write(&store, "namespace", "", "key", vec![1])).await;
		for i in 0..3 {
			promptly(KVStore::remove(&store, "namespace", "", &format!("key_{i}"), true)).await;
		}
		server.wait_for_removals(|removals| removals.in_flight == 1).await;
		promptly(KVStore::write(&store, "namespace", "", "key", vec![2])).await;
		assert_eq!(promptly(KVStore::read(&store, "namespace", "", "key")).await, vec![2]);
		assert_eq!(server.removals.lock().unwrap().done, 0);
	}

	#[tokio::test]
	async fn a_lazy_removal_the_server_refuses_is_logged_and_gives_up_its_turn() {
		let logs = Arc::new(CollectingLogger::default());
		let writer = Arc::clone(&logs) as Arc<dyn LogWriter>;
		let refusing = Removals { refused: 3, ..Removals::default() };
		let (server, store) = InMemoryVss::start(refusing, Logger::new_custom_writer(writer));
		promptly(KVStore::write(&store, "namespace", "sub", "refused", vec![1])).await;
		promptly(KVStore::remove(&store, "namespace", "sub", "refused", true)).await;
		server.wait_for_removals(|removals| removals.refused < 3).await;
		promptly(KVStore::remove(&store, "namespace", "sub", "next", true)).await;

		let removals = server.wait_for_removals(|removals| removals.done == 1).await;
		assert_eq!(removals.refused, 0);
		assert_eq!(promptly(KVStore::read(&store, "namespace", "sub", "refused")).await, vec![1]);
		let logs = logs.0.lock().unwrap();
		assert_eq!(logs.len(), 1, "{logs:?}");
		assert!(
			logs[0].starts_with("ERROR Gave up on a lazy removal")
				&& logs[0].contains("namespace/sub/refused: InternalServerError"),
			"{logs:?}"
		);
	}

	#[tokio::test]
	async fn nothing_waits_for_a_lazy_removal_that_waits_its_turn() {
		let (server, store) = InMemoryVss::start(Removals::default(), Logger::new_log_facade());
		for key in ["rewritten", "removed", "removed_since"] {
			promptly(KVStore::write(&store, "namespace", "", key, vec![1])).await;
		}

		let turn = store.inner.lazy_removal_permit.lock().await;
		for key in ["rewritten", "removed", "removed_since"] {
			promptly(KVStore::remove(&store, "namespace", "", key, true)).await;
		}
		// Long enough for the removals to reach the lock they wait for.
		tokio::time::sleep(Duration::from_millis(50)).await;
		promptly(KVStore::write(&store, "namespace", "", "rewritten", vec![2])).await;
		promptly(KVStore::remove(&store, "namespace", "", "removed_since", false)).await;
		assert_eq!(server.removals.lock().unwrap().done, 1);
		assert_eq!(promptly(KVStore::read(&store, "namespace", "", "removed")).await, vec![1]);
		drop(turn);

		// Every operation keeps its key's lock listed from the call until it ends.
		let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
		while !store.inner.locks.lock().unwrap().is_empty() {
			assert!(tokio::time::Instant::now() < deadline, "the lazy removals never ended");
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
		assert_eq!(server.removals.lock().unwrap().done, 2);
		assert_eq!(promptly(KVStore::read(&store, "namespace", "", "rewritten")).await, vec![2]);
		let missing = KVStore::read(&store, "namespace", "", "removed").await.unwrap_err();
		assert_eq!(missing.kind(), ErrorKind::NotFound);
	}

	#[tokio::test]
	async fn a_release_drops_queued_lazy_removals_quietly() {
		let logs = Arc::new(CollectingLogger::default());
		let writer = Arc::clone(&logs) as Arc<dyn LogWriter>;
		let (server, store) =
			InMemoryVss::start(Removals::default(), Logger::new_custom_writer(writer));
		let turn = store.inner.lazy_removal_permit.lock().await;
		promptly(KVStore::remove(&store, "namespace", "", "key", true)).await;
		// Long enough for the removal to queue for its turn.
		tokio::time::sleep(Duration::from_millis(50)).await;
		store.release_if_quiescent(true).await.unwrap();
		drop(turn);
		// Turns are first come, first served, so the removal has had its own by now.
		let _turn = store.inner.lazy_removal_permit.lock().await;
		tokio::time::sleep(Duration::from_millis(50)).await;
		assert_eq!(server.removals.lock().unwrap().done, 0);
		assert_eq!(*logs.0.lock().unwrap(), Vec::<String>::new());
	}

	/// Answers the store's schema setup as an empty VSS would, and then each read with the next of
	/// `responses`, a status and a body.
	fn serve_reads(listener: TcpListener, responses: Vec<(&'static str, Vec<u8>)>) {
		let mut responses = responses.into_iter().peekable();
		let mut set_up = false;
		while responses.peek().is_some() {
			let (mut stream, _) = listener.accept().unwrap();
			let (path, _) = read_request(&mut stream);
			let (status, body) = match path.as_str() {
				"/getObject" if set_up => responses.next().unwrap(),
				"/getObject" => {
					let error_code = ErrorCode::NoSuchKeyException.into();
					let response = ErrorResponse { error_code, message: "missing".to_string() };
					("404 Not Found", response.encode_to_vec())
				},
				"/listKeyVersions" => {
					("200 OK", ListKeyVersionsResponse::default().encode_to_vec())
				},
				"/putObjects" => {
					set_up = true;
					("200 OK", PutObjectResponse::default().encode_to_vec())
				},
				_ => ("200 OK", free_lease_response(&path).expect("unexpected VSS endpoint")),
			};
			write_response(&mut stream, status, body);
		}
	}

	/// A value damaged at any layer is reported apart from a server that refuses the read.
	#[tokio::test]
	async fn a_value_that_does_not_decode_is_invalid_data() {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let base_url = format!("http://{}", listener.local_addr().unwrap());
		let object = |value: Vec<u8>| {
			let value = Some(KeyValue { key: "key".to_string(), version: 1, value, key_seq: None });
			("200 OK", GetObjectResponse { value }.encode_to_vec())
		};
		let mut undecryptable = StorableBuilder::new(VssEntropySource(&RandomBytes::new([1; 32])))
			.build(vec![42], -1, &[7; 32], &[]);
		undecryptable.data[0] ^= 1;
		let refused = ErrorResponse {
			error_code: ErrorCode::InvalidRequestException.into(),
			message: "refused".to_string(),
		};
		let responses = vec![
			object(vec![0xff; 8]),
			object(undecryptable.encode_to_vec()),
			("400 Bad Request", refused.encode_to_vec()),
		];
		let server = std::thread::spawn(move || serve_reads(listener, responses));

		let store = VssStore::new(
			base_url,
			"store".to_string(),
			[42; 32],
			Arc::new(FixedHeaders::new(HashMap::new())),
			Arc::new(Logger::new_log_facade()),
			VssOptions::default(),
		)
		.unwrap();
		for kind in [ErrorKind::InvalidData, ErrorKind::InvalidData, ErrorKind::Other] {
			let error = KVStore::read(&store, "namespace", "", "key").await.unwrap_err();
			assert_eq!(error.kind(), kind, "{error}");
		}
		server.join().unwrap();
	}
}

#[cfg(test)]
#[cfg(vss_test)]
mod tests {
	use std::collections::HashMap;

	use rand::distr::Alphanumeric;
	use rand::{rng, Rng, RngCore};

	use super::*;
	use crate::io::test_utils::do_read_write_remove_list_persist;

	fn build_vss_store() -> VssStore {
		let vss_base_url = std::env::var("TEST_VSS_BASE_URL").unwrap();
		let mut rng = rng();
		let rand_store_id: String = (0..7).map(|_| rng.sample(Alphanumeric) as char).collect();
		let mut node_seed = [0u8; 64];
		rng.fill_bytes(&mut node_seed);
		let entropy = NodeEntropy::from_seed_bytes(node_seed);
		VssStoreBuilder::new(entropy, vss_base_url, rand_store_id, Network::Testnet)
			.set_start_mode(VssStartMode::InitializeEmpty)
			.build_with_sigs_auth(HashMap::new())
			.unwrap()
	}

	#[tokio::test]
	async fn vss_read_write_remove_list_persist() {
		let vss_store = build_vss_store();
		do_read_write_remove_list_persist(&vss_store).await;
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
	async fn vss_read_write_remove_list_persist_in_runtime_context() {
		let vss_store = build_vss_store();
		do_read_write_remove_list_persist(&vss_store).await;
		drop(vss_store)
	}

	#[tokio::test]
	async fn vss_list_all_keys() {
		let store = build_vss_store();

		KVStore::write(&store, "ns_a", "sub_a", "key_a", vec![1u8]).await.unwrap();
		KVStore::write(&store, "ns_a", "sub_b", "key_b", vec![2u8]).await.unwrap();
		KVStore::write(&store, "ns_b", "", "key_c", vec![3u8]).await.unwrap();

		let mut keys = MigratableKVStore::list_all_keys(&store).await.unwrap();
		keys.sort();

		assert_eq!(
			keys,
			vec![
				("ns_a".to_string(), "sub_a".to_string(), "key_a".to_string()),
				("ns_a".to_string(), "sub_b".to_string(), "key_b".to_string()),
				("ns_b".to_string(), "".to_string(), "key_c".to_string()),
			]
		);
	}

	#[tokio::test]
	async fn vss_paginated_listing() {
		let store = build_vss_store();
		let ns = "test_paginated";
		let sub = "listing";
		let num_entries = 5;

		for i in 0..num_entries {
			let key = format!("key_{:04}", i);
			let data = vec![i as u8; 32];
			KVStore::write(&store, ns, sub, &key, data).await.unwrap();
		}

		let mut all_keys = Vec::new();
		let mut page_token = None;

		loop {
			let response =
				PaginatedKVStore::list_paginated(&store, ns, sub, page_token).await.unwrap();
			all_keys.extend(response.keys);
			match response.next_page_token {
				Some(token) => page_token = Some(token),
				_ => break,
			}
		}

		assert_eq!(all_keys.len(), num_entries);

		// Verify no duplicates
		let mut unique = all_keys.clone();
		unique.sort();
		unique.dedup();
		assert_eq!(unique.len(), num_entries);
	}

	#[tokio::test]
	async fn vss_paginated_empty_namespace() {
		let store = build_vss_store();
		let response =
			PaginatedKVStore::list_paginated(&store, "nonexistent", "ns", None).await.unwrap();
		assert!(response.keys.is_empty());
		assert!(response.next_page_token.is_none());
	}

	#[tokio::test]
	async fn vss_paginated_removal() {
		let store = build_vss_store();
		let ns = "test_paginated";
		let sub = "removal";

		KVStore::write(&store, ns, sub, "a", vec![1u8; 8]).await.unwrap();
		KVStore::write(&store, ns, sub, "b", vec![2u8; 8]).await.unwrap();
		KVStore::write(&store, ns, sub, "c", vec![3u8; 8]).await.unwrap();

		KVStore::remove(&store, ns, sub, "b", false).await.unwrap();

		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys.len(), 2);
		assert!(response.keys.contains(&"a".to_string()));
		assert!(!response.keys.contains(&"b".to_string()));
		assert!(response.keys.contains(&"c".to_string()));
	}

	#[tokio::test]
	async fn vss_paginated_namespace_isolation() {
		let store = build_vss_store();

		KVStore::write(&store, "ns_a", "sub", "key_1", vec![1u8; 8]).await.unwrap();
		KVStore::write(&store, "ns_a", "sub", "key_2", vec![2u8; 8]).await.unwrap();
		KVStore::write(&store, "ns_b", "sub", "key_3", vec![3u8; 8]).await.unwrap();

		let response = PaginatedKVStore::list_paginated(&store, "ns_a", "sub", None).await.unwrap();
		assert_eq!(response.keys.len(), 2);
		assert!(response.keys.contains(&"key_1".to_string()));
		assert!(response.keys.contains(&"key_2".to_string()));

		let response = PaginatedKVStore::list_paginated(&store, "ns_b", "sub", None).await.unwrap();
		assert_eq!(response.keys.len(), 1);
		assert!(response.keys.contains(&"key_3".to_string()));
	}

	#[tokio::test]
	async fn vss_reclaims_lock_after_overlapping_cleanups() {
		let store = build_vss_store();
		let locking_key = store.build_locking_key("namespace", "", "key");

		// Two overlapping operations on the same key reach their final cleanup while both still hold
		// a reference. The first cleanup must keep the entry for the second, which must remove it.
		let (first_lock_ref, _) = store.get_new_version_and_lock_ref(locking_key.clone());
		let (second_lock_ref, _) = store.get_new_version_and_lock_ref(locking_key.clone());
		store.inner.clean_locks(first_lock_ref, locking_key.clone());
		assert!(store.inner.locks.lock().unwrap().contains_key(&locking_key));
		store.inner.clean_locks(second_lock_ref, locking_key);
		assert!(store.inner.locks.lock().unwrap().is_empty());
	}
}
