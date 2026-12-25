// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use lightning::io::ErrorKind;
use lightning::ln::channelmanager::PaymentId;
use lightning::util::persist::KVStore;
use lightning_types::payment::PaymentHash;

use crate::builder::BuildError;
use crate::data_store::DataStoreReadError;
use crate::hex_utils;
use crate::io::{
	INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
	INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE, INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
	INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
};
use crate::logger::{log_error, LdkLogger, Logger};
use crate::payment::{PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus};
use crate::types::{ChannelManager, DynStore, PaymentStore};
use crate::Error;

const INBOUND_PAYMENT_HASH_INDEX_BACKFILL_VERSION: u8 = 1;

/// The result of looking up an inbound BOLT11 payment by its payment hash via
/// [`Node::inbound_payment_by_hash`].
///
/// [`Node::inbound_payment_by_hash`]: crate::Node::inbound_payment_by_hash
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum InboundPaymentLookup {
	/// A qualifying inbound BOLT11 payment for this hash has been claimed and persisted as
	/// [`PaymentStatus::Succeeded`].
	Claimed {
		/// The persisted payment details.
		details: PaymentDetails,
	},
	/// An inbound claim for this hash is currently in progress: `ChannelManager` still tracks a
	/// pending inbound HTLC, claim, or queued claim event before the payment record reaches
	/// [`PaymentStatus::Succeeded`].
	ClaimInProgress {
		/// The payment ID from the pre-claim barrier, or `None` when an inbound HTLC arrived in
		/// `ChannelManager` before a barrier was written.
		payment_id: Option<PaymentId>,
	},
	/// No claimed inbound BOLT11 payment, active barrier, or pending LDK inbound claim exists for
	/// this hash.
	None,
}

pub(crate) fn is_qualifying_inbound_bolt11_claim(
	payment: &PaymentDetails, payment_hash: &PaymentHash,
) -> bool {
	payment.direction == PaymentDirection::Inbound
		&& payment.status == PaymentStatus::Succeeded
		&& matches!(payment.kind, PaymentKind::Bolt11 { hash, .. } if hash == *payment_hash)
}

struct HashLruCache {
	capacity: NonZeroUsize,
	entries: HashMap<PaymentHash, (PaymentId, u64)>,
	recency: BTreeMap<u64, PaymentHash>,
	next_seq: u64,
}

impl HashLruCache {
	fn new(capacity: NonZeroUsize) -> Self {
		Self { capacity, entries: HashMap::new(), recency: BTreeMap::new(), next_seq: 0 }
	}

	fn take_seq(&mut self) -> u64 {
		let seq = self.next_seq;
		self.next_seq += 1;
		seq
	}

	fn get(&mut self, hash: &PaymentHash) -> Option<PaymentId> {
		let seq = self.take_seq();
		let (payment_id, prev_seq) = {
			let entry = self.entries.get_mut(hash)?;
			let prev_seq = entry.1;
			entry.1 = seq;
			(entry.0, prev_seq)
		};
		self.recency.remove(&prev_seq);
		self.recency.insert(seq, *hash);
		Some(payment_id)
	}

	fn insert(&mut self, hash: PaymentHash, payment_id: PaymentId) {
		let seq = self.take_seq();
		if let Some((_, prev_seq)) = self.entries.insert(hash, (payment_id, seq)) {
			self.recency.remove(&prev_seq);
		}
		self.recency.insert(seq, hash);

		while self.entries.len() > self.capacity.get() {
			let Some((_, evicted_hash)) = self.recency.pop_first() else { break };
			self.entries.remove(&evicted_hash);
		}
	}

	fn remove(&mut self, hash: &PaymentHash) {
		if let Some((_, seq)) = self.entries.remove(hash) {
			self.recency.remove(&seq);
		}
	}
}

/// Persistent `payment_hash -> PaymentId` index and pre-`claim_funds` barrier for inbound BOLT11
/// payments, backed by an LRU read-through cache over [`KVStore`] and serialized by `claim_lock`.
pub(crate) struct InboundPaymentHashIndex {
	kv_store: Arc<DynStore>,
	cache: Mutex<HashLruCache>,
	// Lock order: `claim_lock` -> `wallet.payment_stores` -> `event_queue` -> `payment_store` -> `ChannelManager`.
	claim_lock: tokio::sync::Mutex<()>,
	logger: Arc<Logger>,
}

impl InboundPaymentHashIndex {
	pub(crate) fn new(
		kv_store: Arc<DynStore>, capacity: NonZeroUsize, logger: Arc<Logger>,
	) -> Self {
		Self {
			kv_store,
			cache: Mutex::new(HashLruCache::new(capacity)),
			claim_lock: tokio::sync::Mutex::new(()),
			logger,
		}
	}

	pub(crate) async fn lock_claim(&self) -> tokio::sync::MutexGuard<'_, ()> {
		self.claim_lock.lock().await
	}

	pub(crate) async fn get_locked(
		&self, _claim_guard: &tokio::sync::MutexGuard<'_, ()>, payment_hash: &PaymentHash,
	) -> Result<Option<PaymentId>, DataStoreReadError> {
		if let Some(id) = self.cache.lock().expect("lock").get(payment_hash) {
			return Ok(Some(id));
		}

		let key = hex_utils::to_string(&payment_hash.0);
		let bytes = match KVStore::read(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&key,
		)
		.await
		{
			Ok(bytes) => bytes,
			Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to read inbound payment hash index key {}/{}/{}: {}",
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
					key,
					e
				);
				return Err(DataStoreReadError::from_io_error_kind(e.kind()));
			},
		};

		let id_bytes: [u8; 32] = bytes.try_into().map_err(|bad: Vec<u8>| {
			log_error!(
				self.logger,
				"Malformed inbound payment hash index value for {}/{}/{}: expected 32 bytes, got {}",
				INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				key,
				bad.len()
			);
			DataStoreReadError::Corrupt
		})?;
		let payment_id = PaymentId(id_bytes);
		self.cache.lock().expect("lock").insert(*payment_hash, payment_id);
		Ok(Some(payment_id))
	}

	pub(crate) async fn put_locked(
		&self, _claim_guard: &tokio::sync::MutexGuard<'_, ()>, payment_hash: &PaymentHash,
		payment_id: PaymentId,
	) -> Result<(), Error> {
		// Evict before writing so an ambiguous store error forces the next read through to KVStore.
		self.cache.lock().expect("lock").remove(payment_hash);
		let key = hex_utils::to_string(&payment_hash.0);
		KVStore::write(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&key,
			payment_id.0.to_vec(),
		)
		.await
		.map_err(|e| {
			log_error!(
				self.logger,
				"Failed to persist inbound payment hash index key {}/{}/{}: {}",
				INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				key,
				e
			);
			Error::PersistenceFailed
		})?;
		self.cache.lock().expect("lock").insert(*payment_hash, payment_id);
		Ok(())
	}

	pub(crate) async fn remove_locked(
		&self, _claim_guard: &tokio::sync::MutexGuard<'_, ()>, payment_hash: &PaymentHash,
	) -> Result<(), Error> {
		// Evict before removing so an ambiguous store error forces the next read through to KVStore.
		self.cache.lock().expect("lock").remove(payment_hash);
		let key = hex_utils::to_string(&payment_hash.0);
		KVStore::remove(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&key,
			false,
		)
		.await
		.map_err(|e| {
			log_error!(
				self.logger,
				"Failed to remove inbound payment hash index key {}/{}/{}: {}",
				INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				key,
				e
			);
			Error::PersistenceFailed
		})?;
		Ok(())
	}

	pub(crate) async fn record_if_not_claimed_locked(
		&self, claim_guard: &tokio::sync::MutexGuard<'_, ()>, payment_store: &PaymentStore,
		payment_hash: &PaymentHash, payment_id: PaymentId,
	) -> Result<(), Error> {
		if let Some(existing_id) = self
			.get_locked(claim_guard, payment_hash)
			.await
			.map_err(DataStoreReadError::into_persistence_error)?
		{
			if existing_id == payment_id {
				return Ok(());
			}
			if let Some(existing) = payment_store.get(&existing_id).await? {
				if is_qualifying_inbound_bolt11_claim(&existing, payment_hash) {
					return Ok(());
				}
			}
		}
		self.put_locked(claim_guard, payment_hash, payment_id).await
	}

	pub(crate) async fn remove_if_pointing_to_locked(
		&self, claim_guard: &tokio::sync::MutexGuard<'_, ()>, payment_hash: &PaymentHash,
		payment_id: PaymentId,
	) -> Result<(), Error> {
		if self
			.get_locked(claim_guard, payment_hash)
			.await
			.map_err(DataStoreReadError::into_persistence_error)?
			== Some(payment_id)
		{
			self.remove_locked(claim_guard, payment_hash).await?;
		}
		Ok(())
	}

	pub(crate) async fn lookup(
		&self, payment_store: &PaymentStore, channel_manager: &ChannelManager,
		payment_hash: &PaymentHash,
	) -> Result<InboundPaymentLookup, Error> {
		self.lookup_with_pending_check(payment_store, payment_hash, || {
			channel_manager.has_pending_inbound_payment(payment_hash)
		})
		.await
	}

	pub(crate) async fn lookup_with_pending_check<F>(
		&self, payment_store: &PaymentStore, payment_hash: &PaymentHash,
		has_pending_inbound_payment: F,
	) -> Result<InboundPaymentLookup, Error>
	where
		F: FnOnce() -> bool,
	{
		let claim_guard = self.lock_claim().await;

		let indexed_id = self
			.get_locked(&claim_guard, payment_hash)
			.await
			.map_err(DataStoreReadError::into_payment_error)?;
		if let Some(id) = indexed_id {
			if let Some(details) = payment_store
				.get_classified(&id)
				.await
				.map_err(DataStoreReadError::into_payment_error)?
			{
				if is_qualifying_inbound_bolt11_claim(&details, payment_hash) {
					return Ok(InboundPaymentLookup::Claimed { details });
				}
			}
		}

		let legacy_id = PaymentId(payment_hash.0);
		if indexed_id != Some(legacy_id) {
			if let Some(details) = payment_store
				.get_classified(&legacy_id)
				.await
				.map_err(DataStoreReadError::into_payment_error)?
			{
				if is_qualifying_inbound_bolt11_claim(&details, payment_hash) {
					return Ok(InboundPaymentLookup::Claimed { details });
				}
			}
		}

		if has_pending_inbound_payment() {
			return Ok(InboundPaymentLookup::ClaimInProgress { payment_id: indexed_id });
		}

		if indexed_id.is_some() {
			self.remove_locked(&claim_guard, payment_hash).await?;
		}

		Ok(InboundPaymentLookup::None)
	}

	pub(crate) async fn backfill_if_needed(
		&self, payment_store: &PaymentStore,
	) -> Result<(), BuildError> {
		let claim_guard = self.lock_claim().await;

		match KVStore::read(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
		)
		.await
		{
			Ok(bytes) if bytes == [INBOUND_PAYMENT_HASH_INDEX_BACKFILL_VERSION] => return Ok(()),
			Ok(bytes) => {
				log_error!(
					self.logger,
					"Unexpected inbound payment hash index backfill version bytes in {}/{}/{}: {:?}",
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
					bytes
				);
				return Err(BuildError::ReadFailed);
			},
			Err(e) if e.kind() == ErrorKind::NotFound => {},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to read inbound payment hash index backfill version {}/{}/{}: {}",
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
					e
				);
				return Err(BuildError::ReadFailed);
			},
		}

		let mut page_token = None;
		loop {
			let page = payment_store.list_page(page_token).await.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to list payments while backfilling inbound payment hash index: {}",
					e
				);
				BuildError::ReadFailed
			})?;
			for payment in page.objects {
				let PaymentKind::Bolt11 { hash, .. } = payment.kind else {
					continue;
				};
				if !is_qualifying_inbound_bolt11_claim(&payment, &hash) {
					continue;
				}
				let already_claimed = match self.get_locked(&claim_guard, &hash).await {
					Ok(Some(existing_id)) if existing_id == payment.id => true,
					Ok(Some(existing_id)) => {
						let existing = payment_store.get(&existing_id).await.map_err(|e| {
							log_error!(
								self.logger,
								"Failed to read payment {} while backfilling inbound payment hash index: {}",
								existing_id,
								e
							);
							BuildError::ReadFailed
						})?;
						existing
							.as_ref()
							.is_some_and(|p| is_qualifying_inbound_bolt11_claim(p, &hash))
					},
					Ok(None) => false,
					Err(e) => {
						log_error!(
							self.logger,
							"Failed to read inbound payment hash index while backfilling ID {}: {}",
							payment.id,
							e
						);
						return Err(BuildError::ReadFailed);
					},
				};
				if !already_claimed {
					self.put_locked(&claim_guard, &hash, payment.id).await.map_err(|e| {
						log_error!(
							self.logger,
							"Failed to backfill inbound payment hash index for ID {}: {}",
							payment.id,
							e
						);
						BuildError::WriteFailed
					})?;
				}
			}
			match page.next_page_token {
				Some(token) => page_token = Some(token),
				None => break,
			}
		}

		KVStore::write(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
			vec![INBOUND_PAYMENT_HASH_INDEX_BACKFILL_VERSION],
		)
		.await
		.map_err(|e| {
			log_error!(
				self.logger,
				"Failed to persist inbound payment hash index backfill version {}/{}/{}: {}",
				INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
				e
			);
			BuildError::WriteFailed
		})
	}
}

#[cfg(test)]
mod tests {
	use std::future::Future;
	use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
	use std::sync::Arc;

	use lightning::io;
	use lightning::offers::offer::OfferId;
	use lightning::util::persist::{KVStore, PageToken, PaginatedKVStore, PaginatedListResponse};
	use lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};

	use super::*;
	use crate::data_store::KeepLeastRecentlyUsed;
	use crate::io::test_utils::InMemoryStore;
	use crate::io::{
		PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
	};
	use crate::logger::Logger;
	use crate::types::DynStoreWrapper;

	#[derive(Clone)]
	struct FailingStore {
		inner: Arc<InMemoryStore>,
		fail_reads: Arc<AtomicBool>,
		read_errors: Arc<Mutex<HashMap<(String, String), ErrorKind>>>,
		fail_index_writes: Arc<AtomicBool>,
		fail_version_writes: Arc<AtomicBool>,
		fail_removes: Arc<AtomicBool>,
		payment_list_calls: Arc<AtomicUsize>,
	}

	impl FailingStore {
		fn new() -> Self {
			Self {
				inner: Arc::new(InMemoryStore::new()),
				fail_reads: Arc::new(AtomicBool::new(false)),
				read_errors: Arc::new(Mutex::new(HashMap::new())),
				fail_index_writes: Arc::new(AtomicBool::new(false)),
				fail_version_writes: Arc::new(AtomicBool::new(false)),
				fail_removes: Arc::new(AtomicBool::new(false)),
				payment_list_calls: Arc::new(AtomicUsize::new(0)),
			}
		}

		fn fail_read(&self, primary_namespace: &str, key: &str, kind: ErrorKind) {
			self.read_errors
				.lock()
				.expect("lock")
				.insert((primary_namespace.to_string(), key.to_string()), kind);
		}

		fn clear_read_errors(&self) {
			self.read_errors.lock().expect("lock").clear();
		}
	}

	impl KVStore for FailingStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, io::Error>> + Send + 'static {
			let fail = self.fail_reads.load(Ordering::SeqCst);
			let read_error = self
				.read_errors
				.lock()
				.expect("lock")
				.get(&(primary_namespace.to_string(), key.to_string()))
				.copied();
			let inner = Arc::clone(&self.inner);
			let primary = primary_namespace.to_string();
			let secondary = secondary_namespace.to_string();
			let key = key.to_string();
			async move {
				if let Some(kind) = read_error {
					return Err(io::Error::new(kind, "injected read error"));
				}
				if fail {
					return Err(io::Error::new(io::ErrorKind::Other, "injected read failure"));
				}
				inner.read(&primary, &secondary, &key).await
			}
		}

		fn write(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
		) -> impl Future<Output = Result<(), io::Error>> + Send + 'static {
			let fail_index = primary_namespace == INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE
				&& self.fail_index_writes.load(Ordering::SeqCst);
			let fail_version = primary_namespace == INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE
				&& secondary_namespace == INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE
				&& key == INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY
				&& self.fail_version_writes.load(Ordering::SeqCst);
			let fail = fail_index || fail_version;
			let inner = Arc::clone(&self.inner);
			let primary = primary_namespace.to_string();
			let secondary = secondary_namespace.to_string();
			let key = key.to_string();
			async move {
				if fail {
					return Err(io::Error::new(io::ErrorKind::Other, "injected write failure"));
				}
				inner.write(&primary, &secondary, &key, buf).await
			}
		}

		fn remove(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
		) -> impl Future<Output = Result<(), io::Error>> + Send + 'static {
			let fail = self.fail_removes.load(Ordering::SeqCst);
			let inner = Arc::clone(&self.inner);
			let primary = primary_namespace.to_string();
			let secondary = secondary_namespace.to_string();
			let key = key.to_string();
			async move {
				if fail {
					return Err(io::Error::new(io::ErrorKind::Other, "injected remove failure"));
				}
				inner.remove(&primary, &secondary, &key, lazy).await
			}
		}

		fn list(
			&self, primary_namespace: &str, secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, io::Error>> + Send + 'static {
			self.inner.list(primary_namespace, secondary_namespace)
		}
	}

	impl PaginatedKVStore for FailingStore {
		fn list_paginated(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + Send + 'static {
			if primary_namespace == PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE {
				self.payment_list_calls.fetch_add(1, Ordering::SeqCst);
			}
			self.inner.list_paginated(primary_namespace, secondary_namespace, page_token)
		}
	}

	fn make_stores(
		capacity: usize,
	) -> (FailingStore, Arc<PaymentStore>, Arc<InboundPaymentHashIndex>) {
		let store = FailingStore::new();
		let dyn_store: Arc<DynStore> = Arc::new(DynStoreWrapper(store.clone()));
		let logger = Arc::new(Logger::new_log_facade());
		let payment_store = Arc::new(PaymentStore::new(
			Vec::new(),
			KeepLeastRecentlyUsed::new(NonZeroUsize::new(16).unwrap()),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::clone(&dyn_store),
			Arc::clone(&logger),
		));
		let index = Arc::new(InboundPaymentHashIndex::new(
			dyn_store,
			NonZeroUsize::new(capacity).unwrap(),
			logger,
		));
		(store, payment_store, index)
	}

	async fn seed_index_entry(store: &FailingStore, hash: &PaymentHash, id: PaymentId) {
		KVStore::write(
			store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&hash.0),
			id.0.to_vec(),
		)
		.await
		.unwrap();
	}

	fn bolt11_payment(
		id: PaymentId, hash: PaymentHash, direction: PaymentDirection, status: PaymentStatus,
	) -> PaymentDetails {
		PaymentDetails::new(
			id,
			PaymentKind::Bolt11 {
				hash,
				preimage: Some(PaymentPreimage([7; 32])),
				secret: Some(PaymentSecret([8; 32])),
				counterparty_skimmed_fee_msat: None,
			},
			Some(50_000),
			None,
			direction,
			status,
		)
	}

	#[tokio::test]
	async fn lookup_matches_only_qualifying_inbound_bolt11_succeeded() {
		let (raw_store, payment_store, index) = make_stores(8);
		let hash = PaymentHash([1; 32]);
		let id = PaymentId([2; 32]);

		let non_qualifying = [
			bolt11_payment(id, hash, PaymentDirection::Outbound, PaymentStatus::Succeeded),
			bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Pending),
			bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Failed),
			bolt11_payment(
				id,
				PaymentHash([9; 32]),
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			),
			PaymentDetails::new(
				id,
				PaymentKind::Spontaneous { hash, preimage: Some(PaymentPreimage([7; 32])) },
				Some(50_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			),
		];

		for payment in non_qualifying {
			payment_store.insert(payment).await.unwrap();
			seed_index_entry(&raw_store, &hash, id).await;

			let in_progress =
				index.lookup_with_pending_check(&payment_store, &hash, || true).await.unwrap();
			assert_eq!(in_progress, InboundPaymentLookup::ClaimInProgress { payment_id: Some(id) });

			let reconciled =
				index.lookup_with_pending_check(&payment_store, &hash, || false).await.unwrap();
			assert_eq!(reconciled, InboundPaymentLookup::None);
		}

		let qualifying =
			bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Succeeded);
		payment_store.insert(qualifying.clone()).await.unwrap();
		seed_index_entry(&raw_store, &hash, id).await;

		let claimed =
			index.lookup_with_pending_check(&payment_store, &hash, || false).await.unwrap();
		assert_eq!(claimed, InboundPaymentLookup::Claimed { details: qualifying });
	}

	#[tokio::test]
	async fn lookup_uses_legacy_probe_and_reconciles_stale_barrier() {
		let (raw_store, payment_store, index) = make_stores(8);
		let legacy_hash = PaymentHash([3; 32]);
		let legacy_id = PaymentId(legacy_hash.0);
		let legacy_payment = bolt11_payment(
			legacy_id,
			legacy_hash,
			PaymentDirection::Inbound,
			PaymentStatus::Succeeded,
		);
		payment_store.insert(legacy_payment.clone()).await.unwrap();

		let res =
			index.lookup_with_pending_check(&payment_store, &legacy_hash, || false).await.unwrap();
		assert_eq!(res, InboundPaymentLookup::Claimed { details: legacy_payment });

		let fresh_hash = PaymentHash([4; 32]);
		let res =
			index.lookup_with_pending_check(&payment_store, &fresh_hash, || true).await.unwrap();
		assert_eq!(res, InboundPaymentLookup::ClaimInProgress { payment_id: None });

		let stale_id = PaymentId([5; 32]);
		seed_index_entry(&raw_store, &fresh_hash, stale_id).await;

		raw_store.fail_removes.store(true, Ordering::SeqCst);
		let err = index
			.lookup_with_pending_check(&payment_store, &fresh_hash, || false)
			.await
			.unwrap_err();
		assert_eq!(err, Error::PersistenceFailed);
		raw_store.fail_removes.store(false, Ordering::SeqCst);

		let res =
			index.lookup_with_pending_check(&payment_store, &fresh_hash, || false).await.unwrap();
		assert_eq!(res, InboundPaymentLookup::None);

		let key = hex_utils::to_string(&fresh_hash.0);
		let read_err = KVStore::read(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&key,
		)
		.await
		.unwrap_err();
		assert_eq!(read_err.kind(), ErrorKind::NotFound);
	}

	#[tokio::test]
	async fn lru_eviction_reads_through_and_errors_fail_closed() {
		let (raw_store, payment_store, index) = make_stores(1);
		let h1 = PaymentHash([10; 32]);
		let id1 = PaymentId([11; 32]);
		let h2 = PaymentHash([12; 32]);
		let id2 = PaymentId([13; 32]);

		let p1 = bolt11_payment(id1, h1, PaymentDirection::Inbound, PaymentStatus::Succeeded);
		let p2 = bolt11_payment(id2, h2, PaymentDirection::Inbound, PaymentStatus::Succeeded);
		payment_store.insert(p1.clone()).await.unwrap();
		payment_store.insert(p2.clone()).await.unwrap();

		seed_index_entry(&raw_store, &h1, id1).await;
		seed_index_entry(&raw_store, &h2, id2).await;

		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &h1, || false).await.unwrap(),
			InboundPaymentLookup::Claimed { details: p1.clone() }
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &h2, || false).await.unwrap(),
			InboundPaymentLookup::Claimed { details: p2.clone() }
		);

		raw_store.fail_reads.store(true, Ordering::SeqCst);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &h2, || false).await.unwrap(),
			InboundPaymentLookup::Claimed { details: p2 }
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &h1, || false).await.unwrap_err(),
			Error::PersistenceFailed
		);
		raw_store.fail_reads.store(false, Ordering::SeqCst);

		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &h1, || false).await.unwrap(),
			InboundPaymentLookup::Claimed { details: p1 }
		);

		let h3 = PaymentHash([14; 32]);
		raw_store.fail_reads.store(true, Ordering::SeqCst);
		let err = index.lookup_with_pending_check(&payment_store, &h3, || false).await.unwrap_err();
		assert_eq!(err, Error::PersistenceFailed);
		raw_store.fail_reads.store(false, Ordering::SeqCst);

		KVStore::write(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&h3.0),
			vec![1, 2, 3],
		)
		.await
		.unwrap();
		let err = index.lookup_with_pending_check(&payment_store, &h3, || false).await.unwrap_err();
		assert_eq!(err, Error::CorruptPaymentRecord);
	}

	#[tokio::test]
	async fn remove_if_pointing_to_only_removes_matching_payment_id() {
		let (raw_store, _, index) = make_stores(8);
		let hash = PaymentHash([20; 32]);
		let id_a = PaymentId([21; 32]);
		let id_b = PaymentId([22; 32]);

		seed_index_entry(&raw_store, &hash, id_b).await;

		let guard = index.lock_claim().await;
		index.remove_if_pointing_to_locked(&guard, &hash, id_a).await.unwrap();
		assert_eq!(index.get_locked(&guard, &hash).await.unwrap(), Some(id_b));

		index.remove_if_pointing_to_locked(&guard, &hash, id_b).await.unwrap();
		assert_eq!(index.get_locked(&guard, &hash).await.unwrap(), None);
	}

	#[tokio::test]
	async fn record_if_not_claimed_preserves_claimed_and_overwrites_stale() {
		let (_, payment_store, index) = make_stores(8);
		let hash = PaymentHash([20; 32]);
		let id_a = PaymentId([21; 32]);
		let id_b = PaymentId([22; 32]);
		let id_c = PaymentId([23; 32]);

		payment_store
			.insert(bolt11_payment(id_a, hash, PaymentDirection::Inbound, PaymentStatus::Pending))
			.await
			.unwrap();
		let guard = index.lock_claim().await;
		index.record_if_not_claimed_locked(&guard, &payment_store, &hash, id_a).await.unwrap();
		assert_eq!(index.get_locked(&guard, &hash).await.unwrap(), Some(id_a));

		index.record_if_not_claimed_locked(&guard, &payment_store, &hash, id_b).await.unwrap();
		assert_eq!(index.get_locked(&guard, &hash).await.unwrap(), Some(id_b));

		payment_store
			.insert(bolt11_payment(id_b, hash, PaymentDirection::Inbound, PaymentStatus::Succeeded))
			.await
			.unwrap();
		index.record_if_not_claimed_locked(&guard, &payment_store, &hash, id_c).await.unwrap();
		assert_eq!(index.get_locked(&guard, &hash).await.unwrap(), Some(id_b));
	}

	#[tokio::test]
	async fn backfill_indexes_only_qualifying_records_and_runs_once() {
		let (raw_store, payment_store, index) = make_stores(16);

		let q1_hash = PaymentHash([31; 32]);
		let q1_id = PaymentId([41; 32]);
		let q1 =
			bolt11_payment(q1_id, q1_hash, PaymentDirection::Inbound, PaymentStatus::Succeeded);
		payment_store.insert(q1.clone()).await.unwrap();

		let out_hash = PaymentHash([32; 32]);
		payment_store
			.insert(bolt11_payment(
				PaymentId([42; 32]),
				out_hash,
				PaymentDirection::Outbound,
				PaymentStatus::Succeeded,
			))
			.await
			.unwrap();

		let pending_hash = PaymentHash([33; 32]);
		payment_store
			.insert(bolt11_payment(
				PaymentId([43; 32]),
				pending_hash,
				PaymentDirection::Inbound,
				PaymentStatus::Pending,
			))
			.await
			.unwrap();

		let failed_hash = PaymentHash([34; 32]);
		payment_store
			.insert(bolt11_payment(
				PaymentId([44; 32]),
				failed_hash,
				PaymentDirection::Inbound,
				PaymentStatus::Failed,
			))
			.await
			.unwrap();

		let spont_hash = PaymentHash([35; 32]);
		payment_store
			.insert(PaymentDetails::new(
				PaymentId([45; 32]),
				PaymentKind::Spontaneous {
					hash: spont_hash,
					preimage: Some(PaymentPreimage([7; 32])),
				},
				Some(50_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			))
			.await
			.unwrap();

		let bolt12_hash = PaymentHash([36; 32]);
		payment_store
			.insert(PaymentDetails::new(
				PaymentId([46; 32]),
				PaymentKind::Bolt12Offer {
					hash: Some(bolt12_hash),
					preimage: Some(PaymentPreimage([7; 32])),
					secret: Some(PaymentSecret([8; 32])),
					offer_id: OfferId([9; 32]),
					payer_note: None,
					quantity: None,
					counterparty_skimmed_fee_msat: None,
				},
				Some(50_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			))
			.await
			.unwrap();

		let mut extra_qualifying = Vec::new();
		for i in 0u8..55 {
			let mut h = [0x90; 32];
			h[0] = i;
			let mut id = [0xa0; 32];
			id[0] = i;
			let p = bolt11_payment(
				PaymentId(id),
				PaymentHash(h),
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			);
			payment_store.insert(p.clone()).await.unwrap();
			extra_qualifying.push((PaymentHash(h), p));
		}

		raw_store.fail_reads.store(true, Ordering::SeqCst);
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));
		raw_store.fail_reads.store(false, Ordering::SeqCst);

		KVStore::write(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&q1_hash.0),
			vec![1, 2, 3],
		)
		.await
		.unwrap();
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));
		KVStore::remove(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&q1_hash.0),
			false,
		)
		.await
		.unwrap();

		raw_store.fail_index_writes.store(true, Ordering::SeqCst);
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::WriteFailed));
		raw_store.fail_index_writes.store(false, Ordering::SeqCst);

		raw_store.fail_version_writes.store(true, Ordering::SeqCst);
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::WriteFailed));
		raw_store.fail_version_writes.store(false, Ordering::SeqCst);

		raw_store.payment_list_calls.store(0, Ordering::SeqCst);
		index.backfill_if_needed(&payment_store).await.unwrap();
		assert!(raw_store.payment_list_calls.load(Ordering::SeqCst) >= 2);

		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &q1_hash, || false).await.unwrap(),
			InboundPaymentLookup::Claimed { details: q1 }
		);
		for (h, expected) in extra_qualifying {
			assert_eq!(
				index.lookup_with_pending_check(&payment_store, &h, || false).await.unwrap(),
				InboundPaymentLookup::Claimed { details: expected }
			);
		}
		for non_qualifying_hash in [out_hash, pending_hash, failed_hash, spont_hash, bolt12_hash] {
			let err = KVStore::read(
				&raw_store,
				INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
				INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
				&hex_utils::to_string(&non_qualifying_hash.0),
			)
			.await
			.unwrap_err();
			assert_eq!(err.kind(), ErrorKind::NotFound);
		}

		let q2_hash = PaymentHash([37; 32]);
		payment_store
			.insert(bolt11_payment(
				PaymentId([47; 32]),
				q2_hash,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			))
			.await
			.unwrap();
		raw_store.payment_list_calls.store(0, Ordering::SeqCst);
		index.backfill_if_needed(&payment_store).await.unwrap();
		assert_eq!(raw_store.payment_list_calls.load(Ordering::SeqCst), 0);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &q2_hash, || false).await.unwrap(),
			InboundPaymentLookup::None
		);

		KVStore::write(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY,
			vec![99],
		)
		.await
		.unwrap();
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));
	}

	#[test]
	fn builder_runs_backfill_before_returning_node() {
		use crate::config::Config;
		use crate::entropy::NodeEntropy;
		use crate::Builder;

		let store = FailingStore::new();
		let dyn_store: Arc<DynStore> = Arc::new(DynStoreWrapper(store.clone()));
		let logger = Arc::new(Logger::new_log_facade());
		let payment_store = PaymentStore::new(
			Vec::new(),
			KeepLeastRecentlyUsed::new(NonZeroUsize::new(16).unwrap()),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			dyn_store,
			logger,
		);

		let hash = PaymentHash([51; 32]);
		let id = PaymentId([52; 32]);
		let payment = bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Succeeded);
		let rt = tokio::runtime::Runtime::new().unwrap();
		rt.block_on(payment_store.insert(payment.clone())).unwrap();
		drop(rt);

		let mut config = Config::default();
		config.network = bitcoin::Network::Regtest;
		let mut builder = Builder::from_config(config);
		builder.set_log_facade_logger();
		#[cfg(not(feature = "uniffi"))]
		let entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).unwrap();

		let node = builder.build_with_store(entropy, store).unwrap();
		assert_eq!(
			node.inbound_payment_by_hash(&hash).unwrap(),
			InboundPaymentLookup::Claimed { details: payment }
		);
	}

	#[tokio::test]
	async fn lookup_classifies_corrupt_sources_while_mutation_paths_flatten() {
		let (raw_store, payment_store, index) = make_stores(8);
		let corrupt_index_hash = PaymentHash([60; 32]);
		let corrupt_index_key = hex_utils::to_string(&corrupt_index_hash.0);
		KVStore::write(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&corrupt_index_key,
			vec![1, 2, 3],
		)
		.await
		.unwrap();
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &corrupt_index_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		let guard = index.lock_claim().await;
		assert_eq!(
			index
				.record_if_not_claimed_locked(
					&guard,
					&payment_store,
					&corrupt_index_hash,
					PaymentId([61; 32])
				)
				.await,
			Err(Error::PersistenceFailed)
		);
		assert_eq!(
			index
				.remove_if_pointing_to_locked(&guard, &corrupt_index_hash, PaymentId([61; 32]))
				.await,
			Err(Error::PersistenceFailed)
		);
		drop(guard);

		let invalid_index_hash = PaymentHash([62; 32]);
		let invalid_index_key = hex_utils::to_string(&invalid_index_hash.0);
		raw_store.fail_read(
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			&invalid_index_key,
			ErrorKind::InvalidData,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &invalid_index_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		let guard = index.lock_claim().await;
		assert_eq!(
			index
				.record_if_not_claimed_locked(
					&guard,
					&payment_store,
					&invalid_index_hash,
					PaymentId([63; 32])
				)
				.await,
			Err(Error::PersistenceFailed)
		);
		assert_eq!(
			index
				.remove_if_pointing_to_locked(&guard, &invalid_index_hash, PaymentId([63; 32]))
				.await,
			Err(Error::PersistenceFailed)
		);
		drop(guard);
		raw_store.clear_read_errors();

		let bad_indexed_hash = PaymentHash([64; 32]);
		let bad_indexed_id = PaymentId([65; 32]);
		let bad_indexed_key = hex_utils::to_string(&bad_indexed_id.0);
		seed_index_entry(&raw_store, &bad_indexed_hash, bad_indexed_id).await;
		KVStore::write(
			&raw_store,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
			&bad_indexed_key,
			vec![0xff; 4],
		)
		.await
		.unwrap();
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &bad_indexed_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		let guard = index.lock_claim().await;
		assert_eq!(
			index
				.record_if_not_claimed_locked(
					&guard,
					&payment_store,
					&bad_indexed_hash,
					PaymentId([66; 32])
				)
				.await,
			Err(Error::PersistenceFailed)
		);
		drop(guard);

		let invalid_indexed_hash = PaymentHash([67; 32]);
		let invalid_indexed_id = PaymentId([68; 32]);
		let invalid_indexed_key = hex_utils::to_string(&invalid_indexed_id.0);
		seed_index_entry(&raw_store, &invalid_indexed_hash, invalid_indexed_id).await;
		raw_store.fail_read(
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			&invalid_indexed_key,
			ErrorKind::InvalidData,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &invalid_indexed_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		let guard = index.lock_claim().await;
		assert_eq!(
			index
				.record_if_not_claimed_locked(
					&guard,
					&payment_store,
					&invalid_indexed_hash,
					PaymentId([69; 32])
				)
				.await,
			Err(Error::PersistenceFailed)
		);
		drop(guard);
		raw_store.clear_read_errors();

		let bad_legacy_hash = PaymentHash([70; 32]);
		let bad_legacy_key = hex_utils::to_string(&bad_legacy_hash.0);
		KVStore::write(
			&raw_store,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
			&bad_legacy_key,
			vec![0xaa; 4],
		)
		.await
		.unwrap();
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &bad_legacy_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		seed_index_entry(&raw_store, &bad_legacy_hash, PaymentId([71; 32])).await;
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &bad_legacy_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);

		let invalid_legacy_hash = PaymentHash([72; 32]);
		let invalid_legacy_key = hex_utils::to_string(&invalid_legacy_hash.0);
		raw_store.fail_read(
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			&invalid_legacy_key,
			ErrorKind::InvalidData,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &invalid_legacy_hash, || false).await,
			Err(Error::CorruptPaymentRecord)
		);
		raw_store.clear_read_errors();

		let other_hash = PaymentHash([73; 32]);
		let other_key = hex_utils::to_string(&other_hash.0);
		raw_store.fail_read(
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			&other_key,
			ErrorKind::Other,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &other_hash, || false).await,
			Err(Error::PersistenceFailed)
		);
		raw_store.clear_read_errors();

		let other_indexed_hash = PaymentHash([74; 32]);
		let other_indexed_id = PaymentId([75; 32]);
		seed_index_entry(&raw_store, &other_indexed_hash, other_indexed_id).await;
		raw_store.fail_read(
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			&hex_utils::to_string(&other_indexed_id.0),
			ErrorKind::Other,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &other_indexed_hash, || false).await,
			Err(Error::PersistenceFailed)
		);
		raw_store.clear_read_errors();

		let other_legacy_hash = PaymentHash([76; 32]);
		raw_store.fail_read(
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			&hex_utils::to_string(&other_legacy_hash.0),
			ErrorKind::Other,
		);
		assert_eq!(
			index.lookup_with_pending_check(&payment_store, &other_legacy_hash, || false).await,
			Err(Error::PersistenceFailed)
		);
	}

	#[tokio::test]
	async fn backfill_fails_with_read_failed_on_corrupt_entries() {
		let (raw_store, payment_store, index) = make_stores(8);
		let hash = PaymentHash([80; 32]);
		let id = PaymentId([81; 32]);
		let hash_key = hex_utils::to_string(&hash.0);
		payment_store
			.insert(bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Succeeded))
			.await
			.unwrap();

		KVStore::write(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hash_key,
			vec![1, 2, 3],
		)
		.await
		.unwrap();
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));

		KVStore::remove(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hash_key,
			false,
		)
		.await
		.unwrap();
		raw_store.fail_read(
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			&hash_key,
			ErrorKind::InvalidData,
		);
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));
		raw_store.clear_read_errors();

		let corrupt_existing_id = PaymentId([82; 32]);
		seed_index_entry(&raw_store, &hash, corrupt_existing_id).await;
		KVStore::write(
			&raw_store,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&corrupt_existing_id.0),
			vec![0xff; 4],
		)
		.await
		.unwrap();
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));

		let (raw_store, payment_store, index) = make_stores(8);
		KVStore::write(
			&raw_store,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&PaymentId([83; 32]).0),
			vec![0xee; 4],
		)
		.await
		.unwrap();
		assert_eq!(index.backfill_if_needed(&payment_store).await, Err(BuildError::ReadFailed));
	}
}
