// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use lightning::io::ErrorKind;
use lightning::ln::channelmanager::PaymentId;
use lightning::util::persist::KVStore;
use lightning_types::payment::PaymentHash;

use crate::builder::BuildError;
use crate::data_store::{DataStoreReadError, PeekRead};
use crate::hex_utils;
use crate::io::utils::process_kv_store_reads;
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

/// The result for one payment hash in [`Node::inbound_payments_by_hash`].
///
/// [`Node::inbound_payments_by_hash`]: crate::Node::inbound_payments_by_hash
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundPaymentBatchItem {
	/// The index entry or a payment record checked for this hash could not be decrypted or
	/// decoded (matching [`Error::CorruptPaymentRecord`] on [`Node::inbound_payment_by_hash`]).
	///
	/// [`Node::inbound_payment_by_hash`]: crate::Node::inbound_payment_by_hash
	CorruptRecord,
	/// The lookup succeeded for this payment hash.
	Lookup(InboundPaymentLookup),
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

	/// Like [`Self::get`], without marking the entry as used.
	fn peek(&self, hash: &PaymentHash) -> Option<PaymentId> {
		self.entries.get(hash).map(|&(payment_id, _)| payment_id)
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

/// The payment records that can show `payment_hash` as claimed, in the order they are decisive.
fn claim_candidates(
	payment_hash: &PaymentHash, indexed_id: Option<PaymentId>,
) -> impl Iterator<Item = PaymentId> {
	let legacy_id = PaymentId(payment_hash.0);
	indexed_id.into_iter().chain((indexed_id != Some(legacy_id)).then_some(legacy_id))
}

/// Decides one hash from reads taken under `claim_lock`. `payments` must hold every one of its
/// [`claim_candidates`].
fn classify_locked_reads<F: Fn(&PaymentHash) -> bool>(
	payment_hash: &PaymentHash, indexed_id: Option<PaymentId>,
	payments: &HashMap<PaymentId, PeekRead<PaymentDetails>>, has_pending_inbound_payment: &F,
) -> InboundPaymentBatchItem {
	for id in claim_candidates(payment_hash, indexed_id) {
		match &payments[&id] {
			PeekRead::Corrupt => return InboundPaymentBatchItem::CorruptRecord,
			PeekRead::Found(details)
				if is_qualifying_inbound_bolt11_claim(details, payment_hash) =>
			{
				let details = details.clone();
				return InboundPaymentBatchItem::Lookup(InboundPaymentLookup::Claimed { details });
			},
			PeekRead::Found(_) | PeekRead::Absent => {},
		}
	}

	InboundPaymentBatchItem::Lookup(if has_pending_inbound_payment(payment_hash) {
		InboundPaymentLookup::ClaimInProgress { payment_id: indexed_id }
	} else {
		InboundPaymentLookup::None
	})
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

	/// Reads the entries for `hashes` concurrently without filling the cache or touching its
	/// recency, and without requiring `claim_lock`.
	async fn peek_many(
		&self, hashes: &[PaymentHash],
	) -> Result<HashMap<PaymentHash, PeekRead<PaymentId>>, Error> {
		let mut seen = HashSet::with_capacity(hashes.len());
		let unique_hashes: Vec<PaymentHash> =
			hashes.iter().copied().filter(|hash| seen.insert(*hash)).collect();

		let mut slots: Vec<PeekRead<PaymentId>> = Vec::with_capacity(unique_hashes.len());
		let mut missing = Vec::new();
		{
			let locked_cache = self.cache.lock().expect("lock");
			for (idx, hash) in unique_hashes.iter().enumerate() {
				match locked_cache.peek(hash) {
					Some(payment_id) => slots.push(PeekRead::Found(payment_id)),
					None => {
						// Also the placeholder for a slot the reads below overwrite.
						slots.push(PeekRead::Absent);
						missing.push((idx, hex_utils::to_string(&hash.0)));
					},
				}
			}
		}

		process_kv_store_reads(
			&*self.kv_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			missing,
			|idx: usize, key, read_res| {
				slots[idx] = match read_res {
					Ok(bytes) => match <[u8; 32]>::try_from(bytes) {
						Ok(id_bytes) => PeekRead::Found(PaymentId(id_bytes)),
						Err(bad) => {
							log_error!(
								self.logger,
								"Malformed inbound payment hash index value for {}/{}/{}: expected 32 bytes, got {}",
								INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
								INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
								key,
								bad.len()
							);
							PeekRead::Corrupt
						},
					},
					Err(e) if e.kind() == ErrorKind::NotFound => PeekRead::Absent,
					Err(e) => {
						log_error!(
							self.logger,
							"Failed to read inbound payment hash index key {}/{}/{}: {}",
							INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
							INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
							key,
							e
						);
						match DataStoreReadError::from_io_error_kind(e.kind()) {
							DataStoreReadError::Corrupt => PeekRead::Corrupt,
							DataStoreReadError::PersistenceFailed => {
								return Err(Error::PersistenceFailed)
							},
						}
					},
				};
				Ok(())
			},
			|e| {
				log_error!(
					self.logger,
					"Failed to join inbound payment hash index read task: {}",
					e
				);
				Error::PersistenceFailed
			},
		)
		.await?;

		Ok(unique_hashes.into_iter().zip(slots).collect())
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

	/// The read-only, batched form of [`Self::lookup`]: returns one item per element of
	/// `payment_hashes`, in order, and leaves dangling barriers in place.
	pub(crate) async fn lookup_many(
		&self, payment_store: &PaymentStore, channel_manager: &ChannelManager,
		payment_hashes: &[PaymentHash],
	) -> Result<Vec<InboundPaymentBatchItem>, Error> {
		self.lookup_many_with_pending_check(payment_store, payment_hashes, |hash| {
			channel_manager.has_pending_inbound_payment(hash)
		})
		.await
	}

	async fn lookup_many_with_pending_check<F>(
		&self, payment_store: &PaymentStore, payment_hashes: &[PaymentHash],
		has_pending_inbound_payment: F,
	) -> Result<Vec<InboundPaymentBatchItem>, Error>
	where
		F: Fn(&PaymentHash) -> bool,
	{
		if payment_hashes.is_empty() {
			return Ok(Vec::new());
		}

		// Without `claim_lock` only `Claimed` can be concluded: a record seen as claimed did
		// qualify during this call, while any miss may predate an in-progress claim.
		let index_reads = self.peek_many(payment_hashes).await?;
		let indexed_ids: Vec<PaymentId> = index_reads
			.values()
			.filter_map(|read| match read {
				PeekRead::Found(id) => Some(*id),
				PeekRead::Absent | PeekRead::Corrupt => None,
			})
			.collect();
		let payment_reads = payment_store.peek_many_classified(&indexed_ids).await?;

		let mut resolved = HashMap::with_capacity(index_reads.len());
		let mut unresolved = Vec::new();
		for (hash, index_read) in index_reads {
			let claimed = match index_read {
				PeekRead::Found(id) => match &payment_reads[&id] {
					PeekRead::Found(details)
						if is_qualifying_inbound_bolt11_claim(details, &hash) =>
					{
						Some(details.clone())
					},
					PeekRead::Found(_) | PeekRead::Absent | PeekRead::Corrupt => None,
				},
				PeekRead::Absent | PeekRead::Corrupt => None,
			};
			match claimed {
				Some(details) => {
					let lookup = InboundPaymentLookup::Claimed { details };
					resolved.insert(hash, InboundPaymentBatchItem::Lookup(lookup));
				},
				None => unresolved.push(hash),
			}
		}

		if !unresolved.is_empty() {
			// Every read below is fresh: a claim may have landed since the reads above.
			let _claim_guard = self.lock_claim().await;
			let index_reads = self.peek_many(&unresolved).await?;

			let mut indexed = Vec::with_capacity(unresolved.len());
			for (hash, index_read) in index_reads {
				match index_read {
					PeekRead::Found(id) => indexed.push((hash, Some(id))),
					PeekRead::Absent => indexed.push((hash, None)),
					PeekRead::Corrupt => {
						resolved.insert(hash, InboundPaymentBatchItem::CorruptRecord);
					},
				}
			}

			let candidate_ids: Vec<PaymentId> =
				indexed.iter().flat_map(|(hash, id)| claim_candidates(hash, *id)).collect();
			let payment_reads = payment_store.peek_many_classified(&candidate_ids).await?;
			for (hash, indexed_id) in indexed {
				let item = classify_locked_reads(
					&hash,
					indexed_id,
					&payment_reads,
					&has_pending_inbound_payment,
				);
				resolved.insert(hash, item);
			}
		}

		Ok(payment_hashes.iter().map(|hash| resolved[hash].clone()).collect())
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
	use std::time::Duration;

	use lightning::io;
	use lightning::offers::offer::OfferId;
	use lightning::util::persist::{KVStore, PageToken, PaginatedKVStore, PaginatedListResponse};
	use lightning_types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};
	use tokio::sync::Notify;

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
		read_gates: Arc<Mutex<HashMap<(String, String), ReadGate>>>,
		reads: Arc<AtomicUsize>,
	}

	/// Holds one read after it has taken its value, so the caller sees it as of `entered`.
	#[derive(Clone, Default)]
	struct ReadGate {
		entered: Arc<Notify>,
		release: Arc<Notify>,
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
				read_gates: Arc::new(Mutex::new(HashMap::new())),
				reads: Arc::new(AtomicUsize::new(0)),
			}
		}

		/// Gates the next read of `key`, and only that one.
		fn gate_read(&self, primary_namespace: &str, key: &str) -> ReadGate {
			let gate = ReadGate::default();
			self.read_gates
				.lock()
				.expect("lock")
				.insert((primary_namespace.to_string(), key.to_string()), gate.clone());
			gate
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
			self.reads.fetch_add(1, Ordering::SeqCst);
			let gate = self
				.read_gates
				.lock()
				.expect("lock")
				.remove(&(primary_namespace.to_string(), key.to_string()));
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
				let value = inner.read(&primary, &secondary, &key).await;
				if let Some(gate) = gate {
					gate.entered.notify_one();
					gate.release.notified().await;
				}
				value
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

	const STALL_TIMEOUT: Duration = Duration::from_secs(5);

	fn claimed_item(details: &PaymentDetails) -> InboundPaymentBatchItem {
		InboundPaymentBatchItem::Lookup(InboundPaymentLookup::Claimed { details: details.clone() })
	}

	fn none_item() -> InboundPaymentBatchItem {
		InboundPaymentBatchItem::Lookup(InboundPaymentLookup::None)
	}

	fn claimed_payment(id: PaymentId, hash: PaymentHash) -> PaymentDetails {
		bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Succeeded)
	}

	/// A payment store over `store` with an empty cache.
	fn payment_store_over(store: &FailingStore, capacity: usize) -> Arc<PaymentStore> {
		Arc::new(PaymentStore::new(
			Vec::new(),
			KeepLeastRecentlyUsed::new(NonZeroUsize::new(capacity).unwrap()),
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE.to_string(),
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE.to_string(),
			Arc::new(DynStoreWrapper(store.clone())),
			Arc::new(Logger::new_log_facade()),
		))
	}

	async fn lookup_batch(
		index: &InboundPaymentHashIndex, payment_store: &PaymentStore, hashes: &[PaymentHash],
	) -> Result<Vec<InboundPaymentBatchItem>, Error> {
		index.lookup_many_with_pending_check(payment_store, hashes, |_| false).await
	}

	fn spawn_batch(
		index: &Arc<InboundPaymentHashIndex>, payment_store: &Arc<PaymentStore>,
		hashes: Vec<PaymentHash>, pending: Arc<AtomicBool>,
	) -> tokio::task::JoinHandle<Result<Vec<InboundPaymentBatchItem>, Error>> {
		let index = Arc::clone(index);
		let payment_store = Arc::clone(payment_store);
		tokio::spawn(async move {
			index
				.lookup_many_with_pending_check(&payment_store, &hashes, |_| {
					pending.load(Ordering::SeqCst)
				})
				.await
		})
	}

	#[tokio::test]
	async fn batch_answers_empty_and_duplicate_hashes_in_order() {
		let (raw_store, payment_store, index) = make_stores(8);
		let claimed_hash = PaymentHash([90; 32]);
		let id = PaymentId([91; 32]);
		let unknown_hash = PaymentHash([92; 32]);
		let payment = claimed_payment(id, claimed_hash);
		payment_store.insert(payment.clone()).await.unwrap();
		seed_index_entry(&raw_store, &claimed_hash, id).await;

		let reads_before = raw_store.reads.load(Ordering::SeqCst);
		let guard = index.lock_claim().await;
		let empty =
			tokio::time::timeout(STALL_TIMEOUT, lookup_batch(&index, &payment_store, &[])).await;
		assert_eq!(empty.unwrap(), Ok(Vec::new()));
		assert_eq!(raw_store.reads.load(Ordering::SeqCst), reads_before);
		drop(guard);

		let hashes = [claimed_hash, unknown_hash, claimed_hash, unknown_hash];
		assert_eq!(
			lookup_batch(&index, &payment_store, &hashes).await,
			Ok(vec![claimed_item(&payment), none_item(), claimed_item(&payment), none_item()])
		);
	}

	#[tokio::test]
	async fn all_claimed_batch_never_takes_claim_lock() {
		let (raw_store, payment_store, index) = make_stores(8);
		let cached_hash = PaymentHash([93; 32]);
		let cached = claimed_payment(PaymentId([94; 32]), cached_hash);
		let uncached_hash = PaymentHash([95; 32]);
		let uncached = claimed_payment(PaymentId([96; 32]), uncached_hash);
		payment_store_over(&raw_store, 16).insert(uncached.clone()).await.unwrap();
		payment_store.insert(cached.clone()).await.unwrap();

		let guard = index.lock_claim().await;
		index.put_locked(&guard, &cached_hash, cached.id).await.unwrap();
		seed_index_entry(&raw_store, &uncached_hash, uncached.id).await;

		let batch = tokio::time::timeout(
			STALL_TIMEOUT,
			lookup_batch(&index, &payment_store, &[cached_hash, uncached_hash]),
		)
		.await
		.expect("an all-claimed batch must not wait for claim_lock");
		assert_eq!(batch, Ok(vec![claimed_item(&cached), claimed_item(&uncached)]));
		drop(guard);
	}

	#[tokio::test]
	async fn batch_leaves_caches_recency_and_barriers_untouched() {
		let (raw_store, _, index) = make_stores(2);
		let payment_store = payment_store_over(&raw_store, 2);
		let hashes = [PaymentHash([97; 32]), PaymentHash([98; 32]), PaymentHash([99; 32])];
		let [h1, h2, h3] = hashes;
		let payments = [
			claimed_payment(PaymentId([100; 32]), h1),
			claimed_payment(PaymentId([101; 32]), h2),
			claimed_payment(PaymentId([102; 32]), h3),
		];
		let [p1, p2, p3] = &payments;

		let guard = index.lock_claim().await;
		index.put_locked(&guard, &h1, p1.id).await.unwrap();
		index.put_locked(&guard, &h2, p2.id).await.unwrap();
		drop(guard);
		payment_store.insert(p1.clone()).await.unwrap();
		payment_store.insert(p2.clone()).await.unwrap();

		let uncached_hash = PaymentHash([103; 32]);
		let uncached = claimed_payment(PaymentId([104; 32]), uncached_hash);
		payment_store_over(&raw_store, 1).insert(uncached.clone()).await.unwrap();
		seed_index_entry(&raw_store, &uncached_hash, uncached.id).await;
		let dangling_hash = PaymentHash([105; 32]);
		seed_index_entry(&raw_store, &dangling_hash, PaymentId([106; 32])).await;

		assert_eq!(
			lookup_batch(&index, &payment_store, &[h1, uncached_hash, dangling_hash]).await,
			Ok(vec![claimed_item(p1), claimed_item(&uncached), none_item()])
		);

		{
			let cache = index.cache.lock().expect("lock");
			assert_eq!(cache.peek(&uncached_hash), None);
			assert_eq!(cache.peek(&dangling_hash), None);
		}
		let barrier = KVStore::read(
			&raw_store,
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
			&hex_utils::to_string(&dangling_hash.0),
		)
		.await
		.unwrap();
		assert_eq!(barrier, vec![106; 32]);

		// The batch hit on `h1` must leave it the least recently used entry of both caches.
		let guard = index.lock_claim().await;
		index.put_locked(&guard, &h3, p3.id).await.unwrap();
		drop(guard);
		{
			let cache = index.cache.lock().expect("lock");
			assert_eq!(cache.peek(&h1), None);
			assert_eq!(cache.peek(&h2), Some(p2.id));
		}
		payment_store.insert(p3.clone()).await.unwrap();
		raw_store.fail_reads.store(true, Ordering::SeqCst);
		assert_eq!(payment_store.get(&p1.id).await, Err(Error::PersistenceFailed));
		assert_eq!(payment_store.get(&p2.id).await, Ok(Some(p2.clone())));
		assert_eq!(payment_store.get(&uncached.id).await, Err(Error::PersistenceFailed));
	}

	#[tokio::test]
	async fn claim_landing_between_phases_is_not_reported_as_none() {
		// Stall the first phase on the index miss, then on a not-yet-succeeded payment record.
		for stall_on_payment in [false, true] {
			let (raw_store, payment_store, index) = make_stores(8);
			let payment_store_cold = payment_store_over(&raw_store, 16);
			let hash = PaymentHash([107; 32]);
			let id = PaymentId([108; 32]);
			let gate = if stall_on_payment {
				payment_store
					.insert(bolt11_payment(
						id,
						hash,
						PaymentDirection::Inbound,
						PaymentStatus::Pending,
					))
					.await
					.unwrap();
				seed_index_entry(&raw_store, &hash, id).await;
				raw_store.gate_read(
					PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
					&hex_utils::to_string(&id.0),
				)
			} else {
				raw_store.gate_read(
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					&hex_utils::to_string(&hash.0),
				)
			};
			let pending = Arc::new(AtomicBool::new(true));
			let batch = spawn_batch(&index, &payment_store_cold, vec![hash], Arc::clone(&pending));
			tokio::time::timeout(STALL_TIMEOUT, gate.entered.notified()).await.unwrap();

			let claimed = claimed_payment(id, hash);
			let guard = index.lock_claim().await;
			payment_store_cold.insert(claimed.clone()).await.unwrap();
			index.put_locked(&guard, &hash, id).await.unwrap();
			pending.store(false, Ordering::SeqCst);
			drop(guard);
			gate.release.notify_one();

			assert_eq!(batch.await.unwrap(), Ok(vec![claimed_item(&claimed)]));
		}
	}

	#[tokio::test]
	async fn removal_during_a_stalled_batch_read_is_seen_by_the_next_batch() {
		let (raw_store, _, index) = make_stores(8);
		let hash = PaymentHash([109; 32]);
		let id = PaymentId([110; 32]);
		let payment = claimed_payment(id, hash);
		payment_store_over(&raw_store, 1).insert(payment.clone()).await.unwrap();
		seed_index_entry(&raw_store, &hash, id).await;
		let payment_store = payment_store_over(&raw_store, 16);

		let gate = raw_store
			.gate_read(PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, &hex_utils::to_string(&id.0));
		let batch =
			spawn_batch(&index, &payment_store, vec![hash], Arc::new(AtomicBool::new(false)));
		tokio::time::timeout(STALL_TIMEOUT, gate.entered.notified()).await.unwrap();

		tokio::time::timeout(STALL_TIMEOUT, async {
			let guard = index.lock_claim().await;
			payment_store.remove(&id).await.unwrap();
			index.remove_if_pointing_to_locked(&guard, &hash, id).await.unwrap();
		})
		.await
		.expect("removal must not wait for a batch read");
		gate.release.notify_one();

		// The stalled read saw the record, so the first batch is ordered before the removal.
		assert_eq!(batch.await.unwrap(), Ok(vec![claimed_item(&payment)]));
		assert_eq!(lookup_batch(&index, &payment_store, &[hash]).await, Ok(vec![none_item()]));
	}

	#[tokio::test]
	async fn outbound_write_completes_while_a_batch_read_is_stalled() {
		let (raw_store, payment_store, index) = make_stores(8);
		let hash = PaymentHash([111; 32]);
		let gate = raw_store
			.gate_read(PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, &hex_utils::to_string(&hash.0));
		let batch =
			spawn_batch(&index, &payment_store, vec![hash], Arc::new(AtomicBool::new(false)));
		tokio::time::timeout(STALL_TIMEOUT, gate.entered.notified()).await.unwrap();

		let outbound = bolt11_payment(
			PaymentId([112; 32]),
			PaymentHash([113; 32]),
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);
		tokio::time::timeout(STALL_TIMEOUT, payment_store.insert(outbound))
			.await
			.expect("a payment write must not wait for a batch read")
			.unwrap();
		gate.release.notify_one();

		assert_eq!(batch.await.unwrap(), Ok(vec![none_item()]));
	}

	#[derive(Clone, Copy, Debug)]
	enum IndexState {
		Absent,
		Malformed,
		InvalidData,
		Other,
		Legacy,
	}

	#[derive(Clone, Copy, Debug)]
	enum RecordState {
		Absent,
		Undecodable,
		InvalidData,
		Claimed,
		Pending,
	}

	const RECORD_STATES: [RecordState; 5] = [
		RecordState::Absent,
		RecordState::Undecodable,
		RecordState::InvalidData,
		RecordState::Claimed,
		RecordState::Pending,
	];

	async fn seed_record(
		raw_store: &FailingStore, seeder: &PaymentStore, id: PaymentId, hash: PaymentHash,
		state: RecordState,
	) {
		let key = hex_utils::to_string(&id.0);
		match state {
			RecordState::Absent => {},
			RecordState::Undecodable => KVStore::write(
				raw_store,
				PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE,
				&key,
				vec![0xff; 4],
			)
			.await
			.unwrap(),
			RecordState::InvalidData => raw_store.fail_read(
				PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE,
				&key,
				ErrorKind::InvalidData,
			),
			RecordState::Claimed => seeder.insert(claimed_payment(id, hash)).await.unwrap(),
			RecordState::Pending => seeder
				.insert(bolt11_payment(id, hash, PaymentDirection::Inbound, PaymentStatus::Pending))
				.await
				.unwrap(),
		}
	}

	#[tokio::test]
	async fn batch_matches_single_lookup_across_stored_states() {
		let mut cases = Vec::new();
		for pending in [false, true] {
			for legacy in RECORD_STATES {
				for index_state in
					[IndexState::Absent, IndexState::Malformed, IndexState::InvalidData]
				{
					cases.push((index_state, RecordState::Absent, legacy, pending));
				}
				cases.push((IndexState::Legacy, RecordState::Absent, legacy, pending));
				for indexed in RECORD_STATES {
					cases.push((IndexState::Other, indexed, legacy, pending));
				}
			}
		}

		let (raw_store, _, index) = make_stores(8);
		let seeder = payment_store_over(&raw_store, 16);
		let mut hashes = Vec::new();
		let mut pending_hashes = HashSet::new();
		for (case, &(index_state, indexed, legacy, pending)) in cases.iter().enumerate() {
			let case = u8::try_from(case).unwrap();
			let hash = PaymentHash([case; 32]);
			let indexed_id = PaymentId([case + 128; 32]);
			let key = hex_utils::to_string(&hash.0);
			match index_state {
				IndexState::Absent => {},
				IndexState::Malformed => KVStore::write(
					&raw_store,
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE,
					&key,
					vec![1, 2, 3],
				)
				.await
				.unwrap(),
				IndexState::InvalidData => raw_store.fail_read(
					INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE,
					&key,
					ErrorKind::InvalidData,
				),
				IndexState::Other => seed_index_entry(&raw_store, &hash, indexed_id).await,
				IndexState::Legacy => seed_index_entry(&raw_store, &hash, PaymentId(hash.0)).await,
			}
			seed_record(&raw_store, &seeder, indexed_id, hash, indexed).await;
			seed_record(&raw_store, &seeder, PaymentId(hash.0), hash, legacy).await;
			hashes.push(hash);
			if pending {
				pending_hashes.insert(hash);
			}
		}

		let payment_store = payment_store_over(&raw_store, 16);
		let batch = index
			.lookup_many_with_pending_check(&payment_store, &hashes, |hash| {
				pending_hashes.contains(hash)
			})
			.await
			.unwrap();
		assert_eq!(batch.len(), cases.len());

		let mut masked_legacy_claims = 0;
		for ((case, hash), item) in cases.iter().zip(&hashes).zip(batch) {
			let single = index
				.lookup_with_pending_check(&payment_store, hash, || pending_hashes.contains(hash))
				.await;
			let expected = match single {
				Ok(lookup) => InboundPaymentBatchItem::Lookup(lookup),
				Err(Error::CorruptPaymentRecord) => InboundPaymentBatchItem::CorruptRecord,
				Err(e) => panic!("unexpected error for {case:?}: {e}"),
			};
			assert_eq!(item, expected, "{case:?}");

			if matches!(
				case,
				(IndexState::Malformed | IndexState::InvalidData, _, RecordState::Claimed, _)
					| (
						IndexState::Other,
						RecordState::Undecodable | RecordState::InvalidData,
						RecordState::Claimed,
						_
					)
			) {
				assert_eq!(item, InboundPaymentBatchItem::CorruptRecord, "{case:?}");
				masked_legacy_claims += 1;
			}
		}
		assert_eq!(masked_legacy_claims, 8);
	}

	#[tokio::test]
	async fn batch_fails_as_a_whole_on_a_store_outage() {
		let hash = PaymentHash([114; 32]);
		let id = PaymentId([115; 32]);
		let healthy_hash = PaymentHash([116; 32]);
		let healthy = claimed_payment(PaymentId([117; 32]), healthy_hash);
		let failing_reads = [
			(INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE, hash.0),
			(PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, id.0),
			// The legacy record, only read under `claim_lock`.
			(PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE, hash.0),
		];

		for (primary_namespace, key) in failing_reads {
			let (raw_store, _, index) = make_stores(8);
			payment_store_over(&raw_store, 1).insert(healthy.clone()).await.unwrap();
			seed_index_entry(&raw_store, &healthy_hash, healthy.id).await;
			seed_index_entry(&raw_store, &hash, id).await;
			raw_store.fail_read(primary_namespace, &hex_utils::to_string(&key), ErrorKind::Other);

			let payment_store = payment_store_over(&raw_store, 16);
			assert_eq!(
				lookup_batch(&index, &payment_store, &[healthy_hash, hash]).await,
				Err(Error::PersistenceFailed),
				"{primary_namespace}"
			);
		}
	}
}
