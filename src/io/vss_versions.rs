// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The server's per-key versions, which writes are conditional on and blobs are sealed with.
//!
//! A version is `None` for an absent key and at least 1 otherwise.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use vss_client::error::VssError;

/// A blob that is not the one written at the version the server reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VersionMismatch {
	/// The version the server reports.
	pub(crate) served: i64,
	/// The version authenticated inside the blob.
	pub(crate) sealed: i64,
}

impl fmt::Display for VersionMismatch {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "served as version {} but sealed as {}", self.served, self.sealed)
	}
}

impl std::error::Error for VersionMismatch {}

pub(crate) fn check_sealed(served: i64, sealed: i64) -> Result<(), VersionMismatch> {
	if served >= 1 && served == sealed {
		Ok(())
	} else {
		Err(VersionMismatch { served, sealed })
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
	Put,
	Delete,
}

/// The versions known so far, by obfuscated key.
///
/// Calls for one key must not overlap.
#[derive(Default)]
pub(crate) struct VersionCache(Mutex<HashMap<String, Option<i64>>>);

impl VersionCache {
	/// The outer `None` means that the server has to be asked.
	pub(crate) fn get(&self, key: &str) -> Option<Option<i64>> {
		self.0.lock().expect("lock").get(key).copied()
	}

	/// Records a version found by reading `key`.
	pub(crate) fn seed(&self, key: &str, version: Option<i64>) {
		self.0.lock().expect("lock").insert(key.to_string(), version);
	}

	/// Records how `mutation`, conditional on `expected`, ended.
	pub(crate) fn settle<T>(
		&self, key: &str, expected: Option<i64>, mutation: Mutation, result: &Result<T, VssError>,
	) {
		let known = match (result, mutation) {
			(Ok(_), Mutation::Put) => Some(Some(expected.unwrap_or(0).saturating_add(1))),
			// Dropped, so that removed keys do not pile up.
			(Ok(_), Mutation::Delete) => None,
			// Kept: asking again would let the next write replace what another writer stored.
			(Err(VssError::ConflictError(_)), _) => Some(expected),
			// The server may have applied it.
			(Err(_), _) => None,
		};
		let mut versions = self.0.lock().expect("lock");
		match known {
			Some(version) => versions.insert(key.to_string(), version),
			None => versions.remove(key),
		};
	}
}

#[cfg(test)]
mod tests {
	use lightning::io::{self, ErrorKind};
	use lightning::util::persist::KVStore;
	use prost::Message;
	use vss_client::types::{
		DeleteObjectRequest, ErrorCode, KeyValue, ListKeyVersionsRequest, PutObjectRequest,
		Storable,
	};
	use vss_client::util::storable_builder::{EntropySource, StorableBuilder};

	use super::*;
	use crate::io::vss_lease_tests::{
		no_renewal, open, refused, remove, start_mode, write, Fault, MockVss,
	};
	use crate::io::vss_store::{
		derive_data_encryption_and_obfuscation_keys, VssStartMode, VssStore, VssStoreBuildError,
	};

	struct NoEntropy;

	impl EntropySource for NoEntropy {
		fn fill_bytes(&self, buffer: &mut [u8]) {
			buffer.fill(0);
		}
	}

	/// The version authenticated inside a blob the mock's store, seeded with `[42; 32]`, was sent.
	fn sealed(item: &KeyValue) -> i64 {
		let (key, _) = derive_data_encryption_and_obfuscation_keys(&[42; 32]);
		let storable = Storable::decode(&item.value[..]).unwrap();
		StorableBuilder::new(NoEntropy).deconstruct(storable, &key, item.key.as_bytes()).unwrap().1
	}

	/// The conditional and sealed version of each write, leaving out the schema bootstrap.
	fn written(server: &MockVss) -> Vec<(i64, i64)> {
		let puts = server.requests::<PutObjectRequest>("/putObjects");
		let items = puts[1..].iter().map(|put| &put.transaction_items[0]);
		items.map(|item| (item.version, sealed(item))).collect()
	}

	fn removed(server: &MockVss) -> Vec<i64> {
		let deletes = server.requests::<DeleteObjectRequest>("/deleteObject");
		deletes.into_iter().map(|delete| delete.key_value.unwrap().version).collect()
	}

	/// The version lookups, leaving out the schema bootstrap's listing of the whole store.
	fn lookups(server: &MockVss) -> Vec<ListKeyVersionsRequest> {
		let mut lists = server.requests::<ListKeyVersionsRequest>("/listKeyVersions");
		lists.retain(|list| list.key_prefix.is_some());
		lists
	}

	fn new_store(server: &MockVss) -> VssStore {
		open(server, start_mode(VssStartMode::InitializeEmpty)).unwrap()
	}

	/// The obfuscated name the store writes `key` under.
	async fn stored_name(key: &str) -> String {
		let server = MockVss::start();
		let store = new_store(&server);
		write(&store, key).await.unwrap();
		let puts = server.requests::<PutObjectRequest>("/putObjects");
		puts[1].transaction_items[0].key.clone()
	}

	async fn read(store: &VssStore, key: &str) -> io::Result<Vec<u8>> {
		KVStore::read(store, "namespace", "", key).await
	}

	#[test]
	fn only_a_positive_version_matching_the_sealed_one_is_accepted() {
		assert_eq!(check_sealed(1, 1), Ok(()));
		for (served, sealed) in [(0, 0), (-1, -1), (1, -1), (2, 1), (1, 2)] {
			assert_eq!(check_sealed(served, sealed), Err(VersionMismatch { served, sealed }));
		}
	}

	#[test]
	fn each_outcome_settles_only_its_key() {
		let cache = VersionCache::default();
		let ok: Result<(), VssError> = Ok(());
		let conflict: Result<(), VssError> = Err(VssError::ConflictError(String::new()));
		let lost: Result<(), VssError> = Err(VssError::InternalError(String::new()));
		let too_large: Result<(), VssError> =
			Err(VssError::ResponseBodyTooLarge { status: 200, limit: 1 });

		cache.settle("a", None, Mutation::Put, &ok);
		cache.settle("b", Some(4), Mutation::Put, &ok);
		assert_eq!((cache.get("a"), cache.get("b")), (Some(Some(1)), Some(Some(5))));
		cache.settle("a", Some(1), Mutation::Delete, &ok);
		assert_eq!((cache.get("a"), cache.get("b")), (None, Some(Some(5))));
		cache.settle("a", None, Mutation::Put, &conflict);
		assert_eq!(cache.get("a"), Some(None));
		for error in [lost, too_large] {
			cache.settle("a", Some(1), Mutation::Put, &ok);
			cache.settle("a", Some(2), Mutation::Delete, &error);
			assert_eq!((cache.get("a"), cache.get("b")), (None, Some(Some(5))));
		}
	}

	#[tokio::test]
	async fn each_write_names_the_last_version_and_seals_the_next() {
		let server = MockVss::start();
		let store = new_store(&server);

		write(&store, "key").await.unwrap();
		write(&store, "key").await.unwrap();

		let schema = &server.requests::<PutObjectRequest>("/putObjects")[0].transaction_items[0];
		assert_eq!((schema.version, sealed(schema)), (0, 1));
		assert_eq!(written(&server), [(0, 1), (1, 2)]);
		let lookups = lookups(&server);
		assert_eq!(lookups.len(), 1);
		assert_eq!(lookups[0].page_size, Some(1));
		assert_eq!(read(&store, "key").await.unwrap(), vec![1]);
	}

	#[tokio::test]
	async fn a_lookup_passes_over_longer_keys() {
		let name = stored_name("key").await;
		for (own, expected) in [(Some(4), 4), (None, 0)] {
			let server = MockVss::start();
			let store = new_store(&server);
			let longer =
				KeyValue { key: format!("{name}_extra"), version: 9, ..Default::default() };
			let mut objects = vec![longer];
			objects.extend(own.map(|version| KeyValue {
				key: name.clone(),
				version,
				..Default::default()
			}));
			let objects = objects.into_iter().map(|kv| (kv.key.clone(), kv));
			server.script.lock().unwrap().objects.extend(objects);

			write(&store, "key").await.unwrap();
			assert_eq!(written(&server), [(expected, expected + 1)]);
		}
	}

	#[tokio::test]
	async fn a_listed_version_below_one_is_refused_unsent() {
		let name = stored_name("key").await;
		for version in [0, -1] {
			let server = MockVss::start();
			let store = new_store(&server);
			let object = KeyValue { key: name.clone(), version, ..Default::default() };
			server.script.lock().unwrap().objects.insert(name.clone(), object);

			for result in [write(&store, "key").await, remove(&store, "key", false).await] {
				assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
			}
			assert_eq!(server.count("/putObjects"), 1);
			assert_eq!(server.count("/deleteObject"), 0);
		}
	}

	#[tokio::test]
	async fn a_blob_served_at_another_version_is_refused() {
		let server = MockVss::start();
		let store = new_store(&server);
		write(&store, "key").await.unwrap();
		write(&store, "key").await.unwrap();
		let name =
			server.requests::<PutObjectRequest>("/putObjects")[1].transaction_items[0].key.clone();

		for served in [0, -1, 1, 3] {
			server.script.lock().unwrap().objects.get_mut(&name).unwrap().version = served;
			let error = read(&store, "key").await.unwrap_err();
			assert_eq!(error.kind(), ErrorKind::InvalidData, "{error}");
			assert!(error.to_string().contains(&format!("version {served} but sealed as 2")));
		}
	}

	#[tokio::test]
	async fn a_schema_version_served_at_another_version_is_refused() {
		let server = MockVss::start();
		drop(new_store(&server));
		for object in server.script.lock().unwrap().objects.values_mut() {
			object.version = 2;
		}

		assert_eq!(
			refused(&server, Default::default()),
			VssStoreBuildError::UnsupportedSchemaVersion {
				found: "a version served as version 2 but sealed as 1".to_string()
			}
		);
		assert_eq!(server.count("/releaseLease"), 1);
	}

	#[tokio::test]
	async fn a_removal_forgets_the_version() {
		let server = MockVss::start();
		let store = new_store(&server);

		write(&store, "key").await.unwrap();
		remove(&store, "key", false).await.unwrap();
		write(&store, "key").await.unwrap();
		remove(&store, "other", false).await.unwrap();

		assert_eq!(written(&server), [(0, 1), (0, 1)]);
		assert_eq!(removed(&server), [1, 0]);
		assert_eq!(lookups(&server).len(), 3);
	}

	#[tokio::test]
	async fn an_unanswered_mutation_is_looked_up_again() {
		let server = MockVss::start();
		let mut options = start_mode(VssStartMode::InitializeEmpty);
		options.max_response_body_size = Some(1024);
		let store = open(&server, options).unwrap();
		write(&store, "a").await.unwrap();
		write(&store, "b").await.unwrap();

		server.fault("/putObjects", Fault::Oversized);
		assert_eq!(write(&store, "a").await.unwrap_err().kind(), ErrorKind::Other);
		server.script.lock().unwrap().clear_faults();
		write(&store, "a").await.unwrap();
		write(&store, "b").await.unwrap();

		assert_eq!(written(&server), [(0, 1), (0, 1), (1, 2), (2, 3), (1, 2)]);
		assert_eq!(lookups(&server).len(), 3);
	}

	#[tokio::test]
	async fn a_conflict_is_neither_retried_nor_looked_up_again() {
		let server = MockVss::start();
		let (mut options, _lost) = no_renewal();
		options.lease.start_mode = VssStartMode::InitializeEmpty;
		let store = open(&server, options).unwrap();
		write(&store, "key").await.unwrap();

		server.fault("/putObjects", Fault::Refuse(ErrorCode::ConflictException));
		server.fault("/deleteObject", Fault::Refuse(ErrorCode::ConflictException));
		for result in [
			write(&store, "key").await,
			write(&store, "key").await,
			remove(&store, "key", false).await,
		] {
			assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
		}

		assert_eq!(written(&server), [(0, 1), (1, 2), (1, 2)]);
		assert_eq!(removed(&server), [1]);
		assert_eq!(lookups(&server).len(), 1);
		assert_eq!(store.lease_lost(), None);
	}
}
