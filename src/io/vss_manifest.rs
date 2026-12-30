// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The authenticated record of a VSS store's money state, and the checks made against it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use lightning::impl_writeable_tlv_based;
use lightning::io::{self, ErrorKind};
use lightning::util::persist::{
	CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
	CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
	MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL,
};
use lightning::util::ser::{Readable, Writeable};
use vss_client::client::VssClient;
use vss_client::error::VssError;
use vss_client::types::{KeyValue, LeaseState, PutObjectRequest};

use crate::io::freshness::{
	FreshnessCell, FreshnessCellError, FreshnessCellState, FreshnessHandoffState, FreshnessMark,
	FreshnessMismatch, FreshnessOptions, FreshnessStartMode, KeyMismatch, StoreIdentity,
};
use crate::io::utils::check_namespace_key_validity;
use crate::io::vss_lease::setup_error;
use crate::io::vss_store::{
	CustomRetryPolicy, FetchError, StoredSchema, VssStoreBuildError, VssStoreInner,
};
use crate::io::vss_versions::Mutation;
use crate::io::{
	INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE, PREPARED_ONCHAIN_TX_PERSISTENCE_PRIMARY_NAMESPACE,
};
use crate::payment::reservation::OUTBOUND_RESERVATIONS_PRIMARY_NAMESPACE;
use crate::payment::tombstone::OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE;

pub(super) const MANIFEST_KEY: &str = "vss_freshness_manifest";
const MANIFEST_FORMAT: u8 = 1;
const LINEAGE_TAG: &[u8] = b"tender-vss-lineage-v1";

const TENDER_PRIMARY_NAMESPACE: &str = "tender";
const TENDER_SCHEMA_KEY: &str = "schema_version";
const TENDER_MIGRATION_KEY: &str = "migration";

// Every setup is at an epoch of its own, so the manifest's first write in it can always be 1.
const SETUP_KEY_SEQ: i64 = 1;

/// What the manifest records of one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Entry {
	pub(super) version: i64,
	pub(super) sha256: [u8; 32],
}

impl Entry {
	fn of(version: i64, plaintext: &[u8]) -> Self {
		Self { version, sha256: sha256::Hash::hash(plaintext).to_byte_array() }
	}
}

impl_writeable_tlv_based!(Entry, {
	(0, version, required),
	(2, sha256, required),
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct Monitor {
	entry: Entry,
	// Updates at or below this are part of the monitor and are no longer tracked.
	superseded_through: u64,
	pending: BTreeMap<u64, Entry>,
}

impl_writeable_tlv_based!(Monitor, {
	(0, entry, required),
	(2, superseded_through, required),
	(4, pending, required),
});

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Body {
	manager: Option<Entry>,
	monitors: BTreeMap<String, Monitor>,
	// Updates written before their channel's first monitor.
	staged: BTreeMap<String, BTreeMap<u64, Entry>>,
	tender_schema: Option<Entry>,
	tender_migration: Option<Entry>,
}

impl_writeable_tlv_based!(Body, {
	(0, manager, option),
	(2, monitors, required),
	(4, staged, required),
	(6, tender_schema, option),
	(8, tender_migration, option),
});

/// A money-state key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Slot {
	Manager,
	Monitor(String),
	Update {
		monitor: String,
		update_id: u64,
	},
	TenderSchema,
	TenderMigration,
	/// Advances the manifest without being listed in it.
	Unlisted,
}

impl Slot {
	/// `None` for a key that is not money state.
	pub(super) fn route(
		primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> io::Result<Option<Self>> {
		let slot = match primary_namespace {
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE if secondary_namespace.is_empty() => {
				Self::Monitor(key.to_string())
			},
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE => {
				let invalid = |cause: String| {
					let msg = format!(
						"Monitor update {}/{} has no update id: {}",
						secondary_namespace, key, cause
					);
					io::Error::new(ErrorKind::InvalidData, msg)
				};
				let update_id: u64 =
					key.parse().map_err(|e: std::num::ParseIntError| invalid(e.to_string()))?;
				if update_id.to_string() != key {
					return Err(invalid("not in canonical decimal form".to_string()));
				}
				Self::Update { monitor: secondary_namespace.to_string(), update_id }
			},
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE
				if secondary_namespace.is_empty() && key == CHANNEL_MANAGER_PERSISTENCE_KEY =>
			{
				Self::Manager
			},
			TENDER_PRIMARY_NAMESPACE => match (secondary_namespace, key) {
				("", TENDER_SCHEMA_KEY) => Self::TenderSchema,
				("", TENDER_MIGRATION_KEY) => Self::TenderMigration,
				_ => Self::Unlisted,
			},
			// Unlisted so that the manifest stays bounded: prepared records are never removed.
			PREPARED_ONCHAIN_TX_PERSISTENCE_PRIMARY_NAMESPACE
			| INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE
			| OUTBOUND_RESERVATIONS_PRIMARY_NAMESPACE
			| OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE => Self::Unlisted,
			_ => return Ok(None),
		};
		Ok(Some(slot))
	}
}

/// What the manifest says a key holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expected {
	Any,
	Absent,
	Is(Entry),
}

impl Expected {
	fn from_entry(entry: Option<Entry>) -> Self {
		entry.map_or(Self::Absent, Self::Is)
	}

	/// Compares the value and version served, if any.
	fn check(self, found: Option<(&[u8], i64)>) -> Result<(), KeyMismatch> {
		match (self, found) {
			(Self::Any, _) | (Self::Absent, None) => Ok(()),
			(Self::Absent, Some(_)) => Err(KeyMismatch::Unexpected),
			(Self::Is(_), None) => Err(KeyMismatch::Missing),
			(Self::Is(entry), Some((plaintext, version))) => {
				if entry == Entry::of(version, plaintext) {
					Ok(())
				} else {
					Err(KeyMismatch::Changed {
						expected_version: entry.version,
						found_version: version,
					})
				}
			},
		}
	}
}

/// The update id a serialized `ChannelMonitor` has reached.
///
/// `ChannelMonitor::write` puts its version and minimum reader version, one byte each, ahead of the
/// big-endian `latest_update_id`, and `MonitorUpdatingPersister` puts its sentinel ahead of those.
pub(super) fn latest_update_id(monitor: &[u8]) -> io::Result<u64> {
	let monitor =
		monitor.strip_prefix(MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL).unwrap_or(monitor);
	match monitor {
		[ver, 1, rest @ ..] if *ver >= 1 => rest.first_chunk().copied().map(u64::from_be_bytes),
		_ => None,
	}
	.ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "Not a ChannelMonitor of a known format"))
}

impl Body {
	pub(super) fn expected(&self, slot: &Slot) -> Expected {
		match slot {
			Slot::Manager => Expected::from_entry(self.manager),
			Slot::Monitor(name) => {
				Expected::from_entry(self.monitors.get(name).map(|monitor| monitor.entry))
			},
			Slot::Update { monitor, update_id } => match self.monitors.get(monitor) {
				Some(monitor) if *update_id > monitor.superseded_through => {
					Expected::from_entry(monitor.pending.get(update_id).copied())
				},
				// A lost lazy removal leaves these behind.
				_ => Expected::Any,
			},
			Slot::TenderSchema => Expected::from_entry(self.tender_schema),
			Slot::TenderMigration => Expected::from_entry(self.tender_migration),
			Slot::Unlisted => Expected::Any,
		}
	}

	/// Whether a write or removal of `slot` leaves the money state as it was.
	pub(super) fn is_superseded(&self, slot: &Slot, removal: bool) -> bool {
		match slot {
			Slot::Update { monitor, update_id } => match self.monitors.get(monitor) {
				Some(monitor) => *update_id <= monitor.superseded_through,
				None => removal,
			},
			_ => false,
		}
	}

	fn tracks(&self, slot: &Slot) -> bool {
		matches!(self.expected(slot), Expected::Is(_))
	}

	fn is_staged(&self, slot: &Slot) -> bool {
		match slot {
			Slot::Update { monitor, update_id } => {
				self.staged.get(monitor).is_some_and(|updates| updates.contains_key(update_id))
			},
			_ => false,
		}
	}

	/// Records that `plaintext` was written to `slot` at `version`.
	pub(super) fn put(&mut self, slot: &Slot, version: i64, plaintext: &[u8]) -> io::Result<()> {
		let entry = Entry::of(version, plaintext);
		match slot {
			Slot::Manager => self.manager = Some(entry),
			Slot::Monitor(name) => {
				let latest = latest_update_id(plaintext)?;
				let previous = self.monitors.remove(name);
				let (superseded, mut pending) = previous.map_or((0, BTreeMap::new()), |monitor| {
					(monitor.superseded_through, monitor.pending)
				});
				let superseded_through = superseded.max(latest);
				pending.extend(self.staged.remove(name).unwrap_or_default());
				pending.retain(|update_id, _| *update_id > superseded_through);
				self.monitors.insert(name.clone(), Monitor { entry, superseded_through, pending });
			},
			Slot::Update { monitor, update_id } => match self.monitors.get_mut(monitor) {
				Some(monitor) => {
					if *update_id > monitor.superseded_through {
						monitor.pending.insert(*update_id, entry);
					}
				},
				None => {
					self.staged.entry(monitor.clone()).or_default().insert(*update_id, entry);
				},
			},
			Slot::TenderSchema => self.tender_schema = Some(entry),
			Slot::TenderMigration => self.tender_migration = Some(entry),
			Slot::Unlisted => {},
		}
		Ok(())
	}

	pub(super) fn remove(&mut self, slot: &Slot) {
		match slot {
			Slot::Manager => self.manager = None,
			Slot::Monitor(name) => {
				self.monitors.remove(name);
				self.staged.remove(name);
			},
			Slot::Update { monitor, update_id } => {
				if let Some(monitor) = self.monitors.get_mut(monitor) {
					monitor.pending.remove(update_id);
				}
				self.unstage(monitor, *update_id);
			},
			Slot::TenderSchema => self.tender_schema = None,
			Slot::TenderMigration => self.tender_migration = None,
			Slot::Unlisted => {},
		}
	}

	fn unstage(&mut self, monitor: &str, update_id: u64) {
		if let Some(updates) = self.staged.get_mut(monitor) {
			updates.remove(&update_id);
			if updates.is_empty() {
				self.staged.remove(monitor);
			}
		}
	}

	/// The namespaces a start lists, each with the keys it must find there.
	fn listed_namespaces(&self) -> BTreeMap<(String, String), BTreeSet<String>> {
		let namespace =
			|primary: &str, secondary: &str| (primary.to_string(), secondary.to_string());
		let mut listed = BTreeMap::new();
		listed.insert(
			namespace(CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE, ""),
			self.monitors.keys().cloned().collect(),
		);
		for (name, monitor) in &self.monitors {
			listed.insert(
				namespace(CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE, name),
				monitor.pending.keys().map(u64::to_string).collect(),
			);
		}
		listed
	}
}

/// Why a manifest does not decode.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ManifestError {
	UnknownFormat { found: u8 },
	Undecodable,
	NonCanonical,
	ZeroLeaseEpoch,
	LineageHashMismatch,
	VersionMismatch { served: i64, freshness_seq: u64 },
}

impl fmt::Display for ManifestError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::UnknownFormat { found } => write!(f, "unknown format {}", found),
			Self::Undecodable => write!(f, "it does not decode"),
			Self::NonCanonical => write!(f, "it is not canonically encoded"),
			Self::ZeroLeaseEpoch => write!(f, "it names lease epoch 0"),
			Self::LineageHashMismatch => write!(f, "its lineage hash does not match"),
			Self::VersionMismatch { served, freshness_seq } => {
				write!(f, "served as version {} at sequence {}", served, freshness_seq)
			},
		}
	}
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Manifest {
	pub(super) lease_epoch: u64,
	// Also the version of the manifest's own key.
	pub(super) freshness_seq: u64,
	pub(super) prev_lineage_hash: [u8; 32],
	pub(super) lineage_hash: [u8; 32],
	pub(super) body: Body,
}

impl Manifest {
	fn chain(
		lease_epoch: u64, freshness_seq: u64, prev_lineage_hash: [u8; 32], body: Body,
	) -> Self {
		let mut engine = sha256::Hash::engine();
		engine.input(LINEAGE_TAG);
		engine.input(&prev_lineage_hash);
		engine.input(&lease_epoch.to_be_bytes());
		engine.input(&freshness_seq.to_be_bytes());
		engine.input(&body.encode());
		let lineage_hash = sha256::Hash::from_engine(engine).to_byte_array();
		Self { lease_epoch, freshness_seq, prev_lineage_hash, lineage_hash, body }
	}

	pub(super) fn genesis(lease_epoch: u64) -> Self {
		Self::chain(lease_epoch, 1, [0; 32], Body::default())
	}

	pub(super) fn next(&self, lease_epoch: u64, body: Body) -> Self {
		let freshness_seq = self.freshness_seq.checked_add(1).expect("freshness_seq overflowed");
		Self::chain(lease_epoch, freshness_seq, self.lineage_hash, body)
	}

	pub(super) fn mark(&self) -> FreshnessMark {
		FreshnessMark {
			lease_epoch: self.lease_epoch,
			freshness_seq: self.freshness_seq,
			lineage_hash: self.lineage_hash,
		}
	}

	pub(super) fn encode(&self) -> Vec<u8> {
		let mut bytes = vec![MANIFEST_FORMAT];
		bytes.extend(self.lease_epoch.to_be_bytes());
		bytes.extend(self.freshness_seq.to_be_bytes());
		bytes.extend(self.prev_lineage_hash);
		bytes.extend(self.lineage_hash);
		bytes.extend(self.body.encode());
		bytes
	}

	/// Decodes the manifest the server serves at `version`.
	pub(super) fn decode(bytes: &[u8], version: i64) -> Result<Self, ManifestError> {
		let (&format, mut rest) = bytes.split_first().ok_or(ManifestError::Undecodable)?;
		if format != MANIFEST_FORMAT {
			return Err(ManifestError::UnknownFormat { found: format });
		}
		let undecodable = |_| ManifestError::Undecodable;
		let lease_epoch: u64 = Readable::read(&mut rest).map_err(undecodable)?;
		let freshness_seq: u64 = Readable::read(&mut rest).map_err(undecodable)?;
		let prev_lineage_hash: [u8; 32] = Readable::read(&mut rest).map_err(undecodable)?;
		let lineage_hash: [u8; 32] = Readable::read(&mut rest).map_err(undecodable)?;
		let body: Body = Readable::read(&mut rest).map_err(undecodable)?;
		let manifest = Self::chain(lease_epoch, freshness_seq, prev_lineage_hash, body);
		if manifest.lineage_hash != lineage_hash {
			return Err(ManifestError::LineageHashMismatch);
		}
		if manifest.encode() != bytes {
			return Err(ManifestError::NonCanonical);
		}
		if u64::try_from(version) != Ok(freshness_seq) || freshness_seq < 1 {
			return Err(ManifestError::VersionMismatch { served: version, freshness_seq });
		}
		if lease_epoch < 1 {
			return Err(ManifestError::ZeroLeaseEpoch);
		}
		Ok(manifest)
	}
}

/// What can be refused before the lease is acquired. `observed` is `None` on a forced takeover.
pub(super) fn check_before_acquire(
	cell: Option<&FreshnessCellState>, observed: Option<LeaseState>, store_epoch: u64,
) -> Result<(), FreshnessMismatch> {
	let Some(cell) = cell else { return Ok(()) };
	if cell.handoff == FreshnessHandoffState::HandedOff {
		return Err(FreshnessMismatch::HandedOff);
	}
	if observed == Some(LeaseState::Empty) {
		return Err(FreshnessMismatch::StoreEmpty);
	}
	if store_epoch < cell.mark.lease_epoch {
		return Err(FreshnessMismatch::LeaseEpochBehind { store_epoch });
	}
	Ok(())
}

/// Accepts the manifest at `cell`'s mark, or one commit after it.
pub(super) fn check_lineage(
	cell: &FreshnessMark, manifest: &Manifest, store_epoch: u64,
) -> Result<(), FreshnessMismatch> {
	if manifest.lease_epoch > store_epoch {
		return Err(FreshnessMismatch::ManifestAheadOfLease {
			manifest_epoch: manifest.lease_epoch,
			store_epoch,
		});
	}
	let same = manifest.mark() == *cell;
	let successor = cell.freshness_seq.checked_add(1) == Some(manifest.freshness_seq)
		&& manifest.lease_epoch >= cell.lease_epoch
		&& manifest.prev_lineage_hash == cell.lineage_hash;
	if same || successor {
		Ok(())
	} else {
		Err(FreshnessMismatch::Diverged { store: manifest.mark() })
	}
}

/// The money-state gate refuses writes until a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GateFrozen;

impl fmt::Display for GateFrozen {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "An earlier money-state write was not acknowledged, restart the node")
	}
}

impl std::error::Error for GateFrozen {}

/// A commit the server acknowledged and the cell did not record.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CellWriteFailed {
	pub(super) mark: FreshnessMark,
	pub(super) error: FreshnessCellError,
}

impl fmt::Display for CellWriteFailed {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(
			f,
			"Failed to record sequence {} at epoch {}: {}",
			self.mark.freshness_seq, self.mark.lease_epoch, self.error
		)
	}
}

impl std::error::Error for CellWriteFailed {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		Some(&self.error)
	}
}

/// Freezes the gate unless disarmed, so that a failed, panicked or dropped commit does.
struct FreezeOnDrop<'a>(Option<&'a AtomicBool>);

impl FreezeOnDrop<'_> {
	fn disarm(mut self) {
		self.0 = None;
	}
}

impl Drop for FreezeOnDrop<'_> {
	fn drop(&mut self) {
		if let Some(frozen) = self.0 {
			frozen.store(true, Ordering::SeqCst);
		}
	}
}

const WAITING: u8 = 0;
const SENT: u8 = 1;
const DROPPED: u8 = 2;

/// How far a write got towards a money-state request, shared with the caller waiting for it.
#[derive(Default)]
pub(super) struct SendState(AtomicU8);

impl SendState {
	/// Returns whether the request may be sent, which it may not once the caller stopped waiting.
	fn try_send(&self) -> bool {
		self.0.compare_exchange(WAITING, SENT, Ordering::SeqCst, Ordering::SeqCst).is_ok()
	}

	/// Returns whether a request had been sent.
	fn abandon(&self) -> bool {
		self.0.swap(DROPPED, Ordering::SeqCst) == SENT
	}
}

/// Held by a caller while its write runs. If the caller stops waiting, a money-state request not
/// yet sent is never sent, and one already sent freezes the gate, because its end is never learned.
pub(super) struct PendingAck {
	frozen: Arc<AtomicBool>,
	state: Arc<SendState>,
	acknowledged: bool,
}

impl PendingAck {
	/// For the running write to claim before it sends a money-state request.
	pub(super) fn state(&self) -> Arc<SendState> {
		Arc::clone(&self.state)
	}

	pub(super) fn acknowledge(mut self) {
		self.acknowledged = true;
	}
}

impl Drop for PendingAck {
	fn drop(&mut self) {
		if !self.acknowledged && self.state.abandon() {
			self.frozen.store(true, Ordering::SeqCst);
		}
	}
}

#[derive(Clone)]
struct AttachedCell {
	cell: Arc<dyn FreshnessCell>,
	id: StoreIdentity,
}

impl AttachedCell {
	async fn read(&self) -> Result<Option<FreshnessCellState>, FreshnessCellError> {
		let Self { cell, id } = self.clone();
		tokio::task::spawn_blocking(move || cell.read(&id))
			.await
			.map_err(|e| FreshnessCellError::Panicked { message: e.to_string() })?
	}

	async fn write(&self, mark: FreshnessMark) -> Result<(), FreshnessCellError> {
		let Self { cell, id } = self.clone();
		let state = FreshnessCellState { handoff: FreshnessHandoffState::Active, mark };
		tokio::task::spawn_blocking(move || cell.write(&id, &state))
			.await
			.map_err(|e| FreshnessCellError::Panicked { message: e.to_string() })?
	}
}

/// What startup verified, served until the key is next written or removed.
#[derive(Default)]
struct Pinned {
	values: HashMap<(String, String, String), Option<Vec<u8>>>,
	lists: HashMap<(String, String), Vec<String>>,
}

/// A store's money-state gate, manifest and verified snapshot.
pub(super) struct Freshness {
	cell: Option<AttachedCell>,
	// What the cell held before this start.
	found: Option<FreshnessCellState>,
	mode: FreshnessStartMode,
	// Taken before any key's lock, never after.
	money_state_lock: tokio::sync::Mutex<()>,
	manifest: Mutex<Manifest>,
	pinned: Mutex<Pinned>,
	frozen: Arc<AtomicBool>,
	proven: AtomicBool,
}

/// The right to commit to `slot`, held while doing so.
pub(super) struct MoneyClaim<'a> {
	pub(super) slot: Slot,
	_lock: tokio::sync::MutexGuard<'a, ()>,
}

impl Freshness {
	/// Reads the cell, which has to happen before the server is asked anything.
	pub(super) async fn read_cell(
		options: Option<FreshnessOptions>, vss_url: &str, store_id: &str,
	) -> Result<Self, VssStoreBuildError> {
		let mode = options.as_ref().map(|options| options.mode).unwrap_or_default();
		let cell = options.map(|options| AttachedCell {
			cell: options.cell,
			id: StoreIdentity::derive(vss_url, store_id),
		});
		let found = match cell.as_ref() {
			Some(cell) => cell.read().await.map_err(|error| {
				VssStoreBuildError::FreshnessCellFailed { operation: "read", error }
			})?,
			None => None,
		};
		Ok(Self {
			cell,
			found,
			mode,
			money_state_lock: tokio::sync::Mutex::new(()),
			manifest: Mutex::default(),
			pinned: Mutex::default(),
			frozen: Arc::default(),
			proven: AtomicBool::new(false),
		})
	}

	/// The cell state this start has to agree with.
	fn binding(&self) -> Option<&FreshnessCellState> {
		match self.mode {
			FreshnessStartMode::Normal => self.found.as_ref(),
			FreshnessStartMode::ResetCell => None,
		}
	}

	fn mismatch(&self, mismatch: FreshnessMismatch) -> VssStoreBuildError {
		VssStoreBuildError::FreshnessMismatch { cell: self.found, mismatch }
	}

	pub(super) fn check_before_acquire(
		&self, observed: Option<LeaseState>, store_epoch: u64,
	) -> Result<(), VssStoreBuildError> {
		check_before_acquire(self.binding(), observed, store_epoch).map_err(|e| self.mismatch(e))
	}

	async fn record(&self, mark: FreshnessMark) -> Result<(), FreshnessCellError> {
		match self.cell.as_ref() {
			Some(cell) => cell.write(mark).await,
			None => Ok(()),
		}
	}

	async fn record_at_setup(&self, mark: FreshnessMark) -> Result<(), VssStoreBuildError> {
		self.record(mark)
			.await
			.map_err(|error| VssStoreBuildError::FreshnessCellFailed { operation: "write", error })
	}

	pub(super) fn proven(&self) -> bool {
		self.proven.load(Ordering::SeqCst)
	}

	pub(super) fn pending_ack(&self) -> PendingAck {
		PendingAck { frozen: Arc::clone(&self.frozen), state: Arc::default(), acknowledged: false }
	}

	/// Returns a claim if a write or removal of `slot` has to go through the manifest.
	pub(super) async fn claim(&self, slot: Option<Slot>, removal: bool) -> Option<MoneyClaim<'_>> {
		let slot = slot?;
		let lock = self.money_state_lock.lock().await;
		let bypasses = {
			let body = &self.manifest.lock().expect("lock").body;
			// A staged update's removal keeps the lock, to forget the update with it.
			body.is_superseded(&slot, removal) && !(removal && body.is_staged(&slot))
		};
		(!bypasses).then_some(MoneyClaim { slot, _lock: lock })
	}

	pub(super) fn requires(&self, slot: &Slot) -> bool {
		let manifest = self.manifest.lock().expect("lock");
		manifest.body.tracks(slot) || manifest.body.is_staged(slot)
	}

	fn expected(&self, slot: &Slot) -> Expected {
		self.manifest.lock().expect("lock").body.expected(slot)
	}

	/// Stops serving what startup read of a key that is about to change.
	pub(super) fn unpin(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) {
		let namespace = (primary_namespace.to_string(), secondary_namespace.to_string());
		let mut pinned = self.pinned.lock().expect("lock");
		pinned.lists.remove(&namespace);
		pinned.values.remove(&(namespace.0, namespace.1, key.to_string()));
	}

	fn pinned_value(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Option<Option<Vec<u8>>> {
		let path =
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string());
		self.pinned.lock().expect("lock").values.get(&path).cloned()
	}

	pub(super) fn pinned_list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Option<Vec<String>> {
		let namespace = (primary_namespace.to_string(), secondary_namespace.to_string());
		self.pinned.lock().expect("lock").lists.get(&namespace).cloned()
	}

	fn adopt(&self, manifest: Manifest, pinned: Pinned) {
		*self.manifest.lock().expect("lock") = manifest;
		*self.pinned.lock().expect("lock") = pinned;
	}
}

fn put_error(error: VssError) -> VssStoreBuildError {
	match error {
		// A successor took over, at an epoch the reply does not name.
		VssError::LeaseEpochMismatchError(_) => {
			VssStoreBuildError::KVStoreAlreadyInUse { lease_epoch: None, last_heartbeat_secs: None }
		},
		e => setup_error("PutObject", e),
	}
}

fn single_keys() -> [(Slot, &'static str, &'static str); 3] {
	[
		(
			Slot::Manager,
			CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MANAGER_PERSISTENCE_KEY,
		),
		(Slot::TenderSchema, TENDER_PRIMARY_NAMESPACE, TENDER_SCHEMA_KEY),
		(Slot::TenderMigration, TENDER_PRIMARY_NAMESPACE, TENDER_MIGRATION_KEY),
	]
}

impl VssStoreInner {
	fn manifest_item(&self, manifest: &Manifest, key_seq: i64) -> KeyValue {
		let key = self.build_obfuscated_key("", "", MANIFEST_KEY);
		let sealed = i64::try_from(manifest.freshness_seq).expect("freshness_seq overflowed");
		KeyValue {
			value: self.seal(&key, sealed, manifest.encode()),
			key,
			version: sealed - 1,
			key_seq: Some(key_seq),
		}
	}

	async fn put_at_setup(
		&self, client: &VssClient<CustomRetryPolicy>, items: Vec<KeyValue>,
	) -> Result<(), VssStoreBuildError> {
		let request = PutObjectRequest {
			store_id: self.store_id.clone(),
			global_version: None,
			transaction_items: items,
			delete_items: vec![],
			lease_epoch: Some(self.lease.epoch()),
		};
		client.put_object(&request).await.map(|_| ()).map_err(put_error)
	}

	/// Checks the store against its manifest and the cell, creating both on an empty one.
	///
	/// `initialized` is whether the server has seen data in the store, and `store_epoch` the lease
	/// epoch before this start.
	pub(super) async fn open(
		&self, client: &VssClient<CustomRetryPolicy>, initialized: bool, store_epoch: u64,
	) -> Result<(), VssStoreBuildError> {
		let schema = self.stored_schema(client).await?;
		if !initialized && self.freshness.binding().is_some() {
			return Err(self.freshness.mismatch(FreshnessMismatch::Uninitialized));
		}
		match schema {
			StoredSchema::V1 => self.verify(client, store_epoch).await,
			StoredSchema::Absent if initialized => Err(VssStoreBuildError::MissingInitializedState),
			StoredSchema::Absent => self.bootstrap(client).await,
		}
	}

	async fn bootstrap(
		&self, client: &VssClient<CustomRetryPolicy>,
	) -> Result<(), VssStoreBuildError> {
		let manifest = Manifest::genesis(self.lease.epoch().unsigned_abs());
		let items = vec![self.schema_item(), self.manifest_item(&manifest, SETUP_KEY_SEQ)];
		self.put_at_setup(client, items).await?;

		let mut pinned = Pinned::default();
		for (_, primary, key) in single_keys() {
			self.versions.seed(&self.build_obfuscated_key(primary, "", key), None);
			pinned.values.insert((primary.to_string(), String::new(), key.to_string()), None);
		}
		for namespace in manifest.body.listed_namespaces().into_keys() {
			pinned.lists.insert(namespace, Vec::new());
		}
		let mark = manifest.mark();
		self.freshness.adopt(manifest, pinned);
		self.freshness.record_at_setup(mark).await?;
		self.freshness.proven.store(true, Ordering::SeqCst);
		Ok(())
	}

	async fn verify(
		&self, client: &VssClient<CustomRetryPolicy>, store_epoch: u64,
	) -> Result<(), VssStoreBuildError> {
		let store_key = self.build_obfuscated_key("", "", MANIFEST_KEY);
		let corrupt =
			|cause: String| self.freshness.mismatch(FreshnessMismatch::CorruptManifest { cause });
		let (bytes, version) = match self.fetch(client, &store_key).await {
			Ok(found) => found,
			Err(FetchError::Request(VssError::NoSuchKeyError(..))) => {
				return Err(VssStoreBuildError::MissingFreshnessManifest)
			},
			Err(FetchError::Request(e)) => return Err(setup_error("GetObject", e)),
			Err(e) => return Err(corrupt(e.to_string())),
		};
		let manifest = Manifest::decode(&bytes, version).map_err(|e| corrupt(e.to_string()))?;
		let binding = self.freshness.binding().copied();
		if let Some(cell) = binding {
			check_lineage(&cell.mark, &manifest, store_epoch)
				.map_err(|e| self.freshness.mismatch(e))?;
		}

		let (body, pinned) = self.verify_keys(client, &manifest.body).await?;

		// A commit the cell missed has to be recorded before another one is made, or the next
		// start finds the store two ahead.
		if binding.is_some_and(|cell| cell.mark.freshness_seq < manifest.freshness_seq) {
			self.freshness.record_at_setup(manifest.mark()).await?;
		}
		let next = manifest.next(self.lease.epoch().unsigned_abs(), body);
		self.put_at_setup(client, vec![self.manifest_item(&next, SETUP_KEY_SEQ)]).await?;
		let mark = next.mark();
		self.freshness.adopt(next, pinned);
		self.freshness.record_at_setup(mark).await?;
		self.freshness.proven.store(binding.is_some(), Ordering::SeqCst);
		Ok(())
	}

	/// Reads every tracked key, returning what was found and `body` without the staged updates that
	/// are gone.
	async fn verify_keys(
		&self, client: &VssClient<CustomRetryPolicy>, body: &Body,
	) -> Result<(Body, Pinned), VssStoreBuildError> {
		let mut pinned = Pinned::default();
		for (slot, primary, key) in single_keys() {
			self.verify_key(client, body.expected(&slot), primary, "", key, &mut pinned).await?;
		}

		for ((primary, secondary), required) in body.listed_namespaces() {
			let listed = self
				.list_internal(client, primary.clone(), secondary.clone())
				.await
				.map_err(|e| VssStoreBuildError::TransportFailed {
					operation: "ListKeyVersions",
					message: e.to_string(),
				})?;
			let mismatch = |key: &str, mismatch| {
				self.freshness.mismatch(FreshnessMismatch::Key {
					primary_namespace: primary.clone(),
					secondary_namespace: secondary.clone(),
					key: key.to_string(),
					mismatch,
				})
			};
			let present: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
			if let Some(key) = required.iter().find(|key| !present.contains(key.as_str())) {
				return Err(mismatch(key, KeyMismatch::Missing));
			}
			for key in &listed {
				let slot = Slot::route(&primary, &secondary, key).map_err(|e| {
					mismatch(key, KeyMismatch::Unreadable { message: e.to_string() })
				})?;
				let expected = slot.map_or(Expected::Any, |slot| body.expected(&slot));
				match expected {
					Expected::Any => {},
					Expected::Absent => return Err(mismatch(key, KeyMismatch::Unexpected)),
					Expected::Is(_) => {
						self.verify_key(client, expected, &primary, &secondary, key, &mut pinned)
							.await?;
					},
				}
			}
			pinned.lists.insert((primary, secondary), listed);
		}

		let mut verified = body.clone();
		let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		for (monitor, updates) in &body.staged {
			for (update_id, entry) in updates {
				let key = update_id.to_string();
				let found = self
					.verify_key(client, Expected::Any, primary, monitor, &key, &mut pinned)
					.await?;
				match found {
					// No monitor applies it yet, so nothing is lost with it.
					None => verified.unstage(monitor, *update_id),
					Some((plaintext, version)) => Expected::Is(*entry)
						.check(Some((&plaintext, version)))
						.map_err(|mismatch| {
							self.freshness.mismatch(FreshnessMismatch::Key {
								primary_namespace: primary.to_string(),
								secondary_namespace: monitor.clone(),
								key: key.clone(),
								mismatch,
							})
						})?,
				}
			}
		}
		Ok((verified, pinned))
	}

	/// Reads one key, checks it, and pins what was found.
	async fn verify_key(
		&self, client: &VssClient<CustomRetryPolicy>, expected: Expected, primary_namespace: &str,
		secondary_namespace: &str, key: &str, pinned: &mut Pinned,
	) -> Result<Option<(Vec<u8>, i64)>, VssStoreBuildError> {
		let mismatch = |mismatch| {
			self.freshness.mismatch(FreshnessMismatch::Key {
				primary_namespace: primary_namespace.to_string(),
				secondary_namespace: secondary_namespace.to_string(),
				key: key.to_string(),
				mismatch,
			})
		};
		let store_key = self.build_obfuscated_key(primary_namespace, secondary_namespace, key);
		let found = match self.fetch(client, &store_key).await {
			Ok(found) => Some(found),
			Err(FetchError::Request(VssError::NoSuchKeyError(..))) => None,
			Err(FetchError::Request(e)) => return Err(setup_error("GetObject", e)),
			Err(e) => return Err(mismatch(KeyMismatch::Unreadable { message: e.to_string() })),
		};
		expected
			.check(found.as_ref().map(|(plaintext, version)| (&plaintext[..], *version)))
			.map_err(mismatch)?;
		self.versions.seed(&store_key, found.as_ref().map(|(_, version)| *version));
		pinned.values.insert(
			(primary_namespace.to_string(), secondary_namespace.to_string(), key.to_string()),
			found.as_ref().map(|(plaintext, _)| plaintext.clone()),
		);
		Ok(found)
	}

	/// Writes `value` to `slot`, or removes it, in one request with the next manifest.
	///
	/// The caller must hold the claim on `slot` and then the key's lock.
	pub(super) async fn commit_money_state(
		&self, client: &VssClient<CustomRetryPolicy>, slot: &Slot, store_key: String, name: String,
		value: Option<Vec<u8>>, key_seq: i64, send: &SendState,
	) -> io::Result<()> {
		self.lease.check_held()?;
		if self.freshness.frozen.load(Ordering::SeqCst) {
			return Err(io::Error::new(ErrorKind::Other, GateFrozen));
		}
		let current = self.freshness.manifest.lock().expect("lock").clone();
		let expected = self.expected_version(client, &store_key).await?;
		if value.is_none()
			&& expected.is_none()
			&& !current.body.tracks(slot)
			&& !current.body.is_staged(slot)
		{
			return self.delete_target(client, store_key, name, expected, key_seq).await;
		}

		let mut body = current.body.clone();
		let mut transaction_items = Vec::with_capacity(2);
		let mut delete_items = Vec::new();
		let mutation = match value {
			Some(plaintext) => {
				let sealed = expected.unwrap_or(0).checked_add(1).ok_or_else(|| {
					let msg = format!("The version of key {} is exhausted", name);
					io::Error::new(ErrorKind::InvalidData, msg)
				})?;
				body.put(slot, sealed, &plaintext)?;
				transaction_items.push(KeyValue {
					value: self.seal(&store_key, sealed, plaintext),
					key: store_key.clone(),
					version: expected.unwrap_or(0),
					key_seq: Some(key_seq),
				});
				Mutation::Put
			},
			None => {
				body.remove(slot);
				delete_items.extend(expected.map(|version| KeyValue {
					key: store_key.clone(),
					version,
					value: vec![],
					key_seq: Some(key_seq),
				}));
				Mutation::Delete
			},
		};
		let next = current.next(self.lease.epoch().unsigned_abs(), body);
		// Allocated under the money-state lock, so that the manifest's `key_seq`s are in the order
		// of its commits.
		transaction_items.push(self.manifest_item(&next, self.next_key_seq()));
		let request = PutObjectRequest {
			store_id: self.store_id.clone(),
			global_version: None,
			transaction_items,
			delete_items,
			lease_epoch: Some(self.lease.epoch()),
		};

		self.lease.check_held()?;
		if !send.try_send() {
			let msg = format!("Not committing key {}: its caller stopped waiting", name);
			return Err(io::Error::new(ErrorKind::Interrupted, msg));
		}
		let freeze = FreezeOnDrop(Some(&self.freshness.frozen));
		let result = client.put_object(&request).await;
		self.versions.settle(&store_key, expected, mutation, &result);
		result
			.map_err(|e| self.lease.mutation_error(e, format!("Failed to commit key {}", name)))?;

		let mark = next.mark();
		*self.freshness.manifest.lock().expect("lock") = next;
		self.freshness
			.record(mark)
			.await
			.map_err(|error| io::Error::new(ErrorKind::Other, CellWriteFailed { mark, error }))?;
		freeze.disarm();
		Ok(())
	}

	/// Serves a read from the startup snapshot, or from the server, checked against the manifest.
	pub(super) async fn read_verified(
		&self, client: &VssClient<CustomRetryPolicy>, primary_namespace: String,
		secondary_namespace: String, key: String, locking_key: String,
	) -> io::Result<Vec<u8>> {
		check_namespace_key_validity(&primary_namespace, &secondary_namespace, Some(&key), "read")?;
		let name = format!("{}/{}/{}", primary_namespace, secondary_namespace, key);
		let not_found = || {
			let msg = format!("Failed to read from key {}: not found", name);
			io::Error::new(ErrorKind::NotFound, msg)
		};
		if let Some(pinned) =
			self.freshness.pinned_value(&primary_namespace, &secondary_namespace, &key)
		{
			return pinned.ok_or_else(not_found);
		}
		let Some(slot) = Slot::route(&primary_namespace, &secondary_namespace, &key)? else {
			return self.read_internal(client, primary_namespace, secondary_namespace, key).await;
		};

		let store_key = self.build_obfuscated_key(&primary_namespace, &secondary_namespace, &key);
		// Held so that no write is between its acknowledgement and the manifest's update.
		let lock_ref = self.get_inner_lock_ref(locking_key.clone());
		let (found, expected) = {
			let _key = lock_ref.lock().await;
			(self.fetch(client, &store_key).await, self.freshness.expected(&slot))
		};
		self.clean_locks(lock_ref, locking_key);

		let found = match found {
			Ok(found) => Ok(found),
			Err(e @ FetchError::Request(VssError::NoSuchKeyError(..))) => Err(e),
			Err(e) => return Err(e.into_io(&name)),
		};
		expected
			.check(found.as_ref().ok().map(|(plaintext, version)| (&plaintext[..], *version)))
			.map_err(|mismatch| {
				let msg = format!("Refusing key {}: it {}", name, mismatch);
				io::Error::new(ErrorKind::InvalidData, msg)
			})?;
		found.map(|(plaintext, _)| plaintext).map_err(|e| e.into_io(&name))
	}
}
