// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Local storage with which a host detects that a [`VssStore`]'s server rolled it back.
//!
//! [`VssStore`]: crate::io::vss_store::VssStore

use std::fmt;
use std::sync::Arc;

use bitcoin::hashes::{sha256, Hash, HashEngine};

const STORE_IDENTITY_TAG: &[u8] = b"tender-vss-store-identity-v1";
const CELL_STATE_FORMAT: u8 = 1;

/// The key under which a [`FreshnessCell`] holds one store's state.
///
/// Another server URL or store id gives another identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoreIdentity([u8; 32]);

impl StoreIdentity {
	/// The identity a [`VssStore`] at `vss_url` with `store_id` hands its cell.
	///
	/// [`VssStore`]: crate::io::vss_store::VssStore
	pub fn derive(vss_url: &str, store_id: &str) -> Self {
		let mut engine = sha256::Hash::engine();
		engine.input(STORE_IDENTITY_TAG);
		engine.input(canonical_url(vss_url).as_bytes());
		engine.input(&[0]);
		engine.input(store_id.as_bytes());
		Self(sha256::Hash::from_engine(engine).to_byte_array())
	}

	/// The identity's bytes.
	pub fn to_bytes(&self) -> [u8; 32] {
		self.0
	}
}

/// Lowercases the scheme and host, and drops a default port and trailing slashes.
fn canonical_url(url: &str) -> String {
	let Some((scheme, rest)) = url.split_once("://") else {
		return url.trim_end_matches('/').to_string();
	};
	let scheme = scheme.to_ascii_lowercase();
	let path_start = rest.find(['/', '?', '#']).unwrap_or(rest.len());
	let (authority, path) = rest.split_at(path_start);
	let (user, host) = match authority.rfind('@') {
		Some(at) => authority.split_at(at + 1),
		None => ("", authority),
	};
	let host = host.to_ascii_lowercase();
	let default_port = match scheme.as_str() {
		"http" => Some(":80"),
		"https" => Some(":443"),
		_ => None,
	};
	let host = default_port.and_then(|port| host.strip_suffix(port)).unwrap_or(&host);
	format!("{}://{}{}{}", scheme, user, host, path.trim_end_matches('/'))
}

/// A point in a store's history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshnessMark {
	/// The lease epoch of the instance that made the last money-state write.
	pub lease_epoch: u64,
	/// The number of money-state commits the store has seen, at least 1.
	pub freshness_seq: u64,
	/// A hash over this commit and all before it.
	pub lineage_hash: [u8; 32],
}

/// Whether a cell's device may still start from its mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessHandoffState {
	/// The device is the store's current user.
	Active,
	/// Another device took the store over. Starting is refused.
	HandedOff,
}

/// What a [`FreshnessCell`] holds for one store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshnessCellState {
	/// Whether the device may still start.
	pub handoff: FreshnessHandoffState,
	/// The last commit the device saw acknowledged.
	pub mark: FreshnessMark,
}

impl FreshnessCellState {
	/// The length of [`Self::encode`]'s output.
	pub const ENCODED_LEN: usize = 50;

	/// The canonical encoding: format `1`, handoff state (`0` active, `1` handed off), then the
	/// big-endian lease epoch and sequence, then the lineage hash.
	pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
		let mut bytes = [0; Self::ENCODED_LEN];
		bytes[0] = CELL_STATE_FORMAT;
		bytes[1] = match self.handoff {
			FreshnessHandoffState::Active => 0,
			FreshnessHandoffState::HandedOff => 1,
		};
		bytes[2..10].copy_from_slice(&self.mark.lease_epoch.to_be_bytes());
		bytes[10..18].copy_from_slice(&self.mark.freshness_seq.to_be_bytes());
		bytes[18..].copy_from_slice(&self.mark.lineage_hash);
		bytes
	}

	/// Reads back [`Self::encode`]'s output.
	pub fn decode(bytes: &[u8]) -> Result<Self, FreshnessCellError> {
		let bytes: &[u8; Self::ENCODED_LEN] = bytes
			.try_into()
			.map_err(|_| FreshnessCellError::InvalidLength { found: bytes.len() })?;
		if bytes[0] != CELL_STATE_FORMAT {
			return Err(FreshnessCellError::UnknownFormat { found: bytes[0] });
		}
		let handoff = match bytes[1] {
			0 => FreshnessHandoffState::Active,
			1 => FreshnessHandoffState::HandedOff,
			found => return Err(FreshnessCellError::UnknownHandoffState { found }),
		};
		let mark = FreshnessMark {
			lease_epoch: u64::from_be_bytes(bytes[2..10].try_into().expect("8 bytes")),
			freshness_seq: u64::from_be_bytes(bytes[10..18].try_into().expect("8 bytes")),
			lineage_hash: bytes[18..].try_into().expect("32 bytes"),
		};
		Ok(Self { handoff, mark })
	}
}

/// How startup treats what a [`FreshnessCell`] holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FreshnessStartMode {
	/// Refuses a store that is not the one the cell saw, or its single direct successor.
	#[default]
	Normal,
	/// Replaces the cell's state with whatever the store holds.
	///
	/// On a rolled-back store this can cost the channel balance, so a host must ask the user to
	/// confirm each use.
	ResetCell,
}

/// Why a [`FreshnessCell`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshnessCellError {
	/// The host's storage failed.
	Storage {
		/// The cause.
		message: String,
	},
	/// The call into the host's storage panicked.
	Panicked {
		/// The cause.
		message: String,
	},
	/// An encoded state of the wrong length.
	InvalidLength {
		/// The length found.
		found: usize,
	},
	/// An encoded state in a format this version does not read.
	UnknownFormat {
		/// The format byte found.
		found: u8,
	},
	/// An encoded state with an unknown handoff state.
	UnknownHandoffState {
		/// The byte found.
		found: u8,
	},
}

impl fmt::Display for FreshnessCellError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::Storage { message } => write!(f, "cell storage failed: {}", message),
			Self::Panicked { message } => write!(f, "cell storage panicked: {}", message),
			Self::InvalidLength { found } => write!(f, "cell state of {} bytes", found),
			Self::UnknownFormat { found } => write!(f, "cell state in unknown format {}", found),
			Self::UnknownHandoffState { found } => {
				write!(f, "cell state with unknown handoff state {}", found)
			},
		}
	}
}

impl std::error::Error for FreshnessCellError {}

/// A small record a host keeps on the device, out of the VSS server's reach.
///
/// [`Self::write`] must be failure-atomic, leaving the old or the new state after a crash and never
/// a mix, and durable once it returns `Ok`. Both calls run on a blocking thread.
pub trait FreshnessCell: Send + Sync {
	/// Returns the state last written for `id`, or `None` if there never was one.
	fn read(&self, id: &StoreIdentity) -> Result<Option<FreshnessCellState>, FreshnessCellError>;

	/// Replaces the state of `id`.
	fn write(
		&self, id: &StoreIdentity, state: &FreshnessCellState,
	) -> Result<(), FreshnessCellError>;
}

#[derive(Clone)]
pub(crate) struct FreshnessOptions {
	pub(crate) cell: Arc<dyn FreshnessCell>,
	pub(crate) mode: FreshnessStartMode,
}

/// How a tracked key differs from what the store's manifest records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMismatch {
	/// The key is recorded and the server does not have it.
	Missing,
	/// The server has a key that the manifest says is absent.
	Unexpected,
	/// The server has another value than the recorded one.
	Changed {
		/// The recorded version.
		expected_version: i64,
		/// The version served.
		found_version: i64,
	},
	/// The value served does not authenticate, or the key has a name no writer uses.
	Unreadable {
		/// The cause.
		message: String,
	},
}

impl fmt::Display for KeyMismatch {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::Missing => write!(f, "is missing"),
			Self::Unexpected => write!(f, "should be absent"),
			Self::Changed { expected_version, found_version } => write!(
				f,
				"is not the value recorded at version {}, served at version {}",
				expected_version, found_version
			),
			Self::Unreadable { message } => write!(f, "is unreadable: {}", message),
		}
	}
}

/// Why a store is not fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshnessMismatch {
	/// The cell's device handed the store over.
	HandedOff,
	/// The cell has seen the store, and the server says it is empty.
	StoreEmpty,
	/// The cell has seen the store, and the server says nothing was ever written to it.
	Uninitialized,
	/// The server's lease epoch is below the cell's.
	LeaseEpochBehind {
		/// The server's epoch.
		store_epoch: u64,
	},
	/// The manifest was written at a later epoch than the server says the store has reached.
	ManifestAheadOfLease {
		/// The manifest's epoch.
		manifest_epoch: u64,
		/// The server's epoch before this start.
		store_epoch: u64,
	},
	/// The manifest is neither the cell's mark nor its direct successor.
	Diverged {
		/// The manifest's mark.
		store: FreshnessMark,
	},
	/// The manifest is damaged or is not the version served.
	CorruptManifest {
		/// The cause.
		cause: String,
	},
	/// A tracked key is not as the manifest records it.
	Key {
		/// The key's primary namespace.
		primary_namespace: String,
		/// The key's secondary namespace.
		secondary_namespace: String,
		/// The key.
		key: String,
		/// How it differs.
		mismatch: KeyMismatch,
	},
}

impl fmt::Display for FreshnessMismatch {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::HandedOff => write!(f, "the store was handed off to another device"),
			Self::StoreEmpty => write!(f, "the server says the store is empty"),
			Self::Uninitialized => write!(f, "the server says the store was never written to"),
			Self::LeaseEpochBehind { store_epoch } => {
				write!(f, "the server's lease epoch {} is behind", store_epoch)
			},
			Self::ManifestAheadOfLease { manifest_epoch, store_epoch } => write!(
				f,
				"the manifest was written at epoch {}, after the server's epoch {}",
				manifest_epoch, store_epoch
			),
			Self::Diverged { store } => write!(
				f,
				"the store is at epoch {} and sequence {} of another history",
				store.lease_epoch, store.freshness_seq
			),
			Self::CorruptManifest { cause } => write!(f, "the manifest is corrupt: {}", cause),
			Self::Key { primary_namespace, secondary_namespace, key, mismatch } => {
				write!(f, "key {}/{}/{} {}", primary_namespace, secondary_namespace, key, mismatch)
			},
		}
	}
}
