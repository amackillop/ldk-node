// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! What a removed outbound Lightning payment leaves behind: its last attempt number.
//!
//! A removed send's attempt IDs must never be handed off again, and an event for one of them must
//! never bind to a later send, so the attempt outlives the record in a namespace of its own.

use std::ops::Deref;

use lightning::impl_writeable_tlv_based;
use lightning::ln::channelmanager::PaymentId;
use lightning_types::payment::PaymentHash;

use crate::data_store::{DataStore, KeepLeastRecentlyUsed, StorableObject};
use crate::fail_stop::{FailStopCell, FailStopOperation};
use crate::logger::LdkLogger;
use crate::payment::attempt::attempt_id;
use crate::Error;

pub(crate) const OUTBOUND_TOMBSTONES_PRIMARY_NAMESPACE: &str = "outbound_tombstones";
pub(crate) const OUTBOUND_TOMBSTONES_SECONDARY_NAMESPACE: &str = "";

/// The last attempt of a removed outbound Lightning payment, keyed by its record's ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutboundTombstone {
	pub(crate) id: PaymentId,
	pub(crate) attempt: u32,
}

impl_writeable_tlv_based!(OutboundTombstone, {
	(0, id, required),
	(1_000_003, attempt, required),
});

impl StorableObject for OutboundTombstone {
	type Id = PaymentId;

	fn id(&self) -> PaymentId {
		self.id
	}
}

impl OutboundTombstone {
	/// Whether an event handed off under `event_id` for `hash` belongs to this removed payment:
	/// it is one of the hand-off IDs of attempts `0..=attempt`.
	pub(crate) fn names(&self, event_id: PaymentId, hash: &PaymentHash) -> bool {
		(0..=self.attempt).any(|attempt| attempt_id(hash, attempt) == event_id)
	}
}

pub(crate) struct TombstoneStore<L: Deref>(DataStore<OutboundTombstone, L, KeepLeastRecentlyUsed>)
where
	L::Target: LdkLogger;

impl<L: Deref> TombstoneStore<L>
where
	L::Target: LdkLogger,
{
	pub(crate) fn new(store: DataStore<OutboundTombstone, L, KeepLeastRecentlyUsed>) -> Self {
		Self(store)
	}

	pub(crate) async fn get(&self, id: &PaymentId) -> Result<Option<OutboundTombstone>, Error> {
		self.0.get(id).await
	}

	/// Records that the payment `id` was removed at `attempt`, keeping a larger attempt already
	/// recorded, so no removal can lower it (J8). A payment-path write (J11).
	pub(crate) async fn record(
		&self, id: PaymentId, attempt: u32, fail_stop: &FailStopCell,
	) -> Result<(), Error> {
		self.0
			.mutate_guarded(&id, fail_stop, FailStopOperation::TombstoneWrite, id, |current| {
				match current {
					Some(current) if current.attempt >= attempt => None,
					_ => Some(OutboundTombstone { id, attempt }),
				}
			})
			.await
			.map(|_| ())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_tombstone_names_every_attempt_up_to_its_last() {
		let hash = PaymentHash([7; 32]);
		let tombstone = OutboundTombstone { id: PaymentId(hash.0), attempt: 2 };
		assert!((0..=2).all(|attempt| tombstone.names(attempt_id(&hash, attempt), &hash)));
		assert!(!tombstone.names(attempt_id(&hash, 3), &hash));
		assert!(!tombstone.names(PaymentId([8; 32]), &hash));
	}
}
