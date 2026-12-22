// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The reservation a send holds from before its hand-off to LDK until it is released.
//!
//! A reservation is a Pending outbound record with an open entry in the reservation index. The
//! entry tells a record this node reserved before its hand-off from one older code wrote, which
//! may have reached LDK (J7). Only a release that proves no attempt is in flight or succeeded
//! ends one (J0).

use std::collections::HashSet;
use std::ops::Deref;
use std::sync::Arc;

use lightning::events::PaymentFailureReason;
use lightning::impl_writeable_tlv_based;
use lightning::ln::channelmanager::{PaymentId, RecentPaymentDetails};
use lightning::ln::outbound_payment::RetryableSendFailure;
use lightning_types::payment::PaymentHash;

use crate::data_store::{DataStore, KeepAllEntries, StorableObject};
use crate::event::{Event, EventQueue};
use crate::fail_stop::{FailStopCell, FailStopOperation};
use crate::logger::{log_error, log_info, LdkLogger, Logger};
use crate::payment::attempt::{
	attempt_id, hand_off_id, is_outbound_lightning, next_attempt, SendRefusal,
	FIRST_NUMBERED_ATTEMPT,
};
use crate::payment::store::{
	PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus, StoredPaymentDetails,
};
use crate::payment::tombstone::OutboundTombstone;
use crate::types::{ChannelManager, PaymentStore, TombstoneStore};
use crate::Error;

pub(crate) const OUTBOUND_RESERVATIONS_PRIMARY_NAMESPACE: &str = "outbound_reservations";
pub(crate) const OUTBOUND_RESERVATIONS_SECONDARY_NAMESPACE: &str = "";

/// An open reservation: the record it holds, at the attempt it was reserved for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReservationEntry {
	pub(crate) id: PaymentId,
	pub(crate) attempt: u32,
}

impl_writeable_tlv_based!(ReservationEntry, {
	(0, id, required),
	(1_000_003, attempt, required),
});

impl StorableObject for ReservationEntry {
	type Id = PaymentId;

	fn id(&self) -> PaymentId {
		self.id
	}
}

/// What LDK's `list_recent_payments` says about a payment hash, for J9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listed {
	/// An attempt for the hash succeeded under `payment_id`.
	Fulfilled { payment_id: PaymentId, fee_paid_msat: Option<u64> },
	/// An attempt for the hash is in flight, or abandoned but not yet resolved.
	Unresolved { payment_id: PaymentId },
}

/// The entries LDK lists for `hash`, probes left out.
pub(crate) fn listed_for(recent: &[RecentPaymentDetails], hash: &PaymentHash) -> Vec<Listed> {
	recent
		.iter()
		.filter_map(|entry| match entry {
			RecentPaymentDetails::Fulfilled { payment_id, payment_hash, fee_paid_msat }
				if payment_hash.as_ref() == Some(hash) =>
			{
				Some(Listed::Fulfilled { payment_id: *payment_id, fee_paid_msat: *fee_paid_msat })
			},
			RecentPaymentDetails::Pending { payment_id, payment_hash, is_probe: false, .. }
			| RecentPaymentDetails::Abandoned { payment_id, payment_hash, is_probe: false }
				if payment_hash == hash =>
			{
				Some(Listed::Unresolved { payment_id: *payment_id })
			},
			_ => None,
		})
		.collect()
}

/// Why a send may not reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReserveRefusal {
	/// The record's state or attempt counter refuses a new attempt.
	Attempt(SendRefusal),
	/// LDK lists an attempt for the hash whose ID no attempt of the record handed off.
	FulfilledUnderUnknownId { payment_id: PaymentId },
	/// LDK lists the hash of a payment that was removed.
	ListedAfterRemoval { payment_id: PaymentId },
	/// The key holds a record that is not an outbound Lightning payment, which a send never
	/// overwrites.
	OtherPayment { direction: PaymentDirection },
	/// LDK lists an attempt for the hash that is in flight or not yet resolved (J9).
	Unresolved { payment_id: PaymentId },
}

impl From<ReserveRefusal> for Error {
	fn from(refusal: ReserveRefusal) -> Self {
		match refusal {
			ReserveRefusal::Attempt(refusal) => refusal.into(),
			ReserveRefusal::FulfilledUnderUnknownId { .. }
			| ReserveRefusal::ListedAfterRemoval { .. }
			| ReserveRefusal::OtherPayment { .. }
			| ReserveRefusal::Unresolved { .. } => Error::DuplicatePayment,
		}
	}
}

/// What a reserve does, decided under the payment store's lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReserveDecision {
	/// Refuse, writing nothing.
	Refuse(ReserveRefusal),
	/// An earlier attempt succeeded, which the record does not show: write `record` as
	/// Succeeded, then refuse the send as a duplicate.
	Repair { record: StoredPaymentDetails },
	/// Open the reservation at `attempt`.
	Reserve { attempt: u32 },
}

/// How a reserve ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReserveOutcome {
	/// Refused, with nothing written.
	Refused(ReserveRefusal),
	/// The record was repaired to Succeeded at `attempt`, and the send is a duplicate.
	Repaired { attempt: u32 },
	/// The entry and the Pending record are durable at `attempt`.
	Reserved { attempt: u32 },
}

/// What a repair writes when no record is left to repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepairTemplate {
	/// The send's own record, as the reserve would write it.
	pub(crate) record: PaymentDetails,
	/// The amount the invoice itself asks for, a fact about the hash.
	pub(crate) invoice_amount_msat: Option<u64>,
}

/// The refusal a reserve owes the record under its key alone: another payment's, or a send in
/// flight or succeeded. Decided before the tombstone or LDK's listing is read.
pub(crate) fn refuse_existing(existing: Option<&StoredPaymentDetails>) -> Option<ReserveRefusal> {
	match existing {
		Some(record)
			if record.details.direction != PaymentDirection::Outbound
				|| !record.details.kind.is_lightning_payment() =>
		{
			Some(ReserveRefusal::OtherPayment { direction: record.details.direction })
		},
		Some(record) if record.details.status != PaymentStatus::Failed => {
			Some(ReserveRefusal::Attempt(SendRefusal::InFlightOrSucceeded {
				attempt: record.attempt.unwrap_or(0),
				status: record.details.status,
			}))
		},
		_ => None,
	}
}

/// Decides a reserve (J2, J9). `hash` is `None` for a send outside J9, such as BOLT 12.
pub(crate) fn decide_reserve(
	existing: Option<&StoredPaymentDetails>, removed: Option<&OutboundTombstone>,
	listed: &[Listed], hash: Option<&PaymentHash>, template: &RepairTemplate,
) -> ReserveDecision {
	if let Some(refusal) = refuse_existing(existing) {
		return ReserveDecision::Refuse(refusal);
	}

	if let Some(hash) = hash {
		if let Some(first) = listed.first() {
			if removed.is_some() {
				let payment_id = match first {
					Listed::Fulfilled { payment_id, .. } | Listed::Unresolved { payment_id } => {
						*payment_id
					},
				};
				return ReserveDecision::Refuse(ReserveRefusal::ListedAfterRemoval { payment_id });
			}
		}
		let fulfilled = listed.iter().find_map(|entry| match entry {
			Listed::Fulfilled { payment_id, fee_paid_msat } => Some((*payment_id, *fee_paid_msat)),
			Listed::Unresolved { .. } => None,
		});
		if let Some((payment_id, fee_paid_msat)) = fulfilled {
			return repair(existing, hash, payment_id, fee_paid_msat, template);
		}
		if let Some(Listed::Unresolved { payment_id }) = listed.first() {
			return ReserveDecision::Refuse(ReserveRefusal::Unresolved { payment_id: *payment_id });
		}
	}

	let first = if hash.is_some() { FIRST_NUMBERED_ATTEMPT } else { 0 };
	match next_attempt(existing, removed, first) {
		Ok(attempt) => ReserveDecision::Reserve { attempt },
		Err(refusal) => ReserveDecision::Refuse(ReserveRefusal::Attempt(refusal)),
	}
}

/// Writes Succeeded over a record older code lost or wrote Failed over a success, but only at an
/// attempt whose hand-off ID LDK lists as fulfilled: a replayed `PaymentSent` then still binds
/// (J3), and a later tombstone covers that ID (J8). Its amount is the invoice's own or `None`,
/// since a caller's amount is not a fact about the hash, and its preimage is `None`, since
/// `Fulfilled` carries none.
fn repair(
	existing: Option<&StoredPaymentDetails>, hash: &PaymentHash, payment_id: PaymentId,
	fee_paid_msat: Option<u64>, template: &RepairTemplate,
) -> ReserveDecision {
	let refuse = ReserveDecision::Refuse(ReserveRefusal::FulfilledUnderUnknownId { payment_id });
	let mut record = match existing {
		Some(record) => {
			let attempt = record.attempt.unwrap_or(0);
			if !(0..=attempt).any(|j| attempt_id(hash, j) == payment_id) {
				return refuse;
			}
			let mut record = record.clone();
			record.attempt = Some(attempt);
			record
		},
		None if payment_id == PaymentId(hash.0) => {
			StoredPaymentDetails::new_attempt(template.record.clone(), 0)
		},
		None => return refuse,
	};
	record.details.amount_msat = template.invoice_amount_msat;
	record.details.kind = without_preimage(record.details.kind);
	record.details.status = PaymentStatus::Succeeded;
	record.details.fee_paid_msat = fee_paid_msat;
	record.failure_reason = None;
	ReserveDecision::Repair { record }
}

/// `Fulfilled` carries no preimage, so a recreated record claims none.
fn without_preimage(kind: PaymentKind) -> PaymentKind {
	match kind {
		PaymentKind::Bolt11 { hash, secret, counterparty_skimmed_fee_msat, .. } => {
			PaymentKind::Bolt11 { hash, preimage: None, secret, counterparty_skimmed_fee_msat }
		},
		PaymentKind::Spontaneous { hash, .. } => PaymentKind::Spontaneous { hash, preimage: None },
		other => other,
	}
}

/// What a send returns for a hand-off LDK refused with `failure`, and the reason its rollback
/// publishes: the one LDK gives the same condition when it fails a payment later.
pub(crate) fn refused_hand_off(
	failure: RetryableSendFailure,
) -> (Error, Option<PaymentFailureReason>) {
	match failure {
		RetryableSendFailure::DuplicatePayment => (Error::DuplicatePayment, None),
		RetryableSendFailure::OnionPacketSizeExceeded => (Error::PaymentSendingFailed, None),
		RetryableSendFailure::PaymentExpired => {
			(Error::PaymentSendingFailed, Some(PaymentFailureReason::PaymentExpired))
		},
		RetryableSendFailure::RouteNotFound => {
			(Error::RouteNotFound, Some(PaymentFailureReason::RouteNotFound))
		},
	}
}

/// The state the path ending a reservation left the record in (J10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
	/// A release (r1, r2) or `PaymentSent`: the record is no longer Pending at the attempt.
	Released,
	/// The hand-off's `DuplicatePayment`: the record stays Pending at the attempt, so later
	/// events bind to it.
	StillPending,
}

/// Whether the entry for `attempt` may be removed, given the record now under its key (J10).
pub(crate) fn may_end(record: Option<&StoredPaymentDetails>, attempt: u32, ended: Ended) -> bool {
	let pending_at_attempt = record.is_some_and(|record| {
		record.details.status == PaymentStatus::Pending && record.attempt == Some(attempt)
	});
	match ended {
		Ended::Released => !pending_at_attempt,
		Ended::StillPending => pending_at_attempt,
	}
}

/// What a build does with an open entry (r3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reconcile {
	/// The record is gone, or no longer Pending at the entry's attempt: the entry goes.
	DropEntry,
	/// LDK lists the attempt's hand-off ID, so it may be in flight or have succeeded (J0).
	Keep,
	/// LDK does not list the attempt: write `failed`, publish, then the entry goes.
	Release { failed: StoredPaymentDetails, hash: Option<PaymentHash> },
}

/// Decides an open entry at build, against the IDs LDK's restored state lists (J0, J7).
pub(crate) fn reconcile(
	record: Option<&StoredPaymentDetails>, entry: &ReservationEntry, listed: &HashSet<PaymentId>,
) -> Reconcile {
	let reserved = record.filter(|record| {
		is_outbound_lightning(record)
			&& record.details.status == PaymentStatus::Pending
			&& record.attempt == Some(entry.attempt)
	});
	let Some((record, hand_off)) =
		reserved.and_then(|record| Some((record, hand_off_id(record, entry.attempt)?)))
	else {
		return Reconcile::DropEntry;
	};
	if listed.contains(&hand_off) {
		return Reconcile::Keep;
	}
	let mut failed = record.clone();
	failed.details.status = PaymentStatus::Failed;
	let hash = match failed.details.kind {
		PaymentKind::Bolt11 { hash, .. } | PaymentKind::Spontaneous { hash, .. } => Some(hash),
		PaymentKind::Bolt12Offer { hash, .. } | PaymentKind::Bolt12Refund { hash, .. } => hash,
		PaymentKind::Onchain { .. } => None,
	};
	Reconcile::Release { failed, hash }
}

/// The ID of each payment LDK lists, in any state.
pub(crate) fn listed_ids(recent: &[RecentPaymentDetails]) -> HashSet<PaymentId> {
	recent
		.iter()
		.map(|entry| match entry {
			RecentPaymentDetails::Abandoned { payment_id, .. }
			| RecentPaymentDetails::AwaitingInvoice { payment_id }
			| RecentPaymentDetails::Fulfilled { payment_id, .. }
			| RecentPaymentDetails::Pending { payment_id, .. } => *payment_id,
		})
		.collect()
}

pub(crate) struct ReservationIndex<L: Deref>(DataStore<ReservationEntry, L, KeepAllEntries>)
where
	L::Target: LdkLogger;

impl<L: Deref> ReservationIndex<L>
where
	L::Target: LdkLogger,
{
	pub(crate) fn new(store: DataStore<ReservationEntry, L, KeepAllEntries>) -> Self {
		Self(store)
	}

	/// Opens the entry for `id` at `attempt`, replacing any entry under the key. A payment-path
	/// write (J11).
	pub(crate) async fn open(
		&self, id: PaymentId, attempt: u32, fail_stop: &FailStopCell,
	) -> Result<(), Error> {
		self.0
			.mutate_guarded(&id, fail_stop, FailStopOperation::IndexWrite, id, |_| {
				Some(ReservationEntry { id, attempt })
			})
			.await
			.map(|_| ())
	}

	/// Removes the entry for `id` only while it holds `attempt` (J10). A payment-path delete
	/// (J11).
	pub(crate) async fn close(
		&self, id: PaymentId, attempt: u32, fail_stop: &FailStopCell,
	) -> Result<bool, Error> {
		self.0
			.remove_if_guarded(&id, fail_stop, FailStopOperation::IndexRemoval, id, |entry| {
				entry.attempt == attempt
			})
			.await
	}

	pub(crate) async fn entries(&self) -> Vec<ReservationEntry> {
		self.0.list_filter(|_| true).await
	}
}

/// The reservation steps of a send, shared by every send entry point and the event handler.
pub(crate) struct Reservations {
	payment_store: Arc<PaymentStore>,
	tombstones: Arc<TombstoneStore>,
	index: Arc<ReservationIndex<Arc<Logger>>>,
	event_queue: Arc<EventQueue<Arc<Logger>>>,
	channel_manager: Arc<ChannelManager>,
	fail_stop: Arc<FailStopCell>,
	logger: Arc<Logger>,
}

impl Reservations {
	pub(crate) fn new(
		payment_store: Arc<PaymentStore>, tombstones: Arc<TombstoneStore>,
		index: Arc<ReservationIndex<Arc<Logger>>>, event_queue: Arc<EventQueue<Arc<Logger>>>,
		channel_manager: Arc<ChannelManager>, fail_stop: Arc<FailStopCell>, logger: Arc<Logger>,
	) -> Self {
		Self { payment_store, tombstones, index, event_queue, channel_manager, fail_stop, logger }
	}

	/// Reserves `record`'s key and returns the attempt to hand off. `hash` puts the send under
	/// J9; `invoice_amount_msat` is the invoice's own amount, for a repair.
	pub(crate) async fn reserve(
		&self, record: PaymentDetails, hash: Option<PaymentHash>, invoice_amount_msat: Option<u64>,
	) -> Result<u32, Error> {
		let id = record.id;
		let template = RepairTemplate { record, invoice_amount_msat };
		let outcome = self
			.payment_store
			.reserve(&template, hash, &self.tombstones, &self.index, &self.fail_stop, || {
				self.channel_manager.list_recent_payments()
			})
			.await?;
		match outcome {
			ReserveOutcome::Reserved { attempt } => Ok(attempt),
			ReserveOutcome::Repaired { attempt } => {
				log_error!(
					self.logger,
					"Payment error: payment {} already succeeded, and its record now shows it at attempt {}.",
					id,
					attempt
				);
				Err(Error::DuplicatePayment)
			},
			ReserveOutcome::Refused(refusal) => {
				log_error!(self.logger, "Payment error: payment {} refused: {:?}", id, refusal);
				Err(refusal.into())
			},
		}
	}

	/// The last admission point of a send (J11): after its reserve, just before its hand-off.
	/// A refused send leaves its reservation open.
	pub(crate) async fn admit_hand_off(&self) -> Result<(), Error> {
		#[cfg(test)]
		crate::fail_stop::TestHooks::pass(&self.fail_stop.hooks.after_reserve).await;
		self.fail_stop.admit()?;
		#[cfg(test)]
		self.fail_stop.hooks.hand_offs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		Ok(())
	}

	/// The hand-off returned `DuplicatePayment`: the record stays Pending at `attempt`, and its
	/// entry goes (J10).
	pub(crate) async fn end_duplicate_hand_off(&self, id: PaymentId, attempt: u32) -> Error {
		if let Err(e) = self.end(id, attempt, Ended::StillPending).await {
			log_error!(self.logger, "Failed to end the reservation of payment {}: {}", id, e);
		}
		Error::DuplicatePayment
	}

	/// Rolls back attempt `attempt`, which LDK refused at its hand-off with `error` (r1): Failed
	/// first, then the event, then the entry (J6, J10). Returns the error the send returns.
	pub(crate) async fn roll_back(
		&self, id: PaymentId, attempt: u32, hash: Option<PaymentHash>,
		reason: Option<PaymentFailureReason>, error: Error,
	) -> Error {
		match self.payment_store.roll_back(&id, attempt, reason, &self.fail_stop).await {
			Ok(true) => {},
			Ok(false) => {
				log_info!(
					self.logger,
					"Payment {} left attempt {} before its rollback; publishing nothing.",
					id,
					attempt
				);
				return error;
			},
			Err(e) => {
				log_error!(self.logger, "Failed to roll back payment {}: {}", id, e);
				return e;
			},
		}
		let event = Event::PaymentFailed { payment_id: id, payment_hash: hash, reason };
		if let Err(e) = self.event_queue.add_event(event).await {
			log_error!(self.logger, "Failed to publish the rollback of payment {}: {}", id, e);
			return Error::PersistenceFailed;
		}
		if let Err(e) = self.end(id, attempt, Ended::Released).await {
			log_error!(self.logger, "Failed to end the reservation of payment {}: {}", id, e);
		}
		error
	}

	/// Settles every open entry against the `ChannelManager` this build just read (r3). Runs
	/// only in the build, before any send through the node can begin (J5).
	pub(crate) async fn reconcile(&self) -> Result<(), Error> {
		let listed = listed_ids(&self.channel_manager.list_recent_payments());
		for entry in self.index.entries().await {
			let hash = self
				.payment_store
				.reconcile_entry(&entry, &listed, &self.index, &self.fail_stop)
				.await?;
			let Some(hash) = hash else { continue };
			log_info!(
				self.logger,
				"Payment {} failed at attempt {}, which LDK does not list.",
				entry.id,
				entry.attempt
			);
			let event =
				Event::PaymentFailed { payment_id: entry.id, payment_hash: hash, reason: None };
			if let Err(e) = self.event_queue.add_event(event).await {
				log_error!(
					self.logger,
					"Failed to publish the release of payment {}: {}",
					entry.id,
					e
				);
			}
			self.end(entry.id, entry.attempt, Ended::Released).await?;
		}
		Ok(())
	}

	/// Ends the reservation of a send whose record left Pending at `attempt` (r2, `PaymentSent`).
	pub(crate) async fn end_released(&self, id: PaymentId, attempt: u32) -> Result<(), Error> {
		self.end(id, attempt, Ended::Released).await
	}

	async fn end(&self, id: PaymentId, attempt: u32, ended: Ended) -> Result<(), Error> {
		#[cfg(test)]
		crate::fail_stop::TestHooks::pass(&self.fail_stop.hooks.before_end_reservation).await;
		self.payment_store
			.end_reservation(&id, attempt, ended, &self.index, &self.fail_stop)
			.await
			.map(|_| ())
	}

	#[cfg(test)]
	pub(crate) fn index(&self) -> &ReservationIndex<Arc<Logger>> {
		&self.index
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const HASH: PaymentHash = PaymentHash([7; 32]);

	fn kind() -> PaymentKind {
		PaymentKind::Bolt11 {
			hash: HASH,
			preimage: None,
			secret: None,
			counterparty_skimmed_fee_msat: None,
		}
	}

	fn record(
		direction: PaymentDirection, status: PaymentStatus, attempt: Option<u32>,
	) -> StoredPaymentDetails {
		let details =
			PaymentDetails::new(PaymentId(HASH.0), kind(), Some(1_000), None, direction, status);
		StoredPaymentDetails { attempt, ..StoredPaymentDetails::new_unemitted(details) }
	}

	fn outbound(status: PaymentStatus, attempt: Option<u32>) -> StoredPaymentDetails {
		record(PaymentDirection::Outbound, status, attempt)
	}

	fn template() -> RepairTemplate {
		let details = PaymentDetails::new(
			PaymentId(HASH.0),
			kind(),
			Some(5_000),
			None,
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);
		RepairTemplate { record: details, invoice_amount_msat: Some(4_000) }
	}

	fn decide(
		existing: Option<&StoredPaymentDetails>, removed: Option<u32>, listed: &[Listed],
	) -> ReserveDecision {
		let removed = removed.map(|attempt| OutboundTombstone { id: PaymentId(HASH.0), attempt });
		decide_reserve(existing, removed.as_ref(), listed, Some(&HASH), &template())
	}

	fn fulfilled(attempt: u32) -> Listed {
		Listed::Fulfilled { payment_id: attempt_id(&HASH, attempt), fee_paid_msat: Some(9) }
	}

	#[test]
	fn a_send_reserves_the_next_attempt_when_nothing_blocks_it() {
		assert_eq!(decide(None, None, &[]), ReserveDecision::Reserve { attempt: 1 });
		let bolt12 = decide_reserve(None, None, &[], None, &template());
		assert_eq!(bolt12, ReserveDecision::Reserve { attempt: 0 });
		let failed = outbound(PaymentStatus::Failed, None);
		assert_eq!(decide(Some(&failed), None, &[]), ReserveDecision::Reserve { attempt: 1 });
		assert_eq!(decide(None, Some(2), &[]), ReserveDecision::Reserve { attempt: 3 });
	}

	#[test]
	fn a_send_never_overwrites_a_record_that_is_not_its_own_kind() {
		let inbound = record(PaymentDirection::Inbound, PaymentStatus::Failed, None);
		assert_eq!(
			decide(Some(&inbound), None, &[]),
			ReserveDecision::Refuse(ReserveRefusal::OtherPayment {
				direction: PaymentDirection::Inbound
			})
		);
	}

	#[test]
	fn a_pending_or_succeeded_record_refuses_before_ldk_is_asked() {
		for status in [PaymentStatus::Pending, PaymentStatus::Succeeded] {
			let existing = outbound(status, Some(1));
			assert_eq!(
				decide(Some(&existing), None, &[fulfilled(0)]),
				ReserveDecision::Refuse(ReserveRefusal::Attempt(
					SendRefusal::InFlightOrSucceeded { attempt: 1, status }
				))
			);
		}
	}

	#[test]
	fn a_hash_ldk_still_tracks_refuses_the_send() {
		let unresolved = Listed::Unresolved { payment_id: attempt_id(&HASH, 1) };
		let failed = outbound(PaymentStatus::Failed, Some(0));
		assert_eq!(
			decide(Some(&failed), None, &[unresolved]),
			ReserveDecision::Refuse(ReserveRefusal::Unresolved {
				payment_id: attempt_id(&HASH, 1)
			})
		);
		assert_eq!(
			decide(None, None, &[unresolved]),
			ReserveDecision::Refuse(ReserveRefusal::Unresolved {
				payment_id: attempt_id(&HASH, 1)
			})
		);
	}

	#[test]
	fn a_listed_hash_after_a_removal_refuses_and_writes_nothing() {
		for listed in [fulfilled(0), Listed::Unresolved { payment_id: PaymentId(HASH.0) }] {
			assert_eq!(
				decide(None, Some(0), &[listed]),
				ReserveDecision::Refuse(ReserveRefusal::ListedAfterRemoval {
					payment_id: PaymentId(HASH.0)
				})
			);
		}
	}

	#[test]
	fn a_success_older_code_wrote_over_is_repaired_at_its_own_attempt() {
		let failed = outbound(PaymentStatus::Failed, None);
		let ReserveDecision::Repair { record } = decide(Some(&failed), None, &[fulfilled(0)])
		else {
			panic!("expected a repair");
		};
		assert_eq!(record.attempt, Some(0));
		assert_eq!(record.details.status, PaymentStatus::Succeeded);
		assert_eq!(record.details.fee_paid_msat, Some(9));
		assert_eq!(record.details.amount_msat, Some(4_000));

		let at_one = outbound(PaymentStatus::Failed, Some(1));
		let ReserveDecision::Repair { record } = decide(Some(&at_one), None, &[fulfilled(1)])
		else {
			panic!("expected a repair");
		};
		assert_eq!((record.attempt, record.details.status), (Some(1), PaymentStatus::Succeeded));
	}

	#[test]
	fn a_repair_records_only_facts_about_the_hash() {
		let mut failed = outbound(PaymentStatus::Failed, Some(2));
		failed.details.kind = PaymentKind::Bolt11 {
			hash: HASH,
			preimage: Some(lightning_types::payment::PaymentPreimage([5; 32])),
			secret: None,
			counterparty_skimmed_fee_msat: None,
		};
		let amountless = RepairTemplate { invoice_amount_msat: None, ..template() };
		let decision =
			decide_reserve(Some(&failed), None, &[fulfilled(1)], Some(&HASH), &amountless);
		let ReserveDecision::Repair { record } = decision else {
			panic!("expected a repair");
		};
		assert_eq!(record.attempt, Some(2));
		assert_eq!(record.details.fee_paid_msat, Some(9));
		assert_eq!(record.details.amount_msat, None);
		assert!(matches!(record.details.kind, PaymentKind::Bolt11 { preimage: None, .. }));
	}

	#[test]
	fn a_success_above_the_records_attempt_is_never_written() {
		let failed = outbound(PaymentStatus::Failed, None);
		assert_eq!(
			decide(Some(&failed), None, &[fulfilled(1)]),
			ReserveDecision::Refuse(ReserveRefusal::FulfilledUnderUnknownId {
				payment_id: attempt_id(&HASH, 1)
			})
		);
		assert_eq!(
			decide(None, None, &[fulfilled(1)]),
			ReserveDecision::Refuse(ReserveRefusal::FulfilledUnderUnknownId {
				payment_id: attempt_id(&HASH, 1)
			})
		);
	}

	#[test]
	fn a_lost_record_is_recreated_with_the_invoices_amount_and_no_preimage() {
		let ReserveDecision::Repair { record } = decide(None, None, &[fulfilled(0)]) else {
			panic!("expected a repair");
		};
		assert_eq!(record.attempt, Some(0));
		assert_eq!(record.details.amount_msat, Some(4_000));
		assert_eq!(record.details.status, PaymentStatus::Succeeded);
		assert!(matches!(record.details.kind, PaymentKind::Bolt11 { preimage: None, .. }));
	}

	#[test]
	fn a_send_outside_j9_ignores_what_ldk_lists() {
		let decision = decide_reserve(None, None, &[fulfilled(0)], None, &template());
		assert_eq!(decision, ReserveDecision::Reserve { attempt: 0 });
	}

	#[test]
	fn an_entry_ends_only_from_the_state_its_path_left() {
		let pending = outbound(PaymentStatus::Pending, Some(1));
		let failed = outbound(PaymentStatus::Failed, Some(1));
		let next = outbound(PaymentStatus::Pending, Some(2));
		assert!(may_end(Some(&failed), 1, Ended::Released));
		assert!(may_end(None, 1, Ended::Released));
		assert!(!may_end(Some(&pending), 1, Ended::Released));
		assert!(may_end(Some(&next), 1, Ended::Released));
		assert!(may_end(Some(&pending), 1, Ended::StillPending));
		assert!(!may_end(Some(&next), 1, Ended::StillPending));
		assert!(!may_end(Some(&failed), 1, Ended::StillPending));
	}

	#[test]
	fn only_the_hash_and_no_probe_counts_for_j9() {
		let other = PaymentHash([8; 32]);
		let recent = vec![
			RecentPaymentDetails::Pending {
				payment_id: PaymentId([1; 32]),
				payment_hash: HASH,
				total_msat: 1,
				pending_fee_msat: None,
				is_probe: true,
			},
			RecentPaymentDetails::Abandoned {
				payment_id: PaymentId([2; 32]),
				payment_hash: other,
				is_probe: false,
			},
			RecentPaymentDetails::Fulfilled {
				payment_id: PaymentId([3; 32]),
				payment_hash: None,
				fee_paid_msat: None,
			},
			RecentPaymentDetails::AwaitingInvoice { payment_id: PaymentId([4; 32]) },
			RecentPaymentDetails::Abandoned {
				payment_id: PaymentId([5; 32]),
				payment_hash: HASH,
				is_probe: false,
			},
		];
		assert_eq!(
			listed_for(&recent, &HASH),
			vec![Listed::Unresolved { payment_id: PaymentId([5; 32]) }]
		);
	}

	fn entry(attempt: u32) -> ReservationEntry {
		ReservationEntry { id: PaymentId(HASH.0), attempt }
	}

	fn failed(record: &StoredPaymentDetails) -> StoredPaymentDetails {
		let mut failed = record.clone();
		failed.details.status = PaymentStatus::Failed;
		failed
	}

	#[test]
	fn a_build_drops_an_entry_whose_record_left_its_attempt() {
		let none = HashSet::new();
		let stale = [
			None,
			Some(outbound(PaymentStatus::Failed, Some(1))),
			Some(outbound(PaymentStatus::Succeeded, Some(1))),
			Some(outbound(PaymentStatus::Pending, Some(2))),
			Some(outbound(PaymentStatus::Pending, None)),
			Some(record(PaymentDirection::Inbound, PaymentStatus::Pending, Some(1))),
		];
		for record in stale {
			assert_eq!(reconcile(record.as_ref(), &entry(1), &none), Reconcile::DropEntry);
		}
		let mut onchain = outbound(PaymentStatus::Pending, Some(0));
		onchain.details.kind = PaymentKind::Onchain {
			txid: <bitcoin::Txid as bitcoin::hashes::Hash>::from_byte_array([1; 32]),
			tx_type: None,
			status: crate::payment::store::ConfirmationStatus::Unconfirmed,
		};
		assert_eq!(reconcile(Some(&onchain), &entry(0), &none), Reconcile::DropEntry);
	}

	#[test]
	fn a_build_keeps_an_attempt_ldk_lists_and_releases_one_it_does_not() {
		let pending = outbound(PaymentStatus::Pending, Some(1));
		let listed: HashSet<_> = [attempt_id(&HASH, 1)].into_iter().collect();
		assert_eq!(reconcile(Some(&pending), &entry(1), &listed), Reconcile::Keep);

		// Another attempt's ID listed proves nothing about this one.
		let other: HashSet<_> = [attempt_id(&HASH, 0)].into_iter().collect();
		let release = Reconcile::Release { failed: failed(&pending), hash: Some(HASH) };
		assert_eq!(reconcile(Some(&pending), &entry(1), &other), release);
		assert_eq!(reconcile(Some(&pending), &entry(1), &HashSet::new()), release);
	}

	#[test]
	fn a_bolt12_attempt_is_listed_under_its_record_id() {
		let mut refund = outbound(PaymentStatus::Pending, Some(0));
		refund.details.kind = PaymentKind::Bolt12Refund {
			hash: None,
			preimage: None,
			secret: None,
			payer_note: None,
			quantity: None,
		};
		let listed: HashSet<_> = [refund.details.id].into_iter().collect();
		assert_eq!(reconcile(Some(&refund), &entry(0), &listed), Reconcile::Keep);
		assert_eq!(
			reconcile(Some(&refund), &entry(0), &HashSet::new()),
			Reconcile::Release { failed: failed(&refund), hash: None }
		);
	}

	#[test]
	fn every_state_ldk_lists_a_payment_in_counts_as_listed() {
		let recent = [
			RecentPaymentDetails::AwaitingInvoice { payment_id: PaymentId([1; 32]) },
			RecentPaymentDetails::Pending {
				payment_id: PaymentId([2; 32]),
				payment_hash: HASH,
				total_msat: 1,
				pending_fee_msat: None,
				is_probe: false,
			},
			RecentPaymentDetails::Fulfilled {
				payment_id: PaymentId([3; 32]),
				payment_hash: None,
				fee_paid_msat: None,
			},
			RecentPaymentDetails::Abandoned {
				payment_id: PaymentId([4; 32]),
				payment_hash: HASH,
				is_probe: false,
			},
		];
		let expected: HashSet<_> = (1..=4).map(|byte| PaymentId([byte; 32])).collect();
		assert_eq!(listed_ids(&recent), expected);
	}
}
