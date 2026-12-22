// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Numbered attempts of an outbound Lightning payment.
//!
//! A BOLT11 or spontaneous payment keeps one record, keyed by `PaymentId(hash)`, across every
//! attempt to send it. Attempt `k` hands the `ChannelManager` a payment ID of its own, so an event
//! names exactly one attempt: a failure releases the record only if it names the current attempt,
//! and a success completes it if it names any attempt so far. A BOLT 12 record has a single
//! attempt, handed off under the record's own ID.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use lightning::ln::channelmanager::PaymentId;
use lightning_types::payment::PaymentHash;

use crate::payment::store::{PaymentDirection, PaymentKind, PaymentStatus, StoredPaymentDetails};
use crate::payment::tombstone::OutboundTombstone;

/// The attempt a BOLT11 or spontaneous send with no earlier attempt begins.
///
/// Attempt 0 is the send older code handed off under `PaymentId(hash)`, so no numbered send uses
/// that ID, even when the old send's record is lost and its failure is still queued in LDK (J8).
pub(crate) const FIRST_NUMBERED_ATTEMPT: u32 = 1;

/// The payment ID attempt `attempt` of the payment for `hash` is handed off under.
///
/// Attempt 0 uses `PaymentId(hash)`, the ID every send used before attempts were numbered.
pub(crate) fn attempt_id(hash: &PaymentHash, attempt: u32) -> PaymentId {
	if attempt == 0 {
		return PaymentId(hash.0);
	}
	let mut engine = Sha256::engine();
	engine.input(b"ldk-node/attempt");
	engine.input(&hash.0);
	engine.input(&attempt.to_be_bytes());
	PaymentId(Sha256::from_engine(engine).to_byte_array())
}

/// The attempt `record` holds. A record written before attempts were numbered holds attempt 0.
pub(crate) fn current_attempt(record: &StoredPaymentDetails) -> u32 {
	record.attempt.unwrap_or(0)
}

/// The ID attempt `attempt` of `record` was handed off under, or `None` if it has no such attempt.
pub(crate) fn hand_off_id(record: &StoredPaymentDetails, attempt: u32) -> Option<PaymentId> {
	match &record.details.kind {
		PaymentKind::Bolt11 { hash, .. } | PaymentKind::Spontaneous { hash, .. } => {
			Some(attempt_id(hash, attempt))
		},
		PaymentKind::Bolt12Offer { .. } | PaymentKind::Bolt12Refund { .. } => {
			(attempt == 0).then_some(record.details.id)
		},
		PaymentKind::Onchain { .. } => None,
	}
}

/// What removing a stored record takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemovalPlan {
	/// An outbound Lightning send still in flight, which a removal would forget while LDK may
	/// still pay it.
	InFlight,
	/// A record of any other kind, removed as it always was.
	Plain,
	/// A finished outbound Lightning send, whose last attempt must outlive it (J8).
	Tombstone { attempt: u32 },
}

pub(crate) fn plan_removal(record: &StoredPaymentDetails) -> RemovalPlan {
	if !is_outbound_lightning(record) {
		return RemovalPlan::Plain;
	}
	match record.details.status {
		PaymentStatus::Pending => RemovalPlan::InFlight,
		PaymentStatus::Failed | PaymentStatus::Succeeded => {
			RemovalPlan::Tombstone { attempt: record.attempt.unwrap_or(0) }
		},
	}
}

pub(crate) fn is_outbound_lightning(record: &StoredPaymentDetails) -> bool {
	record.details.direction == PaymentDirection::Outbound
		&& record.details.kind.is_lightning_payment()
}

/// Why a send may not begin a new attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendRefusal {
	/// The record's current attempt is still in flight, or an attempt succeeded.
	InFlightOrSucceeded { attempt: u32, status: PaymentStatus },
	/// The record's attempt counter is at `u32::MAX`.
	AttemptsExhausted,
}

impl From<SendRefusal> for crate::error::Error {
	fn from(refusal: SendRefusal) -> Self {
		match refusal {
			SendRefusal::AttemptsExhausted => Self::PaymentSendingFailed,
			SendRefusal::InFlightOrSucceeded { .. } => Self::DuplicatePayment,
		}
	}
}

/// The attempt a send begins, given the record and the tombstone under its key: above every
/// attempt either has handed off (J8), and at least `first`.
///
/// A record that is not an outbound Lightning payment is overwritten by the send, as before
/// attempts were numbered, so it adds no floor of its own.
pub(crate) fn next_attempt(
	existing: Option<&StoredPaymentDetails>, removed: Option<&OutboundTombstone>, first: u32,
) -> Result<u32, SendRefusal> {
	let after = |attempt: u32| attempt.checked_add(1).ok_or(SendRefusal::AttemptsExhausted);
	let from_record = match existing {
		Some(record) if is_outbound_lightning(record) => {
			let attempt = current_attempt(record);
			match record.details.status {
				PaymentStatus::Failed => after(attempt)?,
				status @ (PaymentStatus::Pending | PaymentStatus::Succeeded) => {
					return Err(SendRefusal::InFlightOrSucceeded { attempt, status });
				},
			}
		},
		_ => first,
	};
	let from_tombstone = removed.map(|tombstone| after(tombstone.attempt)).transpose()?;
	Ok(from_tombstone.map_or(from_record, |floor| floor.max(from_record)))
}

/// Which stored record, if any, an outbound payment event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Located {
	/// The outbound Lightning record with this ID.
	Record(PaymentId),
	/// Only records that are not outbound Lightning payments, such as an inbound payment sharing
	/// the `PaymentId(hash)` key.
	NotOutbound,
	/// No record at all.
	Absent,
	/// No record, but a tombstone of a removed send that handed the event's ID off.
	Removed,
}

/// Whether an event handed off under `event_id` for `event_hash` may be about `record`: a BOLT11
/// or spontaneous record only if the event names its hash, since an attempt's ID can equal the
/// key of a record for another hash, and a BOLT 12 record only under its own ID.
pub(crate) fn may_bind(
	record: &StoredPaymentDetails, event_id: PaymentId, event_hash: Option<&PaymentHash>,
) -> bool {
	match &record.details.kind {
		PaymentKind::Bolt11 { hash, .. } | PaymentKind::Spontaneous { hash, .. } => {
			event_hash == Some(hash)
		},
		PaymentKind::Bolt12Offer { .. } | PaymentKind::Bolt12Refund { .. } => {
			record.details.id == event_id
		},
		PaymentKind::Onchain { .. } => false,
	}
}

/// Finds an event's record: first under the event's payment ID, then under `PaymentId(hash)`,
/// accepting only an outbound Lightning record the event [may bind](may_bind) at either step.
///
/// `by_id` is the record under the event's ID, `by_hash` the one under `PaymentId(hash)`.
pub(crate) fn locate(
	by_id: Option<&StoredPaymentDetails>, by_hash: Option<&StoredPaymentDetails>,
	event_id: PaymentId, event_hash: Option<&PaymentHash>,
) -> Located {
	let ours = |record: &&StoredPaymentDetails| {
		is_outbound_lightning(record) && may_bind(record, event_id, event_hash)
	};
	let other = [by_id, by_hash].into_iter().flatten().any(|record| !is_outbound_lightning(record));
	match (by_id.filter(ours), by_hash.filter(ours)) {
		(Some(record), _) | (None, Some(record)) => Located::Record(record.details.id),
		(None, None) if other => Located::NotOutbound,
		(None, None) => Located::Absent,
	}
}

/// What a `PaymentFailed` event does to the record under the key it located.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureBinding {
	/// The event names the record's current attempt, which it releases.
	Releases,
	/// The record succeeded; a late failure changes nothing.
	AfterSuccess,
	/// The event names an earlier attempt, or none of the record's; it changes nothing.
	OtherAttempt { current: u32 },
	/// The record is not an outbound Lightning payment, such as an inbound one sharing the key.
	NotOutbound,
	/// The record is an outbound payment the event [may not bind](may_bind).
	OtherPayment,
	/// There is no record.
	Absent,
}

pub(crate) fn bind_failure(
	record: Option<&StoredPaymentDetails>, event_id: PaymentId, event_hash: Option<&PaymentHash>,
) -> FailureBinding {
	let record = match record {
		None => return FailureBinding::Absent,
		Some(record) if !is_outbound_lightning(record) => return FailureBinding::NotOutbound,
		Some(record) if !may_bind(record, event_id, event_hash) => {
			return FailureBinding::OtherPayment
		},
		Some(record) => record,
	};
	if record.details.status == PaymentStatus::Succeeded {
		return FailureBinding::AfterSuccess;
	}
	let current = current_attempt(record);
	if hand_off_id(record, current) == Some(event_id) {
		FailureBinding::Releases
	} else {
		FailureBinding::OtherAttempt { current }
	}
}

/// What a `PaymentSent` event does to the record under the key it located.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuccessBinding {
	/// The event names one of the record's attempts so far, any of which may be the one that
	/// succeeded, and completes the record.
	Completes,
	/// The event names none of the record's attempts; it changes nothing.
	NotAnAttempt,
	/// The record is not an outbound Lightning payment, such as an inbound one sharing the key.
	NotOutbound,
	/// The record is an outbound payment the event [may not bind](may_bind).
	OtherPayment,
	/// There is no record.
	Absent,
}

pub(crate) fn bind_success(
	record: Option<&StoredPaymentDetails>, event_id: PaymentId, event_hash: &PaymentHash,
) -> SuccessBinding {
	match record {
		None => SuccessBinding::Absent,
		Some(record) if !is_outbound_lightning(record) => SuccessBinding::NotOutbound,
		Some(record) if !may_bind(record, event_id, Some(event_hash)) => {
			SuccessBinding::OtherPayment
		},
		Some(record)
			if (0..=current_attempt(record))
				.any(|attempt| hand_off_id(record, attempt) == Some(event_id)) =>
		{
			SuccessBinding::Completes
		},
		Some(_) => SuccessBinding::NotAnAttempt,
	}
}

#[cfg(test)]
mod tests {
	use lightning::offers::offer::OfferId;

	use super::*;
	use crate::payment::store::PaymentDetails;

	const HASH: PaymentHash = PaymentHash([7; 32]);

	fn bolt11(
		direction: PaymentDirection, status: PaymentStatus, attempt: Option<u32>,
	) -> StoredPaymentDetails {
		let kind = PaymentKind::Bolt11 {
			hash: HASH,
			preimage: None,
			secret: None,
			counterparty_skimmed_fee_msat: None,
		};
		let details =
			PaymentDetails::new(PaymentId(HASH.0), kind, Some(1_000), None, direction, status);
		StoredPaymentDetails { attempt, ..StoredPaymentDetails::new_unemitted(details) }
	}

	fn outbound(status: PaymentStatus, attempt: Option<u32>) -> StoredPaymentDetails {
		bolt11(PaymentDirection::Outbound, status, attempt)
	}

	fn bolt12(status: PaymentStatus) -> StoredPaymentDetails {
		let kind = PaymentKind::Bolt12Offer {
			hash: None,
			preimage: None,
			secret: None,
			counterparty_skimmed_fee_msat: None,
			offer_id: OfferId([1; 32]),
			payer_note: None,
			quantity: None,
		};
		let details = PaymentDetails::new(
			PaymentId([9; 32]),
			kind,
			Some(1_000),
			None,
			PaymentDirection::Outbound,
			status,
		);
		StoredPaymentDetails::new_attempt(details, 0)
	}

	#[test]
	fn attempt_zero_keeps_the_hash_and_later_attempts_differ() {
		assert_eq!(attempt_id(&HASH, 0), PaymentId(HASH.0));
		let ids: Vec<_> = (0..4).map(|k| attempt_id(&HASH, k)).collect();
		let distinct: std::collections::HashSet<_> = ids.iter().collect();
		assert_eq!(distinct.len(), ids.len());
		assert_ne!(attempt_id(&HASH, 1), attempt_id(&PaymentHash([8; 32]), 1));
	}

	#[test]
	fn a_send_begins_the_attempt_after_a_failed_one() {
		assert_eq!(next_attempt(None, None, FIRST_NUMBERED_ATTEMPT), Ok(1));
		assert_eq!(next_attempt(None, None, 0), Ok(0));
		assert_eq!(
			next_attempt(
				Some(&outbound(PaymentStatus::Failed, None)),
				None,
				FIRST_NUMBERED_ATTEMPT
			),
			Ok(1)
		);
		assert_eq!(
			next_attempt(
				Some(&outbound(PaymentStatus::Failed, Some(3))),
				None,
				FIRST_NUMBERED_ATTEMPT
			),
			Ok(4)
		);
		assert_eq!(
			next_attempt(
				Some(&outbound(PaymentStatus::Failed, Some(u32::MAX))),
				None,
				FIRST_NUMBERED_ATTEMPT
			),
			Err(SendRefusal::AttemptsExhausted)
		);
	}

	#[test]
	fn a_send_is_refused_while_an_attempt_is_pending_or_succeeded() {
		for status in [PaymentStatus::Pending, PaymentStatus::Succeeded] {
			assert_eq!(
				next_attempt(Some(&outbound(status, Some(2))), None, FIRST_NUMBERED_ATTEMPT),
				Err(SendRefusal::InFlightOrSucceeded { attempt: 2, status })
			);
		}
	}

	#[test]
	fn a_send_over_a_record_that_is_not_an_outbound_lightning_payment_starts_at_the_first() {
		let inbound = bolt11(PaymentDirection::Inbound, PaymentStatus::Failed, None);
		assert_eq!(next_attempt(Some(&inbound), None, FIRST_NUMBERED_ATTEMPT), Ok(1));
	}

	#[test]
	fn a_send_begins_above_the_tombstone_of_a_removed_one() {
		let removed = |attempt| OutboundTombstone { id: PaymentId(HASH.0), attempt };
		assert_eq!(next_attempt(None, Some(&removed(1)), FIRST_NUMBERED_ATTEMPT), Ok(2));
		let inbound = bolt11(PaymentDirection::Inbound, PaymentStatus::Failed, None);
		assert_eq!(next_attempt(Some(&inbound), Some(&removed(0)), FIRST_NUMBERED_ATTEMPT), Ok(1));
		// A delete that failed after its tombstone leaves both, and the larger attempt wins.
		let failed = outbound(PaymentStatus::Failed, Some(1));
		assert_eq!(next_attempt(Some(&failed), Some(&removed(1)), FIRST_NUMBERED_ATTEMPT), Ok(2));
		assert_eq!(next_attempt(Some(&failed), Some(&removed(4)), FIRST_NUMBERED_ATTEMPT), Ok(5));
		let succeeded = outbound(PaymentStatus::Succeeded, Some(1));
		assert_eq!(
			next_attempt(Some(&succeeded), Some(&removed(1)), FIRST_NUMBERED_ATTEMPT),
			Err(SendRefusal::InFlightOrSucceeded { attempt: 1, status: PaymentStatus::Succeeded })
		);
		assert_eq!(
			next_attempt(None, Some(&removed(u32::MAX)), FIRST_NUMBERED_ATTEMPT),
			Err(SendRefusal::AttemptsExhausted)
		);
	}

	#[test]
	fn a_failure_releases_only_the_current_attempt() {
		let record = outbound(PaymentStatus::Pending, Some(1));
		assert_eq!(
			bind_failure(Some(&record), attempt_id(&HASH, 0), Some(&HASH)),
			FailureBinding::OtherAttempt { current: 1 }
		);
		assert_eq!(
			bind_failure(Some(&record), attempt_id(&HASH, 1), Some(&HASH)),
			FailureBinding::Releases
		);
		assert_eq!(
			bind_failure(Some(&record), attempt_id(&HASH, 2), Some(&HASH)),
			FailureBinding::OtherAttempt { current: 1 }
		);
	}

	#[test]
	fn a_record_written_before_attempts_were_numbered_binds_as_attempt_zero() {
		let record = outbound(PaymentStatus::Pending, None);
		assert_eq!(
			bind_failure(Some(&record), PaymentId(HASH.0), Some(&HASH)),
			FailureBinding::Releases
		);
		assert_eq!(
			bind_success(Some(&record), PaymentId(HASH.0), &HASH),
			SuccessBinding::Completes
		);
		assert_eq!(
			bind_success(Some(&record), attempt_id(&HASH, 1), &HASH),
			SuccessBinding::NotAnAttempt
		);
	}

	#[test]
	fn a_success_for_any_attempt_so_far_completes_the_record() {
		let record = outbound(PaymentStatus::Pending, Some(2));
		assert!((0..=2).all(|k| bind_success(Some(&record), attempt_id(&HASH, k), &HASH)
			== SuccessBinding::Completes));
		assert_eq!(
			bind_success(Some(&record), attempt_id(&HASH, 3), &HASH),
			SuccessBinding::NotAnAttempt
		);
	}

	#[test]
	fn a_failure_after_success_changes_nothing() {
		let record = outbound(PaymentStatus::Succeeded, Some(1));
		assert_eq!(
			bind_failure(Some(&record), attempt_id(&HASH, 1), Some(&HASH)),
			FailureBinding::AfterSuccess
		);
	}

	#[test]
	fn a_bolt12_record_binds_only_its_own_id() {
		let record = bolt12(PaymentStatus::Pending);
		assert_eq!(
			bind_failure(Some(&record), PaymentId([9; 32]), Some(&HASH)),
			FailureBinding::Releases
		);
		assert_eq!(
			bind_success(Some(&record), PaymentId([9; 32]), &HASH),
			SuccessBinding::Completes
		);
		assert_eq!(
			bind_success(Some(&record), PaymentId(HASH.0), &HASH),
			SuccessBinding::OtherPayment
		);
	}

	#[test]
	fn a_bolt12_event_never_lands_on_a_bolt11_record() {
		let record = outbound(PaymentStatus::Pending, Some(1));
		assert_eq!(
			bind_success(Some(&record), PaymentId([9; 32]), &HASH),
			SuccessBinding::NotAnAttempt
		);
		assert_eq!(
			bind_failure(Some(&record), PaymentId([9; 32]), Some(&HASH)),
			FailureBinding::OtherAttempt { current: 1 }
		);
	}

	#[test]
	fn an_event_finds_its_record_by_id_then_by_hash_and_only_an_outbound_one() {
		let out = outbound(PaymentStatus::Pending, Some(1));
		let inbound = bolt11(PaymentDirection::Inbound, PaymentStatus::Pending, None);
		assert_eq!(
			locate(Some(&out), None, PaymentId(HASH.0), Some(&HASH)),
			Located::Record(PaymentId(HASH.0))
		);
		assert_eq!(
			locate(None, Some(&out), PaymentId(HASH.0), Some(&HASH)),
			Located::Record(PaymentId(HASH.0))
		);
		assert_eq!(
			locate(Some(&inbound), Some(&out), PaymentId(HASH.0), Some(&HASH)),
			Located::Record(PaymentId(HASH.0))
		);
		assert_eq!(
			locate(Some(&inbound), None, PaymentId(HASH.0), Some(&HASH)),
			Located::NotOutbound
		);
		assert_eq!(
			locate(None, Some(&inbound), PaymentId(HASH.0), Some(&HASH)),
			Located::NotOutbound
		);
		assert_eq!(locate(None, None, PaymentId(HASH.0), Some(&HASH)), Located::Absent);
	}

	#[test]
	fn an_event_never_binds_a_record_for_another_hash_under_its_id() {
		// Another invoice's hash can be chosen as the bytes of this payment's attempt-1 ID.
		let other_hash = PaymentHash(attempt_id(&HASH, 1).0);
		let other = StoredPaymentDetails {
			details: PaymentDetails {
				id: PaymentId(other_hash.0),
				kind: PaymentKind::Bolt11 {
					hash: other_hash,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				},
				..outbound(PaymentStatus::Failed, Some(1)).details
			},
			..outbound(PaymentStatus::Failed, Some(1))
		};
		let ours = outbound(PaymentStatus::Pending, Some(1));
		let event_id = attempt_id(&HASH, 1);
		assert!(!may_bind(&other, event_id, Some(&HASH)));
		assert!(!may_bind(&ours, event_id, None));
		assert_eq!(
			locate(Some(&other), Some(&ours), event_id, Some(&HASH)),
			Located::Record(PaymentId(HASH.0))
		);
		assert_eq!(locate(Some(&other), None, event_id, Some(&HASH)), Located::Absent);
		assert_eq!(bind_success(Some(&other), event_id, &HASH), SuccessBinding::OtherPayment);
		assert_eq!(bind_failure(Some(&other), event_id, Some(&HASH)), FailureBinding::OtherPayment);
		assert_eq!(bind_success(Some(&ours), event_id, &HASH), SuccessBinding::Completes);
	}

	#[test]
	fn an_event_never_binds_a_record_that_is_not_an_outbound_lightning_payment() {
		let inbound = bolt11(PaymentDirection::Inbound, PaymentStatus::Pending, None);
		assert_eq!(
			bind_failure(Some(&inbound), PaymentId(HASH.0), Some(&HASH)),
			FailureBinding::NotOutbound
		);
		assert_eq!(
			bind_success(Some(&inbound), PaymentId(HASH.0), &HASH),
			SuccessBinding::NotOutbound
		);
		assert_eq!(bind_failure(None, PaymentId(HASH.0), Some(&HASH)), FailureBinding::Absent);
		assert_eq!(bind_success(None, PaymentId(HASH.0), &HASH), SuccessBinding::Absent);
	}

	#[test]
	fn a_removal_refuses_a_send_in_flight_and_tombstones_a_finished_one() {
		assert_eq!(plan_removal(&outbound(PaymentStatus::Pending, Some(1))), RemovalPlan::InFlight);
		assert_eq!(
			plan_removal(&outbound(PaymentStatus::Failed, Some(3))),
			RemovalPlan::Tombstone { attempt: 3 }
		);
		assert_eq!(
			plan_removal(&outbound(PaymentStatus::Succeeded, None)),
			RemovalPlan::Tombstone { attempt: 0 }
		);
		let inbound = bolt11(PaymentDirection::Inbound, PaymentStatus::Pending, None);
		assert_eq!(plan_removal(&inbound), RemovalPlan::Plain);
		assert_eq!(plan_removal(&bolt12(PaymentStatus::Pending)), RemovalPlan::InFlight);
	}
}
