// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Stopping the node when a payment-path or wallet-lock store call fails or is abandoned.
//!
//! A write whose outcome the node cannot know may have committed or not. The node does not guess:
//! the first such write sets one session-wide cause, every later payment-path call and wallet
//! lock change is refused, and the node stops itself. Only a new build, which reads the store
//! afresh, recovers.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};

use bitcoin::Txid;
use lightning::io;
use lightning::ln::channelmanager::PaymentId;

use crate::Error;

/// The store call that failed or was abandoned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailStopOperation {
	/// The delete of a reservation's index entry when its send ends.
	IndexRemoval,
	/// The write of a reservation's index entry, before its record.
	IndexWrite,
	/// The write of the wallet's record of which owner holds each locked output, or of the marker
	/// that it was written.
	InputOwnersWrite,
	/// The write of the wallet's output locks that an owner change or a signed splice round moved.
	OwnedLockWrite,
	/// The write that records a send's attempt as failed after LDK reported it.
	PaymentFailedWrite,
	/// The write that records a send as succeeded after LDK reported it.
	PaymentSentWrite,
	/// The write or read check for persisting BDK state and payment/tracker records of a prepared
	/// direct transaction.
	PreparedOnchainTxPersist,
	/// The write that persists a prepared direct on-chain transaction record.
	PreparedOnchainTxWrite,
	/// The build's write that records as failed an attempt LDK does not list.
	ReconcileWrite,
	/// A removal's delete of a send's record, after its tombstone was written.
	RecordDelete,
	/// The write that records as succeeded a send LDK lists as fulfilled but the record does
	/// not show.
	RepairWrite,
	/// The write of a reservation's Pending record, before its hand-off.
	ReserveWrite,
	/// The write that records as failed an attempt LDK refused at its hand-off.
	RollbackWrite,
	/// The write of the wallet's tracked self-split state before persisting the split transaction.
	SelfSplitRecordWrite,
	/// The write of the wallet's BDK change set for a self-split transaction.
	SelfSplitWalletWrite,
	/// A removal's write of a send's tombstone.
	TombstoneWrite,
	/// The write of the wallet's pending changes before an owner change reads the depths they
	/// show.
	WalletFlush,
}

/// The record a failed or abandoned store call acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailStopRecord {
	/// The wallet's record of which owner holds each locked output.
	InputOwners,
	/// The record of the payment with this ID.
	Payment(PaymentId),
	/// The tracked self-split transaction with this ID.
	SelfSplit(Txid),
	/// The on-chain wallet's persisted state, its output locks included.
	Wallet,
}

/// Why a store call has no known outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailStopCause {
	/// The call's future was dropped before it completed.
	Cancelled,
	/// The store returned an error, which may have come before or after the write committed.
	Io {
		/// The error's kind, as the store reported it.
		kind: io::ErrorKind,
		/// The error's message.
		message: String,
	},
}

/// The first payment-path or wallet-lock store call of a session whose outcome is unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailStop {
	/// The call that failed or was abandoned.
	pub operation: FailStopOperation,
	/// The record it acted on.
	pub record: FailStopRecord,
	/// Why its outcome is unknown.
	pub cause: FailStopCause,
}

impl fmt::Display for FailStopOperation {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let name = match self {
			Self::IndexRemoval => "reservation index removal",
			Self::IndexWrite => "reservation index write",
			Self::InputOwnersWrite => "input owners write",
			Self::OwnedLockWrite => "owned lock write",
			Self::PaymentFailedWrite => "payment failure write",
			Self::PaymentSentWrite => "payment success write",
			Self::PreparedOnchainTxPersist => "prepared on-chain transaction persist",
			Self::PreparedOnchainTxWrite => "prepared on-chain transaction write",
			Self::ReconcileWrite => "build reconcile write",
			Self::RecordDelete => "payment record delete",
			Self::RepairWrite => "payment repair write",
			Self::ReserveWrite => "reservation write",
			Self::RollbackWrite => "rollback write",
			Self::SelfSplitRecordWrite => "self-split record write",
			Self::SelfSplitWalletWrite => "self-split wallet write",
			Self::TombstoneWrite => "tombstone write",
			Self::WalletFlush => "wallet flush",
		};
		f.write_str(name)
	}
}

impl fmt::Display for FailStopRecord {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::InputOwners => f.write_str("the wallet's input owners"),
			Self::Payment(payment_id) => write!(f, "payment {}", payment_id),
			Self::SelfSplit(txid) => write!(f, "self-split transaction {}", txid),
			Self::Wallet => f.write_str("the on-chain wallet"),
		}
	}
}

impl fmt::Display for FailStopCause {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Cancelled => f.write_str("the store call was abandoned before it completed"),
			Self::Io { kind, message } => write!(f, "{} ({:?})", message, kind),
		}
	}
}

impl std::error::Error for FailStopCause {}

impl fmt::Display for FailStop {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"the node stopped: its {} for {} has an unknown outcome",
			self.operation, self.record
		)
	}
}

impl std::error::Error for FailStop {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		Some(&self.cause)
	}
}

/// What a host runs, in the thread that set the cause, before anything on that path logs.
#[derive(Clone)]
pub(crate) struct FailStopHandler(pub(crate) Arc<dyn Fn(&FailStop) + Send + Sync>);

impl fmt::Debug for FailStopHandler {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("FailStopHandler")
	}
}

/// What the stop task is woken for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StopTaskWake {
	/// The cause is set: stop the node.
	FailStopped,
	/// The node was dropped healthy: exit without stopping anything.
	Retired,
}

/// The session's one fail-stop cause, set at most once.
pub(crate) struct FailStopCell {
	cause: OnceLock<FailStop>,
	handler: Option<FailStopHandler>,
	wake_decision: OnceLock<StopTaskWake>,
	wake: SyncSender<StopTaskWake>,
	#[cfg(test)]
	pub(crate) hooks: TestHooks,
}

/// Points where a test pauses or observes the stop task, or sets the cause mid-call.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestHooks {
	/// Received from by the stop task before it claims the shutdown.
	pub(crate) claim_gate: std::sync::Mutex<Option<Receiver<()>>>,
	/// Sent to once the stop task has run the stop sequence.
	pub(crate) stopped: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
	/// Sets the cause after a unified send's method returns, as a failure inside it would.
	pub(crate) fail_after_unified_method: std::sync::atomic::AtomicBool,
	/// Passed by a send after its reserve, before its last admission check.
	pub(crate) after_reserve: std::sync::Mutex<Option<Gate>>,
	/// Passed by a send, a release or `PaymentSent` before it ends its reservation.
	pub(crate) before_end_reservation: std::sync::Mutex<Option<Gate>>,
	/// Passed by an outbound payment event after it locates its record, before it binds it.
	pub(crate) after_locate: std::sync::Mutex<Option<Gate>>,
	/// Counts the splice hand-overs that got to wait for their mutex.
	pub(crate) hand_overs: std::sync::atomic::AtomicUsize,
	/// Counts the sends handed to LDK.
	pub(crate) hand_offs: std::sync::atomic::AtomicUsize,
	/// Sent to by a healthy node's drop before it stops the node, which then waits to receive.
	pub(crate) before_drop_stop:
		std::sync::Mutex<Option<(std::sync::mpsc::Sender<()>, Receiver<()>)>>,
}

/// A pause: notified on arrival, then waits to be released.
#[cfg(test)]
pub(crate) type Gate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

#[cfg(test)]
impl TestHooks {
	pub(crate) async fn pass(gate: &std::sync::Mutex<Option<Gate>>) {
		let gate = gate.lock().expect("lock").take();
		if let Some((arrived, release)) = gate {
			arrived.notify_one();
			release.notified().await;
		}
	}
}

impl FailStopCell {
	/// A cell for one session, and the receiver its stop task waits on.
	pub(crate) fn new(handler: Option<FailStopHandler>) -> (Arc<Self>, Receiver<StopTaskWake>) {
		let (wake, woken) = std::sync::mpsc::sync_channel(1);
		let cell = Self {
			cause: OnceLock::new(),
			handler,
			wake_decision: OnceLock::new(),
			wake,
			#[cfg(test)]
			hooks: TestHooks::default(),
		};
		(Arc::new(cell), woken)
	}

	/// Retires the stop task if no fail-stop wake claimed the single wake slot. Returns `true`
	/// when retirement won the slot, so the task will exit without running the stop sequence.
	pub(crate) fn retire(&self) -> bool {
		if self.wake_decision.set(StopTaskWake::Retired).is_err() {
			return false;
		}
		let _ = self.wake.try_send(StopTaskWake::Retired);
		true
	}

	pub(crate) fn get(&self) -> Option<&FailStop> {
		self.cause.get()
	}

	pub(crate) fn is_set(&self) -> bool {
		self.cause.get().is_some()
	}

	#[cfg(test)]
	pub(crate) fn after_unified_method(&self) {
		if self.hooks.fail_after_unified_method.load(std::sync::atomic::Ordering::SeqCst) {
			let error = io::Error::new(io::ErrorKind::Other, "injected");
			let _ = self
				.arm(FailStopOperation::PaymentFailedWrite, PaymentId([0; 32]))
				.observe::<()>(Err(error));
		}
	}

	/// Refuses a payment operation once the cause is set.
	pub(crate) fn admit(&self) -> Result<(), Error> {
		if self.is_set() {
			return Err(Error::FailStopped);
		}
		Ok(())
	}

	/// Arms a guard for one payment-path store call on `payment_id`.
	pub(crate) fn arm(
		&self, operation: FailStopOperation, payment_id: PaymentId,
	) -> FailStopGuard<'_> {
		self.arm_on(operation, FailStopRecord::Payment(payment_id))
	}

	/// Arms a guard for one store call on `record`.
	pub(crate) fn arm_on(
		&self, operation: FailStopOperation, record: FailStopRecord,
	) -> FailStopGuard<'_> {
		FailStopGuard { cell: self, operation, record, armed: true }
	}

	/// Sets the cause unless one is set, then runs the handler and wakes the stop task, in that
	/// order. Allocates nothing itself and cannot panic: a panic in the handler is caught.
	fn set(&self, stop: FailStop) {
		if self.cause.set(stop).is_err() {
			return;
		}
		if let (Some(handler), Some(stop)) = (&self.handler, self.cause.get()) {
			let _ = catch_unwind(AssertUnwindSafe(|| (handler.0)(stop)));
		}
		if self.wake_decision.set(StopTaskWake::FailStopped).is_ok() {
			match self.wake.try_send(StopTaskWake::FailStopped) {
				Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {},
			}
		}
	}
}

/// Armed for one store call: its result goes to [`Self::observe`] before anything
/// logs, and dropping it unobserved records the call as abandoned.
pub(crate) struct FailStopGuard<'a> {
	cell: &'a FailStopCell,
	operation: FailStopOperation,
	record: FailStopRecord,
	armed: bool,
}

impl FailStopGuard<'_> {
	/// Takes the call's result, setting the cause if it is an error.
	pub(crate) fn observe<T>(mut self, result: Result<T, io::Error>) -> Result<T, io::Error> {
		// Armed until the cause is set: a store's error type may panic as it formats.
		if let Err(e) = &result {
			let cause = FailStopCause::Io { kind: e.kind(), message: e.to_string() };
			self.cell.set(FailStop { operation: self.operation, record: self.record, cause });
		}
		self.armed = false;
		result
	}
}

impl Drop for FailStopGuard<'_> {
	fn drop(&mut self) {
		if self.armed {
			self.cell.set(FailStop {
				operation: self.operation,
				record: self.record,
				cause: FailStopCause::Cancelled,
			});
		}
	}
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::Mutex;

	use super::*;

	const ID: PaymentId = PaymentId([5; 32]);

	fn recording() -> (FailStopHandler, Arc<Mutex<Vec<FailStop>>>) {
		let seen = Arc::new(Mutex::new(Vec::new()));
		let record = Arc::clone(&seen);
		let handler = FailStopHandler(Arc::new(move |stop: &FailStop| {
			record.lock().unwrap().push(stop.clone())
		}));
		(handler, seen)
	}

	#[test]
	fn an_error_sets_the_cause_runs_the_handler_and_wakes_once() {
		let (handler, seen) = recording();
		let (cell, woken) = FailStopCell::new(Some(handler));
		let error = io::Error::new(io::ErrorKind::TimedOut, "slow disk");
		let message = error.to_string();
		let result: Result<(), _> =
			cell.arm(FailStopOperation::PaymentSentWrite, ID).observe(Err(error));
		assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);

		let expected = FailStop {
			operation: FailStopOperation::PaymentSentWrite,
			record: FailStopRecord::Payment(ID),
			cause: FailStopCause::Io { kind: io::ErrorKind::TimedOut, message },
		};
		assert_eq!(cell.get(), Some(&expected));
		assert_eq!(*seen.lock().unwrap(), vec![expected.clone()]);
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::FailStopped));

		// The first cause wins, and a later failure neither replaces it nor runs the handler.
		drop(cell.arm(FailStopOperation::PaymentFailedWrite, ID));
		assert_eq!(cell.get(), Some(&expected));
		assert_eq!(seen.lock().unwrap().len(), 1);
		assert!(woken.try_recv().is_err());
	}

	#[test]
	fn a_success_leaves_the_cell_empty() {
		let (cell, woken) = FailStopCell::new(None);
		cell.arm(FailStopOperation::PaymentFailedWrite, ID).observe(Ok(())).unwrap();
		assert!(!cell.is_set());
		assert!(woken.try_recv().is_err());
	}

	#[test]
	fn an_error_that_panics_as_it_formats_still_fail_stops() {
		struct Unprintable;
		// `io::Error`'s `Display` formats its inner error with `Debug` (bitcoin-io 0.1.101).
		impl fmt::Debug for Unprintable {
			fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
				panic!("an error that cannot be formatted")
			}
		}
		impl fmt::Display for Unprintable {
			fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("unprintable")
			}
		}
		impl std::error::Error for Unprintable {}

		let (cell, woken) = FailStopCell::new(None);
		let error = io::Error::new(io::ErrorKind::Other, Unprintable);
		let observed = catch_unwind(AssertUnwindSafe(|| {
			cell.arm(FailStopOperation::ReserveWrite, ID).observe::<()>(Err(error))
		}));
		assert!(observed.is_err());
		assert_eq!(cell.get().map(|stop| &stop.cause), Some(&FailStopCause::Cancelled));
		assert_eq!(cell.admit(), Err(Error::FailStopped));
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::FailStopped));
	}

	#[test]
	fn an_abandoned_call_is_cancelled() {
		let (handler, seen) = recording();
		let (cell, woken) = FailStopCell::new(Some(handler));
		drop(cell.arm(FailStopOperation::PaymentFailedWrite, ID));
		assert_eq!(cell.get().map(|stop| &stop.cause), Some(&FailStopCause::Cancelled));
		assert_eq!(seen.lock().unwrap().len(), 1);
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::FailStopped));
	}

	#[test]
	fn a_panicking_handler_still_wakes_the_stop_task() {
		let calls = Arc::new(AtomicUsize::new(0));
		let counted = Arc::clone(&calls);
		let handler = FailStopHandler(Arc::new(move |_: &FailStop| {
			counted.fetch_add(1, Ordering::SeqCst);
			panic!("host handler panicked");
		}));
		let (cell, woken) = FailStopCell::new(Some(handler));
		let error = io::Error::new(io::ErrorKind::Other, "disk full");
		let _ = cell.arm(FailStopOperation::PaymentFailedWrite, ID).observe::<()>(Err(error));
		assert_eq!(calls.load(Ordering::SeqCst), 1);
		assert!(cell.is_set());
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::FailStopped));
	}

	#[test]
	fn the_cause_is_an_error_with_its_cause_as_source() {
		let stop = FailStop {
			operation: FailStopOperation::PaymentSentWrite,
			record: FailStopRecord::Payment(ID),
			cause: FailStopCause::Cancelled,
		};
		let source = std::error::Error::source(&stop).map(|s| s.to_string());
		assert_eq!(source, Some(FailStopCause::Cancelled.to_string()));
	}

	#[test]
	fn retire_and_set_arbitrate_the_single_wake_slot() {
		let (cell, woken) = FailStopCell::new(None);
		assert!(cell.retire());
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::Retired));
		assert!(!cell.retire());
		drop(cell.arm(FailStopOperation::PaymentFailedWrite, ID));
		assert!(woken.try_recv().is_err());

		let (cell, woken) = FailStopCell::new(None);
		drop(cell.arm(FailStopOperation::PaymentFailedWrite, ID));
		assert_eq!(woken.try_recv(), Ok(StopTaskWake::FailStopped));
		// Even after the receiver drained the one-slot channel, retirement must not claim it.
		assert!(!cell.retire());
		assert!(woken.try_recv().is_err());
	}
}
