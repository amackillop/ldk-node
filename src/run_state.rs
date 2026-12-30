// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! How far a node's background tasks got, and whether they are known to have ended.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeRunState {
	NotStarted,
	Running,
	StartFailed { quiescent: bool },
	Stopped { quiescent: bool },
}

pub(crate) struct RunStateCell {
	state: Mutex<NodeRunState>,
	// Never cleared: a later clean shutdown cannot join the tasks an earlier one gave up on.
	unquiescent: AtomicBool,
}

impl RunStateCell {
	pub(crate) fn new() -> Self {
		Self { state: Mutex::new(NodeRunState::NotStarted), unquiescent: AtomicBool::new(false) }
	}

	/// Must precede the first spawn of a start.
	pub(crate) fn running(&self) {
		self.set(NodeRunState::Running);
	}

	pub(crate) fn start_failed(&self, quiescent: bool) {
		self.set(NodeRunState::StartFailed { quiescent });
	}

	pub(crate) fn stopped(&self, quiescent: bool) {
		self.set(NodeRunState::Stopped { quiescent });
	}

	/// `fail_stopped` voids `NotStarted`, as the stop task may still be running its sequence.
	pub(crate) fn is_quiescent(&self, fail_stopped: bool) -> bool {
		let state = *self.state.lock().expect("lock");
		!self.unquiescent.load(Ordering::Acquire)
			&& match state {
				NodeRunState::NotStarted => !fail_stopped,
				NodeRunState::Running => false,
				NodeRunState::StartFailed { quiescent } | NodeRunState::Stopped { quiescent } => {
					quiescent
				},
			}
	}

	fn set(&self, next: NodeRunState) {
		let mut state = self.state.lock().expect("lock");
		if let NodeRunState::StartFailed { quiescent: false }
		| NodeRunState::Stopped { quiescent: false } = next
		{
			self.unquiescent.store(true, Ordering::Release);
		}
		*state = next;
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn only_a_never_started_or_cleanly_ended_node_is_quiescent() {
		let cell = RunStateCell::new();
		assert!(cell.is_quiescent(false));
		assert!(!cell.is_quiescent(true));
		cell.running();
		assert!(!cell.is_quiescent(false));
		cell.start_failed(true);
		assert!(cell.is_quiescent(false));
		cell.running();
		cell.stopped(true);
		assert!(cell.is_quiescent(true));
	}

	#[test]
	fn an_unquiescent_end_is_never_masked() {
		for end in [RunStateCell::start_failed, RunStateCell::stopped] {
			let cell = RunStateCell::new();
			cell.running();
			end(&cell, false);
			assert!(!cell.is_quiescent(false));
			cell.running();
			cell.stopped(true);
			assert!(!cell.is_quiescent(false));
			cell.start_failed(true);
			assert!(!cell.is_quiescent(false));
		}
	}
}
