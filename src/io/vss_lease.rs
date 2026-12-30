// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! The lease that lets one [`VssStore`] at a time write to a VSS store.
//!
//! [`VssStore`]: crate::io::vss_store::VssStore

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lightning::io::{self, ErrorKind};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinHandle};
use vss_client::client::VssClient;
use vss_client::error::VssError;
use vss_client::types::{
	AcquireLeaseRequest, GetLeaseRequest, GetLeaseResponse, LeaseState, ReleaseLeaseRequest,
	RenewLeaseRequest,
};

use crate::io::vss_store::{CustomRetryPolicy, VssStoreBuildError};
use crate::logger::{log_error, log_warn, LdkLogger, Logger};

const DEFAULT_RENEW_INTERVAL: Duration = Duration::from_secs(10);
// A lazy removal may first look up its key's version. Each of its two requests can take about 92
// seconds when every attempt first has to log in.
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(200);

/// A 32-byte identifier a host keeps in non-volatile storage, one per device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistentDeviceId(pub [u8; 32]);

/// How startup treats a lease that someone else may still hold.
///
/// A policy restrains only the client that is starting. A client with another policy can still
/// take the lease from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LeasePolicy {
	/// Takes over a held lease. Needs no local storage.
	#[default]
	TakeoverOnStart,
	/// Takes over a held lease only if the same device holds it.
	DeviceId(PersistentDeviceId),
	/// Never takes over a held lease.
	Strict,
}

/// What the caller asserts about the store it is opening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VssStartMode {
	/// Opens an existing store and refuses an empty one.
	#[default]
	Normal,
	/// Opens a store, creating it if it is empty.
	InitializeEmpty,
	/// Takes the lease held at `expected_epoch`, or at `0` the never leased store that has data.
	///
	/// The caller asserts that the previous instance is stopped.
	ForceTakeover {
		/// The epoch to take over, which is never refreshed from the server.
		expected_epoch: u64,
	},
}

/// Another instance took the lease, or it was released. The node must halt at once.
///
/// Every write and removal after this fails with [`ErrorKind::BrokenPipe`] carrying this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VssLeaseLost {
	/// The epoch this instance held.
	pub lease_epoch: u64,
}

impl fmt::Display for VssLeaseLost {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "VSS lease at epoch {} was lost", self.lease_epoch)
	}
}

impl std::error::Error for VssLeaseLost {}

/// Why [`VssStore::release_if_quiescent`] did not release the lease, or cannot tell whether it did.
///
/// [`VssStore::release_if_quiescent`]: crate::io::vss_store::VssStore::release_if_quiescent
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VssReleaseError {
	/// The caller could not confirm that the node is quiescent.
	NotQuiescent,
	/// The lease was already lost.
	LeaseLost(VssLeaseLost),
	/// Writes or removals were still running when the drain timed out. The lease stays held.
	DrainTimedOut {
		/// The epoch still held.
		lease_epoch: u64,
		/// How many writes and removals had not ended.
		in_flight: usize,
	},
	/// `ReleaseLease` failed. The server may have released the lease before the reply was lost.
	ReleaseFailed {
		/// The epoch that was to be released.
		lease_epoch: u64,
		/// The cause.
		message: String,
	},
	/// The task releasing the lease did not run to completion.
	TaskFailed {
		/// The cause.
		message: String,
	},
}

impl fmt::Display for VssReleaseError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::NotQuiescent => write!(f, "Not releasing the VSS lease of an unquiescent node"),
			Self::LeaseLost(lost) => write!(f, "Not releasing the VSS lease: {}", lost),
			Self::DrainTimedOut { lease_epoch, in_flight } => write!(
				f,
				"Not releasing the VSS lease at epoch {}: {} writes or removals still running",
				lease_epoch, in_flight
			),
			Self::ReleaseFailed { lease_epoch, message } => {
				write!(f, "Failed to release the VSS lease at epoch {}: {}", lease_epoch, message)
			},
			Self::TaskFailed { message } => {
				write!(f, "The VSS lease release task failed: {}", message)
			},
		}
	}
}

impl std::error::Error for VssReleaseError {}

pub(crate) type LeaseLostCallback = Arc<dyn Fn(VssLeaseLost) + Send + Sync>;

#[derive(Clone)]
pub(crate) struct LeaseOptions {
	pub(crate) policy: LeasePolicy,
	pub(crate) start_mode: VssStartMode,
	pub(crate) on_lease_lost: Option<LeaseLostCallback>,
	pub(crate) renew_interval: Duration,
	pub(crate) drain_timeout: Duration,
}

impl Default for LeaseOptions {
	fn default() -> Self {
		Self {
			policy: LeasePolicy::default(),
			start_mode: VssStartMode::default(),
			on_lease_lost: None,
			renew_interval: DEFAULT_RENEW_INTERVAL,
			drain_timeout: DEFAULT_DRAIN_TIMEOUT,
		}
	}
}

/// The `AcquireLease` request to send, short of the ids.
#[derive(Debug, PartialEq, Eq)]
struct AcquirePlan {
	expected_state: LeaseState,
	expected_epoch: i64,
	force_takeover: bool,
	allow_create: bool,
	device_id: Option<PersistentDeviceId>,
}

/// `Strict` found the lease held.
#[derive(Debug, PartialEq, Eq)]
struct HeldUnderStrict;

fn device_id_of(policy: LeasePolicy) -> Option<PersistentDeviceId> {
	match policy {
		LeasePolicy::DeviceId(id) => Some(id),
		LeasePolicy::TakeoverOnStart | LeasePolicy::Strict => None,
	}
}

fn plan_start(
	policy: LeasePolicy, allow_create: bool, observed_state: LeaseState, observed_epoch: i64,
) -> Result<AcquirePlan, HeldUnderStrict> {
	let force_takeover = match policy {
		LeasePolicy::TakeoverOnStart => true,
		LeasePolicy::DeviceId(_) => false,
		LeasePolicy::Strict => match observed_state {
			LeaseState::Held | LeaseState::UnleasedNonEmpty => return Err(HeldUnderStrict),
			LeaseState::Empty | LeaseState::Released => false,
		},
	};
	Ok(AcquirePlan {
		expected_state: observed_state,
		expected_epoch: observed_epoch,
		force_takeover,
		allow_create,
		device_id: device_id_of(policy),
	})
}

fn plan_force_takeover(policy: LeasePolicy, expected_epoch: i64) -> AcquirePlan {
	let expected_state =
		if expected_epoch == 0 { LeaseState::UnleasedNonEmpty } else { LeaseState::Held };
	AcquirePlan {
		expected_state,
		expected_epoch,
		force_takeover: true,
		allow_create: false,
		device_id: device_id_of(policy),
	}
}

/// The lease a startup acquired.
pub(crate) struct AcquiredLease {
	store_id: String,
	owner_id: [u8; 32],
	// At least 1.
	epoch: i64,
	/// The epoch the store was at before this one.
	pub(crate) store_epoch: u64,
	/// Whether the server has seen data in the store.
	pub(crate) initialized: bool,
}

/// Classifies the failure of a setup request.
pub(crate) fn setup_error(operation: &'static str, error: VssError) -> VssStoreBuildError {
	match error {
		VssError::AuthError(message) => VssStoreBuildError::AuthFailed { message },
		e => VssStoreBuildError::TransportFailed { operation, message: e.to_string() },
	}
}

/// Like [`setup_error`], for the two requests an unpatched server answers with a 400.
fn negotiation_error(operation: &'static str, error: VssError) -> VssStoreBuildError {
	match error {
		VssError::InvalidRequestError(message) => VssStoreBuildError::UnsupportedServer { message },
		e => setup_error(operation, e),
	}
}

async fn observe(
	client: &VssClient<CustomRetryPolicy>, store_id: &str,
) -> Result<GetLeaseResponse, VssStoreBuildError> {
	let request = GetLeaseRequest { store_id: store_id.to_string() };
	client.get_lease(&request).await.map_err(|e| negotiation_error("GetLease", e))
}

impl AcquiredLease {
	/// Acquires the lease of `store_id` under a fresh owner id.
	pub(crate) async fn acquire(
		client: &VssClient<CustomRetryPolicy>, endpoint: &str, store_id: &str,
		options: &LeaseOptions,
		check: &(dyn Fn(Option<LeaseState>, u64) -> Result<(), VssStoreBuildError> + Send + Sync),
	) -> Result<Self, VssStoreBuildError> {
		let mut owner_id = [0u8; 32];
		getrandom::fill(&mut owner_id).expect("Failed to generate random bytes");

		let (plan, last_heartbeat_secs) = match options.start_mode {
			VssStartMode::ForceTakeover { expected_epoch } => {
				// No server epoch is above `i64::MAX`, so nothing can be taken over there.
				let expected_epoch = i64::try_from(expected_epoch).map_err(|_| {
					VssStoreBuildError::KVStoreAlreadyInUse {
						lease_epoch: None,
						last_heartbeat_secs: None,
					}
				})?;
				check(None, expected_epoch.unsigned_abs())?;
				(plan_force_takeover(options.policy, expected_epoch), None)
			},
			mode @ (VssStartMode::Normal | VssStartMode::InitializeEmpty) => {
				let observed = observe(client, store_id).await?;
				if observed.lease_epoch < 0 {
					return Err(VssStoreBuildError::TransportFailed {
						operation: "GetLease",
						message: format!("Invalid lease epoch {}", observed.lease_epoch),
					});
				}
				let state = LeaseState::from_i32(observed.state).ok_or_else(|| {
					VssStoreBuildError::TransportFailed {
						operation: "GetLease",
						message: format!("Unknown lease state {}", observed.state),
					}
				})?;
				check(Some(state), observed.lease_epoch.unsigned_abs())?;
				let allow_create = mode == VssStartMode::InitializeEmpty;
				let plan = plan_start(options.policy, allow_create, state, observed.lease_epoch)
					.map_err(|HeldUnderStrict| VssStoreBuildError::KVStoreAlreadyInUse {
						lease_epoch: u64::try_from(observed.lease_epoch).ok(),
						last_heartbeat_secs: observed.last_heartbeat_secs,
					})?;
				(plan, observed.last_heartbeat_secs)
			},
		};

		let request = AcquireLeaseRequest {
			store_id: store_id.to_string(),
			owner_id: owner_id.to_vec(),
			force_takeover: plan.force_takeover,
			allow_create: plan.allow_create,
			expected_state: plan.expected_state.into(),
			expected_epoch: plan.expected_epoch,
			device_id: plan.device_id.map(|id| id.0.to_vec()),
		};
		let response = client.acquire_lease(&request).await.map_err(|e| match e {
			VssError::LeaseHeldError(_) => {
				// A forced takeover or a free lease names no holder that was seen.
				let saw_holder = !plan.force_takeover
					&& matches!(
						plan.expected_state,
						LeaseState::Held | LeaseState::UnleasedNonEmpty
					);
				VssStoreBuildError::KVStoreAlreadyInUse {
					lease_epoch: u64::try_from(plan.expected_epoch).ok().filter(|_| saw_holder),
					last_heartbeat_secs: last_heartbeat_secs.filter(|_| saw_holder),
				}
			},
			VssError::NoSuchKeyError(_) => VssStoreBuildError::RemoteStoreNotFound {
				endpoint: endpoint.to_string(),
				store_id: store_id.to_string(),
			},
			e => negotiation_error("AcquireLease", e),
		})?;
		if response.lease_epoch < 1 {
			return Err(VssStoreBuildError::TransportFailed {
				operation: "AcquireLease",
				message: format!("Invalid lease epoch {}", response.lease_epoch),
			});
		}

		Ok(Self {
			store_id: store_id.to_string(),
			owner_id,
			epoch: response.lease_epoch,
			store_epoch: plan.expected_epoch.unsigned_abs(),
			initialized: response.initialized,
		})
	}

	pub(crate) fn epoch(&self) -> i64 {
		self.epoch
	}

	fn public_epoch(&self) -> u64 {
		self.epoch.unsigned_abs()
	}

	pub(crate) async fn release(
		&self, client: &VssClient<CustomRetryPolicy>,
	) -> Result<(), VssError> {
		let request = ReleaseLeaseRequest {
			store_id: self.store_id.clone(),
			owner_id: self.owner_id.to_vec(),
			lease_epoch: self.epoch,
		};
		client.release_lease(&request).await.map(|_| ())
	}
}

#[derive(Clone, Copy, Debug, Default)]
struct ShutdownGate {
	closing: bool,
	in_flight: usize,
}

/// A write or removal that [`LeaseSession::release`] waits for until this is dropped.
pub(crate) struct InFlight(Arc<watch::Sender<ShutdownGate>>);

impl Drop for InFlight {
	fn drop(&mut self) {
		self.0.send_modify(|gate| gate.in_flight -= 1);
	}
}

fn broken_pipe(lost: VssLeaseLost) -> io::Error {
	io::Error::new(ErrorKind::BrokenPipe, lost)
}

fn closing_error() -> io::Error {
	io::Error::new(ErrorKind::BrokenPipe, "VSS store is shutting down")
}

/// The life of an acquired lease: renewal, loss and release.
pub(crate) struct LeaseSession {
	lease: AcquiredLease,
	gate: Arc<watch::Sender<ShutdownGate>>,
	lost: Mutex<Option<VssLeaseLost>>,
	on_lease_lost: Option<LeaseLostCallback>,
	renewal: Mutex<Option<JoinHandle<()>>>,
	renew_interval: Duration,
	drain_timeout: Duration,
	logger: Arc<Logger>,
}

impl LeaseSession {
	/// Does not renew until [`Self::start_renewal`].
	pub(crate) fn new(
		lease: AcquiredLease, options: LeaseOptions, logger: Arc<Logger>,
	) -> Arc<Self> {
		Arc::new(Self {
			lease,
			gate: Arc::new(watch::Sender::new(ShutdownGate::default())),
			lost: Mutex::new(None),
			on_lease_lost: options.on_lease_lost,
			renewal: Mutex::new(None),
			renew_interval: options.renew_interval,
			drain_timeout: options.drain_timeout,
			logger,
		})
	}

	/// Starts renewing the lease on `runtime`. Call at most once.
	pub(crate) fn start_renewal(
		self: &Arc<Self>, renew_client: VssClient<CustomRetryPolicy>,
		runtime: &tokio::runtime::Handle,
	) {
		let renewal = runtime.spawn(Arc::clone(self).renew(renew_client));
		*self.renewal.lock().expect("lock") = Some(renewal);
	}

	async fn renew(self: Arc<Self>, client: VssClient<CustomRetryPolicy>) {
		let request = RenewLeaseRequest {
			store_id: self.lease.store_id.clone(),
			owner_id: self.lease.owner_id.to_vec(),
			lease_epoch: self.lease.epoch,
		};
		loop {
			tokio::time::sleep(self.renew_interval).await;
			match client.renew_lease(&request).await {
				Ok(_) => {},
				Err(VssError::LeaseEpochMismatchError(_)) => self.lose(),
				// Only the server saying so loses the lease. An outage does not.
				Err(e) => log_warn!(self.logger, "Failed to renew the VSS lease: {}", e),
			}
		}
	}

	pub(crate) fn epoch(&self) -> i64 {
		self.lease.epoch()
	}

	pub(crate) fn lost(&self) -> Option<VssLeaseLost> {
		*self.lost.lock().expect("lock")
	}

	pub(crate) fn check_held(&self) -> io::Result<()> {
		self.lost().map_or(Ok(()), |lost| Err(broken_pipe(lost)))
	}

	/// Fails once the lease is lost or [`Self::release`] has begun.
	pub(crate) fn check_open(&self) -> io::Result<()> {
		self.check_held()?;
		if self.gate.borrow().closing {
			return Err(closing_error());
		}
		Ok(())
	}

	/// [`Self::check_open`] that also registers a write or removal, in one step with respect to
	/// [`Self::release`].
	pub(crate) fn admit(&self) -> io::Result<InFlight> {
		self.check_held()?;
		let admitted = self.gate.send_if_modified(|gate| {
			if !gate.closing {
				gate.in_flight += 1;
			}
			!gate.closing
		});
		if admitted {
			Ok(InFlight(Arc::clone(&self.gate)))
		} else {
			Err(closing_error())
		}
	}

	/// Returns the loss, and whether this call is the first to record it.
	fn record_lost(&self) -> (VssLeaseLost, bool) {
		let lost = VssLeaseLost { lease_epoch: self.lease.public_epoch() };
		let first = self.lost.lock().expect("lock").replace(lost).is_none();
		(lost, first)
	}

	/// Records that the lease is lost, tells the host, and panics.
	///
	/// Call this only from a task on the store's runtime, where a panic that unwinds ends the task
	/// alone.
	fn lose(&self) -> ! {
		let (lost, first) = self.record_lost();
		if first {
			log_error!(self.logger, "{}. The node must halt.", lost);
			if let Some(on_lease_lost) = self.on_lease_lost.as_ref() {
				on_lease_lost(lost);
			}
		}
		panic!("{}", lost);
	}

	/// Turns the failure of a fenced write or removal into its error, panicking if it shows that
	/// the lease is lost.
	pub(crate) fn mutation_error(&self, error: VssError, context: String) -> io::Error {
		match error {
			VssError::LeaseEpochMismatchError(_) => self.lose(),
			// Only one writer holds the lease, so another version means the store is not as written.
			e @ VssError::ConflictError(_) => {
				io::Error::new(ErrorKind::InvalidData, format!("{}: {}", context, e))
			},
			e => io::Error::new(ErrorKind::Other, format!("{}: {}", context, e)),
		}
	}

	pub(crate) fn task_error(&self, error: JoinError) -> io::Error {
		match self.lost() {
			Some(lost) => broken_pipe(lost),
			None => io::Error::new(ErrorKind::Other, format!("VSS runtime task failed: {}", error)),
		}
	}

	/// Refuses further writes and removals, waits for the running ones, and releases the lease.
	pub(crate) async fn release(
		&self, client: &VssClient<CustomRetryPolicy>,
	) -> Result<(), VssReleaseError> {
		self.gate.send_modify(|gate| gate.closing = true);

		let renewal = self.renewal.lock().expect("lock").take();
		if let Some(renewal) = renewal {
			renewal.abort();
			// Either cancelled, or it panicked on a lost lease, which is checked below.
			let _ = renewal.await;
		}
		if let Some(lost) = self.lost() {
			return Err(VssReleaseError::LeaseLost(lost));
		}

		let mut gate = self.gate.subscribe();
		let drained =
			tokio::time::timeout(self.drain_timeout, gate.wait_for(|gate| gate.in_flight == 0))
				.await
				.is_ok();
		if let Some(lost) = self.lost() {
			return Err(VssReleaseError::LeaseLost(lost));
		}
		let lease_epoch = self.lease.public_epoch();
		if !drained {
			let in_flight = self.gate.borrow().in_flight;
			return Err(VssReleaseError::DrainTimedOut { lease_epoch, in_flight });
		}

		self.lease.release(client).await.map_err(|e| match e {
			VssError::LeaseEpochMismatchError(_) => {
				VssReleaseError::LeaseLost(self.record_lost().0)
			},
			e => VssReleaseError::ReleaseFailed { lease_epoch, message: e.to_string() },
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const ID: PersistentDeviceId = PersistentDeviceId([7; 32]);

	#[test]
	fn each_policy_plans_from_the_observed_lease() {
		use LeaseState::{Empty, Held, Released, UnleasedNonEmpty};

		for (state, epoch) in [(Empty, 0), (UnleasedNonEmpty, 0), (Held, 3), (Released, 3)] {
			for allow_create in [false, true] {
				let plan = |force_takeover, device_id| AcquirePlan {
					expected_state: state,
					expected_epoch: epoch,
					force_takeover,
					allow_create,
					device_id,
				};
				assert_eq!(
					plan_start(LeasePolicy::TakeoverOnStart, allow_create, state, epoch),
					Ok(plan(true, None))
				);
				assert_eq!(
					plan_start(LeasePolicy::DeviceId(ID), allow_create, state, epoch),
					Ok(plan(false, Some(ID)))
				);
				let strict = match state {
					Held | UnleasedNonEmpty => Err(HeldUnderStrict),
					Empty | Released => Ok(plan(false, None)),
				};
				assert_eq!(plan_start(LeasePolicy::Strict, allow_create, state, epoch), strict);
			}
		}
	}

	#[test]
	fn a_forced_takeover_names_the_state_its_epoch_implies() {
		for (policy, device_id) in [
			(LeasePolicy::TakeoverOnStart, None),
			(LeasePolicy::DeviceId(ID), Some(ID)),
			(LeasePolicy::Strict, None),
		] {
			for (epoch, expected_state) in
				[(0, LeaseState::UnleasedNonEmpty), (5, LeaseState::Held)]
			{
				assert_eq!(
					plan_force_takeover(policy, epoch),
					AcquirePlan {
						expected_state,
						expected_epoch: epoch,
						force_takeover: true,
						allow_create: false,
						device_id,
					}
				);
			}
		}
	}
}
