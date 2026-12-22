// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Who holds each lock the on-chain wallet takes on an output it hands to LDK.
//!
//! The wallet locks the outputs a channel funding transaction or a splice contribution spends, so
//! that no other selection spends them while that transaction can still confirm. Every such lock
//! has an owner on record, and an output is unlocked only once no owner lists it. An owner retires
//! only on evidence that its transaction can no longer confirm or that its outputs are spent for
//! good; when that is unclear, it stays.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

use bitcoin::{OutPoint, Txid};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::ln::types::ChannelId;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum};

use crate::io::{
	INPUT_OWNERS_PERSISTENCE_KEY, INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
	INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::types::{ChainMonitor, ChannelManager, DynStore};
use crate::wallet::tracked_splice_rounds;

/// One holder of wallet output locks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
	/// Outputs handed, or about to be handed, to LDK for a splice of the channel, not yet signed.
	Reservation { channel_id: ChannelId, inputs: Vec<OutPoint> },
	/// A splice round of the channel that this node signed with outputs of its own.
	Round {
		channel_id: ChannelId,
		txid: Txid,
		inputs: Vec<OutPoint>,
		/// The channel funding the round spends as its shared input.
		prev_funding: OutPoint,
		/// Whether LDK made the round the channel's funding.
		promoted: bool,
	},
	/// A channel funding transaction this wallet built.
	Open {
		user_channel_id: u128,
		txid: Txid,
		inputs: Vec<OutPoint>,
		/// Set before the node first hands the transaction to its chain source.
		broadcast_attempted: bool,
	},
}

// Fork-private numbers: the variants take 253 to 255 and every field 1_000_002 and up. The enum
// is not upgradable, so an unknown owner fails the read rather than being skipped.
impl_writeable_tlv_based_enum!(Owner,
	(253, Reservation) => {
		(1_000_002, channel_id, required),
		(1_000_004, inputs, required_vec),
	},
	(254, Round) => {
		(1_000_002, channel_id, required),
		(1_000_004, txid, required),
		(1_000_006, inputs, required_vec),
		(1_000_008, prev_funding, required),
		(1_000_010, promoted, required),
	},
	(255, Open) => {
		(1_000_002, user_channel_id, required),
		(1_000_004, txid, required),
		(1_000_006, inputs, required_vec),
		(1_000_008, broadcast_attempted, required),
	},
);

impl Owner {
	fn inputs(&self) -> &[OutPoint] {
		match self {
			Owner::Open { inputs, .. }
			| Owner::Reservation { inputs, .. }
			| Owner::Round { inputs, .. } => inputs,
		}
	}

	fn is_round(&self, txid: &Txid) -> bool {
		matches!(self, Owner::Round { txid: round, .. } if round == txid)
	}
}

/// Every live owner of a wallet output lock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InputOwners {
	owners: Vec<Owner>,
}

impl_writeable_tlv_based!(InputOwners, {
	(1_000_002, owners, required_vec),
});

/// A splice round this node is about to sign, as [`InputOwners::sign`] records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignedRound {
	pub channel_id: ChannelId,
	pub txid: Txid,
	/// The wallet's own outputs the round spends.
	pub inputs: Vec<OutPoint>,
	pub prev_funding: OutPoint,
}

/// Why a round may not be signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignRefusal {
	/// Another channel's splice or a channel open owns `outpoint`.
	OwnedElsewhere { outpoint: OutPoint },
	/// A transaction canonical in the wallet's view, other than a round of this channel, spends
	/// `outpoint`.
	SpentElsewhere { outpoint: OutPoint, spender: Txid },
	/// The round does not spend the channel's current funding.
	NotSpendingFunding { funding: OutPoint },
}

impl InputOwners {
	pub(crate) fn owned(&self) -> HashSet<OutPoint> {
		self.owners.iter().flat_map(|owner| owner.inputs().iter().copied()).collect()
	}

	#[cfg(test)]
	pub(crate) fn is_empty(&self) -> bool {
		self.owners.is_empty()
	}

	#[cfg(test)]
	pub(crate) fn owners(&self) -> &[Owner] {
		&self.owners
	}

	/// The txids of the splice rounds of `channel_id` on record.
	pub(crate) fn round_txids(&self, channel_id: ChannelId) -> HashSet<Txid> {
		self.owners
			.iter()
			.filter_map(|owner| match owner {
				Owner::Round { channel_id: of, txid, .. } if *of == channel_id => Some(*txid),
				_ => None,
			})
			.collect()
	}

	/// Whether any of `txids` is a channel open on record.
	pub(crate) fn names_open(&self, txids: &HashSet<Txid>) -> bool {
		self.owners
			.iter()
			.any(|owner| matches!(owner, Owner::Open { txid, .. } if txids.contains(txid)))
	}

	/// The inputs of the channel open `txid`, if one is on record.
	pub(crate) fn open_inputs(&self, txid: &Txid) -> Option<Vec<OutPoint>> {
		self.owners.iter().find_map(|owner| match owner {
			Owner::Open { txid: open, inputs, .. } if open == txid => Some(inputs.clone()),
			_ => None,
		})
	}

	/// R: adds `inputs` to the channel's reservation.
	pub(crate) fn reserve(mut self, channel_id: ChannelId, inputs: &[OutPoint]) -> Self {
		if inputs.is_empty() {
			return self;
		}
		let reservation = self.owners.iter_mut().find_map(|owner| match owner {
			Owner::Reservation { channel_id: of, inputs } if *of == channel_id => Some(inputs),
			_ => None,
		});
		match reservation {
			Some(reserved) => {
				for input in inputs {
					if !reserved.contains(input) {
						reserved.push(*input);
					}
				}
			},
			None => self.owners.push(Owner::Reservation { channel_id, inputs: inputs.to_vec() }),
		}
		self
	}

	/// Reconcile: keeps only the reservation inputs of `channel_id` that LDK lists in a candidate
	/// contribution of the channel, `listed`.
	pub(crate) fn reconcile(mut self, channel_id: ChannelId, listed: &HashSet<OutPoint>) -> Self {
		self.owners = self
			.owners
			.into_iter()
			.filter_map(|owner| match owner {
				Owner::Reservation { channel_id: of, inputs } if of == channel_id => {
					let inputs: Vec<OutPoint> =
						inputs.into_iter().filter(|input| listed.contains(input)).collect();
					(!inputs.is_empty()).then_some(Owner::Reservation { channel_id: of, inputs })
				},
				owner => Some(owner),
			})
			.collect();
		self
	}

	/// S: records `round`, taking its inputs out of the channel's reservation. A round already on
	/// record is left as it is. Refused if another channel's splice or an open owns an input.
	pub(crate) fn sign(mut self, round: SignedRound) -> Result<Self, SignRefusal> {
		if round.inputs.is_empty() || self.owners.iter().any(|owner| owner.is_round(&round.txid)) {
			return Ok(self);
		}
		let foreign = |owner: &Owner| match owner {
			Owner::Reservation { channel_id, .. } | Owner::Round { channel_id, .. } => {
				*channel_id != round.channel_id
			},
			Owner::Open { .. } => true,
		};
		if let Some(outpoint) = round.inputs.iter().find(|input| {
			self.owners.iter().any(|owner| foreign(owner) && owner.inputs().contains(input))
		}) {
			return Err(SignRefusal::OwnedElsewhere { outpoint: *outpoint });
		}
		let signed: HashSet<OutPoint> = round.inputs.iter().copied().collect();
		self = self.reconcile_with(round.channel_id, |input| !signed.contains(input));
		self.owners.push(Owner::Round {
			channel_id: round.channel_id,
			txid: round.txid,
			inputs: round.inputs,
			prev_funding: round.prev_funding,
			promoted: false,
		});
		Ok(self)
	}

	fn reconcile_with(self, channel_id: ChannelId, keep: impl Fn(&OutPoint) -> bool) -> Self {
		let kept: HashSet<OutPoint> = self
			.owners
			.iter()
			.filter_map(|owner| match owner {
				Owner::Reservation { channel_id: of, inputs } if *of == channel_id => Some(inputs),
				_ => None,
			})
			.flatten()
			.filter(|input| keep(input))
			.copied()
			.collect();
		self.reconcile(channel_id, &kept)
	}

	/// P: marks the round `txid` of `channel_id` as the channel's funding.
	pub(crate) fn promote(mut self, channel_id: ChannelId, txid: Txid) -> Self {
		for owner in &mut self.owners {
			if let Owner::Round { channel_id: of, txid: round, promoted, .. } = owner {
				if *of == channel_id && *round == txid {
					*promoted = true;
				}
			}
		}
		self
	}

	/// O: records the channel open `txid`. An open already on record is left as it is.
	pub(crate) fn open(mut self, user_channel_id: u128, txid: Txid, inputs: Vec<OutPoint>) -> Self {
		if !self
			.owners
			.iter()
			.any(|owner| matches!(owner, Owner::Open { txid: open, .. } if *open == txid))
		{
			self.owners.push(Owner::Open {
				user_channel_id,
				txid,
				inputs,
				broadcast_attempted: false,
			});
		}
		self
	}

	/// Retires the open `txid` if no broadcast of it was attempted, returning whether it did. An
	/// open that may have left the node waits for the chain instead.
	pub(crate) fn retire_unbroadcast_open(mut self, txid: &Txid) -> (Self, bool) {
		let before = self.owners.len();
		self.owners.retain(|owner| {
			!matches!(owner, Owner::Open { txid: open, broadcast_attempted: false, .. } if open == txid)
		});
		let retired = self.owners.len() != before;
		(self, retired)
	}

	/// B: records that a broadcast of each open among `txids` is attempted.
	pub(crate) fn mark_broadcast(mut self, txids: &HashSet<Txid>) -> Self {
		for owner in &mut self.owners {
			if let Owner::Open { txid, broadcast_attempted, .. } = owner {
				if txids.contains(txid) {
					*broadcast_attempted = true;
				}
			}
		}
		self
	}

	/// Retires every round and open the evidence shows can no longer confirm or is spent for good,
	/// returning the opens retired without a broadcast attempt.
	pub(crate) fn retire(self, ldk: &LdkView, chain: &impl ChainDepth) -> Retired {
		let mut unbroadcast_opens = Vec::new();
		let owners = self
			.owners
			.into_iter()
			.filter(|owner| {
				let retire = match owner {
					Owner::Reservation { .. } => false,
					Owner::Round { .. } => {
						spent_for_good(owner, chain) || round_cannot_confirm(owner, ldk, chain)
					},
					Owner::Open { txid, broadcast_attempted: false, user_channel_id, .. } => {
						let gone = !ldk
							.channels
							.iter()
							.any(|channel| channel.user_channel_id == *user_channel_id);
						if gone {
							unbroadcast_opens.push(*txid);
						}
						gone || spent_for_good(owner, chain)
					},
					Owner::Open { txid, user_channel_id, .. } => {
						spent_for_good(owner, chain)
							|| ldk
								.channels
								.iter()
								.find(|channel| channel.user_channel_id == *user_channel_id)
								.is_some_and(|channel| funding_moved_deep(channel, txid))
					},
				};
				!retire
			})
			.collect();
		Retired { owners: InputOwners { owners }, unbroadcast_opens }
	}

	/// Rule 1 alone, for when LDK's view cannot be read.
	pub(crate) fn retire_spent(self, chain: &impl ChainDepth) -> Self {
		let owners =
			self.owners.into_iter().filter(|owner| !spent_for_good(owner, chain)).collect();
		InputOwners { owners }
	}

	/// Sweep step 2: makes every candidate LDK lists with a txid, and with an input among
	/// `wallet_outputs`, a round on record.
	pub(crate) fn adopt_candidates(
		mut self, ldk: &LdkView, wallet_outputs: &HashSet<OutPoint>,
	) -> Self {
		for channel in &ldk.channels {
			let Some(funding) = channel.funding else { continue };
			for candidate in &channel.candidates {
				let Some(txid) = candidate.txid else { continue };
				if self.owners.iter().any(|owner| owner.is_round(&txid)) {
					continue;
				}
				let inputs: Vec<OutPoint> = candidate
					.inputs
					.iter()
					.filter(|input| wallet_outputs.contains(input))
					.copied()
					.collect();
				if inputs.is_empty() {
					continue;
				}
				self.owners.push(Owner::Round {
					channel_id: channel.channel_id,
					txid,
					inputs,
					prev_funding: funding,
					promoted: false,
				});
			}
		}
		self
	}

	/// Reconciles the reservation of every channel against what LDK lists.
	pub(crate) fn reconcile_all(self, ldk: &LdkView) -> Self {
		let reserved: HashSet<ChannelId> = self
			.owners
			.iter()
			.filter_map(|owner| match owner {
				Owner::Reservation { channel_id, .. } => Some(*channel_id),
				_ => None,
			})
			.collect();
		reserved.into_iter().fold(self, |owners, channel_id| {
			owners.reconcile(channel_id, &ldk.candidate_inputs(channel_id))
		})
	}
}

/// The result of [`InputOwners::retire`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Retired {
	pub owners: InputOwners,
	/// Opens retired that no broadcast was attempted for: their transactions must not be sent.
	pub unbroadcast_opens: Vec<Txid>,
}

/// Rule 1: the owner's own transaction is deep, or a transaction spending one of its inputs is.
fn spent_for_good(owner: &Owner, chain: &impl ChainDepth) -> bool {
	let own = match owner {
		Owner::Open { txid, .. } | Owner::Round { txid, .. } => Some(txid),
		Owner::Reservation { .. } => None,
	};
	own.is_some_and(|txid| chain.is_deep(txid))
		|| owner.inputs().iter().any(|input| chain.spent_deep(input))
}

/// Rule 2 for a round: what LDK and the channel's monitor say about it.
fn round_cannot_confirm(round: &Owner, ldk: &LdkView, chain: &impl ChainDepth) -> bool {
	let Owner::Round { channel_id, txid, prev_funding, promoted, .. } = round else {
		return false;
	};
	match ldk.channels.iter().find(|channel| channel.channel_id == *channel_id) {
		Some(channel) => {
			let Some(funding) = channel.funding else { return false };
			if funding == *prev_funding {
				// 2a: LDK holds our `tx_signatures` until the monitor has the round, and only a
				// promotion or a matured close takes it off the monitor.
				!*promoted
					&& !channel.tracked_rounds.contains(txid)
					&& ldk
						.monitors
						.get(channel_id)
						.is_some_and(|monitor| !monitor.watched.contains(txid))
			} else if funding.txid == *txid {
				false
			} else {
				// 2c: a promoted round is an ancestor of the funding and is left to rule 1.
				!*promoted && funding_moved_deep(channel, txid)
			}
		},
		// 2d: the monitor's own funding decides. A missing monitor keeps the round.
		None => ldk.monitors.get(channel_id).is_some_and(|monitor| {
			if monitor.funding == *prev_funding {
				!monitor.watched.contains(txid)
			} else if monitor.funding.txid == *txid {
				false
			} else {
				chain.is_deep(&monitor.funding.txid)
			}
		}),
	}
}

fn funding_moved_deep(channel: &LdkChannel, txid: &Txid) -> bool {
	channel.funding.is_some_and(|funding| funding.txid != *txid)
		&& channel.funding_confirmations >= ANTI_REORG_DELAY
}

/// Depth evidence from the wallet's chain, read after the sync that produced it is persisted.
pub(crate) trait ChainDepth {
	/// Whether `txid` is canonical and `ANTI_REORG_DELAY` deep.
	fn is_deep(&self, txid: &Txid) -> bool;
	/// Whether a canonical transaction `ANTI_REORG_DELAY` deep spends `outpoint`.
	fn spent_deep(&self, outpoint: &OutPoint) -> bool;
}

/// What LDK reports about the node's channels and their monitors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LdkView {
	pub channels: Vec<LdkChannel>,
	pub monitors: HashMap<ChannelId, LdkMonitor>,
}

/// A channel the channel manager lists, unfunded ones included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LdkChannel {
	pub channel_id: ChannelId,
	pub user_channel_id: u128,
	pub is_outbound: bool,
	pub funding: Option<OutPoint>,
	/// LDK's confirmation count of `funding`, 0 when unknown.
	pub funding_confirmations: u32,
	pub candidates: Vec<LdkCandidate>,
	/// The splice rounds the manager tracks and its funding.
	pub tracked_rounds: HashSet<Txid>,
}

/// A splice candidate the channel manager lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LdkCandidate {
	/// Known once the candidate's transaction is negotiated.
	pub txid: Option<Txid>,
	/// The inputs of this node's contribution.
	pub inputs: Vec<OutPoint>,
}

/// What a channel monitor watches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LdkMonitor {
	pub funding: OutPoint,
	pub watched: HashSet<Txid>,
}

impl LdkView {
	/// The inputs of every candidate contribution of `channel_id`.
	pub(crate) fn candidate_inputs(&self, channel_id: ChannelId) -> HashSet<OutPoint> {
		self.channels
			.iter()
			.filter(|channel| channel.channel_id == channel_id)
			.flat_map(|channel| channel.candidates.iter())
			.flat_map(|candidate| candidate.inputs.iter().copied())
			.collect()
	}

	/// The inputs of every candidate contribution not yet negotiated into a transaction.
	fn unnegotiated_candidate_inputs(&self) -> HashSet<OutPoint> {
		self.channels
			.iter()
			.flat_map(|channel| channel.candidates.iter())
			.filter(|candidate| candidate.txid.is_none())
			.flat_map(|candidate| candidate.inputs.iter().copied())
			.collect()
	}
}

/// What the start sweep reads.
pub(crate) struct SweepInput<'a> {
	/// `None` when the record could not be read.
	pub owners: Option<InputOwners>,
	pub locked: HashSet<OutPoint>,
	pub wallet_outputs: HashSet<OutPoint>,
	pub ldk: &'a LdkView,
	/// The recorded inputs of outbound channels' fundings, or `None` to keep every unowned lock.
	pub outbound_funding_inputs: Option<HashSet<OutPoint>>,
}

/// What the start sweep writes: the owners first, then the locks.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepPlan {
	/// `None` when nothing is written.
	pub owners: Option<InputOwners>,
	pub lock: Vec<OutPoint>,
	pub unlock: Vec<OutPoint>,
	pub unbroadcast_opens: Vec<Txid>,
}

/// The start sweep, steps 1 to 5.
pub(crate) fn plan_sweep(input: SweepInput<'_>, chain: &impl ChainDepth) -> SweepPlan {
	let Some(owners) = input.owners else {
		return SweepPlan::default();
	};
	let Retired { owners, unbroadcast_opens } = owners
		.reconcile_all(input.ldk)
		.adopt_candidates(input.ldk, &input.wallet_outputs)
		.retire(input.ldk, chain);
	let owned = owners.owned();
	let mut lock: Vec<OutPoint> = owned.difference(&input.locked).copied().collect();
	lock.sort();
	// A candidate with a txid is a round on record by now, which the rules above decide.
	let listed = input.ldk.unnegotiated_candidate_inputs();
	let mut unlock: Vec<OutPoint> = match &input.outbound_funding_inputs {
		None => Vec::new(),
		Some(funding_inputs) => input
			.locked
			.iter()
			.filter(|outpoint| {
				!owned.contains(outpoint)
					&& !listed.contains(outpoint)
					&& !funding_inputs.contains(outpoint)
			})
			.copied()
			.collect(),
	};
	unlock.sort();
	SweepPlan { owners: Some(owners), lock, unlock, unbroadcast_opens }
}

/// Reads LDK's view of the node's channels for the wallet.
pub(crate) trait FundingView: Send + Sync {
	/// `None` when the node's channel state cannot be consulted.
	fn snapshot(&self) -> Option<LdkView>;
}

/// The node's own channel manager and chain monitor, as [`FundingView`].
///
/// The handles are weak because the node's channel state owns the wallet in turn, through the
/// keys manager.
pub(crate) struct NodeFundingView {
	channel_manager: Weak<ChannelManager>,
	chain_monitor: Weak<ChainMonitor>,
}

impl NodeFundingView {
	pub(crate) fn new(
		channel_manager: &Arc<ChannelManager>, chain_monitor: &Arc<ChainMonitor>,
	) -> Self {
		Self {
			channel_manager: Arc::downgrade(channel_manager),
			chain_monitor: Arc::downgrade(chain_monitor),
		}
	}
}

impl FundingView for NodeFundingView {
	fn snapshot(&self) -> Option<LdkView> {
		let channel_manager = self.channel_manager.upgrade()?;
		let chain_monitor = self.chain_monitor.upgrade()?;
		let channels = channel_manager
			.list_channels()
			.into_iter()
			.map(|channel| LdkChannel {
				channel_id: channel.channel_id,
				user_channel_id: channel.user_channel_id,
				is_outbound: channel.is_outbound,
				funding: channel.funding_txo.map(|txo| txo.into_bitcoin_outpoint()),
				funding_confirmations: channel.confirmations.unwrap_or(0),
				candidates: channel
					.splice_details
					.iter()
					.flat_map(|splice| splice.candidates.iter())
					.map(|candidate| LdkCandidate {
						txid: crate::wallet::round_txid(candidate),
						inputs: candidate
							.contribution
							.iter()
							.flat_map(|contribution| {
								contribution.inputs().iter().map(|input| input.outpoint())
							})
							.collect(),
					})
					.collect(),
				tracked_rounds: tracked_splice_rounds(
					channel.splice_details.as_ref(),
					channel.funding_txo,
				)
				.into_iter()
				.collect(),
			})
			.collect();
		// The monitor's guard is not `Send`, so everything is copied out before it drops.
		let monitors = chain_monitor
			.list_monitors()
			.into_iter()
			.filter_map(|channel_id| {
				let monitor = chain_monitor.get_monitor(channel_id).ok()?;
				Some((
					channel_id,
					LdkMonitor {
						funding: monitor.get_funding_txo().into_bitcoin_outpoint(),
						watched: monitor
							.get_outputs_to_watch()
							.into_iter()
							.map(|(txid, _)| txid)
							.collect(),
					},
				))
			})
			.collect();
		Some(LdkView { channels, monitors })
	}
}

/// The durable copy of [`InputOwners`], one key rewritten whole on every change.
pub(crate) struct InputOwnersStore {
	kv_store: Arc<DynStore>,
}

impl InputOwnersStore {
	pub(crate) fn new(kv_store: Arc<DynStore>) -> Self {
		Self { kv_store }
	}

	/// The owners on record, empty if none were ever written.
	pub(crate) async fn read(&self) -> Result<InputOwners, lightning::io::Error> {
		match lightning::util::persist::KVStore::read(
			&*self.kv_store,
			INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_KEY,
		)
		.await
		{
			Ok(bytes) => InputOwners::read(&mut &bytes[..]).map_err(|e| {
				lightning::io::Error::new(lightning::io::ErrorKind::InvalidData, format!("{:?}", e))
			}),
			Err(e) if e.kind() == lightning::io::ErrorKind::NotFound => Ok(InputOwners::default()),
			Err(e) => Err(e),
		}
	}

	pub(crate) async fn write(&self, owners: &InputOwners) -> Result<(), lightning::io::Error> {
		lightning::util::persist::KVStore::write(
			&*self.kv_store,
			INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_KEY,
			owners.encode(),
		)
		.await
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;

	use super::*;

	fn txid(n: u8) -> Txid {
		Txid::from_byte_array([n; 32])
	}

	fn op(n: u8) -> OutPoint {
		OutPoint::new(txid(n), 0)
	}

	fn chan(n: u8) -> ChannelId {
		ChannelId([n; 32])
	}

	/// Depth evidence: the deep transactions and the deep spends of outpoints.
	#[derive(Default)]
	struct Chain {
		deep: HashSet<Txid>,
		spent: HashSet<OutPoint>,
	}

	impl ChainDepth for Chain {
		fn is_deep(&self, txid: &Txid) -> bool {
			self.deep.contains(txid)
		}
		fn spent_deep(&self, outpoint: &OutPoint) -> bool {
			self.spent.contains(outpoint)
		}
	}

	fn channel(n: u8, funding: OutPoint, confirmations: u32) -> LdkChannel {
		LdkChannel {
			channel_id: chan(n),
			user_channel_id: n.into(),
			is_outbound: false,
			funding: Some(funding),
			funding_confirmations: confirmations,
			candidates: Vec::new(),
			tracked_rounds: [funding.txid].into(),
		}
	}

	fn view(channels: Vec<LdkChannel>, monitors: Vec<(ChannelId, OutPoint, Vec<Txid>)>) -> LdkView {
		LdkView {
			channels,
			monitors: monitors
				.into_iter()
				.map(|(id, funding, watched)| {
					(id, LdkMonitor { funding, watched: watched.into_iter().collect() })
				})
				.collect(),
		}
	}

	fn signed(channel: u8, round: u8, inputs: &[OutPoint], prev_funding: OutPoint) -> SignedRound {
		SignedRound {
			channel_id: chan(channel),
			txid: txid(round),
			inputs: inputs.to_vec(),
			prev_funding,
		}
	}

	fn round_of(
		channel: u8, round: u8, inputs: &[OutPoint], prev_funding: OutPoint,
	) -> InputOwners {
		InputOwners::default().sign(signed(channel, round, inputs, prev_funding)).unwrap()
	}

	#[test]
	fn the_record_round_trips_and_an_unknown_owner_fails_the_read() {
		let owners = InputOwners::default()
			.reserve(chan(1), &[op(1)])
			.sign(signed(2, 20, &[op(2)], op(9)))
			.unwrap()
			.promote(chan(2), txid(20))
			.open(7, txid(30), vec![op(3)])
			.mark_broadcast(&[txid(30)].into());
		let bytes = owners.encode();
		assert_eq!(InputOwners::read(&mut &bytes[..]).unwrap(), owners);

		let reservation = InputOwners::default().reserve(chan(1), &[op(1)]);
		let mut unknown = reservation.encode();
		let variant = Owner::Reservation { channel_id: chan(1), inputs: vec![op(1)] }.encode();
		let at = unknown.windows(variant.len()).position(|window| window == variant).unwrap();
		unknown[at] = 252;
		assert!(InputOwners::read(&mut &unknown[..]).is_err());
	}

	#[test]
	fn reconcile_keeps_only_what_ldk_lists() {
		let owners =
			InputOwners::default().reserve(chan(1), &[op(1), op(2)]).reserve(chan(2), &[op(3)]);
		let owners = owners.reconcile(chan(1), &[op(2)].into());
		assert_eq!(owners.owned(), [op(2), op(3)].into());
		assert!(owners
			.reconcile(chan(1), &HashSet::new())
			.reconcile(chan(2), &HashSet::new())
			.is_empty());
	}

	#[test]
	fn a_round_takes_its_inputs_from_the_reservation_and_refuses_another_owners() {
		let owners =
			InputOwners::default().reserve(chan(1), &[op(1), op(2)]).reserve(chan(2), &[op(3)]);
		let owners = owners.sign(signed(1, 10, &[op(1)], op(9))).unwrap();
		assert_eq!(
			owners.owners(),
			&[
				Owner::Reservation { channel_id: chan(1), inputs: vec![op(2)] },
				Owner::Reservation { channel_id: chan(2), inputs: vec![op(3)] },
				Owner::Round {
					channel_id: chan(1),
					txid: txid(10),
					inputs: vec![op(1)],
					prev_funding: op(9),
					promoted: false
				},
			]
		);
		// A bump of the same channel may spend the round's coin; another channel may not.
		let bumped = owners.clone().sign(signed(1, 11, &[op(1), op(2)], op(9))).unwrap();
		assert_eq!(bumped.round_txids(chan(1)), [txid(10), txid(11)].into());
		assert_eq!(
			owners.clone().sign(signed(2, 12, &[op(1)], op(8))),
			Err(SignRefusal::OwnedElsewhere { outpoint: op(1) })
		);
		let opened = owners.open(5, txid(30), vec![op(4)]);
		assert_eq!(
			opened.sign(signed(1, 13, &[op(4)], op(9))),
			Err(SignRefusal::OwnedElsewhere { outpoint: op(4) })
		);
	}

	#[test]
	fn a_replayed_signing_leaves_the_round_as_recorded() {
		let owners = round_of(1, 10, &[op(1)], op(9)).promote(chan(1), txid(10));
		assert_eq!(owners.clone().sign(signed(1, 10, &[op(1), op(2)], op(9))), Ok(owners));
	}

	/// Codex B1: a failed bump's discard reconciles the bump's reservation; the round keeps X.
	#[test]
	fn a_discard_never_takes_a_signed_rounds_coin() {
		let owners = round_of(1, 10, &[op(1)], op(9)).reserve(chan(1), &[op(1), op(2)]);
		let owners = owners.reconcile(chan(1), &HashSet::new());
		assert_eq!(owners.owned(), [op(1)].into());
	}

	#[test]
	fn rule_1_retires_a_round_whose_coin_a_deep_conflict_spends_and_keeps_a_siblings() {
		let owners = round_of(1, 10, &[op(1), op(2)], op(9))
			.sign(signed(1, 11, &[op(2), op(3)], op(9)))
			.unwrap();
		let ldk = view(
			vec![LdkChannel {
				tracked_rounds: [txid(9), txid(10), txid(11)].into(),
				..channel(1, op(9), 6)
			}],
			vec![(chan(1), op(9), vec![txid(10), txid(11)])],
		);
		let chain = Chain { spent: [op(1)].into(), ..Default::default() };
		let retired = owners.retire(&ldk, &chain);
		assert_eq!(retired.owners.owned(), [op(2), op(3)].into());
		assert!(retired.unbroadcast_opens.is_empty());
	}

	/// Codex B3: an unwatched round on an unmoved channel never had our signatures leave.
	#[test]
	fn rule_2a_retires_only_a_round_neither_ldk_nor_the_monitor_tracks() {
		let owners = round_of(1, 10, &[op(1)], op(9));
		let unmoved = channel(1, op(9), 6);
		let chain = Chain::default();
		let untracked = view(vec![unmoved.clone()], vec![(chan(1), op(9), vec![])]);
		assert!(owners.clone().retire(&untracked, &chain).owners.is_empty());

		let tracked = view(
			vec![LdkChannel { tracked_rounds: [txid(9), txid(10)].into(), ..unmoved.clone() }],
			vec![(chan(1), op(9), vec![])],
		);
		assert_eq!(owners.clone().retire(&tracked, &chain).owners, owners);
		let watched = view(vec![unmoved.clone()], vec![(chan(1), op(9), vec![txid(10)])]);
		assert_eq!(owners.clone().retire(&watched, &chain).owners, owners);
		let no_monitor = view(vec![unmoved.clone()], vec![]);
		assert_eq!(owners.clone().retire(&no_monitor, &chain).owners, owners);
		let promoted = owners.promote(chan(1), txid(10));
		assert_eq!(promoted.clone().retire(&untracked, &chain).owners, promoted);
	}

	/// Codex fix3 H1: the round LDK made the funding keeps its coin though the wallet never saw it.
	#[test]
	fn rule_2b_keeps_the_round_that_is_the_funding() {
		let owners = round_of(1, 10, &[op(1)], op(9)).promote(chan(1), txid(10));
		let ldk = view(vec![channel(1, OutPoint::new(txid(10), 0), 1)], vec![]);
		assert_eq!(owners.clone().retire(&ldk, &Chain::default()).owners, owners);
	}

	/// Codex S4: a sibling revived by a one-block reorg keeps its coin until the winner is deep.
	#[test]
	fn rule_2c_retires_a_sibling_once_the_funding_is_deep_and_leaves_a_promoted_round_to_rule_1() {
		let loser = round_of(1, 10, &[op(1)], op(9));
		let shallow = view(vec![channel(1, OutPoint::new(txid(11), 0), 5)], vec![]);
		assert_eq!(loser.clone().retire(&shallow, &Chain::default()).owners, loser);
		let deep = view(vec![channel(1, OutPoint::new(txid(11), 0), 6)], vec![]);
		assert!(loser.clone().retire(&deep, &Chain::default()).owners.is_empty());

		let ancestor = loser.promote(chan(1), txid(10));
		assert_eq!(ancestor.clone().retire(&deep, &Chain::default()).owners, ancestor);
		let seen = Chain { deep: [txid(10)].into(), ..Default::default() };
		assert!(ancestor.retire(&deep, &seen).owners.is_empty());
	}

	/// Fable B2: once the channel is gone, the monitor's own funding decides, not a close event.
	#[test]
	fn rule_2d_reads_the_monitors_funding() {
		let loser = round_of(1, 10, &[op(1)], op(9));
		let winner = OutPoint::new(txid(11), 0);
		let none = Chain::default();
		// The winner locked at depth 1, a reorg undid it and LDK force-closed: M is the winner.
		let closed_on_winner = view(vec![], vec![(chan(1), winner, vec![txid(11)])]);
		assert_eq!(loser.clone().retire(&closed_on_winner, &none).owners, loser);
		let winner_deep = Chain { deep: [txid(11)].into(), ..Default::default() };
		assert!(loser.clone().retire(&closed_on_winner, &winner_deep).owners.is_empty());

		// M is the round's own funding: rule 1 only.
		let promoted = round_of(1, 11, &[op(2)], op(9)).promote(chan(1), txid(11));
		assert_eq!(promoted.clone().retire(&closed_on_winner, &none).owners, promoted);
		assert!(promoted.retire(&closed_on_winner, &winner_deep).owners.is_empty());

		// M is the funding the round spends: kept while watched, retired once not.
		let watched = view(vec![], vec![(chan(1), op(9), vec![txid(10)])]);
		assert_eq!(loser.clone().retire(&watched, &none).owners, loser);
		let unwatched = view(vec![], vec![(chan(1), op(9), vec![])]);
		assert!(loser.clone().retire(&unwatched, &none).owners.is_empty());

		// A missing monitor keeps the round.
		assert_eq!(loser.clone().retire(&LdkView::default(), &winner_deep).owners, loser);
	}

	/// Fable B1 and PM ruling 1: an open that never left the node retires with its channel.
	#[test]
	fn rule_3_retires_an_unbroadcast_open_whose_channel_is_gone() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let listed = view(
			vec![LdkChannel { user_channel_id: 7, funding: None, ..channel(1, op(9), 0) }],
			vec![],
		);
		assert_eq!(owners.clone().retire(&listed, &Chain::default()).owners, owners);
		let gone = owners.clone().retire(&LdkView::default(), &Chain::default());
		assert!(gone.owners.is_empty());
		assert_eq!(gone.unbroadcast_opens, vec![txid(30)]);

		let sent = owners.mark_broadcast(&[txid(30)].into());
		let kept = sent.clone().retire(&LdkView::default(), &Chain::default());
		assert_eq!(kept.owners, sent);
		assert!(kept.unbroadcast_opens.is_empty());
		let confirmed = Chain { deep: [txid(30)].into(), ..Default::default() };
		assert!(sent.retire(&LdkView::default(), &confirmed).owners.is_empty());
	}

	#[test]
	fn a_discard_retires_only_an_open_no_broadcast_was_attempted_for() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let (retired, did) = owners.clone().retire_unbroadcast_open(&txid(30));
		assert!(did && retired.is_empty());
		let sent = owners.mark_broadcast(&[txid(30)].into());
		let (kept, did) = sent.clone().retire_unbroadcast_open(&txid(30));
		assert!(!did);
		assert_eq!(kept, sent);
	}

	#[test]
	fn a_broadcast_open_retires_once_a_splice_of_it_is_deep() {
		let sent = InputOwners::default()
			.open(7, txid(30), vec![op(3)])
			.mark_broadcast(&[txid(30)].into());
		let spliced = |confirmations| {
			view(
				vec![LdkChannel { user_channel_id: 7, ..channel(1, op(31), confirmations) }],
				vec![],
			)
		};
		assert_eq!(sent.clone().retire(&spliced(5), &Chain::default()).owners, sent);
		assert!(sent.retire(&spliced(6), &Chain::default()).owners.is_empty());
	}

	fn sweep_input<'a>(
		owners: Option<InputOwners>, locked: &[OutPoint], ldk: &'a LdkView,
		outbound: Option<&[OutPoint]>,
	) -> SweepInput<'a> {
		SweepInput {
			owners,
			locked: locked.iter().copied().collect(),
			wallet_outputs: (1..=20).map(op).collect(),
			ldk,
			outbound_funding_inputs: outbound.map(|inputs| inputs.iter().copied().collect()),
		}
	}

	/// Codex B4 and r3 S1: neither zero locks nor zero owners skips the sweep.
	#[test]
	fn the_sweep_never_skips() {
		let ldk = LdkView::default();
		let plan = plan_sweep(
			sweep_input(Some(InputOwners::default()), &[], &ldk, Some(&[])),
			&Chain::default(),
		);
		assert_eq!(plan, SweepPlan { owners: Some(InputOwners::default()), ..Default::default() });
		let mut session = channel(1, op(9), 0);
		session.candidates = vec![LdkCandidate { txid: Some(txid(10)), inputs: vec![op(1)] }];
		let ldk_session = view(vec![session], vec![]);
		let plan = plan_sweep(
			sweep_input(Some(InputOwners::default()), &[], &ldk_session, Some(&[])),
			&Chain::default(),
		);
		assert_eq!(plan.lock, vec![op(1)]);
		// Zero locks with owners left still re-locks the owners' coins.
		let owners = InputOwners::default()
			.open(7, txid(30), vec![op(3)])
			.mark_broadcast(&[txid(30)].into());
		let plan =
			plan_sweep(sweep_input(Some(owners.clone()), &[], &ldk, Some(&[])), &Chain::default());
		assert_eq!(plan.owners, Some(owners));
		assert_eq!(plan.lock, vec![op(3)]);
	}

	/// H2 and r3 S4: an unreadable record keeps every lock and writes nothing.
	#[test]
	fn an_unreadable_record_keeps_every_lock() {
		let ldk = LdkView::default();
		let plan =
			plan_sweep(sweep_input(None, &[op(1), op(2)], &ldk, Some(&[])), &Chain::default());
		assert_eq!(plan, SweepPlan::default());
	}

	#[test]
	fn unowned_locks_follow_the_listed_and_recorded_inputs() {
		let mut listed = channel(1, op(9), 6);
		listed.candidates = vec![LdkCandidate { txid: None, inputs: vec![op(1)] }];
		let ldk = view(vec![listed], vec![]);
		let locked = [op(1), op(2), op(3)];
		let plan = plan_sweep(
			sweep_input(Some(InputOwners::default()), &locked, &ldk, Some(&[op(2)])),
			&Chain::default(),
		);
		assert_eq!(plan.unlock, vec![op(3)]);
		let keep_all = plan_sweep(
			sweep_input(Some(InputOwners::default()), &locked, &ldk, None),
			&Chain::default(),
		);
		assert!(keep_all.unlock.is_empty());
	}

	/// Fable S1 and r3 S1: every candidate with a txid becomes a round, so rule 1 can retire it and
	/// a promotion cannot reconcile it away.
	#[test]
	fn the_sweep_adopts_every_candidate_with_a_txid_as_a_round() {
		let mut listed = channel(1, op(9), 6);
		listed.tracked_rounds = [txid(9), txid(10), txid(11)].into();
		listed.candidates = vec![
			LdkCandidate { txid: Some(txid(10)), inputs: vec![op(1), op(2)] },
			LdkCandidate { txid: Some(txid(11)), inputs: vec![op(5)] },
			LdkCandidate { txid: Some(txid(12)), inputs: vec![OutPoint::new(txid(99), 0)] },
			LdkCandidate { txid: None, inputs: vec![op(4)] },
		];
		let ldk = view(vec![listed], vec![(chan(1), op(9), vec![])]);
		let plan = plan_sweep(
			sweep_input(Some(InputOwners::default()), &[op(4)], &ldk, Some(&[])),
			&Chain::default(),
		);
		let owners = plan.owners.unwrap();
		assert_eq!(owners.round_txids(chan(1)), [txid(10), txid(11)].into());
		assert_eq!(plan.lock, vec![op(1), op(2), op(5)]);
		assert!(plan.unlock.is_empty());

		// A deep foreign spend retires the adopted round again, so the reload frees Y.
		let chain = Chain { spent: [op(1)].into(), ..Default::default() };
		let plan = plan_sweep(
			sweep_input(Some(InputOwners::default()), &[op(1), op(2)], &ldk, Some(&[])),
			&chain,
		);
		assert_eq!(plan.owners.unwrap().round_txids(chan(1)), [txid(11)].into());
		assert_eq!(plan.unlock, vec![op(1), op(2)]);
	}

	#[test]
	fn the_sweep_retires_an_unbroadcast_open_lost_with_its_channel() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let ldk = LdkView::default();
		let plan =
			plan_sweep(sweep_input(Some(owners), &[op(3)], &ldk, Some(&[])), &Chain::default());
		assert_eq!(plan.owners, Some(InputOwners::default()));
		assert_eq!(plan.unlock, vec![op(3)]);
		assert_eq!(plan.unbroadcast_opens, vec![txid(30)]);
	}
}
