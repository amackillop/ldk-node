// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Who holds each lock the on-chain wallet takes on an output it hands to LDK.
//!
//! The wallet locks the outputs a channel funding transaction or a splice contribution spends, so
//! that no other selection spends them while that transaction can still confirm, except the one
//! that pays for a force-close: bumping an anchor may take a locked output. An output an
//! owner lists stays locked, and is unlocked only once no owner lists it. An owner retires only on
//! evidence that its transaction can no longer confirm or that its outputs are spent for good;
//! when that is unclear, it stays.
//!
//! The transitions: R reserves a splice contribution's inputs for its channel, S records a signed
//! round, P its promotion, O a channel open the wallet built, and B an open's broadcast attempt.
//! A reservation's inputs leave it only when S records them in a round or a reconcile drops those
//! LDK no longer lists. A round or an open retires by these rules, where deep is
//! `ANTI_REORG_DELAY`:
//! - 1: its own transaction is deep, or a transaction spending one of its inputs is, by the
//!   wallet's chain.
//! - 2, a round of a listed channel with funding F: (a) F is its previous funding, it is not
//!   promoted, LDK does not track it, and the monitor, present, does not watch it; (b) F is the
//!   round, which keeps it; (c) F is neither, the round is not promoted, and LDK counts F deep.
//! - 2d, a round of a channel LDK no longer lists: retire it if the monitor's funding M is its
//!   previous funding and the monitor does not watch the round, or if M is neither that nor the
//!   round and the wallet holds M deep. A missing monitor keeps it.
//! - 3, an open: unattempted, once LDK lists no channel for it; attempted, once its channel's
//!   funding is another transaction LDK counts deep.
//!
//! A record that is lost, or that this version cannot decode, is rebuilt from the wallet's locks:
//! each locked output gets an owner of its own, [`Owner::Unattributed`]. That owner retires by
//! rule 1 alone. A round the start sweep adopts becomes a second owner of the output and may be
//! signed or replaced, but its end frees nothing, as the lost record may have named an earlier
//! round that can still confirm.
//!
//! The start sweep: (1) take the owners the build read, (2) reconcile reservations and adopt as a
//! round every candidate with a txid and inputs of this node, (3) retire by every rule, (4) lock
//! what an owner lists, (5) unlock what no owner, unnegotiated candidate or recorded outbound
//! funding holds, unless an unconfirmed outbound funding has no recorded inputs or its record
//! cannot be read, (6) write the owners, the marker that they were written if it is missing, and
//! then the locks.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

use bitcoin::{OutPoint, Txid};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum};

use crate::io::{
	INPUT_OWNERS_PERSISTENCE_KEY, INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
	INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE, INPUT_OWNERS_WRITTEN_PERSISTENCE_KEY,
};
use crate::types::{ChainMonitor, ChannelManager, DynStore};
use crate::wallet::tracked_splice_rounds;

/// One holder of wallet output locks.
///
/// A version that does not know a variant rebuilds the record from the locks alone, so no variant
/// may mean more than that its outputs are locked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
	/// Outputs handed, or about to be handed, to LDK for a splice of the channel, not yet signed.
	Reservation { channel_id: ChannelId, inputs: Vec<OutPoint> },
	/// A negotiated splice round of the channel that spends outputs of this wallet.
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
	/// An output found locked when the record was rebuilt. What locked it is unknown, so a signed
	/// transaction may still spend it.
	Unattributed { input: OutPoint },
}

// Fork-private numbers: the variants take 252 to 255 and every field 1_000_002 and up. The enum
// is not upgradable, so an unknown owner fails the read rather than being skipped.
impl_writeable_tlv_based_enum!(Owner,
	(252, Unattributed) => {
		(1_000_002, input, required),
	},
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
			Owner::Unattributed { input } => std::slice::from_ref(input),
		}
	}

	fn is_round(&self, txid: &Txid) -> bool {
		matches!(self, Owner::Round { txid: round, .. } if round == txid)
	}

	fn unsent_open(&self) -> Option<Txid> {
		match self {
			Owner::Open { txid, broadcast_attempted: false, .. } => Some(*txid),
			_ => None,
		}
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
	/// Another channel's splice or a channel open owns `outpoint`, or its holder is unknown and
	/// the round neither is nor replaces one on record that spends it.
	OwnedElsewhere { outpoint: OutPoint },
	/// A transaction canonical in the wallet's view, other than a round of this channel, spends
	/// `outpoint`.
	SpentElsewhere { outpoint: OutPoint, spender: Txid },
	/// The round does not spend the channel's current funding.
	NotSpendingFunding { funding: OutPoint },
	/// The round is on record for another channel or another previous funding.
	RecordedOtherwise { txid: Txid },
	/// A live or in-flight force-close or HTLC claim bump reserves `outpoint`.
	ReservedForBump { outpoint: OutPoint },
}

impl InputOwners {
	pub(crate) fn owned(&self) -> HashSet<OutPoint> {
		self.owners.iter().flat_map(|owner| owner.inputs().iter().copied()).collect()
	}

	/// Locked outputs that force-close/HTLC bump selection must exclude: open, unattributed,
	/// promoted-round, and other-funding-round locks.
	pub(crate) fn signed_or_unattributed_locked_outpoints(
		&self, closing_funding_txo: Option<OutPoint>,
	) -> HashSet<OutPoint> {
		self.owners
			.iter()
			.filter(|owner| match owner {
				Owner::Open { .. } | Owner::Unattributed { .. } => true,
				Owner::Reservation { .. } => false,
				Owner::Round { prev_funding, promoted, .. } => {
					*promoted || closing_funding_txo != Some(*prev_funding)
				},
			})
			.flat_map(|owner| owner.inputs().iter().copied())
			.collect()
	}

	/// Txids of unpromoted splice rounds spending `closing_funding_txo`.
	pub(crate) fn unpromoted_round_txids_for_funding(
		&self, closing_funding_txo: OutPoint,
	) -> HashSet<Txid> {
		self.owners
			.iter()
			.filter_map(|owner| match owner {
				Owner::Round { txid, prev_funding, promoted: false, .. }
					if *prev_funding == closing_funding_txo =>
				{
					Some(*txid)
				},
				_ => None,
			})
			.collect()
	}

	/// One [`Owner::Unattributed`] for each of `locked`.
	fn rebuilt(locked: impl IntoIterator<Item = OutPoint>) -> Self {
		let mut locked: Vec<OutPoint> = locked.into_iter().collect();
		locked.sort();
		Self { owners: locked.into_iter().map(|input| Owner::Unattributed { input }).collect() }
	}

	/// The outputs with no owner but an [`Owner::Unattributed`].
	pub(crate) fn held(&self) -> Vec<OutPoint> {
		let (unattributed, known): (Vec<&Owner>, Vec<&Owner>) =
			self.owners.iter().partition(|owner| matches!(owner, Owner::Unattributed { .. }));
		let known: HashSet<&OutPoint> = known.into_iter().flat_map(Owner::inputs).collect();
		let held = unattributed.into_iter().flat_map(Owner::inputs);
		held.filter(|input| !known.contains(input)).copied().collect()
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

	/// The channel opens on record.
	pub(crate) fn open_txids(&self) -> HashSet<Txid> {
		self.owners
			.iter()
			.filter_map(|owner| match owner {
				Owner::Open { txid, .. } => Some(*txid),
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
	/// record gains any of the inputs it lacks. Refused if another channel's splice or an open owns
	/// an input, if an input's holder is unknown and no round on record of the same previous
	/// funding spends it, or if the round is on record for another channel or previous
	/// funding.
	pub(crate) fn sign(mut self, round: SignedRound) -> Result<Self, SignRefusal> {
		if round.inputs.is_empty() {
			return Ok(self);
		}
		// Only rounds of one channel share a previous funding, and at most one of them can confirm.
		let spent_by_replaced = |input: &OutPoint| {
			self.owners.iter().any(|owner| {
				matches!(owner, Owner::Round { prev_funding, inputs, .. }
					if *prev_funding == round.prev_funding && inputs.contains(input))
			})
		};
		let foreign = |owner: &Owner| match owner {
			Owner::Reservation { channel_id, .. } | Owner::Round { channel_id, .. } => {
				*channel_id != round.channel_id
			},
			Owner::Open { .. } => true,
			Owner::Unattributed { input } => !spent_by_replaced(input),
		};
		if let Some(outpoint) = round.inputs.iter().find(|input| {
			self.owners.iter().any(|owner| foreign(owner) && owner.inputs().contains(input))
		}) {
			return Err(SignRefusal::OwnedElsewhere { outpoint: *outpoint });
		}
		let signed: HashSet<OutPoint> = round.inputs.iter().copied().collect();
		self = self.reconcile_with(round.channel_id, |input| !signed.contains(input));
		let recorded = self.owners.iter_mut().find(|owner| owner.is_round(&round.txid));
		match recorded {
			Some(Owner::Round { channel_id, prev_funding, inputs, .. }) => {
				if *channel_id != round.channel_id || *prev_funding != round.prev_funding {
					return Err(SignRefusal::RecordedOtherwise { txid: round.txid });
				}
				for input in round.inputs {
					if !inputs.contains(&input) {
						inputs.push(input);
					}
				}
			},
			_ => self.owners.push(Owner::Round {
				channel_id: round.channel_id,
				txid: round.txid,
				inputs: round.inputs,
				prev_funding: round.prev_funding,
				promoted: false,
			}),
		}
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

	/// O: records the channel open `txid`, retiring any other open of the channel that no
	/// broadcast was attempted for, since LDK funds a channel once. An open already on record is
	/// left as it is.
	pub(crate) fn open(mut self, user_channel_id: u128, txid: Txid, inputs: Vec<OutPoint>) -> Self {
		self.owners.retain(|owner| {
			!matches!(owner, Owner::Open { user_channel_id: of, txid: open, broadcast_attempted: false, .. }
				if *of == user_channel_id && *open != txid)
		});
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

	/// Retires the open `txid` if no broadcast of it was attempted. An open that may have left the
	/// node waits for the chain instead.
	pub(crate) fn retire_unbroadcast_open(mut self, txid: &Txid) -> Self {
		self.owners.retain(|owner| owner.unsent_open() != Some(*txid));
		self
	}

	/// The opens no broadcast was attempted for that `self` lists and `after` does not: their
	/// transactions must not be sent.
	pub(crate) fn unsent_opens_retired(&self, after: &InputOwners) -> Vec<Txid> {
		let kept = after.open_txids();
		self.owners
			.iter()
			.filter_map(Owner::unsent_open)
			.filter(|txid| !kept.contains(txid))
			.collect()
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

	/// Retires every owner `scope`'s rules show can no longer confirm or is spent for good. With
	/// no `ldk` view, only [`Retirement::All`]'s rule 1 applies.
	pub(crate) fn retire(
		self, scope: &Retirement, ldk: Option<&LdkView>, chain: &impl ChainDepth,
	) -> Self {
		let owners =
			self.owners.into_iter().filter(|owner| !retires(owner, scope, ldk, chain)).collect();
		InputOwners { owners }
	}

	/// Sweep step 2: makes every candidate LDK lists with a txid and with inputs of this node a
	/// round on record, and adds to a round on record the candidate's inputs it lacks. An
	/// [`Owner::Unattributed`] of such an input stays: LDK forgets a round that lost to a promotion,
	/// though a reorg can revive it, and a later round LDK lists may reuse its inputs.
	pub(crate) fn adopt_candidates(mut self, ldk: &LdkView) -> Self {
		for channel in &ldk.channels {
			let Some(funding) = channel.funding else { continue };
			for candidate in &channel.candidates {
				let Some(txid) = candidate.txid else { continue };
				if candidate.inputs.is_empty() {
					continue;
				}
				match self.owners.iter_mut().find(|owner| owner.is_round(&txid)) {
					Some(Owner::Round { inputs, .. }) => {
						for input in &candidate.inputs {
							if !inputs.contains(input) {
								inputs.push(*input);
							}
						}
					},
					_ => self.owners.push(Owner::Round {
						channel_id: channel.channel_id,
						txid,
						inputs: candidate.inputs.clone(),
						prev_funding: funding,
						promoted: false,
					}),
				}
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

/// Which retirement rules a transition applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retirement {
	/// Every rule: at start and after each persisted sync.
	All,
	/// Rule 3's absence check alone: at a channel's close.
	AbsentOpens,
	/// None: R, S, O and B.
	None,
	/// Rule 2a for the rounds of one channel: on that channel's reconcile triggers.
	Unwatched(ChannelId),
}

fn retires(
	owner: &Owner, scope: &Retirement, ldk: Option<&LdkView>, chain: &impl ChainDepth,
) -> bool {
	match (scope, ldk, owner) {
		(Retirement::None, ..) | (_, _, Owner::Reservation { .. }) => false,
		(Retirement::All, None, _) | (Retirement::All, Some(_), Owner::Unattributed { .. }) => {
			spent_for_good(owner, chain)
		},
		(Retirement::All, Some(ldk), Owner::Round { .. }) => {
			spent_for_good(owner, chain) || round_cannot_confirm(owner, ldk, chain)
		},
		(Retirement::All, Some(ldk), Owner::Open { broadcast_attempted: false, .. }) => {
			open_absent(owner, ldk) || spent_for_good(owner, chain)
		},
		(Retirement::All, Some(ldk), Owner::Open { txid, user_channel_id, .. }) => {
			spent_for_good(owner, chain)
				|| ldk
					.channels
					.iter()
					.find(|channel| channel.user_channel_id == *user_channel_id)
					.is_some_and(|channel| funding_moved_deep(channel, txid))
		},
		(Retirement::AbsentOpens, Some(ldk), Owner::Open { broadcast_attempted: false, .. }) => {
			open_absent(owner, ldk)
		},
		(Retirement::Unwatched(channel_id), Some(ldk), Owner::Round { channel_id: of, .. }) => {
			of == channel_id
				&& ldk
					.channels
					.iter()
					.find(|channel| channel.channel_id == *of)
					.is_some_and(|channel| round_unwatched(owner, channel, ldk))
		},
		(Retirement::AbsentOpens | Retirement::Unwatched(_), ..) => false,
	}
}

/// Rule 3's absence check: LDK lists no channel with the open's `user_channel_id`.
fn open_absent(open: &Owner, ldk: &LdkView) -> bool {
	matches!(open, Owner::Open { user_channel_id, .. }
		if !ldk.channels.iter().any(|channel| channel.user_channel_id == *user_channel_id))
}

/// Rule 1: the owner's own transaction is deep, or a transaction spending one of its inputs is.
fn spent_for_good(owner: &Owner, chain: &impl ChainDepth) -> bool {
	let own = match owner {
		Owner::Open { txid, .. } | Owner::Round { txid, .. } => Some(txid),
		Owner::Reservation { .. } | Owner::Unattributed { .. } => None,
	};
	own.is_some_and(|txid| chain.is_deep(txid))
		|| owner.inputs().iter().any(|input| chain.spent_deep(input))
}

/// Rule 2a for a round of the listed `channel`.
fn round_unwatched(round: &Owner, channel: &LdkChannel, ldk: &LdkView) -> bool {
	let Owner::Round { channel_id, txid, prev_funding, promoted, .. } = round else {
		return false;
	};
	// At 9eddac4ff LDK sends our `tx_signatures` once the monitor watches the round (channel.rs
	// 9041), and only a promotion or a matured close unwatches it (channelmonitor.rs 4285, 6148).
	channel.funding == Some(*prev_funding)
		&& !*promoted
		&& !channel.tracked_rounds.contains(txid)
		&& ldk.monitors.get(channel_id).is_some_and(|monitor| !monitor.watched.contains(txid))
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
				round_unwatched(round, channel, ldk)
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
	pub owners: InputOwners,
	pub locked: HashSet<OutPoint>,
	pub ldk: &'a LdkView,
	/// The recorded inputs of outbound channels' fundings, or `None` to keep every unowned lock.
	pub outbound_funding_inputs: Option<HashSet<OutPoint>>,
}

/// What the start sweep writes: the owners first, then the locks.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepPlan {
	pub owners: InputOwners,
	pub lock: Vec<OutPoint>,
	pub unlock: Vec<OutPoint>,
}

/// The start sweep's steps 2 to 5.
pub(crate) fn plan_sweep(input: SweepInput<'_>, chain: &impl ChainDepth) -> SweepPlan {
	let owners = input.owners.reconcile_all(input.ldk).adopt_candidates(input.ldk).retire(
		&Retirement::All,
		Some(input.ldk),
		chain,
	);
	let owned = owners.owned();
	let mut lock: Vec<OutPoint> = owned.difference(&input.locked).copied().collect();
	lock.sort();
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
	SweepPlan { owners, lock, unlock }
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
		let channels = read_channels(&channel_manager);
		Some(LdkView { channels, monitors: read_monitors(&chain_monitor) })
	}
}

/// What the channel manager reports of every channel it lists.
pub(crate) fn read_channels(channel_manager: &ChannelManager) -> Vec<LdkChannel> {
	channel_manager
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
		.collect()
}

/// What each channel's monitor watches, without those whose funding moved during the read.
pub(crate) fn read_monitors(chain_monitor: &ChainMonitor) -> HashMap<ChannelId, LdkMonitor> {
	chain_monitor
		.list_monitors()
		.into_iter()
		.filter_map(|channel_id| {
			let monitor = chain_monitor.get_monitor(channel_id).ok()?;
			Some((channel_id, sample_monitor(&*monitor)?))
		})
		.collect()
}

/// What [`sample_monitor`] reads from a channel monitor.
pub(crate) trait MonitorReads {
	fn funding(&self) -> OutPoint;
	fn watched(&self) -> HashSet<Txid>;
}

impl MonitorReads
	for lightning::chain::channelmonitor::ChannelMonitor<lightning::sign::InMemorySigner>
{
	fn funding(&self) -> OutPoint {
		self.get_funding_txo().into_bitcoin_outpoint()
	}

	fn watched(&self) -> HashSet<Txid> {
		self.get_outputs_to_watch().into_iter().map(|(txid, _)| txid).collect()
	}
}

/// The monitor's funding and watched outputs as one state, or `None` if its funding moved between
/// the reads, as the two take the monitor's lock separately.
pub(crate) fn sample_monitor(monitor: &impl MonitorReads) -> Option<LdkMonitor> {
	let funding = monitor.funding();
	let watched = monitor.watched();
	(monitor.funding() == funding).then_some(LdkMonitor { funding, watched })
}

/// What the node knows of the wallet outputs it holds locked without knowing why, as
/// [`Node::input_owners_report`] returns it.
///
/// [`Node::input_owners_report`]: crate::Node::input_owners_report
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputOwnersReport {
	/// Why this build had to rebuild the record of who holds each locked output, or `None` if it
	/// did not.
	pub rebuilt: Option<LostRecord>,
	/// The outputs locked for a reason that was lost, in this session or an earlier one, except
	/// those a splice on record spends. They are still the wallet's. Sends, channel opens and new
	/// splices leave them alone, as a signed transaction may spend them, but a force-close can
	/// still use one to pay its fees. Each is released once a transaction spending it has six
	/// confirmations, which may never happen.
	pub held: Vec<OutPoint>,
}

/// Why the record of who holds each locked wallet output had to be rebuilt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LostRecord {
	/// The store holds no record, but says that one was written.
	Deleted,
	/// The record is damaged or was written by a version that knows holders this one does not.
	Undecodable {
		/// Why it does not decode.
		error: DecodeError,
		/// The record's length in bytes.
		len: usize,
	},
	/// The store holds a record it could not decrypt or decode.
	Unreadable {
		/// The store's error message.
		message: String,
	},
}

impl std::fmt::Display for LostRecord {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			LostRecord::Deleted => f.write_str("the record was deleted"),
			LostRecord::Undecodable { error, len } => {
				write!(f, "the record of {} bytes does not decode: {:?}", len, error)
			},
			LostRecord::Unreadable { message } => {
				write!(f, "the store could not decode the record: {}", message)
			},
		}
	}
}

/// What the store holds under a key.
#[derive(Debug, PartialEq, Eq)]
enum StoredValue {
	Absent,
	Bytes(Vec<u8>),
	/// A value the store itself could not decrypt or decode.
	Unreadable {
		message: String,
	},
}

/// The owners as a read of the store gives them.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReadOwners {
	pub owners: InputOwners,
	/// Why `owners` is rebuilt from the locks, if it is.
	pub rebuilt: Option<LostRecord>,
	/// Whether the store holds `owners` and the marker that they were written.
	pub settled: bool,
}

/// The owners `record` holds, or one per output of `locked` if it was lost. A record missing
/// without its marker was never written: `locked` is then left unowned, as the versions that kept
/// no record left it.
fn resolve_read(
	record: StoredValue, marked: bool, locked: impl IntoIterator<Item = OutPoint>,
) -> ReadOwners {
	let lost = match record {
		StoredValue::Absent if !marked => {
			return ReadOwners { owners: InputOwners::default(), rebuilt: None, settled: false };
		},
		StoredValue::Absent => LostRecord::Deleted,
		StoredValue::Bytes(bytes) => match InputOwners::read(&mut &bytes[..]) {
			Ok(owners) => return ReadOwners { owners, rebuilt: None, settled: marked },
			Err(error) => LostRecord::Undecodable { error, len: bytes.len() },
		},
		StoredValue::Unreadable { message } => LostRecord::Unreadable { message },
	};
	ReadOwners { owners: InputOwners::rebuilt(locked), rebuilt: Some(lost), settled: false }
}

/// The durable copy of [`InputOwners`], one key rewritten whole on every change, and beside it a
/// marker that the key was written, which tells a deleted record from one that never was.
pub(crate) struct InputOwnersStore {
	kv_store: Arc<DynStore>,
}

impl InputOwnersStore {
	pub(crate) fn new(kv_store: Arc<DynStore>) -> Self {
		Self { kv_store }
	}

	/// The owners on record, rebuilt from the outputs of `locked` if the record was lost.
	pub(crate) async fn read(
		&self, locked: impl IntoIterator<Item = OutPoint>,
	) -> Result<ReadOwners, lightning::io::Error> {
		let record = self.read_value(INPUT_OWNERS_PERSISTENCE_KEY).await?;
		let marker = self.read_value(INPUT_OWNERS_WRITTEN_PERSISTENCE_KEY).await?;
		Ok(resolve_read(record, marker != StoredValue::Absent, locked))
	}

	async fn read_value(&self, key: &str) -> Result<StoredValue, lightning::io::Error> {
		match lightning::util::persist::KVStore::read(
			&*self.kv_store,
			INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE,
			key,
		)
		.await
		{
			Ok(bytes) => Ok(StoredValue::Bytes(bytes)),
			Err(e) => match e.kind() {
				lightning::io::ErrorKind::NotFound => Ok(StoredValue::Absent),
				lightning::io::ErrorKind::InvalidData => {
					Ok(StoredValue::Unreadable { message: e.to_string() })
				},
				kind => Err(lightning::io::Error::new(kind, format!("reading {}: {}", key, e))),
			},
		}
	}

	pub(crate) async fn write(&self, owners: &InputOwners) -> Result<(), lightning::io::Error> {
		self.write_value(INPUT_OWNERS_PERSISTENCE_KEY, owners.encode()).await
	}

	/// Marks the record as written. Only after a write of it, or a store that never held a record
	/// would look like one that lost it.
	pub(crate) async fn write_marker(&self) -> Result<(), lightning::io::Error> {
		self.write_value(INPUT_OWNERS_WRITTEN_PERSISTENCE_KEY, vec![1]).await
	}

	async fn write_value(&self, key: &str, value: Vec<u8>) -> Result<(), lightning::io::Error> {
		lightning::util::persist::KVStore::write(
			&*self.kv_store,
			INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE,
			INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE,
			key,
			value,
		)
		.await
	}
}

#[cfg(test)]
pub(crate) mod tests {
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

	fn all(owners: &InputOwners, ldk: &LdkView, chain: &Chain) -> InputOwners {
		owners.clone().retire(&Retirement::All, Some(ldk), chain)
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
		let owners = with_unattributed(owners, &[op(4)]);
		let bytes = owners.encode();
		assert_eq!(InputOwners::read(&mut &bytes[..]).unwrap(), owners);

		// At 9eddac4ff an upgradable reader skips an unknown odd variant (ser_macros.rs 1477), and
		// a skipped owner's coins would look unowned.
		for tag in [250, 251] {
			assert_eq!(
				InputOwners::read(&mut &with_owner_tag(tag)[..]),
				Err(DecodeError::UnknownRequiredFeature)
			);
		}
	}

	/// A record holding one reservation whose variant tag is `tag`.
	pub(crate) fn with_owner_tag(tag: u8) -> Vec<u8> {
		let mut bytes = InputOwners::default().reserve(chan(1), &[op(1)]).encode();
		let variant = Owner::Reservation { channel_id: chan(1), inputs: vec![op(1)] }.encode();
		let at = bytes.windows(variant.len()).position(|window| window == variant).unwrap();
		bytes[at] = tag;
		bytes
	}

	/// `owners` and an [`Owner::Unattributed`] for each of `inputs`.
	fn with_unattributed(owners: InputOwners, inputs: &[OutPoint]) -> InputOwners {
		let rebuilt = InputOwners::rebuilt(inputs.iter().copied());
		InputOwners { owners: [owners.owners(), rebuilt.owners()].concat() }
	}

	/// Damage, truncation and an owner from a later version cost what the owners were, not the
	/// locks, whether or not the marker is there.
	#[test]
	fn an_undecodable_record_leaves_every_locked_output_unattributed() {
		let good = round_of(1, 10, &[op(1)], op(9)).encode();
		let undecodable = [
			(Vec::new(), DecodeError::ShortRead),
			(good[..good.len() - 1].to_vec(), DecodeError::ShortRead),
			(with_owner_tag(251), DecodeError::UnknownRequiredFeature),
		];
		for (bytes, error) in undecodable {
			for marked in [false, true] {
				let len = bytes.len();
				let read = resolve_read(StoredValue::Bytes(bytes.clone()), marked, [op(2), op(1)]);
				assert_eq!(
					read,
					ReadOwners {
						owners: InputOwners {
							owners: vec![
								Owner::Unattributed { input: op(1) },
								Owner::Unattributed { input: op(2) },
							]
						},
						rebuilt: Some(LostRecord::Undecodable { error: error.clone(), len }),
						settled: false,
					}
				);
			}
		}
	}

	#[test]
	fn a_missing_record_is_lost_only_beside_its_marker() {
		let deleted = resolve_read(StoredValue::Absent, true, [op(1)]);
		assert_eq!(deleted.owners.held(), vec![op(1)]);
		assert_eq!(deleted.rebuilt, Some(LostRecord::Deleted));

		let never_written = resolve_read(StoredValue::Absent, false, [op(1)]);
		assert_eq!(
			never_written,
			ReadOwners { owners: InputOwners::default(), rebuilt: None, settled: false }
		);
	}

	#[test]
	fn a_record_decides_the_owners_whether_or_not_it_is_marked() {
		let owners = round_of(1, 10, &[op(1)], op(9));
		for marked in [false, true] {
			let read = resolve_read(StoredValue::Bytes(owners.encode()), marked, [op(1), op(2)]);
			assert_eq!(read, ReadOwners { owners: owners.clone(), rebuilt: None, settled: marked });
		}
	}

	/// A coin of a round LDK lists, awaiting signatures, broadcast or bumped, belongs to that round
	/// again beside its unknown holder. One LDK names in no transaction has only the latter.
	#[test]
	fn the_sweep_adds_a_candidates_round_to_its_unattributed_coins() {
		let mut listed = channel(1, op(9), 6);
		listed.tracked_rounds = [txid(9), txid(10), txid(11)].into();
		listed.candidates = vec![
			LdkCandidate { txid: Some(txid(10)), inputs: vec![op(1)] },
			LdkCandidate { txid: Some(txid(11)), inputs: vec![op(1), op(2)] },
			LdkCandidate { txid: None, inputs: vec![op(3)] },
		];
		let ldk = view(vec![listed], vec![(chan(1), op(9), vec![])]);
		let locked = [op(1), op(2), op(3), op(4)];
		let sweep =
			|owners| plan_sweep(sweep_input(owners, &locked, &ldk, Some(&[])), &Chain::default());
		let plan = sweep(InputOwners::rebuilt(locked));
		let owners = plan.owners;
		assert_eq!(owners.held(), vec![op(3), op(4)]);
		let bumped =
			round_of(1, 10, &[op(1)], op(9)).sign(signed(1, 11, &[op(1), op(2)], op(9))).unwrap();
		assert_eq!(owners.owners()[..4], *InputOwners::rebuilt(locked).owners());
		assert_eq!(owners.owners()[4..], *bumped.owners());
		assert!(plan.lock.is_empty() && plan.unlock.is_empty());

		let again = sweep(owners.clone());
		assert_eq!(again.owners, owners);
		assert!(again.lock.is_empty() && again.unlock.is_empty());
	}

	/// Whatever LDK no longer shows, only a deep spend frees a coin whose holder is unknown, and
	/// only that coin.
	#[test]
	fn an_unattributed_output_is_held_until_its_own_spend_is_deep() {
		let owners = InputOwners::rebuilt([op(1), op(2)]);
		let at_rest = view(vec![channel(1, op(9), 6)], vec![(chan(1), op(9), vec![])]);
		let unknown = Chain { deep: [txid(9), txid(10)].into(), ..Default::default() };
		for ldk in [Some(&at_rest), Some(&LdkView::default()), None] {
			for scope in [
				Retirement::All,
				Retirement::AbsentOpens,
				Retirement::None,
				Retirement::Unwatched(chan(1)),
			] {
				assert_eq!(owners.clone().retire(&scope, ldk, &unknown), owners);
			}
			let spent = Chain { spent: [op(1)].into(), ..Default::default() };
			let left = owners.clone().retire(&Retirement::All, ldk, &spent);
			assert_eq!(left.held(), vec![op(2)]);
		}
		let input = sweep_input(owners.clone(), &[op(1), op(2)], &at_rest, Some(&[]));
		let plan = plan_sweep(input, &unknown);
		assert_eq!(plan, SweepPlan { owners, ..Default::default() });
	}

	/// A coin whose holder is unknown may go into the round on record that spends it and into that
	/// round's replacements, and into nothing else.
	#[test]
	fn only_a_round_on_record_or_its_replacement_may_spend_an_unattributed_output() {
		let owners = with_unattributed(round_of(1, 10, &[op(1)], op(9)), &[op(1), op(2)]);
		for round in [10, 11] {
			let after = owners.clone().sign(signed(1, round, &[op(1), op(3)], op(9))).unwrap();
			assert!(after.owners().contains(&Owner::Unattributed { input: op(1) }));
			assert!(after.round_txids(chan(1)).contains(&txid(round)));
		}
		let refused = |round, outpoint| {
			let refusal = SignRefusal::OwnedElsewhere { outpoint };
			assert_eq!(owners.clone().sign(round), Err(refusal));
		};
		// A coin the round on record does not spend.
		refused(signed(1, 11, &[op(1), op(2)], op(9)), op(2));
		// A splice of a later funding, and one of another channel.
		refused(signed(1, 11, &[op(1)], op(8)), op(1));
		refused(signed(2, 20, &[op(1)], op(9)), op(1));
		let alone = with_unattributed(InputOwners::default(), &[op(1)]);
		assert_eq!(
			alone.sign(signed(1, 10, &[op(1)], op(9))),
			Err(SignRefusal::OwnedElsewhere { outpoint: op(1) })
		);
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
	fn a_replayed_signing_rechecks_every_input_and_fills_the_round() {
		let owners = round_of(1, 10, &[op(1)], op(9)).promote(chan(1), txid(10));
		let filled = owners.clone().sign(signed(1, 10, &[op(1), op(2)], op(9))).unwrap();
		assert_eq!(
			filled.owners(),
			&[Owner::Round {
				channel_id: chan(1),
				txid: txid(10),
				inputs: vec![op(1), op(2)],
				prev_funding: op(9),
				promoted: true
			}]
		);
		assert_eq!(
			owners.clone().sign(signed(1, 10, &[op(1)], op(8))),
			Err(SignRefusal::RecordedOtherwise { txid: txid(10) })
		);
		let reopened = owners.open(5, txid(30), vec![op(2)]);
		assert_eq!(
			reopened.sign(signed(1, 10, &[op(1), op(2)], op(9))),
			Err(SignRefusal::OwnedElsewhere { outpoint: op(2) })
		);
	}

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
		assert_eq!(all(&owners, &ldk, &chain).owned(), [op(2), op(3)].into());
	}

	#[test]
	fn rule_2a_retires_only_a_round_neither_ldk_nor_the_monitor_tracks() {
		let owners = round_of(1, 10, &[op(1)], op(9));
		let unmoved = channel(1, op(9), 6);
		let chain = Chain::default();
		let untracked = view(vec![unmoved.clone()], vec![(chan(1), op(9), vec![])]);
		assert!(all(&owners, &untracked, &chain).is_empty());

		let tracked = view(
			vec![LdkChannel { tracked_rounds: [txid(9), txid(10)].into(), ..unmoved.clone() }],
			vec![(chan(1), op(9), vec![])],
		);
		assert_eq!(all(&owners, &tracked, &chain), owners);
		let watched = view(vec![unmoved.clone()], vec![(chan(1), op(9), vec![txid(10)])]);
		assert_eq!(all(&owners, &watched, &chain), owners);
		let no_monitor = view(vec![unmoved.clone()], vec![]);
		assert_eq!(all(&owners, &no_monitor, &chain), owners);
		let promoted = owners.promote(chan(1), txid(10));
		assert_eq!(all(&promoted, &untracked, &chain), promoted);
	}

	/// The round LDK made the funding keeps its coin though the wallet never saw it.
	#[test]
	fn rule_2b_keeps_the_round_that_is_the_funding() {
		let owners = round_of(1, 10, &[op(1)], op(9)).promote(chan(1), txid(10));
		let ldk = view(vec![channel(1, OutPoint::new(txid(10), 0), 1)], vec![]);
		assert_eq!(all(&owners, &ldk, &Chain::default()), owners);
	}

	/// A sibling revived by a one-block reorg keeps its coin until the winner is deep.
	#[test]
	fn rule_2c_retires_a_sibling_once_the_funding_is_deep_and_leaves_a_promoted_round_to_rule_1() {
		let loser = round_of(1, 10, &[op(1)], op(9));
		let shallow = view(vec![channel(1, OutPoint::new(txid(11), 0), 5)], vec![]);
		assert_eq!(all(&loser, &shallow, &Chain::default()), loser);
		let deep = view(vec![channel(1, OutPoint::new(txid(11), 0), 6)], vec![]);
		assert!(all(&loser, &deep, &Chain::default()).is_empty());

		let ancestor = loser.promote(chan(1), txid(10));
		assert_eq!(all(&ancestor, &deep, &Chain::default()), ancestor);
		let seen = Chain { deep: [txid(10)].into(), ..Default::default() };
		assert!(all(&ancestor, &deep, &seen).is_empty());
	}

	/// Once the channel is gone, the monitor's own funding decides, not a close event.
	#[test]
	fn rule_2d_reads_the_monitors_funding() {
		let loser = round_of(1, 10, &[op(1)], op(9));
		let winner = OutPoint::new(txid(11), 0);
		let none = Chain::default();
		let closed_on_winner = view(vec![], vec![(chan(1), winner, vec![txid(11)])]);
		assert_eq!(all(&loser, &closed_on_winner, &none), loser);
		let winner_deep = Chain { deep: [txid(11)].into(), ..Default::default() };
		assert!(all(&loser, &closed_on_winner, &winner_deep).is_empty());

		let promoted = round_of(1, 11, &[op(2)], op(9)).promote(chan(1), txid(11));
		assert_eq!(all(&promoted, &closed_on_winner, &none), promoted);
		assert!(all(&promoted, &closed_on_winner, &winner_deep).is_empty());

		let watched = view(vec![], vec![(chan(1), op(9), vec![txid(10)])]);
		assert_eq!(all(&loser, &watched, &none), loser);
		let unwatched = view(vec![], vec![(chan(1), op(9), vec![])]);
		assert!(all(&loser, &unwatched, &none).is_empty());

		assert_eq!(all(&loser, &LdkView::default(), &winner_deep), loser);
	}

	/// An open that never left the node retires with its channel.
	#[test]
	fn rule_3_retires_an_unbroadcast_open_whose_channel_is_gone() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let listed = view(
			vec![LdkChannel { user_channel_id: 7, funding: None, ..channel(1, op(9), 0) }],
			vec![],
		);
		assert_eq!(all(&owners, &listed, &Chain::default()), owners);
		let gone = all(&owners, &LdkView::default(), &Chain::default());
		assert!(gone.is_empty());
		assert_eq!(owners.unsent_opens_retired(&gone), vec![txid(30)]);

		let sent = owners.mark_broadcast(&[txid(30)].into());
		let kept = all(&sent, &LdkView::default(), &Chain::default());
		assert_eq!(kept, sent);
		let confirmed = Chain { deep: [txid(30)].into(), ..Default::default() };
		let retired = all(&sent, &LdkView::default(), &confirmed);
		assert!(retired.is_empty());
		assert!(sent.unsent_opens_retired(&retired).is_empty());
	}

	#[test]
	fn a_discard_retires_only_an_open_no_broadcast_was_attempted_for() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let retired = owners.clone().retire_unbroadcast_open(&txid(30));
		assert!(retired.is_empty());
		assert_eq!(owners.unsent_opens_retired(&retired), vec![txid(30)]);
		let sent = owners.mark_broadcast(&[txid(30)].into());
		assert_eq!(sent.clone().retire_unbroadcast_open(&txid(30)), sent);
	}

	#[test]
	fn an_open_retires_an_unsent_open_of_its_channel() {
		let first = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let rebuilt = first.clone().open(7, txid(31), vec![op(3), op(4)]);
		assert_eq!(rebuilt.open_txids(), [txid(31)].into());
		assert_eq!(rebuilt.owned(), [op(3), op(4)].into());
		assert_eq!(first.unsent_opens_retired(&rebuilt), vec![txid(30)]);
		assert_eq!(first.clone().open(7, txid(30), vec![op(3)]), first);
		let sent = first.mark_broadcast(&[txid(30)].into());
		assert_eq!(
			sent.clone().open(7, txid(31), vec![op(4)]).open_txids(),
			[txid(30), txid(31)].into()
		);
		let other = InputOwners::default().open(8, txid(32), vec![op(5)]);
		assert_eq!(other.open(7, txid(31), vec![op(4)]).open_txids(), [txid(31), txid(32)].into());
	}

	#[test]
	fn each_retirement_scope_applies_only_its_rules() {
		let reserved = InputOwners::default().reserve(chan(3), &[op(5)]);
		let rounds = round_of(1, 10, &[op(1)], op(9))
			.sign(signed(2, 20, &[op(2)], op(8)))
			.unwrap()
			.open(7, txid(30), vec![op(3)]);
		let owners = InputOwners { owners: [reserved.owners(), rounds.owners()].concat() };
		let ldk = view(
			vec![channel(1, op(9), 6), channel(2, op(8), 6)],
			vec![(chan(1), op(9), vec![]), (chan(2), op(8), vec![])],
		);
		let chain = Chain {
			deep: [txid(10), txid(20), txid(30)].into(),
			spent: [op(1), op(2), op(3), op(5)].into(),
		};
		assert_eq!(owners.clone().retire(&Retirement::None, Some(&ldk), &chain), owners);
		let unwatched = owners.clone().retire(&Retirement::Unwatched(chan(1)), Some(&ldk), &chain);
		assert_eq!(unwatched.round_txids(chan(1)), HashSet::new());
		assert_eq!(unwatched.owned(), [op(2), op(3), op(5)].into());
		let absent = owners.clone().retire(&Retirement::AbsentOpens, Some(&ldk), &chain);
		assert_eq!(absent.owned(), [op(1), op(2), op(5)].into());
		assert_eq!(owners.clone().retire(&Retirement::All, None, &chain), reserved);
		assert_eq!(owners.clone().retire(&Retirement::Unwatched(chan(1)), None, &chain), owners);
		assert_eq!(owners.retire(&Retirement::All, Some(&ldk), &chain), reserved);
	}

	struct TornMonitor {
		fundings: std::cell::RefCell<Vec<OutPoint>>,
		watched: HashSet<Txid>,
	}

	impl MonitorReads for TornMonitor {
		fn funding(&self) -> OutPoint {
			let mut fundings = self.fundings.borrow_mut();
			if fundings.len() > 1 {
				fundings.remove(0)
			} else {
				fundings[0]
			}
		}
		fn watched(&self) -> HashSet<Txid> {
			self.watched.clone()
		}
	}

	/// A promotion between the reads would pair the old funding with the watch set it left, which
	/// no longer lists the losing round.
	#[test]
	fn a_monitor_sample_whose_funding_moved_is_missing_evidence() {
		let watched: HashSet<Txid> = [txid(11)].into();
		let torn = TornMonitor {
			fundings: vec![op(9), OutPoint::new(txid(11), 0)].into(),
			watched: watched.clone(),
		};
		assert_eq!(sample_monitor(&torn), None);
		let still = TornMonitor { fundings: vec![op(9)].into(), watched: watched.clone() };
		assert_eq!(sample_monitor(&still), Some(LdkMonitor { funding: op(9), watched }));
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
		assert_eq!(all(&sent, &spliced(5), &Chain::default()), sent);
		assert!(all(&sent, &spliced(6), &Chain::default()).is_empty());
	}

	fn sweep_input<'a>(
		owners: InputOwners, locked: &[OutPoint], ldk: &'a LdkView, outbound: Option<&[OutPoint]>,
	) -> SweepInput<'a> {
		SweepInput {
			owners,
			locked: locked.iter().copied().collect(),
			ldk,
			outbound_funding_inputs: outbound.map(|inputs| inputs.iter().copied().collect()),
		}
	}

	/// Neither zero locks nor zero owners skips the sweep.
	#[test]
	fn the_sweep_never_skips() {
		let ldk = LdkView::default();
		let plan = plan_sweep(
			sweep_input(InputOwners::default(), &[], &ldk, Some(&[])),
			&Chain::default(),
		);
		assert_eq!(plan, SweepPlan::default());
		let mut session = channel(1, op(9), 0);
		session.candidates = vec![LdkCandidate { txid: Some(txid(10)), inputs: vec![op(1)] }];
		let ldk_session = view(vec![session], vec![]);
		let plan = plan_sweep(
			sweep_input(InputOwners::default(), &[], &ldk_session, Some(&[])),
			&Chain::default(),
		);
		assert_eq!(plan.lock, vec![op(1)]);
		let owners = InputOwners::default()
			.open(7, txid(30), vec![op(3)])
			.mark_broadcast(&[txid(30)].into());
		let plan = plan_sweep(sweep_input(owners.clone(), &[], &ldk, Some(&[])), &Chain::default());
		assert_eq!(plan.owners, owners);
		assert_eq!(plan.lock, vec![op(3)]);
	}

	#[test]
	fn unowned_locks_follow_the_listed_and_recorded_inputs() {
		let mut listed = channel(1, op(9), 6);
		listed.candidates = vec![LdkCandidate { txid: None, inputs: vec![op(1)] }];
		let ldk = view(vec![listed], vec![]);
		let locked = [op(1), op(2), op(3)];
		let plan = plan_sweep(
			sweep_input(InputOwners::default(), &locked, &ldk, Some(&[op(2)])),
			&Chain::default(),
		);
		assert_eq!(plan.unlock, vec![op(3)]);
		let keep_all =
			plan_sweep(sweep_input(InputOwners::default(), &locked, &ldk, None), &Chain::default());
		assert!(keep_all.unlock.is_empty());
	}

	/// Every candidate with a txid becomes a round with all its inputs, whatever the wallet's
	/// current view of their parents, so rule 1 can retire it and a promotion cannot reconcile it
	/// away.
	#[test]
	fn the_sweep_adopts_every_candidate_with_a_txid_as_a_round() {
		let mut listed = channel(1, op(9), 6);
		listed.tracked_rounds = [txid(9), txid(10), txid(11), txid(12)].into();
		listed.candidates = vec![
			LdkCandidate { txid: Some(txid(10)), inputs: vec![op(1), op(2)] },
			LdkCandidate { txid: Some(txid(11)), inputs: vec![op(5)] },
			LdkCandidate { txid: Some(txid(12)), inputs: vec![OutPoint::new(txid(99), 0)] },
			LdkCandidate { txid: None, inputs: vec![op(4)] },
		];
		let ldk = view(vec![listed], vec![(chan(1), op(9), vec![])]);
		let plan = plan_sweep(
			sweep_input(InputOwners::default(), &[op(4)], &ldk, Some(&[])),
			&Chain::default(),
		);
		let owners = plan.owners;
		assert_eq!(owners.round_txids(chan(1)), [txid(10), txid(11), txid(12)].into());
		assert_eq!(plan.lock, vec![op(1), op(2), op(5), op(99)]);
		assert!(plan.unlock.is_empty());

		let partial = round_of(1, 10, &[op(1)], op(9));
		let plan = plan_sweep(sweep_input(partial, &[op(1)], &ldk, Some(&[])), &Chain::default());
		assert!(plan.lock.contains(&op(2)));

		let chain = Chain { spent: [op(1)].into(), ..Default::default() };
		let plan = plan_sweep(
			sweep_input(InputOwners::default(), &[op(1), op(2)], &ldk, Some(&[])),
			&chain,
		);
		assert_eq!(plan.owners.round_txids(chan(1)), [txid(11), txid(12)].into());
		assert_eq!(plan.unlock, vec![op(1), op(2)]);
	}

	#[test]
	fn the_sweep_retires_an_unbroadcast_open_lost_with_its_channel() {
		let owners = InputOwners::default().open(7, txid(30), vec![op(3)]);
		let ldk = LdkView::default();
		let plan =
			plan_sweep(sweep_input(owners.clone(), &[op(3)], &ldk, Some(&[])), &Chain::default());
		assert_eq!(plan.owners, InputOwners::default());
		assert_eq!(plan.unlock, vec![op(3)]);
		assert_eq!(owners.unsent_opens_retired(&InputOwners::default()), vec![txid(30)]);
	}
}
