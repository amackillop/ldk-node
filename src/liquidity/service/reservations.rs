// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use bitcoin::OutPoint;
use lightning::ln::types::ChannelId;

use crate::fee_estimator::MAX_FEERATE_SATS_PER_KW;
use crate::liquidity::service::lsps2::{jit_liquidity_sats, JitLiquidityPlan};
use crate::wallet::FundingCoinsSummary;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpiredWaitForStage {
	SpliceFunding { user_splice_id: u128 },
	OpenFunding { opening_channel_id: Option<ChannelId> },
	PaidInFlight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpiredWaitForReservation {
	pub(crate) user_channel_id: u128,
	pub(crate) counterparty_node_id: PublicKey,
	pub(crate) stage: ExpiredWaitForStage,
}

pub(crate) const DEFAULT_BUY_RESERVATION_TTL: Duration = Duration::from_secs(600);
pub(crate) const MAX_WAIT_FOR_PIN_HOLD: Duration = Duration::from_secs(120);
pub(crate) const DEFAULT_MAX_ACTIVE_RESERVATIONS_PER_ESTABLISHED_PEER: usize = 3;
pub(crate) const MAX_ACTIVE_RESERVATIONS_PER_UNESTABLISHED_PEER: usize = 1;
pub(crate) const QUOTE_FEE_SPIKE_NUM: u64 = 3;
pub(crate) const QUOTE_FEE_SPIKE_DEN: u64 = 2;

// P2WPKH input virtual-byte model; wallet asserts Wpkh descriptors in select_confirmed_utxos.
const OPEN_BASE_VBYTES: u64 = 86;
const SPLICE_BASE_VBYTES: u64 = 190;
const P2WPKH_INPUT_VBYTES: u64 = 68;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmedCoin {
	pub(crate) outpoint: OutPoint,
	pub(crate) value_sats: u64,
	/// `true` iff the previous tx fits LDK's `tx_add_input`.
	pub(crate) spliceable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FundingCoinsSnapshot {
	pub(crate) summary: FundingCoinsSummary,
	/// Confirmed, mature, unlocked, non-bump-reserved, non-unreported-round, non-pending-split
	/// coins sorted descending by `(value_sats, outpoint)`.
	pub(crate) confirmed_unlocked_desc: Vec<ConfirmedCoin>,
}

impl FundingCoinsSnapshot {
	pub(crate) fn new(
		summary: FundingCoinsSummary, mut confirmed_unlocked: Vec<ConfirmedCoin>,
	) -> Self {
		sort_coins_desc(&mut confirmed_unlocked);
		Self { summary, confirmed_unlocked_desc: confirmed_unlocked }
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuyFundingKind {
	Open { additional_anchor_reserve_sats: u64 },
	Splice,
}

impl BuyFundingKind {
	pub(crate) fn from_plan(
		plan: JitLiquidityPlan, open_additional_anchor_reserve_sats: u64,
	) -> Option<Self> {
		match plan {
			JitLiquidityPlan::FailBack(_) => None,
			JitLiquidityPlan::Splice(_) | JitLiquidityPlan::WaitFor(_) => Some(Self::Splice),
			JitLiquidityPlan::Open | JitLiquidityPlan::OpenBeside(_) => Some(Self::Open {
				additional_anchor_reserve_sats: open_additional_anchor_reserve_sats,
			}),
		}
	}

	pub(crate) fn additional_anchor_reserve_sats(self) -> u64 {
		match self {
			Self::Open { additional_anchor_reserve_sats } => additional_anchor_reserve_sats,
			Self::Splice => 0,
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReservationStage {
	Unpaid {
		expires_at: Instant,
	},
	PaidInFlight,
	/// BDK `lock_outpoint` acquired; awaiting `ChannelPending` or `SpliceNegotiated`.
	Funding {
		inputs: Vec<OutPoint>,
		inputs_sats: u64,
		user_splice_id: Option<u128>,
	},
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuyReservation {
	pub(crate) seq: u64,
	pub(crate) user_channel_id: u128,
	pub(crate) counterparty_node_id: PublicKey,
	pub(crate) kind: BuyFundingKind,
	pub(crate) jit_sats: u64,
	pub(crate) buffered_fee_rate_sat_per_kwu: u64,
	pub(crate) is_unestablished: bool,
	pub(crate) max_coin_value_sats: Option<u64>,
	pub(crate) stage: ReservationStage,
	pub(crate) wait_for_deadline: Option<Instant>,
	pub(crate) splice_signed_at: Option<Instant>,
	pub(crate) promotion_epoch: u64,
	/// Confirmed coins pinned to this buy; empty while in `Funding`.
	pub(crate) allocated_coins: Vec<ConfirmedCoin>,
	pub(crate) opening_channel_id: Option<ChannelId>,
}

impl BuyReservation {
	pub(crate) fn is_unpaid(&self) -> bool {
		matches!(self.stage, ReservationStage::Unpaid { .. })
	}

	pub(crate) fn is_paid_or_funding(&self) -> bool {
		matches!(self.stage, ReservationStage::PaidInFlight | ReservationStage::Funding { .. })
	}

	pub(crate) fn is_funding(&self) -> bool {
		matches!(self.stage, ReservationStage::Funding { .. })
	}

	pub(crate) fn outflow_sats(&self) -> u64 {
		let fee =
			tx_fee_sats(self.kind, self.allocated_coins.len(), self.buffered_fee_rate_sat_per_kwu);
		self.jit_sats.saturating_add(fee)
	}

	fn reserved_outpoint_count(&self) -> usize {
		match &self.stage {
			ReservationStage::Unpaid { .. } | ReservationStage::PaidInFlight => {
				self.allocated_coins.len()
			},
			ReservationStage::Funding { inputs, .. } => inputs.len(),
		}
	}

	fn reserved_value_sats(&self) -> u64 {
		match &self.stage {
			ReservationStage::Unpaid { .. } | ReservationStage::PaidInFlight => {
				self.allocated_coins.iter().map(|c| c.value_sats).fold(0u64, u64::saturating_add)
			},
			ReservationStage::Funding { inputs_sats, .. } => *inputs_sats,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdmissionPolicy {
	pub(crate) require_token: bool,
	pub(crate) established_channels_exist: bool,
	pub(crate) max_active_reservations_per_established_peer: usize,
	pub(crate) channel_over_provisioning_ppm: u32,
	pub(crate) reservation_ttl: Duration,
}

impl Default for AdmissionPolicy {
	fn default() -> Self {
		Self {
			require_token: false,
			established_channels_exist: false,
			max_active_reservations_per_established_peer:
				DEFAULT_MAX_ACTIVE_RESERVATIONS_PER_ESTABLISHED_PEER,
			channel_over_provisioning_ppm: 0,
			reservation_ttl: DEFAULT_BUY_RESERVATION_TTL,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReconcileContext<'a> {
	pub(crate) snapshot: &'a FundingCoinsSnapshot,
	pub(crate) now: Instant,
	pub(crate) live_paid_ids: &'a HashSet<u128>,
	pub(crate) snapshot_epoch: u64,
	pub(crate) bdk_locked_outpoints: &'a HashSet<OutPoint>,
	pub(crate) bdk_spent_outpoints: &'a HashSet<OutPoint>,
	pub(crate) policy: AdmissionPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReconcileOutcome {
	pub(crate) remaining_pool: Vec<ConfirmedCoin>,
	pub(crate) paid_shortfall: bool,
	pub(crate) to_fail_back: Vec<(PublicKey, u128)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReconciledView {
	pub(crate) remaining_pool: Vec<ConfirmedCoin>,
	pub(crate) paid_shortfall: bool,
	pub(crate) active_reservations: BuyReservations,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BuyAdmissionRequest {
	pub(crate) user_channel_id: u128,
	pub(crate) counterparty_node_id: PublicKey,
	pub(crate) kind: BuyFundingKind,
	pub(crate) payment_size_msat: u64,
	pub(crate) base_fee_rate_sat_per_kwu: u64,
	pub(crate) is_unestablished: bool,
	pub(crate) cur_anchor_reserve_sats: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FundingTransition {
	pub(crate) user_channel_id: u128,
	pub(crate) counterparty_node_id: PublicKey,
	pub(crate) kind: BuyFundingKind,
	pub(crate) jit_sats: u64,
	pub(crate) buffered_fee_rate_sat_per_kwu: u64,
	pub(crate) is_unestablished: bool,
	pub(crate) inputs: Vec<OutPoint>,
	pub(crate) inputs_sats: u64,
	pub(crate) user_splice_id: Option<u128>,
	pub(crate) opening_channel_id: Option<ChannelId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QuoteRequest {
	pub(crate) counterparty_node_id: PublicKey,
	pub(crate) kind: BuyFundingKind,
	pub(crate) min_payment_size_msat: u64,
	pub(crate) max_payment_size_msat: u64,
	pub(crate) base_fee_rate_sat_per_kwu: u64,
	pub(crate) is_unestablished: bool,
	pub(crate) cur_anchor_reserve_sats: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuyAdmissionRejection {
	PaidShortfall,
	PeerPaidCapReached,
	UnestablishedBudgetExhausted,
	EstablishedUnpaidPoolCapReached,
	InsufficientConfirmedCoins,
	InsufficientSpendableReserve,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdmitBuyOutcome {
	pub(crate) result: Result<Vec<ConfirmedCoin>, BuyAdmissionRejection>,
	pub(crate) to_fail_back: Vec<(PublicKey, u128)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PromoteResult {
	Pinned(Vec<ConfirmedCoin>),
	AlreadyFunding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PromotePaidOutcome {
	/// `Err(InsufficientConfirmedCoins)` retains an unpinned `PaidInFlight` entry to gate new buys;
	/// all other `Err` variants drop the entry so the caller fails the HTLC back.
	pub(crate) result: Result<PromoteResult, BuyAdmissionRejection>,
	pub(crate) to_fail_back: Vec<(PublicKey, u128)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BuyReservations {
	next_seq: u64,
	promotion_epoch: u64,
	by_buy: HashMap<u128, BuyReservation>,
}

impl BuyReservations {
	pub(crate) fn new() -> Self {
		Self::default()
	}

	pub(crate) fn is_empty(&self) -> bool {
		self.by_buy.is_empty()
	}

	pub(crate) fn promotion_epoch(&self) -> u64 {
		self.promotion_epoch
	}

	pub(crate) fn get(&self, user_channel_id: u128) -> Option<&BuyReservation> {
		self.by_buy.get(&user_channel_id)
	}

	pub(crate) fn active_count(&self) -> u32 {
		self.by_buy.len() as u32
	}

	pub(crate) fn active_outflow_sats(&self) -> u64 {
		self.by_buy.values().fold(0u64, |acc, r| acc.saturating_add(r.outflow_sats()))
	}

	pub(crate) fn oldest_signed_unnegotiated_splice_age_secs(&self, now: Instant) -> Option<u64> {
		self.by_buy
			.values()
			.filter_map(|r| r.splice_signed_at.map(|t| now.saturating_duration_since(t).as_secs()))
			.max()
	}

	/// Union of `allocated_coins` and `Funding.inputs` outside `current_buy_id`.
	pub(crate) fn other_reserved_outpoints(
		&self, current_buy_id: Option<u128>,
	) -> HashSet<OutPoint> {
		let mut reserved = HashSet::new();
		for r in self.by_buy.values() {
			if Some(r.user_channel_id) == current_buy_id {
				continue;
			}
			for coin in &r.allocated_coins {
				reserved.insert(coin.outpoint);
			}
			if let ReservationStage::Funding { inputs, .. } = &r.stage {
				for outpoint in inputs {
					reserved.insert(*outpoint);
				}
			}
		}
		reserved
	}

	pub(crate) fn buy_id_for_splice(&self, user_splice_id: u128) -> Option<u128> {
		self.by_buy.values().find_map(|r| match &r.stage {
			ReservationStage::Funding { user_splice_id: Some(id), .. } if *id == user_splice_id => {
				Some(r.user_channel_id)
			},
			_ => None,
		})
	}

	pub(crate) fn funding_inputs(&self, user_channel_id: u128) -> Vec<OutPoint> {
		match self.by_buy.get(&user_channel_id).map(|r| &r.stage) {
			Some(ReservationStage::Funding { inputs, .. }) => inputs.clone(),
			_ => Vec::new(),
		}
	}

	pub(crate) fn all_funding_inputs(&self) -> Vec<OutPoint> {
		self.by_buy
			.values()
			.filter_map(|r| match &r.stage {
				ReservationStage::Funding { inputs, .. } => Some(inputs.iter().copied()),
				_ => None,
			})
			.flatten()
			.collect()
	}

	/// Seeds a signed unnegotiated splice recovered at startup (whose inputs are already locked in
	/// BDK `InputOwners`) so per-peer and unestablished accounting and signing age survive restart.
	pub(crate) fn seed_signed_splice_funding(
		&mut self, user_channel_id: u128, counterparty_node_id: PublicKey, user_splice_id: u128,
		is_unestablished: bool, signed_at: Instant,
	) {
		self.next_seq = self.next_seq.saturating_add(1);
		self.promotion_epoch = self.promotion_epoch.saturating_add(1);
		self.by_buy.insert(
			user_channel_id,
			BuyReservation {
				seq: self.next_seq,
				user_channel_id,
				counterparty_node_id,
				kind: BuyFundingKind::Splice,
				jit_sats: 0,
				buffered_fee_rate_sat_per_kwu: 0,
				is_unestablished,
				max_coin_value_sats: None,
				stage: ReservationStage::Funding {
					inputs: Vec::new(),
					inputs_sats: 0,
					user_splice_id: Some(user_splice_id),
				},
				wait_for_deadline: None,
				splice_signed_at: Some(signed_at),
				promotion_epoch: self.promotion_epoch,
				allocated_coins: Vec::new(),
				opening_channel_id: None,
			},
		);
	}

	pub(crate) fn release(&mut self, user_channel_id: u128) -> Option<BuyReservation> {
		self.by_buy.remove(&user_channel_id)
	}

	pub(crate) fn release_by_splice_id(&mut self, user_splice_id: u128) -> Option<BuyReservation> {
		let buy_id = self.buy_id_for_splice(user_splice_id)?;
		self.by_buy.remove(&buy_id)
	}

	pub(crate) fn release_if_opening_channel(
		&mut self, user_channel_id: u128, channel_id: ChannelId,
	) -> Option<BuyReservation> {
		if self
			.by_buy
			.get(&user_channel_id)
			.is_some_and(|r| r.opening_channel_id == Some(channel_id))
		{
			self.by_buy.remove(&user_channel_id)
		} else {
			None
		}
	}

	pub(crate) fn set_opening_channel_id(
		&mut self, user_channel_id: u128, channel_id: ChannelId,
	) -> bool {
		if let Some(r) = self.by_buy.get_mut(&user_channel_id) {
			r.opening_channel_id = Some(channel_id);
			true
		} else {
			false
		}
	}

	pub(crate) fn set_wait_for_deadline_if_absent(
		&mut self, user_channel_id: u128, deadline: Instant,
	) -> bool {
		if let Some(r) = self.by_buy.get_mut(&user_channel_id) {
			r.wait_for_deadline.get_or_insert(deadline);
			true
		} else {
			false
		}
	}

	pub(crate) fn clear_wait_for_deadline(&mut self, user_channel_id: u128) -> bool {
		if let Some(r) = self.by_buy.get_mut(&user_channel_id) {
			r.wait_for_deadline = None;
			true
		} else {
			false
		}
	}

	pub(crate) fn matches_expired_wait_for(
		&self, user_channel_id: u128, expected_stage: ExpiredWaitForStage, now: Instant,
	) -> bool {
		let Some(r) = self.by_buy.get(&user_channel_id) else {
			return false;
		};
		if !r.wait_for_deadline.is_some_and(|deadline| now >= deadline) {
			return false;
		}
		match (&r.stage, expected_stage) {
			(
				ReservationStage::Funding { user_splice_id: Some(sid), .. },
				ExpiredWaitForStage::SpliceFunding { user_splice_id },
			) => *sid == user_splice_id,
			(
				ReservationStage::Funding { user_splice_id: None, .. },
				ExpiredWaitForStage::OpenFunding { .. },
			) => true,
			(
				ReservationStage::PaidInFlight | ReservationStage::Unpaid { .. },
				ExpiredWaitForStage::PaidInFlight,
			) => true,
			_ => false,
		}
	}

	/// Handles `UnfundedCloseOutcome::AlreadyFunded`: preserves `Funding` until `ChannelPending`
	/// while clearing its deadline, and releases any non-`Funding` entry immediately.
	pub(crate) fn handle_already_funded_open(&mut self, user_channel_id: u128) {
		if self.by_buy.get(&user_channel_id).is_some_and(|r| r.is_funding()) {
			self.clear_wait_for_deadline(user_channel_id);
		} else {
			self.release(user_channel_id);
		}
	}

	/// Resets `wait_for_deadline` on `peer`'s splice `PaidInFlight` and unsigned splice `Funding`
	/// entries on `handle_channel_ready`.
	pub(crate) fn refresh_splice_deadlines_for_peer(
		&mut self, peer: &PublicKey, deadline: Instant,
	) {
		for r in self.by_buy.values_mut() {
			if &r.counterparty_node_id != peer {
				continue;
			}
			let is_refreshable_splice = match &r.stage {
				ReservationStage::PaidInFlight => r.kind == BuyFundingKind::Splice,
				ReservationStage::Funding { user_splice_id: Some(_), .. } => {
					r.splice_signed_at.is_none()
				},
				ReservationStage::Unpaid { .. }
				| ReservationStage::Funding { user_splice_id: None, .. } => false,
			};
			if is_refreshable_splice {
				r.wait_for_deadline = Some(deadline);
			}
		}
	}

	/// Overwrites `splice_signed_at` and clears `wait_for_deadline` on the peer's splice `Funding`
	/// reservation overlapping `signed_inputs` right after `funding_transaction_signed` succeeds.
	pub(crate) fn mark_splice_signed(
		&mut self, counterparty_node_id: &PublicKey, signed_inputs: &[OutPoint], now: Instant,
	) -> bool {
		if signed_inputs.is_empty() {
			return false;
		}
		let mut matched = false;
		for r in self.by_buy.values_mut() {
			if &r.counterparty_node_id != counterparty_node_id {
				continue;
			}
			if let ReservationStage::Funding { inputs, user_splice_id: Some(_), .. } = &r.stage {
				if inputs.iter().any(|op| signed_inputs.contains(op)) {
					r.splice_signed_at = Some(now);
					r.wait_for_deadline = None;
					matched = true;
				}
			}
		}
		matched
	}

	/// Race fallback when `cancel_funding_contributed_for_checked` reports `AlreadySigned`.
	pub(crate) fn mark_splice_signed_by_splice_id(
		&mut self, user_splice_id: u128, now: Instant,
	) -> bool {
		let Some(buy_id) = self.buy_id_for_splice(user_splice_id) else {
			return false;
		};
		if let Some(r) = self.by_buy.get_mut(&buy_id) {
			r.splice_signed_at.get_or_insert(now);
			r.wait_for_deadline = None;
			true
		} else {
			false
		}
	}

	pub(crate) fn pending_wait_for_deadlines(&self, skip_splices: &HashSet<u128>) -> Vec<Instant> {
		self.by_buy
			.values()
			.filter_map(|r| {
				let deadline = r.wait_for_deadline?;
				if let ReservationStage::Funding { user_splice_id: Some(sid), .. } = &r.stage {
					if skip_splices.contains(sid) {
						return None;
					}
				}
				Some(deadline)
			})
			.collect()
	}

	pub(crate) fn has_pending_wait_for_deadline_for_peer(
		&self, peer: &PublicKey, skip_splices: &HashSet<u128>,
	) -> bool {
		self.by_buy.values().any(|r| {
			if &r.counterparty_node_id != peer || r.wait_for_deadline.is_none() {
				return false;
			}
			if let ReservationStage::Funding { user_splice_id: Some(sid), .. } = &r.stage {
				if skip_splices.contains(sid) {
					return false;
				}
			}
			true
		})
	}

	pub(crate) fn expired_wait_for_reservations(
		&self, now: Instant, skip_splices: &HashSet<u128>,
	) -> Vec<ExpiredWaitForReservation> {
		let mut expired = Vec::new();
		for r in self.by_buy.values() {
			let Some(deadline) = r.wait_for_deadline else {
				continue;
			};
			if now < deadline {
				continue;
			}
			let stage = match &r.stage {
				ReservationStage::Funding { user_splice_id: Some(sid), .. } => {
					if skip_splices.contains(sid) {
						continue;
					}
					ExpiredWaitForStage::SpliceFunding { user_splice_id: *sid }
				},
				ReservationStage::Funding { user_splice_id: None, .. } => {
					ExpiredWaitForStage::OpenFunding { opening_channel_id: r.opening_channel_id }
				},
				ReservationStage::PaidInFlight | ReservationStage::Unpaid { .. } => {
					ExpiredWaitForStage::PaidInFlight
				},
			};
			expired.push(ExpiredWaitForReservation {
				user_channel_id: r.user_channel_id,
				counterparty_node_id: r.counterparty_node_id,
				stage,
			});
		}
		expired
	}

	pub(crate) fn transition_to_funding(&mut self, tx: FundingTransition) {
		if let Some(r) = self.by_buy.get_mut(&tx.user_channel_id) {
			debug_assert_eq!(r.counterparty_node_id, tx.counterparty_node_id);
			r.allocated_coins.clear();
			if let Some(channel_id) = tx.opening_channel_id {
				r.opening_channel_id = Some(channel_id);
			}
			r.stage = ReservationStage::Funding {
				inputs: tx.inputs,
				inputs_sats: tx.inputs_sats,
				user_splice_id: tx.user_splice_id,
			};
		} else {
			self.next_seq = self.next_seq.saturating_add(1);
			self.promotion_epoch = self.promotion_epoch.saturating_add(1);
			self.by_buy.insert(
				tx.user_channel_id,
				BuyReservation {
					seq: self.next_seq,
					user_channel_id: tx.user_channel_id,
					counterparty_node_id: tx.counterparty_node_id,
					kind: tx.kind,
					jit_sats: tx.jit_sats,
					buffered_fee_rate_sat_per_kwu: tx.buffered_fee_rate_sat_per_kwu,
					is_unestablished: tx.is_unestablished,
					max_coin_value_sats: None,
					stage: ReservationStage::Funding {
						inputs: tx.inputs,
						inputs_sats: tx.inputs_sats,
						user_splice_id: tx.user_splice_id,
					},
					wait_for_deadline: None,
					splice_signed_at: None,
					promotion_epoch: self.promotion_epoch,
					allocated_coins: Vec::new(),
					opening_channel_id: tx.opening_channel_id,
				},
			);
		}
	}

	pub(crate) fn demote_funding_to_paid_in_flight(
		&mut self, user_channel_id: u128, mut re_pinned_coins: Vec<ConfirmedCoin>,
	) -> bool {
		let Some(r) = self.by_buy.get_mut(&user_channel_id) else {
			return false;
		};
		if !r.is_funding() {
			return false;
		}
		sort_coins_desc(&mut re_pinned_coins);
		self.promotion_epoch = self.promotion_epoch.saturating_add(1);
		r.stage = ReservationStage::PaidInFlight;
		r.promotion_epoch = self.promotion_epoch;
		r.splice_signed_at = None;
		r.allocated_coins = re_pinned_coins;
		true
	}

	pub(crate) fn reconcile_view(&self, ctx: ReconcileContext<'_>) -> ReconciledView {
		let mut working = self.clone();
		let outcome = working.reconcile_mut(ctx);
		ReconciledView {
			remaining_pool: outcome.remaining_pool,
			paid_shortfall: outcome.paid_shortfall,
			active_reservations: working,
		}
	}

	/// Prunes stale entries, demotes unlocked `Funding`, keeps intact pins, then reallocates.
	pub(crate) fn reconcile_mut(&mut self, ctx: ReconcileContext<'_>) -> ReconcileOutcome {
		self.prune_and_demote(ctx, None);
		self.reconcile_passes(ctx, None).0
	}

	fn prune_and_demote(&mut self, ctx: ReconcileContext<'_>, exempt_id: Option<u128>) {
		let mut to_remove = Vec::new();
		let mut to_demote = Vec::new();
		for (&id, r) in &self.by_buy {
			if Some(id) == exempt_id {
				continue;
			}
			match &r.stage {
				ReservationStage::Unpaid { expires_at } => {
					if ctx.now >= *expires_at {
						to_remove.push(id);
					}
				},
				ReservationStage::PaidInFlight => {
					if r.promotion_epoch <= ctx.snapshot_epoch && !ctx.live_paid_ids.contains(&id) {
						to_remove.push(id);
					}
				},
				ReservationStage::Funding { inputs, .. } => {
					if inputs.is_empty() {
						if r.promotion_epoch <= ctx.snapshot_epoch
							&& !ctx.live_paid_ids.contains(&id)
						{
							to_remove.push(id);
						}
					} else {
						let any_locked =
							inputs.iter().any(|op| ctx.bdk_locked_outpoints.contains(op));
						let any_spent =
							inputs.iter().any(|op| ctx.bdk_spent_outpoints.contains(op));
						if !any_locked {
							if r.promotion_epoch <= ctx.snapshot_epoch
								&& !ctx.live_paid_ids.contains(&id)
							{
								to_remove.push(id);
							} else if !any_spent {
								to_demote.push(id);
							}
						}
					}
				},
			}
		}
		for id in to_remove {
			self.by_buy.remove(&id);
		}
		let snapshot_by_outpoint: HashMap<OutPoint, ConfirmedCoin> =
			ctx.snapshot.confirmed_unlocked_desc.iter().map(|c| (c.outpoint, *c)).collect();
		to_demote.sort_unstable();
		for id in to_demote {
			let re_pinned: Vec<ConfirmedCoin> =
				if let Some(ReservationStage::Funding { inputs, .. }) =
					self.by_buy.get(&id).map(|r| &r.stage)
				{
					inputs.iter().filter_map(|op| snapshot_by_outpoint.get(op).copied()).collect()
				} else {
					Vec::new()
				};
			self.demote_funding_to_paid_in_flight(id, re_pinned);
		}
	}

	fn reconcile_passes(
		&mut self, ctx: ReconcileContext<'_>, promoting: Option<(u128, u64)>,
	) -> (ReconcileOutcome, Option<Result<Vec<ConfirmedCoin>, BuyAdmissionRejection>>) {
		let promoting_id = promoting.map(|(id, _)| id);
		let mut remaining_pool = ctx.snapshot.confirmed_unlocked_desc.clone();
		sort_coins_desc(&mut remaining_pool);
		let funding_outpoints: HashSet<OutPoint> = self
			.by_buy
			.values()
			.filter_map(|r| match &r.stage {
				ReservationStage::Funding { inputs, .. } => Some(inputs.iter().copied()),
				_ => None,
			})
			.flatten()
			.collect();
		if !funding_outpoints.is_empty() {
			remaining_pool.retain(|c| !funding_outpoints.contains(&c.outpoint));
		}

		let mut non_funding_ids: Vec<(bool, bool, u64, u128)> = self
			.by_buy
			.values()
			.filter(|r| !r.is_funding())
			.map(|r| {
				(r.is_unpaid(), Some(r.user_channel_id) == promoting_id, r.seq, r.user_channel_id)
			})
			.collect();
		non_funding_ids.sort_unstable();

		let (n_total, s_total) = self.total_pool_totals(ctx.snapshot);
		let max_unest_outpoints = n_total / 4;
		let max_unest_sats = s_total / 4;
		let (mut used_unest_outpoints, mut used_unest_sats) =
			self.unestablished_usage_for(|r| r.is_funding());

		let mut disrupted_paid = Vec::new();
		let mut disrupted_unpaid = Vec::new();
		let mut promoting_result = None;
		let mut drop_ids = Vec::new();

		for &(is_unpaid, _, seq, id) in &non_funding_ids {
			let Some(r) = self.by_buy.get(&id).cloned() else {
				continue;
			};
			let is_unest_capped = !ctx.policy.require_token
				&& r.is_unestablished
				&& ctx.policy.established_channels_exist;
			let intact = is_allocation_intact(&r, &remaining_pool)
				&& if (Some(id) == promoting_id || is_unpaid) && is_unest_capped {
					let rem_o = max_unest_outpoints.saturating_sub(used_unest_outpoints);
					let rem_s = max_unest_sats.saturating_sub(used_unest_sats);
					let pin_sats = r
						.allocated_coins
						.iter()
						.map(|c| c.value_sats)
						.fold(0u64, u64::saturating_add);
					r.allocated_coins.len() <= rem_o && pin_sats <= rem_s
				} else {
					true
				};
			if intact {
				if let Some((_, cur_anchor_reserve_sats)) = promoting.filter(|(p, _)| *p == id) {
					let fee = tx_fee_sats(
						r.kind,
						r.allocated_coins.len(),
						r.buffered_fee_rate_sat_per_kwu,
					);
					let mut exclude: HashSet<u128> = drop_ids.iter().copied().collect();
					exclude.insert(id);
					if !self.check_spendable_reserve(
						ctx.snapshot,
						&exclude,
						true,
						r.kind,
						r.jit_sats,
						fee,
						cur_anchor_reserve_sats,
					) {
						drop_ids.push(id);
						promoting_result =
							Some(Err(BuyAdmissionRejection::InsufficientSpendableReserve));
						continue;
					}
					if is_unest_capped {
						let rem_s = max_unest_sats.saturating_sub(used_unest_sats);
						if let Some(entry) = self.by_buy.get_mut(&id) {
							entry.max_coin_value_sats = Some(rem_s);
						}
					}
					promoting_result = Some(Ok(r.allocated_coins.clone()));
				}
				remove_outpoints(&mut remaining_pool, &r.allocated_coins);
				if is_unest_capped {
					used_unest_outpoints += r.allocated_coins.len();
					used_unest_sats = used_unest_sats.saturating_add(
						r.allocated_coins
							.iter()
							.map(|c| c.value_sats)
							.fold(0u64, u64::saturating_add),
					);
				}
			} else if is_unpaid {
				disrupted_unpaid.push((seq, id));
			} else {
				disrupted_paid.push((seq, id));
			}
		}

		disrupted_paid.sort_unstable();
		disrupted_unpaid.sort_unstable();
		let disrupted_ids = disrupted_paid.into_iter().chain(disrupted_unpaid).map(|(_, id)| id);

		let mut paid_shortfall = false;
		let mut to_fail_back = Vec::new();

		for id in disrupted_ids {
			let Some(r) = self.by_buy.get(&id).cloned() else {
				continue;
			};
			let promoting_reserve = promoting.filter(|(p, _)| *p == id).map(|(_, res)| res);
			let is_promoting = promoting_reserve.is_some();
			let is_unest_capped = !ctx.policy.require_token
				&& r.is_unestablished
				&& ctx.policy.established_channels_exist;

			let (effective_cap, rem_unest_outpoints, rem_unest_sats) = if is_unest_capped {
				let rem_o = max_unest_outpoints.saturating_sub(used_unest_outpoints);
				let rem_s = max_unest_sats.saturating_sub(used_unest_sats);
				let cap = if is_promoting {
					rem_s
				} else {
					r.max_coin_value_sats.map_or(rem_s, |c| c.min(rem_s))
				};
				(Some(cap), Some(rem_o), Some(rem_s))
			} else if is_promoting {
				(None, None, None)
			} else {
				(r.max_coin_value_sats, None, None)
			};

			let mut candidate_pool = remaining_pool.clone();
			let selected = if rem_unest_outpoints == Some(0) || rem_unest_sats == Some(0) {
				None
			} else {
				select_largest_first(
					&mut candidate_pool,
					effective_cap,
					r.kind,
					r.jit_sats,
					r.buffered_fee_rate_sat_per_kwu,
				)
				.filter(|(chosen, _)| {
					let chosen_sats =
						chosen.iter().map(|c| c.value_sats).fold(0u64, u64::saturating_add);
					rem_unest_outpoints.is_none_or(|o| chosen.len() <= o)
						&& rem_unest_sats.is_none_or(|s| chosen_sats <= s)
				})
			};

			if let Some((new_coins, fee)) = selected {
				if let Some(cur_anchor_reserve_sats) = promoting_reserve {
					let mut exclude: HashSet<u128> = drop_ids.iter().copied().collect();
					exclude.insert(id);
					if !self.check_spendable_reserve(
						ctx.snapshot,
						&exclude,
						true,
						r.kind,
						r.jit_sats,
						fee,
						cur_anchor_reserve_sats,
					) {
						drop_ids.push(id);
						promoting_result =
							Some(Err(BuyAdmissionRejection::InsufficientSpendableReserve));
						continue;
					}
					promoting_result = Some(Ok(new_coins.clone()));
				}
				remaining_pool = candidate_pool;
				if is_unest_capped {
					used_unest_outpoints += new_coins.len();
					used_unest_sats = used_unest_sats.saturating_add(
						new_coins.iter().map(|c| c.value_sats).fold(0u64, u64::saturating_add),
					);
				}
				if let Some(entry) = self.by_buy.get_mut(&id) {
					entry.allocated_coins = new_coins;
					entry.max_coin_value_sats = effective_cap;
				}
			} else if r.is_unpaid() {
				drop_ids.push(id);
			} else if is_promoting
				&& is_unest_capped
				&& (rem_unest_outpoints == Some(0)
					|| rem_unest_sats.is_some_and(|s| {
						s < r.jit_sats.saturating_add(tx_fee_sats(
							r.kind,
							1,
							r.buffered_fee_rate_sat_per_kwu,
						))
					})) {
				promoting_result = Some(Err(BuyAdmissionRejection::UnestablishedBudgetExhausted));
				drop_ids.push(id);
			} else {
				let mut uncapped_probe = remaining_pool.clone();
				let uncapped_fundable = select_largest_first(
					&mut uncapped_probe,
					None,
					r.kind,
					r.jit_sats,
					r.buffered_fee_rate_sat_per_kwu,
				)
				.is_some();
				if uncapped_fundable {
					if is_promoting {
						promoting_result =
							Some(Err(BuyAdmissionRejection::UnestablishedBudgetExhausted));
					} else {
						to_fail_back.push((r.counterparty_node_id, r.user_channel_id));
					}
					drop_ids.push(id);
				} else {
					paid_shortfall = true;
					if let Some(entry) = self.by_buy.get_mut(&id) {
						entry.allocated_coins.clear();
					}
					if is_promoting {
						promoting_result =
							Some(Err(BuyAdmissionRejection::InsufficientConfirmedCoins));
					}
				}
			}
		}

		for id in drop_ids {
			self.by_buy.remove(&id);
		}

		(ReconcileOutcome { remaining_pool, paid_shortfall, to_fail_back }, promoting_result)
	}

	pub(crate) fn admit_buy(
		&mut self, ctx: ReconcileContext<'_>, req: BuyAdmissionRequest,
	) -> AdmitBuyOutcome {
		debug_assert!(!self.by_buy.contains_key(&req.user_channel_id));
		let reconciled = self.reconcile_mut(ctx);
		if reconciled.paid_shortfall {
			return AdmitBuyOutcome {
				result: Err(BuyAdmissionRejection::PaidShortfall),
				to_fail_back: reconciled.to_fail_back,
			};
		}

		let is_unest_capped = !ctx.policy.require_token && req.is_unestablished;
		let peer_cap = if is_unest_capped {
			MAX_ACTIVE_RESERVATIONS_PER_UNESTABLISHED_PEER
		} else {
			ctx.policy.max_active_reservations_per_established_peer
		};

		let (peer_paid_or_funding, peer_unpaid_by_seq) =
			self.peer_reservations_by_stage(&req.counterparty_node_id, Some(req.user_channel_id));
		if peer_paid_or_funding >= peer_cap {
			return AdmitBuyOutcome {
				result: Err(BuyAdmissionRejection::PeerPaidCapReached),
				to_fail_back: reconciled.to_fail_back,
			};
		}

		let evict_count = (peer_paid_or_funding + peer_unpaid_by_seq.len() + 1)
			.saturating_sub(peer_cap)
			.min(peer_unpaid_by_seq.len());
		let supersede_ids: HashSet<u128> =
			peer_unpaid_by_seq.into_iter().take(evict_count).collect();

		let mut working_pool = reconciled.remaining_pool;
		if !supersede_ids.is_empty() {
			for &old_id in &supersede_ids {
				if let Some(old) = self.by_buy.get(&old_id) {
					working_pool.extend_from_slice(&old.allocated_coins);
				}
			}
			sort_coins_desc(&mut working_pool);
		}

		let jit_sats =
			jit_liquidity_sats(req.payment_size_msat, ctx.policy.channel_over_provisioning_ppm);
		let buffered_rate = buffered_fee_rate_sat_per_kwu(req.base_fee_rate_sat_per_kwu);

		match self.evaluate_candidate_unpaid(
			ctx.snapshot,
			ctx.policy,
			&working_pool,
			&supersede_ids,
			req.kind,
			jit_sats,
			buffered_rate,
			is_unest_capped,
			req.cur_anchor_reserve_sats,
		) {
			Ok((chosen, max_coin_value_sats)) => {
				for old_id in supersede_ids {
					self.by_buy.remove(&old_id);
				}
				self.next_seq = self.next_seq.saturating_add(1);
				let reservation = BuyReservation {
					seq: self.next_seq,
					user_channel_id: req.user_channel_id,
					counterparty_node_id: req.counterparty_node_id,
					kind: req.kind,
					jit_sats,
					buffered_fee_rate_sat_per_kwu: buffered_rate,
					is_unestablished: is_unest_capped,
					max_coin_value_sats,
					stage: ReservationStage::Unpaid {
						expires_at: ctx.now + ctx.policy.reservation_ttl,
					},
					wait_for_deadline: None,
					splice_signed_at: None,
					promotion_epoch: self.promotion_epoch,
					allocated_coins: chosen.clone(),
					opening_channel_id: None,
				};
				self.by_buy.insert(req.user_channel_id, reservation);
				AdmitBuyOutcome { result: Ok(chosen), to_fail_back: reconciled.to_fail_back }
			},
			Err(rejection) => {
				AdmitBuyOutcome { result: Err(rejection), to_fail_back: reconciled.to_fail_back }
			},
		}
	}

	/// Promotes or inserts a paid buy for `serve_buy`, evicting excess peer `Unpaid` entries
	/// before both passes.
	pub(crate) fn promote_or_insert_paid(
		&mut self, ctx: ReconcileContext<'_>, req: BuyAdmissionRequest,
	) -> PromotePaidOutcome {
		if self.by_buy.get(&req.user_channel_id).is_some_and(|r| r.is_funding()) {
			self.promotion_epoch = self.promotion_epoch.saturating_add(1);
			if let Some(r) = self.by_buy.get_mut(&req.user_channel_id) {
				r.promotion_epoch = self.promotion_epoch;
			}
			self.prune_and_demote(ctx, None);
			if self.by_buy.get(&req.user_channel_id).is_some_and(|r| r.is_funding()) {
				let reconciled = self.reconcile_passes(ctx, None).0;
				return PromotePaidOutcome {
					result: Ok(PromoteResult::AlreadyFunding),
					to_fail_back: reconciled.to_fail_back,
				};
			}
		} else {
			self.prune_and_demote(ctx, Some(req.user_channel_id));
			self.promotion_epoch = self.promotion_epoch.saturating_add(1);
		}

		let is_unest_capped = !ctx.policy.require_token && req.is_unestablished;
		let peer_cap = if is_unest_capped {
			MAX_ACTIVE_RESERVATIONS_PER_UNESTABLISHED_PEER
		} else {
			ctx.policy.max_active_reservations_per_established_peer
		};

		let (other_paid_or_funding, other_unpaid_by_seq) =
			self.peer_reservations_by_stage(&req.counterparty_node_id, Some(req.user_channel_id));
		if other_paid_or_funding >= peer_cap {
			self.by_buy.remove(&req.user_channel_id);
			let reconciled = self.reconcile_passes(ctx, None).0;
			return PromotePaidOutcome {
				result: Err(BuyAdmissionRejection::PeerPaidCapReached),
				to_fail_back: reconciled.to_fail_back,
			};
		}

		let evict_count = (other_paid_or_funding + other_unpaid_by_seq.len() + 1)
			.saturating_sub(peer_cap)
			.min(other_unpaid_by_seq.len());
		for old_id in other_unpaid_by_seq.into_iter().take(evict_count) {
			self.by_buy.remove(&old_id);
		}

		let jit_sats =
			jit_liquidity_sats(req.payment_size_msat, ctx.policy.channel_over_provisioning_ppm);
		let buffered_rate = buffered_fee_rate_sat_per_kwu(req.base_fee_rate_sat_per_kwu);

		let existing = self.by_buy.remove(&req.user_channel_id);
		let seq = existing.as_ref().map_or_else(
			|| {
				self.next_seq = self.next_seq.saturating_add(1);
				self.next_seq
			},
			|prev| prev.seq,
		);
		let mut prior_coins = existing
			.as_ref()
			.filter(|prev| !prev.is_funding())
			.map_or_else(Vec::new, |prev| prev.allocated_coins.clone());
		sort_coins_desc(&mut prior_coins);
		let shrunk_prior =
			select_largest_first(&mut prior_coins, None, req.kind, jit_sats, buffered_rate)
				.map_or_else(Vec::new, |(chosen, _)| chosen);
		self.by_buy.insert(
			req.user_channel_id,
			BuyReservation {
				seq,
				user_channel_id: req.user_channel_id,
				counterparty_node_id: req.counterparty_node_id,
				kind: req.kind,
				jit_sats,
				buffered_fee_rate_sat_per_kwu: buffered_rate,
				is_unestablished: is_unest_capped,
				max_coin_value_sats: None,
				stage: ReservationStage::PaidInFlight,
				wait_for_deadline: existing.as_ref().and_then(|p| p.wait_for_deadline),
				splice_signed_at: existing.as_ref().and_then(|p| p.splice_signed_at),
				promotion_epoch: self.promotion_epoch,
				allocated_coins: shrunk_prior,
				opening_channel_id: existing.as_ref().and_then(|p| p.opening_channel_id),
			},
		);

		let (reconciled, promoting_result) =
			self.reconcile_passes(ctx, Some((req.user_channel_id, req.cur_anchor_reserve_sats)));
		let result = match promoting_result.expect("promoting entry processed in reconcile_passes")
		{
			Ok(coins) => Ok(PromoteResult::Pinned(coins)),
			Err(rejection) => Err(rejection),
		};
		PromotePaidOutcome { result, to_fail_back: reconciled.to_fail_back }
	}

	/// Dynamic quote sizing for `lsps2.get_info`; `None` signals an empty menu.
	pub(crate) fn compute_quoted_max_payment_msat(
		&self, ctx: ReconcileContext<'_>, req: QuoteRequest,
	) -> Option<u64> {
		if req.min_payment_size_msat > req.max_payment_size_msat {
			return None;
		}
		let view = self.reconcile_view(ctx);
		if view.paid_shortfall {
			return None;
		}

		let is_unest_capped = !ctx.policy.require_token && req.is_unestablished;
		let peer_cap = if is_unest_capped {
			MAX_ACTIVE_RESERVATIONS_PER_UNESTABLISHED_PEER
		} else {
			ctx.policy.max_active_reservations_per_established_peer
		};

		let (peer_paid_or_funding, peer_unpaid_by_seq) =
			view.active_reservations.peer_reservations_by_stage(&req.counterparty_node_id, None);
		if peer_paid_or_funding >= peer_cap {
			return None;
		}

		let evict_count = (peer_paid_or_funding + peer_unpaid_by_seq.len() + 1)
			.saturating_sub(peer_cap)
			.min(peer_unpaid_by_seq.len());
		let supersede_ids: HashSet<u128> =
			peer_unpaid_by_seq.into_iter().take(evict_count).collect();

		let mut working_pool = view.remaining_pool;
		if !supersede_ids.is_empty() {
			for &old_id in &supersede_ids {
				if let Some(old) = view.active_reservations.by_buy.get(&old_id) {
					working_pool.extend_from_slice(&old.allocated_coins);
				}
			}
			sort_coins_desc(&mut working_pool);
		}
		if working_pool.is_empty() {
			return None;
		}

		let buffered_rate = buffered_fee_rate_sat_per_kwu(req.base_fee_rate_sat_per_kwu);
		let can_fund = |payment_msat: u64| -> bool {
			let jit_sats =
				jit_liquidity_sats(payment_msat, ctx.policy.channel_over_provisioning_ppm);
			view.active_reservations
				.evaluate_candidate_unpaid(
					ctx.snapshot,
					ctx.policy,
					&working_pool,
					&supersede_ids,
					req.kind,
					jit_sats,
					buffered_rate,
					is_unest_capped,
					req.cur_anchor_reserve_sats,
				)
				.is_ok()
		};

		if !can_fund(req.min_payment_size_msat) {
			return None;
		}

		let mut lo = req.min_payment_size_msat;
		let mut hi = req.max_payment_size_msat;
		for _ in 0..64 {
			if lo >= hi {
				break;
			}
			let mid = lo + (hi - lo).div_ceil(2);
			if can_fund(mid) {
				lo = mid;
			} else {
				hi = mid - 1;
			}
		}

		Some(quantize_max_payment_msat(lo, req.min_payment_size_msat, req.max_payment_size_msat))
	}

	fn evaluate_candidate_unpaid(
		&self, snapshot: &FundingCoinsSnapshot, policy: AdmissionPolicy,
		working_pool: &[ConfirmedCoin], supersede_ids: &HashSet<u128>, kind: BuyFundingKind,
		jit_sats: u64, buffered_rate: u64, is_unest_capped: bool, cur_anchor_reserve_sats: u64,
	) -> Result<(Vec<ConfirmedCoin>, Option<u64>), BuyAdmissionRejection> {
		let (n_total, s_total) = self.total_pool_totals(snapshot);
		let (max_coin_value_sats, rem_unest_outpoints, rem_unest_sats) =
			if is_unest_capped && policy.established_channels_exist {
				let (used_o, used_s) =
					self.unestablished_usage_for(|r| !supersede_ids.contains(&r.user_channel_id));
				let rem_o = (n_total / 4).saturating_sub(used_o);
				let rem_s = (s_total / 4).saturating_sub(used_s);
				if rem_o == 0 || rem_s == 0 {
					return Err(BuyAdmissionRejection::UnestablishedBudgetExhausted);
				}
				(Some(rem_s), Some(rem_o), Some(rem_s))
			} else {
				(None, None, None)
			};

		let mut probe_pool = working_pool.to_vec();
		let Some((chosen, fee)) = select_largest_first(
			&mut probe_pool,
			max_coin_value_sats,
			kind,
			jit_sats,
			buffered_rate,
		) else {
			if max_coin_value_sats.is_some()
				&& select_largest_first(
					&mut working_pool.to_vec(),
					None,
					kind,
					jit_sats,
					buffered_rate,
				)
				.is_some()
			{
				return Err(BuyAdmissionRejection::UnestablishedBudgetExhausted);
			}
			return Err(BuyAdmissionRejection::InsufficientConfirmedCoins);
		};

		let chosen_sats = chosen.iter().map(|c| c.value_sats).fold(0u64, u64::saturating_add);
		if rem_unest_outpoints.is_some_and(|o| chosen.len() > o)
			|| rem_unest_sats.is_some_and(|s| chosen_sats > s)
		{
			return Err(BuyAdmissionRejection::UnestablishedBudgetExhausted);
		}

		// Open-access only; never blocks the first established Unpaid buy so N=1..3 stay usable.
		if !policy.require_token && !is_unest_capped {
			let mut active_est_unpaid = 0usize;
			let mut used_est_unpaid_outpoints = 0usize;
			for r in self.by_buy.values() {
				if supersede_ids.contains(&r.user_channel_id)
					|| !r.is_unpaid()
					|| r.is_unestablished
				{
					continue;
				}
				active_est_unpaid += 1;
				used_est_unpaid_outpoints += r.allocated_coins.len();
			}
			if active_est_unpaid > 0 && used_est_unpaid_outpoints + chosen.len() > (3 * n_total) / 4
			{
				return Err(BuyAdmissionRejection::EstablishedUnpaidPoolCapReached);
			}
		}

		if !self.check_spendable_reserve(
			snapshot,
			supersede_ids,
			false,
			kind,
			jit_sats,
			fee,
			cur_anchor_reserve_sats,
		) {
			return Err(BuyAdmissionRejection::InsufficientSpendableReserve);
		}

		Ok((chosen, max_coin_value_sats))
	}

	fn check_spendable_reserve(
		&self, snapshot: &FundingCoinsSnapshot, exclude_ids: &HashSet<u128>, paid_only: bool,
		kind: BuyFundingKind, jit_sats: u64, fee: u64, cur_anchor_reserve_sats: u64,
	) -> bool {
		let wallet_spendable_gross = snapshot
			.summary
			.confirmed_unlocked_sats
			.saturating_add(snapshot.summary.unconfirmed_change_sats);
		let mut active_additional_reserve = 0u64;
		let mut active_outflow = 0u64;
		for r in self.by_buy.values() {
			if exclude_ids.contains(&r.user_channel_id)
				|| r.is_funding()
				|| (paid_only && r.is_unpaid())
			{
				continue;
			}
			active_additional_reserve =
				active_additional_reserve.saturating_add(r.kind.additional_anchor_reserve_sats());
			active_outflow = active_outflow.saturating_add(r.outflow_sats());
		}
		let required_total_after = cur_anchor_reserve_sats
			.saturating_add(active_additional_reserve)
			.saturating_add(kind.additional_anchor_reserve_sats())
			.saturating_add(active_outflow)
			.saturating_add(jit_sats)
			.saturating_add(fee);
		wallet_spendable_gross >= required_total_after
	}

	fn total_pool_totals(&self, snapshot: &FundingCoinsSnapshot) -> (usize, u64) {
		let mut funding_ops = HashSet::new();
		let mut n_funding = 0usize;
		let mut s_funding = 0u64;
		for r in self.by_buy.values() {
			if let ReservationStage::Funding { inputs, inputs_sats, .. } = &r.stage {
				for op in inputs {
					funding_ops.insert(*op);
				}
				n_funding = n_funding.saturating_add(inputs.len());
				s_funding = s_funding.saturating_add(*inputs_sats);
			}
		}
		let mut n_unlocked = 0usize;
		let mut s_unlocked = 0u64;
		for c in &snapshot.confirmed_unlocked_desc {
			if funding_ops.contains(&c.outpoint) {
				continue;
			}
			n_unlocked += 1;
			s_unlocked = s_unlocked.saturating_add(c.value_sats);
		}
		(n_unlocked.saturating_add(n_funding), s_unlocked.saturating_add(s_funding))
	}

	fn unestablished_usage_for<F>(&self, predicate: F) -> (usize, u64)
	where
		F: Fn(&BuyReservation) -> bool,
	{
		let mut outpoints = 0usize;
		let mut sats = 0u64;
		for r in self.by_buy.values() {
			if !r.is_unestablished || !predicate(r) {
				continue;
			}
			outpoints = outpoints.saturating_add(r.reserved_outpoint_count());
			sats = sats.saturating_add(r.reserved_value_sats());
		}
		(outpoints, sats)
	}

	fn peer_reservations_by_stage(
		&self, peer: &PublicKey, exclude_buy_id: Option<u128>,
	) -> (usize, Vec<u128>) {
		let mut paid_or_funding = 0usize;
		let mut unpaid: Vec<(u64, u128)> = Vec::new();
		for r in self.by_buy.values() {
			if &r.counterparty_node_id != peer || Some(r.user_channel_id) == exclude_buy_id {
				continue;
			}
			if r.is_paid_or_funding() {
				paid_or_funding += 1;
			} else {
				unpaid.push((r.seq, r.user_channel_id));
			}
		}
		unpaid.sort_unstable();
		(paid_or_funding, unpaid.into_iter().map(|(_, id)| id).collect())
	}
}

pub(crate) fn buffered_fee_rate_sat_per_kwu(base_rate_kwu: u64) -> u64 {
	let scaled = (base_rate_kwu as u128)
		.saturating_mul(QUOTE_FEE_SPIKE_NUM as u128)
		.div_ceil(QUOTE_FEE_SPIKE_DEN as u128);
	u64::try_from(scaled).unwrap_or(u64::MAX).min(MAX_FEERATE_SATS_PER_KW)
}

pub(crate) fn tx_vbytes(kind: BuyFundingKind, input_count: usize) -> u64 {
	let base = match kind {
		BuyFundingKind::Open { .. } => OPEN_BASE_VBYTES,
		BuyFundingKind::Splice => SPLICE_BASE_VBYTES,
	};
	base.saturating_add(P2WPKH_INPUT_VBYTES.saturating_mul(input_count as u64))
}

pub(crate) fn tx_fee_sats(kind: BuyFundingKind, input_count: usize, rate_kwu: u64) -> u64 {
	let wu = (tx_vbytes(kind, input_count) as u128).saturating_mul(4);
	let fee = wu.saturating_mul(rate_kwu as u128).div_ceil(1000);
	u64::try_from(fee).unwrap_or(u64::MAX)
}

/// Largest-first coin selection over `pool` sorted descending by `(value_sats, outpoint)`.
pub(crate) fn select_largest_first(
	pool: &mut Vec<ConfirmedCoin>, max_coin_value: Option<u64>, kind: BuyFundingKind,
	jit_sats: u64, rate_kwu: u64,
) -> Option<(Vec<ConfirmedCoin>, u64)> {
	let eligible: Vec<usize> = pool
		.iter()
		.enumerate()
		.filter(|(_, coin)| {
			max_coin_value.is_none_or(|cap| coin.value_sats <= cap)
				&& (kind != BuyFundingKind::Splice || coin.spliceable)
		})
		.map(|(idx, _)| idx)
		.collect();

	let mut sum = 0u64;
	for (pos, &idx) in eligible.iter().enumerate() {
		sum = sum.saturating_add(pool[idx].value_sats);
		let k = pos + 1;
		let fee = tx_fee_sats(kind, k, rate_kwu);
		if sum >= jit_sats.saturating_add(fee) {
			let chosen_indices = &eligible[..k];
			let chosen: Vec<ConfirmedCoin> = chosen_indices.iter().map(|&i| pool[i]).collect();
			for &i in chosen_indices.iter().rev() {
				pool.remove(i);
			}
			return Some((chosen, fee));
		}
	}
	None
}

/// Quantizes `raw_max_msat` (`>= min_cfg`) downward onto `max_cfg / 2^k` steps.
pub(crate) fn quantize_max_payment_msat(raw_max_msat: u64, min_cfg: u64, max_cfg: u64) -> u64 {
	let mut step = max_cfg;
	while step >= min_cfg && step > 0 {
		if step <= raw_max_msat {
			return step;
		}
		step /= 2;
	}
	min_cfg
}

fn sort_coins_desc(coins: &mut [ConfirmedCoin]) {
	coins.sort_by(|a, b| b.value_sats.cmp(&a.value_sats).then_with(|| b.outpoint.cmp(&a.outpoint)));
}

fn is_allocation_intact(r: &BuyReservation, remaining_pool: &[ConfirmedCoin]) -> bool {
	if r.allocated_coins.is_empty() {
		return false;
	}
	let mut sum = 0u64;
	for coin in &r.allocated_coins {
		let Some(pool_coin) = remaining_pool
			.iter()
			.find(|c| c.outpoint == coin.outpoint && c.value_sats == coin.value_sats)
		else {
			return false;
		};
		if r.kind == BuyFundingKind::Splice && !pool_coin.spliceable {
			return false;
		}
		if r.max_coin_value_sats.is_some_and(|cap| pool_coin.value_sats > cap) {
			return false;
		}
		sum = sum.saturating_add(pool_coin.value_sats);
	}
	let fee = tx_fee_sats(r.kind, r.allocated_coins.len(), r.buffered_fee_rate_sat_per_kwu);
	sum >= r.jit_sats.saturating_add(fee)
}

fn remove_outpoints(pool: &mut Vec<ConfirmedCoin>, chosen: &[ConfirmedCoin]) {
	let chosen_set: HashSet<OutPoint> = chosen.iter().map(|c| c.outpoint).collect();
	pool.retain(|c| !chosen_set.contains(&c.outpoint));
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use bitcoin::Txid;
	use lightning_liquidity::lsps2::utils::compute_opening_fee;

	use crate::liquidity::service::lsps2::{
		plan_jit_liquidity, ClientChannel, ClientChannelState, NoSpliceReason,
	};
	use crate::liquidity::LSPS2ExistingClientBuys;

	fn test_peer(seed: u8) -> PublicKey {
		let secp = Secp256k1::new();
		let mut key = [0u8; 32];
		key[31] = seed.max(1);
		let sk = SecretKey::from_slice(&key).unwrap();
		PublicKey::from_secret_key(&secp, &sk)
	}

	fn coin(id: u8, value_sats: u64) -> ConfirmedCoin {
		ConfirmedCoin {
			outpoint: OutPoint { txid: Txid::from_byte_array([id; 32]), vout: 0 },
			value_sats,
			spliceable: true,
		}
	}

	fn unspliceable_coin(id: u8, value_sats: u64) -> ConfirmedCoin {
		ConfirmedCoin {
			outpoint: OutPoint { txid: Txid::from_byte_array([id; 32]), vout: 0 },
			value_sats,
			spliceable: false,
		}
	}

	fn snapshot_of(
		coins: Vec<ConfirmedCoin>, unconfirmed_change_sats: u64,
	) -> FundingCoinsSnapshot {
		let confirmed_unlocked_sats = coins.iter().map(|c| c.value_sats).sum();
		let confirmed_unlocked_count = coins.len();
		let confirmed_unlocked_largest_sats = coins.iter().map(|c| c.value_sats).max().unwrap_or(0);
		FundingCoinsSnapshot::new(
			FundingCoinsSummary {
				confirmed_unlocked_sats,
				confirmed_unlocked_count,
				confirmed_unlocked_largest_sats,
				unconfirmed_change_sats,
			},
			coins,
		)
	}

	fn ctx_for<'a>(
		snapshot: &'a FundingCoinsSnapshot, now: Instant, live_paid_ids: &'a HashSet<u128>,
		snapshot_epoch: u64, bdk_locked_outpoints: &'a HashSet<OutPoint>,
		bdk_spent_outpoints: &'a HashSet<OutPoint>, policy: AdmissionPolicy,
	) -> ReconcileContext<'a> {
		ReconcileContext {
			snapshot,
			now,
			live_paid_ids,
			snapshot_epoch,
			bdk_locked_outpoints,
			bdk_spent_outpoints,
			policy,
		}
	}

	fn open_req(
		user_channel_id: u128, peer: PublicKey, payment_sats: u64, is_unestablished: bool,
	) -> BuyAdmissionRequest {
		BuyAdmissionRequest {
			user_channel_id,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			payment_size_msat: payment_sats * 1_000,
			base_fee_rate_sat_per_kwu: 250,
			is_unestablished,
			cur_anchor_reserve_sats: 0,
		}
	}

	fn splice_req(
		user_channel_id: u128, peer: PublicKey, payment_sats: u64, is_unestablished: bool,
	) -> BuyAdmissionRequest {
		BuyAdmissionRequest {
			user_channel_id,
			counterparty_node_id: peer,
			kind: BuyFundingKind::Splice,
			payment_size_msat: payment_sats * 1_000,
			base_fee_rate_sat_per_kwu: 250,
			is_unestablished,
			cur_anchor_reserve_sats: 0,
		}
	}

	fn funding_tx(
		user_channel_id: u128, counterparty_node_id: PublicKey, kind: BuyFundingKind,
		jit_sats: u64, is_unestablished: bool, inputs: Vec<OutPoint>, inputs_sats: u64,
		user_splice_id: Option<u128>,
	) -> FundingTransition {
		FundingTransition {
			user_channel_id,
			counterparty_node_id,
			kind,
			jit_sats,
			buffered_fee_rate_sat_per_kwu: buffered_fee_rate_sat_per_kwu(250),
			is_unestablished,
			inputs,
			inputs_sats,
			user_splice_id,
			opening_channel_id: None,
		}
	}

	#[test]
	fn small_pool_established_unpaid_caps_n1_n2_n3_and_500k_20k() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();

		let snap_n1 = snapshot_of(vec![coin(1, 200_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_n1, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let out = res.admit_buy(ctx, splice_req(1, test_peer(1), 100_000, false));
		assert_eq!(out.result.unwrap().len(), 1);

		let snap_n2 = snapshot_of(vec![coin(1, 100_000), coin(2, 100_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_n2, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let out1 = res.admit_buy(ctx, splice_req(1, test_peer(1), 150_000, false));
		assert_eq!(out1.result.unwrap().len(), 2);
		let out2 = res.admit_buy(ctx, splice_req(2, test_peer(2), 50_000, false));
		assert_eq!(out2.result, Err(BuyAdmissionRejection::InsufficientConfirmedCoins));

		let snap_n3 = snapshot_of(vec![coin(1, 100_000), coin(2, 100_000), coin(3, 100_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_n3, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let out_k3 = res.admit_buy(ctx, splice_req(1, test_peer(1), 250_000, false));
		assert_eq!(out_k3.result.unwrap().len(), 3);

		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_n3, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert_eq!(
			res.admit_buy(ctx, splice_req(1, test_peer(1), 50_000, false)).result.unwrap().len(),
			1
		);
		assert_eq!(
			res.admit_buy(ctx, splice_req(2, test_peer(2), 50_000, false)).result.unwrap().len(),
			1
		);
		assert_eq!(
			res.admit_buy(ctx, splice_req(3, test_peer(3), 50_000, false)).result,
			Err(BuyAdmissionRejection::EstablishedUnpaidPoolCapReached)
		);

		let snap_skew = snapshot_of(vec![coin(1, 500_000), coin(2, 20_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_skew, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let out1 = res.admit_buy(ctx, splice_req(1, test_peer(1), 100_000, false));
		assert_eq!(out1.result.unwrap()[0].value_sats, 500_000);
		let out2 = res.admit_buy(ctx, splice_req(2, test_peer(2), 100_000, false));
		assert_eq!(out2.result, Err(BuyAdmissionRejection::InsufficientConfirmedCoins));
	}

	fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
		if items.len() <= 1 {
			return vec![items.to_vec()];
		}
		let mut out = Vec::new();
		for i in 0..items.len() {
			let mut rest = items.to_vec();
			let head = rest.remove(i);
			for mut tail in permutations(&rest) {
				let mut perm = Vec::with_capacity(items.len());
				perm.push(head.clone());
				perm.append(&mut tail);
				out.push(perm);
			}
		}
		out
	}

	#[test]
	fn order_independence_over_all_payment_arrival_permutations() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let token_policy = AdmissionPolicy { require_token: true, ..AdmissionPolicy::default() };

		let cases: Vec<(Vec<ConfirmedCoin>, Vec<(u128, u64)>)> = vec![
			(vec![coin(1, 500_000), coin(2, 100_000)], vec![(1, 400_000), (2, 90_000)]),
			(
				vec![coin(1, 500_000), coin(2, 500_000), coin(3, 100_000)],
				vec![(1, 400_000), (2, 400_000), (3, 90_000)],
			),
			(
				vec![coin(1, 250_000), coin(2, 250_000), coin(3, 250_000)],
				vec![(1, 200_000), (2, 200_000), (3, 200_000)],
			),
		];

		for (coins, buys) in cases {
			let snap = snapshot_of(coins.clone(), 0);
			let mut base_res = BuyReservations::new();

			for &(buy_id, sats) in &buys {
				let out = base_res.admit_buy(
					ctx_for(&snap, now, &empty_u128, 0, &empty_ops, &empty_ops, token_policy),
					splice_req(buy_id, test_peer(buy_id as u8), sats, false),
				);
				assert!(
					out.result.is_ok(),
					"buy {} failed unpaid admission: {:?}",
					buy_id,
					out.result
				);
			}

			for order in permutations(&buys) {
				let mut res = base_res.clone();
				let mut wallet_pool = snap.confirmed_unlocked_desc.clone();
				let mut live = HashSet::new();
				for (buy_id, sats) in order {
					let cur_snap = snapshot_of(wallet_pool.clone(), 0);
					let out = res.promote_or_insert_paid(
						ctx_for(
							&cur_snap,
							now,
							&live,
							res.promotion_epoch(),
							&empty_ops,
							&empty_ops,
							token_policy,
						),
						splice_req(buy_id, test_peer(buy_id as u8), sats, false),
					);
					assert!(
						matches!(out.result, Ok(PromoteResult::Pinned(_))),
						"buy {} failed promote in arrival order: {:?}",
						buy_id,
						out.result
					);
					live.insert(buy_id);

					let excluded = res.other_reserved_outpoints(Some(buy_id));
					let mut spendable: Vec<ConfirmedCoin> = wallet_pool
						.iter()
						.copied()
						.filter(|c| !excluded.contains(&c.outpoint))
						.collect();
					let buffered_rate = buffered_fee_rate_sat_per_kwu(250);
					let (spent, _) = select_largest_first(
						&mut spendable,
						None,
						BuyFundingKind::Splice,
						sats,
						buffered_rate,
					)
					.expect("pinned spend must succeed regardless of arrival order");
					remove_outpoints(&mut wallet_pool, &spent);
					res.release(buy_id);
					live.remove(&buy_id);
				}
			}
		}
	}

	#[test]
	fn promotion_prioritizes_paid_buy_over_disrupted_unpaid_siblings() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let cold_policy = AdmissionPolicy::default();

		let snap_both = snapshot_of(vec![coin(1, 500_000), coin(2, 100_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_both, now, &empty_u128, 0, &empty_ops, &empty_ops, cold_policy);
		assert_eq!(
			res.admit_buy(ctx, open_req(1, test_peer(1), 400_000, true)).result.unwrap(),
			vec![coin(1, 500_000)]
		);
		assert_eq!(
			res.admit_buy(ctx, open_req(2, test_peer(2), 90_000, true)).result.unwrap(),
			vec![coin(2, 100_000)]
		);
		let snap_one = snapshot_of(vec![coin(1, 500_000)], 0);
		let ctx_p = ctx_for(
			&snap_one,
			now,
			&empty_u128,
			res.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			cold_policy,
		);
		assert_eq!(
			res.promote_or_insert_paid(ctx_p, open_req(1, test_peer(1), 400_000, true)).result,
			Ok(PromoteResult::Pinned(vec![coin(1, 500_000)]))
		);
		assert!(res.get(2).is_none());

		let est_policy =
			AdmissionPolicy { established_channels_exist: true, ..AdmissionPolicy::default() };
		let eight_coins: Vec<ConfirmedCoin> = (1..=8u8).map(|i| coin(i, 500_000)).collect();
		let snap_eight = snapshot_of(eight_coins.clone(), 0);
		let mut res_b = BuyReservations::new();
		let ctx_8 = ctx_for(&snap_eight, now, &empty_u128, 0, &empty_ops, &empty_ops, est_policy);
		let a_pin =
			res_b.admit_buy(ctx_8, open_req(1, test_peer(1), 100_000, true)).result.unwrap();
		let b_pin =
			res_b.admit_buy(ctx_8, open_req(2, test_peer(2), 100_000, true)).result.unwrap();
		let snap_seven = snapshot_of(
			eight_coins.into_iter().filter(|c| c.outpoint != b_pin[0].outpoint).collect(),
			0,
		);
		let ctx_7 = ctx_for(
			&snap_seven,
			now,
			&empty_u128,
			res_b.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			est_policy,
		);
		assert_eq!(
			res_b.promote_or_insert_paid(ctx_7, open_req(1, test_peer(1), 100_000, true)).result,
			Ok(PromoteResult::Pinned(a_pin))
		);
		assert!(res_b.get(2).is_none());

		let snap_three = snapshot_of(vec![coin(1, 500_000), coin(2, 500_000), coin(3, 500_000)], 0);
		let mut res_c = BuyReservations::new();
		let ctx_3 = ctx_for(&snap_three, now, &empty_u128, 0, &empty_ops, &empty_ops, cold_policy);
		let pin_a =
			res_c.admit_buy(ctx_3, splice_req(1, test_peer(1), 200_000, false)).result.unwrap();
		let pin_b =
			res_c.admit_buy(ctx_3, splice_req(2, test_peer(2), 200_000, false)).result.unwrap();
		let snap_remaining = snapshot_of(
			snap_three
				.confirmed_unlocked_desc
				.iter()
				.copied()
				.filter(|c| c.outpoint != pin_a[0].outpoint && c.outpoint != pin_b[0].outpoint)
				.collect(),
			0,
		);
		let ctx_rem = ctx_for(
			&snap_remaining,
			now,
			&empty_u128,
			res_c.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			cold_policy,
		);
		assert_eq!(
			res_c
				.promote_or_insert_paid(ctx_rem, splice_req(1, test_peer(1), 200_000, false))
				.result,
			Ok(PromoteResult::Pinned(snap_remaining.confirmed_unlocked_desc.clone()))
		);
		assert!(res_c.get(2).is_none());

		let token_policy = AdmissionPolicy { require_token: true, ..AdmissionPolicy::default() };
		let snap_four = snapshot_of(
			vec![coin(1, 500_000), coin(2, 500_000), coin(3, 500_000), coin(4, 500_000)],
			0,
		);
		let mut res_shrink = BuyReservations::new();
		let ctx_4 = ctx_for(&snap_four, now, &empty_u128, 0, &empty_ops, &empty_ops, token_policy);
		assert_eq!(
			res_shrink
				.admit_buy(ctx_4, splice_req(1, test_peer(1), 1_900_000, false))
				.result
				.unwrap()
				.len(),
			4
		);
		let shrunk = res_shrink
			.promote_or_insert_paid(ctx_4, splice_req(1, test_peer(1), 100_000, false))
			.result
			.unwrap();
		assert!(matches!(shrunk, PromoteResult::Pinned(ref coins) if coins.len() == 1));
		let mut live_shrink = HashSet::new();
		live_shrink.insert(1);
		let ctx_4_after = ctx_for(
			&snap_four,
			now,
			&live_shrink,
			res_shrink.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			token_policy,
		);
		assert!(res_shrink
			.compute_quoted_max_payment_msat(
				ctx_4_after,
				QuoteRequest {
					counterparty_node_id: test_peer(2),
					kind: BuyFundingKind::Splice,
					min_payment_size_msat: 10_000_000,
					max_payment_size_msat: 1_000_000_000,
					base_fee_rate_sat_per_kwu: 250,
					is_unestablished: false,
					cur_anchor_reserve_sats: 0,
				},
			)
			.is_some());
	}

	#[test]
	fn splice_or_fail_wait_for_and_unspliceable_coin_handling() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();

		let ch_id = ChannelId([7u8; 32]);
		let non_spliceable_channel = ClientChannel {
			channel_id: ch_id,
			channel_value_sats: 100_000,
			outbound_splice_min_depth_is_zero: true,
			has_negotiated_splice: false,
			state: ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: 50_000_000,
				outbound_htlcs_msat: 0,
			},
		};
		let fail_plan = plan_jit_liquidity(
			false,
			false,
			LSPS2ExistingClientBuys::SpliceOrFail,
			10_000_000,
			&[non_spliceable_channel],
		);
		assert_eq!(fail_plan, JitLiquidityPlan::FailBack(NoSpliceReason::ClientLacksSplicing));
		assert_eq!(BuyFundingKind::from_plan(fail_plan, 25_000), None);

		let pending_channel = ClientChannel {
			channel_id: ch_id,
			channel_value_sats: 100_000,
			outbound_splice_min_depth_is_zero: true,
			has_negotiated_splice: false,
			state: ClientChannelState::Pending { max_htlc_value_in_flight_msat: Some(500_000_000) },
		};
		let wait_plan = plan_jit_liquidity(
			true,
			false,
			LSPS2ExistingClientBuys::SpliceOrFail,
			10_000_000,
			&[pending_channel],
		);
		assert_eq!(wait_plan, JitLiquidityPlan::WaitFor(ch_id));
		let wait_kind = BuyFundingKind::from_plan(wait_plan, 25_000).unwrap();
		assert_eq!(wait_kind, BuyFundingKind::Splice);
		assert_eq!(wait_kind.additional_anchor_reserve_sats(), 0);

		let snap = snapshot_of(vec![unspliceable_coin(1, 500_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);

		let splice_quote = res.compute_quoted_max_payment_msat(
			ctx,
			QuoteRequest {
				counterparty_node_id: test_peer(1),
				kind: BuyFundingKind::Splice,
				min_payment_size_msat: 10_000_000,
				max_payment_size_msat: 400_000_000,
				base_fee_rate_sat_per_kwu: 250,
				is_unestablished: false,
				cur_anchor_reserve_sats: 0,
			},
		);
		assert_eq!(splice_quote, None);
		assert_eq!(
			res.admit_buy(ctx, splice_req(1, test_peer(1), 100_000, false)).result,
			Err(BuyAdmissionRejection::InsufficientConfirmedCoins)
		);

		let open_quote = res.compute_quoted_max_payment_msat(
			ctx,
			QuoteRequest {
				counterparty_node_id: test_peer(1),
				kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
				min_payment_size_msat: 10_000_000,
				max_payment_size_msat: 400_000_000,
				base_fee_rate_sat_per_kwu: 250,
				is_unestablished: false,
				cur_anchor_reserve_sats: 0,
			},
		);
		assert_eq!(open_quote, Some(400_000_000));
		assert_eq!(
			res.admit_buy(ctx, open_req(1, test_peer(1), 100_000, false)).result.unwrap()[0]
				.outpoint,
			unspliceable_coin(1, 500_000).outpoint
		);

		let mut live = HashSet::new();
		live.insert(1);
		let ctx_paid =
			ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		assert_eq!(
			res.promote_or_insert_paid(ctx_paid, splice_req(1, test_peer(1), 100_000, false))
				.result,
			Err(BuyAdmissionRejection::InsufficientConfirmedCoins)
		);
		assert_eq!(res.get(1).unwrap().stage, ReservationStage::PaidInFlight);
		let ctx_after =
			ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		assert_eq!(
			res.admit_buy(ctx_after, open_req(2, test_peer(2), 50_000, false)).result,
			Err(BuyAdmissionRejection::PaidShortfall)
		);
		assert_eq!(
			res.compute_quoted_max_payment_msat(
				ctx_after,
				QuoteRequest {
					counterparty_node_id: test_peer(2),
					kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
					min_payment_size_msat: 10_000_000,
					max_payment_size_msat: 400_000_000,
					base_fee_rate_sat_per_kwu: 250,
					is_unestablished: false,
					cur_anchor_reserve_sats: 0,
				},
			),
			None
		);

		let mut res_late = BuyReservations::new();
		let mut live_late = HashSet::new();
		live_late.insert(99);
		let ctx_late = ctx_for(&snap, now, &live_late, 0, &empty_ops, &empty_ops, policy);
		assert_eq!(
			res_late
				.promote_or_insert_paid(ctx_late, splice_req(99, test_peer(9), 100_000, false))
				.result,
			Err(BuyAdmissionRejection::InsufficientConfirmedCoins)
		);
		assert_eq!(res_late.get(99).unwrap().stage, ReservationStage::PaidInFlight);
		let ctx_late_after = ctx_for(
			&snap,
			now,
			&live_late,
			res_late.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			policy,
		);
		assert_eq!(
			res_late.admit_buy(ctx_late_after, open_req(100, test_peer(10), 50_000, false)).result,
			Err(BuyAdmissionRejection::PaidShortfall)
		);

		let snap_mixed = snapshot_of(vec![unspliceable_coin(1, 500_000), coin(2, 300_000)], 0);
		let mut res_repin = BuyReservations::new();
		let ctx_mixed = ctx_for(&snap_mixed, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert_eq!(
			res_repin
				.admit_buy(ctx_mixed, open_req(1, test_peer(1), 100_000, false))
				.result
				.unwrap(),
			vec![unspliceable_coin(1, 500_000)]
		);
		assert_eq!(
			res_repin
				.promote_or_insert_paid(ctx_mixed, splice_req(1, test_peer(1), 100_000, false))
				.result,
			Ok(PromoteResult::Pinned(vec![coin(2, 300_000)]))
		);
	}

	#[test]
	fn budget_filtered_unestablished_cap_and_75_percent_established_share() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy =
			AdmissionPolicy { established_channels_exist: true, ..AdmissionPolicy::default() };

		let mut default_split = vec![coin(1, 5_000_000)];
		for i in 2..=11u8 {
			default_split.push(coin(i, 500_000));
		}
		let snap_split = snapshot_of(default_split, 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_split, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let admitted = res.admit_buy(ctx, open_req(1, test_peer(1), 200_000, true)).result.unwrap();
		assert_eq!(admitted.len(), 1);
		assert_eq!(admitted[0].value_sats, 500_000);
		assert_eq!(res.get(1).unwrap().max_coin_value_sats, Some(2_500_000));

		let cold_policy = AdmissionPolicy::default();
		let snap_cold = snapshot_of(vec![coin(99, 500_000)], 0);
		let mut res_cold = BuyReservations::new();
		let mut live_cold = HashSet::new();
		let ctx_cold = ctx_for(&snap_cold, now, &live_cold, 0, &empty_ops, &empty_ops, cold_policy);
		assert!(matches!(
			res_cold
				.promote_or_insert_paid(ctx_cold, open_req(1, test_peer(1), 200_000, true))
				.result,
			Ok(PromoteResult::Pinned(_))
		));
		assert_eq!(res_cold.get(1).unwrap().max_coin_value_sats, None);
		live_cold.insert(1);
		let ctx_re = ctx_for(
			&snap_split,
			now,
			&live_cold,
			res_cold.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			policy,
		);
		let rec_re = res_cold.reconcile_mut(ctx_re);
		assert!(!rec_re.paid_shortfall);
		assert_eq!(res_cold.get(1).unwrap().allocated_coins[0].value_sats, 500_000);
		assert_eq!(res_cold.get(1).unwrap().max_coin_value_sats, Some(2_500_000));

		let snap_eq = snapshot_of(
			vec![coin(1, 1_000_000), coin(2, 1_000_000), coin(3, 1_000_000), coin(4, 1_000_000)],
			0,
		);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_eq, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert!(res.admit_buy(ctx, open_req(1, test_peer(1), 800_000, true)).result.is_ok());
		assert_eq!(
			res.admit_buy(ctx, open_req(2, test_peer(2), 800_000, true)).result,
			Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
		);
		let est_quote = res.compute_quoted_max_payment_msat(
			ctx,
			QuoteRequest {
				counterparty_node_id: test_peer(10),
				kind: BuyFundingKind::Splice,
				min_payment_size_msat: 10_000_000,
				max_payment_size_msat: 2_900_000_000,
				base_fee_rate_sat_per_kwu: 250,
				is_unestablished: false,
				cur_anchor_reserve_sats: 0,
			},
		);
		assert_eq!(est_quote, Some(2_900_000_000));

		let mut live = HashSet::new();
		live.insert(1);
		let buy1_op = res.get(1).unwrap().allocated_coins[0].outpoint;
		res.transition_to_funding(funding_tx(
			1,
			test_peer(1),
			BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			800_000,
			true,
			vec![buy1_op],
			1_000_000,
			None,
		));
		let mut locked = HashSet::new();
		locked.insert(buy1_op);
		let snap_eq_after_lock = snapshot_of(
			snap_eq
				.confirmed_unlocked_desc
				.iter()
				.copied()
				.filter(|c| c.outpoint != buy1_op)
				.collect(),
			0,
		);
		let ctx_funding = ctx_for(
			&snap_eq_after_lock,
			now,
			&live,
			res.promotion_epoch(),
			&locked,
			&empty_ops,
			policy,
		);
		assert_eq!(
			res.admit_buy(ctx_funding, open_req(2, test_peer(2), 500_000, true)).result,
			Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
		);
		assert_eq!(
			res.promote_or_insert_paid(ctx_funding, open_req(2, test_peer(2), 500_000, true))
				.result,
			Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
		);
		assert_eq!(
			res.compute_quoted_max_payment_msat(
				ctx_funding,
				QuoteRequest {
					counterparty_node_id: test_peer(2),
					kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
					min_payment_size_msat: 10_000_000,
					max_payment_size_msat: 500_000_000,
					base_fee_rate_sat_per_kwu: 250,
					is_unestablished: true,
					cur_anchor_reserve_sats: 0,
				},
			),
			None
		);

		let snap_skew = snapshot_of(
			vec![coin(1, 3_000_000), coin(2, 100_000), coin(3, 100_000), coin(4, 100_000)],
			0,
		);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap_skew, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let chosen = res.admit_buy(ctx, open_req(1, test_peer(1), 50_000, true)).result.unwrap();
		assert_eq!(chosen.len(), 1);
		assert_eq!(chosen[0].value_sats, 100_000);
		assert_eq!(
			res.admit_buy(ctx, open_req(2, test_peer(2), 50_000, true)).result,
			Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
		);
		let est_skew_chosen =
			res.admit_buy(ctx, splice_req(3, test_peer(10), 3_150_000, false)).result.unwrap();
		assert_eq!(est_skew_chosen.len(), 3);
		assert_eq!(est_skew_chosen.iter().map(|c| c.value_sats).sum::<u64>(), 3_200_000);

		let snap_small =
			snapshot_of(vec![coin(1, 1_000_000), coin(2, 1_000_000), coin(3, 1_000_000)], 0);
		let res = BuyReservations::new();
		let ctx = ctx_for(&snap_small, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert_eq!(
			res.compute_quoted_max_payment_msat(
				ctx,
				QuoteRequest {
					counterparty_node_id: test_peer(1),
					kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
					min_payment_size_msat: 10_000_000,
					max_payment_size_msat: 500_000_000,
					base_fee_rate_sat_per_kwu: 250,
					is_unestablished: true,
					cur_anchor_reserve_sats: 0,
				},
			),
			None
		);
	}

	#[test]
	fn token_gated_zero_fee_peer_and_open_access_unestablished_fail_back() {
		let now = Instant::now();
		let empty_ops = HashSet::new();

		assert_eq!(compute_opening_fee(100_000_000, 0, 0), Some(0));
		let token_policy = AdmissionPolicy {
			require_token: true,
			established_channels_exist: true,
			..AdmissionPolicy::default()
		};
		let snap_two = snapshot_of(vec![coin(1, 500_000), coin(2, 500_000)], 0);
		let mut res = BuyReservations::new();
		let mut live = HashSet::new();
		let peer = test_peer(1);
		for buy_id in [1u128, 2u128] {
			let ctx = ctx_for(
				&snap_two,
				now,
				&live,
				res.promotion_epoch(),
				&empty_ops,
				&empty_ops,
				token_policy,
			);
			assert!(res.admit_buy(ctx, splice_req(buy_id, peer, 200_000, true)).result.is_ok());
		}
		for buy_id in [1u128, 2u128] {
			let ctx = ctx_for(
				&snap_two,
				now,
				&live,
				res.promotion_epoch(),
				&empty_ops,
				&empty_ops,
				token_policy,
			);
			assert!(matches!(
				res.promote_or_insert_paid(ctx, splice_req(buy_id, peer, 200_000, true)).result,
				Ok(PromoteResult::Pinned(_))
			));
			live.insert(buy_id);
		}
		assert!(res.get(1).is_some() && res.get(2).is_some());

		let open_policy =
			AdmissionPolicy { established_channels_exist: true, ..AdmissionPolicy::default() };
		let snap_four = snapshot_of(
			vec![coin(1, 500_000), coin(2, 500_000), coin(3, 500_000), coin(4, 500_000)],
			0,
		);
		let mut res_sup = BuyReservations::new();
		let empty_u128 = HashSet::new();
		let ctx_sup = ctx_for(&snap_four, now, &empty_u128, 0, &empty_ops, &empty_ops, open_policy);
		assert!(res_sup.admit_buy(ctx_sup, open_req(1, peer, 100_000, true)).result.is_ok());
		assert!(res_sup.admit_buy(ctx_sup, open_req(2, peer, 100_000, true)).result.is_ok());
		assert!(res_sup.get(1).is_none() && res_sup.get(2).is_some());
		assert!(matches!(
			res_sup.promote_or_insert_paid(ctx_sup, open_req(1, peer, 100_000, true)).result,
			Ok(PromoteResult::Pinned(_))
		));
		assert!(res_sup.get(1).is_some() && res_sup.get(2).is_none());

		let mut res = BuyReservations::new();
		let mut live = HashSet::new();
		let ctx = ctx_for(&snap_four, now, &live, 0, &empty_ops, &empty_ops, open_policy);
		assert!(matches!(
			res.promote_or_insert_paid(ctx, open_req(1, peer, 100_000, true)).result,
			Ok(PromoteResult::Pinned(_))
		));
		assert_eq!(res.get(1).unwrap().max_coin_value_sats, Some(500_000));
		live.insert(1);
		let deadline = now + MAX_WAIT_FOR_PIN_HOLD;
		assert!(res.set_wait_for_deadline_if_absent(1, deadline));

		let snap_four_large = snapshot_of(
			vec![
				coin(11, 2_000_000),
				coin(12, 2_000_000),
				coin(13, 2_000_000),
				coin(14, 2_000_000),
			],
			0,
		);
		let mut res_cap_fail = res.clone();
		let ctx_cap_fail = ctx_for(
			&snap_four_large,
			now,
			&live,
			res_cap_fail.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let cap_fail_out = res_cap_fail.reconcile_mut(ctx_cap_fail);
		assert!(!cap_fail_out.paid_shortfall);
		assert_eq!(cap_fail_out.to_fail_back, vec![(peer, 1)]);
		assert!(res_cap_fail.get(1).is_none());

		let ctx_grown = ctx_for(
			&snap_four_large,
			now,
			&live,
			res.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let grown_out = res.promote_or_insert_paid(ctx_grown, open_req(1, peer, 100_000, true));
		assert!(matches!(grown_out.result, Ok(PromoteResult::Pinned(_))));
		assert!(grown_out.to_fail_back.is_empty());
		assert_eq!(res.get(1).unwrap().wait_for_deadline, Some(deadline));

		let ctx2 = ctx_for(
			&snap_four,
			now,
			&live,
			res.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		assert_eq!(
			res.promote_or_insert_paid(ctx2, open_req(2, peer, 100_000, true)).result,
			Err(BuyAdmissionRejection::PeerPaidCapReached)
		);

		let snap_large_only = snapshot_of(vec![coin(9, 2_000_000)], 0);
		let ctx3 = ctx_for(
			&snap_large_only,
			now,
			&live,
			res.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let outcome = res.reconcile_mut(ctx3);
		assert!(!outcome.paid_shortfall);
		assert_eq!(outcome.to_fail_back, vec![(peer, 1)]);
		assert!(res.get(1).is_none());

		let mut res_short = BuyReservations::new();
		let mut live_short = HashSet::new();
		let ctx_seed =
			ctx_for(&snap_four, now, &live_short, 0, &empty_ops, &empty_ops, open_policy);
		assert!(matches!(
			res_short
				.promote_or_insert_paid(ctx_seed, splice_req(10, test_peer(2), 400_000, false))
				.result,
			Ok(PromoteResult::Pinned(_))
		));
		live_short.insert(10);
		let snap_empty = snapshot_of(vec![coin(99, 10_000)], 0);
		let ctx_empty = ctx_for(
			&snap_empty,
			now,
			&live_short,
			res_short.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let out_short = res_short.admit_buy(ctx_empty, splice_req(11, test_peer(3), 5_000, false));
		assert_eq!(out_short.result, Err(BuyAdmissionRejection::PaidShortfall));

		let mut res_recov = BuyReservations::new();
		let mut live_recov = HashSet::new();
		let ctx_r0 = ctx_for(&snap_four, now, &live_recov, 0, &empty_ops, &empty_ops, open_policy);
		assert!(matches!(
			res_recov.promote_or_insert_paid(ctx_r0, open_req(1, peer, 100_000, true)).result,
			Ok(PromoteResult::Pinned(_))
		));
		live_recov.insert(1);
		let snap_zero = snapshot_of(vec![], 0);
		let ctx_r_empty = ctx_for(
			&snap_zero,
			now,
			&live_recov,
			res_recov.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let r_empty = res_recov.reconcile_mut(ctx_r_empty);
		assert!(r_empty.paid_shortfall);
		let ctx_r_back = ctx_for(
			&snap_four,
			now,
			&live_recov,
			res_recov.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		let r_back = res_recov.reconcile_mut(ctx_r_back);
		assert!(!r_back.paid_shortfall);
		assert!(r_back.to_fail_back.is_empty());
		assert_eq!(res_recov.get(1).unwrap().allocated_coins.len(), 1);
		assert_eq!(res_recov.get(1).unwrap().max_coin_value_sats, Some(500_000));

		// Over-budget unestablished promotion fails back without triggering global shortfall.
		let snap_four_1m = snapshot_of(
			vec![coin(1, 1_000_000), coin(2, 1_000_000), coin(3, 1_000_000), coin(4, 1_000_000)],
			0,
		);
		let mut res_ob = BuyReservations::new();
		let mut live_ob = HashSet::new();
		for i in 1..=3u128 {
			let ctx_ob = ctx_for(
				&snap_four_1m,
				now,
				&live_ob,
				res_ob.promotion_epoch(),
				&empty_ops,
				&empty_ops,
				open_policy,
			);
			assert!(matches!(
				res_ob
					.promote_or_insert_paid(
						ctx_ob,
						splice_req(i, test_peer(i as u8), 800_000, false)
					)
					.result,
				Ok(PromoteResult::Pinned(_))
			));
			live_ob.insert(i);
		}
		let ctx_ob = ctx_for(
			&snap_four_1m,
			now,
			&live_ob,
			res_ob.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			open_policy,
		);
		assert_eq!(
			res_ob
				.promote_or_insert_paid(ctx_ob, open_req(9, test_peer(9), 1_500_000, true))
				.result,
			Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
		);
		assert!(res_ob.get(9).is_none());
		assert!(res_ob
			.admit_buy(ctx_ob, splice_req(10, test_peer(10), 100_000, false))
			.result
			.is_ok());

		for order in [[(1u128, 1u8), (2, 2)], [(2, 2), (1, 1)]] {
			let eight: Vec<ConfirmedCoin> = (1..=8u8).map(|i| coin(i, 500_000)).collect();
			let snap_8 = snapshot_of(eight.clone(), 0);
			let mut r_ord = BuyReservations::new();
			let mut live_ord = HashSet::new();
			let ctx_8 = ctx_for(&snap_8, now, &live_ord, 0, &empty_ops, &empty_ops, open_policy);
			let p1 =
				r_ord.admit_buy(ctx_8, open_req(1, test_peer(1), 100_000, true)).result.unwrap();
			let p2 =
				r_ord.admit_buy(ctx_8, open_req(2, test_peer(2), 100_000, true)).result.unwrap();
			let mut four_map: HashMap<OutPoint, ConfirmedCoin> =
				[(p1[0].outpoint, p1[0]), (p2[0].outpoint, p2[0])].into_iter().collect();
			for c in eight {
				if four_map.len() == 4 {
					break;
				}
				four_map.entry(c.outpoint).or_insert(c);
			}
			let snap_4 = snapshot_of(four_map.into_values().collect(), 0);

			let (first_id, first_seed) = order[0];
			let (second_id, second_seed) = order[1];
			let ctx_first = ctx_for(
				&snap_4,
				now,
				&live_ord,
				r_ord.promotion_epoch(),
				&empty_ops,
				&empty_ops,
				open_policy,
			);
			assert!(matches!(
				r_ord
					.promote_or_insert_paid(
						ctx_first,
						open_req(first_id, test_peer(first_seed), 100_000, true)
					)
					.result,
				Ok(PromoteResult::Pinned(_))
			));
			live_ord.insert(first_id);
			let ctx_second = ctx_for(
				&snap_4,
				now,
				&live_ord,
				r_ord.promotion_epoch(),
				&empty_ops,
				&empty_ops,
				open_policy,
			);
			assert_eq!(
				r_ord
					.promote_or_insert_paid(
						ctx_second,
						open_req(second_id, test_peer(second_seed), 100_000, true),
					)
					.result,
				Err(BuyAdmissionRejection::UnestablishedBudgetExhausted)
			);
		}
	}

	#[test]
	fn epoch_guard_reaps_stale_paid_buys_and_keeps_newer_promotions() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();
		let snap = snapshot_of(vec![coin(1, 500_000)], 0);
		let mut res = BuyReservations::new();

		let stale_epoch = res.promotion_epoch();
		let ctx = ctx_for(&snap, now, &empty_u128, stale_epoch, &empty_ops, &empty_ops, policy);
		assert!(matches!(
			res.promote_or_insert_paid(ctx, splice_req(1, test_peer(1), 100_000, false)).result,
			Ok(PromoteResult::Pinned(_))
		));
		assert!(res.promotion_epoch() > stale_epoch);

		let ctx_stale =
			ctx_for(&snap, now, &empty_u128, stale_epoch, &empty_ops, &empty_ops, policy);
		let _ = res.reconcile_mut(ctx_stale);
		assert!(res.get(1).is_some());

		let ctx_fresh =
			ctx_for(&snap, now, &empty_u128, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		let _ = res.reconcile_mut(ctx_fresh);
		assert!(res.get(1).is_none());
	}

	#[test]
	fn funding_stage_demotion_preserves_deadline_and_bumps_epoch_and_get_info_is_read_only() {
		let now = Instant::now();
		let policy = AdmissionPolicy::default();
		let snap = snapshot_of(vec![coin(1, 500_000), coin(2, 500_000)], 0);
		let mut res = BuyReservations::new();
		let mut live = HashSet::new();
		let empty_ops = HashSet::new();

		let ctx = ctx_for(&snap, now, &live, 0, &empty_ops, &empty_ops, policy);
		assert!(matches!(
			res.promote_or_insert_paid(ctx, splice_req(1, test_peer(1), 200_000, false)).result,
			Ok(PromoteResult::Pinned(_))
		));
		live.insert(1);
		let deadline = now + MAX_WAIT_FOR_PIN_HOLD;
		assert!(res.set_wait_for_deadline_if_absent(1, deadline));
		let ch1 = ChannelId([1u8; 32]);
		let ch2 = ChannelId([2u8; 32]);
		assert!(res.set_opening_channel_id(1, ch1));
		assert!(res.release_if_opening_channel(1, ch2).is_none());
		assert!(res.get(1).is_some());

		let ctx2 =
			ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		assert!(res.admit_buy(ctx2, splice_req(2, test_peer(2), 200_000, false)).result.is_ok());

		let buy1_op = res.get(1).unwrap().allocated_coins[0].outpoint;
		let buy2_op = res.get(2).unwrap().allocated_coins[0].outpoint;
		assert_ne!(buy1_op, buy2_op);

		res.transition_to_funding(funding_tx(
			1,
			test_peer(1),
			BuyFundingKind::Splice,
			200_000,
			false,
			vec![buy1_op],
			500_000,
			Some(42),
		));
		assert_eq!(res.get(1).unwrap().wait_for_deadline, Some(deadline));

		let snap_after_lock = snapshot_of(
			snap.confirmed_unlocked_desc
				.iter()
				.copied()
				.filter(|c| c.outpoint != buy1_op)
				.collect(),
			0,
		);
		let mut locked = HashSet::new();
		locked.insert(buy1_op);
		let ctx_locked = ctx_for(
			&snap_after_lock,
			now,
			&live,
			res.promotion_epoch(),
			&locked,
			&empty_ops,
			policy,
		);

		assert_eq!(
			res.promote_or_insert_paid(ctx_locked, splice_req(1, test_peer(1), 200_000, false))
				.result,
			Ok(PromoteResult::AlreadyFunding)
		);
		assert!(res.other_reserved_outpoints(Some(2)).contains(&buy1_op));

		let before_get_info = res.clone();
		let _ = res.compute_quoted_max_payment_msat(
			ctx_locked,
			QuoteRequest {
				counterparty_node_id: test_peer(3),
				kind: BuyFundingKind::Splice,
				min_payment_size_msat: 10_000_000,
				max_payment_size_msat: 500_000_000,
				base_fee_rate_sat_per_kwu: 250,
				is_unestablished: false,
				cur_anchor_reserve_sats: 0,
			},
		);
		assert_eq!(res, before_get_info);

		let rec = res.reconcile_mut(ctx_locked);
		assert!(!rec.paid_shortfall);
		assert_eq!(res.get(2).unwrap().allocated_coins[0].outpoint, buy2_op);
		assert!(res.get(1).unwrap().is_funding());

		let epoch_before_direct = res.promotion_epoch();
		let buy1_coin =
			*snap.confirmed_unlocked_desc.iter().find(|c| c.outpoint == buy1_op).unwrap();
		assert!(res.demote_funding_to_paid_in_flight(1, vec![buy1_coin]));
		assert!(res.promotion_epoch() > epoch_before_direct);
		assert_eq!(res.get(1).unwrap().wait_for_deadline, Some(deadline));
		assert_eq!(res.get(1).unwrap().allocated_coins, vec![buy1_coin]);

		res.transition_to_funding(funding_tx(
			1,
			test_peer(1),
			BuyFundingKind::Splice,
			200_000,
			false,
			vec![buy1_op],
			500_000,
			Some(43),
		));
		let epoch_before = res.promotion_epoch();
		let ctx_unlocked = ctx_for(&snap, now, &live, epoch_before, &empty_ops, &empty_ops, policy);
		let rec2 = res.reconcile_mut(ctx_unlocked);
		assert!(!rec2.paid_shortfall);
		assert!(res.promotion_epoch() > epoch_before);
		let r1 = res.get(1).unwrap();
		assert_eq!(r1.stage, ReservationStage::PaidInFlight);
		assert_eq!(r1.wait_for_deadline, Some(deadline));
		assert_eq!(r1.promotion_epoch, res.promotion_epoch());
		assert_eq!(r1.allocated_coins, vec![buy1_coin]);
		assert!(res.release_if_opening_channel(1, ch1).is_some());
		assert!(res.get(1).is_none());

		let snap_two_sizes = snapshot_of(vec![coin(10, 500_000), coin(11, 100_000)], 0);
		let mut res_order = BuyReservations::new();
		let mut live_order = HashSet::new();
		let snap_only_12 = snapshot_of(vec![coin(12, 100_000)], 0);
		let ctx_i = ctx_for(&snap_only_12, now, &live_order, 0, &empty_ops, &empty_ops, policy);
		assert!(matches!(
			res_order
				.promote_or_insert_paid(ctx_i, splice_req(100, test_peer(1), 90_000, false))
				.result,
			Ok(PromoteResult::Pinned(_))
		));
		live_order.insert(100);
		let snap_12_and_10 = snapshot_of(vec![coin(12, 100_000), coin(10, 500_000)], 0);
		let ctx_i2 = ctx_for(
			&snap_12_and_10,
			now,
			&live_order,
			res_order.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			policy,
		);
		assert!(matches!(
			res_order
				.promote_or_insert_paid(ctx_i2, splice_req(200, test_peer(2), 400_000, false))
				.result,
			Ok(PromoteResult::Pinned(_))
		));
		live_order.insert(200);
		res_order.transition_to_funding(funding_tx(
			200,
			test_peer(2),
			BuyFundingKind::Splice,
			400_000,
			false,
			vec![coin(10, 500_000).outpoint],
			500_000,
			Some(50),
		));
		let ctx_demote = ctx_for(
			&snap_two_sizes,
			now,
			&live_order,
			res_order.promotion_epoch(),
			&empty_ops,
			&empty_ops,
			policy,
		);
		let demote_out = res_order.reconcile_mut(ctx_demote);
		assert!(!demote_out.paid_shortfall);
		assert_eq!(res_order.get(200).unwrap().allocated_coins, vec![coin(10, 500_000)]);
		assert_eq!(res_order.get(100).unwrap().allocated_coins, vec![coin(11, 100_000)]);

		let mut res_spent = BuyReservations::new();
		let mut live_spent = HashSet::new();
		live_spent.insert(1);
		res_spent.transition_to_funding(funding_tx(
			1,
			test_peer(1),
			BuyFundingKind::Splice,
			100_000,
			false,
			vec![coin(1, 500_000).outpoint],
			500_000,
			Some(7),
		));
		res_spent.transition_to_funding(funding_tx(
			2,
			test_peer(2),
			BuyFundingKind::Splice,
			100_000,
			false,
			vec![],
			0,
			Some(8),
		));
		let mut spent = HashSet::new();
		spent.insert(coin(1, 500_000).outpoint);
		let empty_snap = snapshot_of(vec![], 0);
		let ctx_spent = ctx_for(
			&empty_snap,
			now,
			&live_spent,
			res_spent.promotion_epoch(),
			&empty_ops,
			&spent,
			policy,
		);
		let _ = res_spent.reconcile_mut(ctx_spent);
		assert!(res_spent.get(1).unwrap().is_funding());
		assert!(res_spent.get(2).is_none());

		let op_policy = AdmissionPolicy {
			channel_over_provisioning_ppm: 1_000_000,
			..AdmissionPolicy::default()
		};
		let snap_op = snapshot_of(vec![coin(1, 150_000)], 0);
		let mut res_op = BuyReservations::new();
		let empty_u128 = HashSet::new();
		let ctx_op = ctx_for(&snap_op, now, &empty_u128, 0, &empty_ops, &empty_ops, op_policy);
		assert_eq!(
			res_op.admit_buy(ctx_op, splice_req(1, test_peer(1), 100_000, false)).result,
			Err(BuyAdmissionRejection::InsufficientConfirmedCoins)
		);
		assert!(res_op
			.admit_buy(ctx_op, splice_req(2, test_peer(1), 70_000, false))
			.result
			.is_ok());
		assert_eq!(res_op.get(2).unwrap().jit_sats, 140_000);
	}

	#[test]
	fn spendable_reserve_floor_rejects_under_reserved_open() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();
		let snap = snapshot_of(vec![coin(1, 120_000)], 0);
		let mut res = BuyReservations::new();
		let ctx = ctx_for(&snap, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);

		assert_eq!(
			res.admit_buy(ctx, open_req(1, test_peer(1), 100_000, false)).result,
			Err(BuyAdmissionRejection::InsufficientSpendableReserve)
		);
		assert_eq!(
			res.promote_or_insert_paid(ctx, open_req(1, test_peer(1), 100_000, false)).result,
			Err(BuyAdmissionRejection::InsufficientSpendableReserve)
		);
		assert!(res.get(1).is_none());

		let snap_with_change = snapshot_of(vec![coin(1, 120_000)], 10_000);
		let ctx_change =
			ctx_for(&snap_with_change, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert!(res
			.admit_buy(ctx_change, open_req(1, test_peer(1), 100_000, false))
			.result
			.is_ok());
	}

	#[test]
	fn per_peer_superseding_immunity_and_coarse_quantization() {
		let now = Instant::now();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();
		let snap = snapshot_of(
			vec![coin(1, 500_000), coin(2, 500_000), coin(3, 500_000), coin(4, 500_000)],
			0,
		);
		let mut res = BuyReservations::new();
		let mut live = HashSet::new();
		let peer = test_peer(1);

		for buy_id in 1..=5u128 {
			let ctx =
				ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
			assert!(res.admit_buy(ctx, splice_req(buy_id, peer, 100_000, false)).result.is_ok());
		}
		assert!(res.get(1).is_none() && res.get(2).is_none());
		assert!(res.get(3).is_some() && res.get(4).is_some() && res.get(5).is_some());

		let ctx = ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		assert!(matches!(
			res.promote_or_insert_paid(ctx, splice_req(3, peer, 100_000, false)).result,
			Ok(PromoteResult::Pinned(_))
		));
		live.insert(3);
		let ctx = ctx_for(&snap, now, &live, res.promotion_epoch(), &empty_ops, &empty_ops, policy);
		assert!(matches!(
			res.promote_or_insert_paid(ctx, splice_req(4, peer, 100_000, false)).result,
			Ok(PromoteResult::Pinned(_))
		));
		live.insert(4);
		let funding_op = res.get(4).unwrap().allocated_coins[0].outpoint;
		res.transition_to_funding(funding_tx(
			4,
			peer,
			BuyFundingKind::Splice,
			100_000,
			false,
			vec![funding_op],
			500_000,
			Some(99),
		));
		let mut locked = HashSet::new();
		locked.insert(funding_op);

		let later = now + DEFAULT_BUY_RESERVATION_TTL + Duration::from_secs(1);
		let snap_after = snapshot_of(
			snap.confirmed_unlocked_desc
				.iter()
				.copied()
				.filter(|c| c.outpoint != funding_op)
				.collect(),
			0,
		);
		let ctx_later =
			ctx_for(&snap_after, later, &live, res.promotion_epoch(), &locked, &empty_ops, policy);
		let _ = res.reconcile_mut(ctx_later);
		assert!(res.get(5).is_none());
		assert!(res.get(3).is_some());
		assert!(res.get(4).is_some());

		assert!(res.admit_buy(ctx_later, splice_req(6, peer, 100_000, false)).result.is_ok());
		assert!(res.admit_buy(ctx_later, splice_req(7, peer, 100_000, false)).result.is_ok());
		assert!(res.get(3).is_some() && res.get(4).is_some());
		assert!(res.get(6).is_none() && res.get(7).is_some());

		assert_eq!(
			quantize_max_payment_msat(1_000_000_000, 5_000_000, 1_000_000_000),
			1_000_000_000
		);
		assert_eq!(quantize_max_payment_msat(220_000_000, 5_000_000, 1_000_000_000), 125_000_000);
		assert_eq!(quantize_max_payment_msat(750_000, 600_000, 1_000_000), 600_000);
	}

	#[test]
	fn quote_binary_search_reserve_sums_and_fee_math() {
		let now = Instant::now();
		let empty_u128 = HashSet::new();
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy::default();

		assert_eq!(buffered_fee_rate_sat_per_kwu(250), 375);
		assert_eq!(buffered_fee_rate_sat_per_kwu(251), 377);
		assert_eq!(buffered_fee_rate_sat_per_kwu(MAX_FEERATE_SATS_PER_KW), MAX_FEERATE_SATS_PER_KW);
		assert_eq!(
			tx_fee_sats(BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 }, 1, 375),
			231
		);
		assert_eq!(tx_fee_sats(BuyFundingKind::Splice, 1, 375), 387);

		let snap_300k = snapshot_of(vec![coin(1, 300_000)], 0);
		let res = BuyReservations::new();
		let ctx_300k = ctx_for(&snap_300k, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		assert_eq!(
			res.compute_quoted_max_payment_msat(
				ctx_300k,
				QuoteRequest {
					counterparty_node_id: test_peer(1),
					kind: BuyFundingKind::Splice,
					min_payment_size_msat: 10_000_000,
					max_payment_size_msat: 400_000_000,
					base_fee_rate_sat_per_kwu: 250,
					is_unestablished: false,
					cur_anchor_reserve_sats: 0,
				},
			),
			Some(200_000_000)
		);

		let snap_140k = snapshot_of(vec![coin(1, 140_000)], 0);
		let mut res_cur = BuyReservations::new();
		let ctx_140k = ctx_for(&snap_140k, now, &empty_u128, 0, &empty_ops, &empty_ops, policy);
		let mut req_cur = splice_req(1, test_peer(1), 100_000, false);
		req_cur.cur_anchor_reserve_sats = 50_000;
		assert_eq!(
			res_cur.admit_buy(ctx_140k, req_cur).result,
			Err(BuyAdmissionRejection::InsufficientSpendableReserve)
		);
		req_cur.cur_anchor_reserve_sats = 0;
		assert!(res_cur.admit_buy(ctx_140k, req_cur).result.is_ok());

		let snap_two_100k = snapshot_of(vec![coin(1, 100_000), coin(2, 100_000)], 0);
		let token_policy = AdmissionPolicy { require_token: true, ..AdmissionPolicy::default() };
		let mut res_sib = BuyReservations::new();
		let ctx_sib =
			ctx_for(&snap_two_100k, now, &empty_u128, 0, &empty_ops, &empty_ops, token_policy);
		assert!(res_sib
			.admit_buy(ctx_sib, open_req(1, test_peer(1), 80_000, false))
			.result
			.is_ok());
		assert_eq!(
			res_sib.admit_buy(ctx_sib, open_req(2, test_peer(2), 80_000, false)).result,
			Err(BuyAdmissionRejection::InsufficientSpendableReserve)
		);
	}

	#[test]
	fn splice_deadlines_signing_age_and_expiry_queries() {
		let now = Instant::now();
		let earlier = now - Duration::from_secs(30);
		let past = now - Duration::from_secs(5);
		let future = now + Duration::from_secs(60);
		let refreshed = now + MAX_WAIT_FOR_PIN_HOLD;
		let peer_a = test_peer(1);
		let peer_b = test_peer(2);
		let op1 = coin(1, 500_000).outpoint;
		let op2 = coin(2, 400_000).outpoint;
		let op3 = coin(3, 300_000).outpoint;

		let mut res = BuyReservations::new();
		let snap = snapshot_of(
			vec![
				coin(1, 500_000),
				coin(2, 400_000),
				coin(3, 300_000),
				coin(4, 200_000),
				coin(5, 200_000),
			],
			0,
		);
		let live = HashSet::from([1u128, 2, 3, 4, 5]);
		let locked_ops = HashSet::from([op1, op2, op3]);
		let empty_ops = HashSet::new();
		let policy = AdmissionPolicy { require_token: true, ..AdmissionPolicy::default() };
		let ctx = ctx_for(&snap, now, &live, 0, &locked_ops, &empty_ops, policy);

		assert!(res
			.promote_or_insert_paid(ctx, splice_req(1, peer_a, 100_000, false))
			.result
			.is_ok());
		assert!(res.set_wait_for_deadline_if_absent(1, past));
		res.transition_to_funding(FundingTransition {
			user_channel_id: 2,
			counterparty_node_id: peer_a,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op1],
			inputs_sats: 500_000,
			user_splice_id: Some(20),
			opening_channel_id: None,
		});
		assert!(res.set_wait_for_deadline_if_absent(2, past));
		res.transition_to_funding(FundingTransition {
			user_channel_id: 3,
			counterparty_node_id: peer_a,
			kind: BuyFundingKind::Splice,
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op2],
			inputs_sats: 400_000,
			user_splice_id: Some(30),
			opening_channel_id: None,
		});
		assert!(res.set_wait_for_deadline_if_absent(3, past));
		assert!(res.mark_splice_signed_by_splice_id(30, earlier));
		assert_eq!(res.get(3).unwrap().splice_signed_at, Some(earlier));
		assert_eq!(res.get(3).unwrap().wait_for_deadline, None);
		assert!(!res.mark_splice_signed(&peer_a, &[], now));
		assert!(!res.mark_splice_signed(&peer_b, &[op2], now));
		assert!(res.mark_splice_signed(&peer_a, &[op2], now));
		assert_eq!(res.get(3).unwrap().splice_signed_at, Some(now));
		assert!(res.mark_splice_signed_by_splice_id(30, refreshed));
		assert_eq!(res.get(3).unwrap().splice_signed_at, Some(now));

		res.transition_to_funding(FundingTransition {
			user_channel_id: 4,
			counterparty_node_id: peer_a,
			kind: BuyFundingKind::Open { additional_anchor_reserve_sats: 25_000 },
			jit_sats: 100_000,
			buffered_fee_rate_sat_per_kwu: 375,
			is_unestablished: false,
			inputs: vec![op3],
			inputs_sats: 300_000,
			user_splice_id: None,
			opening_channel_id: Some(ChannelId([4; 32])),
		});
		assert!(res.set_wait_for_deadline_if_absent(4, future));
		assert!(res
			.promote_or_insert_paid(ctx, splice_req(5, peer_b, 50_000, false))
			.result
			.is_ok());
		assert!(res.set_wait_for_deadline_if_absent(5, past));

		let skip = HashSet::from([20u128]);
		let expired_skip = res.expired_wait_for_reservations(now, &skip);
		let expired_ids: HashSet<u128> = expired_skip.iter().map(|e| e.user_channel_id).collect();
		assert_eq!(expired_ids, HashSet::from([1u128, 5]));
		assert!(res.has_pending_wait_for_deadline_for_peer(&peer_a, &skip));
		assert_eq!(res.pending_wait_for_deadlines(&skip).len(), 3);

		res.refresh_splice_deadlines_for_peer(&peer_a, refreshed);
		assert_eq!(res.get(1).unwrap().wait_for_deadline, Some(refreshed));
		assert_eq!(res.get(2).unwrap().wait_for_deadline, Some(refreshed));
		assert_eq!(res.get(3).unwrap().wait_for_deadline, None);
		assert_eq!(res.get(4).unwrap().wait_for_deadline, Some(future));
		assert_eq!(res.get(5).unwrap().wait_for_deadline, Some(past));

		assert!(res.matches_expired_wait_for(5, ExpiredWaitForStage::PaidInFlight, now));
		assert!(!res.matches_expired_wait_for(
			5,
			ExpiredWaitForStage::SpliceFunding { user_splice_id: 99 },
			now
		));
		assert!(res.clear_wait_for_deadline(5));
		assert!(!res.matches_expired_wait_for(5, ExpiredWaitForStage::PaidInFlight, now));
		assert!(!res.has_pending_wait_for_deadline_for_peer(&peer_b, &HashSet::new()));

		res.handle_already_funded_open(4);
		assert!(res.get(4).unwrap().is_funding());
		assert_eq!(res.get(4).unwrap().wait_for_deadline, None);
		res.handle_already_funded_open(1);
		assert!(res.get(1).is_none());

		assert!(res.admit_buy(ctx, splice_req(6, peer_b, 50_000, false)).result.is_ok());
		assert!(res.set_wait_for_deadline_if_absent(6, past));
		let unpaid_expired = res.expired_wait_for_reservations(now, &HashSet::new());
		assert_eq!(unpaid_expired.len(), 1);
		assert_eq!(unpaid_expired[0].user_channel_id, 6);
		assert_eq!(unpaid_expired[0].stage, ExpiredWaitForStage::PaidInFlight);
	}
}
