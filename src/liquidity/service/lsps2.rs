// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, OutPoint, Transaction};
use chrono::{DateTime, Utc};
use lightning::events::{
	HTLCHandlingFailureType, InboundHTLCLocator, NegotiationFailureReason, ReplayEvent,
};
use lightning::ln::channel_state::{
	ChannelDetails, ChannelShutdownState, OutboundHTLCStateDetails, SpliceCandidateStatus,
};
use lightning::ln::channelmanager::{
	CancelFundingOutcome, InterceptId, InterceptedHTLCFailureReason, SpliceContributionError,
	UnfundedCloseOutcome,
};
use lightning::ln::funding::FundingContributionError;
use lightning::ln::types::ChannelId;
use lightning::sign::EntropySource;
use lightning::util::errors::APIError;
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning_liquidity::lsps0::ser::LSPSDateTime;
use lightning_liquidity::lsps2::event::LSPS2ServiceEvent;
use lightning_liquidity::lsps2::msgs::{LSPS2OpeningFeeParams, LSPS2RawOpeningFeeParams};
use lightning_liquidity::lsps2::service::{
	BuyAwaitingChannel, LSPS2BuyRejectionReason, LSPS2ServiceConfig as LdkLSPS2ServiceConfig,
	LSPS2ServiceError,
};
use lightning_liquidity::lsps2::utils::compute_opening_fee;
use lightning_types::features::InitFeatures;
use lightning_types::payment::PaymentHash;
use tokio::sync::Notify;

use crate::config::{splice_config_update, SpliceSettings};
use crate::fee_estimator::{
	max_funding_feerate, ConfirmationTarget, FeeEstimator, OnchainFeeEstimator,
};
use crate::io::{
	LSPS2_ESTABLISHED_PEERS_PERSISTENCE_KEY, LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE,
	LSPS2_ESTABLISHED_PEERS_PERSISTENCE_SECONDARY_NAMESPACE,
};
use crate::liquidity::service::reservations::{
	AdmissionPolicy, BuyAdmissionRejection, BuyAdmissionRequest, BuyFundingKind, BuyReservations,
	ExpiredWaitForStage, PromoteResult, QuoteRequest, ReconcileContext, DEFAULT_BUY_RESERVATION_TTL,
	DEFAULT_MAX_ACTIVE_RESERVATIONS_PER_ESTABLISHED_PEER, MAX_WAIT_FOR_PIN_HOLD,
};
use crate::logger::{log_debug, log_error, log_info, log_trace, LdkLogger};
use crate::types::{ChannelManager, DynStore, KeysManager, LiquidityManager, PeerManager, Wallet};
use crate::wallet::{FundingCoinsSummary, Lsps2BuyCoinSelectionSource, Lsps2SpliceBuy};
use crate::{total_anchor_channels_reserve_sats, Config, Error};

const LSPS2_GETINFO_REQUEST_EXPIRY: Duration = Duration::from_secs(60 * 60 * 48);
const LSPS2_CHANNEL_CLTV_EXPIRY_DELTA: u32 = 72;
const LSPS2_EXPIRY_PERSIST_RETRY_BACKOFF: Duration = Duration::from_secs(2);

pub(crate) struct LSPS2Service {
	pub(crate) service_config: LSPS2ServiceConfig,
	pub(crate) ldk_service_config: LdkLSPS2ServiceConfig,
}

pub(crate) struct LSPS2ServiceLiquiditySource<L: Deref>
where
	L::Target: LdkLogger,
{
	pub(crate) lsps2_service: Option<LSPS2Service>,
	pub(crate) buy_reservations: Arc<Mutex<BuyReservations>>,
	pub(crate) wallet: Arc<Wallet>,
	pub(crate) fee_estimator: Arc<OnchainFeeEstimator>,
	pub(crate) channel_manager: Arc<ChannelManager>,
	pub(crate) peer_manager: RwLock<Option<Weak<PeerManager>>>,
	pub(crate) keys_manager: Arc<KeysManager>,
	pub(crate) liquidity_manager: Arc<LiquidityManager>,
	pub(crate) config: Arc<Config>,
	pub(crate) logger: L,
	/// Clients whose buys awaiting a channel are to be served, by [`Self::serve_requested_buys`],
	/// each with the buys to fail back if it is offline.
	pub(crate) buys_to_serve: Mutex<HashMap<PublicKey, HashSet<u128>>>,
	pub(crate) buys_to_serve_notify: Notify,
	/// Per-buy `max_client_to_self_delay` captured from `LSPS2ServiceEvent::OpenChannel` until the
	/// channel is opened (falls back to `service_config.max_client_to_self_delay` across restarts).
	pub(crate) buy_max_client_to_self_delay: Mutex<HashMap<u128, u32>>,
	/// Counterparties that disconnected and may still have unnegotiated pending splices to cancel.
	pub(crate) disconnected_peers_to_cancel: Mutex<HashSet<PublicKey>>,
	/// Counterparties with buys awaiting a channel, checked for `valid_until` expiry.
	pub(crate) deferred_peers: Mutex<HashSet<PublicKey>>,
	/// Earliest retry time for `fail_expired_buys` after a `PersistenceFailed` error.
	pub(crate) expiry_retry_at: Mutex<Option<DateTime<Utc>>>,
	/// `user_splice_id`s already canceled on `valid_until` or `120 s` stall expiry, preventing
	/// spin on Stage 3b while awaiting `SpliceNegotiationFailed` or post-signing settlement.
	pub(crate) expiry_canceled_splices: Mutex<HashSet<u128>>,
	/// `user_splice_id`s canceled at `120 s` only to release the soft pin while a client splice
	/// awaits confirmation (`LocallyCanceled` maps to `Abandon`, not `Fail`).
	pub(crate) pin_released_splices: Mutex<HashSet<u128>>,
	/// Buys whose soft pin was released at `120 s` while waiting on a negotiated client splice;
	/// cleared per peer in `handle_channel_ready` and pruned against live `awaiting_channel` buys.
	pub(crate) pin_released_awaiting_splice_lock: Mutex<HashMap<u128, PublicKey>>,
	/// Counterparties that have settled at least one fee-bearing forward (`skimmed_fee_msat > 0`),
	/// persisted in `kv_store`.
	pub(crate) established_peers: Mutex<HashSet<PublicKey>>,
	/// Serializes `established_peers` `KVStore::write` calls without holding a `std::Mutex` across
	/// `.await`.
	pub(crate) established_peers_persist_lock: tokio::sync::Mutex<()>,
	pub(crate) kv_store: Arc<DynStore>,
}

/// Represents the configuration of the LSPS2 service.
///
/// Unless [`LSPS2ServiceConfig::existing_client_buys`] says to open a channel, a buy from a client
/// that already has a channel with us is served by splicing the liquidity into that channel rather
/// than opening another, if the client supports splicing, the trust model is LSP-trusts-client,
/// and the client's advertised `max_htlc_value_in_flight_msat` carries the payment, which no
/// splice changes. A buy whose only channel is not yet usable, or whose HTLCs in flight leave no
/// room for the payment within that limit, waits for it. Otherwise a new channel is opened beside
/// it, as for a client without one, or the payment is failed back, as `existing_client_buys` says.
/// A splice we alone contribute to on an LSPS2 client channel locks at zero confirmations.
///
/// See [bLIP-52 / LSPS2] for more information.
///
/// [bLIP-52 / LSPS2]: https://github.com/lightning/blips/blob/master/blip-0052.md
#[derive(Debug, Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct LSPS2ServiceConfig {
	/// A token we may require to be sent by the clients.
	///
	/// If set, only requests matching this token will be accepted.
	pub require_token: Option<String>,
	/// Indicates whether the LSPS service will be announced via the gossip network.
	pub advertise_service: bool,
	/// The fee we withhold for the channel open from the initial payment.
	///
	/// This fee is proportional to the client-requested amount, in parts-per-million.
	pub channel_opening_fee_ppm: u32,
	/// The proportional overprovisioning for the channel.
	///
	/// This determines, in parts-per-million, how much value we'll provision on top of the amount
	/// we need to forward the payment to the client.
	///
	/// For example, setting this to `100_000` will result in a channel being opened that is 10%
	/// larger than then the to-be-forwarded amount (i.e., client-requested amount minus the
	/// channel opening fee fee).
	pub channel_over_provisioning_ppm: u32,
	/// The minimum fee required for opening a channel.
	pub min_channel_opening_fee_msat: u64,
	/// The minimum number of blocks after confirmation we promise to keep the channel open.
	pub min_channel_lifetime: u32,
	/// The maximum number of blocks that the client is allowed to set its `to_self_delay` parameter.
	pub max_client_to_self_delay: u32,
	/// The minimum payment size that we will accept when opening a channel.
	pub min_payment_size_msat: u64,
	/// The maximum payment size that we will accept when opening a channel.
	pub max_payment_size_msat: u64,
	/// Use the 'client-trusts-LSP' trust model.
	///
	/// When set, the service will delay *broadcasting* the JIT channel's funding transaction until
	/// the client claimed sufficient HTLC parts to pay for the channel open.
	///
	/// Note this will render the flow incompatible with clients utilizing the 'LSP-trust-client'
	/// trust model, i.e., in turn delay *claiming* any HTLCs until they see the funding
	/// transaction in the mempool.
	///
	/// The model also rules out splicing a buy into an existing channel, as LDK broadcasts a splice
	/// transaction once it is signed.
	///
	/// Please refer to [`bLIP-52`] for more information.
	///
	/// [`bLIP-52`]: https://github.com/lightning/blips/blob/master/blip-0052.md#trust-models
	pub client_trusts_lsp: bool,
	/// When set, we will allow clients to spend their entire channel balance in the channels
	/// we open to them. This allows clients to try to steal your channel balance with
	/// no financial penalty, so this should only be set if you trust your clients.
	///
	/// See [`Node::open_0reserve_channel`] to manually open these channels.
	///
	/// [`Node::open_0reserve_channel`]: crate::Node::open_0reserve_channel
	pub disable_client_reserve: bool,
	/// Minimum confirmations required before sending `splice_locked` for a splice the client
	/// contributes inputs or outputs to on an LSPS2 client channel.
	pub inbound_splice_min_depth: u32,
	/// Whether, on an LSPS2 client channel, a splice contribution of ours joins only a splice we
	/// initiate, as LDK's `ChannelConfig::contribute_only_to_own_splices` describes. Set, a buy
	/// waits for the client's pending splice to lock. Unset, a buy is made an RBF of that splice
	/// where LDK allows one, which a client whose splice locks at zero confirmations refuses,
	/// failing the buy's payment, and which locks at one confirmation at least.
	pub contribute_only_to_own_splices: bool,
	/// What to do with a buy from a client that already has a channel with us. A client with no
	/// channel, or only ones shutting down, always gets one opened.
	///
	/// With [`Self::client_trusts_lsp`] set, no buy can be spliced, so
	/// [`LSPS2ExistingClientBuys::SpliceOrFail`] fails every buy from a client that has a channel.
	pub existing_client_buys: LSPS2ExistingClientBuys,
}

/// What the LSPS2 service does with a buy from a client that already has a channel with us.
///
/// A buy can't be spliced when the client lacks `option_splice`,
/// [`LSPS2ServiceConfig::client_trusts_lsp`] is set, or no channel can carry the payment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum LSPS2ExistingClientBuys {
	/// Open a new channel beside the client's, as for a client without one, without trying to
	/// splice.
	Open,
	/// Splice the buy into the client's channel, or fail its payment back when it can't be
	/// spliced, leaving the client one channel. A retry fails the same way unless the reason has
	/// changed, e.g., the client reconnected signaling `option_splice`.
	SpliceOrFail,
	/// Splice the buy into the client's channel, or open a new channel beside it when it can't be
	/// spliced.
	#[default]
	SpliceOrOpen,
}

/// The depth at which the service locks a splice it alone contributes to on an LSPS2 client
/// channel. A spliced buy is forwarded once its splice locks, so a deeper lock would hold the
/// buy's payment for blocks.
const LSPS2_OUTBOUND_SPLICE_MIN_DEPTH: u32 = 0;

impl<L: Deref> LSPS2ServiceLiquiditySource<L>
where
	L::Target: LdkLogger,
{
	pub(crate) fn set_peer_manager(&self, peer_manager: Weak<PeerManager>) {
		*self.peer_manager.write().expect("lock") = Some(peer_manager);
	}

	pub(crate) fn liquidity_manager(&self) -> Arc<LiquidityManager> {
		Arc::clone(&self.liquidity_manager)
	}

	/// Whether `channel` takes the configured LSPS2 splice settings, i.e., whether it is one of the
	/// service's client channels.
	pub(crate) fn sets_splice_settings(&self, channel: &ChannelDetails) -> bool {
		let Some(handler) = self.liquidity_manager.lsps2_service_handler() else { return false };
		// `channel_needs_manual_broadcast` returns `Ok(_)` iff `user_channel_id` belongs to a
		// persisted LSPS2 JIT channel for this counterparty.
		self.lsps2_service.is_some()
			&& handler
				.channel_needs_manual_broadcast(
					channel.user_channel_id,
					&channel.counterparty.node_id,
				)
				.is_ok()
	}

	/// Applies the configured LSPS2 splice settings strictly to existing LSPS2 client channels, so
	/// other channels keep the settings `Config` or the zero-conf defaults give them.
	pub(crate) fn apply_channel_splice_settings(&self) {
		let Some(lsps2_service) = self.lsps2_service.as_ref() else { return };
		let settings = SpliceSettings {
			inbound_splice_min_depth: Some(lsps2_service.service_config.inbound_splice_min_depth),
			outbound_splice_min_depth: Some(LSPS2_OUTBOUND_SPLICE_MIN_DEPTH),
			contribute_only_to_own_splices: Some(
				lsps2_service.service_config.contribute_only_to_own_splices,
			),
		};
		for channel in self.channel_manager.list_channels() {
			if !self.sets_splice_settings(&channel) {
				continue;
			}
			let Some(update) = splice_config_update(channel.config.as_ref(), &settings) else {
				continue;
			};
			if let Err(e) = self.channel_manager.update_partial_channel_config(
				&channel.counterparty.node_id,
				&[channel.channel_id],
				&update,
			) {
				log_error!(
					self.logger,
					"Failed to apply LSPS2 splice settings to channel {}: {:?}",
					channel.channel_id,
					e,
				);
			}
		}
	}

	/// Reconciles persisted LSPS2 splice state against `ChannelManager` on startup and cancels
	/// any unnegotiated pending splice before peers reconnect.
	pub(crate) async fn reconcile_on_startup(&self) -> Result<(), Error> {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return Ok(());
		};
		match lsps2_service_handler.reconcile_on_startup().await {
			Ok(()) => {},
			Err(LSPS2ServiceError::InvalidState(e)) => {
				log_error!(
					self.logger,
					"LSPS2 startup reconciliation reported invalid state: {}",
					e
				);
			},
			Err(LSPS2ServiceError::PersistenceFailed(e)) => {
				log_error!(self.logger, "Failed to persist LSPS2 startup reconciliation: {}", e);
				return Err(Error::PersistenceFailed);
			},
		}

		for ps in lsps2_service_handler.pending_splices(None) {
			if !ps.negotiated {
				match self.channel_manager.cancel_funding_contributed_for_checked(
					&ps.channel_id,
					&ps.counterparty_node_id,
					ps.user_splice_id,
				) {
					Ok(CancelFundingOutcome::AlreadySigned) => {
						let peer_channels = self
							.channel_manager
							.list_channels_with_counterparty(&ps.counterparty_node_id);
						let is_unestablished =
							self.is_peer_unestablished(&ps.counterparty_node_id, &peer_channels);
						self.buy_reservations.lock().expect("lock").seed_signed_splice_funding(
							ps.user_channel_id,
							ps.counterparty_node_id,
							ps.user_splice_id,
							is_unestablished,
							Instant::now(),
						);
					},
					Ok(CancelFundingOutcome::Canceled | CancelFundingOutcome::NotFound) => {},
					Err(e) => {
						log_debug!(
							self.logger,
							"Did not cancel pending LSPS2 splice {} on channel {} at startup: {:?}",
							ps.user_splice_id,
							ps.channel_id,
							e,
						);
					},
				}
			}
		}

		if let Some(service_config) = self.lsps2_service.as_ref().map(|s| s.service_config.clone())
		{
			let listed_user_channel_ids: HashSet<u128> = self
				.channel_manager
				.list_channels()
				.into_iter()
				.map(|c| c.user_channel_id)
				.collect();
			let policy = self.admission_policy(&service_config);
			let base_fee_rate = self
				.fee_estimator
				.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
				.to_sat_per_kwu();
			let cur_anchor_reserve_sats =
				total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
			let now = Instant::now();

			for peer in lsps2_service_handler.counterparties_awaiting_channel() {
				let peer_channels = self.channel_manager.list_channels_with_counterparty(&peer);
				let has_non_shutting_down = peer_channels.iter().any(|c| {
					c.channel_shutdown_state
						.is_none_or(|state| state == ChannelShutdownState::NotShuttingDown)
				});
				let kind = if has_non_shutting_down
					&& service_config.existing_client_buys != LSPS2ExistingClientBuys::Open
				{
					BuyFundingKind::Splice
				} else {
					BuyFundingKind::Open {
						additional_anchor_reserve_sats: self
							.open_additional_anchor_reserve_sats(&peer, None),
					}
				};
				let is_unestablished = self.is_peer_unestablished(&peer, &peer_channels);

				for buy in lsps2_service_handler.buys_awaiting_channel(&peer) {
					// Unfunded v1 opens are never persisted across restarts, so any listed channel
					// is already funded and its coins are already spent.
					if listed_user_channel_ids.contains(&buy.user_channel_id) {
						continue;
					}
					let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
					let req = BuyAdmissionRequest {
						user_channel_id: buy.user_channel_id,
						counterparty_node_id: peer,
						kind,
						payment_size_msat: buy.amt_to_forward_msat,
						base_fee_rate_sat_per_kwu: base_fee_rate,
						is_unestablished,
						cur_anchor_reserve_sats,
					};
					let outcome = self.wallet.with_buy_reservations_and_snapshot(
						|buy_res, snapshot, bdk_locked, bdk_spent| {
							let ctx = ReconcileContext {
								snapshot,
								now,
								live_paid_ids: &live_paid_ids,
								snapshot_epoch,
								bdk_locked_outpoints: bdk_locked,
								bdk_spent_outpoints: bdk_spent,
								policy,
							};
							let out = buy_res.promote_or_insert_paid(ctx, req);
							if buy_res.get(buy.user_channel_id).is_some() {
								buy_res.set_wait_for_deadline_if_absent(
									buy.user_channel_id,
									now + MAX_WAIT_FOR_PIN_HOLD,
								);
							}
							out
						},
					);
					match outcome {
						Ok(outcome) => {
							if let Err(rejection) = outcome.result {
								log_debug!(
									self.logger,
									"LSPS2 startup seeding did not pin buy {} of {}: {:?}",
									buy.user_channel_id,
									peer,
									rejection,
								);
							}
						},
						Err(e) => {
							log_error!(
								self.logger,
								"LSPS2 startup seeding skipped buy {} of {}: {:?}",
								buy.user_channel_id,
								peer,
								e,
							);
						},
					}
				}
			}
		}

		self.request_all_pending_buys_served();
		Ok(())
	}

	pub(crate) fn snapshot_reconcile_inputs(&self) -> (u64, HashSet<u128>, AdmissionPolicy) {
		let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
		let policy = match self.lsps2_service.as_ref() {
			Some(service) => self.admission_policy(&service.service_config),
			None => AdmissionPolicy::default(),
		};
		(snapshot_epoch, live_paid_ids, policy)
	}

	pub(crate) async fn fail_back_unestablished_buys(&self, to_fail_back: Vec<(PublicKey, u128)>) {
		self.fail_back_unestablished(to_fail_back).await;
	}

	fn snapshot_live_paid_buy_ids(&self) -> (u64, HashSet<u128>) {
		let snapshot_epoch = self.buy_reservations.lock().expect("lock").promotion_epoch();
		let Some(handler) = self.liquidity_manager.lsps2_service_handler() else {
			return (snapshot_epoch, HashSet::new());
		};
		let snap = handler.live_paid_buy_ids();
		let ready_user_channel_ids: HashSet<u128> = self
			.channel_manager
			.list_channels()
			.into_iter()
			.filter(|c| c.is_channel_ready)
			.map(|c| c.user_channel_id)
			.collect();
		let mut live: HashSet<u128> = snap.unnegotiated_splices.into_iter().collect();
		for id in snap.awaiting_channel {
			if !ready_user_channel_ids.contains(&id) {
				live.insert(id);
			}
		}
		(snapshot_epoch, live)
	}

	fn admission_policy(&self, service_config: &LSPS2ServiceConfig) -> AdmissionPolicy {
		let established_peers = self.established_peers.lock().expect("lock").clone();
		let all_channels = self.channel_manager.list_channels();
		let mut client_funded_peers = HashSet::new();
		for c in &all_channels {
			if is_confirmed_client_funded_channel(c) {
				client_funded_peers.insert(c.counterparty.node_id);
			}
		}
		let established_channels_exist = all_channels.iter().any(|c| {
			is_ready_active_channel(c)
				&& self.sets_splice_settings(c)
				&& (established_peers.contains(&c.counterparty.node_id)
					|| client_funded_peers.contains(&c.counterparty.node_id))
		});
		AdmissionPolicy {
			require_token: service_config.require_token.is_some(),
			established_channels_exist,
			max_active_reservations_per_established_peer:
				DEFAULT_MAX_ACTIVE_RESERVATIONS_PER_ESTABLISHED_PEER,
			channel_over_provisioning_ppm: service_config.channel_over_provisioning_ppm,
			reservation_ttl: DEFAULT_BUY_RESERVATION_TTL,
		}
	}

	fn is_peer_unestablished(&self, peer: &PublicKey, channels: &[ChannelDetails]) -> bool {
		let established_peers = self.established_peers.lock().expect("lock");
		!peer_is_established(peer, &established_peers, channels)
	}

	async fn record_established_peer(&self, peer: PublicKey) -> Result<(), ReplayEvent> {
		if self.established_peers.lock().expect("lock").contains(&peer) {
			return Ok(());
		}
		let _persist_guard = self.established_peers_persist_lock.lock().await;
		let mut next_peers: Vec<PublicKey> = {
			let guard = self.established_peers.lock().expect("lock");
			if guard.contains(&peer) {
				return Ok(());
			}
			guard.iter().copied().collect()
		};
		next_peers.push(peer);
		next_peers.sort_unstable();
		let data = EstablishedPeersRecord { peers: next_peers }.encode();
		if let Err(e) = KVStore::write(
			&*self.kv_store,
			LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE,
			LSPS2_ESTABLISHED_PEERS_PERSISTENCE_SECONDARY_NAMESPACE,
			LSPS2_ESTABLISHED_PEERS_PERSISTENCE_KEY,
			data,
		)
		.await
		{
			log_error!(
				self.logger,
				"Failed to persist established LSPS2 peer {}: {}",
				peer,
				e
			);
			return Err(ReplayEvent());
		}
		self.established_peers.lock().expect("lock").insert(peer);
		Ok(())
	}

	fn peer_init_features(&self, counterparty_node_id: &PublicKey) -> Option<InitFeatures> {
		self.peer_manager
			.read()
			.expect("lock")
			.as_ref()
			.and_then(|weak| weak.upgrade())
			.and_then(|pm| pm.peer_by_node_id(counterparty_node_id))
			.map(|peer| peer.init_features)
	}

	fn open_additional_anchor_reserve_sats(
		&self, counterparty_node_id: &PublicKey, init_features: Option<&InitFeatures>,
	) -> u64 {
		let anchor = init_features.map_or(true, |features| {
			crate::peer_may_negotiate_anchor_channel_type(&self.config, features)
		});
		crate::new_channel_anchor_reserve_sats(&self.config, counterparty_node_id, anchor)
	}

	fn splice_or_fail_max_payment_msat(
		client_channels: &[ClientChannel], configured_max_msat: u64,
	) -> u64 {
		let mut max_known: Option<u64> = None;
		for ch in client_channels {
			if !ch.outbound_splice_min_depth_is_zero {
				continue;
			}
			match ch.state {
				ClientChannelState::ShuttingDown => {},
				ClientChannelState::Pending { max_htlc_value_in_flight_msat: None } => {
					return configured_max_msat;
				},
				ClientChannelState::Pending { max_htlc_value_in_flight_msat: Some(limit) }
				| ClientChannelState::Usable { max_htlc_value_in_flight_msat: limit, .. } => {
					max_known = Some(max_known.map_or(limit, |prev| prev.max(limit)));
				},
			}
		}
		max_known.map_or(configured_max_msat, |limit| configured_max_msat.min(limit))
	}

	async fn fail_back_unestablished(&self, to_fail_back: Vec<(PublicKey, u128)>) {
		for (peer, buy_id) in to_fail_back {
			self.fail_channel_open(&peer, buy_id).await;
		}
	}

	async fn reconcile_buy_reservations(&self) {
		if self.buy_reservations.lock().expect("lock").is_empty() {
			return;
		}
		let Some(service_config) = self.lsps2_service.as_ref().map(|s| s.service_config.clone())
		else {
			return;
		};
		let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
		let policy = self.admission_policy(&service_config);
		let now = Instant::now();
		let outcome = self.wallet.with_buy_reservations_and_snapshot(
			|buy_res, snapshot, bdk_locked, bdk_spent| {
				let ctx = ReconcileContext {
					snapshot,
					now,
					live_paid_ids: &live_paid_ids,
					snapshot_epoch,
					bdk_locked_outpoints: bdk_locked,
					bdk_spent_outpoints: bdk_spent,
					policy,
				};
				buy_res.reconcile_mut(ctx)
			},
		);
		if let Ok(reconciled) = outcome {
			self.fail_back_unestablished(reconciled.to_fail_back).await;
		}
	}

	/// Wakes buy-serving for every counterparty with buys awaiting liquidity.
	pub(crate) fn request_all_pending_buys_served(&self) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		for counterparty_node_id in lsps2_service_handler.counterparties_awaiting_channel() {
			self.request_buys_served(counterparty_node_id);
		}
	}

	pub(crate) fn lsps2_channel_needs_manual_broadcast(
		&self, counterparty_node_id: PublicKey, user_channel_id: u128,
	) -> bool {
		self.lsps2_service.as_ref().map_or(false, |lsps2_service| {
			lsps2_service.service_config.client_trusts_lsp
				&& self
					.liquidity_manager()
					.lsps2_service_handler()
					.and_then(|handler| {
						handler
							.channel_needs_manual_broadcast(user_channel_id, &counterparty_node_id)
							.ok()
					})
					.unwrap_or(false)
		})
	}

	pub(crate) fn lsps2_store_funding_transaction(
		&self, user_channel_id: u128, counterparty_node_id: PublicKey, funding_tx: Transaction,
	) {
		let Some(lsps2_service) = self.lsps2_service.as_ref() else { return };
		if !lsps2_service.service_config.client_trusts_lsp {
			// Only necessary for client-trusts-LSP flow
			return;
		}

		let lsps2_service_handler = self.liquidity_manager.lsps2_service_handler();
		if let Some(handler) = lsps2_service_handler {
			handler
				.store_funding_transaction(user_channel_id, &counterparty_node_id, funding_tx)
				.unwrap_or_else(|e| {
					debug_assert!(false, "Failed to store funding transaction: {:?}", e);
					log_error!(self.logger, "Failed to store funding transaction: {:?}", e);
				});
		} else {
			log_error!(self.logger, "LSPS2 service handler is not available.");
		}
	}

	pub(crate) fn lsps2_funding_tx_broadcast_safe(
		&self, user_channel_id: u128, counterparty_node_id: PublicKey,
	) {
		let Some(lsps2_service) = self.lsps2_service.as_ref() else { return };
		if !lsps2_service.service_config.client_trusts_lsp {
			// Only necessary for client-trusts-LSP flow
			return;
		}

		let lsps2_service_handler = self.liquidity_manager.lsps2_service_handler();
		if let Some(handler) = lsps2_service_handler {
			handler
				.set_funding_tx_broadcast_safe(user_channel_id, &counterparty_node_id)
				.unwrap_or_else(|e| {
					debug_assert!(
						false,
						"Failed to mark funding transaction safe to broadcast: {:?}",
						e
					);
					log_error!(
						self.logger,
						"Failed to mark funding transaction safe to broadcast: {:?}",
						e
					);
				});
		} else {
			log_error!(self.logger, "LSPS2 service handler is not available.");
		}
	}

	pub(crate) fn is_lsps2_buy_open(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
	) -> bool {
		if self.buy_reservations.lock().expect("lock").get(user_channel_id).is_some() {
			return true;
		}
		self.liquidity_manager.lsps2_service_handler().is_some_and(|handler| {
			handler
				.buys_awaiting_channel(counterparty_node_id)
				.into_iter()
				.any(|buy| buy.user_channel_id == user_channel_id)
		})
	}

	pub(crate) fn handle_channel_pending(&self, user_channel_id: u128) {
		self.buy_reservations.lock().expect("lock").release(user_channel_id);
	}

	pub(crate) fn mark_splice_signed(
		&self, counterparty_node_id: &PublicKey, signed_inputs: &[OutPoint],
	) {
		self.buy_reservations.lock().expect("lock").mark_splice_signed(
			counterparty_node_id,
			signed_inputs,
			Instant::now(),
		);
	}

	pub(crate) async fn handle_channel_open_initiated(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128, channel_id: &ChannelId,
		channel_value_satoshis: u64,
	) -> Result<(), ReplayEvent> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			match lsps2_service_handler
				.channel_open_initiated(counterparty_node_id, user_channel_id, channel_id)
				.await
			{
				Ok(()) => {
					self.buy_reservations
						.lock()
						.expect("lock")
						.set_opening_channel_id(user_channel_id, *channel_id);
					log_info!(
						self.logger,
						"{}",
						format_buy_served_log(
							BuyAction::Open,
							user_channel_id,
							channel_value_satoshis,
							self.wallet.funding_coins_summary(),
						),
					);
				},
				Err(LSPS2ServiceError::InvalidState(e)) => {
					self.buy_reservations
						.lock()
						.expect("lock")
						.set_opening_channel_id(user_channel_id, *channel_id);
					log_trace!(
						self.logger,
						"LSPS2 service did not record channel_open_initiated for channel {}: {}",
						channel_id,
						e
					);
				},
				Err(LSPS2ServiceError::PersistenceFailed(e)) => {
					log_error!(
						self.logger,
						"LSPS2 service failed to persist channel_open_initiated for channel {}: {}",
						channel_id,
						e
					);
					return Err(ReplayEvent());
				},
			}
		}
		Ok(())
	}

	pub(crate) fn log_buy_open_funding_failed(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128, channel_value_satoshis: u64,
	) {
		let Some(handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		if handler.channel_needs_manual_broadcast(user_channel_id, counterparty_node_id).is_err() {
			return;
		}
		let anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		log_info!(
			self.logger,
			"{}",
			format_buy_failed_for_coins_log(
				BuyAction::Open,
				user_channel_id,
				channel_value_satoshis,
				self.wallet.funding_coins_summary(),
				anchor_reserve_sats,
			),
		);
	}

	pub(crate) async fn handle_channel_ready(
		&self, user_channel_id: u128, channel_id: &ChannelId, counterparty_node_id: &PublicKey,
		user_splice_id: Option<u128>,
	) -> Result<(), ReplayEvent> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) = lsps2_service_handler
				.channel_ready(user_channel_id, channel_id, counterparty_node_id, user_splice_id)
				.await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle ChannelReady event: {:?}",
					e
				);
				lsps2_error_to_replay(&e)?;
			}
		}
		self.pin_released_awaiting_splice_lock
			.lock()
			.expect("lock")
			.retain(|_, peer| peer != counterparty_node_id);
		if let Some(splice_id) = user_splice_id {
			self.expiry_canceled_splices.lock().expect("lock").remove(&splice_id);
			self.pin_released_splices.lock().expect("lock").remove(&splice_id);
		}
		self.buy_reservations.lock().expect("lock").refresh_splice_deadlines_for_peer(
			counterparty_node_id,
			Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
		);
		Ok(())
	}

	pub(crate) async fn handle_splice_negotiated(
		&self, counterparty_node_id: &PublicKey, channel_id: &ChannelId,
		user_splice_id: Option<u128>,
	) -> Result<(), ReplayEvent> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) = lsps2_service_handler
				.splice_negotiated(counterparty_node_id, channel_id, user_splice_id)
				.await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle SpliceNegotiated event for channel {}: {:?}",
					channel_id,
					e
				);
				return lsps2_error_to_replay(&e);
			}
		}
		if let Some(splice_id) = user_splice_id {
			self.buy_reservations.lock().expect("lock").release_by_splice_id(splice_id);
			self.expiry_canceled_splices.lock().expect("lock").remove(&splice_id);
			self.pin_released_splices.lock().expect("lock").remove(&splice_id);
		}
		Ok(())
	}

	pub(crate) async fn handle_splice_negotiation_failed(
		&self, counterparty_node_id: &PublicKey, channel_id: &ChannelId,
		reason: &NegotiationFailureReason, user_splice_id: Option<u128>,
	) -> Result<(), ReplayEvent> {
		let mut action = None;
		let mut splice_buy_id = None;
		let is_pin_released = user_splice_id
			.is_some_and(|id| self.pin_released_splices.lock().expect("lock").contains(&id));
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			let now = Utc::now();
			let mut expired = false;
			for ps in lsps2_service_handler.pending_splices(Some(counterparty_node_id)) {
				if ps.channel_id == *channel_id && user_splice_id == Some(ps.user_splice_id) {
					splice_buy_id = Some(ps.user_channel_id);
					if now >= ps.valid_until.0 {
						expired = true;
					}
				}
			}
			let resolved = splice_failure_action(reason, expired, is_pin_released);
			action = Some(resolved);
			let res = match resolved {
				SpliceFailureAction::Abandon => {
					lsps2_service_handler
						.splice_abandoned(counterparty_node_id, channel_id, user_splice_id)
						.await
				},
				SpliceFailureAction::Fail(failure_reason) => {
					lsps2_service_handler
						.splice_failed(
							counterparty_node_id,
							channel_id,
							user_splice_id,
							failure_reason,
						)
						.await
				},
			};
			if let Err(e) = res {
				log_error!(
					self.logger,
					"LSPS2 service failed to handle SpliceNegotiationFailed event for channel {}: {:?}",
					channel_id,
					e
				);
				lsps2_error_to_replay(&e)?;
			}
		}
		if let Some(splice_id) = user_splice_id {
			self.pin_released_splices.lock().expect("lock").remove(&splice_id);
			match action {
				Some(SpliceFailureAction::Abandon) if is_pin_released => {
					let released_buy_id = self
						.buy_reservations
						.lock()
						.expect("lock")
						.release_by_splice_id(splice_id)
						.map(|r| r.user_channel_id)
						.or(splice_buy_id);
					if let Some(buy_id) = released_buy_id {
						self.pin_released_awaiting_splice_lock
							.lock()
							.expect("lock")
							.insert(buy_id, *counterparty_node_id);
					}
				},
				Some(SpliceFailureAction::Abandon) => {
					self.wallet.demote_funding_by_splice_id(splice_id);
				},
				Some(SpliceFailureAction::Fail(_)) => {
					self.buy_reservations.lock().expect("lock").release_by_splice_id(splice_id);
				},
				None => {},
			}
			self.expiry_canceled_splices.lock().expect("lock").remove(&splice_id);
		}
		// A failed splice may free the channel for buys deferred while it was pending.
		self.request_buys_served(*counterparty_node_id);
		Ok(())
	}

	pub(crate) async fn handle_htlc_intercepted(
		&self, intercept_scid: u64, intercept_id: InterceptId, expected_outbound_amount_msat: u64,
		payment_hash: PaymentHash, inbound_amount_msat: u64,
	) -> Result<(), ReplayEvent> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) = lsps2_service_handler
				.htlc_intercepted(
					intercept_scid,
					intercept_id,
					expected_outbound_amount_msat,
					payment_hash,
					inbound_amount_msat,
				)
				.await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle HTLCIntercepted event: {:?}",
					e
				);
				return lsps2_error_to_replay(&e);
			}
			// A buy's `OpenChannel` is emitted once, so a payment it takes later, e.g., a retry once
			// its HTLCs expired, is served from here.
			if let Some(counterparty_node_id) =
				lsps2_service_handler.counterparty_awaiting_channel(intercept_scid)
			{
				self.request_buys_served(counterparty_node_id);
			}
		}
		Ok(())
	}

	pub(crate) async fn handle_htlc_handling_failed(
		&self, failure_type: HTLCHandlingFailureType, prev_htlcs: &[InboundHTLCLocator],
	) -> Result<(), ReplayEvent> {
		let next_node_id = match &failure_type {
			HTLCHandlingFailureType::Forward { node_id, .. } => *node_id,
			_ => None,
		};
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) =
				lsps2_service_handler.htlc_handling_failed(failure_type, prev_htlcs).await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle HTLCHandlingFailed event: {:?}",
					e
				);
				lsps2_error_to_replay(&e)?;
			}
		}
		self.reconcile_buy_reservations().await;
		// The HTLC to the peer failed back, leaving room for a buy waiting on its channel.
		if let Some(next_node_id) = next_node_id {
			self.request_buys_served(next_node_id);
		}
		Ok(())
	}

	pub(crate) async fn handle_payment_forwarded(
		&self, next_channel_id: Option<ChannelId>, next_node_id: Option<PublicKey>,
		prev_htlcs: &[InboundHTLCLocator], skimmed_fee_msat: u64,
	) -> Result<(), ReplayEvent> {
		if let Some(next_channel_id) = next_channel_id {
			if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
				if let Err(e) = lsps2_service_handler
					.payment_forwarded(next_channel_id, prev_htlcs, skimmed_fee_msat)
					.await
				{
					log_error!(
						self.logger,
						"LSPS2 service failed to handle PaymentForwarded: {:?}",
						e
					);
					lsps2_error_to_replay(&e)?;
				}
			}
		}
		if skimmed_fee_msat > 0 {
			if let Some(peer) = next_node_id {
				self.record_established_peer(peer).await?;
			}
		}
		// The HTLC to the peer settled, leaving room for a buy waiting on its channel.
		if let Some(next_node_id) = next_node_id {
			self.request_buys_served(next_node_id);
		}
		Ok(())
	}

	pub(crate) async fn handle_channel_closed(
		&self, user_channel_id: u128, channel_id: ChannelId, counterparty_node_id: &PublicKey,
	) -> Result<(), ReplayEvent> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) = lsps2_service_handler.channel_closed(channel_id).await {
				log_error!(
					self.logger,
					"LSPS2 service failed to handle ChannelClosed event: {:?}",
					e
				);
				lsps2_error_to_replay(&e)?;
			}

			// A JIT channel closing before it became ready is a failed channel open. Scoped to
			// `channel_id` so replaying this event cannot fail a later retry of the same buy.
			if let Err(e) = lsps2_service_handler
				.channel_open_failed_for_channel(
					counterparty_node_id,
					user_channel_id,
					&channel_id,
					InterceptedHTLCFailureReason::TemporaryChannelFailure,
				)
				.await
			{
				match e {
					LSPS2ServiceError::InvalidState(e) => {
						log_trace!(
							self.logger,
							"LSPS2 service did not treat the closure of channel {} as a failed channel open: {}",
							channel_id,
							e
						);
					},
					LSPS2ServiceError::PersistenceFailed(e) => {
						log_error!(
							self.logger,
							"LSPS2 service failed to persist failed channel open on closure of channel {}: {}",
							channel_id,
							e
						);
						return Err(ReplayEvent());
					},
				}
			}
		}
		self.buy_reservations
			.lock()
			.expect("lock")
			.release_if_opening_channel(user_channel_id, channel_id);
		self.buy_max_client_to_self_delay.lock().expect("lock").remove(&user_channel_id);
		self.prune_expiry_canceled_splices();
		Ok(())
	}

	/// Fails the HTLCs held for the given JIT channel back, allowing the payer to retry.
	async fn fail_channel_open(&self, counterparty_node_id: &PublicKey, user_channel_id: u128) {
		let _ = self
			.fail_channel_open_with_reason(
				counterparty_node_id,
				user_channel_id,
				InterceptedHTLCFailureReason::TemporaryChannelFailure,
			)
			.await;
	}

	async fn fail_channel_open_with_reason(
		&self, counterparty_node_id: &PublicKey, user_channel_id: u128,
		failure_reason: InterceptedHTLCFailureReason,
	) -> Result<(), LSPS2ServiceError> {
		if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() {
			if let Err(e) = lsps2_service_handler
				.channel_open_failed_with_reason(
					counterparty_node_id,
					user_channel_id,
					failure_reason,
				)
				.await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle failed channel open: {:?}",
					e
				);
				if !matches!(e, LSPS2ServiceError::PersistenceFailed(_)) {
					self.buy_reservations.lock().expect("lock").release(user_channel_id);
					self.buy_max_client_to_self_delay
						.lock()
						.expect("lock")
						.remove(&user_channel_id);
				}
				return Err(e);
			}
		}
		self.buy_reservations.lock().expect("lock").release(user_channel_id);
		self.buy_max_client_to_self_delay.lock().expect("lock").remove(&user_channel_id);
		Ok(())
	}

	pub(crate) async fn handle_event(&self, event: LSPS2ServiceEvent) {
		match event {
			LSPS2ServiceEvent::GetInfo { request_id, counterparty_node_id, token } => {
				if let Some(lsps2_service_handler) =
					self.liquidity_manager.lsps2_service_handler().as_ref()
				{
					let service_config = if let Some(service_config) =
						self.lsps2_service.as_ref().map(|s| s.service_config.clone())
					{
						service_config
					} else {
						log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as LSPS2 liquidity service was not configured.",);
						return;
					};

					if let Some(ref required) = service_config.require_token {
						if token.as_ref() != Some(required) {
							log_error!(
								self.logger,
								"Rejecting LSPS2 request {:?} from counterparty {} as the client provided an invalid token.",
								request_id,
								counterparty_node_id
							);
							lsps2_service_handler.invalid_token_provided(&counterparty_node_id, request_id.clone()).unwrap_or_else(|e| {
								debug_assert!(false, "Failed to reject LSPS2 request. This should never happen.");
								log_error!(
									self.logger,
									"Failed to reject LSPS2 request {:?} from counterparty {} due to: {:?}. This should never happen.",
									request_id,
									counterparty_node_id,
									e
								);
							});
							return;
						}
					}

					let channels =
						self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
					let client_channels: Vec<ClientChannel> =
						channels.iter().map(client_channel).collect();
					let init_features = self.peer_init_features(&counterparty_node_id);
					let client_supports_splicing =
						init_features.as_ref().is_some_and(|f| f.supports_splicing());
					let plan = plan_jit_liquidity(
						client_supports_splicing,
						service_config.client_trusts_lsp,
						service_config.existing_client_buys,
						service_config.min_payment_size_msat,
						&client_channels,
					);
					let open_anchor_reserve = self.open_additional_anchor_reserve_sats(
						&counterparty_node_id,
						init_features.as_ref(),
					);

					let quoted_max_msat = if let Some(kind) =
						BuyFundingKind::from_plan(plan, open_anchor_reserve)
					{
						let max_allowed_msat = if service_config.existing_client_buys
							== LSPS2ExistingClientBuys::SpliceOrFail
							&& kind == BuyFundingKind::Splice
						{
							Self::splice_or_fail_max_payment_msat(
								&client_channels,
								service_config.max_payment_size_msat,
							)
						} else {
							service_config.max_payment_size_msat
						};
						let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
						let policy = self.admission_policy(&service_config);
						let base_fee_rate = self
							.fee_estimator
							.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
							.to_sat_per_kwu();
						let cur_anchor_reserve_sats =
							total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
						let is_unestablished =
							self.is_peer_unestablished(&counterparty_node_id, &channels);
						let now = Instant::now();
						self.wallet
							.with_buy_reservations_and_snapshot(
								|buy_res, snapshot, bdk_locked, bdk_spent| {
									let ctx = ReconcileContext {
										snapshot,
										now,
										live_paid_ids: &live_paid_ids,
										snapshot_epoch,
										bdk_locked_outpoints: bdk_locked,
										bdk_spent_outpoints: bdk_spent,
										policy,
									};
									buy_res.compute_quoted_max_payment_msat(
										ctx,
										QuoteRequest {
											counterparty_node_id,
											kind,
											min_payment_size_msat: service_config
												.min_payment_size_msat,
											max_payment_size_msat: max_allowed_msat,
											base_fee_rate_sat_per_kwu: base_fee_rate,
											is_unestablished,
											cur_anchor_reserve_sats,
										},
									)
								},
							)
							.ok()
							.flatten()
					} else {
						None
					};

					let opening_fee_params_menu = if let Some(max_payment_size_msat) =
						quoted_max_msat
					{
						let now = SystemTime::now()
							.duration_since(UNIX_EPOCH)
							.expect("system clock to be ahead of the unix epoch");
						let valid_until = LSPSDateTime::new_from_duration_since_epoch(
							now + LSPS2_GETINFO_REQUEST_EXPIRY,
						);
						vec![LSPS2RawOpeningFeeParams {
							min_fee_msat: service_config.min_channel_opening_fee_msat,
							proportional: service_config.channel_opening_fee_ppm,
							valid_until,
							min_lifetime: service_config.min_channel_lifetime,
							max_client_to_self_delay: service_config.max_client_to_self_delay,
							min_payment_size_msat: service_config.min_payment_size_msat,
							max_payment_size_msat,
						}]
					} else {
						Vec::new()
					};

					if let Err(e) = lsps2_service_handler.opening_fee_params_generated(
						&counterparty_node_id,
						request_id,
						opening_fee_params_menu,
					) {
						log_error!(
							self.logger,
							"Failed to handle generated opening fee params: {:?}",
							e
						);
					}
				} else {
					log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as LSPS2 liquidity service was not configured.",);
					return;
				}
			},
			LSPS2ServiceEvent::BuyRequest {
				request_id,
				counterparty_node_id,
				opening_fee_params,
				payment_size_msat,
			} => {
				if let Some(lsps2_service_handler) =
					self.liquidity_manager.lsps2_service_handler().as_ref()
				{
					let service_config = if let Some(service_config) =
						self.lsps2_service.as_ref().map(|s| s.service_config.clone())
					{
						service_config
					} else {
						log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as LSPS2 liquidity service was not configured.",);
						return;
					};

					let reject = |reason: LSPS2BuyRejectionReason| {
						if let Err(e) = lsps2_service_handler.reject_buy_request(
							&counterparty_node_id,
							request_id.clone(),
							reason,
						) {
							log_error!(
								self.logger,
								"Failed to reject LSPS2 buy request {:?} from counterparty {}: {:?}",
								request_id,
								counterparty_node_id,
								e
							);
						}
					};

					let amt_to_forward_for_plan = if let Some(payment_size_msat) = payment_size_msat
					{
						match validate_fixed_buy(
							payment_size_msat,
							&service_config,
							&opening_fee_params,
						) {
							Ok(amt_to_forward) => amt_to_forward,
							Err(reason) => {
								reject(reason);
								return;
							},
						}
					} else {
						service_config.min_payment_size_msat
					};

					let channels =
						self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
					let client_channels: Vec<ClientChannel> =
						channels.iter().map(client_channel).collect();
					let init_features = self.peer_init_features(&counterparty_node_id);
					let client_supports_splicing =
						init_features.as_ref().is_some_and(|f| f.supports_splicing());
					let plan = plan_jit_liquidity(
						client_supports_splicing,
						service_config.client_trusts_lsp,
						service_config.existing_client_buys,
						amt_to_forward_for_plan,
						&client_channels,
					);
					let open_anchor_reserve = self.open_additional_anchor_reserve_sats(
						&counterparty_node_id,
						init_features.as_ref(),
					);
					let Some(kind) = BuyFundingKind::from_plan(plan, open_anchor_reserve) else {
						reject(LSPS2BuyRejectionReason::ClientRejected {
							message: "Channel cannot serve JIT liquidity for this request"
								.to_string(),
						});
						return;
					};

					let user_channel_id: u128 = u128::from_ne_bytes(
						self.keys_manager.get_secure_random_bytes()[..16]
							.try_into()
							.expect("a 16-byte slice should convert into a [u8; 16]"),
					);
					let intercept_scid = self.channel_manager.get_intercept_scid();

					let effective_payment_size_msat =
						payment_size_msat.unwrap_or(opening_fee_params.max_payment_size_msat);
					let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
					let policy = self.admission_policy(&service_config);
					let base_fee_rate = self
						.fee_estimator
						.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
						.to_sat_per_kwu();
					let cur_anchor_reserve_sats =
						total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
					let is_unestablished =
						self.is_peer_unestablished(&counterparty_node_id, &channels);
					let now = Instant::now();

					let admit_outcome = match self.wallet.with_buy_reservations_and_snapshot(
						|buy_res, snapshot, bdk_locked, bdk_spent| {
							let ctx = ReconcileContext {
								snapshot,
								now,
								live_paid_ids: &live_paid_ids,
								snapshot_epoch,
								bdk_locked_outpoints: bdk_locked,
								bdk_spent_outpoints: bdk_spent,
								policy,
							};
							buy_res.admit_buy(
								ctx,
								BuyAdmissionRequest {
									user_channel_id,
									counterparty_node_id,
									kind,
									payment_size_msat: effective_payment_size_msat,
									base_fee_rate_sat_per_kwu: base_fee_rate,
									is_unestablished,
									cur_anchor_reserve_sats,
								},
							)
						},
					) {
						Ok(outcome) => outcome,
						Err(e) => {
							log_error!(
								self.logger,
								"Rejecting LSPS2 buy request {:?} from counterparty {}: wallet snapshot unavailable: {:?}",
								request_id,
								counterparty_node_id,
								e
							);
							reject(LSPS2BuyRejectionReason::ClientRejected {
								message: "Funding capacity temporarily unavailable".to_string(),
							});
							return;
						},
					};
					self.fail_back_unestablished(admit_outcome.to_fail_back).await;

					if let Err(rejection) = admit_outcome.result {
						log_info!(
							self.logger,
							"Rejecting LSPS2 buy request {:?} from counterparty {}: {:?}",
							request_id,
							counterparty_node_id,
							rejection
						);
						reject(LSPS2BuyRejectionReason::ClientRejected {
							message: "Insufficient confirmed liquidity available".to_string(),
						});
						return;
					}

					// Retain the Unpaid reservation on persistence error until TTL expires, as
					// lightning-liquidity enqueues the Buy response before persisting peer state.
					match lsps2_service_handler
						.invoice_parameters_generated(
							&counterparty_node_id,
							request_id,
							intercept_scid,
							LSPS2_CHANNEL_CLTV_EXPIRY_DELTA,
							service_config.client_trusts_lsp,
							user_channel_id,
						)
						.await
					{
						Ok(()) => {},
						Err(e) => {
							log_error!(
								self.logger,
								"Failed to provide invoice parameters: {:?}",
								e
							);
							return;
						},
					}
				} else {
					log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as LSPS2 liquidity service was not configured.",);
					return;
				}
			},
			LSPS2ServiceEvent::OpenChannel {
				their_network_key,
				user_channel_id,
				max_client_to_self_delay,
				..
			} => {
				if self.liquidity_manager.lsps2_service_handler().is_none() {
					log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as LSPS2 liquidity service was not configured.",);
					return;
				};
				if let Some(max_delay) = max_client_to_self_delay {
					self.buy_max_client_to_self_delay
						.lock()
						.expect("lock")
						.insert(user_channel_id, max_delay);
				}
				// Served from the buys awaiting a channel, as a deferred buy is later.
				self.request_buy_served_or_failed(their_network_key, user_channel_id);
			},
		}
	}

	/// Asks for the buys of `counterparty_node_id` awaiting a channel to be served, e.g., once its
	/// channel became ready or it reconnected. While it is offline they keep waiting.
	pub(crate) fn request_buys_served(&self, counterparty_node_id: PublicKey) {
		self.request(counterparty_node_id, None);
	}

	/// Like [`Self::request_buys_served`], but fails the buy `user_channel_id` back if its client is
	/// offline.
	fn request_buy_served_or_failed(&self, counterparty_node_id: PublicKey, user_channel_id: u128) {
		self.request(counterparty_node_id, Some(user_channel_id));
	}

	/// Schedules cancellation of any unnegotiated pending LSPS2 splices for `counterparty_node_id`
	/// if it is still disconnected when the async buy-serving task runs.
	pub(crate) fn request_cancel_disconnected_splices(&self, counterparty_node_id: PublicKey) {
		if self.liquidity_manager.lsps2_service_handler().is_none() {
			return;
		}
		self.disconnected_peers_to_cancel.lock().expect("lock").insert(counterparty_node_id);
		self.buys_to_serve_notify.notify_one();
	}

	/// Cancels any unnegotiated pending LSPS2 splice on `channel_id` if `counterparty_node_id` is
	/// offline, returning `true` when one was canceled so signing is skipped.
	pub(crate) fn cancel_unnegotiated_splices_if_offline(
		&self, counterparty_node_id: &PublicKey, channel_id: &ChannelId,
	) -> bool {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return false;
		};
		let Some(peer_manager) =
			self.peer_manager.read().expect("lock").as_ref().and_then(|weak| weak.upgrade())
		else {
			return false;
		};
		if peer_manager.peer_by_node_id(counterparty_node_id).is_some() {
			return false;
		}
		let mut canceled = false;
		for ps in lsps2_service_handler.pending_splices(Some(counterparty_node_id)) {
			if !ps.negotiated && ps.channel_id == *channel_id {
				if self
					.channel_manager
					.cancel_funding_contributed_for(
						&ps.channel_id,
						&ps.counterparty_node_id,
						ps.user_splice_id,
					)
					.is_ok()
				{
					log_info!(
						self.logger,
						"Canceled unnegotiated LSPS2 splice {} on channel {} before signing as peer {} is offline",
						ps.user_splice_id,
						channel_id,
						counterparty_node_id,
					);
					canceled = true;
				}
			}
		}
		canceled
	}

	fn request(&self, counterparty_node_id: PublicKey, fail_if_offline: Option<u128>) {
		if self.liquidity_manager.lsps2_service_handler().is_none() {
			return;
		}
		self.buys_to_serve
			.lock()
			.expect("lock")
			.entry(counterparty_node_id)
			.or_default()
			.extend(fail_if_offline);
		self.buys_to_serve_notify.notify_one();
	}

	/// Waits for [`Self::request_buys_served`] or [`Self::request_cancel_disconnected_splices`].
	pub(crate) async fn buys_to_serve_requested(&self) {
		self.buys_to_serve_notify.notified().await
	}

	/// Serves the buys asked for through [`Self::request_buys_served`] after cancelling any
	/// unnegotiated pending splices for still-disconnected peers.
	pub(crate) async fn serve_requested_buys(&self) {
		self.cancel_disconnected_splices();
		let counterparties: Vec<(PublicKey, HashSet<u128>)> =
			self.buys_to_serve.lock().expect("lock").drain().collect();
		for (counterparty_node_id, fail_if_offline) in counterparties {
			self.serve_buys(&counterparty_node_id, &fail_if_offline).await;
		}
	}

	fn cancel_disconnected_splices(&self) {
		let peers: Vec<PublicKey> =
			self.disconnected_peers_to_cancel.lock().expect("lock").drain().collect();
		if peers.is_empty() {
			return;
		}
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let Some(peer_manager) =
			self.peer_manager.read().expect("lock").as_ref().and_then(|weak| weak.upgrade())
		else {
			return;
		};
		for peer in peers {
			// Skip if the peer already reconnected before this async task ran.
			if peer_manager.peer_by_node_id(&peer).is_some() {
				continue;
			}
			for ps in lsps2_service_handler.pending_splices(Some(&peer)) {
				if !ps.negotiated {
					match self.channel_manager.cancel_funding_contributed_for(
						&ps.channel_id,
						&ps.counterparty_node_id,
						ps.user_splice_id,
					) {
						Ok(()) => {
							log_info!(
								self.logger,
								"Canceled unnegotiated LSPS2 splice {} on channel {} after peer {} disconnected",
								ps.user_splice_id,
								ps.channel_id,
								peer,
							);
						},
						Err(e) => {
							log_debug!(
								self.logger,
								"Did not cancel pending LSPS2 splice {} on channel {} after disconnect: {:?}",
								ps.user_splice_id,
								ps.channel_id,
								e,
							);
						},
					}
				}
			}
		}
	}

	fn canceled_or_pin_released_splices(&self) -> HashSet<u128> {
		let mut skip = self.expiry_canceled_splices.lock().expect("lock").clone();
		skip.extend(self.pin_released_splices.lock().expect("lock").iter().copied());
		skip
	}

	/// Time until the earliest `valid_until` or `120 s` deferral deadline across deferred buys,
	/// unnegotiated pending splices, and active `BuyReservations`.
	pub(crate) fn next_valid_until_deadline(&self) -> Option<Duration> {
		let lsps2_service_handler = self.liquidity_manager.lsps2_service_handler()?;
		let now_utc = Utc::now();
		let now_mono = Instant::now();
		let peers: Vec<PublicKey> =
			self.deferred_peers.lock().expect("lock").iter().copied().collect();
		let mut expiries = Vec::new();
		for peer in peers {
			let open_user_channel_ids: HashSet<u128> = self
				.channel_manager
				.list_channels_with_counterparty(&peer)
				.into_iter()
				.map(|channel| channel.user_channel_id)
				.collect();
			for buy in lsps2_service_handler.buys_awaiting_channel(&peer) {
				if !open_user_channel_ids.contains(&buy.user_channel_id) {
					expiries.push(buy.valid_until.0);
				}
			}
		}
		let already_canceled = self.expiry_canceled_splices.lock().expect("lock").clone();
		for ps in lsps2_service_handler.pending_splices(None) {
			if !ps.negotiated && !already_canceled.contains(&ps.user_splice_id) {
				expiries.push(ps.valid_until.0);
			}
		}
		let skip_splices = self.canceled_or_pin_released_splices();
		let wait_deadlines = self
			.buy_reservations
			.lock()
			.expect("lock")
			.pending_wait_for_deadlines(&skip_splices);
		for deadline in wait_deadlines {
			let remaining = deadline.saturating_duration_since(now_mono);
			let target_utc = now_utc
				+ chrono::Duration::from_std(remaining).expect("valid wait_for_deadline duration");
			expiries.push(target_utc);
		}
		let retry_at = *self.expiry_retry_at.lock().expect("lock");
		earliest_expiry_delay(now_utc, expiries, retry_at)
	}

	fn schedule_expiry_persist_retry(&self) {
		let backoff = chrono::Duration::from_std(LSPS2_EXPIRY_PERSIST_RETRY_BACKOFF)
			.expect("valid backoff duration");
		*self.expiry_retry_at.lock().expect("lock") = Some(Utc::now() + backoff);
	}

	fn prune_expiry_canceled_splices(&self) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let active_unnegotiated: HashSet<u128> = lsps2_service_handler
			.pending_splices(None)
			.into_iter()
			.filter(|ps| !ps.negotiated)
			.map(|ps| ps.user_splice_id)
			.collect();
		self.expiry_canceled_splices
			.lock()
			.expect("lock")
			.retain(|id| active_unnegotiated.contains(id));
		self.pin_released_splices
			.lock()
			.expect("lock")
			.retain(|id| active_unnegotiated.contains(id));
		let live_awaiting = lsps2_service_handler.live_paid_buy_ids().awaiting_channel;
		self.pin_released_awaiting_splice_lock
			.lock()
			.expect("lock")
			.retain(|buy_id, _| live_awaiting.contains(buy_id));
	}

	fn is_waiting_on_client_splice(
		&self, peer: &PublicKey, buy_id: u128, channels: &[ChannelDetails],
		service_config: &LSPS2ServiceConfig,
	) -> bool {
		let client_channels: Vec<ClientChannel> = channels.iter().map(client_channel).collect();
		let init_features = self.peer_init_features(peer);
		let amt_to_forward_msat = self
			.liquidity_manager
			.lsps2_service_handler()
			.and_then(|h| {
				h.buys_awaiting_channel(peer)
					.into_iter()
					.find(|b| b.user_channel_id == buy_id)
					.map(|b| b.amt_to_forward_msat)
			})
			.unwrap_or(0);
		waiting_on_client_splice_for_channels(
			service_config.existing_client_buys,
			service_config.client_trusts_lsp,
			init_features.as_ref().map(|f| f.supports_splicing()),
			amt_to_forward_msat,
			&client_channels,
		)
	}

	async fn handle_expired_open_buy(
		&self, peer: &PublicKey, buy_id: u128, is_open_funding: bool,
		opening_channel_id: Option<ChannelId>, persist_failed: &mut bool,
	) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let mut channels = self.channel_manager.list_channels_with_counterparty(peer);
		let mut retried_unavailable = false;
		loop {
			if let Some(channel) = channels.iter().find(|ch| ch.user_channel_id == buy_id) {
				match self.channel_manager.close_unfunded_outbound_v1_channel(
					&channel.channel_id,
					peer,
					"LSPS2 pending channel open timed out".to_string(),
				) {
					Ok(UnfundedCloseOutcome::AlreadyFunded) => {
						log_info!(
							self.logger,
							"LSPS2 open {} on channel {} with {} already funded at 120 s deadline",
							buy_id,
							channel.channel_id,
							peer,
						);
						self.buy_reservations
							.lock()
							.expect("lock")
							.handle_already_funded_open(buy_id);
						return;
					},
					Ok(UnfundedCloseOutcome::Closed) => {
						log_info!(
							self.logger,
							"Closed timed-out unfunded LSPS2 open {} on channel {} with {}",
							buy_id,
							channel.channel_id,
							peer,
						);
						match lsps2_service_handler
							.channel_open_failed_for_channel(
								peer,
								buy_id,
								&channel.channel_id,
								InterceptedHTLCFailureReason::TemporaryChannelFailure,
							)
							.await
						{
							Ok(()) | Err(LSPS2ServiceError::InvalidState(_)) => {
								self.buy_reservations.lock().expect("lock").release(buy_id);
								self.buy_max_client_to_self_delay
									.lock()
									.expect("lock")
									.remove(&buy_id);
							},
							Err(LSPS2ServiceError::PersistenceFailed(e)) => {
								log_error!(
									self.logger,
									"Failed to persist timed-out LSPS2 open {} failure on channel {}: {:?}",
									buy_id,
									channel.channel_id,
									e,
								);
								*persist_failed = true;
							},
						}
						return;
					},
					Err(APIError::ChannelUnavailable { .. }) if !retried_unavailable => {
						retried_unavailable = true;
						if self.buy_reservations.lock().expect("lock").get(buy_id).is_none() {
							return;
						}
						channels = self.channel_manager.list_channels_with_counterparty(peer);
						continue;
					},
					Err(e) => {
						log_debug!(
							self.logger,
							"Did not close timed-out LSPS2 open {} on channel {}: {:?}",
							buy_id,
							channel.channel_id,
							e,
						);
						self.buy_reservations.lock().expect("lock").clear_wait_for_deadline(buy_id);
						return;
					},
				}
			}
			if is_open_funding {
				if let Some(ch_id) = opening_channel_id {
					match lsps2_service_handler
						.channel_open_failed_for_channel(
							peer,
							buy_id,
							&ch_id,
							InterceptedHTLCFailureReason::TemporaryChannelFailure,
						)
						.await
					{
						Ok(()) | Err(LSPS2ServiceError::InvalidState(_)) => {
							self.buy_reservations.lock().expect("lock").release(buy_id);
							self.buy_max_client_to_self_delay
								.lock()
								.expect("lock")
								.remove(&buy_id);
						},
						Err(LSPS2ServiceError::PersistenceFailed(e)) => {
							log_error!(
								self.logger,
								"Failed to persist timed-out LSPS2 open {} failure on missing channel {}: {:?}",
								buy_id,
								ch_id,
								e,
							);
							*persist_failed = true;
						},
					}
				} else if matches!(
					self.fail_channel_open_with_reason(
						peer,
						buy_id,
						InterceptedHTLCFailureReason::TemporaryChannelFailure,
					)
					.await,
					Err(LSPS2ServiceError::PersistenceFailed(_))
				) {
					*persist_failed = true;
				}
			}
			return;
		}
	}

	/// Fails deferred buys whose `valid_until` has passed with `UnknownNextPeer`, cancels expired
	/// unnegotiated pending splices, and enforces `120 s` `wait_for_deadline` expiries.
	pub(crate) async fn fail_expired_buys(&self) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let now = Utc::now();
		let now_mono = Instant::now();
		let mut touched_peers: HashSet<PublicKey> =
			self.deferred_peers.lock().expect("lock").iter().copied().collect();
		let mut persist_failed = false;

		for &peer in &touched_peers {
			let open_user_channel_ids: HashSet<u128> = self
				.channel_manager
				.list_channels_with_counterparty(&peer)
				.into_iter()
				.map(|channel| channel.user_channel_id)
				.collect();
			for buy in lsps2_service_handler.buys_awaiting_channel(&peer) {
				if open_user_channel_ids.contains(&buy.user_channel_id) {
					continue;
				}
				if now >= buy.valid_until.0 {
					log_info!(
						self.logger,
						"Failing expired LSPS2 buy {} of {} back with UnknownNextPeer",
						buy.user_channel_id,
						peer,
					);
					match self
						.fail_channel_open_with_reason(
							&peer,
							buy.user_channel_id,
							InterceptedHTLCFailureReason::UnknownNextPeer,
						)
						.await
					{
						Ok(()) | Err(LSPS2ServiceError::InvalidState(_)) => {},
						Err(LSPS2ServiceError::PersistenceFailed(_)) => {
							persist_failed = true;
						},
					}
				}
			}
		}

		self.prune_expiry_canceled_splices();
		for ps in lsps2_service_handler.pending_splices(None) {
			if !ps.negotiated && now >= ps.valid_until.0 {
				let first_cancel =
					self.expiry_canceled_splices.lock().expect("lock").insert(ps.user_splice_id);
				if first_cancel {
					// Retain ps.user_splice_id on every outcome so next_valid_until_deadline never
					// spins; prune_expiry_canceled_splices clears it once the splice exits PendingSplice.
					match self.channel_manager.cancel_funding_contributed_for_checked(
						&ps.channel_id,
						&ps.counterparty_node_id,
						ps.user_splice_id,
					) {
						Ok(CancelFundingOutcome::Canceled) => {},
						Ok(CancelFundingOutcome::AlreadySigned) => {
							log_info!(
								self.logger,
								"Expired LSPS2 splice {} (buy {}) on channel {} with {} is already signed",
								ps.user_splice_id,
								ps.user_channel_id,
								ps.channel_id,
								ps.counterparty_node_id,
							);
							self.buy_reservations
								.lock()
								.expect("lock")
								.mark_splice_signed_by_splice_id(ps.user_splice_id, now_mono);
						},
						Ok(CancelFundingOutcome::NotFound) => {
							log_debug!(
								self.logger,
								"Expired LSPS2 splice {} (buy {}) on channel {} with {} not found in ChannelManager",
								ps.user_splice_id,
								ps.user_channel_id,
								ps.channel_id,
								ps.counterparty_node_id,
							);
							self.buy_reservations
								.lock()
								.expect("lock")
								.clear_wait_for_deadline(ps.user_channel_id);
						},
						Err(e) => {
							log_debug!(
								self.logger,
								"Did not cancel expired LSPS2 splice {} on channel {}: {:?}",
								ps.user_splice_id,
								ps.channel_id,
								e,
							);
							self.buy_reservations
								.lock()
								.expect("lock")
								.clear_wait_for_deadline(ps.user_channel_id);
						},
					}
				}
			}
		}

		let skip_splices = self.canceled_or_pin_released_splices();
		let expired_wait = self
			.buy_reservations
			.lock()
			.expect("lock")
			.expired_wait_for_reservations(now_mono, &skip_splices);
		let service_config = self.lsps2_service.as_ref().map(|s| s.service_config.clone());
		for entry in expired_wait {
			let peer = entry.counterparty_node_id;
			let buy_id = entry.user_channel_id;
			// Re-check deadline and stage after any prior .await.
			if !self
				.buy_reservations
				.lock()
				.expect("lock")
				.matches_expired_wait_for(buy_id, entry.stage, Instant::now())
			{
				continue;
			}
			touched_peers.insert(peer);
			match entry.stage {
				ExpiredWaitForStage::SpliceFunding { user_splice_id } => {
					let pending = lsps2_service_handler.pending_splices(Some(&peer));
					let Some(ps) = pending
						.into_iter()
						.find(|ps| !ps.negotiated && ps.user_splice_id == user_splice_id)
					else {
						log_debug!(
							self.logger,
							"Timed-out LSPS2 splice {} (buy {}) with {} absent from pending_splices; clearing deadline",
							user_splice_id,
							buy_id,
							peer,
						);
						self.buy_reservations.lock().expect("lock").clear_wait_for_deadline(buy_id);
						continue;
					};
					let channels = self.channel_manager.list_channels_with_counterparty(&peer);
					let waiting_on_client_splice = channels
						.iter()
						.find(|ch| ch.channel_id == ps.channel_id)
						.is_some_and(|ch| client_channel(ch).has_negotiated_splice);
					if waiting_on_client_splice {
						self.pin_released_splices.lock().expect("lock").insert(user_splice_id);
					} else {
						self.expiry_canceled_splices.lock().expect("lock").insert(user_splice_id);
					}
					match self.channel_manager.cancel_funding_contributed_for_checked(
						&ps.channel_id,
						&peer,
						user_splice_id,
					) {
						Ok(CancelFundingOutcome::Canceled) => {
							if waiting_on_client_splice {
								log_info!(
									self.logger,
									"Releasing soft pin for timed-out LSPS2 splice {} (buy {}) on channel {} while client splice awaits confirmation",
									user_splice_id,
									buy_id,
									ps.channel_id,
								);
							} else {
								log_info!(
									self.logger,
									"Canceling timed-out LSPS2 splice {} (buy {}) on channel {} with {}",
									user_splice_id,
									buy_id,
									ps.channel_id,
									peer,
								);
							}
						},
						Ok(CancelFundingOutcome::AlreadySigned) => {
							log_info!(
								self.logger,
								"Timed-out LSPS2 splice {} (buy {}) on channel {} with {} is already signed",
								user_splice_id,
								buy_id,
								ps.channel_id,
								peer,
							);
							self.pin_released_splices.lock().expect("lock").remove(&user_splice_id);
							self.expiry_canceled_splices
								.lock()
								.expect("lock")
								.remove(&user_splice_id);
							self.buy_reservations
								.lock()
								.expect("lock")
								.mark_splice_signed_by_splice_id(user_splice_id, now_mono);
						},
						Ok(CancelFundingOutcome::NotFound) => {
							log_debug!(
								self.logger,
								"Timed-out LSPS2 splice {} (buy {}) on channel {} with {} not found in ChannelManager",
								user_splice_id,
								buy_id,
								ps.channel_id,
								peer,
							);
							self.pin_released_splices.lock().expect("lock").remove(&user_splice_id);
							self.expiry_canceled_splices
								.lock()
								.expect("lock")
								.remove(&user_splice_id);
							self.buy_reservations
								.lock()
								.expect("lock")
								.clear_wait_for_deadline(buy_id);
						},
						Err(e) => {
							log_debug!(
								self.logger,
								"Did not cancel timed-out LSPS2 splice {} (buy {}) on channel {}: {:?}",
								user_splice_id,
								buy_id,
								ps.channel_id,
								e,
							);
							self.pin_released_splices.lock().expect("lock").remove(&user_splice_id);
							self.expiry_canceled_splices
								.lock()
								.expect("lock")
								.remove(&user_splice_id);
							self.buy_reservations
								.lock()
								.expect("lock")
								.clear_wait_for_deadline(buy_id);
						},
					}
				},
				ExpiredWaitForStage::OpenFunding { opening_channel_id } => {
					self.handle_expired_open_buy(
						&peer,
						buy_id,
						true,
						opening_channel_id,
						&mut persist_failed,
					)
					.await;
				},
				ExpiredWaitForStage::PaidInFlight => {
					let channels = self.channel_manager.list_channels_with_counterparty(&peer);
					if channels.iter().any(|ch| ch.user_channel_id == buy_id) {
						self.handle_expired_open_buy(
							&peer,
							buy_id,
							false,
							None,
							&mut persist_failed,
						)
						.await;
					} else {
						let waiting_on_client_splice = service_config.as_ref().is_some_and(|cfg| {
							self.is_waiting_on_client_splice(&peer, buy_id, &channels, cfg)
						});
						if waiting_on_client_splice {
							log_info!(
								self.logger,
								"Releasing soft pin for timed-out LSPS2 buy {} of {} while client splice awaits confirmation",
								buy_id,
								peer,
							);
							self.pin_released_awaiting_splice_lock
								.lock()
								.expect("lock")
								.insert(buy_id, peer);
							self.buy_reservations.lock().expect("lock").release(buy_id);
						} else {
							let past_valid_until = lsps2_service_handler
								.buys_awaiting_channel(&peer)
								.into_iter()
								.any(|b| b.user_channel_id == buy_id && now >= b.valid_until.0);
							if past_valid_until {
								continue;
							}
							log_info!(
								self.logger,
								"Failing timed-out LSPS2 buy {} of {} back with TemporaryChannelFailure",
								buy_id,
								peer,
							);
							if matches!(
								self.fail_channel_open_with_reason(
									&peer,
									buy_id,
									InterceptedHTLCFailureReason::TemporaryChannelFailure,
								)
								.await,
								Err(LSPS2ServiceError::PersistenceFailed(_))
							) {
								persist_failed = true;
							}
						}
					}
				},
			}
		}

		let skip_splices = self.canceled_or_pin_released_splices();
		for peer in touched_peers {
			let open_user_channel_ids: HashSet<u128> = self
				.channel_manager
				.list_channels_with_counterparty(&peer)
				.into_iter()
				.map(|channel| channel.user_channel_id)
				.collect();
			let has_wait_deadline = self
				.buy_reservations
				.lock()
				.expect("lock")
				.has_pending_wait_for_deadline_for_peer(&peer, &skip_splices);
			let still_deferred = has_wait_deadline
				|| lsps2_service_handler
					.buys_awaiting_channel(&peer)
					.into_iter()
					.any(|buy| !open_user_channel_ids.contains(&buy.user_channel_id));
			if still_deferred {
				self.deferred_peers.lock().expect("lock").insert(peer);
			} else {
				self.deferred_peers.lock().expect("lock").remove(&peer);
			}
		}

		if persist_failed {
			self.schedule_expiry_persist_retry();
		} else {
			*self.expiry_retry_at.lock().expect("lock") = None;
		}
	}

	/// Provides the liquidity for every buy of `counterparty_node_id` that awaits a channel.
	///
	/// lightning-liquidity emits `OpenChannel` once per buy and does not replay it, so a buy we
	/// deferred is served from its listing in `buys_awaiting_channel` later.
	async fn serve_buys(&self, counterparty_node_id: &PublicKey, fail_if_offline: &HashSet<u128>) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let Some(service_config) = self.lsps2_service.as_ref().map(|s| s.service_config.clone())
		else {
			return;
		};
		for buy in lsps2_service_handler.buys_awaiting_channel(counterparty_node_id) {
			let still_awaiting = lsps2_service_handler
				.buys_awaiting_channel(counterparty_node_id)
				.into_iter()
				.any(|live| live.user_channel_id == buy.user_channel_id);
			if !still_awaiting {
				continue;
			}
			let fail_if_offline = fail_if_offline.contains(&buy.user_channel_id);
			self.serve_buy(counterparty_node_id, buy, &service_config, fail_if_offline).await;
		}
		let open_user_channel_ids: HashSet<u128> = self
			.channel_manager
			.list_channels_with_counterparty(counterparty_node_id)
			.into_iter()
			.map(|channel| channel.user_channel_id)
			.collect();
		let skip_splices = self.canceled_or_pin_released_splices();
		let has_wait_deadline = self
			.buy_reservations
			.lock()
			.expect("lock")
			.has_pending_wait_for_deadline_for_peer(counterparty_node_id, &skip_splices);
		let has_deferred = has_wait_deadline
			|| lsps2_service_handler
				.buys_awaiting_channel(counterparty_node_id)
				.into_iter()
				.any(|buy| !open_user_channel_ids.contains(&buy.user_channel_id));
		if has_deferred {
			self.deferred_peers.lock().expect("lock").insert(*counterparty_node_id);
		} else {
			self.deferred_peers.lock().expect("lock").remove(counterparty_node_id);
		}
	}

	async fn serve_buy(
		&self, their_network_key: &PublicKey, buy: BuyAwaitingChannel,
		service_config: &LSPS2ServiceConfig, fail_if_offline: bool,
	) {
		let channels = self.channel_manager.list_channels_with_counterparty(their_network_key);
		// A buy stays listed while the channel opened for it is pending.
		if channels.iter().any(|channel| channel.user_channel_id == buy.user_channel_id) {
			return;
		}
		if Utc::now() >= buy.valid_until.0 {
			log_info!(
				self.logger,
				"Failing expired LSPS2 buy {} of {} back with UnknownNextPeer",
				buy.user_channel_id,
				their_network_key,
			);
			if matches!(
				self.fail_channel_open_with_reason(
					their_network_key,
					buy.user_channel_id,
					InterceptedHTLCFailureReason::UnknownNextPeer,
				)
				.await,
				Err(LSPS2ServiceError::PersistenceFailed(_))
			) {
				self.schedule_expiry_persist_retry();
			}
			return;
		}

		let peer_manager =
			self.peer_manager.read().expect("lock").as_ref().and_then(|weak| weak.upgrade());
		let Some(peer_manager) = peer_manager else {
			debug_assert!(false, "Failed to handle LSPS2ServiceEvent as peer manager isn't available. This should never happen.",);
			log_error!(self.logger, "Failed to handle LSPS2ServiceEvent as peer manager isn't available. This should never happen.",);
			return;
		};

		let Some(peer) = peer_manager.peer_by_node_id(their_network_key) else {
			if fail_if_offline {
				log_error!(
					self.logger,
					"Failed to provide LSPS2 liquidity to {} due to peer not being connected.",
					their_network_key,
				);
				// TODO: We fail a new buy's payment back here. Eventually it could wait for the
				// client to reconnect, as a deferred buy does.
				self.fail_channel_open(their_network_key, buy.user_channel_id).await;
			} else {
				// Served again once the client reconnects, bounded by MAX_WAIT_FOR_PIN_HOLD.
				self.buy_reservations.lock().expect("lock").set_wait_for_deadline_if_absent(
					buy.user_channel_id,
					Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
				);
				log_debug!(
					self.logger,
					"Deferring LSPS2 buy {} until {} reconnects",
					buy.user_channel_id,
					their_network_key,
				);
			}
			return;
		};

		let client_channels: Vec<ClientChannel> = channels.iter().map(client_channel).collect();
		let plan = plan_jit_liquidity(
			peer.init_features.supports_splicing(),
			service_config.client_trusts_lsp,
			service_config.existing_client_buys,
			buy.amt_to_forward_msat,
			&client_channels,
		);
		let pin_released_waiting = self
			.pin_released_awaiting_splice_lock
			.lock()
			.expect("lock")
			.contains_key(&buy.user_channel_id);
		if pin_released_waiting {
			let target_has_negotiated_splice = match plan {
				JitLiquidityPlan::Splice(ch_id) | JitLiquidityPlan::WaitFor(ch_id) => {
					client_channels
						.iter()
						.find(|c| c.channel_id == ch_id)
						.is_some_and(|c| c.has_negotiated_splice)
				},
				JitLiquidityPlan::Open
				| JitLiquidityPlan::OpenBeside(_)
				| JitLiquidityPlan::FailBack(_) => false,
			};
			if target_has_negotiated_splice {
				log_debug!(
					self.logger,
					"Skipping re-pin for LSPS2 buy {} of {} while client splice awaits confirmation",
					buy.user_channel_id,
					their_network_key,
				);
				return;
			}
			self.pin_released_awaiting_splice_lock
				.lock()
				.expect("lock")
				.remove(&buy.user_channel_id);
		}
		log_debug!(
			self.logger,
			"Providing LSPS2 liquidity for buy {} of {}: {:?}",
			buy.user_channel_id,
			their_network_key,
			plan,
		);
		let open_anchor_reserve =
			self.open_additional_anchor_reserve_sats(their_network_key, Some(&peer.init_features));
		if let Some(kind) = BuyFundingKind::from_plan(plan, open_anchor_reserve) {
			let (snapshot_epoch, live_paid_ids) = self.snapshot_live_paid_buy_ids();
			let policy = self.admission_policy(service_config);
			let base_fee_rate = self
				.fee_estimator
				.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
				.to_sat_per_kwu();
			let cur_anchor_reserve_sats =
				total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
			let is_unestablished = self.is_peer_unestablished(their_network_key, &channels);
			let now = Instant::now();
			let promote_outcome = self.wallet.with_buy_reservations_and_snapshot(
				|buy_res, snapshot, bdk_locked, bdk_spent| {
					let ctx = ReconcileContext {
						snapshot,
						now,
						live_paid_ids: &live_paid_ids,
						snapshot_epoch,
						bdk_locked_outpoints: bdk_locked,
						bdk_spent_outpoints: bdk_spent,
						policy,
					};
					buy_res.promote_or_insert_paid(
						ctx,
						BuyAdmissionRequest {
							user_channel_id: buy.user_channel_id,
							counterparty_node_id: *their_network_key,
							kind,
							payment_size_msat: buy.amt_to_forward_msat,
							base_fee_rate_sat_per_kwu: base_fee_rate,
							is_unestablished,
							cur_anchor_reserve_sats,
						},
					)
				},
			);
			match promote_outcome {
				Ok(outcome) => {
					self.fail_back_unestablished(outcome.to_fail_back).await;
					match outcome.result {
						Ok(PromoteResult::Pinned(_) | PromoteResult::AlreadyFunding)
						| Err(BuyAdmissionRejection::InsufficientConfirmedCoins) => {},
						Err(
							rejection @ (BuyAdmissionRejection::PeerPaidCapReached
							| BuyAdmissionRejection::UnestablishedBudgetExhausted
							| BuyAdmissionRejection::InsufficientSpendableReserve
							| BuyAdmissionRejection::PaidShortfall
							| BuyAdmissionRejection::EstablishedUnpaidPoolCapReached),
						) => {
							log_info!(
								self.logger,
								"Failing LSPS2 buy {} of {} back on paid promotion: {:?}",
								buy.user_channel_id,
								their_network_key,
								rejection,
							);
							self.fail_channel_open(their_network_key, buy.user_channel_id).await;
							return;
						},
					}
				},
				Err(e) => {
					log_error!(
						self.logger,
						"Failing LSPS2 buy {} of {} back: wallet snapshot unavailable: {:?}",
						buy.user_channel_id,
						their_network_key,
						e,
					);
					self.fail_channel_open(their_network_key, buy.user_channel_id).await;
					return;
				},
			}
		}
		match plan {
			JitLiquidityPlan::FailBack(reason) => {
				log_info!(
					self.logger,
					"Failing LSPS2 buy {} of {} back rather than opening a channel beside its channel: {:?}",
					buy.user_channel_id,
					their_network_key,
					reason,
				);
				self.fail_channel_open(their_network_key, buy.user_channel_id).await
			},
			JitLiquidityPlan::Open | JitLiquidityPlan::OpenBeside(_) => {
				self.open_jit_channel(
					*their_network_key,
					peer.init_features,
					buy.amt_to_forward_msat,
					buy.user_channel_id,
					service_config,
				)
				.await
			},
			JitLiquidityPlan::Splice(channel_id) => {
				self.splice_jit_liquidity(their_network_key, &buy, channel_id, service_config).await
			},
			// Served again on that channel's `ChannelReady`, or once an HTLC to the client settles or
			// fails back.
			JitLiquidityPlan::WaitFor(_) => {
				self.buy_reservations.lock().expect("lock").set_wait_for_deadline_if_absent(
					buy.user_channel_id,
					Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
				);
			},
		}
	}

	async fn open_jit_channel(
		&self, their_network_key: PublicKey, init_features: InitFeatures, amt_to_forward_msat: u64,
		user_channel_id: u128, service_config: &LSPS2ServiceConfig,
	) {
		// Fail if we have insufficient onchain funds available.
		let channel_amount_sats =
			jit_liquidity_sats(amt_to_forward_msat, service_config.channel_over_provisioning_ppm);
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let spendable_amount_sats =
			self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0);
		let anchor_channel =
			crate::peer_may_negotiate_anchor_channel_type(&self.config, &init_features);
		let additional_reserve_required = crate::new_channel_anchor_reserve_sats(
			&self.config,
			&their_network_key,
			anchor_channel,
		);
		let total_anchor_reserve_sats =
			cur_anchor_reserve_sats.saturating_add(additional_reserve_required);
		let required_funds_sats = channel_amount_sats.saturating_add(additional_reserve_required);
		if spendable_amount_sats < required_funds_sats {
			log_error!(self.logger,
				"Unable to create channel due to insufficient funds. Available: {}sats, Required: {}sats",
				spendable_amount_sats, required_funds_sats,
			);
			log_info!(
				self.logger,
				"{}",
				format_buy_failed_for_coins_log(
					BuyAction::Open,
					user_channel_id,
					channel_amount_sats,
					self.wallet.funding_coins_summary(),
					total_anchor_reserve_sats,
				),
			);
			// TODO: We fail the payment back here. Eventually we will need to remember
			// the pending requests and regularly retry opening the channel until we
			// succeed.
			self.fail_channel_open(&their_network_key, user_channel_id).await;
			return;
		}

		// The funding transaction's fee is paid from the same on-chain funds, so we can't
		// fund more than we would when opening a channel with all of them.
		let funding_fee_rate =
			self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		let max_amount =
			match self.wallet.get_max_funding_amount(total_anchor_reserve_sats, funding_fee_rate) {
				Ok(max_amount) => max_amount,
				Err(e) => {
					log_error!(
						self.logger,
						"Unable to create channel as the maximum funding amount couldn't be determined: {:?}",
						e,
					);
					if matches!(e, Error::InsufficientFunds) {
						log_info!(
							self.logger,
							"{}",
							format_buy_failed_for_coins_log(
								BuyAction::Open,
								user_channel_id,
								channel_amount_sats,
								self.wallet.funding_coins_summary(),
								total_anchor_reserve_sats,
							),
						);
					}
					self.fail_channel_open(&their_network_key, user_channel_id).await;
					return;
				},
			};
		if channel_amount_sats > max_amount {
			log_error!(self.logger,
				"Unable to create channel due to insufficient funds. Requested: {}sats, Maximum: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
				channel_amount_sats, max_amount, funding_fee_rate.to_sat_per_kwu(), total_anchor_reserve_sats,
			);
			log_info!(
				self.logger,
				"{}",
				format_buy_failed_for_coins_log(
					BuyAction::Open,
					user_channel_id,
					channel_amount_sats,
					self.wallet.funding_coins_summary(),
					total_anchor_reserve_sats,
				),
			);
			self.fail_channel_open(&their_network_key, user_channel_id).await;
			return;
		}

		let mut config = self.channel_manager.get_current_config().clone();

		// If we act as an LSPS2 service, the HTLC-value-in-flight must be 100% of the
		// channel value to ensure we can forward the initial payment. That cap only
		// applies to unannounced channels, so the channel must also be unannounced.
		debug_assert_eq!(
			config
				.channel_handshake_config
				.unannounced_channel_max_inbound_htlc_value_in_flight_percentage,
			100
		);
		debug_assert!(!config.channel_handshake_config.announce_for_forwarding);
		debug_assert!(config.accept_forwards_to_priv_channels);

		// We set the forwarding fee to 0 for now as we're getting paid by the channel fee.
		//
		// TODO: revisit this decision eventually.
		config.channel_config.forwarding_fee_base_msat = 0;
		config.channel_config.forwarding_fee_proportional_millionths = 0;
		config.channel_config.inbound_splice_min_depth = service_config.inbound_splice_min_depth;
		config.channel_config.outbound_splice_min_depth = LSPS2_OUTBOUND_SPLICE_MIN_DEPTH;
		config.channel_config.contribute_only_to_own_splices =
			service_config.contribute_only_to_own_splices;

		// Ensure the client's `to_self_delay` doesn't exceed the limit agreed upon in the
		// selected opening fee parameters. Events persisted before the limit was carried
		// in the event fall back to our currently configured limit.
		let max_client_to_self_delay = self
			.buy_max_client_to_self_delay
			.lock()
			.expect("lock")
			.remove(&user_channel_id)
			.unwrap_or(service_config.max_client_to_self_delay);
		let their_to_self_delay = &mut config.channel_handshake_limits.their_to_self_delay;
		*their_to_self_delay = (*their_to_self_delay as u32).min(max_client_to_self_delay) as u16;

		let result = if service_config.disable_client_reserve {
			self.channel_manager.create_channel_to_trusted_peer_0reserve(
				their_network_key,
				channel_amount_sats,
				0,
				user_channel_id,
				None,
				Some(config),
			)
		} else {
			self.channel_manager.create_channel(
				their_network_key,
				channel_amount_sats,
				0,
				user_channel_id,
				None,
				Some(config),
			)
		};

		match result {
			Ok(temp_channel_id) => {
				{
					let mut buy_res = self.buy_reservations.lock().expect("lock");
					buy_res.set_opening_channel_id(user_channel_id, temp_channel_id);
					buy_res.set_wait_for_deadline_if_absent(
						user_channel_id,
						Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
					);
				}
				if let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler()
				{
					if let Err(e) = lsps2_service_handler
						.channel_open_initiated(
							&their_network_key,
							user_channel_id,
							&temp_channel_id,
						)
						.await
					{
						log_error!(
							self.logger,
							"Failed to record opening channel {} for LSPS2 buy {}: {:?}",
							temp_channel_id,
							user_channel_id,
							e,
						);
					}
				}
			},
			Err(e) => {
				let zero_reserve_string =
					if service_config.disable_client_reserve { "0reserve " } else { "" };
				log_error!(
					self.logger,
					"Failed to open LSPS2 {}channel to {}: {:?}",
					zero_reserve_string,
					their_network_key,
					e
				);
				// TODO: We fail the payment back here. Eventually we will need to remember
				// the pending requests and regularly retry opening the channel until we
				// succeed.
				self.fail_channel_open(&their_network_key, user_channel_id).await;
			},
		}
	}

	/// Splices the liquidity for `buy` into `channel_id`, binding the buy to a fresh
	/// `user_splice_id` first.
	async fn splice_jit_liquidity(
		&self, their_network_key: &PublicKey, buy: &BuyAwaitingChannel, channel_id: ChannelId,
		service_config: &LSPS2ServiceConfig,
	) {
		let Some(lsps2_service_handler) = self.liquidity_manager.lsps2_service_handler() else {
			return;
		};
		let user_splice_id = u128::from_ne_bytes(
			self.keys_manager.get_secure_random_bytes()[..16]
				.try_into()
				.expect("a 16-byte slice should convert into a [u8; 16]"),
		);
		if let Err(e) = lsps2_service_handler
			.splice_initiated(their_network_key, buy.user_channel_id, &channel_id, user_splice_id)
			.await
		{
			// The buy stays listed, to be served once the channel is free.
			self.buy_reservations.lock().expect("lock").set_wait_for_deadline_if_absent(
				buy.user_channel_id,
				Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
			);
			log_info!(
				self.logger,
				"Deferring LSPS2 buy {} as channel {} can't be spliced for it yet: {:?}",
				buy.user_channel_id,
				channel_id,
				e,
			);
			return;
		}

		let splice_amount_sats = jit_liquidity_sats(
			buy.amt_to_forward_msat,
			service_config.channel_over_provisioning_ppm,
		);
		if let Err(e) = self
			.initiate_splice(
				their_network_key,
				&channel_id,
				buy.user_channel_id,
				splice_amount_sats,
				user_splice_id,
			)
			.await
		{
			if e.channel_busy() {
				let unbound = lsps2_service_handler
					.splice_abandoned(their_network_key, &channel_id, Some(user_splice_id))
					.await
					.map_err(|e| {
						log_error!(
							self.logger,
							"Failed to unbind LSPS2 buy {} from channel {}: {:?}",
							buy.user_channel_id,
							channel_id,
							e,
						);
					})
					.is_ok();
				// A buy left bound is not served again, so only an unbound one can wait.
				if unbound {
					// Served again on the pending splice's `ChannelReady` or failure.
					self.buy_reservations.lock().expect("lock").set_wait_for_deadline_if_absent(
						buy.user_channel_id,
						Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
					);
					log_info!(
						self.logger,
						"Deferring LSPS2 buy {} as channel {} took another splice first: {}",
						buy.user_channel_id,
						channel_id,
						e,
					);
					return;
				}
			}
			log_error!(
				self.logger,
				"Failed to splice channel {} for LSPS2 buy {}: {}",
				channel_id,
				buy.user_channel_id,
				e,
			);
			if e.is_insufficient_coins() {
				let cur_anchor_reserve_sats =
					total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
				log_info!(
					self.logger,
					"{}",
					format_buy_failed_for_coins_log(
						BuyAction::Splice,
						buy.user_channel_id,
						splice_amount_sats,
						self.wallet.funding_coins_summary(),
						cur_anchor_reserve_sats,
					),
				);
			}
			if let Err(err) = lsps2_service_handler
				.splice_failed(
					their_network_key,
					&channel_id,
					Some(user_splice_id),
					InterceptedHTLCFailureReason::TemporaryChannelFailure,
				)
				.await
			{
				log_error!(
					self.logger,
					"LSPS2 service failed to handle failed splice for buy {}: {:?}",
					buy.user_channel_id,
					err,
				);
			}
			self.buy_reservations.lock().expect("lock").release(buy.user_channel_id);
			return;
		}
		self.buy_reservations.lock().expect("lock").set_wait_for_deadline_if_absent(
			buy.user_channel_id,
			Instant::now() + MAX_WAIT_FOR_PIN_HOLD,
		);
		log_info!(
			self.logger,
			"Splicing {}sats into channel {} for LSPS2 buy {} (splice_id {})",
			splice_amount_sats,
			channel_id,
			buy.user_channel_id,
			user_splice_id,
		);
		log_info!(
			self.logger,
			"{}",
			format_buy_served_log(
				BuyAction::Splice,
				buy.user_channel_id,
				splice_amount_sats,
				self.wallet.funding_coins_summary(),
			),
		);
		// If the peer disconnected while coin selection ran, cancel immediately rather than
		// holding the buy until reconnection or CLTV expiry.
		let peer_connected = self
			.peer_manager
			.read()
			.expect("lock")
			.as_ref()
			.and_then(|weak| weak.upgrade())
			.is_some_and(|pm| pm.peer_by_node_id(their_network_key).is_some());
		if !peer_connected {
			if let Err(e) = self.channel_manager.cancel_funding_contributed_for(
				&channel_id,
				their_network_key,
				user_splice_id,
			) {
				log_debug!(
					self.logger,
					"Did not cancel LSPS2 splice {} on channel {} after mid-selection disconnect: {:?}",
					user_splice_id,
					channel_id,
					e,
				);
			}
		}
	}

	async fn initiate_splice(
		&self, their_network_key: &PublicKey, channel_id: &ChannelId, user_channel_id: u128,
		splice_amount_sats: u64, user_splice_id: u128,
	) -> Result<(), SpliceStartError> {
		// Dropped before LDK takes the contribution, it lets another selection take its inputs.
		let selection = self
			.wallet
			.begin_selection()
			.await
			.map_err(|e| SpliceStartError::Reservation(e.into()))?;
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let available_sats =
			self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0);
		if available_sats < splice_amount_sats {
			return Err(SpliceStartError::InsufficientFunds {
				available_sats,
				required_sats: splice_amount_sats,
			});
		}

		let funding_template = self
			.channel_manager
			.splice_channel(channel_id, their_network_key)
			.map_err(SpliceStartError::Template)?;
		if funding_template.prior_contribution().is_some() {
			return Err(SpliceStartError::PriorContributionPending);
		}

		let min_feerate = self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding);
		let max_feerate = max_funding_feerate(min_feerate);
		// Contributing to a pending splice takes at least its RBF feerate, if within our maximum.
		let feerate = match funding_template.min_rbf_feerate() {
			Some(min_rbf_feerate) if min_rbf_feerate <= max_feerate => {
				min_feerate.max(min_rbf_feerate)
			},
			_ => min_feerate,
		};
		let coin_selection_source = Arc::new(Lsps2BuyCoinSelectionSource::new(
			Arc::clone(&self.wallet),
			Lsps2SpliceBuy {
				user_channel_id,
				counterparty_node_id: *their_network_key,
				user_splice_id,
				splice_amount_sats,
			},
		));
		let contribution = funding_template
			.splice_in(
				Amount::from_sat(splice_amount_sats),
				feerate,
				max_feerate,
				coin_selection_source,
			)
			.await
			.map_err(SpliceStartError::from)?
			.with_user_splice_id(user_splice_id);
		let inputs = contribution.inputs().iter().map(|input| input.outpoint()).collect();
		if let Err(e) = self.wallet.reserve_inputs(selection.owners(), *channel_id, inputs).await {
			let outputs = contribution.reserved_outputs().cloned().collect();
			if let Err(e) = self
				.wallet
				.release_selection_for_buy(&selection, outputs, Some(user_channel_id))
				.await
			{
				log_error!(self.logger, "Failed to release an unreserved contribution: {}", e);
			}
			return Err(SpliceStartError::Reservation(e.into()));
		}
		let contributed = {
			let _hand_over = self
				.wallet
				.begin_hand_over()
				.await
				.map_err(|e| SpliceStartError::Reservation(e.into()))?;
			self.channel_manager
				.funding_contributed(channel_id, their_network_key, contribution, None)
				.map_err(SpliceStartError::from)
		};
		if contributed.is_err() {
			let reconciled = self
				.wallet
				.reconcile_reservation_for_buy(selection.owners(), *channel_id, user_channel_id)
				.await;
			if let Err(e) = reconciled {
				log_error!(
					self.logger,
					"Failed to reconcile the inputs of channel {}: {}",
					channel_id,
					e
				);
				if e == crate::wallet::OwnerError::FailStopped {
					return Err(SpliceStartError::Reservation(e.into()));
				}
			}
		}
		contributed
	}
}

/// Why the splice for a buy could not be started.
#[derive(Debug)]
pub(crate) enum SpliceStartError {
	/// The channel's pending splice can no longer be replaced, and the buy's contribution can't be
	/// queued behind it.
	CannotReplacePending,
	/// A contribution of ours is queued or under negotiation on the channel.
	ContributionPending,
	InsufficientFunds {
		available_sats: u64,
		required_sats: u64,
	},
	/// Our contribution's fee rate is too low to replace the channel's pending splice.
	BelowRbfFeeRate,
	/// The channel's pending splice carries a contribution of ours, which a buy won't amend.
	PriorContributionPending,
	/// The channel refused the contribution for another reason.
	Refused(SpliceContributionError),
	/// The wallet could not record the contribution's inputs as reserved for the channel, or the
	/// node fail-stopped before LDK got it.
	Reservation(crate::Error),
	/// No funding template could be obtained for the channel.
	Template(APIError),
	/// No contribution could be built from the template.
	Unfunded(FundingContributionError),
}

impl SpliceStartError {
	/// Whether the channel is busy with another splice, so the buy is to wait for it rather than
	/// fail.
	pub(crate) fn channel_busy(&self) -> bool {
		match self {
			Self::CannotReplacePending
			| Self::ContributionPending
			| Self::BelowRbfFeeRate
			| Self::PriorContributionPending => true,
			Self::InsufficientFunds { .. }
			| Self::Refused(_)
			| Self::Reservation(_)
			| Self::Template(_)
			| Self::Unfunded(_) => false,
		}
	}

	/// Whether the failure was due to lacking on-chain coins to fund the splice.
	pub(crate) fn is_insufficient_coins(&self) -> bool {
		matches!(
			self,
			Self::InsufficientFunds { .. }
				| Self::Unfunded(FundingContributionError::CoinSelectionFailed)
		)
	}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuyAction {
	Open,
	Splice,
}

impl std::fmt::Display for BuyAction {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Open => f.write_str("open"),
			Self::Splice => f.write_str("splice"),
		}
	}
}

fn format_buy_served_log(
	action: BuyAction, user_channel_id: u128, needed_sats: u64, coins: FundingCoinsSummary,
) -> String {
	format!(
		"LSPS2 buy {} served ({}): needed={}sats, confirmed_unlocked={}sats (count={}, largest={}sats)",
		user_channel_id,
		action,
		needed_sats,
		coins.confirmed_unlocked_sats,
		coins.confirmed_unlocked_count,
		coins.confirmed_unlocked_largest_sats,
	)
}

fn format_buy_failed_for_coins_log(
	action: BuyAction, user_channel_id: u128, needed_sats: u64, coins: FundingCoinsSummary,
	anchor_reserve_sats: u64,
) -> String {
	format!(
		"LSPS2 buy {} failed for coins ({}): needed={}sats, confirmed_unlocked={}sats (count={}, largest={}sats), unconfirmed_change={}sats, anchor_reserve={}sats",
		user_channel_id,
		action,
		needed_sats,
		coins.confirmed_unlocked_sats,
		coins.confirmed_unlocked_count,
		coins.confirmed_unlocked_largest_sats,
		coins.unconfirmed_change_sats,
		anchor_reserve_sats,
	)
}

impl std::fmt::Display for SpliceStartError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::CannotReplacePending => {
				f.write_str("the channel's pending splice can no longer be replaced")
			},
			Self::ContributionPending => {
				f.write_str("a splice contribution is already pending on the channel")
			},
			Self::InsufficientFunds { available_sats, required_sats } => write!(
				f,
				"insufficient funds: available {}sats, required {}sats",
				available_sats, required_sats
			),
			Self::BelowRbfFeeRate => {
				f.write_str("the fee rate is too low to replace the channel's pending splice")
			},
			Self::PriorContributionPending => f.write_str("a prior splice contribution is pending"),
			Self::Refused(e) => write!(f, "{}", e),
			Self::Reservation(e) => {
				write!(f, "the contribution's inputs could not be reserved: {}", e)
			},
			Self::Template(e) => write!(f, "{:?}", e),
			Self::Unfunded(e) => write!(f, "{}", e),
		}
	}
}

impl From<SpliceContributionError> for SpliceStartError {
	fn from(error: SpliceContributionError) -> Self {
		match error {
			SpliceContributionError::ContributionPending => Self::ContributionPending,
			SpliceContributionError::NegotiationFailed {
				reason: NegotiationFailureReason::CannotInitiateRbf,
			} => Self::CannotReplacePending,
			SpliceContributionError::NegotiationFailed {
				reason: NegotiationFailureReason::FeeRateTooLow,
			} => Self::BelowRbfFeeRate,
			error => Self::Refused(error),
		}
	}
}

impl From<FundingContributionError> for SpliceStartError {
	fn from(error: FundingContributionError) -> Self {
		match error {
			FundingContributionError::FeeRateBelowRbfMinimum { .. } => Self::BelowRbfFeeRate,
			error => Self::Unfunded(error),
		}
	}
}

/// Validates a fixed-amount LSPS2 buy against configured bounds and opening fee params, returning
/// `amt_to_forward_msat` or the bLIP-52 wire rejection reason (`202` or `203`).
fn validate_fixed_buy(
	payment_size_msat: u64, service_config: &LSPS2ServiceConfig,
	opening_fee_params: &LSPS2OpeningFeeParams,
) -> Result<u64, LSPS2BuyRejectionReason> {
	if payment_size_msat < service_config.min_payment_size_msat {
		return Err(LSPS2BuyRejectionReason::PaymentSizeTooSmall {
			message: "Payment size is below minimum".to_string(),
		});
	}
	if payment_size_msat > service_config.max_payment_size_msat {
		return Err(LSPS2BuyRejectionReason::PaymentSizeTooLarge {
			message: "Payment size exceeds maximum".to_string(),
		});
	}
	let Some(opening_fee) = compute_opening_fee(
		payment_size_msat,
		opening_fee_params.min_fee_msat,
		opening_fee_params.proportional.into(),
	) else {
		return Err(LSPS2BuyRejectionReason::PaymentSizeTooLarge {
			message: "Opening fee calculation overflowed".to_string(),
		});
	};
	if opening_fee >= payment_size_msat {
		return Err(LSPS2BuyRejectionReason::PaymentSizeTooSmall {
			message: "Opening fee is not less than payment size".to_string(),
		});
	}
	Ok(payment_size_msat - opening_fee)
}

/// The liquidity provided for a buy forwarding `amt_to_forward_msat`: the amount plus the
/// over-provisioning, in satoshis.
pub(super) fn jit_liquidity_sats(amt_to_forward_msat: u64, over_provisioning_ppm: u32) -> u64 {
	let over_provisioning_msat =
		amt_to_forward_msat.saturating_mul(over_provisioning_ppm as u64) / 1_000_000;
	amt_to_forward_msat.saturating_add(over_provisioning_msat) / 1000
}

fn client_channel(details: &ChannelDetails) -> ClientChannel {
	let shutting_down = details
		.channel_shutdown_state
		.is_some_and(|state| state != ChannelShutdownState::NotShuttingDown);
	let outbound_htlcs_msat = details
		.pending_outbound_htlcs
		.iter()
		.filter(|htlc| counts_against_max_htlc_value_in_flight(htlc.state.as_ref()))
		.map(|htlc| htlc.amount_msat)
		.sum();
	let outbound_splice_min_depth_is_zero =
		details.config.is_some_and(|config| config.outbound_splice_min_depth == 0);
	let has_negotiated_splice = details.splice_details.as_ref().is_some_and(|splice| {
		splice
			.candidates
			.iter()
			.any(|candidate| matches!(candidate.status, SpliceCandidateStatus::Negotiated { .. }))
	});
	ClientChannel {
		channel_id: details.channel_id,
		channel_value_sats: details.channel_value_satoshis,
		outbound_splice_min_depth_is_zero,
		has_negotiated_splice,
		state: client_channel_state(
			details.is_channel_ready,
			shutting_down,
			details.counterparty.outbound_max_htlc_value_in_flight_msat,
			outbound_htlcs_msat,
		),
	}
}

/// Whether an HTLC to the client counts against its `max_htlc_value_in_flight_msat`. It counts from
/// when LDK queues it for the channel and, as in LDK's own check, stops once the client has
/// resolved it.
fn counts_against_max_htlc_value_in_flight(state: Option<&OutboundHTLCStateDetails>) -> bool {
	match state {
		None
		| Some(OutboundHTLCStateDetails::AwaitingForward)
		| Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd)
		| Some(OutboundHTLCStateDetails::Committed) => true,
		Some(OutboundHTLCStateDetails::AwaitingCommitmentToRemoveSuccess)
		| Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure)
		| Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess) => false,
	}
}

/// Where a channel stands for splicing, from LDK's view of it.
///
/// A ready channel is usable whether or not its peer is connected: LDK splices a channel that is
/// ready and not shutting down, and holds the splice until the peer reestablishes it.
fn client_channel_state(
	is_channel_ready: bool, shutting_down: bool, max_htlc_value_in_flight_msat: Option<u64>,
	outbound_htlcs_msat: u64,
) -> ClientChannelState {
	match (shutting_down, is_channel_ready) {
		(true, _) => ClientChannelState::ShuttingDown,
		(false, true) => ClientChannelState::Usable {
			// LDK learns the client's limit when it accepts the channel, before it is ready.
			max_htlc_value_in_flight_msat: max_htlc_value_in_flight_msat.unwrap_or(0),
			outbound_htlcs_msat,
		},
		(false, false) => ClientChannelState::Pending { max_htlc_value_in_flight_msat },
	}
}

/// How the LSPS2 service serves a buy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JitLiquidityPlan {
	/// Fail the buy's payment back rather than open a channel beside the client's.
	FailBack(NoSpliceReason),
	/// Open a channel to a client that has none, or only ones shutting down.
	Open,
	/// Open a new channel beside the client's.
	OpenBeside(NoSpliceReason),
	/// Splice the liquidity into this channel with the client.
	Splice(ChannelId),
	/// Wait for this channel with the client to become usable, or for its HTLCs in flight to
	/// settle, then plan again.
	WaitFor(ChannelId),
}

/// Why a buy from a client with a channel is not spliced into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoSpliceReason {
	/// No channel can carry the amount to forward, now or once it is usable: the client's
	/// advertised `max_htlc_value_in_flight_msat`, which no splice changes, is below it.
	AboveMaxHtlcValueInFlight,
	/// The client did not signal `option_splice` in its `init` message.
	ClientLacksSplicing,
	/// The client-trusts-LSP model withholds the funding transaction until the client claims,
	/// but LDK broadcasts a splice transaction as soon as `tx_signatures` are exchanged.
	ClientTrustsLsp,
	/// [`LSPS2ServiceConfig::existing_client_buys`] is [`LSPS2ExistingClientBuys::Open`].
	ConfiguredToOpen,
	/// No channel with the client locks our splices at zero confirmations, so a splice would hold
	/// the buy's payment for blocks. The service sets that depth on the LSPS2 channels it opens,
	/// but a channel the client or the operator opened keeps its own.
	OutboundSpliceRequiresConfirmations,
}

/// A channel with the client, as far as splicing a buy into it is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientChannel {
	pub(crate) channel_id: ChannelId,
	pub(crate) channel_value_sats: u64,
	pub(crate) outbound_splice_min_depth_is_zero: bool,
	pub(crate) has_negotiated_splice: bool,
	pub(crate) state: ClientChannelState,
}

/// Where a channel with the client stands for splicing.
///
/// The limit is the client's `max_htlc_value_in_flight_msat` as it advertised it,
/// [`ChannelCounterparty::outbound_max_htlc_value_in_flight_msat`]. LDK caps it at the channel's
/// value, which the splice raises by the amount plus the over-provisioning, so it is the advertised
/// limit, not the channel's value, that can keep a splice from carrying the payment.
///
/// [`ChannelCounterparty::outbound_max_htlc_value_in_flight_msat`]: lightning::ln::channel_state::ChannelCounterparty::outbound_max_htlc_value_in_flight_msat
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientChannelState {
	/// The channel's funding awaits `channel_ready`. The limit is known once the client accepted
	/// the channel.
	Pending { max_htlc_value_in_flight_msat: Option<u64> },
	/// A `shutdown` was sent or received for the channel.
	ShuttingDown,
	/// The channel is ready, with `outbound_htlcs_msat` of HTLCs to the client in flight, which
	/// count against the same limit until they settle. Its peer may be reestablishing it.
	Usable { max_htlc_value_in_flight_msat: u64, outbound_htlcs_msat: u64 },
}

/// Chooses how to serve a buy forwarding `amt_to_forward_msat` to a client we have `channels`
/// with.
///
/// A client with no channel, or only ones shutting down, gets one opened. Otherwise, as
/// `existing_client_buys` says, we open a channel beside the client's, or splice into a usable
/// channel with room for the payment (preferring channels without a negotiated splice candidate
/// over busy ones), and wait for a pending channel that may have room or a usable one whose HTLCs
/// in flight fill it. Only a channel that locks our splices at zero confirmations is spliced into
/// or waited for. A buy that can't be spliced, as the client lacks `option_splice`, the service
/// uses the client-trusts-LSP model, no channel locks our splices at zero confirmations, or no
/// channel can carry the payment, gets a channel opened beside the client's or its payment failed
/// back. Among several channels, we prefer an idle
/// channel, then the largest, and then the lowest channel id.
pub(crate) fn plan_jit_liquidity(
	client_supports_splicing: bool, client_trusts_lsp: bool,
	existing_client_buys: LSPS2ExistingClientBuys, amt_to_forward_msat: u64,
	channels: &[ClientChannel],
) -> JitLiquidityPlan {
	if channels.iter().all(|channel| channel.state == ClientChannelState::ShuttingDown) {
		return JitLiquidityPlan::Open;
	}
	let fall_back = |reason| match existing_client_buys {
		LSPS2ExistingClientBuys::SpliceOrFail => JitLiquidityPlan::FailBack(reason),
		LSPS2ExistingClientBuys::Open | LSPS2ExistingClientBuys::SpliceOrOpen => {
			JitLiquidityPlan::OpenBeside(reason)
		},
	};
	if existing_client_buys == LSPS2ExistingClientBuys::Open {
		return fall_back(NoSpliceReason::ConfiguredToOpen);
	}
	if !client_supports_splicing {
		return fall_back(NoSpliceReason::ClientLacksSplicing);
	}
	if client_trusts_lsp {
		return fall_back(NoSpliceReason::ClientTrustsLsp);
	}
	if !channels.iter().any(|channel| {
		channel.state != ClientChannelState::ShuttingDown
			&& channel.outbound_splice_min_depth_is_zero
	}) {
		return fall_back(NoSpliceReason::OutboundSpliceRequiresConfirmations);
	}

	let splice_preference = |channel: &&ClientChannel| {
		(!channel.has_negotiated_splice, channel.channel_value_sats, Reverse(channel.channel_id))
	};
	let wait_preference =
		|channel: &&ClientChannel| (channel.channel_value_sats, Reverse(channel.channel_id));
	let has_room = |channel: &&ClientChannel| match channel.state {
		ClientChannelState::Usable { max_htlc_value_in_flight_msat, outbound_htlcs_msat } => {
			channel.outbound_splice_min_depth_is_zero
				&& max_htlc_value_in_flight_msat.saturating_sub(outbound_htlcs_msat)
					>= amt_to_forward_msat
		},
		ClientChannelState::Pending { .. } | ClientChannelState::ShuttingDown => false,
	};
	let may_have_room = |channel: &&ClientChannel| match channel.state {
		ClientChannelState::Pending { max_htlc_value_in_flight_msat } => {
			channel.outbound_splice_min_depth_is_zero
				&& max_htlc_value_in_flight_msat.map_or(true, |limit| limit >= amt_to_forward_msat)
		},
		ClientChannelState::ShuttingDown => false,
		ClientChannelState::Usable { max_htlc_value_in_flight_msat, .. } => {
			channel.outbound_splice_min_depth_is_zero
				&& max_htlc_value_in_flight_msat >= amt_to_forward_msat
		},
	};

	if let Some(channel) = channels.iter().filter(has_room).max_by_key(splice_preference) {
		return JitLiquidityPlan::Splice(channel.channel_id);
	}
	if let Some(channel) = channels.iter().filter(may_have_room).max_by_key(wait_preference) {
		return JitLiquidityPlan::WaitFor(channel.channel_id);
	}
	fall_back(NoSpliceReason::AboveMaxHtlcValueInFlight)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpliceFailureAction {
	Abandon,
	Fail(InterceptedHTLCFailureReason),
}

fn waiting_on_client_splice_for_channels(
	existing_client_buys: LSPS2ExistingClientBuys, client_trusts_lsp: bool,
	client_supports_splicing: Option<bool>, amt_to_forward_msat: u64,
	client_channels: &[ClientChannel],
) -> bool {
	if existing_client_buys == LSPS2ExistingClientBuys::Open {
		return false;
	}
	if let Some(supports_splicing) = client_supports_splicing {
		match plan_jit_liquidity(
			supports_splicing,
			client_trusts_lsp,
			existing_client_buys,
			amt_to_forward_msat,
			client_channels,
		) {
			JitLiquidityPlan::Splice(ch_id) | JitLiquidityPlan::WaitFor(ch_id) => client_channels
				.iter()
				.find(|c| c.channel_id == ch_id)
				.is_some_and(|c| c.has_negotiated_splice),
			JitLiquidityPlan::Open
			| JitLiquidityPlan::OpenBeside(_)
			| JitLiquidityPlan::FailBack(_) => false,
		}
	} else {
		let mut any = false;
		for c in client_channels.iter().filter(|c| {
			c.state != ClientChannelState::ShuttingDown && c.outbound_splice_min_depth_is_zero
		}) {
			any = true;
			if !c.has_negotiated_splice {
				return false;
			}
		}
		any
	}
}

fn splice_failure_action(
	reason: &NegotiationFailureReason, expired: bool, pin_released: bool,
) -> SpliceFailureAction {
	if expired {
		return SpliceFailureAction::Fail(InterceptedHTLCFailureReason::UnknownNextPeer);
	}
	if pin_released && matches!(reason, NegotiationFailureReason::LocallyCanceled) {
		return SpliceFailureAction::Abandon;
	}
	match reason {
		NegotiationFailureReason::CannotInitiateRbf | NegotiationFailureReason::FeeRateTooLow => {
			SpliceFailureAction::Abandon
		},
		_ => SpliceFailureAction::Fail(InterceptedHTLCFailureReason::TemporaryChannelFailure),
	}
}

fn earliest_expiry_delay(
	now: DateTime<Utc>, expiries: impl IntoIterator<Item = DateTime<Utc>>,
	retry_at: Option<DateTime<Utc>>,
) -> Option<Duration> {
	let earliest = expiries.into_iter().min()?;
	let target = match retry_at {
		Some(retry) if earliest < retry => retry,
		_ => earliest,
	};
	Some((target - now).to_std().unwrap_or(Duration::ZERO))
}

fn peer_is_established(
	peer: &PublicKey, established_peers: &HashSet<PublicKey>, channels: &[ChannelDetails],
) -> bool {
	if !channels.iter().any(is_ready_active_channel) {
		return false;
	}
	established_peers.contains(peer) || channels.iter().any(is_confirmed_client_funded_channel)
}

fn is_ready_active_channel(channel: &ChannelDetails) -> bool {
	channel.is_channel_ready
		&& channel
			.channel_shutdown_state
			.is_none_or(|state| state == ChannelShutdownState::NotShuttingDown)
}

fn is_confirmed_client_funded_channel(channel: &ChannelDetails) -> bool {
	!channel.is_outbound
		&& channel.confirmations.is_some_and(|confs| confs >= 1)
		&& channel
			.channel_shutdown_state
			.is_none_or(|state| state == ChannelShutdownState::NotShuttingDown)
}

struct EstablishedPeersRecord {
	peers: Vec<PublicKey>,
}

lightning::impl_writeable_tlv_based!(EstablishedPeersRecord, {
	(0, peers, required_vec),
});

pub(crate) async fn read_established_peers<L: Deref>(
	kv_store: &DynStore, logger: L,
) -> Result<HashSet<PublicKey>, lightning::io::Error>
where
	L::Target: LdkLogger,
{
	match KVStore::read(
		kv_store,
		LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE,
		LSPS2_ESTABLISHED_PEERS_PERSISTENCE_SECONDARY_NAMESPACE,
		LSPS2_ESTABLISHED_PEERS_PERSISTENCE_KEY,
	)
	.await
	{
		Ok(data) => EstablishedPeersRecord::read(&mut &data[..])
			.map(|record| record.peers.into_iter().collect())
			.map_err(|error| {
				log_error!(logger, "Failed to deserialize LSPS2 established peers: {}", error);
				lightning::io::Error::new(
					lightning::io::ErrorKind::InvalidData,
					"Failed to deserialize LSPS2 established peers",
				)
			}),
		Err(error) if error.kind() == lightning::io::ErrorKind::NotFound => Ok(HashSet::new()),
		Err(error) => Err(error),
	}
}

fn lsps2_error_to_replay(err: &LSPS2ServiceError) -> Result<(), ReplayEvent> {
	match err {
		LSPS2ServiceError::InvalidState(_) => Ok(()),
		LSPS2ServiceError::PersistenceFailed(_) => Err(ReplayEvent()),
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::FeeRate;

	use super::*;

	const AMOUNT_MSAT: u64 = 50_000_000;

	fn usable(id: u8, channel_value_sats: u64) -> ClientChannel {
		with_state(
			id,
			channel_value_sats,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: channel_value_sats * 1000,
				outbound_htlcs_msat: 0,
			},
		)
	}

	fn pending(id: u8, channel_value_sats: u64) -> ClientChannel {
		let max_htlc_value_in_flight_msat = Some(channel_value_sats * 1000);
		with_state(
			id,
			channel_value_sats,
			ClientChannelState::Pending { max_htlc_value_in_flight_msat },
		)
	}

	fn with_state(id: u8, channel_value_sats: u64, state: ClientChannelState) -> ClientChannel {
		ClientChannel {
			channel_id: ChannelId([id; 32]),
			channel_value_sats,
			outbound_splice_min_depth_is_zero: true,
			has_negotiated_splice: false,
			state,
		}
	}

	fn plan(channels: &[ClientChannel]) -> JitLiquidityPlan {
		plan_jit_liquidity(
			true,
			false,
			LSPS2ExistingClientBuys::SpliceOrOpen,
			AMOUNT_MSAT,
			channels,
		)
	}

	fn plan_failing_back(channels: &[ClientChannel]) -> JitLiquidityPlan {
		plan_jit_liquidity(
			true,
			false,
			LSPS2ExistingClientBuys::SpliceOrFail,
			AMOUNT_MSAT,
			channels,
		)
	}

	#[test]
	fn a_channel_shutting_down_is_shutting_down_whatever_else_holds() {
		for is_channel_ready in [false, true] {
			let state = client_channel_state(is_channel_ready, true, Some(AMOUNT_MSAT), 0);
			assert_eq!(state, ClientChannelState::ShuttingDown);
		}
	}

	#[test]
	fn a_ready_channel_is_usable_with_its_htlcs_in_flight() {
		let state = client_channel_state(true, false, Some(AMOUNT_MSAT), 1_000);
		assert_eq!(
			state,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT,
				outbound_htlcs_msat: 1_000
			}
		);
	}

	#[test]
	fn a_channel_not_yet_ready_is_pending_with_its_limit_if_known() {
		for limit in [None, Some(AMOUNT_MSAT)] {
			let state = client_channel_state(false, false, limit, 0);
			assert_eq!(state, ClientChannelState::Pending { max_htlc_value_in_flight_msat: limit });
		}
	}

	#[test]
	fn the_liquidity_provided_adds_the_over_provisioning() {
		assert_eq!(jit_liquidity_sats(100_000_000, 100_000), 110_000);
		assert_eq!(jit_liquidity_sats(100_000_000, 0), 100_000);
	}

	#[test]
	fn a_client_without_a_channel_gets_one_opened() {
		assert_eq!(plan(&[]), JitLiquidityPlan::Open);
	}

	#[test]
	fn a_channel_shutting_down_is_not_spliced_into() {
		let closing = with_state(1, 100_000, ClientChannelState::ShuttingDown);
		assert_eq!(plan(&[closing]), JitLiquidityPlan::Open);
	}

	#[test]
	fn a_usable_channel_with_room_for_the_payment_is_spliced_into() {
		let channel = usable(1, 100_000);
		assert_eq!(plan(&[channel]), JitLiquidityPlan::Splice(channel.channel_id));
	}

	#[test]
	fn a_client_without_option_splice_gets_a_channel_opened() {
		let open = LSPS2ExistingClientBuys::SpliceOrOpen;
		assert_eq!(
			plan_jit_liquidity(false, false, open, AMOUNT_MSAT, &[usable(1, 100_000)]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::ClientLacksSplicing)
		);
	}

	#[test]
	fn a_client_without_option_splice_gets_a_channel_opened_beside_a_pending_one() {
		let open = LSPS2ExistingClientBuys::SpliceOrOpen;
		assert_eq!(
			plan_jit_liquidity(false, false, open, AMOUNT_MSAT, &[pending(1, 100_000)]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::ClientLacksSplicing)
		);
	}

	#[test]
	fn the_client_trusts_lsp_model_opens_a_channel() {
		let open = LSPS2ExistingClientBuys::SpliceOrOpen;
		assert_eq!(
			plan_jit_liquidity(true, true, open, AMOUNT_MSAT, &[usable(1, 100_000)]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::ClientTrustsLsp)
		);
	}

	#[test]
	fn a_payment_above_the_in_flight_limit_opens_a_channel() {
		let channel = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT - 1,
				outbound_htlcs_msat: 0,
			},
		);
		assert_eq!(
			plan(&[channel]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::AboveMaxHtlcValueInFlight)
		);
	}

	#[test]
	fn a_buy_that_cant_be_spliced_fails_back_when_so_configured() {
		let fail_payment = LSPS2ExistingClientBuys::SpliceOrFail;
		let channel = usable(1, 100_000);
		assert_eq!(
			plan_jit_liquidity(false, false, fail_payment, AMOUNT_MSAT, &[channel]),
			JitLiquidityPlan::FailBack(NoSpliceReason::ClientLacksSplicing)
		);
		assert_eq!(
			plan_jit_liquidity(true, true, fail_payment, AMOUNT_MSAT, &[channel]),
			JitLiquidityPlan::FailBack(NoSpliceReason::ClientTrustsLsp)
		);
		let full = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT - 1,
				outbound_htlcs_msat: 0,
			},
		);
		assert_eq!(
			plan_failing_back(&[full]),
			JitLiquidityPlan::FailBack(NoSpliceReason::AboveMaxHtlcValueInFlight)
		);
	}

	#[test]
	fn failing_back_leaves_a_client_without_a_channel_one_opened() {
		let closing = with_state(1, 100_000, ClientChannelState::ShuttingDown);
		assert_eq!(plan_failing_back(&[]), JitLiquidityPlan::Open);
		assert_eq!(plan_failing_back(&[closing]), JitLiquidityPlan::Open);
	}

	#[test]
	fn failing_back_still_splices_or_waits() {
		let channel = usable(1, 100_000);
		assert_eq!(plan_failing_back(&[channel]), JitLiquidityPlan::Splice(channel.channel_id));
		let channel = pending(1, 100_000);
		assert_eq!(plan_failing_back(&[channel]), JitLiquidityPlan::WaitFor(channel.channel_id));
	}

	#[test]
	fn existing_client_buys_splice_or_open_a_channel_by_default() {
		assert_eq!(LSPS2ExistingClientBuys::default(), LSPS2ExistingClientBuys::SpliceOrOpen);
	}

	#[test]
	fn a_payment_at_the_in_flight_limit_is_spliced() {
		let channel = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT,
				outbound_htlcs_msat: 0,
			},
		);
		assert_eq!(plan(&[channel]), JitLiquidityPlan::Splice(channel.channel_id));
	}

	#[test]
	fn a_usable_channel_whose_htlcs_in_flight_fill_it_is_waited_for() {
		let channel = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT,
				outbound_htlcs_msat: 1,
			},
		);
		assert_eq!(plan(&[channel]), JitLiquidityPlan::WaitFor(channel.channel_id));
	}

	#[test]
	fn a_channel_with_room_is_spliced_into_before_one_whose_htlcs_fill_it_is_waited_for() {
		let busy = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT,
				outbound_htlcs_msat: 1,
			},
		);
		let channel = usable(2, 100_000);
		assert_eq!(plan(&[busy, channel]), JitLiquidityPlan::Splice(channel.channel_id));
	}

	#[test]
	fn htlcs_count_against_the_in_flight_limit_from_queued_until_the_client_removes_them() {
		for state in [
			None,
			Some(OutboundHTLCStateDetails::AwaitingForward),
			Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd),
			Some(OutboundHTLCStateDetails::Committed),
		] {
			assert!(counts_against_max_htlc_value_in_flight(state.as_ref()), "{:?}", state);
		}
		for state in [
			Some(OutboundHTLCStateDetails::AwaitingCommitmentToRemoveSuccess),
			Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure),
			Some(OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess),
		] {
			assert!(!counts_against_max_htlc_value_in_flight(state.as_ref()), "{:?}", state);
		}
	}

	#[test]
	fn a_channel_not_yet_usable_is_waited_for() {
		let channel = pending(1, 100_000);
		assert_eq!(plan(&[channel]), JitLiquidityPlan::WaitFor(channel.channel_id));
	}

	#[test]
	fn a_channel_not_yet_accepted_is_waited_for() {
		let channel = with_state(
			1,
			100_000,
			ClientChannelState::Pending { max_htlc_value_in_flight_msat: None },
		);
		assert_eq!(plan(&[channel]), JitLiquidityPlan::WaitFor(channel.channel_id));
	}

	#[test]
	fn a_pending_channel_too_small_for_the_payment_is_not_waited_for() {
		let channel = with_state(
			1,
			100_000,
			ClientChannelState::Pending { max_htlc_value_in_flight_msat: Some(AMOUNT_MSAT - 1) },
		);
		assert_eq!(
			plan(&[channel]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::AboveMaxHtlcValueInFlight)
		);
	}

	#[test]
	fn a_usable_channel_is_spliced_into_before_one_not_yet_usable_is_waited_for() {
		let channel = usable(2, 100_000);
		assert_eq!(
			plan(&[pending(1, 1_000_000), channel]),
			JitLiquidityPlan::Splice(channel.channel_id)
		);
	}

	#[test]
	fn a_channel_not_yet_usable_is_waited_for_when_no_usable_one_has_room() {
		let full = with_state(
			1,
			1_000_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: AMOUNT_MSAT - 1,
				outbound_htlcs_msat: 0,
			},
		);
		let channel = pending(2, 100_000);
		assert_eq!(plan(&[full, channel]), JitLiquidityPlan::WaitFor(channel.channel_id));
	}

	#[test]
	fn the_largest_usable_channel_is_spliced_into() {
		let (small, large) = (usable(1, 100_000), usable(2, 200_000));
		assert_eq!(plan(&[small, large]), JitLiquidityPlan::Splice(large.channel_id));
		assert_eq!(plan(&[large, small]), JitLiquidityPlan::Splice(large.channel_id));
	}

	#[test]
	fn among_equal_channels_the_lowest_channel_id_is_spliced_into() {
		let (low, high) = (usable(1, 100_000), usable(2, 100_000));
		assert_eq!(plan(&[high, low]), JitLiquidityPlan::Splice(low.channel_id));
		assert_eq!(plan(&[low, high]), JitLiquidityPlan::Splice(low.channel_id));
	}

	#[test]
	fn among_channels_not_yet_usable_the_largest_is_waited_for() {
		let (small, large) = (pending(1, 100_000), pending(2, 200_000));
		assert_eq!(plan(&[small, large]), JitLiquidityPlan::WaitFor(large.channel_id));
	}

	fn refused(reason: NegotiationFailureReason) -> SpliceStartError {
		SpliceContributionError::NegotiationFailed { reason }.into()
	}

	#[test]
	fn a_buy_waits_for_a_splice_that_took_its_channel_first() {
		assert!(SpliceStartError::from(SpliceContributionError::ContributionPending).channel_busy());
		assert!(refused(NegotiationFailureReason::CannotInitiateRbf).channel_busy());
		assert!(refused(NegotiationFailureReason::FeeRateTooLow).channel_busy());
		let feerate = FeeRate::from_sat_per_kwu(253);
		let min_rbf_feerate = FeeRate::from_sat_per_kwu(1000);
		let outbid = FundingContributionError::FeeRateBelowRbfMinimum { feerate, min_rbf_feerate };
		assert!(SpliceStartError::from(outbid).channel_busy());
		assert!(SpliceStartError::PriorContributionPending.channel_busy());
	}

	#[test]
	fn a_buy_whose_splice_fails_otherwise_is_failed_back() {
		let failures = [
			SpliceStartError::from(SpliceContributionError::ChannelUnavailable),
			refused(NegotiationFailureReason::ChannelClosing),
			refused(NegotiationFailureReason::ContributionInvalid),
			SpliceStartError::InsufficientFunds { available_sats: 0, required_sats: 1 },
			SpliceStartError::Template(APIError::ChannelUnavailable { err: String::new() }),
			SpliceStartError::from(FundingContributionError::InvalidSpliceValue),
		];
		for failure in failures {
			assert!(!failure.channel_busy(), "{:?}", failure);
		}
	}

	#[test]
	fn lsps2_persistence_error_requests_replay() {
		let persist_err = LSPS2ServiceError::PersistenceFailed(lightning::io::Error::new(
			lightning::io::ErrorKind::Other,
			"disk full",
		));
		assert!(lsps2_error_to_replay(&persist_err).is_err());

		let invalid_state = LSPS2ServiceError::InvalidState("not ours".to_string());
		assert!(lsps2_error_to_replay(&invalid_state).is_ok());
	}

	#[test]
	fn channels_requiring_outbound_splice_confirmations_are_not_spliced() {
		let mut non_zero_conf = usable(1, 200_000);
		non_zero_conf.outbound_splice_min_depth_is_zero = false;
		assert_eq!(
			plan(&[non_zero_conf]),
			JitLiquidityPlan::OpenBeside(NoSpliceReason::OutboundSpliceRequiresConfirmations)
		);
		assert_eq!(
			plan_failing_back(&[non_zero_conf]),
			JitLiquidityPlan::FailBack(NoSpliceReason::OutboundSpliceRequiresConfirmations)
		);

		// A smaller zero-conf channel is still chosen over a larger non-zero-conf channel.
		let zero_conf = usable(2, 100_000);
		assert_eq!(
			plan(&[non_zero_conf, zero_conf]),
			JitLiquidityPlan::Splice(zero_conf.channel_id)
		);
	}

	#[test]
	fn configured_to_open_opens_beside_a_channel_it_could_splice_into() {
		let open = LSPS2ExistingClientBuys::Open;
		for channel in [usable(1, 100_000), pending(1, 100_000)] {
			assert_eq!(
				plan_jit_liquidity(true, false, open, AMOUNT_MSAT, &[channel]),
				JitLiquidityPlan::OpenBeside(NoSpliceReason::ConfiguredToOpen)
			);
		}
	}

	#[test]
	fn configured_to_open_leaves_a_client_without_a_channel_one_opened() {
		let open = LSPS2ExistingClientBuys::Open;
		let closing = with_state(1, 100_000, ClientChannelState::ShuttingDown);
		assert_eq!(plan_jit_liquidity(true, false, open, AMOUNT_MSAT, &[]), JitLiquidityPlan::Open);
		assert_eq!(
			plan_jit_liquidity(true, false, open, AMOUNT_MSAT, &[closing]),
			JitLiquidityPlan::Open
		);
	}

	#[test]
	fn idle_channel_is_preferred_over_one_with_negotiated_splice() {
		let mut busy_large = usable(1, 500_000);
		busy_large.has_negotiated_splice = true;
		let idle_small = usable(2, 100_000);

		assert_eq!(
			plan(&[busy_large, idle_small]),
			JitLiquidityPlan::Splice(idle_small.channel_id)
		);
		assert_eq!(
			plan(&[idle_small, busy_large]),
			JitLiquidityPlan::Splice(idle_small.channel_id)
		);

		// When all usable channels have negotiated splices, the largest is still selected so the
		// buy can defer behind it.
		let mut busy_small = usable(3, 100_000);
		busy_small.has_negotiated_splice = true;
		assert_eq!(
			plan(&[busy_small, busy_large]),
			JitLiquidityPlan::Splice(busy_large.channel_id)
		);
	}

	#[test]
	fn resolved_htlcs_do_not_count_against_the_limit_including_awaiting_commitment() {
		assert!(counts_against_max_htlc_value_in_flight(None));
		assert!(counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::AwaitingForward
		)));
		assert!(counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::AwaitingRemoteRevokeToAdd
		)));
		assert!(counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::Committed
		)));
		assert!(!counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::AwaitingCommitmentToRemoveSuccess
		)));
		assert!(!counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveSuccess
		)));
		assert!(!counts_against_max_htlc_value_in_flight(Some(
			&OutboundHTLCStateDetails::AwaitingRemoteRevokeToRemoveFailure
		)));
	}

	#[test]
	fn earliest_expiry_delay_tracks_minimum_and_clamps_expired_to_zero() {
		let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
		assert_eq!(earliest_expiry_delay(now, [], None), None);

		let in_10s = now + chrono::Duration::seconds(10);
		let in_3s = now + chrono::Duration::seconds(3);
		assert_eq!(earliest_expiry_delay(now, [in_10s, in_3s], None), Some(Duration::from_secs(3)));

		let ago_5s = now - chrono::Duration::seconds(5);
		assert_eq!(earliest_expiry_delay(now, [in_10s, ago_5s], None), Some(Duration::ZERO));
	}

	#[test]
	fn earliest_expiry_delay_respects_persistence_retry_backoff() {
		let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
		let retry_in_2s = now + chrono::Duration::seconds(2);
		let ago_5s = now - chrono::Duration::seconds(5);
		let in_10s = now + chrono::Duration::seconds(10);
		let retry_past = now - chrono::Duration::seconds(1);

		// Empty expiries stays `None` even if a backoff timestamp is set.
		assert_eq!(earliest_expiry_delay(now, [], Some(retry_in_2s)), None);
		// Expired buy backs off until `retry_at` rather than busy-spinning at `Duration::ZERO`.
		assert_eq!(
			earliest_expiry_delay(now, [ago_5s], Some(retry_in_2s)),
			Some(Duration::from_secs(2))
		);
		// Future expiry past `retry_at` waits for the buy's own expiry.
		assert_eq!(
			earliest_expiry_delay(now, [in_10s], Some(retry_in_2s)),
			Some(Duration::from_secs(10))
		);
		// Once `retry_at` has elapsed, the delay clamps back to zero.
		assert_eq!(earliest_expiry_delay(now, [ago_5s], Some(retry_past)), Some(Duration::ZERO));
	}

	#[test]
	fn splice_failure_action_maps_expiry_and_rbf_conflicts() {
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::CannotInitiateRbf, false, false),
			SpliceFailureAction::Abandon
		);
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::FeeRateTooLow, false, false),
			SpliceFailureAction::Abandon
		);
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::LocallyCanceled, false, false),
			SpliceFailureAction::Fail(InterceptedHTLCFailureReason::TemporaryChannelFailure)
		);
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::LocallyCanceled, false, true),
			SpliceFailureAction::Abandon
		);
		// Expired buys fail permanently with `UnknownNextPeer` regardless of the failure reason.
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::CannotInitiateRbf, true, false),
			SpliceFailureAction::Fail(InterceptedHTLCFailureReason::UnknownNextPeer)
		);
		assert_eq!(
			splice_failure_action(&NegotiationFailureReason::LocallyCanceled, true, true),
			SpliceFailureAction::Fail(InterceptedHTLCFailureReason::UnknownNextPeer)
		);
	}

	#[test]
	fn splice_insufficient_coins_matches_precheck_and_coin_selection_failure() {
		assert!(SpliceStartError::InsufficientFunds { available_sats: 0, required_sats: 1 }
			.is_insufficient_coins());
		assert!(SpliceStartError::from(FundingContributionError::CoinSelectionFailed)
			.is_insufficient_coins());
		for other in [
			SpliceStartError::CannotReplacePending,
			SpliceStartError::ContributionPending,
			SpliceStartError::BelowRbfFeeRate,
			SpliceStartError::PriorContributionPending,
			SpliceStartError::from(SpliceContributionError::ChannelUnavailable),
			SpliceStartError::Template(APIError::ChannelUnavailable { err: String::new() }),
			SpliceStartError::from(FundingContributionError::InvalidSpliceValue),
		] {
			assert!(!other.is_insufficient_coins(), "{:?}", other);
		}
	}

	#[test]
	fn buy_funding_log_lines_format_served_and_failed_for_coins() {
		let coins = FundingCoinsSummary {
			confirmed_unlocked_sats: 350_000,
			confirmed_unlocked_count: 3,
			confirmed_unlocked_largest_sats: 200_000,
			unconfirmed_change_sats: 45_000,
		};
		assert_eq!(
			format_buy_served_log(BuyAction::Open, 7, 100_000, coins),
			"LSPS2 buy 7 served (open): needed=100000sats, confirmed_unlocked=350000sats (count=3, largest=200000sats)"
		);
		assert_eq!(
			format_buy_served_log(BuyAction::Splice, 8, 50_000, coins),
			"LSPS2 buy 8 served (splice): needed=50000sats, confirmed_unlocked=350000sats (count=3, largest=200000sats)"
		);
		assert_eq!(
			format_buy_failed_for_coins_log(BuyAction::Open, 9, 400_000, coins, 25_000),
			"LSPS2 buy 9 failed for coins (open): needed=400000sats, confirmed_unlocked=350000sats (count=3, largest=200000sats), unconfirmed_change=45000sats, anchor_reserve=25000sats"
		);
		assert_eq!(
			format_buy_failed_for_coins_log(BuyAction::Splice, 10, 400_000, coins, 50_000),
			"LSPS2 buy 10 failed for coins (splice): needed=400000sats, confirmed_unlocked=350000sats (count=3, largest=200000sats), unconfirmed_change=45000sats, anchor_reserve=50000sats"
		);
	}

	#[test]
	fn validate_fixed_buy_checks_bounds_and_opening_fee() {
		let cfg = LSPS2ServiceConfig {
			require_token: None,
			advertise_service: false,
			channel_opening_fee_ppm: 10_000,
			channel_over_provisioning_ppm: 0,
			min_channel_opening_fee_msat: 5_000_000,
			min_channel_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: 10_000_000,
			max_payment_size_msat: 400_000_000,
			client_trusts_lsp: false,
			disable_client_reserve: false,
			inbound_splice_min_depth: 1,
			contribute_only_to_own_splices: true,
			existing_client_buys: LSPS2ExistingClientBuys::SpliceOrOpen,
		};
		let valid_until = LSPSDateTime::new_from_duration_since_epoch(Duration::from_secs(3600));
		let params = |min_fee_msat, proportional| LSPS2OpeningFeeParams {
			min_fee_msat,
			proportional,
			valid_until,
			min_lifetime: 100,
			max_client_to_self_delay: 1000,
			min_payment_size_msat: cfg.min_payment_size_msat,
			max_payment_size_msat: cfg.max_payment_size_msat,
			promise: "00".repeat(32),
		};

		assert!(matches!(
			validate_fixed_buy(9_999_999, &cfg, &params(0, 10_000)),
			Err(LSPS2BuyRejectionReason::PaymentSizeTooSmall { .. })
		));
		assert!(matches!(
			validate_fixed_buy(400_000_001, &cfg, &params(0, 10_000)),
			Err(LSPS2BuyRejectionReason::PaymentSizeTooLarge { .. })
		));
		assert!(matches!(
			validate_fixed_buy(10_000_000, &cfg, &params(10_000_000, 0)),
			Err(LSPS2BuyRejectionReason::PaymentSizeTooSmall { .. })
		));
		assert!(matches!(
			validate_fixed_buy(100_000_000, &cfg, &params(0, 1_000_000)),
			Err(LSPS2BuyRejectionReason::PaymentSizeTooSmall { .. })
		));
		let overflow_cfg = LSPS2ServiceConfig { max_payment_size_msat: u64::MAX, ..cfg.clone() };
		assert!(matches!(
			validate_fixed_buy(u64::MAX, &overflow_cfg, &params(0, u32::MAX)),
			Err(LSPS2BuyRejectionReason::PaymentSizeTooLarge { .. })
		));
		assert_eq!(validate_fixed_buy(100_000_000, &cfg, &params(5_000_000, 10_000)), Ok(95_000_000));
	}

	#[test]
	fn splice_or_fail_max_payment_msat_clamps_to_largest_spliceable_channel() {
		let configured = 500_000_000;
		assert_eq!(
			LSPS2ServiceLiquiditySource::<Arc<crate::logger::Logger>>::splice_or_fail_max_payment_msat(
				&[],
				configured
			),
			configured
		);

		let usable_small = with_state(
			1,
			100_000,
			ClientChannelState::Usable {
				max_htlc_value_in_flight_msat: 80_000_000,
				outbound_htlcs_msat: 50_000_000,
			},
		);
		let pending_larger = with_state(
			2,
			200_000,
			ClientChannelState::Pending { max_htlc_value_in_flight_msat: Some(150_000_000) },
		);
		let shutting_down = with_state(3, 400_000, ClientChannelState::ShuttingDown);
		let non_zero_depth = ClientChannel {
			outbound_splice_min_depth_is_zero: false,
			..usable(4, 400_000)
		};
		assert_eq!(
			LSPS2ServiceLiquiditySource::<Arc<crate::logger::Logger>>::splice_or_fail_max_payment_msat(
				&[usable_small.clone(), pending_larger.clone(), shutting_down.clone(), non_zero_depth],
				configured
			),
			150_000_000
		);

		let pending_unknown = with_state(
			5,
			50_000,
			ClientChannelState::Pending { max_htlc_value_in_flight_msat: None },
		);
		assert_eq!(
			LSPS2ServiceLiquiditySource::<Arc<crate::logger::Logger>>::splice_or_fail_max_payment_msat(
				&[usable_small, pending_unknown],
				configured
			),
			configured
		);
	}

	#[test]
	fn waiting_on_client_splice_tracks_online_plan_and_offline_channels() {
		let mut negotiated = usable(1, 200_000);
		negotiated.has_negotiated_splice = true;
		let idle = usable(2, 100_000);
		let mut non_zero_depth = usable(3, 200_000);
		non_zero_depth.outbound_splice_min_depth_is_zero = false;
		non_zero_depth.has_negotiated_splice = true;

		assert!(waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			Some(true),
			AMOUNT_MSAT,
			&[negotiated],
		));
		assert!(!waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			Some(true),
			AMOUNT_MSAT,
			&[negotiated, idle],
		));
		assert!(!waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::Open,
			false,
			Some(true),
			AMOUNT_MSAT,
			&[negotiated],
		));
		assert!(!waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			Some(false),
			AMOUNT_MSAT,
			&[negotiated],
		));
		assert!(waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			None,
			AMOUNT_MSAT,
			&[negotiated],
		));
		assert!(!waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			None,
			AMOUNT_MSAT,
			&[negotiated, idle],
		));
		assert!(!waiting_on_client_splice_for_channels(
			LSPS2ExistingClientBuys::SpliceOrOpen,
			false,
			None,
			AMOUNT_MSAT,
			&[non_zero_depth],
		));
	}

	#[test]
	fn peer_is_established_requires_ready_channel_and_fee_or_confirmed_inbound() {
		use bitcoin::secp256k1::{Secp256k1, SecretKey};
		use lightning::ln::channel_state::ChannelCounterparty;

		let secp = Secp256k1::new();
		let peer_fee =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[21u8; 32]).unwrap());
		let peer_zero =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[22u8; 32]).unwrap());
		let peer_inbound =
			PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[23u8; 32]).unwrap());
		let established = HashSet::from([peer_fee]);

		let make_channel = |peer: PublicKey,
		                    is_outbound: bool,
		                    is_channel_ready: bool,
		                    confirmations: Option<u32>,
		                    shutdown: Option<ChannelShutdownState>| ChannelDetails {
			channel_id: ChannelId::from_bytes([0x11; 32]),
			counterparty: ChannelCounterparty {
				node_id: peer,
				features: InitFeatures::empty(),
				unspendable_punishment_reserve: 0,
				forwarding_info: None,
				outbound_htlc_minimum_msat: None,
				outbound_htlc_maximum_msat: None,
				outbound_max_htlc_value_in_flight_msat: None,
			},
			funding_txo: None,
			funding_redeem_script: None,
			channel_type: None,
			short_channel_id: None,
			outbound_scid_alias: None,
			inbound_scid_alias: None,
			channel_value_satoshis: 100_000,
			unspendable_punishment_reserve: None,
			user_channel_id: 1,
			feerate_sat_per_1000_weight: None,
			outbound_capacity_msat: 50_000_000,
			next_outbound_htlc_limit_msat: 50_000_000,
			next_outbound_htlc_minimum_msat: 1_000,
			inbound_capacity_msat: 50_000_000,
			confirmations_required: Some(1),
			confirmations,
			force_close_spend_delay: Some(144),
			is_outbound,
			is_channel_ready,
			channel_shutdown_state: shutdown,
			is_usable: is_channel_ready,
			is_announced: false,
			inbound_htlc_minimum_msat: None,
			inbound_htlc_maximum_msat: None,
			config: None,
			pending_inbound_htlcs: Vec::new(),
			pending_outbound_htlcs: Vec::new(),
			splice_details: None,
			next_splice_out_maximum_sat: 0,
			current_dust_exposure_msat: None,
		};

		assert!(!peer_is_established(
			&peer_zero,
			&established,
			&[make_channel(peer_zero, true, true, Some(6), None)]
		));
		assert!(peer_is_established(
			&peer_fee,
			&established,
			&[make_channel(peer_fee, true, true, Some(0), None)]
		));
		assert!(!peer_is_established(
			&peer_fee,
			&established,
			&[make_channel(peer_fee, true, false, Some(6), None)]
		));
		assert!(!peer_is_established(
			&peer_inbound,
			&established,
			&[make_channel(peer_inbound, false, true, Some(0), None)]
		));
		assert!(peer_is_established(
			&peer_inbound,
			&established,
			&[make_channel(peer_inbound, false, true, Some(1), None)]
		));
		assert!(!peer_is_established(
			&peer_inbound,
			&established,
			&[make_channel(
				peer_inbound,
				false,
				true,
				Some(6),
				Some(ChannelShutdownState::NegotiatingClosingFee)
			)]
		));
	}
}
