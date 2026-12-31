// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

#![crate_name = "ldk_node"]

//! # LDK Node
//! A ready-to-go Lightning node library built using [LDK](https://lightningdevkit.org/) and
//! [BDK](https://bitcoindevkit.org/).
//!
//! LDK Node is a self-custodial Lightning node in library form. Its central goal is to provide a
//! small, simple, and straightforward interface that enables users to easily set up and run a
//! Lightning node with an integrated on-chain wallet. While minimalism is at its core, LDK Node
//! aims to be sufficiently modular and configurable to be useful for a variety of use cases.
//!
//! ## Getting Started
//!
//! The primary abstraction of the library is the [`Node`], which can be retrieved by setting up
//! and configuring a [`Builder`] to your liking and calling [`build`]. `Node` can then be
//! controlled via commands such as [`start`], [`stop`], [`open_channel`], [`send`], etc.:
//!
//! ```no_run
//! # #[cfg(not(feature = "uniffi"))]
//! # {
//! use std::str::FromStr;
//!
//! use ldk_node::bip39::{Mnemonic, WordCount};
//! use ldk_node::bitcoin::secp256k1::PublicKey;
//! use ldk_node::bitcoin::Network;
//! use ldk_node::entropy::NodeEntropy;
//! use ldk_node::lightning::ln::msgs::SocketAddress;
//! use ldk_node::lightning_invoice::Bolt11Invoice;
//! use ldk_node::Builder;
//!
//! fn main() {
//! 	let mut builder = Builder::new();
//! 	builder.set_network(Network::Testnet);
//! 	builder.set_chain_source_esplora("https://blockstream.info/testnet/api".to_string(), None);
//! 	builder.set_gossip_source_rgs(
//! 		"https://rapidsync.lightningdevkit.org/testnet/v2/snapshot".to_string(),
//! 	);
//!
//! 	let mnemonic = Mnemonic::generate(WordCount::Words24).unwrap();
//! 	let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
//! 	let node = builder.build(node_entropy).unwrap();
//!
//! 	node.start().unwrap();
//!
//! 	let funding_address = node.onchain_payment().new_address();
//!
//! 	// .. fund address ..
//!
//! 	let node_id = PublicKey::from_str("NODE_ID").unwrap();
//! 	let node_addr = SocketAddress::from_str("IP_ADDR:PORT").unwrap();
//! 	node.open_channel(node_id, node_addr, 10000, None, None, None).unwrap();
//!
//! 	let event = node.wait_next_event();
//! 	println!("EVENT: {:?}", event);
//! 	node.event_handled();
//!
//! 	let invoice = Bolt11Invoice::from_str("INVOICE_STR").unwrap();
//! 	node.bolt11_payment().send(&invoice, None).unwrap();
//!
//! 	node.stop().unwrap();
//! }
//! # }
//! ```
//!
//! [`build`]: Builder::build
//! [`start`]: Node::start
//! [`stop`]: Node::stop
//! [`open_channel`]: Node::open_channel
//! [`send`]: Bolt11Payment::send
#![cfg_attr(not(feature = "uniffi"), deny(missing_docs))]
#![deny(rustdoc::broken_intra_doc_links)]
#![deny(rustdoc::private_intra_doc_links)]
#![allow(bare_trait_objects)]
#![allow(ellipsis_inclusive_range_patterns)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(not(any(feature = "chain-esplora", feature = "chain-bitcoind")))]
compile_error!("at least one chain source feature must be enabled");

mod balance;
mod builder;
mod chain;
mod close_channel;
pub mod config;
mod connection;
mod data_store;
pub mod entropy;
mod error;
mod event;
mod fail_stop;
mod fee_estimator;
mod fee_tiers;
mod ffi;
mod gossip;
pub mod graph;
mod hex_utils;
mod inbound_channel_policy;
pub mod io;
pub mod liquidity;
mod lnurl_auth;
pub mod logger;
mod message_handler;
pub mod payment;
mod peer_store;
pub mod probing;
mod run_state;
mod runtime;
mod scoring;
mod splice_watch;
mod tx_broadcaster;
mod types;
mod util;
mod wallet;

use std::default::Default;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(cycle_tests)]
use std::{any::Any, sync::Weak};

pub use balance::{BalanceDetails, LightningBalance, PendingSweepBalance};
pub use bip39;
pub use bitcoin;
use bitcoin::secp256k1::PublicKey;
#[cfg(feature = "uniffi")]
pub use bitcoin::FeeRate;
use bitcoin::{Address, Amount, BlockHash, Network, Txid};
pub use builder::{BuildError, Builder};
use chain::ChainSource;
pub use close_channel::CloseChannelError;
use config::{
	default_user_config, may_announce_channel, splice_config_update,
	zero_conf_splice_min_depth_update, AsyncPaymentsRole, ChannelConfig, Config, SpliceSettings,
	LNURL_AUTH_TIMEOUT_SECS, NODE_ANN_BCAST_INTERVAL, PEER_RECONNECTION_INTERVAL,
	RGS_SYNC_INTERVAL,
};
use connection::ConnectionManager;
use data_store::DataStoreReadError;
pub use error::Error as NodeError;
use error::Error;
pub use event::{
	Event, OnchainSyncedTx, PaymentReceiveFailureReason, SpliceDiscardReason, SpliceFailureReason,
	SpliceOutput, SpliceParameters,
};
use event::{EventHandler, EventQueue};
use fail_stop::FailStopCell;
pub use fail_stop::{FailStop, FailStopCause, FailStopOperation, FailStopRecord};
use fee_estimator::{
	rbf_splice_feerate, splice_bid_feerate, splice_max_feerate, ConfirmationTarget, FeeEstimator,
	OnchainFeeEstimator,
};
use fee_tiers::{min_splice_bump_feerate, monotonic_estimates};
pub use fee_tiers::{
	OnchainFeeEstimates, MIN_ONCHAIN_FEERATE_SAT_PER_KWU, MIN_SPLICE_RBF_EXTRA_SAT_PER_KWU,
};
#[cfg(feature = "uniffi")]
use ffi::*;
use gossip::GossipSource;
use graph::NetworkGraph;
use io::utils::update_and_persist_node_metrics;
pub use lightning;
use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
use lightning::chain::BlockLocator;
use lightning::events::NegotiationFailureReason;
use lightning::impl_writeable_tlv_based;
use lightning::ln::channel_state::ChannelDetails as LdkChannelDetails;
pub use lightning::ln::channel_state::{
	ChannelShutdownState, ConfirmedSpliceCandidate, InboundHTLCDetails, InboundHTLCStateDetails,
	OutboundHTLCDetails, OutboundHTLCStateDetails, SpliceCandidateStatus,
};
use lightning::ln::channelmanager::{PaymentId, SpliceContributionError};
use lightning::ln::funding::{
	FundingBuilder, FundingContribution, FundingContributionError, FundingTemplate,
};
use lightning::ln::msgs::{BaseMessageHandler, SocketAddress};
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning::routing::gossip::NodeAlias;
use lightning::sign::EntropySource;
use lightning::util::errors::APIError;
use lightning::util::persist::KVStore;
use lightning::util::wallet_utils::ConfirmedUtxo;
use lightning_background_processor::process_events_async;
pub use lightning_invoice;
pub use lightning_liquidity;
pub use lightning_types;
use lightning_types::features::{
	ChannelTypeFeatures, InitFeatures, NodeFeatures as LdkNodeFeatures,
};
use lightning_types::payment::PaymentHash;
use liquidity::LiquiditySource;
use lnurl_auth::LnurlAuth;
use logger::{log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use payment::asynchronous::om_mailbox::OnionMessageMailbox;
use payment::asynchronous::static_invoice_store::StaticInvoiceStore;
pub use payment::forwarding_store::aggregate_channel_pair_stats;
use payment::forwarding_store::{run_forwarded_payment_aggregation, ForwardingStore};
use payment::inbound_hash_index::InboundPaymentHashIndex;
use payment::reservation::Reservations;
use payment::{
	Bolt11Payment, Bolt12Payment, ForwardingAnalytics, InboundPaymentBatchItem,
	InboundPaymentLookup, NodeOffersMessageHandler, OnchainPayment, PaymentDetails,
	PaymentDetailsPage, PaymentDirection, PaymentKind, PaymentRecord, SpontaneousPayment,
};
pub use payment::{
	DirectBumpOutcome, OnchainOperationId, OnchainSendEstimate, PreparedBroadcastOutcome,
	PreparedOnchainTx, SpliceBumpOutcome, WalletTxDelta,
};
#[cfg(feature = "unified-payments")]
use payment::{HRNResolver, UnifiedPayment};
use peer_store::{PeerInfo, PeerStore};
#[cfg(feature = "uniffi")]
pub use probing::ArcedProbingConfigBuilder as ProbingConfigBuilder;
pub use probing::ProbingConfigError;
use probing::{run_prober, Prober};
use run_state::RunStateCell;
use runtime::Runtime;
use splice_watch::{read_rounds, SpliceWatch};
pub use splice_watch::{SpliceOutRound, SpliceOutRoundState, SpliceTxStatus};
pub use tokio;
use types::{
	Broadcaster, ChainMonitor, ChannelManager, DynStore, Graph, KeysManager, OnionMessenger,
	PaymentStore, PeerManager, Router, Scorer, Sweeper, TombstoneStore, Wallet,
};
pub use types::{
	ChannelCounterparty, ChannelDetails, CustomTlvRecord, ExpectedSpliceInContribution,
	PeerDetails, ReserveType, SpliceCandidate, SpliceContribution, SpliceDetails, UserChannelId,
	UserSpliceId,
};
#[cfg(feature = "storage-vss")]
pub use vss_client;
pub use wallet::close_bump::{CloseBumpConfig, CloseBumpFundingNeeded};
pub use wallet::input_owners::{InputOwnersReport, LostRecord};
pub use wallet::self_split::{
	FundingCoinsDetails, SplitSkipReason, SplitUtxosOutcome, SplitUtxosPolicy,
	MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB, MAX_SPLIT_OUTPUT_COUNT, MIN_SPLIT_OUTPUT_COUNT,
	MIN_SPLIT_OUTPUT_SATS,
};
#[cfg(feature = "chain-esplora")]
pub use wallet::static_remote_sweep::{
	ChainQuery, PreviewedSweep, RequestError, StaticRemoteSweepError, StaticRemoteSweepReport,
	SweptBatch,
};

use crate::config::{LIQUIDITY_DISCOVERY_RETRY_INITIAL_DELAY, LIQUIDITY_DISCOVERY_RETRY_MAX_DELAY};
use crate::ffi::{maybe_deref, maybe_map_fee_rate, maybe_map_fee_rate_opt, maybe_wrap, FfiFeeRate};
use crate::liquidity::Liquidity;
use crate::scoring::setup_background_pathfinding_scores_sync;
use crate::wallet::input_owners::{read_channels, read_monitors};
use crate::wallet::{FundingAmount, DUST_LIMIT_SATS};

#[cfg(not(feature = "uniffi"))]
type NodeFeatures = LdkNodeFeatures;
#[cfg(feature = "uniffi")]
type NodeFeatures = Arc<crate::ffi::NodeFeatures>;

#[cfg(feature = "uniffi")]
uniffi::include_scaffolding!("ldk_node");

#[cfg(cycle_tests)]
/// A list of [`Weak`]s which can be used to check that a [`Node`]'s inner fields are being
/// properly released after the [`Node`] is dropped.
pub struct LeakChecker(Vec<Weak<dyn Any + Send + Sync>>);

#[cfg(cycle_tests)]
impl LeakChecker {
	/// Asserts that all the stored [`Weak`]s point to contents which have been freed.
	///
	/// This will (obviously) panic if the [`Node`] has not yet been dropped.
	pub fn assert_no_leaks(&self) {
		for weak in self.0.iter() {
			assert_eq!(weak.strong_count(), 0);
		}
	}
}

fn peer_may_negotiate_anchor_channel_type(
	config: &Config, their_init_features: &InitFeatures,
) -> bool {
	(config.negotiates_keyed_anchors() && their_init_features.supports_anchors_zero_fee_htlc_tx())
		|| (config.negotiates_zero_fee_commitments()
			&& their_init_features.supports_anchor_zero_fee_commitments())
}

fn requires_anchor_channel_type(channel_type: &ChannelTypeFeatures) -> bool {
	channel_type.requires_anchors_zero_fee_htlc_tx()
		|| channel_type.requires_anchor_zero_fee_commitments()
}

/// The main interface object of LDK Node, wrapping the necessary LDK and BDK functionalities.
///
/// Needs to be initialized and instantiated through [`Builder::build`].
pub struct Node {
	runtime: Arc<Runtime>,
	stop_sender: tokio::sync::watch::Sender<()>,
	background_processor_stop_sender: tokio::sync::watch::Sender<()>,
	config: Arc<Config>,
	wallet: Arc<Wallet>,
	chain_source: Arc<ChainSource>,
	#[cfg(test)]
	tx_broadcaster: Arc<Broadcaster>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	event_queue: Arc<EventQueue<Arc<Logger>>>,
	channel_manager: Arc<ChannelManager>,
	chain_monitor: Arc<ChainMonitor>,
	output_sweeper: Arc<Sweeper>,
	splice_watch: Arc<SpliceWatch>,
	peer_manager: Arc<PeerManager>,
	onion_messenger: Arc<OnionMessenger>,
	offers_message_handler: Arc<NodeOffersMessageHandler>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	keys_manager: Arc<KeysManager>,
	network_graph: Arc<Graph>,
	gossip_source: Arc<GossipSource>,
	pathfinding_scores_sync_url: Option<String>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	kv_store: Arc<DynStore>,
	logger: Arc<Logger>,
	router: Arc<Router>,
	scorer: Arc<Mutex<Scorer>>,
	peer_store: Arc<PeerStore<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	tombstones: Arc<TombstoneStore>,
	reservations: Arc<Reservations>,
	inbound_payment_hash_index: Arc<InboundPaymentHashIndex>,
	forwarding_store: Arc<ForwardingStore>,
	forwarded_payment_aggregation_retention_secs: u64,
	lnurl_auth: Arc<LnurlAuth>,
	is_running: Arc<RwLock<bool>>,
	fail_stop: Arc<FailStopCell>,
	fail_stop_task: Option<std::thread::JoinHandle<()>>,
	run_state: Arc<RunStateCell>,
	node_metrics: Arc<PersistedNodeMetrics>,
	om_mailbox: Option<Arc<OnionMessageMailbox>>,
	async_payments_role: Option<AsyncPaymentsRole>,
	pending_funding_fee_rates: Arc<Mutex<std::collections::HashMap<u128, bitcoin::FeeRate>>>,
	close_bump_executor: Arc<wallet::close_bump::CloseBumpExecutor>,
	#[cfg(feature = "chain-esplora")]
	static_remote_sweep_lock: tokio::sync::Mutex<()>,
	#[cfg(feature = "unified-payments")]
	hrn_resolver: HRNResolver,
	prober: Option<Arc<Prober>>,
	#[cfg(cycle_tests)]
	_leak_checker: LeakChecker,
}

impl Node {
	/// Starts the necessary background tasks, such as handling events coming from user input,
	/// LDK/BDK, and the peer-to-peer network.
	///
	/// This will try to auto-detect an outer pre-existing runtime, e.g., to avoid stacking Tokio
	/// runtime contexts. Note we require the outer runtime to be of the `multithreaded` flavor.
	///
	/// After this returns, the [`Node`] instance can be controlled via the provided API methods in
	/// a thread-safe manner.
	pub fn start(&self) -> Result<(), Error> {
		// Acquire a run lock and hold it until we're setup.
		let mut is_running_lock = self.is_running.write().expect("lock");
		self.fail_stop.admit()?;
		if *is_running_lock {
			return Err(Error::AlreadyRunning);
		}

		// Before any spawn, so a fail-stop mid-start never reads as never started.
		self.run_state.running();

		match self.start_inner(&mut is_running_lock) {
			Ok(()) => {
				drop(is_running_lock);
				// Outside the run lock: a panicking log line must not poison it (J11).
				log_info!(self.logger, "Startup complete.");
				Ok(())
			},
			// The fail-stop task owns the shutdown: it waits for runtime tasks only once it no
			// longer holds the run lock (J11).
			Err(_) if self.fail_stop.is_set() => Err(Error::FailStopped),
			Err(e) => {
				// Startup spawns background tasks before it can fail, e.g., when binding our
				// listening addresses. Wind them all back down rather than leaving them running
				// behind a node that never came up.
				let quiescent = self.shutdown();
				self.run_state.start_failed(quiescent);
				Err(e)
			},
		}
	}

	fn start_inner(&self, is_running_lock: &mut bool) -> Result<(), Error> {
		log_info!(
			self.logger,
			"Starting up LDK Node with node ID {} on network: {}",
			self.node_id(),
			self.config.network
		);

		self.runtime.allow_cancellable_background_task_spawns();

		let manager_owns_any_0fc_channels =
			self.channel_manager.list_channels().into_iter().any(|channel| {
				channel
					.channel_shutdown_state
					.map_or(true, |s| s != ChannelShutdownState::ShutdownComplete)
					&& channel
						.channel_type
						.as_ref()
						.map_or(false, |c| c.requires_anchor_zero_fee_commitments())
			});
		let monitor_owns_any_0fc_channels =
			self.chain_monitor.list_monitors().into_iter().any(|channel_id| {
				self.chain_monitor
					.get_monitor(channel_id)
					.map(|monitor| {
						monitor.channel_type_features().requires_anchor_zero_fee_commitments()
					})
					.unwrap_or(false)
			});
		let zero_fee_commitments_support_required = manager_owns_any_0fc_channels
			|| monitor_owns_any_0fc_channels
			|| self.config.negotiates_zero_fee_commitments();

		// Record the node's channel outputs for channels not reported by a producer: ones opened
		// before this node recorded channel facts, and ones whose report failed in an earlier session.
		// Before anything syncs, so that a close or a sweep the first sync finds is classified
		// against them.
		self.runtime.block_on(self.wallet.record_channel_outputs());

		// A splice round recorded when this node signed it is taken back once LDK reports the
		// negotiation failed or the channel closed. LDK reports the loss of a negotiation its last
		// channel manager write carried mid-way, but a round committed, negotiated and signed
		// since that write gets no report if the node stopped before the next one, so drop what
		// LDK's persisted state does not track before anything runs on the records: nothing has
		// synced and no background task has started yet, so a failure here fails the start
		// cleanly. A channel LDK no longer lists is left to its `ChannelClosed` event.
		let channels = self.channel_manager.list_channels();

		// Channels opened before LDK made splice depths independent of the channel's minimum
		// depth, or while the counterparty's trust differed, get the splice depths we'd set now.
		for channel in &channels {
			let trusted = trusts_peer_0conf(
				&self.config,
				&self.liquidity_source,
				&channel.counterparty.node_id,
			);
			if let Err(e) = apply_zero_conf_splice_min_depths(
				&self.channel_manager,
				channel,
				trusted,
				&self.config,
				&self.liquidity_source,
			) {
				log_error!(
					self.logger,
					"Failed to set splice minimum depths of zero-conf channel {}: {:?}",
					channel.channel_id,
					e
				);
			}
		}

		self.runtime.block_on(self.wallet.drop_splice_rounds_lost_across_restart(
			|channel_id| {
				channels.iter().find(|channel| channel.channel_id == channel_id).map(|channel| {
					wallet::tracked_splice_rounds(
						channel.splice_details.as_ref(),
						channel.funding_txo,
					)
				})
			},
		))?;

		// Before event processing and any coin selection, which change the owners it reads.
		self.runtime.block_on(self.wallet.sweep_locks_at_start())?;

		// Apply configured splice settings to existing channels before peers connect, and before
		// the LSPS2 service's, which win on its client channels.
		let splice_settings = SpliceSettings::from(&*self.config);
		if splice_settings != SpliceSettings::default() {
			for channel in &channels {
				let Some(update) = splice_config_update(channel.config.as_ref(), &splice_settings)
				else {
					continue;
				};
				if let Err(e) = self.channel_manager.update_partial_channel_config(
					&channel.counterparty.node_id,
					&[channel.channel_id],
					&update,
				) {
					log_error!(
						self.logger,
						"Failed to apply configured splice settings to channel {}: {:?}",
						channel.channel_id,
						e,
					);
				}
			}
		}
		self.liquidity_source.lsps2_service().apply_channel_splice_settings();
		self.runtime.block_on(self.wallet.reconcile_self_split())?;
		self.runtime.block_on(self.liquidity_source.lsps2_service().reconcile_on_startup())?;

		// Synchronize Lightning chain state before peers or event processing can act on stale
		// confirmations. Each restored ChannelMonitor may have been persisted at a different tip.
		self.runtime.block_on(self.chain_source.initialize_wallets(
			self.stop_sender.subscribe(),
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.offers_message_handler),
			Arc::clone(&self.chain_monitor),
			Arc::clone(&self.output_sweeper),
			Arc::clone(&self.splice_watch),
			zero_fee_commitments_support_required,
		))?;

		// Spawn background task continuously syncing onchain, lightning, and fee rate cache.
		let stop_sync_receiver = self.stop_sender.subscribe();
		let chain_source = Arc::clone(&self.chain_source);
		let sync_wallet = Arc::clone(&self.wallet);
		let sync_cman = Arc::clone(&self.channel_manager);
		let sync_offers = Arc::clone(&self.offers_message_handler);
		let sync_cmon = Arc::clone(&self.chain_monitor);
		let sync_sweeper = Arc::clone(&self.output_sweeper);
		let sync_splice_watch = Arc::clone(&self.splice_watch);
		self.runtime.spawn_background_task(async move {
			chain_source
				.continuously_sync_wallets(
					stop_sync_receiver,
					sync_wallet,
					sync_cman,
					sync_offers,
					sync_cmon,
					sync_sweeper,
					sync_splice_watch,
				)
				.await;
		});

		if self.gossip_source.is_rgs() {
			let gossip_source = Arc::clone(&self.gossip_source);
			let gossip_sync_logger = Arc::clone(&self.logger);
			let mut stop_gossip_sync = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(RGS_SYNC_INTERVAL);
				loop {
					tokio::select! {
						_ = stop_gossip_sync.changed() => {
							log_debug!(
								gossip_sync_logger,
								"Stopping background syncing RGS gossip data.",
							);
							return;
						}
						_ = interval.tick() => {
							let now = Instant::now();
							match gossip_source.update_rgs_snapshot().await {
								Ok(_updated_timestamp) => {
									log_info!(
										gossip_sync_logger,
										"Background sync of RGS gossip data finished in {}ms.",
										now.elapsed().as_millis()
									);
								}
								Err(e) => {
									log_error!(
										gossip_sync_logger,
										"Background sync of RGS gossip data failed: {}",
										e
									);
								}
							}
						}
					}
				}
			});
		}

		if let Some(pathfinding_scores_sync_url) = self.pathfinding_scores_sync_url.as_ref() {
			setup_background_pathfinding_scores_sync(
				pathfinding_scores_sync_url.clone(),
				Arc::clone(&self.scorer),
				Arc::clone(&self.node_metrics),
				Arc::clone(&self.kv_store),
				Arc::clone(&self.logger),
				Arc::clone(&self.runtime),
				self.stop_sender.subscribe(),
			);
		}

		if let Some(listening_addresses) = &self.config.listening_addresses {
			// Setup networking
			let peer_manager_connection_handler = Arc::clone(&self.peer_manager);
			let listening_logger = Arc::clone(&self.logger);

			let logger = Arc::clone(&listening_logger);
			let listening_addrs = listening_addresses.clone();
			let listeners = self.runtime.block_on(async move {
				let mut bind_addrs = Vec::with_capacity(listening_addrs.len());

				for listening_addr in &listening_addrs {
					let resolved =
						tokio::net::lookup_host(listening_addr.to_string()).await.map_err(|e| {
							log_error!(
								logger,
								"Unable to resolve listening address: {:?}. Error details: {}",
								listening_addr,
								e,
							);
							Error::InvalidSocketAddress
						})?;
					bind_addrs.extend(resolved);
				}

				let mut listeners = Vec::new();

				// Try to bind to all addresses
				for addr in &bind_addrs {
					match tokio::net::TcpListener::bind(addr).await {
						Ok(listener) => {
							log_trace!(logger, "Listener bound to {}", addr);
							listeners.push(listener);
						},
						Err(e) => {
							log_error!(
								logger,
								"Failed to bind to {}: {} - is something else already listening?",
								addr,
								e
							);
							return Err(Error::InvalidSocketAddress);
						},
					}
				}

				Ok(listeners)
			})?;

			for listener in listeners {
				let logger = Arc::clone(&listening_logger);
				let peer_mgr = Arc::clone(&peer_manager_connection_handler);
				let mut stop_listen = self.stop_sender.subscribe();
				let runtime = Arc::clone(&self.runtime);
				self.runtime.spawn_cancellable_background_task(async move {
					loop {
						tokio::select! {
							_ = stop_listen.changed() => {
								log_debug!(
									logger,
									"Stopping listening to inbound connections."
								);
								break;
							}
							res = listener.accept() => {
								let tcp_stream = match res {
									Ok((tcp_stream, _)) => tcp_stream,
									Err(e) => {
										log_error!(logger, "Failed to accept inbound connection: {}", e);
										continue;
									},
								};
								let peer_mgr = Arc::clone(&peer_mgr);
								let logger = Arc::clone(&logger);
								runtime.spawn_cancellable_background_task(async move {
									let tcp_stream = match tcp_stream.into_std() {
										Ok(tcp_stream) => tcp_stream,
										Err(e) => {
											log_error!(logger, "Failed to convert inbound connection: {}", e);
											return;
										},
									};
									lightning_net_tokio::setup_inbound(
										Arc::clone(&peer_mgr),
										tcp_stream,
									)
										.await;
								});
							}
						}
					}
				});
			}
		}

		if !self.config.disable_lightning_connections {
			// Regularly reconnect to persisted peers.
			let connect_cm = Arc::clone(&self.connection_manager);
			let connect_pm = Arc::clone(&self.peer_manager);
			let connect_logger = Arc::clone(&self.logger);
			let connect_peer_store = Arc::clone(&self.peer_store);
			let mut stop_connect = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				let mut interval = tokio::time::interval(PEER_RECONNECTION_INTERVAL);
				interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
				loop {
					tokio::select! {
							_ = stop_connect.changed() => {
								log_debug!(
									connect_logger,
									"Stopping reconnecting known peers."
								);
								return;
							}
							_ = interval.tick() => {
								let pm_peers = connect_pm
									.list_peers()
									.iter()
									.map(|peer| peer.counterparty_node_id)
									.collect::<Vec<_>>();

								for peer_info in connect_peer_store.list_peers().iter().filter(|info| !pm_peers.contains(&info.node_id)) {
									let _ = connect_cm.do_connect_peer(
										peer_info.node_id,
										peer_info.address.clone(),
										).await;
								}
							}
					}
				}
			});
		} else {
			log_info!(
				self.logger,
				"Lightning peer networking is disabled for both inbound and outbound connections."
			);
		}

		// Periodically prune LSPS2 state so expired leases and cache targets don't accumulate.
		let lsps2_client = self.liquidity_source.lsps2_client();
		let prune_logger = Arc::clone(&self.logger);
		let mut stop_pruning = self.stop_sender.subscribe();
		self.runtime.spawn_cancellable_background_task(async move {
			let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
			interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
			loop {
				tokio::select! {
					_ = stop_pruning.changed() => return,
					_ = interval.tick() => {
						if let Err(error) = lsps2_client.prune_stale_leases().await {
							log_error!(prune_logger, "Failed pruning stale LSPS2 leases: {}", error);
						}
						if let Err(error) = lsps2_client.prune_stale_cache_targets().await {
							log_error!(prune_logger, "Failed pruning stale LSPS2 cache targets: {}", error);
						}
					},
				}
			}
		});

		// Regularly broadcast node announcements.
		let bcast_cm = Arc::clone(&self.channel_manager);
		let bcast_pm = Arc::clone(&self.peer_manager);
		let bcast_config = Arc::clone(&self.config);
		let bcast_store = Arc::clone(&self.kv_store);
		let bcast_logger = Arc::clone(&self.logger);
		let bcast_node_metrics = Arc::clone(&self.node_metrics);
		let mut stop_bcast = self.stop_sender.subscribe();
		let node_alias = self.config.node_alias.clone();
		if may_announce_channel(&self.config).is_ok() {
			self.runtime.spawn_cancellable_background_task(async move {
				// We check every 30 secs whether our last broadcast is NODE_ANN_BCAST_INTERVAL away.
				#[cfg(not(test))]
				let mut interval = tokio::time::interval(Duration::from_secs(30));
				#[cfg(test)]
				let mut interval = tokio::time::interval(Duration::from_secs(5));
				loop {
					tokio::select! {
						_ = stop_bcast.changed() => {
							log_debug!(
								bcast_logger,
								"Stopping broadcasting node announcements.",
								);
							return;
						}
						_ = interval.tick() => {
							let skip_broadcast = match bcast_node_metrics.read().expect("lock").latest_node_announcement_broadcast_timestamp {
								Some(latest_bcast_time_secs) => {
									// Skip if the time hasn't elapsed yet.
									let next_bcast_unix_time = SystemTime::UNIX_EPOCH + Duration::from_secs(latest_bcast_time_secs) + NODE_ANN_BCAST_INTERVAL;
									next_bcast_unix_time.elapsed().is_err()
								}
								None => {
									// Don't skip if we haven't broadcasted before.
									false
								}
							};

							if skip_broadcast {
								continue;
							}

							if !bcast_cm.list_channels().iter().any(|chan| chan.is_announced && chan.is_channel_ready) {
								// Skip if we don't have any public channels that are ready.
								continue;
							}

							if bcast_pm.list_peers().is_empty() {
								// Skip if we don't have any connected peers to gossip to.
								continue;
							}

							let addresses = if let Some(announcement_addresses) = bcast_config.announcement_addresses.clone() {
								announcement_addresses
							} else if let Some(listening_addresses) = bcast_config.listening_addresses.clone() {
								listening_addresses
							} else {
								debug_assert!(false, "We checked whether the node may announce, so listening addresses should always be set");
								continue;
							};

							if let Some(node_alias) = node_alias.as_ref() {
								bcast_pm.broadcast_node_announcement([0; 3], node_alias.0, addresses);

								let unix_time_secs_opt =
									SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
								update_and_persist_node_metrics(
									&bcast_node_metrics,
									&*bcast_store,
									Arc::clone(&bcast_logger),
									|m| m.latest_node_announcement_broadcast_timestamp = unix_time_secs_opt,
								)
								.await
								.unwrap_or_else(|e| {
									log_error!(bcast_logger, "Persistence failed: {}", e);
								});
							} else {
								debug_assert!(false, "We checked whether the node may announce, so node alias should always be set");
								continue
							}
						}
					}
				}
			});
		}

		let stop_tx_bcast = self.stop_sender.subscribe();
		let chain_source = Arc::clone(&self.chain_source);
		let wallet = Arc::clone(&self.wallet);
		self.runtime.spawn_cancellable_background_task(async move {
			chain_source.continuously_process_broadcast_queue(wallet, stop_tx_bcast).await
		});

		let stop_rounds = self.stop_sender.subscribe();
		let wallet = Arc::clone(&self.wallet);
		self.runtime.spawn_background_task(async move {
			wallet.continuously_apply_broadcast_rounds(stop_rounds).await
		});

		let stop_retirement = self.stop_sender.subscribe();
		let wallet = Arc::clone(&self.wallet);
		self.runtime.spawn_background_task(async move {
			wallet.continuously_retire_owners(stop_retirement).await
		});

		let retention_secs = self.forwarded_payment_aggregation_retention_secs;
		let stop_aggregation = self.stop_sender.subscribe();
		let forwarding_store = Arc::clone(&self.forwarding_store);
		self.runtime.spawn_cancellable_background_task(async move {
			run_forwarded_payment_aggregation(stop_aggregation, forwarding_store, retention_secs)
				.await;
		});

		let static_invoice_store = if let Some(AsyncPaymentsRole::Server) = self.async_payments_role
		{
			Some(StaticInvoiceStore::new(Arc::clone(&self.kv_store)))
		} else {
			None
		};

		let event_handler = Arc::new(EventHandler::new(
			Arc::clone(&self.event_queue),
			Arc::clone(&self.wallet),
			Arc::clone(&self.close_bump_executor),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.chain_monitor),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.output_sweeper),
			Arc::clone(&self.splice_watch),
			Arc::clone(&self.network_graph),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.tombstones),
			Arc::clone(&self.reservations),
			Arc::clone(&self.inbound_payment_hash_index),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.keys_manager),
			static_invoice_store,
			Arc::clone(&self.onion_messenger),
			self.om_mailbox.clone(),
			self.prober.clone(),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
			Arc::clone(&self.config),
			Arc::clone(&self.pending_funding_fee_rates),
			Arc::clone(&self.fail_stop),
			self.background_processor_stop_sender.subscribe(),
		));

		if let Some(prober) = self.prober.clone() {
			let stop_rx = self.stop_sender.subscribe();
			self.runtime.spawn_cancellable_background_task(async move {
				run_prober(prober, stop_rx).await;
			});
		}

		// Setup background processing
		let background_persister = Arc::clone(&self.kv_store);
		let background_event_handler = Arc::clone(&event_handler);
		let background_chain_mon = Arc::clone(&self.chain_monitor);
		let background_chan_man = Arc::clone(&self.channel_manager);
		let background_gossip_sync = self.gossip_source.as_gossip_sync();
		let background_peer_man = Arc::clone(&self.peer_manager);
		let background_liquidity_man = self.liquidity_source.liquidity_manager();
		let background_sweeper = Arc::clone(&self.output_sweeper);
		let background_onion_messenger = Arc::clone(&self.onion_messenger);
		let background_logger = Arc::clone(&self.logger);
		let background_error_logger = Arc::clone(&self.logger);
		let background_scorer = Arc::clone(&self.scorer);
		let stop_bp = self.background_processor_stop_sender.subscribe();
		let sleeper_logger = Arc::clone(&self.logger);
		let sleeper = move |d| {
			let mut stop = stop_bp.clone();
			let sleeper_logger = Arc::clone(&sleeper_logger);
			Box::pin(async move {
				tokio::select! {
					_ = stop.changed() => {
						log_debug!(
							sleeper_logger,
							"Stopping processing events.",
						);
						true
					}
					_ = tokio::time::sleep(d) => {
						false
					}
				}
			})
		};

		self.runtime.spawn_background_processor_task(async move {
			process_events_async(
				background_persister,
				|e| background_event_handler.handle_event(e),
				background_chain_mon,
				background_chan_man,
				Some(background_onion_messenger),
				background_gossip_sync,
				background_peer_man,
				Some(background_liquidity_man),
				Some(background_sweeper),
				background_logger,
				Some(background_scorer),
				sleeper,
				true,
				|| {
					Some(
						SystemTime::now()
							.duration_since(SystemTime::UNIX_EPOCH)
							.expect("current time should not be earlier than the Unix epoch"),
					)
				},
			)
			.await
			.unwrap_or_else(|e| {
				log_error!(background_error_logger, "Failed to process events: {}", e);
				panic!("Failed to process events");
			});
		});

		let mut stop_liquidity_handler = self.stop_sender.subscribe();
		let liquidity_handler = Arc::clone(&self.liquidity_source);
		let liquidity_logger = Arc::clone(&self.logger);
		let discovery_cm = Arc::clone(&self.connection_manager);
		let disable_lightning_connections = self.config.disable_lightning_connections;
		self.runtime.spawn_background_task(async move {
			// Spawn discovery for configured LSPs in parallel.
			let discovery_logger = Arc::clone(&liquidity_logger);
			let mut discovery_set = tokio::task::JoinSet::new();
			if !disable_lightning_connections {
				for (node_id, address) in liquidity_handler.get_all_lsp_details() {
					let cm = Arc::clone(&discovery_cm);
					let logger = Arc::clone(&discovery_logger);
					let ls = Arc::clone(&liquidity_handler);
					discovery_set.spawn(async move {
						connect_and_discover_lsp(&cm, &ls, &logger, node_id, address).await;
					});
				}
			}

			let mut discovery_done = false;
			loop {
				tokio::select! {
					  _ = stop_liquidity_handler.changed() => {
						  log_debug!(
							  liquidity_logger,
							  "Stopping processing liquidity events.",
						  );
						   discovery_set.shutdown().await;
						  return;
					  }
					  _ = liquidity_handler.handle_next_event() => {}
					  res = discovery_set.join_next(), if !discovery_done => {
						if res.is_none() {
							liquidity_handler.mark_discovery_done();
							discovery_done = true;
							log_info!(
								liquidity_logger,
								"LSP protocols discovery complete.",
							);
							if let Err(error) = liquidity_handler
								.lsps2_client()
								.refill_cached_leases(&discovery_cm)
								.await
							{
								log_error!(
									liquidity_logger,
									"Failed scheduling LSPS2 lease cache refills: {}",
									error
								);
							}
						}
					}
				}
			}
		});

		// Kept off the liquidity event loop, whose `select!` would drop an event handled meanwhile.
		let mut stop_buy_serving = self.stop_sender.subscribe();
		let lsps2_service = self.liquidity_source.lsps2_service();
		self.runtime.spawn_cancellable_background_task(async move {
			loop {
				let expiry_sleep = async {
					match lsps2_service.next_valid_until_deadline() {
						Some(delay) => tokio::time::sleep(delay).await,
						None => std::future::pending::<()>().await,
					}
				};
				tokio::select! {
					_ = stop_buy_serving.changed() => return,
					_ = lsps2_service.buys_to_serve_requested() => {
						lsps2_service.serve_requested_buys().await;
					}
					_ = expiry_sleep => {
						lsps2_service.fail_expired_buys().await;
					}
				}
			}
		});

		if !self.config.disable_lightning_connections {
			// Retry protocol discovery for any LSPs that failed the startup batch, backing off up to a
			// cap and then retrying at that cap until every configured LSP has been discovered.
			let mut stop_retry = self.stop_sender.subscribe();
			let retry_ls = Arc::clone(&self.liquidity_source);
			let retry_logger = Arc::clone(&self.logger);
			let retry_cm = Arc::clone(&self.connection_manager);
			self.runtime.spawn_cancellable_background_task(async move {
				let mut backoff = LIQUIDITY_DISCOVERY_RETRY_INITIAL_DELAY;
				loop {
					tokio::select! {
							_ = stop_retry.changed() => return,
							_ = tokio::time::sleep(backoff) => {},
					}

					let undiscovered_lsps = retry_ls.get_undiscovered_lsps();
					if undiscovered_lsps.is_empty() {
						break;
					}

					let mut discovery_set = tokio::task::JoinSet::new();
					for (node_id, address) in undiscovered_lsps {
						let cm = Arc::clone(&retry_cm);
						let ls = Arc::clone(&retry_ls);
						let logger = Arc::clone(&retry_logger);
						discovery_set.spawn(async move {
							connect_and_discover_lsp(&cm, &ls, &logger, node_id, address).await;
						});
					}
					discovery_set.join_all().await;
					backoff = (backoff * 2).min(LIQUIDITY_DISCOVERY_RETRY_MAX_DELAY);
				}
			});
		}

		// The startup decision point: a cause set after this check is the stop task's to act on.
		self.fail_stop.admit()?;
		*is_running_lock = true;
		Ok(())
	}

	/// Disconnects all peers, signals the running background tasks to stop, and shuts down
	/// [`Node`].
	///
	/// After this returns most API methods will return [`Error::NotRunning`]. Returning does not
	/// mean this instance's writes have ended: a call admitted before `stop`, a background task
	/// past its timeout, or a store write already submitted can still land. A new instance on the
	/// same store must meet the [one-writer precondition](crate::Builder#one-writer).
	pub fn stop(&self) -> Result<(), Error> {
		self.stop_with_quiescence().map(|_| ())
	}

	/// [`Node::stop`], returning [`Node::quiescent_for_lease_release`] as it stands afterwards.
	pub fn stop_with_quiescence(&self) -> Result<bool, Error> {
		let mut is_running_lock = self.is_running.write().expect("lock");
		// Once the cause is set the stop task owns the shutdown, and runs it without this lock.
		if !*is_running_lock || self.fail_stop.is_set() {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Shutting down LDK Node with node ID {}...", self.node_id());

		let quiescent = self.shutdown();
		self.run_state.stopped(quiescent);

		log_info!(self.logger, "Shutdown complete.");
		*is_running_lock = false;
		Ok(self.quiescent_for_lease_release())
	}

	/// Whether every background task this [`Node`] ever spawned is known to have ended, which a
	/// remote store's lease must not be released without.
	///
	/// `true` only if the node never started, or if its last start failed or it was stopped with
	/// every task joined. Once a task panicked or outlasted its timeout this stays `false`. It
	/// does not cover API calls still in flight or writes already handed to the store.
	pub fn quiescent_for_lease_release(&self) -> bool {
		self.run_state.is_quiescent(self.fail_stop.is_set())
	}

	/// Winds down everything [`Node::start_inner`] may have brought up.
	///
	/// Unlike [`Node::stop`], this makes no assumption about how far startup progressed: it is
	/// also used to clean up after a [`Node::start`] that failed part-way through, in which case
	/// some of the background tasks below were never spawned and the shutdown signals accordingly
	/// find no receivers.
	fn shutdown(&self) -> bool {
		self.stop_sequence().run()
	}

	fn stop_sequence(&self) -> StopSequence {
		StopSequence {
			runtime: Arc::clone(&self.runtime),
			stop_sender: self.stop_sender.clone(),
			background_processor_stop_sender: self.background_processor_stop_sender.clone(),
			peer_manager: Arc::clone(&self.peer_manager),
			logger: Arc::clone(&self.logger),
		}
	}

	/// Returns why the node fail-stopped, if it has: the first payment-path or wallet-lock store
	/// call of this session whose outcome is unknown. Once set, every send, the on-chain ones
	/// included, every splice and fee bump of one, [`Node::remove_payment`] and every wallet lock
	/// change return [`Error::FailStopped`], the node stops itself, and only a new build recovers.
	pub fn fail_stop(&self) -> Option<FailStop> {
		self.fail_stop.get().cloned()
	}

	/// Returns why this build had to rebuild the record of who holds each locked wallet output, if
	/// it did, and the outputs that stay locked for a reason that was lost with it. The latter are
	/// reported by every later session too, until they are released.
	pub fn input_owners_report(&self) -> InputOwnersReport {
		self.wallet.input_owners_report()
	}

	/// Returns the status of the [`Node`].
	pub fn status(&self) -> NodeStatus {
		let is_running = *self.is_running.read().expect("lock");
		let network = self.config.network;
		let current_best_block = self.channel_manager.current_best_block().into();
		let locked_node_metrics = self.node_metrics.read().expect("lock");
		let latest_lightning_wallet_sync_timestamp =
			locked_node_metrics.latest_lightning_wallet_sync_timestamp;
		let latest_onchain_wallet_sync_timestamp =
			locked_node_metrics.latest_onchain_wallet_sync_timestamp;
		let latest_fee_rate_cache_update_timestamp =
			locked_node_metrics.latest_fee_rate_cache_update_timestamp;
		let latest_rgs_snapshot_timestamp =
			self.network_graph.get_last_rapid_gossip_sync_timestamp().map(|val| val as u64);
		let latest_pathfinding_scores_sync_timestamp =
			locked_node_metrics.latest_pathfinding_scores_sync_timestamp;
		let latest_node_announcement_broadcast_timestamp =
			locked_node_metrics.latest_node_announcement_broadcast_timestamp;
		let node_features = maybe_wrap(self.node_features());

		NodeStatus {
			is_running,
			network,
			current_best_block,
			latest_lightning_wallet_sync_timestamp,
			latest_onchain_wallet_sync_timestamp,
			latest_fee_rate_cache_update_timestamp,
			latest_rgs_snapshot_timestamp,
			latest_pathfinding_scores_sync_timestamp,
			latest_node_announcement_broadcast_timestamp,
			node_features,
		}
	}

	/// Returns the config with which the [`Node`] was initialized.
	pub fn config(&self) -> Config {
		self.config.as_ref().clone()
	}

	/// Returns the next event in the event queue, if currently available.
	///
	/// Will return `Some(..)` if an event is available and `None` otherwise.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn next_event(&self) -> Option<Event> {
		self.event_queue.next_event()
	}

	/// Returns the next event in the event queue.
	///
	/// Will asynchronously poll the event queue until the next event is ready.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub async fn next_event_async(&self) -> Event {
		self.event_queue.next_event_async().await
	}

	/// Returns the next event in the event queue.
	///
	/// Will block the current thread until the next event is available.
	///
	/// **Note:** this will always return the same event until handling is confirmed via [`Node::event_handled`].
	///
	/// **Caution:** Users must handle events as quickly as possible to prevent a large event backlog,
	/// which can increase the memory footprint of [`Node`].
	pub fn wait_next_event(&self) -> Event {
		let fut = self.event_queue.next_event_async();
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		self.runtime.block_on(fut)
	}

	/// Confirm the last retrieved event handled.
	///
	/// **Note:** This **MUST** be called after each event has been handled.
	pub fn event_handled(&self) -> Result<(), Error> {
		// We use our runtime for the sync variant to ensure `tokio::task::block_in_place` is
		// always called if we'd ever hit this in an outer runtime context.
		let fut = self.event_queue.event_handled();
		self.runtime.block_on(fut).map_err(|e| {
			log_error!(
				self.logger,
				"Couldn't mark event handled due to persistence failure: {}",
				e
			);
			e
		})
	}

	/// Like [`Node::event_handled`], but awaits the write instead of blocking the calling thread.
	pub async fn event_handled_async(&self) -> Result<(), Error> {
		self.event_queue.event_handled().await.map_err(|e| {
			log_error!(
				self.logger,
				"Couldn't mark event handled due to persistence failure: {}",
				e
			);
			e
		})
	}

	/// Whether any channel monitor holds an unconfirmed claim that is worth funding from the
	/// on-chain wallet: a holder commitment's anchor, or HTLCs worth at least the minimum fee rate.
	pub fn has_open_bump_claims(&self) -> bool {
		self.chain_monitor.list_monitors().into_iter().any(|channel_id| {
			self.chain_monitor.get_monitor(channel_id).is_ok_and(|monitor| {
				wallet::close_bump::has_economic_open_bump_claims(&monitor.open_bump_claims())
			})
		})
	}

	/// Returns confirmed on-chain funds needed before waiting force-close or HTLC claim
	/// transactions can broadcast.
	///
	/// Returns `None` when no uncovered claim needs additional coins, all waiting closes belong to
	/// `trusted_peers_no_reserve` counterparties, pending HTLCs are worth less than their claim
	/// fee, the node is fail-stopped, open claims cannot be read, or no deposit can satisfy the
	/// configured fee cap. Answers from cached inputs and monitor state even when the node is not
	/// running.
	///
	/// When multiple waiting claims exist simultaneously, a single deposited coin only guarantees
	/// the first claim broadcasts until its change confirms; this method continues reporting
	/// remaining funding needed in the meantime.
	pub fn close_bump_status(&self) -> Option<CloseBumpFundingNeeded> {
		if self.fail_stop.is_set() {
			return None;
		}
		self.close_bump_executor.close_bump_status(
			&self.chain_monitor,
			self.channel_manager.current_best_block().height,
			&self.config.anchor_channels_config.trusted_peers_no_reserve,
		)
	}

	/// Returns our own node id
	pub fn node_id(&self) -> PublicKey {
		self.channel_manager.get_our_node_id()
	}

	/// Returns our own listening addresses.
	pub fn listening_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config.listening_addresses.clone()
	}

	/// Returns the addresses that the node will announce to the network.
	pub fn announcement_addresses(&self) -> Option<Vec<SocketAddress>> {
		self.config
			.announcement_addresses
			.clone()
			.or_else(|| self.config.listening_addresses.clone())
	}

	/// Returns our node alias.
	pub fn node_alias(&self) -> Option<NodeAlias> {
		self.config.node_alias
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt11_payment(&self) -> Bolt11Payment {
		Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.reservations),
			Arc::clone(&self.inbound_payment_hash_index),
			Arc::clone(&self.router),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 11] invoices.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt11_payment(&self) -> Arc<Bolt11Payment> {
		Arc::new(Bolt11Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.payment_store),
			Arc::clone(&self.reservations),
			Arc::clone(&self.inbound_payment_hash_index),
			Arc::clone(&self.router),
			Arc::clone(&self.peer_store),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(not(feature = "uniffi"))]
	pub fn bolt12_payment(&self) -> Bolt12Payment {
		Bolt12Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.reservations),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
			self.async_payments_role,
		)
	}

	/// Returns a payment handler allowing to create and pay [BOLT 12] offers and refunds.
	///
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	#[cfg(feature = "uniffi")]
	pub fn bolt12_payment(&self) -> Arc<Bolt12Payment> {
		Arc::new(Bolt12Payment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.reservations),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
			self.async_payments_role,
		))
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn spontaneous_payment(&self) -> SpontaneousPayment {
		SpontaneousPayment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.reservations),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send spontaneous ("keysend") payments.
	#[cfg(feature = "uniffi")]
	pub fn spontaneous_payment(&self) -> Arc<SpontaneousPayment> {
		Arc::new(SpontaneousPayment::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.keys_manager),
			Arc::clone(&self.reservations),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(not(feature = "uniffi"))]
	pub fn onchain_payment(&self) -> OnchainPayment {
		OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a payment handler allowing to send and receive on-chain payments.
	#[cfg(feature = "uniffi")]
	pub fn onchain_payment(&self) -> Arc<OnchainPayment> {
		Arc::new(OnchainPayment::new(
			Arc::clone(&self.wallet),
			Arc::clone(&self.channel_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.runtime),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a payment handler that supports creating and paying to [BIP 21] URIs with on-chain,
	/// [BOLT 11], and [BOLT 12] payment options.
	///
	/// Also supports sending payments to [BIP 353] Human-Readable Names.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	#[cfg(all(feature = "unified-payments", not(feature = "uniffi")))]
	pub fn unified_payment(&self) -> UnifiedPayment {
		UnifiedPayment::new(
			self.onchain_payment().into(),
			self.bolt11_payment().into(),
			self.bolt12_payment().into(),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
			self.hrn_resolver.clone(),
		)
	}
}

#[cfg(all(feature = "unified-payments", feature = "uniffi"))]
#[uniffi::export]
impl Node {
	/// Returns a payment handler that supports creating and paying to [BIP 21] URIs with on-chain,
	/// [BOLT 11], and [BOLT 12] payment options.
	///
	/// Also supports sending payments to [BIP 353] Human-Readable Names.
	///
	/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
	/// [BOLT 12]: https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
	/// [BIP 21]: https://github.com/bitcoin/bips/blob/master/bip-0021.mediawiki
	/// [BIP 353]: https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki
	pub fn unified_payment(&self) -> Arc<UnifiedPayment> {
		Arc::new(UnifiedPayment::new(
			self.onchain_payment(),
			self.bolt11_payment(),
			self.bolt12_payment(),
			Arc::clone(&self.config),
			Arc::clone(&self.is_running),
			Arc::clone(&self.fail_stop),
			Arc::clone(&self.logger),
			self.hrn_resolver.clone(),
		))
	}
}

impl Node {
	/// Returns a handler allowing to query forwarded payments and forwarding statistics.
	#[cfg(not(feature = "uniffi"))]
	pub fn forwarding_analytics(&self) -> ForwardingAnalytics {
		ForwardingAnalytics::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.config),
		)
	}

	/// Returns a handler allowing to query forwarded payments and forwarding statistics.
	#[cfg(feature = "uniffi")]
	pub fn forwarding_analytics(&self) -> Arc<ForwardingAnalytics> {
		Arc::new(ForwardingAnalytics::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.forwarding_store),
			Arc::clone(&self.config),
		))
	}

	/// Authenticates the user via [LNURL-auth] for the given LNURL string.
	///
	/// [LNURL-auth]: https://github.com/lnurl/luds/blob/luds/04.md
	pub fn lnurl_auth(&self, lnurl: String) -> Result<(), Error> {
		let auth = Arc::clone(&self.lnurl_auth);
		self.runtime.block_on(async move {
			let res = tokio::time::timeout(
				Duration::from_secs(LNURL_AUTH_TIMEOUT_SECS),
				auth.authenticate(&lnurl),
			)
			.await;

			match res {
				Ok(Ok(())) => Ok(()),
				Ok(Err(e)) => Err(e),
				Err(_) => Err(Error::LnurlAuthTimeout),
			}
		})
	}

	/// Returns a liquidity handler allowing to manage LSP connections and request channels.
	#[cfg(not(feature = "uniffi"))]
	pub fn liquidity(&self) -> Liquidity {
		Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		)
	}

	/// Returns a liquidity handler allowing to manage LSP connections and request channels.
	#[cfg(feature = "uniffi")]
	pub fn liquidity(&self) -> Arc<Liquidity> {
		Arc::new(Liquidity::new(
			Arc::clone(&self.runtime),
			Arc::clone(&self.wallet),
			Arc::clone(&self.connection_manager),
			Arc::clone(&self.liquidity_source),
			Arc::clone(&self.is_running),
			Arc::clone(&self.logger),
		))
	}

	/// Returns a reference to the [`Prober`], or `None` if no probing strategy is configured.
	#[cfg(not(feature = "uniffi"))]
	pub fn prober(&self) -> Option<&Prober> {
		self.prober.as_deref()
	}

	/// Returns the [`Prober`], or `None` if no probing strategy is configured.
	#[cfg(feature = "uniffi")]
	pub fn prober(&self) -> Option<Arc<Prober>> {
		self.prober.clone()
	}

	/// Retrieve a list of known channels.
	pub fn list_channels(&self) -> Vec<ChannelDetails> {
		self.channel_manager
			.list_channels()
			.into_iter()
			.map(|c| ChannelDetails::from_ldk(c, &self.config.anchor_channels_config))
			.collect()
	}

	/// Connect to a node on the peer-to-peer network.
	///
	/// If `persist` is set to `true`, we'll remember the peer and reconnect to it on restart.
	/// Outbound connection attempts fail with [`Error::ConnectionFailed`] if
	/// [`Config::disable_lightning_connections`] is set to `true`.
	pub fn connect(
		&self, node_id: PublicKey, address: SocketAddress, persist: bool,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		log_info!(self.logger, "Connected to peer {}@{}. ", peer_info.node_id, peer_info.address);

		if persist {
			self.runtime.block_on(self.peer_store.add_peer(peer_info))?;
		}

		Ok(())
	}

	/// Disconnects the peer with the given node id.
	///
	/// Will also remove the peer from the peer store, i.e., after this has been called we won't
	/// try to reconnect on restart.
	///
	/// If removing the peer from the peer store fails, we still disconnect the current session,
	/// but return the error, as we'd otherwise keep reconnecting to the peer.
	pub fn disconnect(&self, counterparty_node_id: PublicKey) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		log_info!(self.logger, "Disconnecting peer {}..", counterparty_node_id);

		let res = self
			.runtime
			.block_on(self.peer_store.remove_peer(&counterparty_node_id))
			.map_err(|e| {
				log_error!(self.logger, "Failed to remove peer {}: {}", counterparty_node_id, e);
				e
			});

		self.peer_manager.disconnect_by_node_id(counterparty_node_id);
		res
	}

	fn open_channel_inner(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: FundingAmount,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<bitcoin::FeeRate>,
		channel_config: Option<ChannelConfig>, announce_for_forwarding: bool,
		disable_counterparty_reserve: bool,
	) -> Result<UserChannelId, Error> {
		let peer_info = PeerInfo { node_id, address };

		let con_node_id = peer_info.node_id;
		let con_addr = peer_info.address.clone();
		let con_cm = Arc::clone(&self.connection_manager);

		// We need to use our main runtime here as a local runtime might not be around to poll
		// connection futures going forward.
		self.runtime.block_on(async move {
			con_cm.connect_peer_if_necessary(con_node_id, con_addr).await
		})?;

		let funding_fee_rate = fee_rate.unwrap_or_else(|| {
			self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
		});

		let channel_amount_sats = match channel_amount_sats {
			FundingAmount::Exact { amount_sats } => {
				// Check funds availability after connection (includes anchor reserve and
				// funding fee calculation).
				self.check_sufficient_onchain_funds(
					amount_sats,
					&peer_info.node_id,
					Some(funding_fee_rate),
				)?;
				amount_sats
			},
			FundingAmount::Max => {
				// Determine max funding amount from all available on-chain funds.
				let cur_anchor_reserve_sats =
					total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
				let new_channel_reserve =
					self.new_channel_anchor_reserve_sats(&peer_info.node_id)?;
				let total_anchor_reserve_sats =
					cur_anchor_reserve_sats.saturating_add(new_channel_reserve);

				let amount = self
					.wallet
					.get_max_funding_amount(total_anchor_reserve_sats, funding_fee_rate)?;

				log_info!(
					self.logger,
					"Opening channel with all balance: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
					amount,
					funding_fee_rate.to_sat_per_kwu(),
					total_anchor_reserve_sats,
				);

				amount
			},
		};

		let mut user_config = default_user_config(&self.config);
		user_config.channel_handshake_config.announce_for_forwarding = announce_for_forwarding;
		if let Some(channel_config) = channel_config {
			user_config.channel_config.apply(&channel_config.into());
		}

		// Unannounced channels rely on LDK's default of 100% inbound HTLC value-in-flight
		// to support large initial payments via LSPS2.
		if !announce_for_forwarding {
			debug_assert_eq!(
				user_config
					.channel_handshake_config
					.unannounced_channel_max_inbound_htlc_value_in_flight_percentage,
				100
			);
		}

		let push_msat = push_to_counterparty_msat.unwrap_or(0);
		let user_channel_id: u128 = u128::from_ne_bytes(
			self.keys_manager.get_secure_random_bytes()[..16]
				.try_into()
				.expect("a 16-byte slice should convert into a [u8; 16]"),
		);

		// Register the fee-rate override before creating the channel, as the
		// `FundingGenerationReady` event may be handled before `create_channel` returns.
		if let Some(fee_rate) = fee_rate {
			self.pending_funding_fee_rates.lock().expect("lock").insert(user_channel_id, fee_rate);
		}

		let result = if disable_counterparty_reserve {
			self.channel_manager.create_channel_to_trusted_peer_0reserve(
				peer_info.node_id,
				channel_amount_sats,
				push_msat,
				user_channel_id,
				None,
				Some(user_config),
			)
		} else {
			self.channel_manager.create_channel(
				peer_info.node_id,
				channel_amount_sats,
				push_msat,
				user_channel_id,
				None,
				Some(user_config),
			)
		};

		let zero_reserve_string = if disable_counterparty_reserve { "0reserve " } else { "" };

		match result {
			Ok(_) => {
				log_info!(
					self.logger,
					"Initiated {}channel creation with peer {}. ",
					zero_reserve_string,
					peer_info.node_id
				);
				self.runtime.block_on(self.peer_store.add_peer(peer_info))?;
				Ok(UserChannelId(user_channel_id))
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to initiate {}channel creation: {:?}",
					zero_reserve_string,
					e
				);
				self.pending_funding_fee_rates.lock().expect("lock").remove(&user_channel_id);
				Err(Error::ChannelCreationFailed)
			},
		}
	}

	fn new_channel_anchor_reserve_sats(&self, peer_node_id: &PublicKey) -> Result<u64, Error> {
		let init_features = self
			.peer_manager
			.peer_by_node_id(peer_node_id)
			.ok_or(Error::ConnectionFailed)?
			.init_features;
		let anchor_channel = peer_may_negotiate_anchor_channel_type(&self.config, &init_features);
		Ok(new_channel_anchor_reserve_sats(&self.config, peer_node_id, anchor_channel))
	}

	fn check_sufficient_onchain_funds(
		&self, amount_sats: u64, peer_node_id: &PublicKey,
		new_channel_with_funding_fee_rate: Option<bitcoin::FeeRate>,
	) -> Result<(), Error> {
		let action_str = if new_channel_with_funding_fee_rate.is_some() {
			"create channel"
		} else {
			"splice-in"
		};
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let spendable_amount_sats = if new_channel_with_funding_fee_rate.is_some() {
			self.wallet.get_spendable_amount_sats(cur_anchor_reserve_sats).unwrap_or(0)
		} else {
			// A splice-in only spends confirmed outputs, and the check of its built contribution
			// leaves out unconfirmed change, so check against the same funds before coin selection.
			self.wallet.get_confirmed_unlocked_amount_sats().saturating_sub(cur_anchor_reserve_sats)
		};

		if spendable_amount_sats < amount_sats {
			log_error!(
				self.logger,
				"Unable to {} due to insufficient funds. Available: {}sats, Required: {}sats",
				action_str,
				spendable_amount_sats,
				amount_sats
			);
			return Err(Error::InsufficientFunds);
		}

		if let Some(fee_rate) = new_channel_with_funding_fee_rate {
			let new_channel_reserve = self.new_channel_anchor_reserve_sats(peer_node_id)?;
			let required_funds_sats = amount_sats.saturating_add(new_channel_reserve);

			if spendable_amount_sats < required_funds_sats {
				log_error!(self.logger,
					"Unable to create channel due to insufficient funds. Available: {}sats, Required: {}sats",
					spendable_amount_sats, required_funds_sats
				);
				return Err(Error::InsufficientFunds);
			}

			// The funding transaction's fee is paid from the same on-chain funds, so we can't
			// fund more than we would when opening the channel with all of them.
			let total_anchor_reserve_sats =
				cur_anchor_reserve_sats.saturating_add(new_channel_reserve);
			let max_amount =
				self.wallet.get_max_funding_amount(total_anchor_reserve_sats, fee_rate)?;
			if amount_sats > max_amount {
				log_error!(
					self.logger,
					"Unable to create channel due to insufficient funds. Requested: {}sats, Maximum: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
					amount_sats,
					max_amount,
					fee_rate.to_sat_per_kwu(),
					total_anchor_reserve_sats,
				);
				return Err(Error::InsufficientFunds);
			}
		}

		Ok(())
	}

	/// Checks, now that the fee of `contribution` is known, that it leaves the anchor reserve in
	/// place. Otherwise, fails with [`Error::ChannelSplicingFailed`], after returning to the wallet
	/// the inputs `selection` locked and the outputs `contribution` reserved, via
	/// `Wallet::release_selection`. Inputs locked before `selection` began, those inherited from a
	/// pending splice among them, stay reserved.
	///
	/// Once the transaction of `contribution` confirms, we hold `confirmed_unlocked_sats`, read
	/// before `contribution` was built as building it locks the inputs it selects, plus the inputs
	/// of `prior_contribution`, the contribution it replaces, which are ours again unless
	/// `contribution` spends them too. What `contribution` may take from our wallet at most, see
	/// [`max_wallet_spend_sats`], must leave the anchor reserve of those funds, unless it takes no
	/// more than `prior_contribution` already may.
	fn check_sufficient_onchain_funds_for_contribution(
		&self, selection: &wallet::SelectionGuard<'_>, contribution: FundingContribution,
		prior_contribution: Option<&FundingContribution>, confirmed_unlocked_sats: u64,
	) -> Result<FundingContribution, Error> {
		let required_funds_sats = max_wallet_spend_sats(&contribution);
		if required_funds_sats <= prior_contribution.map_or(0, max_wallet_spend_sats) {
			return Ok(contribution);
		}

		let prior_inputs_sats: u64 = prior_contribution.map_or(0, |prior_contribution| {
			prior_contribution.inputs().iter().map(|input| input.output().value.to_sat()).sum()
		});
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let available_funds_sats = confirmed_unlocked_sats
			.saturating_add(prior_inputs_sats)
			.saturating_sub(cur_anchor_reserve_sats);
		if required_funds_sats <= available_funds_sats {
			return Ok(contribution);
		}

		let action_str =
			if prior_contribution.is_some() { "bump the splice fee" } else { "splice-in" };
		log_error!(
			self.logger,
			"Unable to {} due to insufficient funds. Available: {}sats, Required: {}sats (including fees)",
			action_str,
			available_funds_sats,
			required_funds_sats,
		);

		// Return what the selection set aside for the contribution we drop, but nothing locked
		// before it: a pending splice's transaction may still confirm.
		let outputs = contribution.reserved_outputs().cloned().collect();
		if let Err(e) = self.runtime.block_on(self.wallet.release_selection(selection, outputs)) {
			log_error!(
				self.logger,
				"Failed to release the inputs of a dropped splice contribution: {}",
				e
			);
		}
		Err(Error::ChannelSplicingFailed)
	}

	/// Connect to a node and open a new unannounced channel.
	///
	/// To open an announced channel, see [`Node::open_announced_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			false,
		)
	}

	/// Connect to a node and open a new announced channel.
	///
	/// This will return an error if the node has not been sufficiently configured to operate as a
	/// forwarding node that can properly announce its existence to the publip network graph, i.e.,
	/// [`Config::listening_addresses`] and [`Config::node_alias`] are unset.
	///
	/// To open an unannounced channel, see [`Node::open_channel`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_announced_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_announced_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {}", err);
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			true,
			false,
		)
	}

	/// Connect to a node and open a new unannounced channel, using all available on-chain funds
	/// minus fees and anchor reserves.
	///
	/// To open an announced channel, see [`Node::open_announced_channel_with_all`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			false,
		)
	}

	/// Connect to a node and open a new announced channel, using all available on-chain funds
	/// minus fees and anchor reserves.
	///
	/// This will return an error if the node has not been sufficiently configured to operate as a
	/// forwarding node that can properly announce its existence to the public network graph, i.e.,
	/// [`Config::listening_addresses`] and [`Config::node_alias`] are unset.
	///
	/// To open an unannounced channel, see [`Node::open_channel_with_all`].
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_announced_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		if let Err(err) = may_announce_channel(&self.config) {
			log_error!(self.logger, "Failed to open announced channel as the node hasn't been sufficiently configured to act as a forwarding node: {err}");
			return Err(Error::ChannelCreationFailed);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			true,
			false,
		)
	}

	/// Connect to a node and open a new unannounced channel, in which the target node can
	/// spend its entire balance.
	///
	/// This channel allows the target node to try to steal your channel balance with no
	/// financial penalty, so this channel should only be opened to nodes you trust.
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If Anchor channels are enabled, this will ensure the configured
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`] is available and will be retained before
	/// opening the channel.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source. As the funding
	/// transaction's fee is paid from the same on-chain funds, `channel_amount_sats` can be at most
	/// what [`Node::open_0reserve_channel_with_all`] would fund at that fee rate.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	///
	/// [`AnchorChannelsConfig::per_channel_reserve_sats`]: crate::config::AnchorChannelsConfig::per_channel_reserve_sats
	pub fn open_0reserve_channel(
		&self, node_id: PublicKey, address: SocketAddress, channel_amount_sats: u64,
		push_to_counterparty_msat: Option<u64>, fee_rate: Option<FfiFeeRate>,
		channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Exact { amount_sats: channel_amount_sats },
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			true,
		)
	}

	/// Connect to a node and open a new unannounced channel, using all available on-chain funds
	/// minus fees and anchor reserves. The target node will be able to spend its entire channel
	/// balance.
	///
	/// This channel allows the target node to try to steal your channel balance with no
	/// financial penalty, so this channel should only be opened to nodes you trust.
	///
	/// Disconnects and reconnects are handled automatically.
	///
	/// If `push_to_counterparty_msat` is set, the given value will be pushed (read: sent) to the
	/// channel counterparty on channel open. This can be useful to start out with the balance not
	/// entirely shifted to one side, therefore allowing to receive payments from the getgo.
	///
	/// If `fee_rate` is set it will be used for the funding transaction. Otherwise we'll
	/// retrieve a reasonable estimate from the configured chain source.
	///
	/// Returns a [`UserChannelId`] allowing to locally keep track of the channel.
	pub fn open_0reserve_channel_with_all(
		&self, node_id: PublicKey, address: SocketAddress, push_to_counterparty_msat: Option<u64>,
		fee_rate: Option<FfiFeeRate>, channel_config: Option<ChannelConfig>,
	) -> Result<UserChannelId, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let fee_rate_opt = maybe_map_fee_rate_opt(fee_rate);
		self.open_channel_inner(
			node_id,
			address,
			FundingAmount::Max,
			push_to_counterparty_msat,
			fee_rate_opt,
			channel_config,
			false,
			true,
		)
	}

	fn checked_splice_max_feerate(
		&self, min_feerate: bitcoin::FeeRate, max_fee_rate: Option<bitcoin::FeeRate>,
	) -> Result<bitcoin::FeeRate, Error> {
		splice_max_feerate(min_feerate, max_fee_rate).ok_or_else(|| {
			log_error!(
				self.logger,
				"Maximum feerate {:?} sat/kw is below the minimum {} sat/kw",
				max_fee_rate.map(|rate| rate.to_sat_per_kwu()),
				min_feerate.to_sat_per_kwu(),
			);
			Error::InvalidFeeRate
		})
	}

	fn splice_in_inner(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		source: SpliceInSource<'_>, min_fee_rate: Option<bitcoin::FeeRate>,
		max_fee_rate: Option<bitcoin::FeeRate>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		// Dropped before LDK takes the contribution, it lets another selection take its inputs.
		let selection = self.runtime.block_on(self.wallet.begin_selection())?;
		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let min_feerate = min_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			});
			let max_feerate = self.checked_splice_max_feerate(min_feerate, max_fee_rate)?;

			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(self.logger, "Failed to splice channel: {:?}", e);
					Error::ChannelSplicingFailed
				})?;

			if funding_template.prior_contribution().is_some() {
				log_error!(
					self.logger,
					"Failed to splice channel: a prior splice contribution is pending; use bump_channel_funding_fee to bump its fee"
				);
				return Err(Error::ChannelSplicingFailed);
			}

			let feerate =
				splice_bid_feerate(min_feerate, max_feerate, funding_template.min_rbf_feerate());

			let contribution = match source {
				SpliceInSource::Exact { amount_sats } => {
					// Only checked here, so that a pending splice of ours, whose inputs are locked,
					// fails above as such rather than for lack of funds.
					self.check_sufficient_onchain_funds(amount_sats, &counterparty_node_id, None)?;

					// Coin selection locks the inputs it picks, so read our funds before it.
					let confirmed_unlocked_sats = self.wallet.get_confirmed_unlocked_amount_sats();

					let contribution = self
						.runtime
						.block_on(funding_template.splice_in(
							Amount::from_sat(amount_sats),
							feerate,
							max_feerate,
							Arc::clone(&self.wallet),
						))
						.map_err(|e| {
							log_error!(self.logger, "Failed to splice channel: {}", e);
							Error::ChannelSplicingFailed
						})?;

					// The fee for our contribution is paid from the same on-chain funds as the
					// amount, and coin selection doesn't keep the anchor reserve aside.
					self.check_sufficient_onchain_funds_for_contribution(
						&selection,
						contribution,
						None,
						confirmed_unlocked_sats,
					)?
				},
				SpliceInSource::Inputs { outpoints, expected } => {
					let inputs = self.wallet.confirmed_funding_inputs_for(outpoints)?;
					self.splice_in_manual_inputs_contribution(
						funding_template,
						inputs,
						true,
						expected,
						feerate,
						max_feerate,
					)?
				},
				SpliceInSource::Max { excluded_outpoints } => self
					.splice_in_with_all_contribution(
						funding_template,
						Vec::new(),
						excluded_outpoints,
						feerate,
						max_feerate,
					)?,
			};

			self.contribute_splice(
				Some(&selection),
				&channel_details.channel_id,
				counterparty_node_id,
				contribution,
				Some(user_splice_id),
				"splice",
			)
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Builds a contribution splicing in all confirmed on-chain funds, consumed in full, with any
	/// anchor reserve retained as an output to one of our own addresses. `pending_inputs` are the
	/// inputs of a pending splice round to spend as well, which the wallet may already count as
	/// spent by that round's transaction. Wallet coins at `excluded_outpoints` are not added. The
	/// contribution replaces any prior one of the template.
	fn splice_in_with_all_contribution(
		&self, funding_template: FundingTemplate, pending_inputs: Vec<ConfirmedUtxo>,
		excluded_outpoints: &[bitcoin::OutPoint], feerate: bitcoin::FeeRate,
		max_feerate: bitcoin::FeeRate,
	) -> Result<FundingContribution, Error> {
		let mut inputs = pending_inputs;
		for input in self.wallet.list_confirmed_funding_inputs().map_err(|e| {
			log_error!(self.logger, "Failed to list confirmed UTXOs: {e:?}");
			Error::ChannelSplicingFailed
		})? {
			if !excluded_outpoints.contains(&input.outpoint())
				&& !inputs.iter().any(|pending| pending.outpoint() == input.outpoint())
			{
				inputs.push(input);
			}
		}
		self.splice_in_manual_inputs_contribution(
			funding_template,
			inputs,
			false,
			None,
			feerate,
			max_feerate,
		)
	}

	/// Builds a contribution consuming `inputs` in full, retaining any anchor reserve as an output
	/// to one of our own addresses. When `require_unlocked` is set, refuses with
	/// [`Error::InvalidOutpoint`] if any input became locked before locking them. When `expected`
	/// is set, verifies the built contribution matches before locking any inputs, refusing with
	/// [`Error::SpliceContributionMismatch`] on discrepancy.
	fn splice_in_manual_inputs_contribution(
		&self, funding_template: FundingTemplate, inputs: Vec<ConfirmedUtxo>,
		require_unlocked: bool, expected: Option<ExpectedSpliceInContribution>,
		feerate: bitcoin::FeeRate, max_feerate: bitcoin::FeeRate,
	) -> Result<FundingContribution, Error> {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		// A reserve below the dust limit cannot be kept as an output of its own, so keep the dust
		// limit instead.
		let reserve_output_sats = if cur_anchor_reserve_sats == 0 {
			0
		} else {
			cur_anchor_reserve_sats.max(DUST_LIMIT_SATS)
		};

		let input_total_sats: u64 = inputs.iter().map(|input| input.output().value.to_sat()).sum();
		if input_total_sats.saturating_sub(reserve_output_sats) < DUST_LIMIT_SATS {
			log_error!(
				self.logger,
				"Unable to splice-in due to insufficient funds. Confirmed: {}sats, anchor reserve: {}sats",
				input_total_sats,
				reserve_output_sats,
			);
			return Err(Error::InsufficientFunds);
		}

		// Manually selected inputs are consumed in full with no change output: the amount added to
		// the channel is what remains after fees, and a later fee bump lowers that amount instead of
		// needing further inputs. The anchor reserve is retained as an explicit output to one of our
		// own addresses, which stays fixed across fee bumps. The address is reserved so that other
		// change-address consumers skip it until the splice transaction reaches the wallet.
		let reserve_output = if reserve_output_sats > 0 {
			let script_pubkey =
				self.runtime.block_on(self.wallet.reserve_internal_address())?.script_pubkey();
			Some(bitcoin::TxOut { value: Amount::from_sat(reserve_output_sats), script_pubkey })
		} else {
			None
		};

		let builder = funding_template.without_prior_contribution(feerate, max_feerate);
		let built = self.build_splice_in_with_all_contribution(
			builder,
			inputs,
			reserve_output.clone(),
			feerate,
		);
		let built = built.and_then(|contribution| {
			if let Some(expected) = expected {
				let value_added_sats = contribution.value_added().to_sat();
				let estimated_fee_sats = contribution.estimated_fee().to_sat();
				let total_matches = value_added_sats.checked_add(estimated_fee_sats)
					== Some(expected.total_input_sats);
				let fee_within_max = estimated_fee_sats <= expected.max_fee_sats;
				let rate_matches = contribution.feerate() == feerate;
				if !total_matches
					|| !fee_within_max
					|| !rate_matches
					|| !contribution.outputs().is_empty()
				{
					log_error!(
						self.logger,
						"Built splice-in contribution mismatched expected bounds: added={}sats, \
						 fee={}sats, outputs={}, feerate={} sat/kw (expected total={}sats, \
						 max_fee={}sats, feerate={} sat/kw)",
						value_added_sats,
						estimated_fee_sats,
						contribution.outputs().len(),
						contribution.feerate().to_sat_per_kwu(),
						expected.total_input_sats,
						expected.max_fee_sats,
						feerate.to_sat_per_kwu(),
					);
					return Err(Error::SpliceContributionMismatch);
				}
			}
			// These inputs were not chosen by the wallet's coin selection, which would have locked
			// them. LDK reports them once it lets the contribution go.
			let outpoints = contribution.inputs().iter().map(|input| input.outpoint()).collect();
			if require_unlocked {
				self.runtime.block_on(self.wallet.lock_unreserved_outpoints(outpoints))?;
			} else {
				self.runtime.block_on(self.wallet.lock_outpoints(outpoints))?;
			}
			Ok(contribution)
		});
		match built {
			Ok(contribution) => Ok(contribution),
			Err(e) => {
				// LDK never took the contribution, so no `DiscardFunding` event will free the
				// reserved address; release it here instead.
				if let Some(reserve_output) = reserve_output {
					if let Err(e) =
						self.runtime.block_on(self.wallet.release_outputs(vec![reserve_output]))
					{
						log_error!(
							self.logger,
							"Failed to release the anchor reserve address: {e:?}"
						);
					}
				}
				Err(e)
			},
		}
	}

	/// Builds the contribution for splicing in all on-chain funds: `inputs` are consumed in full
	/// and `reserve_output`, if any, keeps the anchor reserve on-chain. Fails with
	/// [`Error::InsufficientFunds`] when the inputs cannot cover the reserve and the fee, or when
	/// fees would leave less than dust to add to the channel. `feerate` is the builder's, for
	/// logging.
	fn build_splice_in_with_all_contribution(
		&self, builder: FundingBuilder, inputs: Vec<ConfirmedUtxo>,
		reserve_output: Option<bitcoin::TxOut>, feerate: bitcoin::FeeRate,
	) -> Result<FundingContribution, Error> {
		let cur_anchor_reserve_sats =
			reserve_output.as_ref().map_or(0, |output| output.value.to_sat());

		let contribution = builder
			.add_inputs(inputs)
			.and_then(|builder| builder.add_outputs(reserve_output.into_iter().collect()).build())
			.map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {}", e);
				match e {
					FundingContributionError::ManuallySelectedInputsInsufficient => {
						Error::InsufficientFunds
					},
					_ => Error::ChannelSplicingFailed,
				}
			})?;

		let value_added_sats = contribution.value_added().to_sat();
		if value_added_sats < DUST_LIMIT_SATS {
			log_error!(
				self.logger,
				"Unable to splice-in: available funds would be consumed entirely by fees. Remaining: {}sats, fee: {}sats",
				value_added_sats,
				contribution.estimated_fee().to_sat(),
			);
			return Err(Error::InsufficientFunds);
		}

		log_info!(
			self.logger,
			"Splicing in with all balance: {}sats (fee rate: {} sat/kw, anchor reserve: {}sats)",
			value_added_sats,
			feerate.to_sat_per_kwu(),
			cur_anchor_reserve_sats,
		);

		Ok(contribution)
	}

	/// Returns our feerate estimate for channel funding transactions, which splices and their fee
	/// bumps use when no `min_fee_rate` is given.
	pub fn funding_fee_rate(&self) -> FfiFeeRate {
		maybe_wrap(self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding))
	}

	/// Returns our feerate estimates for on-chain payments at three priorities.
	pub fn onchain_fee_estimates(&self) -> OnchainFeeEstimates {
		let estimate = |target| self.fee_estimator.estimate_fee_rate(target);
		monotonic_estimates(
			estimate(ConfirmationTarget::OnchainPaymentLow),
			estimate(ConfirmationTarget::OnchainPayment),
			estimate(ConfirmationTarget::OnchainPaymentHigh),
		)
	}

	/// Add funds to an existing channel from a transaction output you control.
	///
	/// This provides for increasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// We may pay more, up to `max_fee_rate` or, if unset, 1.5 times the minimum: when the channel
	/// already has a pending splice that requires a higher feerate to be replaced, or when the
	/// counterparty initiates a splice concurrently and our contribution is added to theirs. A
	/// `max_fee_rate` below the minimum fails with [`NodeError::InvalidFeeRate`].
	///
	/// The fee for our contribution is paid from the same on-chain funds as `splice_amount_sats`.
	/// Together with the most we may pay in fees, as described above, the amount must fit within our
	/// confirmed on-chain funds beyond the anchor reserve. If the amount alone doesn't, this fails
	/// with [`NodeError::InsufficientFunds`], and if the fees don't, with
	/// [`NodeError::ChannelSplicingFailed`].
	///
	/// Returns our contribution as built: what it does with our funds, its estimated fee and its
	/// feerate. It carries `user_splice_id`, as do the splice's [`Event::SpliceNegotiated`] or
	/// [`Event::SpliceNegotiationFailed`] and its candidate in [`ChannelDetails::splice_details`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
		max_fee_rate: Option<FfiFeeRate>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			SpliceInSource::Exact { amount_sats: splice_amount_sats },
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
			user_splice_id,
		)
	}

	/// Add all available on-chain funds into an existing channel.
	///
	/// This is similar to [`Node::splice_in`] but uses all available confirmed on-chain funds
	/// instead of requiring a specific amount.
	///
	/// This provides for increasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// We may pay more, up to `max_fee_rate` or, if unset, 1.5 times the minimum: when the channel
	/// already has a pending splice that requires a higher feerate to be replaced, or when the
	/// counterparty initiates a splice concurrently and our contribution is added to theirs. A
	/// `max_fee_rate` below the minimum fails with [`NodeError::InvalidFeeRate`].
	///
	/// The amount spliced in is what the confirmed on-chain funds leave after the anchor reserve
	/// and the transaction fee at the feerate used: `min_fee_rate`, or the estimate if unset, or a
	/// pending splice's RBF minimum if that is higher and within the maximum. A later
	/// [`Node::bump_channel_funding_fee`] pays its higher fee from the same funds and so reduces
	/// the amount spliced in.
	///
	/// Confirmed funds at `excluded_outpoints` are left out of the splice and stay in the on-chain
	/// wallet. A later [`Node::bump_channel_funding_fee`] that rebuilds the splice from all
	/// confirmed funds does not leave them out.
	///
	/// Returns our contribution as built: what it does with our funds, its estimated fee and its
	/// feerate. It carries `user_splice_id`, as do the splice's [`Event::SpliceNegotiated`] or
	/// [`Event::SpliceNegotiationFailed`] and its candidate in [`ChannelDetails::splice_details`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in_with_all(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		min_fee_rate: Option<FfiFeeRate>, max_fee_rate: Option<FfiFeeRate>,
		excluded_outpoints: Vec<bitcoin::OutPoint>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			SpliceInSource::Max { excluded_outpoints: &excluded_outpoints },
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
			user_splice_id,
		)
	}

	/// Add the exact confirmed on-chain outputs `outpoints` into an existing channel, consumed in
	/// full with no change output (aside from any required anchor reserve).
	///
	/// Refuses with [`NodeError::InvalidOutpoint`] if `outpoints` is empty, contains duplicates,
	/// or names any outpoint that is not an unspent, confirmed, mature, unlocked wallet output.
	/// Other confirmed wallet coins are left untouched.
	///
	/// When `expected_contribution` is `Some`, verifies the built contribution matches its
	/// `total_input_sats`, `max_fee_sats`, resolved `feerate`, and empty outputs before locking
	/// inputs or calling LDK, refusing with [`NodeError::SpliceContributionMismatch`] on mismatch
	/// without locking any coins.
	///
	/// `min_fee_rate`, `max_fee_rate`, and `user_splice_id` behave as in [`Node::splice_in_with_all`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-in will be marked as an outbound payment, but
	/// this classification may change in the future.
	pub fn splice_in_with_inputs(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		outpoints: Vec<bitcoin::OutPoint>, min_fee_rate: Option<FfiFeeRate>,
		max_fee_rate: Option<FfiFeeRate>,
		expected_contribution: Option<ExpectedSpliceInContribution>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.splice_in_inner(
			user_channel_id,
			counterparty_node_id,
			SpliceInSource::Inputs { outpoints: &outpoints, expected: expected_contribution },
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
			user_splice_id,
		)
	}

	/// Returns whether a splice request tagged with `user_splice_id` is still live in LDK or has an
	/// undelivered [`Event::ChannelReady`] or [`Event::SpliceNegotiationFailed`] queued inside
	/// `ChannelManager`, on any channel. That includes a closed one until LDK archives its monitor,
	/// at least 4,032 blocks after it first sees all of the channel's funds settled on chain.
	///
	/// One id can have several contributions, such as a splice-out and a fee bump of it that waits
	/// for the counterparty. The bump can outlive the splice-out: LDK carries it over to the new
	/// funding if another splice locks, and it still pays then.
	///
	/// May be called before [`Node::start`] during startup reconciliation.
	pub fn splice_request_pending(&self, user_splice_id: UserSpliceId) -> bool {
		// Monitors outlive the channels LDK lists. Collected first, as the guard of a monitor must not
		// be held while LDK's channels are locked.
		let channels: Vec<_> = self
			.chain_monitor
			.list_monitors()
			.into_iter()
			.filter_map(|channel_id| {
				let monitor = self.chain_monitor.get_monitor(channel_id).ok()?;
				Some((channel_id, monitor.get_counterparty_node_id()))
			})
			.collect();
		channels.into_iter().any(|(channel_id, counterparty_node_id)| {
			self.channel_manager.splice_request_pending(
				&channel_id,
				&counterparty_node_id,
				user_splice_id.0,
			)
		})
	}

	/// Remove funds from an existing channel, sending them to an on-chain address.
	///
	/// `splice_amount_sats` is the value to be sent to the destination address.
	/// This value plus transaction fees must fit within [`ChannelDetails::next_splice_out_maximum_sat`].
	/// Use [`Node::splice_out_max`] to send on-chain the maximum available balance from the
	/// channel.
	///
	/// This provides for decreasing a channel's outbound liquidity without re-balancing or closing
	/// it. Once negotiation with the counterparty is complete, the channel remains operational
	/// while waiting for a new funding transaction to confirm.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for our contribution to the
	/// splice transaction instead of a feerate estimate retrieved from the configured chain source.
	/// We may pay more, up to `max_fee_rate` or, if unset, 1.5 times the minimum: when the channel
	/// already has a pending splice that requires a higher feerate to be replaced, or when the
	/// counterparty initiates a splice concurrently and our contribution is added to theirs. A
	/// `max_fee_rate` below the minimum fails with [`NodeError::InvalidFeeRate`].
	///
	/// Returns our contribution as built: what it does with our funds, its estimated fee and its
	/// feerate. It carries `user_splice_id`, as do the splice's [`Event::SpliceNegotiated`] or
	/// [`Event::SpliceNegotiationFailed`] and its candidate in [`ChannelDetails::splice_details`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-out will be marked as an inbound payment if
	/// paid to an address associated with the on-chain wallet, but this classification may change
	/// in the future.
	pub fn splice_out(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		splice_amount_sats: u64, min_fee_rate: Option<FfiFeeRate>,
		max_fee_rate: Option<FfiFeeRate>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		self.splice_out_inner(
			user_channel_id,
			counterparty_node_id,
			address,
			FundingAmount::Exact { amount_sats: splice_amount_sats },
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
			user_splice_id,
		)
	}

	/// Remove the maximum available funds from a channel, sending them to an on-chain address.
	///
	/// This is similar to [`Node::splice_out`], but calculates the destination output value by
	/// subtracting splice transaction fees from [`ChannelDetails::next_splice_out_maximum_sat`].
	/// The channel stays open and retains its required reserve and commitment fee budget.
	/// Returns [`NodeError::InsufficientFunds`] if the available amount cannot cover fees and a
	/// non-dust output.
	///
	/// `min_fee_rate` and `max_fee_rate` have the same meaning as in [`Node::splice_out`]. The
	/// output is calculated using `min_fee_rate`, or the chain source estimate if unset, raised to
	/// the minimum RBF feerate when required and within the maximum.
	///
	/// The maximum is read when this call constructs the contribution. Changes to channel state
	/// or fees can cause negotiation to fail. A concurrent peer-initiated splice can change our
	/// fee share, leaving some of the available balance unwithdrawn. Using the full budget also
	/// leaves no channel balance available for a higher transaction fee.
	///
	/// [`Node::bump_channel_funding_fee`] preserves the destination output value, including for
	/// maximum withdrawals. If the channel cannot cover the higher fee, it may fund the entire
	/// output and fees from the on-chain wallet instead, leaving the channel balance unwithdrawn,
	/// or fail with [`NodeError::ChannelSplicingFailed`] if that would spend part of the anchor
	/// reserve. It does not reduce the destination output to pay the additional fee.
	///
	/// Success means the contribution was submitted, not that the splice has completed. Monitor
	/// [`Event::SpliceNegotiated`] or [`Event::SpliceNegotiationFailed`] for the negotiation result,
	/// and [`Event::ChannelReady`] for the channel's transition to the new funding output.
	///
	/// Returns our contribution as built: what it does with our funds, its estimated fee and its
	/// feerate. It carries `user_splice_id`, as do the splice's [`Event::SpliceNegotiated`] or
	/// [`Event::SpliceNegotiationFailed`] and its candidate in [`ChannelDetails::splice_details`].
	///
	/// # Experimental API
	///
	/// This API is experimental. Currently, a splice-out will be marked as an inbound payment if
	/// paid to an address associated with the on-chain wallet, but this classification may change
	/// in the future.
	pub fn splice_out_max(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		min_fee_rate: Option<FfiFeeRate>, max_fee_rate: Option<FfiFeeRate>,
		user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.splice_out_inner(
			user_channel_id,
			counterparty_node_id,
			address,
			FundingAmount::Max,
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
			user_splice_id,
		)
	}

	fn splice_out_inner(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		splice_amount: FundingAmount, min_fee_rate: Option<bitcoin::FeeRate>,
		max_fee_rate: Option<bitcoin::FeeRate>, user_splice_id: UserSpliceId,
	) -> Result<SpliceContribution, Error> {
		let channel_details = self.splice_channel_details(user_channel_id, counterparty_node_id)?;
		let SpliceOut { funding_template, output, feerate, max_feerate } = self.build_splice_out(
			&channel_details,
			address,
			splice_amount,
			min_fee_rate,
			max_fee_rate,
		)?;
		let contribution =
			funding_template.splice_out(vec![output], feerate, max_feerate).map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {}", e);
				Error::ChannelSplicingFailed
			})?;

		// No wallet inputs: taking the owners mutex would only wait on an unrelated selection.
		self.contribute_splice(
			None,
			&channel_details.channel_id,
			counterparty_node_id,
			contribution,
			Some(user_splice_id),
			"splice",
		)
	}

	/// Reserves the inputs of `contribution` for the channel under `selection`, and hands it to
	/// LDK, under `user_splice_id` if one is given and otherwise under the id it carries, and
	/// returns it as handed over. `operation` names it in the log.
	fn contribute_splice(
		&self, selection: Option<&wallet::SelectionGuard<'_>>,
		channel_id: &lightning::ln::types::ChannelId, counterparty_node_id: PublicKey,
		contribution: FundingContribution, user_splice_id: Option<UserSpliceId>, operation: &str,
	) -> Result<SpliceContribution, Error> {
		self.contribute_splice_typed(
			selection,
			channel_id,
			counterparty_node_id,
			contribution,
			user_splice_id,
			operation,
		)
		.map_err(|err| match err {
			SpliceHandoverError::Node(e) => e,
			SpliceHandoverError::Ldk(_) => Error::ChannelSplicingFailed,
		})
	}

	fn contribute_splice_typed(
		&self, selection: Option<&wallet::SelectionGuard<'_>>,
		channel_id: &lightning::ln::types::ChannelId, counterparty_node_id: PublicKey,
		contribution: FundingContribution, user_splice_id: Option<UserSpliceId>, operation: &str,
	) -> Result<SpliceContribution, SpliceHandoverError> {
		let contribution = match user_splice_id {
			Some(id) => contribution.with_user_splice_id(id.0),
			None => contribution,
		};
		let reported = SpliceContribution::from(&contribution);
		let inputs: Vec<bitcoin::OutPoint> =
			contribution.inputs().iter().map(|input| input.outpoint()).collect();
		if let Some(selection) = selection {
			let reserved = self.runtime.block_on(self.wallet.reserve_inputs(
				selection.owners(),
				*channel_id,
				inputs,
			));
			if let Err(e) = reserved {
				log_error!(self.logger, "Failed to {} channel: {}", operation, e);
				let outputs = contribution.reserved_outputs().cloned().collect();
				if let Err(e) =
					self.runtime.block_on(self.wallet.release_selection(selection, outputs))
				{
					log_error!(self.logger, "Failed to release an unreserved contribution: {}", e);
				}
				return Err(SpliceHandoverError::Node(e.into()));
			}
		} else if !inputs.is_empty() {
			log_error!(
				self.logger,
				"Failed to {} channel: inputs selected outside a selection",
				operation
			);
			return Err(SpliceHandoverError::Node(Error::ChannelSplicingFailed));
		}
		let handed_over = {
			log_debug!(
				self.logger,
				"Handing LDK a contribution to {} channel {}",
				operation,
				channel_id
			);
			let _hand_over = self
				.runtime
				.block_on(self.wallet.begin_hand_over())
				.map_err(|e| SpliceHandoverError::Node(e.into()))?;
			self.channel_manager.funding_contributed(
				channel_id,
				&counterparty_node_id,
				contribution,
				None,
			)
		};
		if let Err(e) = handed_over {
			log_error!(self.logger, "Failed to {} channel: {:?}", operation, e);
			if let Some(selection) = selection {
				let reconciled = self
					.runtime
					.block_on(self.wallet.reconcile_reservation(selection.owners(), *channel_id));
				if let Err(e) = reconciled {
					log_error!(
						self.logger,
						"Failed to reconcile the inputs of channel {}: {}",
						channel_id,
						e
					);
					if e == wallet::OwnerError::FailStopped {
						return Err(SpliceHandoverError::Node(Error::FailStopped));
					}
				}
			}
			return Err(SpliceHandoverError::Ldk(e));
		}
		Ok(reported)
	}

	fn channel_has_active_splice_candidate(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> bool {
		self.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.into_iter()
			.find(|c| c.user_channel_id == user_channel_id.0)
			.and_then(|c| c.splice_details)
			.is_some_and(|details| {
				details
					.candidates
					.iter()
					.any(|candidate| is_active_splice_candidate_status(&candidate.status))
			})
	}

	fn splice_channel_details(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<LdkChannelDetails, Error> {
		self.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.into_iter()
			.find(|c| c.user_channel_id == user_channel_id.0)
			.ok_or_else(|| {
				log_error!(
					self.logger,
					"Channel not found for user_channel_id {} and counterparty {}",
					user_channel_id,
					counterparty_node_id
				);
				Error::ChannelSplicingFailed
			})
	}

	/// Must stay free of side effects: [`Node::estimate_splice_out`] calls it as a query.
	fn build_splice_out(
		&self, channel_details: &LdkChannelDetails, address: &Address,
		splice_amount: FundingAmount, min_fee_rate: Option<bitcoin::FeeRate>,
		max_fee_rate: Option<bitcoin::FeeRate>,
	) -> Result<SpliceOut, Error> {
		if let FundingAmount::Exact { amount_sats } = &splice_amount {
			if *amount_sats > channel_details.next_splice_out_maximum_sat {
				return Err(Error::ChannelSplicingFailed);
			}
		}

		self.wallet.parse_and_validate_address(address)?;

		let min_feerate = min_fee_rate.unwrap_or_else(|| {
			self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
		});
		let max_feerate = self.checked_splice_max_feerate(min_feerate, max_fee_rate)?;

		let counterparty_node_id = channel_details.counterparty.node_id;
		let funding_template = self
			.channel_manager
			.splice_channel(&channel_details.channel_id, &counterparty_node_id)
			.map_err(|e| {
				log_error!(self.logger, "Failed to splice channel: {:?}", e);
				Error::ChannelSplicingFailed
			})?;

		if funding_template.prior_contribution().is_some() {
			log_error!(
				self.logger,
				"Failed to splice channel: a prior splice contribution is pending; use bump_channel_funding_fee to bump its fee"
			);
			return Err(Error::ChannelSplicingFailed);
		}

		let feerate =
			splice_bid_feerate(min_feerate, max_feerate, funding_template.min_rbf_feerate());

		let script_pubkey = address.script_pubkey();
		let output = match splice_amount {
			FundingAmount::Exact { amount_sats } => {
				bitcoin::TxOut { value: Amount::from_sat(amount_sats), script_pubkey }
			},
			FundingAmount::Max => max_splice_out_output(
				&funding_template,
				script_pubkey,
				Amount::from_sat(channel_details.next_splice_out_maximum_sat),
				feerate,
			)
			.map_err(|e| {
				log_error!(self.logger, "Failed to calculate maximum splice output: {}", e);
				match e {
					FundingContributionError::InvalidSpliceValue => Error::InsufficientFunds,
					_ => Error::ChannelSplicingFailed,
				}
			})?,
		};
		Ok(SpliceOut { funding_template, output, feerate, max_feerate })
	}

	/// Returns the value [`Node::splice_out_max`] would send to `address` from the channel with the
	/// same arguments, which [`Node::splice_out`] accepts as its amount.
	///
	/// `min_fee_rate` and `max_fee_rate` have the same meaning as in [`Node::splice_out`]. Like
	/// [`Node::splice_out_max`], this fails with [`NodeError::ChannelSplicingFailed`] if the channel
	/// is not found or cannot be spliced now, or while a splice contribution of ours can still be
	/// replaced; with [`NodeError::InsufficientFunds`] if the channel cannot cover the fee and a
	/// non-dust output; with [`NodeError::InvalidAddress`] if `address` is for another network; and
	/// with [`NodeError::InvalidFeeRate`] if `max_fee_rate` is below the minimum.
	///
	/// The amount is read from the channel's current state and feerates; a later change to either
	/// can make a splice-out of it fail.
	pub fn max_splice_out_amount(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		min_fee_rate: Option<FfiFeeRate>, max_fee_rate: Option<FfiFeeRate>,
	) -> Result<u64, Error> {
		self.estimate_splice_out(
			user_channel_id,
			counterparty_node_id,
			address,
			min_fee_rate,
			max_fee_rate,
		)
		.map(|estimate| estimate.amount_sats)
	}

	/// Returns the amount [`Node::max_splice_out_amount`] would return and the estimated fee of
	/// that splice-out, both read from one view of the channel.
	///
	/// The arguments and errors are those of [`Node::max_splice_out_amount`].
	pub fn estimate_splice_out(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, address: &Address,
		min_fee_rate: Option<FfiFeeRate>, max_fee_rate: Option<FfiFeeRate>,
	) -> Result<OnchainSendEstimate, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let channel_details = self.splice_channel_details(user_channel_id, counterparty_node_id)?;
		let SpliceOut { output, .. } = self.build_splice_out(
			&channel_details,
			address,
			FundingAmount::Max,
			maybe_map_fee_rate_opt(min_fee_rate),
			maybe_map_fee_rate_opt(max_fee_rate),
		)?;
		let amount_sats = output.value.to_sat();
		// `max_splice_out_output` returns the channel's maximum less the fee.
		let fee_sats = channel_details.next_splice_out_maximum_sat - amount_sats;
		Ok(OnchainSendEstimate { amount_sats, fee_sats })
	}

	/// Fee-bumps the pending splice on a channel by replacing its in-flight funding transaction
	/// (RBF). The splice's amount and destination are preserved; only the fee rate is raised.
	/// Errors if the channel has no pending splice to bump.
	///
	/// For a splice-out, additional fees are taken from the channel balance when possible. If
	/// that balance is insufficient, wallet inputs may fund the entire withdrawal output and
	/// fees, leaving the channel balance unwithdrawn. This also applies to withdrawals created
	/// with [`Node::splice_out_max`]; the output is not reduced to cover the higher fee.
	///
	/// The replacement may take more from our on-chain funds than the pending splice, such as for
	/// the higher fee of a splice-in or a withdrawal funded by wallet inputs. If so, our confirmed
	/// on-chain funds must still cover the anchor reserve once it confirms, even at the most we may
	/// pay in fees as described below. Otherwise, this fails with
	/// [`NodeError::ChannelSplicingFailed`].
	///
	/// A splice of all on-chain funds (see [`Node::splice_in_with_all`]) has no amount to preserve:
	/// the bump is paid by adding less to the channel, or, if that would leave less than dust to
	/// add, the splice is rebuilt from all confirmed funds, including any confirmed since.
	///
	/// If `min_fee_rate` is set, it will be used as the minimum feerate for the replacement instead
	/// of a feerate estimate retrieved from the configured chain source. As with the estimate, we
	/// pay the feerate required to replace the pending splice if it is higher, but no more than
	/// `max_fee_rate` or, if unset, 1.5 times the minimum: if replacing it requires more, the bump
	/// fails. A `max_fee_rate` below the minimum fails with [`NodeError::InvalidFeeRate`].
	///
	/// Returns the replacement's contribution as built. It carries `user_splice_id` in place of the
	/// bumped splice's id, or the bumped splice's id if `user_splice_id` is `None`, as do the
	/// replacement's [`Event::SpliceNegotiated`] or [`Event::SpliceNegotiationFailed`] and its
	/// candidate in [`ChannelDetails::splice_details`]. Pass `None` to bump a splice the LSPS2
	/// service started: the service follows its splices by their ids, and one it no longer
	/// recognises is left pending.
	pub fn bump_channel_funding_fee(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		min_fee_rate: Option<FfiFeeRate>, max_fee_rate: Option<FfiFeeRate>,
		user_splice_id: Option<UserSpliceId>,
	) -> Result<SpliceContribution, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let min_fee_rate = maybe_map_fee_rate_opt(min_fee_rate);
		let max_fee_rate = maybe_map_fee_rate_opt(max_fee_rate);

		// Dropped before LDK takes the contribution, it lets another selection take its inputs.
		let selection = self.runtime.block_on(self.wallet.begin_selection())?;
		let open_channels =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			let min_feerate = min_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			});
			let max_feerate = self.checked_splice_max_feerate(min_feerate, max_fee_rate)?;

			let funding_template = self
				.channel_manager
				.splice_channel(&channel_details.channel_id, &counterparty_node_id)
				.map_err(|e| {
					log_error!(self.logger, "Failed to RBF channel: {:?}", e);
					Error::ChannelSplicingFailed
				})?;

			let Some(min_rbf_feerate) = funding_template.min_rbf_feerate() else {
				log_error!(self.logger, "Failed to RBF channel: no pending splice it may replace");
				return Err(Error::ChannelSplicingFailed);
			};
			// A rebuilt contribution starts without the prior one, and so without its id.
			let user_splice_id = user_splice_id.or_else(|| {
				funding_template
					.prior_contribution()
					.and_then(|contribution| contribution.user_splice_id())
					.map(UserSpliceId)
			});

			let Some(target_feerate) =
				rbf_splice_feerate(min_feerate, max_feerate, min_rbf_feerate)
			else {
				log_error!(
					self.logger,
					"Failed to RBF channel: the RBF minimum feerate exceeds our maximum"
				);
				return Err(Error::ChannelSplicingFailed);
			};

			// Coin selection for the replacement, if LDK needs one, locks the inputs it picks, so
			// read our funds before it.
			let confirmed_unlocked_sats = self.wallet.get_confirmed_unlocked_amount_sats();

			let rbf_template = funding_template.clone();
			let prior_value_added_sats = funding_template
				.prior_contribution()
				.map_or(0, |contribution| contribution.value_added().to_sat());
			let adjusted = match self.runtime.block_on(rbf_template.rbf_prior_contribution(
				Some(target_feerate),
				max_feerate,
				Arc::clone(&self.wallet),
			)) {
				// LDK pays the bump of a contribution of manually selected inputs by adding less
				// to the channel, with no floor on the amount. Rebuild one that would add less
				// than dust below, where the amount is checked.
				Ok(contribution)
					if contribution.value_added().to_sat() < prior_value_added_sats
						&& contribution.value_added().to_sat() < DUST_LIMIT_SATS =>
				{
					None
				},
				Ok(contribution) => Some(contribution),
				// LDK adjusts a contribution of manually selected inputs only as far as its inputs
				// can pay and never supplements it by coin selection.
				Err(FundingContributionError::ManuallySelectedInputsInsufficient) => None,
				Err(e) => {
					log_error!(self.logger, "Failed to RBF channel: {}", e);
					return Err(Error::ChannelSplicingFailed);
				},
			};
			let contribution = match adjusted {
				// The replacement may take more from our wallet than the pending splice does: a
				// splice-in pays the higher fee from its change or newly selected coins, and a
				// splice-out whose channel balance can't cover it is funded from our wallet
				// entirely. Neither keeps the anchor reserve aside.
				Some(contribution) => self.check_sufficient_onchain_funds_for_contribution(
					&selection,
					contribution,
					funding_template.prior_contribution(),
					confirmed_unlocked_sats,
				)?,
				// The pending splice spends manually selected inputs, as a splice-in of all funds
				// does, so replace it with one built the same way from all confirmed funds: its
				// inputs and any coins confirmed since.
				None => {
					let pending_inputs = funding_template
						.prior_contribution()
						.map_or(Vec::new(), |contribution| contribution.inputs().to_vec());
					self.splice_in_with_all_contribution(
						funding_template,
						pending_inputs,
						&[],
						target_feerate,
						max_feerate,
					)?
				},
			};

			self.contribute_splice(
				Some(&selection),
				&channel_details.channel_id,
				counterparty_node_id,
				contribution,
				user_splice_id,
				"RBF",
			)
		} else {
			log_error!(
				self.logger,
				"Channel not found for user_channel_id {} and counterparty {}",
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelSplicingFailed)
		}
	}

	/// Fee-bumps a pending pure splice-out using only channel balance, never selecting or locking
	/// on-chain wallet coins.
	///
	/// The replacement is handed off to LDK under `user_splice_id`, which is carried by the
	/// returned contribution and any resulting [`Event::SpliceNegotiated`] or
	/// [`Event::SpliceNegotiationFailed`]. If `expected_prior_ids` is non-empty, only a pending
	/// negotiated pure splice-out carrying one of those IDs is eligible.
	///
	/// Returns [`NodeError::InsufficientFunds`] when the channel balance cannot cover the higher
	/// fee, and [`NodeError::ChannelSplicingFailed`] if the channel cannot accept the bump for a
	/// retryable or closing reason.
	pub fn bump_splice_out_fee(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		expected_prior_ids: Vec<UserSpliceId>, fee_rate: FfiFeeRate, user_splice_id: UserSpliceId,
	) -> Result<SpliceBumpOutcome, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let feerate = maybe_map_fee_rate(fee_rate);
		if u32::try_from(feerate.to_sat_per_kwu()).is_err() {
			return Err(Error::InsufficientFunds);
		}

		let Some(channel_details) = self
			.channel_manager
			.list_channels_with_counterparty(&counterparty_node_id)
			.into_iter()
			.find(|c| c.user_channel_id == user_channel_id.0)
		else {
			return Ok(SpliceBumpOutcome::NotBumpable);
		};

		let Some(splice_details) = &channel_details.splice_details else {
			return Ok(SpliceBumpOutcome::NotBumpable);
		};
		if splice_details
			.candidates
			.iter()
			.any(|candidate| is_active_splice_candidate_status(&candidate.status))
		{
			return Ok(SpliceBumpOutcome::NegotiationInProgress);
		}
		if splice_details.confirmed_candidate.is_some() {
			return Ok(SpliceBumpOutcome::NotBumpable);
		}
		if !expected_prior_ids.is_empty()
			&& !splice_details.candidates.iter().any(|candidate| {
				matches!(candidate.status, SpliceCandidateStatus::Negotiated { .. })
					&& candidate
						.contribution
						.as_ref()
						.and_then(|c| c.user_splice_id())
						.map(UserSpliceId)
						.is_some_and(|id| expected_prior_ids.contains(&id))
			}) {
			return Ok(SpliceBumpOutcome::NotBumpable);
		}

		let funding_template = match self
			.channel_manager
			.splice_channel(&channel_details.channel_id, &counterparty_node_id)
		{
			Ok(template) => template,
			Err(e) => {
				match &e {
					APIError::APIMisuseError { err } => {
						log_debug!(self.logger, "Failed to RBF splice-out channel: {}", err);
					},
					_ => {
						log_error!(self.logger, "Failed to RBF splice-out channel: {:?}", e);
					},
				}
				return map_splice_channel_api_error(e, || {
					self.channel_has_active_splice_candidate(user_channel_id, counterparty_node_id)
				});
			},
		};

		let Some(min_rbf_feerate) = funding_template.min_rbf_feerate() else {
			return Ok(SpliceBumpOutcome::NotBumpable);
		};
		let Some(prior) = funding_template.prior_contribution() else {
			return Ok(SpliceBumpOutcome::NotBumpable);
		};
		if !prior.inputs().is_empty() || prior.outputs().is_empty() {
			return Ok(SpliceBumpOutcome::NotBumpable);
		}
		if !expected_prior_ids.is_empty()
			&& !prior
				.user_splice_id()
				.map(UserSpliceId)
				.is_some_and(|id| expected_prior_ids.contains(&id))
		{
			return Ok(SpliceBumpOutcome::NotBumpable);
		}
		let min_bump_feerate = min_splice_bump_feerate(min_rbf_feerate);
		if feerate < min_bump_feerate {
			return Ok(SpliceBumpOutcome::FeeRateTooLow {
				min_fee_rate_sat_per_kwu: min_bump_feerate.to_sat_per_kwu(),
			});
		}

		let contribution = match funding_template.with_prior_contribution(feerate, feerate).build()
		{
			Ok(contribution) => contribution,
			Err(FundingContributionError::FeeRateBelowRbfMinimum { min_rbf_feerate, .. }) => {
				let min_bump_feerate = min_splice_bump_feerate(min_rbf_feerate);
				return Ok(SpliceBumpOutcome::FeeRateTooLow {
					min_fee_rate_sat_per_kwu: min_bump_feerate.to_sat_per_kwu(),
				});
			},
			Err(
				FundingContributionError::MissingCoinSelectionSource
				| FundingContributionError::InvalidSpliceValue,
			) => {
				return Err(Error::InsufficientFunds);
			},
			Err(e) => {
				log_error!(self.logger, "Failed to build channel-only splice-out RBF: {}", e);
				return Err(Error::ChannelSplicingFailed);
			},
		};

		match self.contribute_splice_typed(
			None,
			&channel_details.channel_id,
			counterparty_node_id,
			contribution,
			Some(user_splice_id),
			"RBF splice-out",
		) {
			Ok(reported) => Ok(SpliceBumpOutcome::Bumped(reported)),
			Err(SpliceHandoverError::Node(e)) => Err(e),
			Err(SpliceHandoverError::Ldk(err)) => map_splice_bump_contribution_error(
				err,
				min_bump_feerate,
				|| {
					self.fee_estimator.estimate_fee_rate(ConfirmationTarget::Lightning(
						LdkConfirmationTarget::NonAnchorChannelFee,
					))
				},
				|| self.channel_has_active_splice_candidate(user_channel_id, counterparty_node_id),
			),
		}
	}

	/// Returns where a transaction of one of this node's splice-outs stands on chain, or `None` if
	/// `txid` is not one. Each version of a splice-out, fee bumps included, is followed from when
	/// this node signs it, so a version that never reached the chain reads as
	/// [`SpliceTxStatus::Unconfirmed`] until another transaction spending the same funding
	/// confirms. With [`Config::emit_splice_tx_status_changed_events`] enabled,
	/// [`Event::SpliceTxStatusChanged`] reports each change.
	///
	/// [`Config::emit_splice_tx_status_changed_events`]: crate::config::Config::emit_splice_tx_status_changed_events
	pub fn splice_tx_status(&self, txid: &Txid) -> Option<SpliceTxStatus> {
		self.splice_watch.status(txid, self.channel_manager.current_best_block().height)
	}

	/// Returns every round that belongs to any of `user_splice_ids`, and whether each can still
	/// confirm. A round is a transaction this node was asked to sign for the splice-out: its first
	/// version, a fee bump, or a version the counterparty started.
	///
	/// Pass the ids of all attempts at one payment together, so that their rounds are read as one
	/// state: if a round is [`SpliceTxStatus::Conflicted`] by another round under one of these ids,
	/// the answer has both.
	///
	/// A round belongs to the last splice-out this node was asked to sign it for. If LDK drops one
	/// and a later one builds the same transaction, only the later one's id returns it, as it can pay
	/// for that one alone.
	///
	/// A round is recorded under its id before LDK gets this node's signatures, so none can have
	/// left the node for a splice-out without rounds. LDK may still be negotiating it, which
	/// [`Node::splice_request_pending`] tells. Rounds recorded by a version of LDK Node that did not
	/// store ids are not returned, and neither is a fee bump of a splice-out to this node's own
	/// address, if the on-chain wallet funds it, it leaves a surplus in the channel, and another
	/// splice locked before it was negotiated.
	///
	/// [`SpliceOutRoundState::Dead`], or no round, may rest on a close, or on an abort of the splice
	/// on an open channel, that LDK has yet to persist. After a crash the round can then be back.
	/// Another splice-out is safe, as its signatures leave the node only once LDK has persisted that
	/// too. Paying the recipient in any other way is safe only once LDK has persisted it, which
	/// [`Event::SpliceNegotiationFailed`] tells, or once a transaction spending the funding of the
	/// round is `ANTI_REORG_DELAY` deep.
	///
	/// With [`Config::emit_splice_tx_status_changed_events`] enabled,
	/// [`Event::SpliceTxStatusChanged`] is raised when a round confirms and when another
	/// transaction makes it [`SpliceOutRoundState::Dead`].
	///
	/// May be called before [`Node::start`] during startup reconciliation.
	///
	/// [`Config::emit_splice_tx_status_changed_events`]: crate::config::Config::emit_splice_tx_status_changed_events
	pub fn splice_out_rounds(&self, user_splice_ids: Vec<UserSpliceId>) -> Vec<SpliceOutRound> {
		let best_height = self.channel_manager.current_best_block().height;
		read_rounds(
			|| self.splice_watch.rounds(&user_splice_ids, best_height),
			|| read_channels(&self.channel_manager),
			|| read_monitors(&self.chain_monitor),
		)
	}

	/// Manually sync the network graph from the Rapid Gossip Sync server, if that is the gossip
	/// source.
	///
	/// The graph is also synced in the background, when the node starts and hourly after that, but
	/// a failed background sync is only logged. This lets the caller sync now and learn the
	/// outcome, for example before a payment when no snapshot has been applied yet (see
	/// [`NodeStatus::latest_rgs_snapshot_timestamp`]). A sync already in flight is waited out, and
	/// its outcome returned, rather than syncing again. Does nothing if the node takes its gossip
	/// from peers.
	pub fn sync_rgs(&self) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let gossip_source = Arc::clone(&self.gossip_source);
		self.runtime
			.block_on(async move { gossip_source.sync_or_join_rgs_snapshot().await.map(drop) })
	}

	/// Manually sync the LDK and BDK wallets with the current chain state and update the fee rate
	/// cache.
	///
	/// **Note:** The wallets are regularly synced in the background if background syncing is enabled
	/// via [`EsploraSyncConfig::background_sync_config`]. Therefore, using this blocking sync method
	/// is almost always redundant when background syncing is enabled and should be avoided where possible.
	/// However, if background syncing is disabled (i.e., `background_sync_config` is set to `None`),
	/// this method must be called manually to keep wallets in sync with the chain state.
	///
	/// [`EsploraSyncConfig::background_sync_config`]: crate::config::EsploraSyncConfig::background_sync_config
	pub fn sync_wallets(&self) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let chain_source = Arc::clone(&self.chain_source);
		let sync_wallet = Arc::clone(&self.wallet);
		let sync_cman = Arc::clone(&self.channel_manager);
		let sync_offers = Arc::clone(&self.offers_message_handler);
		let sync_cmon = Arc::clone(&self.chain_monitor);
		let sync_sweeper = Arc::clone(&self.output_sweeper);
		let sync_splice_watch = Arc::clone(&self.splice_watch);
		self.runtime.block_on(async move {
			if chain_source.is_transaction_based() {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.sync_lightning_wallet(
						sync_cman,
						sync_offers,
						sync_cmon,
						Arc::clone(&sync_sweeper),
						Arc::clone(&sync_splice_watch),
					)
					.await?;
				chain_source.sync_onchain_wallet(sync_wallet).await?;
			} else {
				chain_source.update_fee_rate_estimates().await?;
				chain_source
					.poll_and_update_listeners(
						sync_wallet,
						sync_cman,
						sync_offers,
						sync_cmon,
						Arc::clone(&sync_sweeper),
						Arc::clone(&sync_splice_watch),
					)
					.await?;
			}
			let _ = sync_sweeper.regenerate_and_broadcast_spend_if_necessary().await;
			Ok(())
		})
	}

	/// Close a previously opened channel.
	///
	/// Will attempt to close a channel coopertively. If this fails, users might need to resort to
	/// [`Node::force_close_channel`].
	pub fn close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.close_channel_internal(user_channel_id, counterparty_node_id, false, None)
	}

	/// Force-close a previously opened channel.
	///
	/// Will force-close the channel, potentially broadcasting our latest state. Note that in
	/// contrast to cooperative closure, force-closing will have the channel funds time-locked,
	/// i.e., they will only be available after the counterparty had time to contest our claim.
	/// Force-closing channels also more costly in terms of on-chain fees. So cooperative closure
	/// should always be preferred (and tried first).
	///
	/// Broadcasting the closing transactions will be omitted for Anchor channels if we trust the
	/// counterparty to broadcast for us (see [`AnchorChannelsConfig::trusted_peers_no_reserve`]
	/// for more information).
	///
	/// [`AnchorChannelsConfig::trusted_peers_no_reserve`]: crate::config::AnchorChannelsConfig::trusted_peers_no_reserve
	pub fn force_close_channel(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		reason: Option<String>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		self.close_channel_internal(user_channel_id, counterparty_node_id, true, reason)
	}

	/// Cooperatively close the channel identified by `channel_id`, returning a typed error when
	/// the close cannot start.
	pub fn close_channel_detailed(
		&self, channel_id: &lightning::ln::types::ChannelId, counterparty_node_id: PublicKey,
	) -> Result<(), CloseChannelError> {
		close_channel::close_channel_detailed(self, channel_id, counterparty_node_id)
	}

	/// Force-close the channel identified by `channel_id`, returning a typed error when the close
	/// cannot start.
	pub fn force_close_channel_detailed(
		&self, channel_id: &lightning::ln::types::ChannelId, counterparty_node_id: PublicKey,
		reason: Option<String>,
	) -> Result<(), CloseChannelError> {
		close_channel::force_close_channel_detailed(self, channel_id, counterparty_node_id, reason)
	}

	fn close_channel_internal(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey, force: bool,
		force_close_reason: Option<String>,
	) -> Result<(), Error> {
		debug_assert!(
			force_close_reason.is_none() || force,
			"Reason can only be set for force closures"
		);
		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			if force {
				self.channel_manager
					.force_close_broadcasting_latest_txn(
						&channel_details.channel_id,
						&counterparty_node_id,
						force_close_reason.unwrap_or_default(),
					)
					.map_err(|e| {
						log_error!(self.logger, "Failed to force-close channel: {:?}", e);
						Error::ChannelClosingFailed
					})?;
			} else {
				self.channel_manager
					.close_channel(&channel_details.channel_id, &counterparty_node_id)
					.map_err(|e| {
						log_error!(self.logger, "Failed to close channel: {:?}", e);
						Error::ChannelClosingFailed
					})?;
			}

			// Peer store cleanup is handled centrally in the `ChannelClosed` event handler,
			// which retains a force-closed peer through one recovery reconnect before
			// dropping it. This lets `channel_reestablish` drive the recovery flow, which is
			// especially important against LND peers that don't always handle force-closure
			// error messages correctly.

			Ok(())
		} else {
			log_error!(
				self.logger,
				"Failed to {} channel: no matching channel found for user_channel_id {} and counterparty {}",
				if force { "force-close" } else { "close" },
				user_channel_id,
				counterparty_node_id
			);
			Err(Error::ChannelClosingFailed)
		}
	}

	/// Update the config for a previously opened channel.
	pub fn update_channel_config(
		&self, user_channel_id: &UserChannelId, counterparty_node_id: PublicKey,
		channel_config: ChannelConfig,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let open_channels: Vec<LdkChannelDetails> =
			self.channel_manager.list_channels_with_counterparty(&counterparty_node_id);
		if let Some(channel_details) =
			open_channels.iter().find(|c| c.user_channel_id == user_channel_id.0)
		{
			self.channel_manager
				.update_partial_channel_config(
					&counterparty_node_id,
					&[channel_details.channel_id],
					&channel_config.into(),
				)
				.map_err(|_| Error::ChannelConfigUpdateFailed)
		} else {
			Err(Error::ChannelConfigUpdateFailed)
		}
	}

	/// Retrieve the details of a specific payment with the given id.
	///
	/// Returns `Ok(Some(..))` if the payment was known and `Ok(None)` otherwise. Returns an error
	/// if the payment could not be retrieved from the store.
	pub fn payment(&self, payment_id: &PaymentId) -> Result<Option<PaymentDetails>, Error> {
		self.runtime.block_on(self.payment_store.get(payment_id))
	}

	/// Retrieve the details of a specific payment and, for a failed outbound Lightning payment,
	/// why it failed, both from one read of its record.
	///
	/// The reason is the one this node recorded when the payment's latest attempt failed; a new
	/// attempt clears it. Returns `Ok(None)` if the payment is not known,
	/// [`Error::CorruptPaymentRecord`] if the stored record cannot be decrypted or decoded, and
	/// [`Error::PersistenceFailed`] if reading from the store fails.
	pub fn payment_record(&self, payment_id: &PaymentId) -> Result<Option<PaymentRecord>, Error> {
		Ok(self
			.runtime
			.block_on(self.payment_store.get_stored_classified(payment_id))
			.map_err(DataStoreReadError::into_payment_error)?
			.map(PaymentRecord::from))
	}

	/// Looks up an inbound BOLT11 payment by its payment hash.
	///
	/// Serialized with inbound claim processing and reconciles against `ChannelManager` so a
	/// stale pre-claim barrier is cleared only once `ChannelManager` has no pending inbound HTLC,
	/// claim, or queued claim event for `payment_hash`. Returns [`Error::CorruptPaymentRecord`] if
	/// the index entry or a payment record it checks cannot be decrypted or decoded, and
	/// [`Error::PersistenceFailed`] if the store fails.
	pub fn inbound_payment_by_hash(
		&self, payment_hash: &PaymentHash,
	) -> Result<InboundPaymentLookup, Error> {
		self.runtime.block_on(self.inbound_payment_hash_index.lookup(
			&self.payment_store,
			&self.channel_manager,
			payment_hash,
		))
	}

	/// Looks up many inbound BOLT11 payments at once, returning one item per element of
	/// `payment_hashes`, in order.
	///
	/// Each item is what [`Self::inbound_payment_by_hash`] would report, except that this is
	/// read-only: a stale pre-claim barrier is left in place. A corrupt entry only affects its own
	/// item. Returns [`Error::PersistenceFailed`] for the whole batch if the store fails, including
	/// on a record that a single lookup would not have needed to read.
	///
	/// The items are not a point-in-time snapshot of the store.
	pub fn inbound_payments_by_hash(
		&self, payment_hashes: &[PaymentHash],
	) -> Result<Vec<InboundPaymentBatchItem>, Error> {
		self.runtime.block_on(self.inbound_payment_hash_index.lookup_many(
			&self.payment_store,
			&self.channel_manager,
			payment_hashes,
		))
	}

	/// Remove the payment with the given id from the store.
	///
	/// An outbound Lightning payment still in flight is refused with
	/// [`Error::PaymentInFlight`]. Removing a send forgets it: a later send to the same invoice is
	/// a new payment, and may pay again. While LDK still remembers a send that succeeded, for about
	/// eight minutes of running time after it did, such a send is refused as a duplicate.
	pub fn remove_payment(&self, payment_id: &PaymentId) -> Result<(), Error> {
		self.fail_stop.admit()?;
		self.runtime.block_on(async {
			let claim_guard = self.inbound_payment_hash_index.lock_claim().await;
			let stored =
				self.payment_store.get_stored_admitted(payment_id, &self.fail_stop).await?;
			let inbound_bolt11_hash = match stored.map(|stored| stored.details) {
				Some(PaymentDetails {
					direction: PaymentDirection::Inbound,
					kind: PaymentKind::Bolt11 { hash, .. },
					..
				}) => Some(hash),
				_ => None,
			};
			// Delete the payment record before the hash index: a failure in between leaves a
			// dangling index entry that reconciles on lookup rather than hiding a paid record.
			self.wallet
				.remove_payment_leaving_tombstone(payment_id, &self.tombstones, &self.fail_stop)
				.await?;
			if let Some(hash) = inbound_bolt11_hash {
				self.inbound_payment_hash_index
					.remove_if_pointing_to_locked(&claim_guard, &hash, *payment_id)
					.await?;
			}
			Ok(())
		})
	}

	/// Retrieves an overview of all known balances.
	pub fn list_balances(&self) -> BalanceDetails {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let (total_onchain_balance_sats, spendable_onchain_balance_sats) =
			self.wallet.get_balances(cur_anchor_reserve_sats).unwrap_or((0, 0));

		let total_anchor_channels_reserve_sats =
			std::cmp::min(cur_anchor_reserve_sats, total_onchain_balance_sats);

		let mut total_lightning_balance_sats = 0;
		let mut lightning_balances = Vec::new();
		for channel_id in self.chain_monitor.list_monitors() {
			match self.chain_monitor.get_monitor(channel_id) {
				Ok(monitor) => {
					let counterparty_node_id = monitor.get_counterparty_node_id();
					for ldk_balance in monitor.get_claimable_balances() {
						total_lightning_balance_sats += ldk_balance.claimable_amount_satoshis();
						lightning_balances.push(LightningBalance::from_ldk_balance(
							channel_id,
							counterparty_node_id,
							ldk_balance,
						));
					}
				},
				Err(()) => {
					continue;
				},
			}
		}

		let pending_balances_from_channel_closures = self
			.output_sweeper
			.tracked_spendable_outputs()
			.into_iter()
			.map(PendingSweepBalance::from_tracked_spendable_output)
			.collect();

		BalanceDetails {
			total_onchain_balance_sats,
			spendable_onchain_balance_sats,
			total_anchor_channels_reserve_sats,
			total_lightning_balance_sats,
			lightning_balances,
			pending_balances_from_channel_closures,
		}
	}

	/// Retrieves a snapshot of confirmed unlocked funding coins, active LSPS2 buy reservations,
	/// and self-split tracking state.
	///
	/// When `min_utxo_sats` is `Some`, also counts confirmed unlocked coins at or above that
	/// threshold (`confirmed_unlocked_count_at_least_min`) and strictly above it
	/// (`splittable_oversized_count`).
	pub fn funding_coins_details(
		&self, min_utxo_sats: Option<u64>,
	) -> Result<FundingCoinsDetails, Error> {
		let cur_anchor_reserve_sats =
			total_anchor_channels_reserve_sats(&self.channel_manager, &self.config);
		let onchain_payment_fee_rate_sat_per_kwu = self
			.fee_estimator
			.estimate_fee_rate(ConfirmationTarget::OnchainPayment)
			.to_sat_per_kwu();
		let (snapshot_epoch, live_paid_ids, policy) =
			self.liquidity_source.lsps2_service().snapshot_reconcile_inputs();
		let now = Instant::now();
		let now_unix_secs =
			SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
		self.wallet.funding_coins_details(
			min_utxo_sats,
			cur_anchor_reserve_sats,
			onchain_payment_fee_rate_sat_per_kwu,
			now,
			now_unix_secs,
			&live_paid_ids,
			snapshot_epoch,
			policy,
		)
	}

	/// Retrieves a page of payments, ordered from most recently created to least recently created.
	///
	/// Pass `None` to start at the most recently created payment, and the
	/// [`PaymentDetailsPage::next_page_token`] returned by the previous call to continue from
	/// where it left off. Ordering, pagination, and token lifetime are determined by the configured
	/// storage backend, including whether a token remains valid across restarts of the node.
	///
	/// Payments created or removed while paginating may or may not be observed. Because the
	/// ordering is by creation, a payment that exists throughout is never skipped nor returned
	/// twice, but a page may hold fewer payments than the backend's page size. Iterate until
	/// `next_page_token` is `None` rather than until a short page.
	///
	/// Note that migrating between storage backends does not preserve the relative creation order
	/// of pre-existing payments, so their order may change once after such a migration.
	///
	/// For example, you could retrieve all stored outbound payments as follows:
	/// ```
	/// # #[cfg(not(feature = "uniffi"))]
	/// # fn main() -> Result<(), ldk_node::NodeError> {
	/// # use ldk_node::Builder;
	/// # use ldk_node::config::Config;
	/// # use ldk_node::payment::{PaymentDetails, PaymentDirection};
	/// # use ldk_node::bitcoin::Network;
	/// # use ldk_node::bip39::{Mnemonic, WordCount};
	/// # use ldk_node::entropy::NodeEntropy;
	/// # use rand::distr::Alphanumeric;
	/// # use rand::{rng, Rng};
	/// # let mut config = Config::default();
	/// # config.network = Network::Regtest;
	/// # let mut temp_path = std::env::temp_dir();
	/// # let rand_dir: String = (0..7).map(|_| rng().sample(Alphanumeric) as char).collect();
	/// # temp_path.push(rand_dir);
	/// # config.storage_dir_path = temp_path.display().to_string();
	/// # let builder = Builder::from_config(config);
	/// # let mnemonic = Mnemonic::generate(WordCount::Words24).unwrap();
	/// # let node_entropy = NodeEntropy::from_bip39_mnemonic(mnemonic, None);
	/// # let node = builder.build(node_entropy.into()).unwrap();
	/// let mut outbound = Vec::new();
	/// let mut page_token = None;
	/// loop {
	/// 	let page = node.list_payments(page_token)?;
	/// 	outbound.extend(
	/// 		page.payments.into_iter().filter(|p| p.direction == PaymentDirection::Outbound),
	/// 	);
	/// 	match page.next_page_token {
	/// 		Some(token) => page_token = Some(token),
	/// 		None => break,
	/// 	}
	/// }
	/// # Ok(())
	/// # }
	/// # #[cfg(feature = "uniffi")]
	/// # fn main() {}
	/// ```
	pub fn list_payments(
		&self, page_token: Option<payment::PageToken>,
	) -> Result<PaymentDetailsPage, Error> {
		let ldk_page_token = page_token.as_ref().map(|token| maybe_deref(token).clone());
		let page = self.runtime.block_on(self.payment_store.list_page(ldk_page_token))?;
		Ok(PaymentDetailsPage {
			payments: page.objects,
			next_page_token: page.next_page_token.map(maybe_wrap),
		})
	}

	/// Retrieves a list of known peers.
	pub fn list_peers(&self) -> Vec<PeerDetails> {
		let mut peers = Vec::new();

		// First add all connected peers, preferring to list the connected address if available.
		let connected_peers = self.peer_manager.list_peers();
		let connected_peers_len = connected_peers.len();
		for connected_peer in connected_peers {
			let node_id = connected_peer.counterparty_node_id;
			let stored_peer = self.peer_store.get_peer(&node_id);
			let stored_addr_opt = stored_peer.as_ref().map(|p| p.address.clone());
			let address = match (connected_peer.socket_address, stored_addr_opt) {
				(Some(con_addr), _) => con_addr,
				(None, Some(stored_addr)) => stored_addr,
				(None, None) => continue,
			};

			let is_persisted = stored_peer.is_some();
			let is_connected = true;
			let details = PeerDetails { node_id, address, is_persisted, is_connected };
			peers.push(details);
		}

		// Now add all known-but-offline peers, too.
		for p in self.peer_store.list_peers() {
			if peers.iter().take(connected_peers_len).any(|d| d.node_id == p.node_id) {
				continue;
			}

			let details = PeerDetails {
				node_id: p.node_id,
				address: p.address,
				is_persisted: true,
				is_connected: false,
			};

			peers.push(details);
		}

		peers
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(not(feature = "uniffi"))]
	pub fn network_graph(&self) -> NetworkGraph {
		NetworkGraph::new(Arc::clone(&self.network_graph))
	}

	/// Returns a handler allowing to query the network graph.
	#[cfg(feature = "uniffi")]
	pub fn network_graph(&self) -> Arc<NetworkGraph> {
		Arc::new(NetworkGraph::new(Arc::clone(&self.network_graph)))
	}

	/// Creates a digital ECDSA signature of a message with the node's secret key.
	///
	/// A receiver knowing the corresponding `PublicKey` (e.g. the node’s id) and the message
	/// can be sure that the signature was generated by the caller.
	/// Signatures are EC recoverable, meaning that given the message and the
	/// signature the `PublicKey` of the signer can be extracted.
	///
	/// Returns [`Error::MessageSigningFailed`] if the prefixed message would serialize as a signed
	/// gossip message, as the signature could otherwise be replayed as a forged gossip signature.
	pub fn sign_message(&self, msg: &[u8]) -> Result<String, Error> {
		self.keys_manager.sign_message(msg).map_err(|()| Error::MessageSigningFailed)
	}

	/// Verifies that the given ECDSA signature was created for the given message with the
	/// secret key corresponding to the given public key.
	pub fn verify_signature(&self, msg: &[u8], sig: &str, pkey: &PublicKey) -> bool {
		self.keys_manager.verify_signature(msg, sig, pkey)
	}

	/// Exports the current state of the scorer. The result can be shared with and merged by light nodes that only have
	/// a limited view of the network.
	pub fn export_pathfinding_scores(&self) -> Result<Vec<u8>, Error> {
		self.runtime
			.block_on(KVStore::read(
				&*self.kv_store,
				lightning::util::persist::SCORER_PERSISTENCE_PRIMARY_NAMESPACE,
				lightning::util::persist::SCORER_PERSISTENCE_SECONDARY_NAMESPACE,
				lightning::util::persist::SCORER_PERSISTENCE_KEY,
			))
			.map_err(|e| {
				log_error!(
					self.logger,
					"Failed to access store while exporting pathfinding scores: {}",
					e
				);
				Error::PersistenceFailed
			})
	}

	/// Return the features used in node announcement.
	fn node_features(&self) -> LdkNodeFeatures {
		let gossip_features = match self.gossip_source.as_gossip_sync() {
			lightning_background_processor::GossipSync::P2P(p2p_gossip_sync) => {
				p2p_gossip_sync.provided_node_features()
			},
			lightning_background_processor::GossipSync::Rapid(_) => LdkNodeFeatures::empty(),
			lightning_background_processor::GossipSync::None => {
				unreachable!("We must always have a gossip sync!")
			},
		};
		self.channel_manager.node_features()
			| self.chain_monitor.provided_node_features()
			| self.onion_messenger.provided_node_features()
			| gossip_features
			| self.liquidity_source.liquidity_manager().provided_node_features()
	}
}

/// Not yet contributed.
struct SpliceOut {
	funding_template: FundingTemplate,
	output: bitcoin::TxOut,
	feerate: bitcoin::FeeRate,
	max_feerate: bitcoin::FeeRate,
}

enum SpliceHandoverError {
	Node(Error),
	Ldk(SpliceContributionError),
}

fn is_active_splice_candidate_status(status: &SpliceCandidateStatus) -> bool {
	match status {
		SpliceCandidateStatus::AwaitingAck { .. }
		| SpliceCandidateStatus::AwaitingSignatures { .. }
		| SpliceCandidateStatus::ConstructingTransaction { .. }
		| SpliceCandidateStatus::WaitingOnLock
		| SpliceCandidateStatus::WaitingOnQuiescence => true,
		SpliceCandidateStatus::Negotiated { .. } => false,
	}
}

fn map_splice_channel_api_error(
	err: APIError, has_active_candidate: impl FnOnce() -> bool,
) -> Result<SpliceBumpOutcome, Error> {
	match err {
		APIError::APIMisuseError { .. } if has_active_candidate() => {
			Ok(SpliceBumpOutcome::NegotiationInProgress)
		},
		_ => Err(Error::ChannelSplicingFailed),
	}
}

fn map_splice_bump_contribution_error(
	err: SpliceContributionError, min_rbf_feerate: bitcoin::FeeRate,
	non_anchor_feerate: impl FnOnce() -> bitcoin::FeeRate,
	has_active_candidate: impl FnOnce() -> bool,
) -> Result<SpliceBumpOutcome, Error> {
	match err {
		SpliceContributionError::ChannelUnavailable => Ok(SpliceBumpOutcome::NotBumpable),
		SpliceContributionError::ContributionPending => {
			Ok(SpliceBumpOutcome::NegotiationInProgress)
		},
		SpliceContributionError::NegotiationFailed { reason } => match reason {
			NegotiationFailureReason::FeeRateTooLow => {
				let min_kwu = min_rbf_feerate
					.to_sat_per_kwu()
					.max(non_anchor_feerate().to_sat_per_kwu());
				Ok(SpliceBumpOutcome::FeeRateTooLow { min_fee_rate_sat_per_kwu: min_kwu })
			},
			NegotiationFailureReason::CannotInitiateRbf => {
				if has_active_candidate() {
					Ok(SpliceBumpOutcome::NegotiationInProgress)
				} else {
					Ok(SpliceBumpOutcome::NotBumpable)
				}
			},
			_ => Err(Error::ChannelSplicingFailed),
		},
	}
}

// TODO: Replace this helper with upstream LDK drain-output construction so the contribution
// retains maximum-withdrawal semantics through RBF.
// See https://git.rust-bitcoin.org/lightningdevkit/rust-lightning/issues/5305
fn max_splice_out_output(
	funding_template: &FundingTemplate, script_pubkey: bitcoin::ScriptBuf, maximum: Amount,
	feerate: bitcoin::FeeRate,
) -> Result<bitcoin::TxOut, FundingContributionError> {
	let minimum_output = script_pubkey.minimal_non_dust();
	let mut output = bitcoin::TxOut { value: minimum_output, script_pubkey };
	let fee = funding_template
		.clone()
		.splice_out(vec![output.clone()], feerate, feerate)?
		.estimated_fee();
	output.value = maximum
		.checked_sub(fee)
		.filter(|value| *value >= minimum_output)
		.ok_or(FundingContributionError::InvalidSpliceValue)?;
	Ok(output)
}

/// The most `contribution` may take from our on-chain wallet once its transaction confirms: its
/// inputs, less the least change it may return.
///
/// After we built `contribution`, LDK may still raise its fee up to its maximum feerate, when our
/// contribution joins a splice the counterparty initiated or the RBF minimum feerate rises. It
/// pays the difference from the change, and drops the change entirely if less than dust would be
/// left.
fn max_wallet_spend_sats(contribution: &FundingContribution) -> u64 {
	let inputs_sats: u64 =
		contribution.inputs().iter().map(|input| input.output().value.to_sat()).sum();
	let Some(change_output) = contribution.change_output() else {
		return inputs_sats;
	};

	// At the same weight, the fee scales with the feerate, and as the acceptor we pay for less
	// weight. Fees are rounded up, so this is at least the increase LDK may apply.
	let fee_sats = contribution.estimated_fee().to_sat();
	let feerate_sat_per_kwu = contribution.feerate().to_sat_per_kwu();
	let max_feerate_sat_per_kwu = contribution.max_feerate().to_sat_per_kwu();
	let max_fee_increase_sats = if feerate_sat_per_kwu == 0 {
		0
	} else {
		fee_sats
			.saturating_mul(max_feerate_sat_per_kwu.saturating_sub(feerate_sat_per_kwu))
			.div_ceil(feerate_sat_per_kwu)
	};

	let dust_limit_sats = change_output.script_pubkey.minimal_non_dust().to_sat();
	let min_change_sats = match change_output.value.to_sat().checked_sub(max_fee_increase_sats) {
		Some(change_sats) if change_sats >= dust_limit_sats => change_sats,
		_ => 0,
	};
	inputs_sats.saturating_sub(min_change_sats)
}

/// Dropping a [`Node`] stops it as [`Node::stop`] does, and like `stop` does not mean its writes
/// have ended.
impl Drop for Node {
	fn drop(&mut self) {
		// The fail-stop task owns the shutdown, and this may run while unwinding.
		if self.fail_stop.is_set() {
			return;
		}
		#[cfg(test)]
		if let Some((arrived, release)) =
			self.fail_stop.hooks.before_drop_stop.lock().expect("lock").take()
		{
			let _ = arrived.send(());
			let _ = release.recv();
		}
		let _ = self.stop();
		// A stop that found the cause left the shutdown to the stop task, which retiring ends.
		if self.fail_stop.is_set() {
			return;
		}
		if self.fail_stop.retire() {
			if let Some(handle) = self.fail_stop_task.take() {
				if handle.thread().id() != std::thread::current().id() {
					let _ = handle.join();
				}
			}
		}
	}
}

/// What [`Node::start`] may have brought up, wound down in order.
pub(crate) struct StopSequence {
	pub(crate) runtime: Arc<Runtime>,
	pub(crate) stop_sender: tokio::sync::watch::Sender<()>,
	pub(crate) background_processor_stop_sender: tokio::sync::watch::Sender<()>,
	pub(crate) peer_manager: Arc<PeerManager>,
	pub(crate) logger: Arc<Logger>,
}

impl StopSequence {
	/// Makes no assumption about how far startup progressed: some of the tasks below may never
	/// have been spawned, or already be stopped, and their shutdown signals then find no
	/// receivers.
	///
	/// Returns whether every task it waited on ended without panicking or timing out.
	fn run(&self) -> bool {
		// Stop background tasks.
		match self.stop_sender.send(()) {
			Ok(()) => log_trace!(self.logger, "Sent shutdown signal to background tasks."),
			Err(_) => log_trace!(self.logger, "No background tasks to signal shutdown to."),
		}

		// Cancel cancellable background tasks
		let cancellable_quiescent = self.runtime.abort_cancellable_background_tasks();

		// Disconnect all peers.
		self.peer_manager.disconnect_all_peers();
		log_debug!(self.logger, "Disconnected all network peers.");

		// Wait until non-cancellable background tasks (mod LDK's background processor) are done.
		let tasks_quiescent = self.runtime.wait_on_background_tasks();

		// Stop the background processor.
		match self.background_processor_stop_sender.send(()) {
			Ok(()) => log_trace!(self.logger, "Sent shutdown signal to background processor."),
			Err(_) => log_trace!(self.logger, "No background processor to signal shutdown to."),
		}

		// Finally, wait until background processing stopped, at least until a timeout is reached.
		let processor_quiescent = self.runtime.wait_on_background_processor_task();

		// After the processor, whose final flush spawns more monitor writes.
		let persister_quiescent = self.runtime.wait_on_persister_tasks();

		#[cfg(tokio_unstable)]
		self.runtime.log_metrics();

		cancellable_quiescent && tasks_quiescent && processor_quiescent && persister_quiescent
	}
}

/// Spawns the thread that stops the node once its fail-stop cell is set (J11, rule 4). It
/// returns without stopping anything when the session's cell is dropped unset.
pub(crate) fn spawn_fail_stop_task(
	woken: std::sync::mpsc::Receiver<fail_stop::StopTaskWake>, cell: std::sync::Weak<FailStopCell>,
	is_running: Arc<RwLock<bool>>, run_state: Arc<RunStateCell>, sequence: StopSequence,
) -> std::io::Result<std::thread::JoinHandle<()>> {
	std::thread::Builder::new().name("ldk-node-fail-stop".to_string()).spawn(move || {
		if woken.recv() != Ok(fail_stop::StopTaskWake::FailStopped) {
			return;
		}
		// Held to the end, so the cause and test hooks outlive the node's drop.
		let cell = cell.upgrade();
		if let Some(cell) = &cell {
			if let Some(stop) = cell.get() {
				log_error!(
					sequence.logger,
					"Stopping: the {} for {} has an unknown outcome: {}",
					stop.operation,
					stop.record,
					stop.cause
				);
			}
			#[cfg(test)]
			let gate = cell.hooks.claim_gate.lock().expect("lock").take();
			#[cfg(test)]
			if let Some(gate) = gate {
				let _ = gate.recv();
			}
		}
		// Released before the sequence waits: a task blocked on this lock may be one it waits
		// for. A lock poisoned by a panicking start is claimed all the same.
		{
			let mut is_running = is_running.write().unwrap_or_else(|e| e.into_inner());
			*is_running = false;
		}
		let quiescent = sequence.run();
		run_state.stopped(quiescent);
		log_info!(sequence.logger, "Shutdown after a fail-stop complete.");
		#[cfg(test)]
		if let Some(stopped) = cell.and_then(|cell| cell.hooks.stopped.lock().expect("lock").take())
		{
			let _ = stopped.send(());
		}
	})
}

/// The best known block as identified by its hash and height.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BestBlock {
	/// The block's hash.
	pub block_hash: BlockHash,
	/// The height at which the block was confirmed.
	pub height: u32,
}

impl From<BlockLocator> for BestBlock {
	fn from(locator: BlockLocator) -> Self {
		Self { block_hash: locator.block_hash, height: locator.height }
	}
}

/// Represents the status of the [`Node`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct NodeStatus {
	/// Indicates whether the [`Node`] is running.
	pub is_running: bool,
	/// Network (e.g. mainnet, testnet4, signet) on which the [`Node`] is running.
	pub network: Network,
	/// The best block to which our Lightning wallet is currently synced.
	pub current_best_block: BestBlock,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our Lightning wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_lightning_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully synced
	/// our on-chain wallet to the chain tip.
	///
	/// Will be `None` if the wallet hasn't been synced yet.
	pub latest_onchain_wallet_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully update
	/// our fee rate cache.
	///
	/// Will be `None` if the cache hasn't been updated yet.
	pub latest_fee_rate_cache_update_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when the last rapid gossip sync
	/// (RGS) snapshot we successfully applied was generated.
	///
	/// Will be `None` if RGS isn't configured or the snapshot hasn't been updated yet.
	pub latest_rgs_snapshot_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last successfully merged external scores.
	pub latest_pathfinding_scores_sync_timestamp: Option<u64>,
	/// The timestamp, in seconds since start of the UNIX epoch, when we last broadcasted a node
	/// announcement.
	///
	/// Will be `None` if we have no public channels or we haven't broadcasted yet.
	pub latest_node_announcement_broadcast_timestamp: Option<u64>,
	/// The features advertised in this node's `node_announcement` message.
	pub node_features: NodeFeatures,
}

/// Status fields that are persisted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeMetrics {
	latest_lightning_wallet_sync_timestamp: Option<u64>,
	latest_onchain_wallet_sync_timestamp: Option<u64>,
	latest_fee_rate_cache_update_timestamp: Option<u64>,
	latest_pathfinding_scores_sync_timestamp: Option<u64>,
	latest_node_announcement_broadcast_timestamp: Option<u64>,
}

impl Default for NodeMetrics {
	fn default() -> Self {
		Self {
			latest_lightning_wallet_sync_timestamp: None,
			latest_onchain_wallet_sync_timestamp: None,
			latest_fee_rate_cache_update_timestamp: None,
			latest_pathfinding_scores_sync_timestamp: None,
			latest_node_announcement_broadcast_timestamp: None,
		}
	}
}

pub(crate) struct PersistedNodeMetrics {
	metrics: RwLock<NodeMetrics>,
	// What the store is known to hold, locked for the whole of an update and its write.
	persisted: tokio::sync::Mutex<Option<NodeMetrics>>,
}

impl PersistedNodeMetrics {
	/// Metrics of which the store holds no record.
	pub(crate) fn new(metrics: NodeMetrics) -> Self {
		Self { metrics: RwLock::new(metrics), persisted: tokio::sync::Mutex::new(None) }
	}

	/// Metrics as read from the store.
	pub(crate) fn loaded(metrics: NodeMetrics) -> Self {
		let persisted = tokio::sync::Mutex::new(Some(metrics.clone()));
		Self { metrics: RwLock::new(metrics), persisted }
	}

	/// Returns the current in-memory metrics.
	///
	/// The async lock on the persisted copy serializes persistence updates, but this synchronous reader cannot
	/// wait on it. Until metrics reads are async, callers may observe metrics changes that are
	/// still being persisted.
	pub(crate) fn read(
		&self,
	) -> std::sync::LockResult<std::sync::RwLockReadGuard<'_, NodeMetrics>> {
		self.metrics.read()
	}

	/// Returns the in-memory metrics write lock.
	///
	/// Persistence updates should go through `update_and_persist_node_metrics` so writers are
	/// serialized by the lock on the persisted copy.
	pub(crate) fn write(
		&self,
	) -> std::sync::LockResult<std::sync::RwLockWriteGuard<'_, NodeMetrics>> {
		self.metrics.write()
	}

	pub(crate) async fn lock_persisted(&self) -> tokio::sync::MutexGuard<'_, Option<NodeMetrics>> {
		self.persisted.lock().await
	}
}

impl_writeable_tlv_based!(NodeMetrics, {
	(0, latest_lightning_wallet_sync_timestamp, option),
	(1, latest_pathfinding_scores_sync_timestamp, option),
	(2, latest_onchain_wallet_sync_timestamp, option),
	(4, latest_fee_rate_cache_update_timestamp, option),
	// 6 used to be latest_rgs_snapshot_timestamp
	(6, _legacy_latest_rgs_snapshot_timestamp, (legacy, u32, |_| Ok(()), |_: &NodeMetrics| None::<Option<u32>> )),
	(8, latest_node_announcement_broadcast_timestamp, option),
	// 10 used to be latest_channel_monitor_archival_height
	(10, _legacy_latest_channel_monitor_archival_height, (legacy, u32, |_| Ok(()), |_: &NodeMetrics| None::<Option<u32>> )),
});

/// Whether we trust the given peer not to double-spend funds it contributes to a channel before
/// they confirm, i.e., whether we accept zero-conf channels from it.
pub(crate) fn trusts_peer_0conf(
	config: &Config, liquidity_source: &LiquiditySource<Arc<Logger>>, node_id: &PublicKey,
) -> bool {
	config.trusted_peers_0conf.contains(node_id)
		|| liquidity_source.get_lsp_trust_0conf(node_id) == Some(true)
}

/// Keeps splices on a zero-conf channel zero-conf where it is safe to do so, as
/// [`zero_conf_splice_min_depth_update`] says.
///
/// A channel whose splice depths the LSPS2 service sets, i.e., one of its client channels, is
/// left to it.
pub(crate) fn apply_zero_conf_splice_min_depths(
	channel_manager: &ChannelManager, channel: &LdkChannelDetails, trusts_peer_0conf: bool,
	config: &Config, liquidity_source: &LiquiditySource<Arc<Logger>>,
) -> Result<(), lightning::util::errors::APIError> {
	if liquidity_source.lsps2_service().sets_splice_settings(channel) {
		return Ok(());
	}
	let Some(update) = zero_conf_splice_min_depth_update(
		channel.confirmations_required,
		trusts_peer_0conf,
		config,
	) else {
		return Ok(());
	};
	channel_manager.update_partial_channel_config(
		&channel.counterparty.node_id,
		&[channel.channel_id],
		&update,
	)
}

enum SpliceInSource<'a> {
	Exact { amount_sats: u64 },
	Inputs { outpoints: &'a [bitcoin::OutPoint], expected: Option<ExpectedSpliceInContribution> },
	Max { excluded_outpoints: &'a [bitcoin::OutPoint] },
}

pub(crate) fn total_anchor_channels_reserve_sats(
	channel_manager: &ChannelManager, config: &Config,
) -> u64 {
	let num_reserved_channels = channel_manager
		.list_channels()
		.into_iter()
		.filter(|c| {
			!config
				.anchor_channels_config
				.trusted_peers_no_reserve
				.contains(&c.counterparty.node_id)
				&& c.channel_shutdown_state
					.map_or(true, |s| s != ChannelShutdownState::ShutdownComplete)
				&& c.channel_type.as_ref().map_or(true, requires_anchor_channel_type)
		})
		.count() as u64;
	num_reserved_channels.saturating_mul(config.anchor_channels_config.per_channel_reserve_sats)
}

pub(crate) fn new_channel_anchor_reserve_sats(
	config: &Config, peer_node_id: &PublicKey, anchor_channel: bool,
) -> u64 {
	if !anchor_channel {
		return 0;
	}

	if config.anchor_channels_config.trusted_peers_no_reserve.contains(peer_node_id) {
		0
	} else {
		config.anchor_channels_config.per_channel_reserve_sats
	}
}

async fn connect_and_discover_lsp(
	connection_manager: &ConnectionManager<Arc<Logger>>,
	liquidity_source: &LiquiditySource<Arc<Logger>>, logger: &Logger, node_id: PublicKey,
	address: SocketAddress,
) {
	if let Err(e) = connection_manager.connect_peer_if_necessary(node_id, address).await {
		log_debug!(logger, "Failed to connect to LSP {} for protocol discovery: {}", node_id, e);
		return;
	}
	match liquidity_source.discover_lsp_protocols(&node_id).await {
		Ok(protocols) => {
			log_info!(logger, "Discovered protocols for LSP {}: {:?}", node_id, protocols);
		},
		Err(e) => {
			log_debug!(logger, "Protocol discovery failed for LSP {}: {:?}", node_id, e);
		},
	}
}

#[cfg(test)]
mod tests {
	use lightning::util::ser::{Readable, Writeable};

	use super::*;

	#[test]
	fn node_metrics_reads_legacy_rgs_snapshot_timestamp() {
		// Pre-#615, `NodeMetrics` persisted `latest_rgs_snapshot_timestamp` as an optional
		// `u32` at TLV slot 6. The field has since been retired, but we must still read
		// records written by older versions without failing. The shadow struct below
		// mirrors main's `NodeMetrics` layout 1:1 so the byte stream we decode matches
		// what an older on-disk record actually looked like.
		#[derive(Debug)]
		struct OldNodeMetrics {
			latest_lightning_wallet_sync_timestamp: Option<u64>,
			latest_onchain_wallet_sync_timestamp: Option<u64>,
			latest_fee_rate_cache_update_timestamp: Option<u64>,
			latest_rgs_snapshot_timestamp: Option<u32>,
			latest_pathfinding_scores_sync_timestamp: Option<u64>,
			latest_node_announcement_broadcast_timestamp: Option<u64>,
		}
		impl_writeable_tlv_based!(OldNodeMetrics, {
			(0, latest_lightning_wallet_sync_timestamp, option),
			(1, latest_pathfinding_scores_sync_timestamp, option),
			(2, latest_onchain_wallet_sync_timestamp, option),
			(4, latest_fee_rate_cache_update_timestamp, option),
			(6, latest_rgs_snapshot_timestamp, option),
			(8, latest_node_announcement_broadcast_timestamp, option),
			// 10 used to be latest_channel_monitor_archival_height
			(10, _legacy_latest_channel_monitor_archival_height, (legacy, u32, |_| Ok(()), |_: &OldNodeMetrics| None::<Option<u32>> )),
		});

		let old = OldNodeMetrics {
			latest_lightning_wallet_sync_timestamp: Some(1_000),
			latest_onchain_wallet_sync_timestamp: Some(1_100),
			latest_fee_rate_cache_update_timestamp: Some(1_200),
			latest_rgs_snapshot_timestamp: Some(1_700_000_000),
			latest_pathfinding_scores_sync_timestamp: Some(1_300),
			latest_node_announcement_broadcast_timestamp: Some(2_000),
		};
		let bytes = old.encode();

		let new = NodeMetrics::read(&mut &bytes[..]).unwrap();
		assert_eq!(new.latest_lightning_wallet_sync_timestamp, Some(1_000));
		assert_eq!(new.latest_onchain_wallet_sync_timestamp, Some(1_100));
		assert_eq!(new.latest_fee_rate_cache_update_timestamp, Some(1_200));
		assert_eq!(new.latest_pathfinding_scores_sync_timestamp, Some(1_300));
		assert_eq!(new.latest_node_announcement_broadcast_timestamp, Some(2_000));
	}

	fn test_p2wpkh_script(seed: u8) -> bitcoin::ScriptBuf {
		use bitcoin::hashes::Hash;
		bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([seed; 20]))
	}

	/// A contribution spending a 100,000 sat coin, with the given change, whose fee of 1,001 sats
	/// at 1,000 sat/kwu may rise up to `max_feerate_sat_per_kwu`.
	fn test_splice_in_contribution(
		change_sat: Option<u64>, max_feerate_sat_per_kwu: u64,
	) -> FundingContribution {
		let prevtx = bitcoin::Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![bitcoin::TxIn::default()],
			output: vec![bitcoin::TxOut {
				value: Amount::from_sat(100_000),
				script_pubkey: test_p2wpkh_script(1),
			}],
		};
		let change_output = change_sat.map(|change_sat| bitcoin::TxOut {
			value: Amount::from_sat(change_sat),
			script_pubkey: test_p2wpkh_script(2),
		});
		crate::wallet::test_utils::test_funding_contribution_with_parts(
			1_001,
			1_000,
			max_feerate_sat_per_kwu,
			&[prevtx],
			&[],
			change_output.as_ref(),
		)
	}

	#[test]
	fn max_wallet_spend_without_change_is_all_inputs() {
		assert_eq!(max_wallet_spend_sats(&test_splice_in_contribution(None, 1_500)), 100_000);
	}

	#[test]
	fn max_wallet_spend_holds_back_change_for_a_higher_fee() {
		// At 1.5 times the feerate, the fee of 1,001 sats may rise by 500.5 sats, rounded up.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(10_000), 1_500)),
			100_000 - 10_000 + 501
		);
		// Without room to raise the feerate, all of the change comes back.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(10_000), 1_000)),
			100_000 - 10_000
		);
	}

	#[test]
	fn max_wallet_spend_counts_change_left_below_dust_as_spent() {
		let dust_limit_sat = test_p2wpkh_script(2).minimal_non_dust().to_sat();
		// Change left at the dust limit after the higher fee is kept.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(Some(501 + dust_limit_sat), 1_500)),
			100_000 - dust_limit_sat
		);
		// Below it, the change is dropped and spent along with the inputs.
		assert_eq!(
			max_wallet_spend_sats(&test_splice_in_contribution(
				Some(501 + dust_limit_sat - 1),
				1_500
			)),
			100_000
		);
		// So is change that can't even cover the higher fee.
		assert_eq!(max_wallet_spend_sats(&test_splice_in_contribution(Some(400), 1_500)), 100_000);
	}
}

#[cfg(all(test, not(feature = "uniffi")))]
pub(crate) mod fail_stop_tests {
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::mpsc::{channel, Receiver, Sender};
	use std::sync::Weak;

	use lightning::io;

	use super::*;
	use crate::builder::NodeBuilder;
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::logger::{LogRecord, LogWriter};
	use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescription};
	use lightning_types::payment::PaymentPreimage;

	const DEADLINE: Duration = Duration::from_secs(120);

	/// Serves the Esplora calls a Testnet node makes to start, for a chain of only its genesis.
	pub(crate) fn fake_esplora() -> String {
		use std::io::{Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Testnet);
		let hash = genesis.block_hash().to_string();
		let header = bitcoin::consensus::encode::serialize_hex(&genesis.header);
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut buf = [0u8; 4096];
				let read = stream.read(&mut buf).unwrap_or(0);
				let request = String::from_utf8_lossy(&buf[..read]).to_string();
				let path = request.split(' ').nth(1).unwrap_or("").to_string();
				let body = match path.as_str() {
					"/fee-estimates" => "{}".to_string(),
					"/blocks/tip/hash" => hash.clone(),
					"/blocks/tip/height" => "0".to_string(),
					p if p.starts_with("/block-height/") => hash.clone(),
					p if p.ends_with("/header") => header.clone(),
					p if p.ends_with("/status") => r#"{"in_best_chain":true,"height":0}"#.into(),
					_ => "[]".to_string(),
				};
				let response = format!(
					"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(),
					body
				);
				let _ = stream.write_all(response.as_bytes());
			}
		});
		url
	}

	fn free_port() -> u16 {
		std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
	}

	/// Calls its function with each log line's text, from the thread that logs it.
	struct LineHook(Box<dyn Fn(&str) + Send + Sync>);

	impl LogWriter for LineHook {
		fn log<'a>(&self, record: LogRecord<'a>) {
			(self.0)(&record.args.to_string());
		}
	}

	struct Setup {
		seed: u8,
		handler: Option<Box<dyn Fn(&FailStop) + Send + Sync>>,
		runtime: Option<tokio::runtime::Handle>,
		on_line: Option<Box<dyn Fn(&str) + Send + Sync>>,
		store: Option<crate::event::tests::SharedBarrierTestStore>,
		listen: bool,
		port: Option<u16>,
	}

	impl Setup {
		fn new(seed: u8) -> Self {
			Self {
				seed,
				handler: None,
				runtime: None,
				on_line: None,
				store: None,
				listen: false,
				port: None,
			}
		}

		/// A Testnet node on a fake Esplora, listening on a free local port if `listen` is set.
		fn build(self) -> (Node, SocketAddress) {
			let (node, address) = self.try_build();
			(node.unwrap(), address)
		}

		fn try_build(self) -> (Result<Node, BuildError>, SocketAddress) {
			let port = self.port.unwrap_or_else(free_port);
			let address = SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port };
			let mut config = Config::default();
			config.network = bitcoin::Network::Testnet;
			config.listening_addresses = self.listen.then(|| vec![address.clone()]);
			let mut builder = NodeBuilder::from_config(config);
			builder.set_chain_source_esplora(fake_esplora(), None);
			match self.on_line {
				Some(on_line) => {
					builder.set_custom_logger(Arc::new(LineHook(on_line)));
				},
				None => {
					builder.set_log_facade_logger();
				},
			}
			if let Some(handler) = self.handler {
				builder.set_fail_stop_handler(handler);
			}
			if let Some(runtime) = self.runtime {
				builder.set_runtime(runtime).unwrap();
			}
			let entropy = NodeEntropy::from_seed_bytes([self.seed; 64]);
			let node = match self.store {
				Some(store) => builder.build_with_store(entropy, store),
				None => builder.build_with_store(entropy, InMemoryStore::new()),
			};
			(node, address)
		}
	}

	fn fail_a_write(cell: &FailStopCell) {
		let error = io::Error::new(io::ErrorKind::Other, "injected write failure");
		let _ = cell
			.arm(FailStopOperation::PaymentSentWrite, PaymentId([9; 32]))
			.observe::<()>(Err(error));
	}

	fn gate_claim(node: &Node) -> Sender<()> {
		let (release, gate) = channel();
		*node.fail_stop.hooks.claim_gate.lock().unwrap() = Some(gate);
		release
	}

	fn watch_stopped(node: &Node) -> Receiver<()> {
		let (stopped, watch) = channel();
		*node.fail_stop.hooks.stopped.lock().unwrap() = Some(stopped);
		watch
	}

	fn wait_until(what: &str, done: impl Fn() -> bool) {
		let start = Instant::now();
		while !done() {
			assert!(start.elapsed() < DEADLINE, "timed out waiting until {}", what);
			std::thread::sleep(Duration::from_millis(10));
		}
	}

	fn invoice_from(payee: &Node) -> Bolt11Invoice {
		let description = Bolt11InvoiceDescription::Direct(
			lightning_invoice::Description::new("x".to_string()).unwrap(),
		);
		payee.bolt11_payment().receive(10_000, &description, 3600).unwrap()
	}

	#[test]
	fn a_returning_handler_never_deadlocks_the_self_stop() {
		let (done, finished) = channel();
		std::thread::spawn(move || {
			let runtime = tokio::runtime::Builder::new_multi_thread()
				.worker_threads(1)
				.enable_all()
				.build()
				.unwrap();
			let calls = Arc::new(AtomicUsize::new(0));
			let counted = Arc::clone(&calls);
			let mut setup = Setup::new(1);
			setup.handler = Some(Box::new(move |_: &FailStop| {
				counted.fetch_add(1, Ordering::SeqCst);
			}));
			setup.runtime = Some(runtime.handle().clone());
			let (node, _) = setup.build();
			let node = Arc::new(node);
			let mut peer = Setup::new(2);
			peer.listen = true;
			let (peer, peer_address) = peer.build();
			node.start().unwrap();
			peer.start().unwrap();
			node.connect(peer.node_id(), peer_address, false).unwrap();
			assert_eq!(node.list_peers().len(), 1);

			let (begun, cancellation_begun) = channel();
			*node.runtime.cancellation_begun.lock().unwrap() = Some(begun);
			let stopped = watch_stopped(&node);

			// Hold the only worker synchronously until the stop sequence waits on cancellation.
			let (entered, worker_held) = channel();
			let (release, released) = channel::<()>();
			let (status_tx, status) = channel();
			let status_node = Arc::clone(&node);
			runtime.spawn(async move {
				entered.send(()).unwrap();
				released.recv().unwrap();
				status_tx.send(status_node.status().is_running).unwrap();
			});
			worker_held.recv_timeout(DEADLINE).unwrap();

			fail_a_write(&node.fail_stop);
			assert_eq!(calls.load(Ordering::SeqCst), 1);
			cancellation_begun.recv_timeout(DEADLINE).unwrap();
			release.send(()).unwrap();

			assert_eq!(status.recv_timeout(DEADLINE), Ok(false));
			stopped.recv_timeout(DEADLINE).unwrap();
			assert!(node.list_peers().is_empty());
			assert_eq!(node.stop(), Err(Error::NotRunning));
			assert_eq!(node.start(), Err(Error::FailStopped));
			assert_eq!(calls.load(Ordering::SeqCst), 1);
			peer.stop().unwrap();
			done.send(()).unwrap();
		});
		finished.recv_timeout(DEADLINE).expect("the self-stop deadlocked");
	}

	#[test]
	fn an_event_queued_after_the_cause_never_holds_the_only_worker_from_the_self_stop() {
		let (done, finished) = channel();
		std::thread::spawn(move || {
			let runtime = tokio::runtime::Builder::new_multi_thread()
				.worker_threads(1)
				.enable_all()
				.build()
				.unwrap();
			let mut setup = Setup::new(140);
			setup.handler = Some(Box::new(|_: &FailStop| {}));
			setup.runtime = Some(runtime.handle().clone());
			let (node, _) = setup.build();
			let mut peer = Setup::new(142);
			peer.listen = true;
			let (peer, peer_address) = peer.build();
			node.start().unwrap();
			peer.start().unwrap();
			node.connect(peer.node_id(), peer_address, false).unwrap();
			node.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).unwrap();
			let payments = node.list_payments(None).unwrap().payments;
			let [refund] = payments.as_slice() else { panic!("{:?}", payments) };
			let release = gate_claim(&node);
			let stopped = watch_stopped(&node);

			// LDK queues PaymentFailed for the abandoned refund, which the handler now replays.
			fail_a_write(&node.fail_stop);
			node.channel_manager.abandon_payment(lightning::ln::channelmanager::PaymentId(
				refund.id.0,
			));
			release.send(()).unwrap();
			stopped.recv_timeout(DEADLINE).unwrap();
			assert_eq!(node.next_event(), None);
			assert_eq!(node.payment(&refund.id).unwrap().unwrap().status, crate::payment::PaymentStatus::Pending);
			peer.stop().unwrap();
			done.send(()).unwrap();
		});
		finished.recv_timeout(DEADLINE).expect("the self-stop never completed");
	}

	#[test]
	fn a_host_stop_after_the_cause_leaves_the_shutdown_to_the_stop_task() {
		let (node, _) = Setup::new(3).build();
		node.start().unwrap();
		let release = gate_claim(&node);
		let stopped = watch_stopped(&node);

		fail_a_write(&node.fail_stop);
		assert_eq!(node.stop(), Err(Error::NotRunning));
		assert!(node.status().is_running, "the stop task has not claimed the shutdown yet");

		release.send(()).unwrap();
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(!node.status().is_running);
		assert_eq!(node.start(), Err(Error::FailStopped));
	}

	#[test]
	fn a_fail_stop_mid_start_is_not_quiescent_until_the_stop_task_has_run() {
		let cell: Arc<Mutex<Option<Arc<FailStopCell>>>> = Arc::new(Mutex::new(None));
		let hooked = Arc::clone(&cell);
		let mut setup = Setup::new(160);
		setup.on_line = Some(Box::new(move |line: &str| {
			if line.starts_with("Starting up LDK Node") {
				if let Some(cell) = hooked.lock().unwrap().as_ref() {
					fail_a_write(cell);
				}
			}
		}));
		let (node, _) = setup.build();
		*cell.lock().unwrap() = Some(Arc::clone(&node.fail_stop));
		let release = gate_claim(&node);
		let stopped = watch_stopped(&node);

		assert_eq!(node.start(), Err(Error::FailStopped));
		assert!(!node.quiescent_for_lease_release());
		release.send(()).unwrap();
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(node.quiescent_for_lease_release());
	}

	#[test]
	fn a_fail_stop_before_start_is_not_quiescent_until_the_stop_task_has_run() {
		let (node, _) = Setup::new(161).build();
		assert!(node.quiescent_for_lease_release());
		let release = gate_claim(&node);
		let stopped = watch_stopped(&node);

		fail_a_write(&node.fail_stop);
		assert!(!node.quiescent_for_lease_release());
		release.send(()).unwrap();
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(node.quiescent_for_lease_release());
	}

	#[test]
	fn a_failed_start_and_a_clean_stop_report_quiescence() {
		let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let mut setup = Setup::new(162);
		setup.listen = true;
		setup.port = Some(taken.local_addr().unwrap().port());
		let (node, _) = setup.build();
		assert_eq!(node.start(), Err(Error::InvalidSocketAddress));
		assert!(node.quiescent_for_lease_release());

		drop(taken);
		node.start().unwrap();
		assert!(!node.quiescent_for_lease_release());
		assert_eq!(node.stop_with_quiescence(), Ok(true));
		assert!(node.quiescent_for_lease_release());
		assert_eq!(node.stop_with_quiescence(), Err(Error::NotRunning));
	}

	#[test]
	fn an_unquiescent_stop_stays_unquiescent_across_a_restart() {
		let (node, _) = Setup::new(163).build();
		node.start().unwrap();
		node.runtime.spawn_background_task(async { panic!("injected") });
		assert_eq!(node.stop_with_quiescence(), Ok(false));

		node.start().unwrap();
		assert_eq!(node.stop_with_quiescence(), Ok(false));
		assert!(!node.quiescent_for_lease_release());
	}

	#[test]
	fn a_cause_set_during_startup_refuses_the_start() {
		let cell: Arc<Mutex<Option<Arc<FailStopCell>>>> = Arc::new(Mutex::new(None));
		let hooked = Arc::clone(&cell);
		let calls = Arc::new(AtomicUsize::new(0));
		let counted = Arc::clone(&calls);
		let mut setup = Setup::new(4);
		setup.handler = Some(Box::new(move |_: &FailStop| {
			counted.fetch_add(1, Ordering::SeqCst);
		}));
		setup.on_line = Some(Box::new(move |line: &str| {
			if line.starts_with("Starting up LDK Node") {
				if let Some(cell) = hooked.lock().unwrap().as_ref() {
					fail_a_write(cell);
				}
			}
		}));
		let (node, _) = setup.build();
		*cell.lock().unwrap() = Some(Arc::clone(&node.fail_stop));
		let stopped = watch_stopped(&node);

		assert_eq!(node.start(), Err(Error::FailStopped));
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(!node.status().is_running);
		assert_eq!(node.start(), Err(Error::FailStopped));
		assert_eq!(calls.load(Ordering::SeqCst), 1);
	}

	#[test]
	fn a_panic_in_the_startup_log_after_the_cause_still_stops_the_node() {
		let cell: Arc<Mutex<Option<Arc<FailStopCell>>>> = Arc::new(Mutex::new(None));
		let hooked = Arc::clone(&cell);
		let mut setup = Setup::new(5);
		setup.on_line = Some(Box::new(move |line: &str| {
			if line == "Startup complete." {
				if let Some(cell) = hooked.lock().unwrap().as_ref() {
					fail_a_write(cell);
					panic!("log writer failed");
				}
			}
		}));
		let (node, _) = setup.build();
		*cell.lock().unwrap() = Some(Arc::clone(&node.fail_stop));
		let stopped = watch_stopped(&node);

		let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| node.start()));
		assert!(started.is_err());
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(!node.is_running.is_poisoned());
		assert!(!node.status().is_running);
		assert_eq!(node.start(), Err(Error::FailStopped));
	}

	#[test]
	fn a_healthy_drop_retires_the_stop_task() {
		let (node, _) = Setup::new(6).build();
		node.start().unwrap();
		node.stop().unwrap();
		node.start().unwrap();
		let peer_manager: Weak<PeerManager> = Arc::downgrade(&node.peer_manager);
		// An owner of the cell besides the node, so only the retirement ends the task's wait.
		let cell = Arc::clone(&node.fail_stop);
		drop(node);
		assert_eq!(peer_manager.strong_count(), 0);
		drop(cell);
	}

	#[cfg(feature = "storage-sqlite")]
	#[test]
	fn a_clean_stop_and_drop_checkpoints_sqlite_wal_before_returning() {
		let data_dir = crate::io::test_utils::random_storage_path();
		let _cleanup = crate::io::sqlite_store::TempDirGuard(data_dir.clone());
		let db_name = crate::io::sqlite_store::SQLITE_DB_FILE_NAME;
		let table_name = crate::io::sqlite_store::KV_TABLE_NAME;
		let store = crate::io::sqlite_store::SqliteStore::new(
			data_dir.clone(),
			Some(db_name.to_string()),
			Some(table_name.to_string()),
		)
		.unwrap();
		store.keep_data_dir_on_drop();

		let mut config = Config::default();
		config.network = bitcoin::Network::Testnet;
		config.listening_addresses = None;
		let mut builder = NodeBuilder::from_config(config);
		builder.set_chain_source_esplora(fake_esplora(), None);
		builder.set_log_facade_logger();
		let entropy = NodeEntropy::from_seed_bytes([166; 64]);
		let node = builder.build_with_store(entropy, store).unwrap();

		node.start().unwrap();
		let _ = invoice_from(&node);

		let db_path = data_dir.join(db_name);
		let wal_path = data_dir.join(format!("{db_name}-wal"));
		let shm_path = data_dir.join(format!("{db_name}-shm"));
		assert!(db_path.exists());
		assert!(wal_path.exists());
		assert!(shm_path.exists());

		node.stop().unwrap();
		let peer_manager: Weak<PeerManager> = Arc::downgrade(&node.peer_manager);
		let kv_store: Weak<DynStore> = Arc::downgrade(&node.kv_store);
		drop(node);

		assert_eq!(peer_manager.strong_count(), 0);
		assert_eq!(kv_store.strong_count(), 0);
		assert!(db_path.exists());
		assert!(!wal_path.exists());
		assert!(!shm_path.exists());

		let conn = sqlite_thin::Connection::open(&db_path).unwrap();
		let row_count: i64 = conn
			.query_row(&format!("SELECT COUNT(*) FROM {table_name}"), [], |r| r.get(0))
			.unwrap();
		assert!(row_count > 0);
	}

	#[test]
	fn a_cause_set_while_a_drop_stops_the_node_leaves_the_shutdown_to_the_stop_task() {
		let (entered_tx, entered) = channel();
		let (release_handler, handler_released) = channel::<()>();
		let gate = Mutex::new(Some((entered_tx, handler_released)));
		let mut setup = Setup::new(150);
		setup.handler = Some(Box::new(move |_: &FailStop| {
			if let Some((entered, released)) = gate.lock().unwrap().take() {
				entered.send(()).unwrap();
				let _ = released.recv();
			}
		}));
		let (node, _) = setup.build();
		node.start().unwrap();
		let stopped = watch_stopped(&node);
		let is_running = Arc::clone(&node.is_running);
		let cell = Arc::clone(&node.fail_stop);
		let (drop_arrived_tx, drop_arrived) = channel();
		let (release_drop, drop_released) = channel();
		*cell.hooks.before_drop_stop.lock().unwrap() = Some((drop_arrived_tx, drop_released));

		let dropping = std::thread::spawn(move || drop(node));
		drop_arrived.recv_timeout(DEADLINE).unwrap();
		// The cause is set while the drop waits, and the handler holds the wake back.
		let failing = {
			let cell = Arc::clone(&cell);
			std::thread::spawn(move || fail_a_write(&cell))
		};
		entered.recv_timeout(DEADLINE).unwrap();
		release_drop.send(()).unwrap();
		dropping.join().unwrap();

		release_handler.send(()).unwrap();
		failing.join().unwrap();
		stopped.recv_timeout(DEADLINE).expect("the stop task was retired");
		assert!(!*is_running.read().unwrap());
		drop(cell);
	}

	#[test]
	fn a_fail_stopped_drop_leaves_the_shutdown_to_the_paused_stop_task() {
		let (node, _) = Setup::new(7).build();
		node.start().unwrap();
		let release = gate_claim(&node);
		let stopped = watch_stopped(&node);
		let is_running = Arc::clone(&node.is_running);
		let peer_manager: Weak<PeerManager> = Arc::downgrade(&node.peer_manager);

		fail_a_write(&node.fail_stop);
		drop(node);
		assert!(*is_running.read().unwrap(), "the drop must not stop the node itself");
		assert!(peer_manager.strong_count() > 0);

		release.send(()).unwrap();
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(!*is_running.read().unwrap());
		wait_until("the stop task exits", || peer_manager.strong_count() == 0);
	}

	#[test]
	fn a_send_after_a_removal_begins_above_its_tombstone() {
		use crate::payment::store::{PaymentStatus, StoredPaymentDetails};

		let (payee, _) = Setup::new(10).build();
		payee.start().unwrap();
		let (node, _) = Setup::new(11).build();
		node.start().unwrap();
		for (removed_at, next) in [(Some(1), 2), (None, 1)] {
			let invoice = invoice_from(&payee);
			let hash = invoice.payment_hash();
			let id = PaymentId(hash.0);
			let kind = PaymentKind::Bolt11 {
				hash,
				preimage: None,
				secret: None,
				counterparty_skimmed_fee_msat: None,
			};
			let details = PaymentDetails::new(
				id,
				kind,
				Some(10_000),
				None,
				PaymentDirection::Outbound,
				PaymentStatus::Succeeded,
			);
			let stored = StoredPaymentDetails {
				attempt: removed_at,
				..StoredPaymentDetails::new_unemitted(details)
			};
			node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();
			node.remove_payment(&id).unwrap();

			let _ = node.bolt11_payment().send(&invoice, None);
			let stored =
				node.runtime.block_on(node.payment_store.get_stored(&id)).unwrap().unwrap();
			assert_eq!(stored.attempt, Some(next));
		}
	}

	#[test]
	fn a_send_ldk_would_refuse_writes_nothing() {
		use std::num::NonZeroU64;

		use lightning::offers::offer::{OfferBuilder, Quantity};

		let (payee, _) = Setup::new(12).build();
		let (node, _) = Setup::new(13).build();
		node.start().unwrap();
		let offer = |quantity| {
			OfferBuilder::new(payee.node_id())
				.chain(bitcoin::Network::Testnet)
				.amount_msats(1_000)
				.supported_quantity(quantity)
		};
		let bounded = Quantity::Bounded(NonZeroU64::new(3).unwrap());
		let expired = offer(Quantity::One).absolute_expiry(Duration::from_secs(1)).build().unwrap();
		let mainnet = OfferBuilder::new(payee.node_id()).amount_msats(1_000).build().unwrap();
		let bolt12 = node.bolt12_payment();
		assert_eq!(
			bolt12.send(&expired, None, None, None),
			Err(Error::InvoiceRequestCreationFailed)
		);
		assert_eq!(
			bolt12.send_using_amount(&expired, 1_000, None, None, None),
			Err(Error::InvoiceRequestCreationFailed)
		);
		assert_eq!(bolt12.send(&mainnet, None, None, None), Err(Error::InvalidNetwork));
		let three = offer(bounded).build().unwrap();
		assert_eq!(bolt12.send(&three, Some(4), None, None), Err(Error::InvalidQuantity));
		assert_eq!(
			bolt12.send_using_amount(&three, 2_999, Some(3), None, None),
			Err(Error::InvalidAmount)
		);
		let open = OfferBuilder::new(payee.node_id()).chain(bitcoin::Network::Testnet).build();
		assert_eq!(
			bolt12.send_using_amount(&open.unwrap(), u64::MAX, None, None, None),
			Err(Error::InvalidAmount)
		);
		// LDK requests one item for an offer that expects a quantity, so none is not refused.
		assert_ne!(bolt12.send(&three, None, None, None), Err(Error::InvalidQuantity));

		let custom_tlvs = vec![CustomTlvRecord { type_num: 5, value: vec![1] }];
		assert_eq!(
			node.spontaneous_payment().send_with_custom_tlvs(
				1_000,
				payee.node_id(),
				None,
				custom_tlvs
			),
			Err(Error::InvalidCustomTlvs)
		);

		// Only the send that passed the checks may have written a record.
		let payments = node.list_payments(None).unwrap().payments;
		let others: Vec<_> = payments
			.iter()
			.filter(|p| {
				!matches!(p.kind, PaymentKind::Bolt12Offer { offer_id, quantity: None, .. }
					if offer_id == three.id())
			})
			.collect();
		assert!(others.is_empty(), "{:?}", others);
	}

	/// What each call that hands LDK a splice contribution returns.
	fn splices(
		node: &Node, counterparty: PublicKey, address: &Address,
	) -> Vec<Result<SpliceContribution, Error>> {
		let (channel, id) = (UserChannelId(1), UserSpliceId(1));
		vec![
			node.splice_out(&channel, counterparty, address, 10_000, None, None, id),
			node.splice_out_max(&channel, counterparty, address, None, None, id),
			node.bump_channel_funding_fee(&channel, counterparty, None, None, None),
			node.splice_in(&channel, counterparty, 10_000, None, None, id),
			node.splice_in_with_all(&channel, counterparty, None, None, Vec::new(), id),
			node.splice_in_with_inputs(&channel, counterparty, Vec::new(), None, None, None, id),
		]
	}

	#[test]
	fn a_splice_is_refused_with_the_fail_stop_after_the_node_stopped() {
		let (node, _) = Setup::new(150).build();
		node.start().unwrap();
		let address = node.onchain_payment().new_address().unwrap();
		let stopped = watch_stopped(&node);
		fail_a_write(&node.fail_stop);
		stopped.recv_timeout(DEADLINE).unwrap();
		assert!(!node.status().is_running);
		assert_eq!(splices(&node, node.node_id(), &address), vec![Err(Error::FailStopped); 6]);
	}

	#[test]
	fn a_contribution_that_waits_while_the_node_fail_stops_never_reaches_ldk() {
		let (node, _) = Setup::new(151).build();
		let hand_over = |node: &Node| {
			let output = bitcoin::TxOut {
				value: Amount::from_sat(10_000),
				script_pubkey: bitcoin::ScriptBuf::new(),
			};
			let contribution =
				wallet::test_utils::test_funding_contribution_with_outputs(200, 253, &[output]);
			let channel_id = lightning::ln::types::ChannelId([1; 32]);
			let id = Some(UserSpliceId(1));
			node.contribute_splice(None, &channel_id, node.node_id(), contribution, id, "splice")
		};
		// LDK knows no such channel.
		assert_eq!(hand_over(&node), Err(Error::ChannelSplicingFailed));

		let held = node.runtime.block_on(node.wallet.begin_hand_over()).ok().unwrap();
		let begun = node.fail_stop.hooks.hand_overs.load(Ordering::SeqCst);
		std::thread::scope(|scope| {
			let waiting = scope.spawn(|| hand_over(&node));
			wait_until("the contribution waits", || {
				node.fail_stop.hooks.hand_overs.load(Ordering::SeqCst) > begun
			});
			fail_a_write(&node.fail_stop);
			drop(held);
			assert_eq!(waiting.join().unwrap(), Err(Error::FailStopped));
		});
	}

	#[test]
	fn a_fail_stopped_node_refuses_every_send() {
		let (payee, _) = Setup::new(8).build();
		payee.start().unwrap();
		let invoice = invoice_from(&payee);
		let (node, _) = Setup::new(9).build();
		node.start().unwrap();
		let address = node.onchain_payment().new_address().unwrap();

		fail_a_write(&node.fail_stop);
		assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::FailStopped));
		assert_eq!(
			node.bolt11_payment().send_using_amount(&invoice, 20_000, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.bolt11_payment().send_using_amount_underpaying(&invoice, 5_000, None),
			Err(Error::FailStopped)
		);
		let offer = lightning::offers::offer::OfferBuilder::new(payee.node_id())
			.chain(bitcoin::Network::Testnet)
			.build()
			.unwrap();
		assert_eq!(node.bolt12_payment().send(&offer, None, None, None), Err(Error::FailStopped));
		assert_eq!(
			node.bolt12_payment().send_using_amount(&offer, 10_000, None, None, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.bolt12_payment().initiate_refund(10_000, 3600, None, None, None),
			Err(Error::FailStopped)
		);
		let spontaneous = node.spontaneous_payment();
		let payee_id = payee.node_id();
		let preimage = PaymentPreimage([3; 32]);
		assert_eq!(spontaneous.send(10_000, payee_id, None), Err(Error::FailStopped));
		assert_eq!(
			spontaneous.send_with_custom_tlvs(10_000, payee_id, None, Vec::new()),
			Err(Error::FailStopped)
		);
		assert_eq!(
			spontaneous.send_with_preimage(10_000, payee_id, preimage, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			spontaneous.send_with_preimage_and_custom_tlvs(
				10_000,
				payee_id,
				Vec::new(),
				preimage,
				None
			),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().send_to_address(&address, 10_000, None, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().send_all_to_address(&address, false, None, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().bump_fee_rbf(PaymentId([1; 32]), None),
			Err(Error::FailStopped)
		);
		let op_id = OnchainOperationId { payment_id: PaymentId([1; 32]), version: 0 };
		assert_eq!(
			node.onchain_payment().prepare_send_to_address(op_id, &address, 10_000, None, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().prepare_send_all_to_address(op_id, &address, None, None),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().prepare_bump_fee_rbf(
				op_id,
				vec![<bitcoin::Txid as bitcoin::hashes::Hash>::from_byte_array([1; 32])],
				&address,
				10_000,
				maybe_wrap(bitcoin::FeeRate::from_sat_per_kwu(500)),
				None,
			),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.onchain_payment().broadcast_prepared_onchain_tx(op_id),
			Err(Error::FailStopped)
		);
		assert_eq!(
			node.bump_splice_out_fee(
				&UserChannelId(1),
				payee_id,
				Vec::new(),
				maybe_wrap(bitcoin::FeeRate::from_sat_per_kwu(500)),
				UserSpliceId(1),
			),
			Err(Error::FailStopped)
		);
		assert_eq!(node.onchain_payment().prepared_onchain_tx(op_id), Ok(None));
		assert_eq!(node.remove_payment(&PaymentId([1; 32])), Err(Error::FailStopped));
		assert_eq!(splices(&node, payee_id, &address), vec![Err(Error::FailStopped); 6]);
		#[cfg(feature = "unified-payments")]
		{
			let unified = node.unified_payment();
			let uri = format!("bitcoin:{}?lightning={}", address, invoice);
			let sent = node.runtime.block_on(unified.send(&uri, None, None));
			assert_eq!(sent.map(|_| ()), Err(Error::FailStopped));
			let hrn = node.runtime.block_on(unified.send("\u{20bf}alice@example.com", None, None));
			assert_eq!(hrn.map(|_| ()), Err(Error::FailStopped));
		}
		payee.stop().unwrap();
	}

	#[cfg(feature = "unified-payments")]
	struct UnifiedTwice {
		healthy: Result<(), Error>,
		poisoned: Result<(), Error>,
		bolt11_ran_healthy: bool,
		bolt11_ran_poisoned: bool,
	}

	/// Sends to `uri` from a new node, healthy and then with the cause set right after the first
	/// method returns.
	#[cfg(feature = "unified-payments")]
	fn unified_twice(
		seed: u8, uri: impl Fn(&bitcoin::Address) -> String, invoice: &Bolt11Invoice,
	) -> UnifiedTwice {
		let (node, _) = Setup::new(seed).build();
		node.start().unwrap();
		let address = node.onchain_payment().new_address().unwrap();
		let uri = uri(&address);
		let unified = node.unified_payment();
		let healthy = node.runtime.block_on(unified.send(&uri, None, None)).map(|_| ());

		let record = PaymentId(invoice.payment_hash().0);
		let stored = || node.runtime.block_on(node.payment_store.get_stored(&record)).unwrap();
		let before = stored();
		node.fail_stop.hooks.fail_after_unified_method.store(true, Ordering::SeqCst);
		let poisoned = node.runtime.block_on(unified.send(&uri, None, None)).map(|_| ());
		assert!(node.fail_stop().is_some());
		UnifiedTwice {
			healthy,
			poisoned,
			bolt11_ran_healthy: before.is_some(),
			bolt11_ran_poisoned: stored() != before,
		}
	}

	#[cfg(feature = "unified-payments")]
	#[test]
	fn a_unified_send_never_falls_through_after_the_cause() {
		let (payee, _) = Setup::new(10).build();
		payee.start().unwrap();
		let invoice = invoice_from(&payee);

		// With no channel BOLT11 fails, and a healthy send falls through to the chain, where the
		// node cannot build the transaction. Once the cause is set, BOLT11's error is returned.
		let uri = |address: &bitcoin::Address| {
			format!("bitcoin:{}?amount=0.0000001&lightning={}", address, invoice)
		};
		let sent = unified_twice(11, uri, &invoice);
		assert_eq!(sent.healthy, Err(Error::OnchainTxCreationFailed));
		assert_eq!(sent.poisoned, Err(Error::RouteNotFound));

		// BOLT 12 runs first, and fails to request an invoice from a payee it cannot reach. A
		// healthy send then tries BOLT11 and the chain; once the cause is set, neither runs.
		let offer = lightning::offers::offer::OfferBuilder::new(payee.node_id())
			.chain(bitcoin::Network::Testnet)
			.amount_msats(10_000)
			.build()
			.unwrap();
		let uri = |address: &bitcoin::Address| {
			format!("bitcoin:{}?amount=0.0000001&lightning={}&lno={}", address, invoice, offer)
		};
		let sent = unified_twice(12, uri, &invoice);
		assert_eq!(sent.healthy, Err(Error::OnchainTxCreationFailed));
		assert!(sent.bolt11_ran_healthy);
		assert_eq!(sent.poisoned, Err(Error::InvoiceRequestCreationFailed));
		assert!(!sent.bolt11_ran_poisoned);
		payee.stop().unwrap();
	}

	#[test]
	fn corrupt_payment_record_is_scoped_to_payment_record_and_inbound_lookup() {
		use lightning::util::persist::KVStore;
		use lightning_types::payment::PaymentPreimage;

		use crate::event::tests::SharedBarrierTestStore;
		use crate::io::{
			INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE as INDEX_NS,
			INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE as INDEX_SUB,
			PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE as PAYMENTS_NS,
			PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE as PAYMENTS_SUB,
		};

		let (payee, _) = Setup::new(40).build();
		payee.start().unwrap();
		let store = SharedBarrierTestStore::new();
		let mut setup = Setup::new(41);
		setup.store = Some(store.clone());
		let (node, _) = setup.build();
		node.start().unwrap();

		let write_raw = |ns: &'static str, sub: &'static str, key: &str, bytes: Vec<u8>| {
			let key = key.to_string();
			node.runtime.block_on(KVStore::write(&*store.inner, ns, sub, &key, bytes)).unwrap();
		};
		let remove_raw = |ns: &'static str, sub: &'static str, key: &str| {
			let key = key.to_string();
			node.runtime.block_on(KVStore::remove(&*store.inner, ns, sub, &key, false)).unwrap();
		};

		let invalid_id = PaymentId([0x12; 32]);
		let invalid_key = hex_utils::to_string(&invalid_id.0);
		write_raw(PAYMENTS_NS, PAYMENTS_SUB, &invalid_key, vec![0x01]);
		store.fail_read(PAYMENTS_NS, &invalid_key, io::ErrorKind::InvalidData);
		assert_eq!(node.payment_record(&invalid_id), Err(Error::CorruptPaymentRecord));
		assert_eq!(node.payment(&invalid_id), Err(Error::PersistenceFailed));
		assert_eq!(node.list_payments(None).map(|_| ()), Err(Error::PersistenceFailed));
		assert_eq!(node.remove_payment(&invalid_id), Err(Error::PersistenceFailed));
		assert_eq!(
			node.bolt11_payment().claim_for_id(invalid_id, PaymentPreimage([0; 32])),
			Err(Error::PersistenceFailed)
		);
		assert_eq!(
			node.runtime.block_on(node.payment_store.get_stored(&invalid_id)),
			Err(Error::PersistenceFailed)
		);
		remove_raw(PAYMENTS_NS, PAYMENTS_SUB, &invalid_key);
		store.reset_faults();

		let bad_id = PaymentId([0x11; 32]);
		let bad_key = hex_utils::to_string(&bad_id.0);
		write_raw(PAYMENTS_NS, PAYMENTS_SUB, &bad_key, vec![0xff; 4]);
		assert_eq!(node.payment_record(&bad_id), Err(Error::CorruptPaymentRecord));
		assert_eq!(node.payment(&bad_id), Err(Error::PersistenceFailed));
		assert_eq!(node.list_payments(None).map(|_| ()), Err(Error::PersistenceFailed));
		assert_eq!(node.remove_payment(&bad_id), Err(Error::PersistenceFailed));
		assert_eq!(
			node.bolt11_payment().claim_for_id(bad_id, PaymentPreimage([0; 32])),
			Err(Error::PersistenceFailed)
		);
		assert_eq!(
			node.runtime.block_on(node.payment_store.get_stored(&bad_id)),
			Err(Error::PersistenceFailed)
		);

		let invoice = invoice_from(&payee);
		let legacy_id = PaymentId(invoice.payment_hash().0);
		let legacy_key = hex_utils::to_string(&legacy_id.0);
		write_raw(PAYMENTS_NS, PAYMENTS_SUB, &legacy_key, vec![0x01, 0x02]);
		assert_eq!(node.payment_record(&legacy_id), Err(Error::CorruptPaymentRecord));
		assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::PersistenceFailed));

		let invalid_invoice = invoice_from(&payee);
		let invalid_invoice_key = hex_utils::to_string(&invalid_invoice.payment_hash().0);
		store.fail_read(PAYMENTS_NS, &invalid_invoice_key, io::ErrorKind::InvalidData);
		assert_eq!(
			node.bolt11_payment().send(&invalid_invoice, None),
			Err(Error::PersistenceFailed)
		);
		store.reset_faults();

		let other_id = PaymentId([0x13; 32]);
		let other_key = hex_utils::to_string(&other_id.0);
		store.fail_read(PAYMENTS_NS, &other_key, io::ErrorKind::Other);
		assert_eq!(node.payment_record(&other_id), Err(Error::PersistenceFailed));
		store.reset_faults();

		let bad_index_hash = PaymentHash([0x21; 32]);
		let bad_index_key = hex_utils::to_string(&bad_index_hash.0);
		write_raw(INDEX_NS, INDEX_SUB, &bad_index_key, vec![1, 2, 3]);
		assert_eq!(node.inbound_payment_by_hash(&bad_index_hash), Err(Error::CorruptPaymentRecord));

		let invalid_index_hash = PaymentHash([0x22; 32]);
		let invalid_index_key = hex_utils::to_string(&invalid_index_hash.0);
		store.fail_read(INDEX_NS, &invalid_index_key, io::ErrorKind::InvalidData);
		assert_eq!(
			node.inbound_payment_by_hash(&invalid_index_hash),
			Err(Error::CorruptPaymentRecord)
		);
		store.reset_faults();

		let bad_indexed_hash = PaymentHash([0x23; 32]);
		let bad_indexed_id = PaymentId([0x24; 32]);
		write_raw(
			INDEX_NS,
			INDEX_SUB,
			&hex_utils::to_string(&bad_indexed_hash.0),
			bad_indexed_id.0.to_vec(),
		);
		write_raw(PAYMENTS_NS, PAYMENTS_SUB, &hex_utils::to_string(&bad_indexed_id.0), vec![0xff]);
		assert_eq!(
			node.inbound_payment_by_hash(&bad_indexed_hash),
			Err(Error::CorruptPaymentRecord)
		);

		let invalid_indexed_hash = PaymentHash([0x25; 32]);
		let invalid_indexed_id = PaymentId([0x26; 32]);
		write_raw(
			INDEX_NS,
			INDEX_SUB,
			&hex_utils::to_string(&invalid_indexed_hash.0),
			invalid_indexed_id.0.to_vec(),
		);
		store.fail_read(
			PAYMENTS_NS,
			&hex_utils::to_string(&invalid_indexed_id.0),
			io::ErrorKind::InvalidData,
		);
		assert_eq!(
			node.inbound_payment_by_hash(&invalid_indexed_hash),
			Err(Error::CorruptPaymentRecord)
		);
		store.reset_faults();

		let bad_legacy_hash = PaymentHash([0x27; 32]);
		write_raw(PAYMENTS_NS, PAYMENTS_SUB, &hex_utils::to_string(&bad_legacy_hash.0), vec![0xee]);
		assert_eq!(
			node.inbound_payment_by_hash(&bad_legacy_hash),
			Err(Error::CorruptPaymentRecord)
		);

		let invalid_legacy_hash = PaymentHash([0x28; 32]);
		store.fail_read(
			PAYMENTS_NS,
			&hex_utils::to_string(&invalid_legacy_hash.0),
			io::ErrorKind::InvalidData,
		);
		assert_eq!(
			node.inbound_payment_by_hash(&invalid_legacy_hash),
			Err(Error::CorruptPaymentRecord)
		);
		store.reset_faults();

		let other_index_hash = PaymentHash([0x29; 32]);
		store.fail_read(INDEX_NS, &hex_utils::to_string(&other_index_hash.0), io::ErrorKind::Other);
		assert_eq!(node.inbound_payment_by_hash(&other_index_hash), Err(Error::PersistenceFailed));
		store.reset_faults();

		let other_indexed_hash = PaymentHash([0x2a; 32]);
		let other_indexed_id = PaymentId([0x2b; 32]);
		write_raw(
			INDEX_NS,
			INDEX_SUB,
			&hex_utils::to_string(&other_indexed_hash.0),
			other_indexed_id.0.to_vec(),
		);
		store.fail_read(
			PAYMENTS_NS,
			&hex_utils::to_string(&other_indexed_id.0),
			io::ErrorKind::Other,
		);
		assert_eq!(
			node.inbound_payment_by_hash(&other_indexed_hash),
			Err(Error::PersistenceFailed)
		);
		store.reset_faults();

		let other_legacy_hash = PaymentHash([0x2c; 32]);
		store.fail_read(
			PAYMENTS_NS,
			&hex_utils::to_string(&other_legacy_hash.0),
			io::ErrorKind::Other,
		);
		assert_eq!(node.inbound_payment_by_hash(&other_legacy_hash), Err(Error::PersistenceFailed));
		store.reset_faults();

		let unknown_hash = PaymentHash([0x2d; 32]);
		let batch = [bad_index_hash, unknown_hash, bad_indexed_hash];
		assert_eq!(
			node.inbound_payments_by_hash(&batch),
			Ok(vec![
				InboundPaymentBatchItem::CorruptRecord,
				InboundPaymentBatchItem::Lookup(InboundPaymentLookup::None),
				InboundPaymentBatchItem::CorruptRecord,
			])
		);
		store.fail_read(PAYMENTS_NS, &hex_utils::to_string(&unknown_hash.0), io::ErrorKind::Other);
		assert_eq!(node.inbound_payments_by_hash(&batch), Err(Error::PersistenceFailed));
		store.reset_faults();

		node.stop().unwrap();
		payee.stop().unwrap();
	}

	/// A send's reservation, end to end on a started node whose sends fail routing at once.
	mod reservations {
		use std::panic::AssertUnwindSafe;

		use lightning::events::PaymentFailureReason;

		use lightning::util::persist::KVStore;
		use lightning::util::ser::Readable;

		use super::*;
		use crate::data_store::StorableObjectId;
		use crate::event::tests::{Fault, KvCall, SharedBarrierTestStore};
		use crate::fail_stop::FailStopCause;
		use crate::io::PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE as PAYMENTS;
		use crate::payment::reservation::{
			ReservationEntry, OUTBOUND_RESERVATIONS_PRIMARY_NAMESPACE as RESERVATIONS,
		};
		use crate::payment::store::{
			FailureProvenance, PaymentDetails, PaymentDirection, PaymentKind, PaymentStatus,
			StoredPaymentDetails,
		};

		struct Pair {
			payee: Node,
			node: Arc<Node>,
			store: SharedBarrierTestStore,
		}

		fn pair_with(seed: u8, handler: Option<Box<dyn Fn(&FailStop) + Send + Sync>>) -> Pair {
			let (payee, _) = Setup::new(seed).build();
			payee.start().unwrap();
			let store = SharedBarrierTestStore::new();
			let mut setup = Setup::new(seed.wrapping_add(1));
			setup.store = Some(store.clone());
			setup.handler = handler;
			let (node, _) = setup.build();
			node.start().unwrap();
			Pair { payee, node: Arc::new(node), store }
		}

		fn pair(seed: u8) -> Pair {
			pair_with(seed, None)
		}

		fn record_id(invoice: &Bolt11Invoice) -> PaymentId {
			PaymentId(invoice.payment_hash().0)
		}

		fn runtime() -> tokio::runtime::Runtime {
			tokio::runtime::Builder::new_current_thread().build().unwrap()
		}

		/// What the next build would load: the persisted record's attempt and status, and the
		/// persisted entry's attempt. Takes no lock, so it reads past a paused mutation.
		fn stored(
			store: &SharedBarrierTestStore, id: PaymentId,
		) -> (Option<(Option<u32>, PaymentStatus)>, Option<u32>) {
			let runtime = runtime();
			let read = |namespace: &str| {
				let key = id.encode_to_hex_str();
				match runtime.block_on(store.inner.read(namespace, "", &key)) {
					Ok(bytes) => Some(bytes),
					Err(e) if e.kind() == io::ErrorKind::NotFound => None,
					Err(e) => panic!("reading {}/{}: {}", namespace, key, e),
				}
			};
			let record = read(PAYMENTS).map(|bytes| {
				let record = StoredPaymentDetails::read(&mut &bytes[..]).unwrap();
				(record.attempt, record.details.status)
			});
			let entry = read(RESERVATIONS)
				.map(|bytes| ReservationEntry::read(&mut &bytes[..]).unwrap().attempt);
			(record, entry)
		}

		fn hand_offs(node: &Node) -> usize {
			node.fail_stop.hooks.hand_offs.load(Ordering::SeqCst)
		}

		/// Drains the queue and returns the `PaymentFailed` events in it.
		fn failures(node: &Node) -> Vec<(PaymentId, Option<PaymentFailureReason>)> {
			let mut failures = Vec::new();
			while let Some(event) = node.next_event() {
				if let Event::PaymentFailed { payment_id, reason, .. } = event {
					failures.push((payment_id, reason));
				}
				node.event_handled().unwrap();
			}
			failures
		}

		fn gate(slot: &std::sync::Mutex<Option<crate::fail_stop::Gate>>) -> crate::fail_stop::Gate {
			let gate = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
			*slot.lock().unwrap() = Some(gate.clone());
			gate
		}

		fn arrive(node: &Node, gate: &crate::fail_stop::Gate) {
			node.runtime.block_on(async {
				tokio::time::timeout(DEADLINE, gate.0.notified()).await.expect("never arrived")
			});
		}

		fn send_in_thread(
			node: &Arc<Node>, invoice: &Bolt11Invoice,
		) -> std::thread::JoinHandle<Result<PaymentId, Error>> {
			let node = Arc::clone(node);
			let invoice = invoice.clone();
			std::thread::spawn(move || node.bolt11_payment().send(&invoice, None))
		}

		fn operation(node: &Node) -> Option<FailStopOperation> {
			node.fail_stop().map(|stop| stop.operation)
		}

		#[test]
		fn a_refused_hand_off_writes_failed_publishes_and_ends_its_entry() {
			let Pair { payee, node, store } = pair(20);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);

			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Failed)), None));
			assert_eq!(failures(&node), vec![(id, Some(PaymentFailureReason::RouteNotFound))]);
			let recorded = FailureProvenance::Recorded(Some(PaymentFailureReason::RouteNotFound));
			assert_eq!(node.payment_record(&id).unwrap().unwrap().failure, Some(recorded));

			// The retry takes the next attempt, and LDK never saw it either.
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Failed)), None));
			assert_eq!(failures(&node), vec![(id, Some(PaymentFailureReason::RouteNotFound))]);
			assert_eq!(hand_offs(&node), 2);
			assert!(node.channel_manager.list_recent_payments().is_empty());
			assert!(node.fail_stop().is_none());
		}

		#[test]
		fn a_reservation_whose_write_fails_hands_nothing_to_ldk() {
			let cases = [
				(RESERVATIONS, Fault::BeforeCommit, FailStopOperation::IndexWrite, (None, None)),
				(RESERVATIONS, Fault::AfterCommit, FailStopOperation::IndexWrite, (None, Some(1))),
				(PAYMENTS, Fault::BeforeCommit, FailStopOperation::ReserveWrite, (None, Some(1))),
				(
					PAYMENTS,
					Fault::AfterCommit,
					FailStopOperation::ReserveWrite,
					(Some((Some(1), PaymentStatus::Pending)), Some(1)),
				),
			];
			for (seed, (namespace, fault, failed, left)) in (30..).step_by(2).zip(cases) {
				let Pair { payee, node, store } = pair(seed);
				let invoice = invoice_from(&payee);
				store.fail(namespace, KvCall::Write, fault);
				assert_eq!(
					node.bolt11_payment().send(&invoice, None),
					Err(Error::PersistenceFailed)
				);
				assert_eq!(operation(&node), Some(failed));
				assert_eq!(hand_offs(&node), 0);
				store.reset_faults();
				assert_eq!(stored(&store, record_id(&invoice)), left);
				assert!(node.channel_manager.list_recent_payments().is_empty());
				assert!(failures(&node).is_empty());
			}
		}

		#[test]
		fn a_hand_off_ldk_refuses_as_a_duplicate_keeps_pending_and_ends_its_entry() {
			let Pair { node, store, .. } = pair(102);
			let mut peer = Setup::new(104);
			peer.listen = true;
			let (peer, peer_address) = peer.build();
			peer.start().unwrap();
			node.connect(peer.node_id(), peer_address, false).unwrap();
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let refunding = {
				let node = Arc::clone(&node);
				std::thread::spawn(move || {
					node.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).map(|_| ())
				})
			};
			arrive(&node, &reserved);
			let pending = node.list_payments(None).unwrap().payments;
			let [reserved_record] = pending.as_slice() else { panic!("{:?}", pending) };
			assert_eq!(reserved_record.status, PaymentStatus::Pending);
			let id = reserved_record.id;
			let expiry = std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap() + Duration::from_secs(3600);
			node.channel_manager
				.create_refund_builder(
					1_000,
					expiry,
					id,
					lightning::ln::outbound_payment::Retry::Attempts(0),
					lightning::routing::router::RouteParametersConfig::default(),
				)
				.unwrap();
			reserved.1.notify_one();
			assert_eq!(refunding.join().unwrap(), Err(Error::DuplicatePayment));
			assert_eq!(stored(&store, id), (Some((Some(0), PaymentStatus::Pending)), None));
			assert!(node.fail_stop().is_none());
			assert!(failures(&node).is_empty());
		}

		#[test]
		fn a_refund_abandoned_after_its_hand_off_is_released_by_ldks_failure_alone() {
			let Pair { node, store, .. } = pair(130);
			let mut peer = Setup::new(132);
			peer.listen = true;
			let (peer, peer_address) = peer.build();
			peer.start().unwrap();
			node.connect(peer.node_id(), peer_address, false).unwrap();
			node.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).unwrap();
			let payments = node.list_payments(None).unwrap().payments;
			let [refund] = payments.as_slice() else { panic!("{:?}", payments) };
			let id = refund.id;

			assert_eq!(node.bolt12_payment().abandon_refund(id), Error::RefundCreationFailed);
			let event = (0..500)
				.find_map(|_| {
					node.next_event().or_else(|| {
						std::thread::sleep(Duration::from_millis(10));
						None
					})
				})
				.expect("LDK fails the abandoned refund");
			match event {
				Event::PaymentFailed { payment_id, payment_hash: None, reason } => {
					assert_eq!(payment_id, id);
					assert_eq!(reason, Some(PaymentFailureReason::UserAbandoned));
				},
				other => panic!("{:?}", other),
			}
			node.event_handled().unwrap();
			assert_eq!(stored(&store, id), (Some((Some(0), PaymentStatus::Failed)), None));
			assert!(failures(&node).is_empty());
			assert!(node.channel_manager.list_recent_payments().is_empty());
			assert!(node.fail_stop().is_none());
		}

		/// Runs `call` on the only worker of the node's runtime while a send is paused inside its
		/// record write. The task spawns the release of that write, then calls without yielding.
		fn on_the_only_worker_during_a_send<T: Send + 'static>(
			seed: u8, call: fn(&Node) -> T,
		) -> (T, Result<PaymentId, Error>) {
			let (done, finished) = channel();
			std::thread::spawn(move || {
				let runtime = tokio::runtime::Builder::new_multi_thread()
					.worker_threads(1)
					.enable_all()
					.build()
					.unwrap();
				let (payee, _) = Setup::new(seed).build();
				payee.start().unwrap();
				let store = SharedBarrierTestStore::new();
				let mut setup = Setup::new(seed.wrapping_add(1));
				setup.store = Some(store.clone());
				setup.runtime = Some(runtime.handle().clone());
				let (node, _) = setup.build();
				let node = Arc::new(node);
				node.start().unwrap();
				let invoice = invoice_from(&payee);

				let paused = store.gate(PAYMENTS, KvCall::Write);
				let sending = send_in_thread(&node, &invoice);
				arrive(&node, &paused);

				let (released_tx, released) = channel();
				let (called_tx, called) = channel();
				let caller = Arc::clone(&node);
				runtime.spawn(async move {
					let release = Arc::clone(&paused.1);
					tokio::spawn(async move {
						release.notify_one();
						released_tx.send(()).unwrap();
					});
					called_tx.send(call(&caller)).unwrap();
				});
				released.recv_timeout(DEADLINE).expect("the release never ran");
				let outcome = called.recv_timeout(DEADLINE).expect("the call never returned");
				let sent = sending.join().unwrap();
				let _ = node.stop();
				payee.stop().unwrap();
				done.send((outcome, sent)).unwrap();
			});
			finished.recv_timeout(DEADLINE).expect("a lifecycle call waited for the send")
		}

		#[test]
		fn a_lifecycle_call_on_the_only_worker_never_waits_for_a_send() {
			let (stopped, sent) = on_the_only_worker_during_a_send(136, |node| node.stop());
			assert_eq!(stopped, Ok(()));
			assert_eq!(sent, Err(Error::RouteNotFound));

			let (started, sent) = on_the_only_worker_during_a_send(138, |node| node.start());
			assert_eq!(started, Err(Error::AlreadyRunning));
			assert_eq!(sent, Err(Error::RouteNotFound));
		}

		#[test]
		fn every_send_entry_point_reserves_before_its_hand_off() {
			type SendFn = Box<dyn Fn(&Node, &Node) -> Result<(), Error>>;
			let offer = |payee: &Node| {
				lightning::offers::offer::OfferBuilder::new(payee.node_id())
					.chain(bitcoin::Network::Testnet)
					.amount_msats(1_000)
					.build()
					.unwrap()
			};
			let tlvs = || vec![CustomTlvRecord { type_num: 65_537, value: vec![1] }];
			let sends: Vec<SendFn> = vec![
				Box::new(|node, payee| {
					node.bolt11_payment().send(&invoice_from(payee), None).map(|_| ())
				}),
				Box::new(|node, payee| {
					node.bolt11_payment()
						.send_using_amount(&invoice_from(payee), 20_000, None)
						.map(|_| ())
				}),
				Box::new(|node, payee| {
					node.bolt11_payment()
						.send_using_amount_underpaying(&invoice_from(payee), 5_000, None)
						.map(|_| ())
				}),
				Box::new(|node, payee| {
					node.spontaneous_payment().send(1_000, payee.node_id(), None).map(|_| ())
				}),
				Box::new(move |node, payee| {
					node.spontaneous_payment()
						.send_with_custom_tlvs(1_000, payee.node_id(), None, tlvs())
						.map(|_| ())
				}),
				Box::new(|node, payee| {
					node.spontaneous_payment()
						.send_with_preimage(1_000, payee.node_id(), PaymentPreimage([3; 32]), None)
						.map(|_| ())
				}),
				Box::new(move |node, payee| {
					node.spontaneous_payment()
						.send_with_preimage_and_custom_tlvs(
							1_000,
							payee.node_id(),
							tlvs(),
							PaymentPreimage([4; 32]),
							None,
						)
						.map(|_| ())
				}),
				Box::new(move |node, payee| {
					node.bolt12_payment().send(&offer(payee), None, None, None).map(|_| ())
				}),
				Box::new(move |node, payee| {
					node.bolt12_payment()
						.send_using_amount(&offer(payee), 2_000, None, None, None)
						.map(|_| ())
				}),
				Box::new(|node, _| {
					node.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).map(|_| ())
				}),
			];
			for (seed, send) in (40..).step_by(2).zip(sends) {
				let Pair { payee, node, store } = pair(seed);
				store.fail(RESERVATIONS, KvCall::Write, Fault::BeforeCommit);
				assert_eq!(send(&node, &payee), Err(Error::PersistenceFailed), "seed {}", seed);
				assert_eq!(hand_offs(&node), 0);
				assert!(node.channel_manager.list_recent_payments().is_empty());
				assert!(node.list_payments(None).unwrap().payments.is_empty());
			}
		}

		#[test]
		fn a_rollback_writes_failed_before_publishing() {
			let Pair { payee, node, store } = pair(60);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &reserved);
			let rollback = store.gate(PAYMENTS, KvCall::Write);
			reserved.1.notify_one();
			arrive(&node, &rollback);

			// While the Failed write is paused, no failure is observable.
			assert!(node.next_event().is_none());
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Pending)), Some(1)));

			rollback.1.notify_one();
			assert_eq!(sending.join().unwrap(), Err(Error::RouteNotFound));
			match node.next_event() {
				Some(Event::PaymentFailed { payment_id, .. }) => {
					assert_eq!(payment_id, id);
					assert_eq!(node.payment(&id).unwrap().unwrap().status, PaymentStatus::Failed);
				},
				other => panic!("expected PaymentFailed, got {:?}", other),
			}
		}

		/// Runs a send that pauses after its reserve, applies `fault` while it is paused, and
		/// releases it.
		fn send_with_fault_after_reserve(
			seed: u8, fault: impl FnOnce(&SharedBarrierTestStore),
		) -> (Pair, Bolt11Invoice, Result<PaymentId, Error>) {
			let pair = pair(seed);
			let invoice = invoice_from(&pair.payee);
			let reserved = gate(&pair.node.fail_stop.hooks.after_reserve);
			let sending = send_in_thread(&pair.node, &invoice);
			arrive(&pair.node, &reserved);
			fault(&pair.store);
			reserved.1.notify_one();
			let sent = sending.join().unwrap();
			pair.store.reset_faults();
			(pair, invoice, sent)
		}

		#[test]
		fn a_rollback_whose_write_fails_fail_stops_and_keeps_its_reservation() {
			for (seed, fault, left) in [
				(62, Fault::BeforeCommit, PaymentStatus::Pending),
				(64, Fault::AfterCommit, PaymentStatus::Failed),
			] {
				let (pair, invoice, sent) = send_with_fault_after_reserve(seed, |store| {
					store.fail(PAYMENTS, KvCall::Write, fault)
				});
				let id = record_id(&invoice);
				assert_eq!(sent, Err(Error::PersistenceFailed));
				assert_eq!(operation(&pair.node), Some(FailStopOperation::RollbackWrite));
				assert_eq!(stored(&pair.store, id), (Some((Some(1), left)), Some(1)));
				assert!(failures(&pair.node).is_empty());
			}
		}

		#[test]
		fn a_rollback_whose_publish_fails_keeps_its_entry_for_the_next_build() {
			let (pair, invoice, sent) = send_with_fault_after_reserve(66, |store| {
				store.fail_event_writes.store(true, Ordering::SeqCst)
			});
			let id = record_id(&invoice);
			assert_eq!(sent, Err(Error::PersistenceFailed));
			assert!(pair.node.fail_stop().is_none());
			assert_eq!(stored(&pair.store, id), (Some((Some(1), PaymentStatus::Failed)), Some(1)));

			// Nothing is in flight, so a retry reserves the next attempt over the stale entry.
			let retried = pair.node.bolt11_payment().send(&invoice, None);
			assert_eq!(retried, Err(Error::RouteNotFound));
			assert_eq!(stored(&pair.store, id), (Some((Some(2), PaymentStatus::Failed)), None));
		}

		#[test]
		fn a_rollback_whose_entry_removal_fails_returns_the_sends_own_error() {
			for (seed, fault, entry) in
				[(68, Fault::BeforeCommit, Some(1)), (70, Fault::AfterCommit, None)]
			{
				let (pair, invoice, sent) = send_with_fault_after_reserve(seed, |store| {
					store.fail(RESERVATIONS, KvCall::Remove, fault)
				});
				let id = record_id(&invoice);
				assert_eq!(sent, Err(Error::RouteNotFound));
				assert_eq!(operation(&pair.node), Some(FailStopOperation::IndexRemoval));
				assert_eq!(
					stored(&pair.store, id),
					(Some((Some(1), PaymentStatus::Failed)), entry)
				);
				assert_eq!(failures(&pair.node).len(), 1);
			}
		}

		#[test]
		fn the_last_admission_point_holds() {
			let Pair { payee, node, store } = pair(74);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &reserved);
			fail_a_write(&node.fail_stop);
			reserved.1.notify_one();
			assert_eq!(sending.join().unwrap(), Err(Error::FailStopped));
			assert_eq!(hand_offs(&node), 0);
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Pending)), Some(1)));
			assert!(failures(&node).is_empty());
		}

		#[test]
		fn fail_for_id_refuses_a_send_paused_after_its_reserve() {
			let Pair { payee, node, store } = pair(76);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &reserved);
			assert_eq!(node.bolt11_payment().fail_for_id(id), Err(Error::InvalidPaymentId));
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Pending)), Some(1)));
			reserved.1.notify_one();
			assert_eq!(sending.join().unwrap(), Err(Error::RouteNotFound));
		}

		#[test]
		fn a_queued_failure_of_a_send_from_older_code_never_releases_a_new_one() {
			let Pair { payee, node, store } = pair(148);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			let handler = crate::event::tests::event_handler_for(&node);
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &reserved);

			// Older code sent under `PaymentId(hash)` and lost the record; LDK still queues the
			// failure, which it no longer lists.
			let queued = lightning::events::Event::PaymentFailed {
				payment_id: id,
				payment_hash: Some(invoice.payment_hash()),
				reason: Some(PaymentFailureReason::RecipientRejected),
			};
			node.runtime.block_on(handler.handle_event(queued)).unwrap();
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Pending)), Some(1)));
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::DuplicatePayment));

			reserved.1.notify_one();
			assert_eq!(sending.join().unwrap(), Err(Error::RouteNotFound));
			assert_eq!(hand_offs(&node), 1);
			assert_eq!(failures(&node), vec![(id, Some(PaymentFailureReason::RouteNotFound))]);
		}

		#[test]
		fn an_offer_that_expires_during_its_reserve_is_rolled_back() {
			use std::time::{SystemTime, UNIX_EPOCH};
			for (seed, with_amount) in [(152, false), (154, true)] {
				let Pair { payee, node, store } = pair(seed);
				let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
				let expiry = now() + Duration::from_secs(2);
				let offer = lightning::offers::offer::OfferBuilder::new(payee.node_id())
					.chain(bitcoin::Network::Testnet)
					.amount_msats(10_000)
					.absolute_expiry(expiry)
					.build()
					.unwrap();
				let reserved = gate(&node.fail_stop.hooks.after_reserve);
				let sender = Arc::clone(&node);
				let sending = std::thread::spawn(move || match with_amount {
					true => {
						sender.bolt12_payment().send_using_amount(&offer, 10_000, None, None, None)
					},
					false => sender.bolt12_payment().send(&offer, None, None, None),
				});
				arrive(&node, &reserved);
				wait_until("the offer expires", || now() > expiry + Duration::from_secs(1));
				reserved.1.notify_one();

				assert_eq!(sending.join().unwrap(), Err(Error::InvoiceRequestCreationFailed));
				let payments = node.list_payments(None).unwrap().payments;
				let [record] = payments.as_slice() else { panic!("{:?}", payments) };
				assert_eq!(
					stored(&store, record.id),
					(Some((Some(0), PaymentStatus::Failed)), None)
				);
				assert_eq!(failures(&node), vec![(record.id, None)]);
				assert_eq!(hand_offs(&node), 1);
			}
		}

		#[test]
		fn a_retry_inside_a_rollback_keeps_its_own_entry() {
			let Pair { payee, node, store } = pair(78);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			let ending = gate(&node.fail_stop.hooks.before_end_reservation);
			let first = send_in_thread(&node, &invoice);
			arrive(&node, &ending);
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Failed)), Some(1)));

			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			let retry = send_in_thread(&node, &invoice);
			arrive(&node, &reserved);
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Pending)), Some(2)));

			ending.1.notify_one();
			assert_eq!(first.join().unwrap(), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Pending)), Some(2)));

			reserved.1.notify_one();
			assert_eq!(retry.join().unwrap(), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Failed)), None));
		}

		#[test]
		fn two_sends_at_once_hand_off_once() {
			let Pair { payee, node, store } = pair(80);
			let invoice = invoice_from(&payee);
			let paused = store.gate(PAYMENTS, KvCall::Write);
			let first = send_in_thread(&node, &invoice);
			arrive(&node, &paused);
			let requested = node.payment_store.lock_requests();
			let second = send_in_thread(&node, &invoice);
			wait_until("the second send waits on the payment lock", || {
				node.payment_store.lock_requests() > requested
			});
			paused.1.notify_one();
			assert_eq!(second.join().unwrap(), Err(Error::DuplicatePayment));
			assert_eq!(first.join().unwrap(), Err(Error::RouteNotFound));
			assert_eq!(hand_offs(&node), 1);
		}

		#[test]
		fn a_removal_waiting_on_a_reserve_is_refused_as_in_flight() {
			let Pair { payee, node, store } = pair(82);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::RouteNotFound));

			let paused = store.gate(PAYMENTS, KvCall::Write);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &paused);
			let requested = node.payment_store.lock_requests();
			let removing = {
				let node = Arc::clone(&node);
				std::thread::spawn(move || node.remove_payment(&id))
			};
			wait_until("the removal waits on the payment lock", || {
				node.payment_store.lock_requests() > requested
			});
			let reserved = gate(&node.fail_stop.hooks.after_reserve);
			paused.1.notify_one();
			assert_eq!(removing.join().unwrap(), Err(Error::PaymentInFlight));
			arrive(&node, &reserved);
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Pending)), Some(2)));
			reserved.1.notify_one();
			assert_eq!(sending.join().unwrap(), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Failed)), None));
		}

		#[test]
		fn a_removal_queued_behind_a_failing_write_reads_and_deletes_nothing() {
			let cold = PaymentId([0x5c; 32]);
			let key = cold.encode_to_hex_str();
			let (payee, _) = Setup::new(156).build();
			payee.start().unwrap();
			let store = SharedBarrierTestStore::new();
			let tracked = crate::wallet::payment_tracker::TrackedOnchainPayment {
				id: cold,
				txid: None,
				conflicting_txids: Vec::new(),
				funding: None,
			};
			let tracker = crate::io::ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_PRIMARY_NAMESPACE;
			let bytes = lightning::util::ser::Writeable::encode(&tracked);
			runtime().block_on(store.inner.write(tracker, "", &key, bytes)).unwrap();
			let mut setup = Setup::new(157);
			setup.store = Some(store.clone());
			let (node, _) = setup.build();
			node.start().unwrap();
			let node = Arc::new(node);
			let invoice = invoice_from(&payee);
			let details = PaymentDetails::new(
				cold,
				PaymentKind::Spontaneous { hash: PaymentHash(cold.0), preimage: None },
				Some(1_000),
				None,
				PaymentDirection::Inbound,
				PaymentStatus::Succeeded,
			);
			let bytes = lightning::util::ser::Writeable::encode(
				&StoredPaymentDetails::new_unemitted(details),
			);
			runtime().block_on(store.inner.write(PAYMENTS, "", &key, bytes)).unwrap();
			assert!(!node.payment_store.is_cached(&cold));

			let paused = store.gate(PAYMENTS, KvCall::Write);
			store.fail(PAYMENTS, KvCall::Write, Fault::BeforeCommit);
			let sending = send_in_thread(&node, &invoice);
			arrive(&node, &paused);
			let requested = node.payment_store.lock_requests();
			let removing = {
				let node = Arc::clone(&node);
				std::thread::spawn(move || node.remove_payment(&cold))
			};
			wait_until("the removal waits on the payment lock", || {
				node.payment_store.lock_requests() > requested
			});
			let reads = store.reads.lock().unwrap().len();
			paused.1.notify_one();

			assert_eq!(sending.join().unwrap(), Err(Error::PersistenceFailed));
			assert_eq!(removing.join().unwrap(), Err(Error::FailStopped));
			let reads = store.reads.lock().unwrap()[reads..].to_vec();
			assert!(reads.iter().all(|(_, read)| *read != key), "{:?}", reads);
			assert_eq!(*store.removes.lock().unwrap(), Vec::new());
			assert_eq!(stored(&store, cold), (Some((None, PaymentStatus::Succeeded)), None));

			let reads = store.reads.lock().unwrap().len();
			let cell = &node.fail_stop;
			let wallet_removal =
				node.wallet.remove_payment_leaving_tombstone(&cold, &node.tombstones, cell);
			assert_eq!(node.runtime.block_on(wallet_removal), Err(Error::FailStopped));
			let removal =
				node.payment_store.remove_leaving_tombstone(&cold, &node.tombstones, cell);
			assert_eq!(node.runtime.block_on(removal), Err(Error::FailStopped));
			let index = node.reservations.index();
			let ended = crate::payment::reservation::Ended::Released;
			let end = node.payment_store.end_reservation(&cold, 1, ended, index, cell);
			assert_eq!(node.runtime.block_on(end), Err(Error::FailStopped));
			assert_eq!(store.reads.lock().unwrap()[reads..], []);
			assert_eq!(*store.removes.lock().unwrap(), Vec::new());
		}

		#[test]
		fn a_send_after_a_removal_reserves_above_its_tombstone() {
			let Pair { payee, node, store } = pair(84);
			let invoice = invoice_from(&payee);
			let id = record_id(&invoice);
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::RouteNotFound));
			node.remove_payment(&id).unwrap();
			assert_eq!(stored(&store, id), (None, None));
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::RouteNotFound));
			assert_eq!(stored(&store, id), (Some((Some(2), PaymentStatus::Failed)), None));
		}

		#[test]
		fn the_fail_stop_handler_runs_once_from_a_send() {
			let calls = Arc::new(AtomicUsize::new(0));
			let counted = Arc::clone(&calls);
			let handler: Box<dyn Fn(&FailStop) + Send + Sync> = Box::new(move |stop| {
				assert_eq!(stop.operation, FailStopOperation::IndexWrite);
				counted.fetch_add(1, Ordering::SeqCst);
			});
			let Pair { payee, node, store } = pair_with(86, Some(handler));
			store.fail(RESERVATIONS, KvCall::Write, Fault::BeforeCommit);
			let invoice = invoice_from(&payee);
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::PersistenceFailed));
			assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::FailStopped));
			assert_eq!(calls.load(Ordering::SeqCst), 1);

			let panicking: Box<dyn Fn(&FailStop) + Send + Sync> =
				Box::new(|_| panic!("the host's handler panics"));
			let Pair { payee, node, store } = pair_with(88, Some(panicking));
			let stopped = watch_stopped(&node);
			store.fail(RESERVATIONS, KvCall::Write, Fault::BeforeCommit);
			let invoice = invoice_from(&payee);
			let sent = std::panic::catch_unwind(AssertUnwindSafe(|| {
				node.bolt11_payment().send(&invoice, None)
			}));
			assert_eq!(sent.unwrap(), Err(Error::PersistenceFailed));
			stopped.recv_timeout(DEADLINE).unwrap();
			assert_eq!(node.stop(), Err(Error::NotRunning));
		}

		#[test]
		fn a_dropped_reservation_write_fail_stops_the_node_as_cancelled() {
			let cases = [
				(RESERVATIONS, KvCall::Write, FailStopOperation::IndexWrite, true),
				(PAYMENTS, KvCall::Write, FailStopOperation::ReserveWrite, true),
				(PAYMENTS, KvCall::Write, FailStopOperation::RollbackWrite, false),
				(RESERVATIONS, KvCall::Remove, FailStopOperation::IndexRemoval, false),
			];
			for (seed, (namespace, call, cut, in_reserve)) in (90..).step_by(2).zip(cases) {
				let Pair { payee, node, store } = pair(seed);
				let invoice = invoice_from(&payee);
				let hash = invoice.payment_hash();
				let id = record_id(&invoice);
				let details = PaymentDetails::new(
					id,
					PaymentKind::Bolt11 {
						hash,
						preimage: None,
						secret: None,
						counterparty_skimmed_fee_msat: None,
					},
					Some(10_000),
					None,
					PaymentDirection::Outbound,
					PaymentStatus::Pending,
				);
				if !in_reserve {
					let reserve = node.reservations.reserve(details.clone(), Some(hash), None);
					assert_eq!(node.runtime.block_on(reserve), Ok(1));
				}
				let paused = store.gate(namespace, call);
				node.runtime.block_on(async {
					let reservations = &node.reservations;
					let cut_short = async {
						if in_reserve {
							let _ = reservations.reserve(details, Some(hash), None).await;
						} else {
							let error = Error::RouteNotFound;
							let _ = reservations.roll_back(id, 1, Some(hash), None, error).await;
						}
					};
					tokio::select! {
						_ = cut_short => panic!("the store call was held"),
						_ = paused.0.notified() => {},
					}
				});
				let stop = node.fail_stop().unwrap();
				assert_eq!((stop.operation, stop.cause), (cut, FailStopCause::Cancelled));
				assert_eq!(node.bolt11_payment().send(&invoice, None), Err(Error::FailStopped));
				assert_eq!(hand_offs(&node), 0);
			}
		}

		#[test]
		fn a_rollback_dropped_during_its_publish_leaves_nothing_in_flight() {
			let Pair { payee, node, store } = pair(98);
			let invoice = invoice_from(&payee);
			let hash = invoice.payment_hash();
			let id = record_id(&invoice);
			let details = PaymentDetails::new(
				id,
				PaymentKind::Bolt11 {
					hash,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				},
				Some(10_000),
				None,
				PaymentDirection::Outbound,
				PaymentStatus::Pending,
			);
			let reserve = node.reservations.reserve(details.clone(), Some(hash), None);
			assert_eq!(node.runtime.block_on(reserve), Ok(1));
			let paused =
				(Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
			*store.event_write_barrier.lock().unwrap() = Some(paused.clone());
			node.runtime.block_on(async {
				let rollback =
					node.reservations.roll_back(id, 1, Some(hash), None, Error::RouteNotFound);
				tokio::select! {
					_ = rollback => panic!("the publish was held"),
					_ = paused.0.notified() => {},
				}
			});
			assert!(node.fail_stop().is_none());
			assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Failed)), Some(1)));
			let reserve = node.reservations.reserve(details, Some(hash), None);
			assert_eq!(node.runtime.block_on(reserve), Ok(2));
		}

		#[cfg(feature = "unified-payments")]
		#[test]
		fn a_unified_send_returns_its_arms_error_when_the_rollback_fail_stops() {
			let offer = |payee: &Node| {
				lightning::offers::offer::OfferBuilder::new(payee.node_id())
					.chain(bitcoin::Network::Testnet)
					.amount_msats(10_000)
					.build()
					.unwrap()
			};
			let cases: [(u8, bool, Option<u64>, Error); 3] = [
				(110, false, None, Error::RouteNotFound),
				(112, true, None, Error::InvoiceRequestCreationFailed),
				(114, true, Some(20_000), Error::PaymentSendingFailed),
			];
			for (seed, bolt12, amount, arms_error) in cases {
				let Pair { payee, node, store } = pair(seed);
				let invoice = invoice_from(&payee);
				let address = node.onchain_payment().new_address().unwrap();
				let mut uri = format!("bitcoin:{}?amount=0.0000001&lightning={}", address, invoice);
				if bolt12 {
					uri = format!("{}&lno={}", uri, offer(&payee));
				}
				let _release = gate_claim(&node);
				store.fail(RESERVATIONS, KvCall::Remove, Fault::BeforeCommit);
				let sent = node.runtime.block_on(node.unified_payment().send(&uri, amount, None));
				assert_eq!(sent.map(|_| ()), Err(arms_error), "seed {}", seed);
				assert_eq!(operation(&node), Some(FailStopOperation::IndexRemoval));
				assert_eq!(hand_offs(&node), 1);
				if bolt12 {
					assert_eq!(stored(&store, record_id(&invoice)), (None, None));
				}
			}
		}

		#[cfg(feature = "unified-payments")]
		#[test]
		fn a_unified_retry_of_an_amountless_invoice_never_falls_back_on_chain() {
			for (seed, status) in [(144, PaymentStatus::Pending), (146, PaymentStatus::Succeeded)] {
				let Pair { payee, node, .. } = pair(seed);
				let description = Bolt11InvoiceDescription::Direct(
					lightning_invoice::Description::new("x".to_string()).unwrap(),
				);
				let invoice =
					payee.bolt11_payment().receive_variable_amount(&description, 3600).unwrap();
				let hash = invoice.payment_hash();
				let id = record_id(&invoice);
				let kind = PaymentKind::Bolt11 {
					hash,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				};
				let details = PaymentDetails::new(
					id,
					kind,
					Some(10_000),
					None,
					PaymentDirection::Outbound,
					status,
				);
				let stored = StoredPaymentDetails {
					attempt: Some(0),
					..StoredPaymentDetails::new_unemitted(details)
				};
				node.runtime.block_on(node.payment_store.insert_stored(stored)).unwrap();

				let address = node.onchain_payment().new_address().unwrap();
				let uri = format!("bitcoin:{}?lightning={}", address, invoice);
				// The pinned parser makes this 1,000 sat on chain, so a fallback reaches the wallet.
				let amount = Some(1_000_000_000);
				let sent = node.runtime.block_on(node.unified_payment().send(&uri, amount, None));
				assert_eq!(sent.map(|_| ()), Err(Error::DuplicatePayment), "{:?}", status);
				assert_eq!(hand_offs(&node), 0);
				let payments = node.list_payments(None).unwrap().payments;
				assert_eq!(payments.iter().map(|p| p.id).collect::<Vec<_>>(), vec![id]);
			}
		}

		/// What the next build does with what an earlier session left (r3).
		mod rebuilds {
			use lightning::util::persist::MigratableKVStore;
			use lightning::util::ser::Writeable;

			use super::*;
			use crate::builder::BuildError;

			const HASH: PaymentHash = PaymentHash([0x33; 32]);
			const SEED: u8 = 120;

			fn record_id() -> PaymentId {
				PaymentId(HASH.0)
			}

			fn record(
				direction: PaymentDirection, status: PaymentStatus, attempt: Option<u32>,
			) -> StoredPaymentDetails {
				let kind = PaymentKind::Bolt11 {
					hash: HASH,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				};
				let details =
					PaymentDetails::new(record_id(), kind, Some(1_000), None, direction, status);
				StoredPaymentDetails { attempt, ..StoredPaymentDetails::new_unemitted(details) }
			}

			fn outbound(status: PaymentStatus, attempt: Option<u32>) -> StoredPaymentDetails {
				record(PaymentDirection::Outbound, status, attempt)
			}

			fn write(
				store: &SharedBarrierTestStore, namespace: &str, id: PaymentId, bytes: Vec<u8>,
			) {
				let key = id.encode_to_hex_str();
				runtime().block_on(store.inner.write(namespace, "", &key, bytes)).unwrap();
			}

			/// Writes `record` and an entry at `entry` straight into the store, as a session left
			/// them.
			fn plant(
				store: &SharedBarrierTestStore, record: Option<&StoredPaymentDetails>,
				entry: Option<u32>,
			) {
				if let Some(record) = record {
					write(store, PAYMENTS, record.details.id, record.encode());
				}
				if let Some(attempt) = entry {
					let entry = ReservationEntry { id: record_id(), attempt };
					write(store, RESERVATIONS, record_id(), entry.encode());
				}
			}

			fn rebuild_on(
				seed: u8, store: &SharedBarrierTestStore,
				handler: Option<Box<dyn Fn(&FailStop) + Send + Sync>>,
			) -> Result<Node, BuildError> {
				let mut setup = Setup::new(seed);
				setup.store = Some(store.clone());
				setup.handler = handler;
				setup.try_build().0
			}

			fn rebuild(store: &SharedBarrierTestStore) -> Node {
				rebuild_on(SEED, store, None).unwrap()
			}

			/// The `PaymentFailed` events queued for `id`, by reason.
			fn released(node: &Node, id: PaymentId) -> Vec<Option<PaymentFailureReason>> {
				failures(node)
					.into_iter()
					.filter(|(failed, _)| *failed == id)
					.map(|(_, reason)| reason)
					.collect()
			}

			fn stopped_by(built: Result<Node, BuildError>) -> FailStopOperation {
				match built {
					Err(BuildError::PaymentWriteFailed(stop)) => stop.operation,
					Err(e) => panic!("expected PaymentWriteFailed, got {:?}", e),
					Ok(_) => panic!("expected PaymentWriteFailed, got a node"),
				}
			}

			#[test]
			fn a_retrys_success_completes_only_its_own_record_across_a_rebuild() {
				use crate::payment::attempt::attempt_id;
				let store = SharedBarrierTestStore::new();
				// Another invoice's hash can be chosen as the bytes of this payment's attempt-2 ID.
				let other_hash = PaymentHash(attempt_id(&HASH, 2).0);
				let other_id = PaymentId(other_hash.0);
				let kind = PaymentKind::Bolt11 {
					hash: other_hash,
					preimage: None,
					secret: None,
					counterparty_skimmed_fee_msat: None,
				};
				let failed = PaymentStatus::Failed;
				let details = PaymentDetails::new(
					other_id,
					kind,
					Some(1_000),
					None,
					PaymentDirection::Outbound,
					failed,
				);
				let other = StoredPaymentDetails::new_attempt(details, 1);
				write(&store, PAYMENTS, other_id, other.encode());
				plant(&store, Some(&outbound(failed, Some(1))), None);

				let node = rebuild(&store);
				let retry = outbound(PaymentStatus::Pending, None).details;
				let reserved = node.runtime.block_on(node.reservations.reserve(
					retry.clone(),
					Some(HASH),
					None,
				));
				assert_eq!(reserved, Ok(2));
				let handler = crate::event::tests::event_handler_for(&node);
				let sent = lightning::events::Event::PaymentSent {
					payment_id: Some(attempt_id(&HASH, 2)),
					payment_preimage: PaymentPreimage([0x44; 32]),
					payment_hash: HASH,
					amount_msat: None,
					fee_paid_msat: None,
					bolt12_invoice: None,
				};
				node.runtime.block_on(handler.handle_event(sent)).unwrap();
				assert!(matches!(
					node.next_event(),
					Some(Event::PaymentSuccessful { payment_id, .. }) if payment_id == record_id()
				));
				drop(handler);
				drop(node);

				// LDK no longer lists the attempt, so only a record left Pending would be released.
				let node = rebuild(&store);
				assert_eq!(
					stored(&store, record_id()),
					(Some((Some(2), PaymentStatus::Succeeded)), None)
				);
				assert_eq!(stored(&store, other_id), (Some((Some(1), failed)), None));
				let other =
					node.runtime.block_on(node.payment_store.get_stored(&other_id)).unwrap();
				assert!(matches!(
					other.unwrap().details.kind,
					PaymentKind::Bolt11 { preimage: None, .. }
				));
				let reserve = node.reservations.reserve(retry, Some(HASH), None);
				assert_eq!(node.runtime.block_on(reserve), Err(Error::DuplicatePayment));
				assert!(failures(&node).is_empty());
			}

			#[test]
			fn the_next_build_settles_each_open_entry() {
				use PaymentStatus::{Failed, Pending, Succeeded};
				let inbound = record(PaymentDirection::Inbound, Pending, Some(0));
				let cases = [
					// A reserve whose record write never committed.
					(None, Some(0), None, 0),
					// A reservation whose hand-off LDK never received.
					(Some(outbound(Pending, Some(0))), Some(0), Some((Some(0), Failed)), 1),
					// Releases whose entry removal never committed.
					(Some(outbound(Failed, Some(0))), Some(0), Some((Some(0), Failed)), 0),
					(Some(outbound(Succeeded, Some(1))), Some(1), Some((Some(1), Succeeded)), 0),
					// An entry the attempt before the record's left behind.
					(Some(outbound(Pending, Some(1))), Some(0), Some((Some(1), Pending)), 0),
					// No entry: the hand-off duplicate's removal, or older code (J7).
					(Some(outbound(Pending, Some(1))), None, Some((Some(1), Pending)), 0),
					(Some(outbound(Pending, None)), None, Some((None, Pending)), 0),
					(Some(inbound), Some(0), Some((Some(0), Pending)), 0),
				];
				for (i, (record, entry, left, published)) in cases.into_iter().enumerate() {
					let store = SharedBarrierTestStore::new();
					plant(&store, record.as_ref(), entry);
					let node = rebuild(&store);
					assert_eq!(stored(&store, record_id()), (left, None), "case {}", i);
					assert_eq!(released(&node, record_id()), vec![None; published], "case {}", i);
					assert!(node.fail_stop().is_none());
				}
			}

			#[test]
			fn a_build_whose_settling_write_fails_fails_and_the_next_one_decides_again() {
				use FailStopOperation::{IndexRemoval, ReconcileWrite};
				use PaymentStatus::{Failed, Pending};
				let failed = |entry| (Some((Some(0), Failed)), entry);
				let cases = [
					(
						PAYMENTS,
						KvCall::Write,
						Fault::BeforeCommit,
						Pending,
						ReconcileWrite,
						(Some((Some(0), Pending)), Some(0)),
						1,
					),
					(
						PAYMENTS,
						KvCall::Write,
						Fault::AfterCommit,
						Pending,
						ReconcileWrite,
						failed(Some(0)),
						0,
					),
					(
						RESERVATIONS,
						KvCall::Remove,
						Fault::BeforeCommit,
						Pending,
						IndexRemoval,
						failed(Some(0)),
						1,
					),
					(
						RESERVATIONS,
						KvCall::Remove,
						Fault::AfterCommit,
						Pending,
						IndexRemoval,
						failed(None),
						1,
					),
					(
						RESERVATIONS,
						KvCall::Remove,
						Fault::BeforeCommit,
						Failed,
						IndexRemoval,
						failed(Some(0)),
						0,
					),
					(
						RESERVATIONS,
						KvCall::Remove,
						Fault::AfterCommit,
						Failed,
						IndexRemoval,
						failed(None),
						0,
					),
				];
				for (i, (namespace, call, fault, status, operation, left, published)) in
					cases.into_iter().enumerate()
				{
					let store = SharedBarrierTestStore::new();
					plant(&store, Some(&outbound(status, Some(0))), Some(0));
					store.fail(namespace, call, fault);
					let calls = Arc::new(AtomicUsize::new(0));
					let counted = Arc::clone(&calls);
					let handler: Box<dyn Fn(&FailStop) + Send + Sync> = Box::new(move |_| {
						counted.fetch_add(1, Ordering::SeqCst);
					});
					assert_eq!(
						stopped_by(rebuild_on(SEED, &store, Some(handler))),
						operation,
						"case {}",
						i
					);
					wait_until("the handler runs", || calls.load(Ordering::SeqCst) == 1);
					store.reset_faults();
					assert_eq!(stored(&store, record_id()), left, "case {}", i);

					// The next build reads what the failed one left, and settles it.
					let node = rebuild(&store);
					assert_eq!(stored(&store, record_id()), failed(None), "case {}", i);
					assert_eq!(released(&node, record_id()), vec![None; published], "case {}", i);
				}
			}

			#[test]
			fn a_build_whose_release_publish_fails_still_releases() {
				let store = SharedBarrierTestStore::new();
				plant(&store, Some(&outbound(PaymentStatus::Pending, Some(0))), Some(0));
				store.fail_event_writes.store(true, Ordering::SeqCst);
				let node = rebuild(&store);
				store.reset_faults();
				assert_eq!(
					stored(&store, record_id()),
					(Some((Some(0), PaymentStatus::Failed)), None)
				);
				assert!(released(&node, record_id()).is_empty());
				assert!(node.fail_stop().is_none());
			}

			#[test]
			fn a_build_settles_a_record_the_payment_cache_does_not_hold() {
				let store = SharedBarrierTestStore::new();
				plant(&store, Some(&outbound(PaymentStatus::Pending, Some(0))), Some(0));
				for i in 0..=crate::config::PAYMENT_CACHE_CAPACITY.get() as u32 {
					let mut id = [0xee; 32];
					id[..4].copy_from_slice(&i.to_be_bytes());
					let details = PaymentDetails::new(
						PaymentId(id),
						PaymentKind::Spontaneous { hash: PaymentHash(id), preimage: None },
						Some(1),
						None,
						PaymentDirection::Inbound,
						PaymentStatus::Succeeded,
					);
					write(
						&store,
						PAYMENTS,
						PaymentId(id),
						StoredPaymentDetails::new_unemitted(details).encode(),
					);
				}
				let node = rebuild(&store);
				assert_eq!(
					stored(&store, record_id()),
					(Some((Some(0), PaymentStatus::Failed)), None)
				);
				assert_eq!(released(&node, record_id()), vec![None]);
			}

			#[test]
			fn a_reservation_a_fail_stop_strands_is_released_by_the_next_build_only() {
				let Pair { payee, node, store } = pair(122);
				let invoice = invoice_from(&payee);
				let id = PaymentId(invoice.payment_hash().0);
				let stopped = watch_stopped(&node);
				let reserved = gate(&node.fail_stop.hooks.after_reserve);
				let sending = send_in_thread(&node, &invoice);
				arrive(&node, &reserved);
				fail_a_write(&node.fail_stop);
				reserved.1.notify_one();
				assert_eq!(sending.join().unwrap(), Err(Error::FailStopped));
				stopped.recv_timeout(DEADLINE).unwrap();
				assert_eq!(node.start(), Err(Error::FailStopped));
				assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Pending)), Some(1)));
				drop(Arc::try_unwrap(node).ok().expect("the only handle"));

				let node = rebuild_on(123, &store, None).unwrap();
				assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Failed)), None));
				assert_eq!(released(&node, id), vec![None]);
			}

			#[test]
			fn a_send_across_stop_and_start_ends_its_own_reservation() {
				let Pair { payee, node, store } = pair(124);
				let invoice = invoice_from(&payee);
				let id = PaymentId(invoice.payment_hash().0);
				let reserved = gate(&node.fail_stop.hooks.after_reserve);
				let sending = send_in_thread(&node, &invoice);
				arrive(&node, &reserved);
				node.stop().unwrap();
				node.start().unwrap();
				reserved.1.notify_one();
				assert_eq!(sending.join().unwrap(), Err(Error::RouteNotFound));
				assert_eq!(stored(&store, id), (Some((Some(1), PaymentStatus::Failed)), None));
			}

			/// Every key `store` holds, copied into a new store: a crash snapshot.
			fn snapshot(store: &SharedBarrierTestStore) -> SharedBarrierTestStore {
				let runtime = runtime();
				let copy = SharedBarrierTestStore::new();
				for (primary, secondary, key) in
					runtime.block_on(store.inner.list_all_keys()).unwrap()
				{
					let bytes =
						runtime.block_on(store.inner.read(&primary, &secondary, &key)).unwrap();
					runtime.block_on(copy.inner.write(&primary, &secondary, &key, bytes)).unwrap();
				}
				copy
			}

			/// Copies `namespace` from `from` over `to`.
			fn copy_namespace(
				from: &SharedBarrierTestStore, to: &SharedBarrierTestStore, namespace: &str,
			) {
				let runtime = runtime();
				for key in runtime.block_on(from.inner.list(namespace, "")).unwrap() {
					let bytes = runtime.block_on(from.inner.read(namespace, "", &key)).unwrap();
					runtime.block_on(to.inner.write(namespace, "", &key, bytes)).unwrap();
				}
			}

			#[test]
			fn a_build_keeps_a_reservation_the_restored_manager_lists() {
				// `pair` builds the paying node from seed 127.
				let Pair { node, store, .. } = pair(126);
				let mut peer = Setup::new(128);
				peer.listen = true;
				let (peer, peer_address) = peer.build();
				peer.start().unwrap();
				node.connect(peer.node_id(), peer_address, false).unwrap();
				let before = snapshot(&store);

				node.bolt12_payment().initiate_refund(1_000, 3600, None, None, None).unwrap();
				let payments = node.list_payments(None).unwrap().payments;
				let [refund] = payments.as_slice() else { panic!("{:?}", payments) };
				let id = refund.id;
				node.stop().unwrap();
				drop(Arc::try_unwrap(node).ok().expect("the only handle"));

				// The manager written after the refund lists it, so the reservation stays (J0).
				let rebuilt = rebuild_on(127, &store, None).unwrap();
				assert_eq!(stored(&store, id), (Some((Some(0), PaymentStatus::Pending)), Some(0)));
				assert!(released(&rebuilt, id).is_empty());
				drop(rebuilt);

				// A manager from before the refund does not, so the reservation is released.
				copy_namespace(&store, &before, PAYMENTS);
				copy_namespace(&store, &before, RESERVATIONS);
				let stale = rebuild_on(127, &before, None).unwrap();
				assert_eq!(stored(&before, id), (Some((Some(0), PaymentStatus::Failed)), None));
				assert_eq!(released(&stale, id), vec![None]);
			}
		}
	}
}

#[cfg(test)]
mod splice_bump_mapping_tests {
	use super::*;

	#[test]
	fn maps_splice_contribution_and_api_errors() {
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::ChannelUnavailable,
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| unreachable!(),
			),
			Ok(SpliceBumpOutcome::NotBumpable)
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::ContributionPending,
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| unreachable!(),
			),
			Ok(SpliceBumpOutcome::NegotiationInProgress)
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::FeeRateTooLow,
				},
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| bitcoin::FeeRate::from_sat_per_kwu(1_000),
				|| unreachable!(),
			),
			Ok(SpliceBumpOutcome::FeeRateTooLow { min_fee_rate_sat_per_kwu: 1_000 })
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::FeeRateTooLow,
				},
				bitcoin::FeeRate::from_sat_per_kwu(1_200),
				|| bitcoin::FeeRate::from_sat_per_kwu(1_000),
				|| unreachable!(),
			),
			Ok(SpliceBumpOutcome::FeeRateTooLow { min_fee_rate_sat_per_kwu: 1_200 })
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::CannotInitiateRbf,
				},
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| true,
			),
			Ok(SpliceBumpOutcome::NegotiationInProgress)
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::CannotInitiateRbf,
				},
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| false,
			),
			Ok(SpliceBumpOutcome::NotBumpable)
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::ContributionInvalid,
				},
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| unreachable!(),
			),
			Err(Error::ChannelSplicingFailed)
		);
		assert_eq!(
			map_splice_bump_contribution_error(
				SpliceContributionError::NegotiationFailed {
					reason: NegotiationFailureReason::ChannelClosing,
				},
				bitcoin::FeeRate::from_sat_per_kwu(300),
				|| unreachable!(),
				|| unreachable!(),
			),
			Err(Error::ChannelSplicingFailed)
		);
		assert_eq!(
			map_splice_channel_api_error(
				APIError::APIMisuseError { err: "busy".to_string() },
				|| true,
			),
			Ok(SpliceBumpOutcome::NegotiationInProgress)
		);
		assert_eq!(
			map_splice_channel_api_error(
				APIError::APIMisuseError { err: "closing".to_string() },
				|| false,
			),
			Err(Error::ChannelSplicingFailed)
		);
		assert_eq!(
			map_splice_channel_api_error(
				APIError::ChannelUnavailable { err: "unavailable".to_string() },
				|| true,
			),
			Err(Error::ChannelSplicingFailed)
		);
	}
}
