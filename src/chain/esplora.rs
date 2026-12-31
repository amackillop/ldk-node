// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_esplora::{EsploraAsyncExt, TxSource};
use bitcoin::transaction::Version;
use bitcoin::{Network, Script, Txid};
use esplora_client::AsyncClient as EsploraAsyncClient;
use lightning::chain::{Confirm, Filter, WatchedOutput};
use lightning::util::ser::Writeable;
use lightning_transaction_sync::EsploraSyncClient;

use super::{WalletSyncGuard, WalletSyncStatus};
use crate::config::{
	clamp_full_scan_stop_gap, clamp_onchain_wallet_sync_concurrency, Config, EsploraResponseLimits,
	EsploraSyncConfig, EsploraTxSource, MAX_FULL_SCAN_STOP_GAP,
	MAX_ONCHAIN_WALLET_SYNC_CONCURRENCY, MIN_FULL_SCAN_STOP_GAP,
	MIN_ONCHAIN_WALLET_SYNC_CONCURRENCY,
};
use crate::fee_estimator::{
	apply_post_estimation_adjustments, get_all_conf_targets, get_num_block_defaults_for_target,
	OnchainFeeEstimator,
};
use crate::fee_tiers::esplora_fee_rate;
use crate::io::utils::update_and_persist_node_metrics;
use crate::logger::{log_bytes, log_debug, log_error, log_trace, log_warn, LdkLogger, Logger};
use crate::payment::NodeOffersMessageHandler;
use crate::splice_watch::SpliceWatch;
use crate::tx_broadcaster::SortedTransactions;
use crate::types::{ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::wallet::static_remote_sweep::SweepBackend;
use crate::{Error, PersistedNodeMetrics};

pub(super) struct EsploraChainSource {
	pub(super) sync_config: EsploraSyncConfig,
	esplora_client: EsploraAsyncClient,
	server_url: String,
	headers: HashMap<String, String>,
	onchain_wallet_sync_status: Mutex<WalletSyncStatus>,
	tx_sync: Arc<EsploraSyncClient<Arc<Logger>>>,
	lightning_wallet_sync_status: Mutex<WalletSyncStatus>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	kv_store: Arc<DynStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	node_metrics: Arc<PersistedNodeMetrics>,
	force_wallet_full_scan: AtomicBool,
	onchain_wallet_sync_concurrency: usize,
}

impl EsploraChainSource {
	pub(crate) fn new(
		server_url: String, headers: HashMap<String, String>, sync_config: EsploraSyncConfig,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		logger: Arc<Logger>, node_metrics: Arc<PersistedNodeMetrics>,
	) -> Result<Self, ()> {
		let esplora_client =
			bdk_client_builder(&server_url, &headers, &sync_config).build_async().map_err(|e| {
				log_error!(logger, "Failed to build Esplora client: {}", e);
			})?;
		let ldk_esplora_client =
			ldk_client_builder(&server_url, &headers, &sync_config).build_async().map_err(|e| {
				log_error!(logger, "Failed to build LDK Esplora client: {}", e);
			})?;
		let tx_sync =
			Arc::new(EsploraSyncClient::from_client(ldk_esplora_client, Arc::clone(&logger)));

		let onchain_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let lightning_wallet_sync_status = Mutex::new(WalletSyncStatus::Completed);
		let force_wallet_full_scan = AtomicBool::new(sync_config.force_wallet_full_scan);
		let configured = sync_config.onchain_wallet_sync_concurrency;
		let bounded = clamp_onchain_wallet_sync_concurrency(configured);
		if bounded != configured {
			log_warn!(
				logger,
				"Configured Esplora on-chain wallet sync concurrency {} is outside the allowed range {}..={}; using {}.",
				configured,
				MIN_ONCHAIN_WALLET_SYNC_CONCURRENCY,
				MAX_ONCHAIN_WALLET_SYNC_CONCURRENCY,
				bounded
			);
		}
		let onchain_wallet_sync_concurrency = usize::try_from(bounded).unwrap_or(usize::MAX);
		Ok(Self {
			sync_config,
			esplora_client,
			server_url,
			headers,
			onchain_wallet_sync_status,
			tx_sync,
			lightning_wallet_sync_status,
			fee_estimator,
			kv_store,
			config,
			logger,
			node_metrics,
			force_wallet_full_scan,
			onchain_wallet_sync_concurrency,
		})
	}

	pub(super) fn static_remote_sweep_backend(
		&self,
	) -> Result<SweepBackend, esplora_client::Error> {
		let timeouts = &self.sync_config.timeouts_config;
		Ok(SweepBackend {
			client: bdk_client_builder(&self.server_url, &self.headers, &self.sync_config)
				.max_retries(0)
				.build_async()?,
			server_url: self.server_url.clone(),
			concurrency: self.onchain_wallet_sync_concurrency,
			request_timeout: Duration::from_secs(timeouts.per_request_timeout_secs.into()),
			broadcast_timeout: Duration::from_secs(timeouts.tx_broadcast_timeout_secs),
		})
	}

	pub(super) async fn validate_zero_fee_commitments_support(&self) -> Result<(), Error> {
		// This could still accept an Esplora server running against Bitcoin Core v26
		// through v28, which does not relay ephemeral dust.
		self.esplora_client.submit_package(&super::dummy_package(), None, None).await.map_err(
			|e| {
				if let esplora_client::Error::HttpResponse { status: 404, message } = e {
					log_error!(
						self.logger,
						"Esplora server does not support submitpackage: {}",
						message
					);
					Error::ChainSourceNotSupported
				} else {
					log_error!(
						self.logger,
						"Failed to check support for submitpackage on the Esplora server: {}",
						e
					);
					Error::ConnectionFailed
				}
			},
		)?;
		Ok(())
	}

	pub(super) async fn sync_onchain_wallet(
		&self, onchain_wallet: Arc<Wallet>,
	) -> Result<(), Error> {
		let receiver_res = {
			let mut status_lock = self.onchain_wallet_sync_status.lock().expect("lock");
			status_lock.register_or_subscribe_pending_sync()
		};
		if let Some(mut sync_receiver) = receiver_res {
			log_debug!(self.logger, "Sync in progress, skipping.");
			return sync_receiver.recv().await.map_err(|e| {
				debug_assert!(false, "Failed to receive wallet sync result: {:?}", e);
				log_error!(self.logger, "Failed to receive wallet sync result: {:?}", e);
				Error::WalletOperationFailed
			})?;
		}
		let sync_guard =
			WalletSyncGuard::new(&self.onchain_wallet_sync_status, Error::WalletOperationFailed);

		let res = self.sync_onchain_wallet_inner(onchain_wallet).await;

		sync_guard.complete(res);

		res
	}

	async fn sync_onchain_wallet_inner(&self, onchain_wallet: Arc<Wallet>) -> Result<(), Error> {
		// If this is our first sync, do a full scan with the configured gap limit.
		// Otherwise just do an incremental sync, unless a forced full scan is still pending.
		let has_prior_sync =
			self.node_metrics.read().expect("lock").latest_onchain_wallet_sync_timestamp.is_some();
		let forced_full_scan = self.force_wallet_full_scan.load(Ordering::Acquire);
		let incremental_sync = has_prior_sync && !forced_full_scan;

		macro_rules! get_and_apply_wallet_update {
			($sync_future: expr) => {{
				let now = Instant::now();
				match $sync_future.await {
					Ok(res) => match res.map(|scan| {
						if !scan.prevouts_dropped.is_empty() {
							log_warn!(
								self.logger,
								"{} of on-chain wallet left out the prevouts of {} transactions over the page's prevout budget, so their fees are unknown: {:?}",
								if incremental_sync { "Incremental sync" } else { "Sync" },
								scan.prevouts_dropped.len(),
								scan.prevouts_dropped,
							);
						}
						scan.response
					}) {
						Ok(update) => match onchain_wallet.apply_update(update).await {
							Ok(()) => {
								log_debug!(
									self.logger,
									"{} of on-chain wallet finished in {}ms.",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									now.elapsed().as_millis()
								);
								let unix_time_secs_opt = SystemTime::now()
									.duration_since(UNIX_EPOCH)
									.ok()
									.map(|d| d.as_secs());
								update_and_persist_node_metrics(
									&self.node_metrics,
									&*self.kv_store,
									&*self.logger,
									|m| m.latest_onchain_wallet_sync_timestamp = unix_time_secs_opt,
								)
								.await?;
								Ok(())
							},
							Err(e) => Err(e),
						},
						Err(e) => match *e {
							esplora_client::Error::Reqwest(he) => {
								if let Some(status_code) = he.status() {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP {} error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										status_code,
										he,
									);
								} else {
									log_error!(
										self.logger,
										"{} of on-chain wallet failed due to HTTP error: {}",
										if incremental_sync { "Incremental sync" } else { "Sync" },
										he,
									);
								}
								Err(Error::WalletOperationFailed)
							},
							_ => {
								log_error!(
									self.logger,
									"{} of on-chain wallet failed due to Esplora error: {}",
									if incremental_sync { "Incremental sync" } else { "Sync" },
									e
								);
								Err(Error::WalletOperationFailed)
							},
						},
					},
					Err(e) => {
						log_error!(
							self.logger,
							"{} of on-chain wallet timed out: {}",
							if incremental_sync { "Incremental sync" } else { "Sync" },
							e
						);
						Err(Error::WalletOperationTimeout)
					},
				}
			}}
		}

		let concurrency = self.onchain_wallet_sync_concurrency;
		let source = match self.sync_config.onchain_wallet_tx_source {
			EsploraTxSource::Json => TxSource::Json,
			EsploraTxSource::Raw => TxSource::Raw,
		};
		let res = if incremental_sync {
			let sync_request = onchain_wallet.get_incremental_sync_request();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(
					self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs,
				),
				self.esplora_client.sync_with_source(sync_request, concurrency, source),
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		} else {
			let full_scan_request = onchain_wallet.get_full_scan_request();
			let full_scan_stop_gap = self.bounded_full_scan_stop_gap();
			let wallet_sync_timeout_fut = tokio::time::timeout(
				Duration::from_secs(
					self.sync_config.timeouts_config.onchain_wallet_sync_timeout_secs,
				),
				self.esplora_client.full_scan_with_source(
					full_scan_request,
					full_scan_stop_gap,
					concurrency,
					source,
				),
			);
			get_and_apply_wallet_update!(wallet_sync_timeout_fut)
		};
		if forced_full_scan && res.is_ok() {
			self.force_wallet_full_scan.store(false, Ordering::Release);
		}
		res
	}

	fn bounded_full_scan_stop_gap(&self) -> usize {
		let configured = self.sync_config.full_scan_stop_gap;
		let bounded = clamp_full_scan_stop_gap(configured);
		if bounded != configured {
			log_warn!(
				self.logger,
				"Configured Esplora on-chain wallet full-scan stop gap {} is outside the allowed range {}..={}; using {}.",
				configured,
				MIN_FULL_SCAN_STOP_GAP,
				MAX_FULL_SCAN_STOP_GAP,
				bounded
			);
		}
		bounded as usize
	}

	pub(super) async fn sync_lightning_wallet(
		&self, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, splice_watch: Arc<SpliceWatch>,
	) -> Result<(), Error> {
		let receiver_res = {
			let mut status_lock = self.lightning_wallet_sync_status.lock().expect("lock");
			status_lock.register_or_subscribe_pending_sync()
		};
		if let Some(mut sync_receiver) = receiver_res {
			log_debug!(self.logger, "Sync in progress, skipping.");
			return sync_receiver.recv().await.map_err(|e| {
				debug_assert!(false, "Failed to receive wallet sync result: {:?}", e);
				log_error!(self.logger, "Failed to receive wallet sync result: {:?}", e);
				Error::WalletOperationFailed
			})?;
		}
		let sync_guard =
			WalletSyncGuard::new(&self.lightning_wallet_sync_status, Error::WalletOperationFailed);

		let res = self
			.sync_lightning_wallet_inner(
				channel_manager,
				offers_message_handler,
				chain_monitor,
				output_sweeper,
				splice_watch,
			)
			.await;

		sync_guard.complete(res);

		res
	}

	async fn sync_lightning_wallet_inner(
		&self, channel_manager: Arc<ChannelManager>,
		offers_message_handler: Arc<NodeOffersMessageHandler>, chain_monitor: Arc<ChainMonitor>,
		output_sweeper: Arc<Sweeper>, splice_watch: Arc<SpliceWatch>,
	) -> Result<(), Error> {
		let sync_cman = Arc::clone(&channel_manager);
		let sync_offers = Arc::clone(&offers_message_handler);
		let sync_cmon = Arc::clone(&chain_monitor);
		let sync_sweeper = Arc::clone(&output_sweeper);
		let confirmables = vec![
			&*sync_cman as &(dyn Confirm + Sync + Send),
			&*sync_offers as &(dyn Confirm + Sync + Send),
			&*sync_cmon as &(dyn Confirm + Sync + Send),
			&*sync_sweeper as &(dyn Confirm + Sync + Send),
			&*splice_watch as &(dyn Confirm + Sync + Send),
		];

		let timeout_fut = tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.lightning_wallet_sync_timeout_secs as u64,
			),
			self.tx_sync.sync(confirmables),
		);
		let now = Instant::now();
		match timeout_fut.await {
			Ok(res) => match res {
				Ok(()) => {
					log_debug!(
						self.logger,
						"Sync of Lightning wallet finished in {}ms.",
						now.elapsed().as_millis()
					);

					let unix_time_secs_opt =
						SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
					update_and_persist_node_metrics(
						&self.node_metrics,
						&*self.kv_store,
						&*self.logger,
						|m| m.latest_lightning_wallet_sync_timestamp = unix_time_secs_opt,
					)
					.await?;
					Ok(())
				},
				Err(e) => {
					log_error!(self.logger, "Sync of Lightning wallet failed: {}", e);
					Err(e.into())
				},
			},
			Err(e) => {
				log_error!(self.logger, "Lightning wallet sync timed out: {}", e);
				Err(Error::TxSyncTimeout)
			},
		}
	}

	pub(crate) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		let now = Instant::now();
		let estimates = tokio::time::timeout(
			Duration::from_secs(
				self.sync_config.timeouts_config.fee_rate_cache_update_timeout_secs,
			),
			self.esplora_client.get_fee_estimates(),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Updating fee rate estimates timed out: {}", e);
			Error::FeerateEstimationUpdateTimeout
		})?
		.map_err(|e| {
			log_error!(self.logger, "Failed to retrieve fee rate estimates: {}", e);
			Error::FeerateEstimationUpdateFailed
		})?;

		if estimates.is_empty() && self.config.network == Network::Bitcoin {
			// Ensure we fail if we didn't receive any estimates.
			log_error!(
						self.logger,
						"Failed to retrieve fee rate estimates: empty fee estimates are dissallowed on Mainnet.",
					);
			return Err(Error::FeerateEstimationUpdateFailed);
		}

		let confirmation_targets = get_all_conf_targets();

		let mut new_fee_rate_cache = HashMap::with_capacity(10);
		for target in confirmation_targets {
			let num_blocks = get_num_block_defaults_for_target(target);

			// Convert the retrieved fee rate and fall back to 1 sat/vb if we fail. This is
			// mostly necessary to continue on `signet`/`regtest` where we might not get
			// estimates (or bogus values).
			let converted = esplora_client::convert_fee_rate(num_blocks, estimates.clone());
			let fee_rate = esplora_fee_rate(target, converted);

			// LDK 0.0.118 introduced changes to the `ConfirmationTarget` semantics that
			// require some post-estimation adjustments to the fee rates, which we do here.
			let adjusted_fee_rate = apply_post_estimation_adjustments(target, fee_rate);

			new_fee_rate_cache.insert(target, adjusted_fee_rate);

			log_trace!(
				self.logger,
				"Fee rate estimation updated for {:?}: {} sats/kwu",
				target,
				adjusted_fee_rate.to_sat_per_kwu(),
			);
		}

		self.fee_estimator.set_fee_rate_cache(new_fee_rate_cache);

		log_debug!(
			self.logger,
			"Fee rate cache update finished in {}ms.",
			now.elapsed().as_millis()
		);
		let unix_time_secs_opt =
			SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
		update_and_persist_node_metrics(&self.node_metrics, &*self.kv_store, &*self.logger, |m| {
			m.latest_fee_rate_cache_update_timestamp = unix_time_secs_opt
		})
		.await?;

		Ok(())
	}

	fn log_http_error(&self, e: esplora_client::Error, txids: &[Txid], txs: &SortedTransactions) {
		match e {
			esplora_client::Error::HttpResponse { status, message } => {
				if status == 400 && txs.len() == 1 {
					// Log 400 at lesser level, as this often just means bitcoind already knows the
					// transaction.
					// FIXME: We can further differentiate here based on the error
					// message which will be available with rust-esplora-client 0.7 and
					// later.
					log_trace!(
						self.logger,
						"Failed to broadcast due to HTTP connection error: {}",
						message
					);
					log_trace!(self.logger, "Failed to broadcast transaction(s) {:?}", txids);
				} else {
					log_error!(
						self.logger,
						"Failed to broadcast due to HTTP connection error: {} - {}",
						status,
						message
					);
					log_error!(self.logger, "Failed to broadcast transaction(s) {:?}", txids);
				}
				log_trace!(self.logger, "Failed broadcast transaction(s) bytes:");
				for tx in txs.iter() {
					log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
				}
			},
			_ => {
				log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
				log_trace!(self.logger, "Failed broadcast transaction(s) bytes:");
				for tx in txs.iter() {
					log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
				}
			},
		}
	}

	fn log_broadcast_error(
		&self, e: impl core::fmt::Display, txids: &[Txid], txs: &SortedTransactions,
	) {
		log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
		log_trace!(self.logger, "Failed broadcast transaction bytes:");
		for tx in txs.iter() {
			log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
		}
	}

	/// Broadcasts `txs` and returns the txids the Esplora server accepted.
	pub(crate) async fn process_transaction_broadcast(&self, txs: SortedTransactions) -> Vec<Txid> {
		let all_txs_are_v3 = txs.iter().all(|tx| tx.version == Version::non_standard(3));
		let mut accepted = Vec::new();
		match txs.len() {
			2.. if all_txs_are_v3 => {
				let txids: Vec<_> = txs.iter().map(|tx| tx.compute_txid()).collect();
				let timeout_fut = tokio::time::timeout(
					Duration::from_secs(self.sync_config.timeouts_config.tx_broadcast_timeout_secs),
					self.esplora_client.submit_package(&txs, None, None),
				);
				match timeout_fut.await {
					Ok(res) => match res {
						Ok(result) => {
							if result.package_msg.eq_ignore_ascii_case("success") {
								log_trace!(
									self.logger,
									"Successfully broadcast transactions {:?}",
									txids
								);
								log_trace!(
									self.logger,
									"Successfully broadcast transactions {:?}",
									result
								);
								accepted = txids;
							} else {
								self.log_broadcast_error(format!("{:?}", result), &txids, &txs);
							}
						},
						Err(e) => self.log_http_error(e, &txids, &txs),
					},
					Err(e) => self.log_broadcast_error(e, &txids, &txs),
				}
			},
			_ => {
				for tx in txs.iter() {
					let txid = tx.compute_txid();
					let timeout_fut = tokio::time::timeout(
						Duration::from_secs(
							self.sync_config.timeouts_config.tx_broadcast_timeout_secs,
						),
						self.esplora_client.broadcast(tx),
					);
					match timeout_fut.await {
						Ok(res) => match res {
							Ok(()) => {
								log_trace!(
									self.logger,
									"Successfully broadcast transaction {}",
									txid
								);
								accepted.push(txid);
							},
							Err(e) => self.log_http_error(e, &[txid], &txs),
						},
						Err(e) => self.log_broadcast_error(e, &[txid], &txs),
					}
				}
			},
		}
		accepted
	}
}

impl Filter for EsploraChainSource {
	fn register_tx(&self, txid: &Txid, script_pubkey: &Script) {
		self.tx_sync.register_tx(txid, script_pubkey);
	}
	fn register_output(&self, output: WatchedOutput) {
		self.tx_sync.register_output(output);
	}
}

fn limit(bytes: Option<u32>) -> Option<usize> {
	bytes.map(|bytes| usize::try_from(bytes).unwrap_or(usize::MAX))
}

/// The builder of the client BDK syncs the on-chain wallet through.
fn bdk_client_builder(
	server_url: &str, headers: &HashMap<String, String>, sync_config: &EsploraSyncConfig,
) -> esplora_client::Builder {
	let EsploraResponseLimits {
		max_redirects,
		max_raw_response_size,
		max_response_size,
		max_error_message_len,
		max_history_prevout_bytes,
		max_history_page_prevout_bytes,
	} = sync_config.response_limits;
	let mut builder = esplora_client::Builder::new(server_url)
		.timeout(sync_config.timeouts_config.per_request_timeout_secs as u64);
	for (header_name, header_value) in headers {
		builder = builder.header(header_name, header_value);
	}
	builder.max_redirects = limit(max_redirects);
	builder.max_raw_response_size = limit(max_raw_response_size);
	builder.max_response_size = limit(max_response_size);
	builder.max_error_message_len = limit(max_error_message_len);
	builder.max_history_prevout_bytes = limit(max_history_prevout_bytes);
	builder.max_history_page_prevout_bytes = limit(max_history_page_prevout_bytes);
	builder
}

/// The builder of the client LDK syncs the Lightning wallet through, which reads no history page.
fn ldk_client_builder(
	server_url: &str, headers: &HashMap<String, String>, sync_config: &EsploraSyncConfig,
) -> ldk_esplora_client::Builder {
	let EsploraResponseLimits {
		max_redirects,
		max_raw_response_size,
		max_response_size,
		max_error_message_len,
		max_history_prevout_bytes: _,
		max_history_page_prevout_bytes: _,
	} = sync_config.response_limits;
	let mut builder = ldk_esplora_client::Builder::new(server_url)
		.timeout(Duration::from_secs(sync_config.timeouts_config.per_request_timeout_secs as u64));
	for (header_name, header_value) in headers {
		builder = builder.header(header_name, header_value);
	}
	builder.max_redirects = limit(max_redirects);
	builder.max_raw_response_size = limit(max_raw_response_size);
	builder.max_response_size = limit(max_response_size);
	builder.max_error_message_len = limit(max_error_message_len);
	builder
}

#[cfg(test)]
mod tests {
	use super::*;

	fn limited() -> EsploraSyncConfig {
		EsploraSyncConfig {
			response_limits: EsploraResponseLimits {
				max_redirects: Some(0),
				max_raw_response_size: Some(4_000_001),
				max_response_size: Some(8_000_002),
				max_error_message_len: Some(512),
				max_history_prevout_bytes: Some(1_000_003),
				max_history_page_prevout_bytes: Some(16_000_004),
			},
			..EsploraSyncConfig::default()
		}
	}

	#[test]
	fn default_limits_leave_both_clients_unbounded() {
		let config = EsploraSyncConfig::default();
		let headers = HashMap::new();
		let bdk = bdk_client_builder("http://esplora", &headers, &config);
		let ldk = ldk_client_builder("http://esplora", &headers, &config);
		assert_eq!(
			(
				bdk.max_redirects,
				bdk.max_raw_response_size,
				bdk.max_response_size,
				bdk.max_error_message_len,
				bdk.max_history_prevout_bytes,
				bdk.max_history_page_prevout_bytes,
			),
			(None, None, None, None, None, None)
		);
		assert_eq!(
			(
				ldk.max_redirects,
				ldk.max_raw_response_size,
				ldk.max_response_size,
				ldk.max_error_message_len,
			),
			(None, None, None, None)
		);
	}

	#[test]
	fn limits_reach_both_clients() {
		let config = limited();
		let headers = HashMap::from([("Authorization".to_string(), "Bearer t".to_string())]);
		let bdk = bdk_client_builder("http://esplora", &headers, &config);
		let ldk = ldk_client_builder("http://esplora", &headers, &config);
		assert_eq!(
			(
				bdk.max_redirects,
				bdk.max_raw_response_size,
				bdk.max_response_size,
				bdk.max_error_message_len,
				bdk.max_history_prevout_bytes,
				bdk.max_history_page_prevout_bytes,
			),
			(
				Some(0),
				Some(4_000_001),
				Some(8_000_002),
				Some(512),
				Some(1_000_003),
				Some(16_000_004)
			)
		);
		assert_eq!(
			(
				ldk.max_redirects,
				ldk.max_raw_response_size,
				ldk.max_response_size,
				ldk.max_error_message_len,
			),
			(Some(0), Some(4_000_001), Some(8_000_002), Some(512))
		);
		assert_eq!(bdk.headers, headers);
		assert_eq!(ldk.headers, headers);
		let timeout_secs = config.timeouts_config.per_request_timeout_secs as u64;
		assert_eq!(bdk.timeout, Some(timeout_secs));
		assert_eq!(ldk.timeout, Some(Duration::from_secs(timeout_secs)));
	}
}
