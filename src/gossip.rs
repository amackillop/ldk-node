// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

#[cfg(feature = "chain-bitcoind")]
use lightning_block_sync::gossip::GossipVerifier;

use crate::chain::ChainSource;
use crate::config::RGS_SNAPSHOT_MAX_SIZE;
use crate::logger::{log_error, log_trace, LdkLogger, Logger};
use crate::runtime::Runtime;
#[cfg(feature = "chain-bitcoind")]
use crate::runtime::RuntimeSpawner;
use crate::types::{GossipSync, Graph, P2PGossipSync, RapidGossipSync, UtxoLookup};
use crate::Error;

pub(crate) enum GossipSource {
	P2PNetwork {
		gossip_sync: Arc<P2PGossipSync>,
	},
	RapidGossipSync {
		gossip_sync: Arc<RapidGossipSync>,
		server_url: String,
		timeout_secs: u64,
		latest_sync_timestamp: AtomicU32,
		// Held for a whole sync, with the last sync's outcome, so a manual sync waits out one in
		// flight and takes its outcome.
		last_sync: tokio::sync::Mutex<Option<Result<u32, Error>>>,
		// 32 bits, as some targets lack 64-bit atomics; only compared for a change, so it may wrap.
		syncs_completed: AtomicU32,
		logger: Arc<Logger>,
	},
}

impl GossipSource {
	pub fn new_p2p(
		network_graph: Arc<Graph>, chain_source: Arc<ChainSource>, runtime: Arc<Runtime>,
		logger: Arc<Logger>,
	) -> Self {
		#[cfg(feature = "chain-bitcoind")]
		let verifier = chain_source.as_utxo_source().map(|utxo_source| {
			Arc::new(GossipVerifier::new(Arc::new(utxo_source), RuntimeSpawner::new(runtime)))
				as Arc<UtxoLookup>
		});
		#[cfg(not(feature = "chain-bitcoind"))]
		let verifier: Option<Arc<UtxoLookup>> = {
			let _ = (chain_source, runtime);
			None
		};

		let gossip_sync = Arc::new(P2PGossipSync::new(network_graph, verifier, logger));
		Self::P2PNetwork { gossip_sync }
	}

	pub fn new_rgs(
		server_url: String, timeout_secs: u64, latest_sync_timestamp: u32,
		network_graph: Arc<Graph>, logger: Arc<Logger>,
	) -> Self {
		let gossip_sync = Arc::new(RapidGossipSync::new(network_graph, Arc::clone(&logger)));
		let latest_sync_timestamp = AtomicU32::new(latest_sync_timestamp);
		Self::RapidGossipSync {
			gossip_sync,
			server_url,
			timeout_secs,
			latest_sync_timestamp,
			last_sync: tokio::sync::Mutex::new(None),
			syncs_completed: AtomicU32::new(0),
			logger,
		}
	}

	pub fn is_rgs(&self) -> bool {
		matches!(self, Self::RapidGossipSync { .. })
	}

	pub fn as_gossip_sync(&self) -> GossipSync {
		match self {
			Self::RapidGossipSync { gossip_sync, .. } => GossipSync::Rapid(Arc::clone(gossip_sync)),
			Self::P2PNetwork { gossip_sync, .. } => GossipSync::P2P(Arc::clone(gossip_sync)),
		}
	}

	pub async fn update_rgs_snapshot(&self) -> Result<u32, Error> {
		self.sync(false).await
	}

	/// Like [`Self::update_rgs_snapshot`], but if another sync completes while this one waits for
	/// it, returns that sync's outcome instead of syncing again.
	pub async fn sync_or_join_rgs_snapshot(&self) -> Result<u32, Error> {
		self.sync(true).await
	}

	async fn sync(&self, join: bool) -> Result<u32, Error> {
		match self {
			Self::P2PNetwork { .. } => Ok(0),
			Self::RapidGossipSync { last_sync, syncs_completed, .. } => {
				let seen = syncs_completed.load(Ordering::Acquire);
				let mut last = last_sync.lock().await;
				if let (true, Some(outcome)) =
					(join && syncs_completed.load(Ordering::Acquire) != seen, *last)
				{
					return outcome;
				}
				let outcome = self.download().await;
				*last = Some(outcome);
				syncs_completed.fetch_add(1, Ordering::AcqRel);
				outcome
			},
		}
	}

	async fn download(&self) -> Result<u32, Error> {
		match self {
			Self::P2PNetwork { .. } => Ok(0),
			Self::RapidGossipSync {
				gossip_sync,
				server_url,
				timeout_secs,
				latest_sync_timestamp,
				logger,
				..
			} => {
				let query_timestamp = latest_sync_timestamp.load(Ordering::Acquire);
				let query_url = format!("{}/{}", server_url, query_timestamp);

				let query = bitreq::get(query_url)
					.with_max_body_size(Some(RGS_SNAPSHOT_MAX_SIZE))
					.with_timeout(*timeout_secs);
				let response = query.send_async().await.map_err(|e| {
					log_error!(logger, "Failed to retrieve RGS gossip update: {e}");
					Error::GossipUpdateTimeout
				})?;

				match response.status_code {
					200 => {
						let gossip_sync = Arc::clone(gossip_sync);
						// Keeps running if this future is dropped, so it must only touch memory.
						let update = tokio::task::spawn_blocking(move || {
							gossip_sync.update_network_graph(response.as_bytes())
						});
						let new_latest_sync_timestamp = update
							.await
							.map_err(|e| match e.try_into_panic() {
								Ok(panic) => std::panic::resume_unwind(panic),
								Err(e) => {
									log_error!(logger, "The RGS graph update did not run: {e}");
									Error::GossipUpdateFailed
								},
							})?
							.map_err(|e| {
								log_trace!(
									logger,
									"Failed to update network graph with RGS data: {:?}",
									e
								);
								Error::GossipUpdateFailed
							})?;
						latest_sync_timestamp.store(new_latest_sync_timestamp, Ordering::Release);
						Ok(new_latest_sync_timestamp)
					},
					code => {
						log_trace!(logger, "Failed to retrieve RGS gossip update: HTTP {}", code);
						Err(Error::GossipUpdateFailed)
					},
				}
			},
		}
	}
}
