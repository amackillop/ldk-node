// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Objects and traits for data persistence.

#[cfg(feature = "storage-vss")]
pub mod freshness;
#[cfg(feature = "storage-filesystem")]
pub(crate) mod fs_store;
#[cfg(feature = "storage-postgres")]
pub mod postgres_store;
#[cfg(feature = "storage-sqlite")]
pub mod sqlite_store;
#[cfg(test)]
pub(crate) mod test_utils;
pub(crate) mod utils;
#[cfg(all(test, feature = "storage-vss"))]
mod vss_freshness_tests;
#[cfg(feature = "storage-vss")]
mod vss_lease;
#[cfg(all(test, feature = "storage-vss"))]
mod vss_lease_tests;
#[cfg(feature = "storage-vss")]
mod vss_manifest;
#[cfg(feature = "storage-vss")]
pub mod vss_store;
#[cfg(feature = "storage-vss")]
mod vss_versions;

/// The event queue will be persisted under this key.
pub(crate) const EVENT_QUEUE_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
pub(crate) const EVENT_QUEUE_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const EVENT_QUEUE_PERSISTENCE_KEY: &str = "events";

/// The peer information will be persisted under this key.
pub(crate) const PEER_INFO_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
pub(crate) const PEER_INFO_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const PEER_INFO_PERSISTENCE_KEY: &str = "peers";

/// The payment information will be persisted under this prefix.
pub(crate) const PAYMENT_INFO_PERSISTENCE_PRIMARY_NAMESPACE: &str = "payments";
pub(crate) const PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// Inbound BOLT11 payment-hash index entries and backfill metadata.
pub(crate) const INBOUND_PAYMENT_HASH_INDEX_PRIMARY_NAMESPACE: &str = "inbound_payments_by_hash";
pub(crate) const INBOUND_PAYMENT_HASH_INDEX_SECONDARY_NAMESPACE: &str = "";
pub(crate) const INBOUND_PAYMENT_HASH_INDEX_META_SECONDARY_NAMESPACE: &str = "meta";
pub(crate) const INBOUND_PAYMENT_HASH_INDEX_VERSION_KEY: &str = "version";

/// Tracked on-chain payments are persisted under this prefix.
pub(crate) const ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_PRIMARY_NAMESPACE: &str = "pending_payments";
pub(crate) const ONCHAIN_PAYMENT_TRACKER_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// Prepared direct on-chain transactions are persisted under this prefix.
pub(crate) const PREPARED_ONCHAIN_TX_PERSISTENCE_PRIMARY_NAMESPACE: &str = "prepared_onchain_txs";
pub(crate) const PREPARED_ONCHAIN_TX_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// The channel transaction provenance facts will be persisted under this prefix.
pub(crate) const CHANNEL_TX_FACTS_PERSISTENCE_PRIMARY_NAMESPACE: &str = "channel_tx_facts";
pub(crate) const CHANNEL_TX_FACTS_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// The splice-outs [`crate::splice_watch::SpliceWatch`] follows on chain: those whose spend is not
/// yet final under one key, and each settled one under its own key in a namespace of their own.
pub(crate) const SPLICE_WATCH_PERSISTENCE_PRIMARY_NAMESPACE: &str = "splice_watch";
pub(crate) const SPLICE_WATCH_LIVE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const SPLICE_WATCH_LIVE_KEY: &str = "live";
pub(crate) const SPLICE_WATCH_SETTLED_SECONDARY_NAMESPACE: &str = "settled";

/// Forwarded payment information is persisted under this primary namespace.
pub(crate) const FORWARDED_PAYMENT_PERSISTENCE_PRIMARY_NAMESPACE: &str = "forwarded_payments";
pub(crate) const FORWARDED_PAYMENT_INFO_PERSISTENCE_SECONDARY_NAMESPACE: &str = "details";
pub(crate) const FORWARDED_PAYMENT_REPLAY_MARKER_PERSISTENCE_SECONDARY_NAMESPACE: &str =
	"replay_markers";
pub(crate) const CHANNEL_FORWARDING_STATS_PERSISTENCE_SECONDARY_NAMESPACE: &str = "channel_stats";
pub(crate) const CHANNEL_PAIR_FORWARDING_STATS_PERSISTENCE_SECONDARY_NAMESPACE: &str =
	"channel_pair_stats";

/// Cached LSPS2 payment leases are persisted under this prefix.
pub(crate) const LSPS2_LEASE_PERSISTENCE_PRIMARY_NAMESPACE: &str = "lsps2_leases";
pub(crate) const LSPS2_LEASE_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// LSPS2 lease cache targets are persisted under this key.
pub(crate) const LSPS2_CACHE_TARGET_PERSISTENCE_PRIMARY_NAMESPACE: &str = "lsps2_cache_targets";
pub(crate) const LSPS2_CACHE_TARGET_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const LSPS2_CACHE_TARGET_PERSISTENCE_KEY: &str = "targets";

/// Established LSPS2 counterparties are persisted under this key.
pub(crate) const LSPS2_ESTABLISHED_PEERS_PERSISTENCE_PRIMARY_NAMESPACE: &str =
	"lsps2_established_peers";
pub(crate) const LSPS2_ESTABLISHED_PEERS_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const LSPS2_ESTABLISHED_PEERS_PERSISTENCE_KEY: &str = "peers";

/// The node metrics will be persisted under this key.
pub(crate) const NODE_METRICS_PRIMARY_NAMESPACE: &str = "";
pub(crate) const NODE_METRICS_SECONDARY_NAMESPACE: &str = "";
pub(crate) const NODE_METRICS_KEY: &str = "node_metrics";

/// The BDK wallet's [`ChangeSet::descriptor`] will be persisted under this key.
///
/// [`ChangeSet::descriptor`]: bdk_wallet::ChangeSet::descriptor
pub(crate) const BDK_WALLET_DESCRIPTOR_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_DESCRIPTOR_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_DESCRIPTOR_KEY: &str = "descriptor";

/// The BDK wallet's [`ChangeSet::change_descriptor`] will be persisted under this key.
///
/// [`ChangeSet::change_descriptor`]: bdk_wallet::ChangeSet::change_descriptor
pub(crate) const BDK_WALLET_CHANGE_DESCRIPTOR_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_CHANGE_DESCRIPTOR_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_CHANGE_DESCRIPTOR_KEY: &str = "change_descriptor";

/// The BDK wallet's [`ChangeSet::network`] will be persisted under this key.
///
/// [`ChangeSet::network`]: bdk_wallet::ChangeSet::network
pub(crate) const BDK_WALLET_NETWORK_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_NETWORK_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_NETWORK_KEY: &str = "network";

/// The BDK wallet's [`ChangeSet::local_chain`] will be persisted under this key.
///
/// [`ChangeSet::local_chain`]: bdk_wallet::ChangeSet::local_chain
pub(crate) const BDK_WALLET_LOCAL_CHAIN_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_LOCAL_CHAIN_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_LOCAL_CHAIN_KEY: &str = "local_chain";

/// The BDK wallet's [`ChangeSet::tx_graph`] will be persisted under this key.
///
/// [`ChangeSet::tx_graph`]: bdk_wallet::ChangeSet::tx_graph
pub(crate) const BDK_WALLET_TX_GRAPH_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_TX_GRAPH_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_TX_GRAPH_KEY: &str = "tx_graph";

/// The BDK wallet's [`ChangeSet::locked_outpoints`] will be persisted under this key.
///
/// [`ChangeSet::locked_outpoints`]: bdk_wallet::ChangeSet::locked_outpoints
pub(crate) const BDK_WALLET_LOCKED_OUTPOINTS_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_LOCKED_OUTPOINTS_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_LOCKED_OUTPOINTS_KEY: &str = "locked_outpoints";

/// The BDK wallet's [`ChangeSet::indexer`] will be persisted under this key.
///
/// [`ChangeSet::indexer`]: bdk_wallet::ChangeSet::indexer
pub(crate) const BDK_WALLET_INDEXER_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_INDEXER_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_INDEXER_KEY: &str = "indexer";

/// The derivation indices of the wallet's address pool will be persisted under this key.
pub(crate) const BDK_WALLET_ADDRESS_POOL_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_ADDRESS_POOL_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_ADDRESS_POOL_KEY: &str = "address_pool";

/// The wallet's tracked self-split transaction and rolling 24-hour fee budget.
pub(crate) const BDK_WALLET_SELF_SPLIT_PRIMARY_NAMESPACE: &str = "bdk_wallet";
pub(crate) const BDK_WALLET_SELF_SPLIT_SECONDARY_NAMESPACE: &str = "";
pub(crate) const BDK_WALLET_SELF_SPLIT_KEY: &str = "self_split_state";

/// Who holds each of the on-chain wallet's output locks, one record rewritten whole.
pub(crate) const INPUT_OWNERS_PERSISTENCE_PRIMARY_NAMESPACE: &str = "input_owners";
pub(crate) const INPUT_OWNERS_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
pub(crate) const INPUT_OWNERS_PERSISTENCE_KEY: &str = "input_owners";
/// Present once the record above was written, whatever its value.
pub(crate) const INPUT_OWNERS_WRITTEN_PERSISTENCE_KEY: &str = "input_owners_written";

/// [`StaticInvoice`]s will be persisted under this key.
///
/// [`StaticInvoice`]: lightning::offers::static_invoice::StaticInvoice
pub(crate) const STATIC_INVOICE_STORE_PRIMARY_NAMESPACE: &str = "static_invoices";
