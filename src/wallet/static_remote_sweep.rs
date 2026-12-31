// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Recovers `to_remote` outputs of counterparty force-closes from the seed alone, for when the
//! `ChannelMonitor`s are lost.
//!
//! Every script a static payment key can pay is looked up on the Esplora server, and confirmed
//! outputs nothing else in this node tracks are swept into the on-chain wallet.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::locktime::absolute::LockTime;
use bitcoin::policy::MAX_STANDARD_TX_WEIGHT;
use bitcoin::{FeeRate, OutPoint, ScriptBuf, Transaction, TxOut, Txid, WPubkeyHash};
use esplora_client::{AsyncClient, Utxo};
use lightning::chain::chaininterface::{
	FEERATE_FLOOR_SATS_PER_KW, INCREMENTAL_RELAY_FEE_SAT_PER_1000_WEIGHT,
};
use lightning::chain::transaction::OutPoint as LdkOutPoint;
use lightning::ln::msgs::DecodeError;
use lightning::sign::{V2StaticPaymentOutput, V2StaticPaymentScriptKind};
use lightning::util::persist::KVStore;
use lightning::util::ser::{Readable, Writeable};
use lightning::{impl_writeable_tlv_based, io};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{Wallet, WalletKeysManager};
use crate::fee_estimator::{ConfirmationTarget, FeeEstimator};
use crate::logger::{log_info, log_warn, LdkLogger};
use crate::{Error, Node};

const RECORD_NAMESPACE: &str = "static_remote_sweeps";
const RECORD_KEY: &str = "pending";

const SCAN_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ATTEMPTS: u32 = 8;
const FIRST_BACKOFF: Duration = Duration::from_millis(250);
const FIRST_PACE: Duration = Duration::from_millis(200);
const MAX_PACE: Duration = Duration::from_millis(250);

/// Version, lock time, output count and one P2WPKH output.
const BASE_NON_WITNESS_SIZE: u64 = 4 + 4 + 1 + 31;
/// Outpoint, empty script and sequence.
const INPUT_NON_WITNESS_SIZE: u64 = 41;
const SEGWIT_MARKER_WEIGHT: u64 = 2;
// Witness weights of `sign_v2_static_payment_outputs` with rust-lightning's default
// `grind_signatures`, which shortens each signature by one byte.
const P2WPKH_WITNESS_WEIGHT: u64 = 107;
const KEYED_ANCHOR_WITNESS_WEIGHT: u64 = 111;

/// A sweep transaction handed to the chain source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweptBatch {
	/// The sweep transaction.
	pub txid: Txid,
	/// The amount the sweep pays to the on-chain wallet, after the fee.
	pub swept_sats: u64,
	/// The on-chain fee of the sweep.
	pub fee_sats: u64,
}

/// A sweep a dry run would make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreviewedSweep {
	/// The number of outputs the sweep would spend.
	pub inputs: u32,
	/// The amount the sweep would pay to the on-chain wallet, after the fee.
	pub swept_sats: u64,
	/// The on-chain fee of the sweep.
	pub fee_sats: u64,
}

/// The result of [`Node::sweep_v2_static_remote_outputs`].
///
/// Only outputs of channels the counterparty has already closed can be found; a channel that is
/// still open has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticRemoteSweepReport {
	/// The number of scripts looked up.
	pub scanned_scripts: u32,
	/// Unspent outputs found that no `ChannelMonitor` or output sweeper of this node tracks,
	/// confirmed or not.
	pub outputs_found: u32,
	/// Sweeps broadcast by this call, replacements included.
	pub new_sweeps: Vec<SweptBatch>,
	/// Sweeps of earlier calls which have not confirmed yet.
	pub pending_sweeps: Vec<SweptBatch>,
	/// Sweeps a dry run would make. Empty otherwise.
	pub previewed_sweeps: Vec<PreviewedSweep>,
	/// Confirmed outputs left alone as they are worth less than the fee to spend them.
	pub skipped_uneconomic_outputs: u32,
	/// Outputs waiting for their first confirmation, which a later call can sweep.
	pub unconfirmed_outputs_count: u32,
	/// The total value of [`Self::unconfirmed_outputs_count`].
	pub unconfirmed_sats: u64,
}

/// A read from the chain source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainQuery {
	/// The unspent outputs of one of the scripts.
	ScriptUtxos {
		/// The static payment key's derivation index.
		key_index: u16,
		/// Whether this is the keyed-anchor P2WSH script rather than the P2WPKH one.
		keyed_anchor: bool,
	},
	/// Whether an earlier sweep confirmed.
	SweepStatus {
		/// The sweep transaction.
		txid: Txid,
	},
	/// Whether an input of an earlier sweep was spent.
	SpendStatus {
		/// The input looked up.
		outpoint: OutPoint,
	},
}

/// Why a request to the chain source failed.
#[derive(Debug)]
pub enum RequestError {
	/// The Esplora client failed or the server refused the request.
	Client(esplora_client::Error),
	/// No response arrived in time.
	TimedOut {
		/// The time waited, in seconds.
		timeout_secs: u64,
	},
}

impl RequestError {
	fn is_transient(&self) -> bool {
		match self {
			Self::Client(esplora_client::Error::HttpResponse { status, .. }) => {
				*status == 429 || (500..600).contains(status)
			},
			Self::Client(esplora_client::Error::Reqwest(_)) => true,
			Self::Client(_) => false,
			Self::TimedOut { .. } => true,
		}
	}

	fn is_rate_limit(&self) -> bool {
		matches!(self, Self::Client(esplora_client::Error::HttpResponse { status: 429, .. }))
	}

	/// Whether the server answered that it will not take the transaction, rather than leaving its
	/// fate unknown.
	fn is_rejection(&self) -> bool {
		matches!(self, Self::Client(esplora_client::Error::HttpResponse { status: 400, .. }))
	}
}

impl fmt::Display for RequestError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Client(e) => write!(f, "{}", e),
			Self::TimedOut { timeout_secs } => write!(f, "no response within {}s", timeout_secs),
		}
	}
}

/// An error of [`Node::sweep_v2_static_remote_outputs`].
#[derive(Debug)]
pub enum StaticRemoteSweepError {
	/// The sweep may or may not have reached the mempool. It is on record, so calling again
	/// rebroadcasts it.
	BroadcastAmbiguous {
		/// The sweep transaction.
		txid: Txid,
		/// The underlying failure.
		source: RequestError,
	},
	/// The server refused the sweep, which is no longer on record.
	BroadcastFailed {
		/// The sweep transaction.
		txid: Txid,
		/// The underlying failure.
		source: RequestError,
	},
	/// A read from the chain source failed. Nothing was broadcast.
	ChainQuery {
		/// What was being read.
		query: ChainQuery,
		/// How many times the request was made.
		attempts: u32,
		/// The underlying failure.
		source: RequestError,
	},
	/// Only Esplora chain sources can be scanned.
	ChainSourceNotSupported,
	/// The Esplora client could not be built.
	Client {
		/// The underlying failure.
		source: esplora_client::Error,
	},
	/// The record of pending sweeps does not decode.
	CorruptRecord {
		/// The underlying failure.
		source: DecodeError,
	},
	/// No address could be had from the on-chain wallet.
	Destination {
		/// The underlying failure.
		source: Error,
	},
	/// The fee rate is below the relay floor.
	FeeRateBelowFloor {
		/// The rejected fee rate.
		fee_rate: FeeRate,
		/// The lowest fee rate the signer accepts.
		floor: FeeRate,
	},
	/// The fee rate is above the caller's limit.
	FeeRateOverLimit {
		/// The rejected fee rate.
		fee_rate: FeeRate,
		/// The caller's highest accepted fee rate.
		limit: FeeRate,
	},
	/// The node is not running, or stopped itself.
	Node {
		/// The underlying failure.
		source: Error,
	},
	/// An output has an index LDK cannot represent.
	OutpointNotSupported {
		/// The output concerned.
		outpoint: OutPoint,
	},
	/// Scanning did not finish in time. Nothing was broadcast.
	ScanTimeout {
		/// The time waited, in seconds.
		timeout_secs: u64,
	},
	/// LDK refused to sign the sweep.
	Signing {
		/// The number of inputs of the sweep.
		inputs: usize,
		/// The fee rate of the sweep.
		fee_rate: FeeRate,
	},
	/// The record of pending sweeps could not be read or written.
	Store {
		/// Whether writing, rather than reading, failed.
		write: bool,
		/// The underlying failure.
		source: io::Error,
	},
	/// The sweep was broadcast but the on-chain wallet could not record it. The next wallet sync
	/// finds it.
	WalletRecord {
		/// The sweep transaction.
		txid: Txid,
		/// The underlying failure.
		source: Error,
	},
}

impl fmt::Display for StaticRemoteSweepError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::BroadcastAmbiguous { txid, source } => {
				write!(f, "broadcast of sweep {} has an unknown outcome: {}", txid, source)
			},
			Self::BroadcastFailed { txid, source } => {
				write!(f, "broadcast of sweep {} was refused: {}", txid, source)
			},
			Self::ChainQuery { query, attempts, source } => {
				write!(f, "chain query {:?} failed after {} attempts: {}", query, attempts, source)
			},
			Self::ChainSourceNotSupported => write!(f, "scanning needs an Esplora chain source"),
			Self::Client { source } => write!(f, "failed to build Esplora client: {}", source),
			Self::CorruptRecord { source } => {
				write!(f, "failed to decode the pending sweeps: {:?}", source)
			},
			Self::Destination { source } => write!(f, "no destination address: {}", source),
			Self::FeeRateBelowFloor { fee_rate, floor } => write!(
				f,
				"fee rate of {} sat/kWU is below the floor of {} sat/kWU",
				fee_rate.to_sat_per_kwu(),
				floor.to_sat_per_kwu()
			),
			Self::FeeRateOverLimit { fee_rate, limit } => write!(
				f,
				"fee rate of {} sat/kWU is above the limit of {} sat/kWU",
				fee_rate.to_sat_per_kwu(),
				limit.to_sat_per_kwu()
			),
			Self::Node { source } => write!(f, "{}", source),
			Self::OutpointNotSupported { outpoint } => {
				write!(f, "output index of {} is out of range", outpoint)
			},
			Self::ScanTimeout { timeout_secs } => {
				write!(f, "scan did not finish within {}s", timeout_secs)
			},
			Self::Signing { inputs, fee_rate } => write!(
				f,
				"failed to sign a sweep of {} inputs at {} sat/kWU",
				inputs,
				fee_rate.to_sat_per_kwu()
			),
			Self::Store { write, source } => write!(
				f,
				"failed to {} the pending sweeps: {}",
				if *write { "write" } else { "read" },
				source
			),
			Self::WalletRecord { txid, source } => {
				write!(f, "failed to record sweep {} in the wallet: {}", txid, source)
			},
		}
	}
}

impl std::error::Error for StaticRemoteSweepError {}

/// What the chain source lends a sweep.
pub(crate) struct SweepBackend {
	/// A client which does not retry by itself, so that rate limits are seen here.
	pub(crate) client: AsyncClient,
	pub(crate) server_url: String,
	pub(crate) concurrency: usize,
	pub(crate) request_timeout: Duration,
	pub(crate) broadcast_timeout: Duration,
}

/// Spaces request starts out once the server rate limits.
#[derive(Debug)]
struct Pace {
	enabled: bool,
	interval: Duration,
	next_start: Instant,
	generation: u32,
}

impl Pace {
	fn new(enabled: bool, now: Instant) -> Self {
		Self { enabled, interval: Duration::ZERO, next_start: now, generation: 0 }
	}

	/// Returns when the next request may start, and the pace it starts under.
	fn reserve(&mut self, now: Instant) -> (Instant, u32) {
		let start = self.next_start.max(now);
		self.next_start = start + self.interval;
		(start, self.generation)
	}

	/// Slows down, once for all the requests started under one pace.
	fn rate_limited(&mut self, generation: u32) {
		if self.enabled && generation == self.generation {
			self.interval = (self.interval * 5 / 4).clamp(FIRST_PACE, MAX_PACE);
			self.generation = self.generation.wrapping_add(1);
		}
	}
}

fn is_loopback(server_url: &str) -> bool {
	let after_scheme = server_url.split_once("://").map_or(server_url, |(_, rest)| rest);
	let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
	let host_port = authority.rsplit_once('@').map_or(authority, |(_, rest)| rest);
	let host = match host_port.strip_prefix('[') {
		Some(rest) => rest.split(']').next().unwrap_or(""),
		None => host_port.split(':').next().unwrap_or(""),
	};
	matches!(host, "127.0.0.1" | "::1" | "localhost")
}

#[derive(Clone)]
struct Requests {
	client: AsyncClient,
	pace: Arc<Mutex<Pace>>,
	timeout: Duration,
}

impl Requests {
	async fn read<T, F>(
		&self, query: ChainQuery, request: impl Fn(AsyncClient) -> F,
	) -> Result<T, StaticRemoteSweepError>
	where
		F: Future<Output = Result<T, esplora_client::Error>>,
	{
		let mut attempts = 0;
		loop {
			let (start, generation) = self.pace.lock().expect("lock").reserve(Instant::now());
			tokio::time::sleep_until(start).await;
			attempts += 1;
			let response = tokio::time::timeout(self.timeout, request(self.client.clone())).await;
			let error = match response {
				Ok(Ok(value)) => return Ok(value),
				Ok(Err(e)) => RequestError::Client(e),
				Err(_) => RequestError::TimedOut { timeout_secs: self.timeout.as_secs() },
			};
			if error.is_rate_limit() {
				self.pace.lock().expect("lock").rate_limited(generation);
			}
			if !error.is_transient() || attempts >= MAX_ATTEMPTS {
				return Err(StaticRemoteSweepError::ChainQuery { query, attempts, source: error });
			}
			tokio::time::sleep(FIRST_BACKOFF * 2u32.pow(attempts.min(6) - 1)).await;
		}
	}
}

type Script = (u16, V2StaticPaymentScriptKind, ScriptBuf);
type FoundUtxo = (Script, Utxo);

async fn scan(
	requests: &Requests, scripts: Vec<Script>, concurrency: usize,
) -> Result<Vec<FoundUtxo>, StaticRemoteSweepError> {
	let mut remaining = scripts.into_iter();
	let mut in_flight = JoinSet::new();
	let mut found = Vec::new();
	loop {
		while in_flight.len() < concurrency.max(1) {
			let Some(script) = remaining.next() else { break };
			let requests = requests.clone();
			in_flight.spawn(async move {
				let (key_index, kind, spk) = &script;
				let query = ChainQuery::ScriptUtxos {
					key_index: *key_index,
					keyed_anchor: *kind == V2StaticPaymentScriptKind::P2wshKeyedAnchor,
				};
				let utxos = requests
					.read(query, |client| {
						let spk = spk.clone();
						async move { client.get_scripthash_utxos(&spk).await }
					})
					.await?;
				Ok::<_, StaticRemoteSweepError>((script, utxos))
			});
		}
		match in_flight.join_next().await {
			Some(joined) => {
				let (script, utxos) = joined.expect("scan task neither panics nor is aborted")?;
				found.extend(utxos.into_iter().map(|utxo| (script.clone(), utxo)));
			},
			None => return Ok(found),
		}
	}
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
	confirmed: Vec<V2StaticPaymentOutput>,
	outputs: u32,
	unconfirmed_count: u32,
	unconfirmed_sats: u64,
}

/// Sorts the scan's outputs by what may be done with them.
///
/// Every output needs a confirmation: a zero-fee commitment is TRUC, so a sweep of its unconfirmed
/// output is refused, and a keyed-anchor output is locked for one block.
fn classify(
	found: Vec<FoundUtxo>, tracked_scripts: &HashSet<ScriptBuf>,
	tracked_outpoints: &HashSet<OutPoint>, pending_outpoints: &HashSet<OutPoint>,
) -> Result<Found, StaticRemoteSweepError> {
	found.into_iter().try_fold(Found::default(), |mut acc, ((key_index, kind, spk), utxo)| {
		let outpoint = OutPoint { txid: utxo.txid, vout: utxo.vout };
		if tracked_scripts.contains(&spk) || tracked_outpoints.contains(&outpoint) {
			return Ok(acc);
		}
		acc.outputs += 1;
		if !utxo.status.confirmed {
			acc.unconfirmed_count += 1;
			acc.unconfirmed_sats = acc.unconfirmed_sats.saturating_add(utxo.value.to_sat());
		} else if !pending_outpoints.contains(&outpoint) {
			let index = u16::try_from(utxo.vout)
				.map_err(|_| StaticRemoteSweepError::OutpointNotSupported { outpoint })?;
			acc.confirmed.push(V2StaticPaymentOutput {
				outpoint: LdkOutPoint { txid: utxo.txid, index },
				output: TxOut { value: utxo.value, script_pubkey: spk },
				key_index,
				kind,
			});
		}
		Ok(acc)
	})
}

fn witness_weight(kind: V2StaticPaymentScriptKind) -> u64 {
	match kind {
		V2StaticPaymentScriptKind::P2wpkh => P2WPKH_WITNESS_WEIGHT,
		V2StaticPaymentScriptKind::P2wshKeyedAnchor => KEYED_ANCHOR_WITNESS_WEIGHT,
	}
}

fn input_weight(output: &V2StaticPaymentOutput) -> u64 {
	INPUT_NON_WITNESS_SIZE * 4 + witness_weight(output.kind)
}

/// The weight of a sweep of `inputs` outputs whose [`input_weight`]s add up to `inputs_weight`.
fn sweep_weight(inputs: usize, inputs_weight: u64) -> u64 {
	let count_size = if inputs < 0xfd { 1 } else { 3 };
	(BASE_NON_WITNESS_SIZE + count_size) * 4 + SEGWIT_MARKER_WEIGHT + inputs_weight
}

fn fee_for(weight: u64, fee_rate: FeeRate) -> u64 {
	weight.saturating_mul(fee_rate.to_sat_per_kwu()).div_ceil(1000)
}

fn total_value(outputs: &[V2StaticPaymentOutput]) -> u64 {
	outputs.iter().map(|o| o.output.value.to_sat()).fold(0, u64::saturating_add)
}

fn placeholder_destination() -> ScriptBuf {
	ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros())
}

#[derive(Debug, PartialEq, Eq)]
struct Batch {
	outputs: Vec<V2StaticPaymentOutput>,
	swept_sats: u64,
	fee_sats: u64,
}

impl Batch {
	/// Returns `None` if the outputs would leave dust after the fee.
	fn new(outputs: Vec<V2StaticPaymentOutput>, fee_rate: FeeRate) -> Option<Self> {
		let inputs_weight = outputs.iter().map(input_weight).sum();
		let fee_sats = fee_for(sweep_weight(outputs.len(), inputs_weight), fee_rate);
		let swept_sats = total_value(&outputs).checked_sub(fee_sats)?;
		(swept_sats >= placeholder_destination().minimal_non_dust().to_sat()).then_some(Self {
			outputs,
			swept_sats,
			fee_sats,
		})
	}
}

/// Groups the outputs worth spending into standard transactions, and counts the others.
fn plan(outputs: Vec<V2StaticPaymentOutput>, fee_rate: FeeRate) -> (Vec<Batch>, u32) {
	let (mut economic, uneconomic): (Vec<_>, Vec<_>) = outputs
		.into_iter()
		.partition(|o| o.output.value.to_sat() > fee_for(input_weight(o), fee_rate));
	let mut skipped = uneconomic.len() as u32;
	economic.sort_by(|a, b| b.output.value.cmp(&a.output.value));

	let mut groups: Vec<(Vec<V2StaticPaymentOutput>, u64)> = Vec::new();
	for output in economic {
		let weight = input_weight(&output);
		match groups.last_mut() {
			Some((group, total))
				if sweep_weight(group.len() + 1, *total + weight)
					<= u64::from(MAX_STANDARD_TX_WEIGHT) =>
			{
				group.push(output);
				*total += weight;
			},
			_ => groups.push((vec![output], weight)),
		}
	}

	let batches = groups
		.into_iter()
		.filter_map(|(group, _)| {
			let inputs = group.len() as u32;
			let batch = Batch::new(group, fee_rate);
			if batch.is_none() {
				skipped += inputs;
			}
			batch
		})
		.collect();
	(batches, skipped)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingInput {
	outpoint: OutPoint,
	output: TxOut,
	key_index: u16,
	keyed_anchor: bool,
}

impl_writeable_tlv_based!(PendingInput, {
	(0, outpoint, required),
	(2, output, required),
	(4, key_index, required),
	(6, keyed_anchor, required),
});

impl From<&V2StaticPaymentOutput> for PendingInput {
	fn from(o: &V2StaticPaymentOutput) -> Self {
		Self {
			outpoint: o.outpoint.into_bitcoin_outpoint(),
			output: o.output.clone(),
			key_index: o.key_index,
			keyed_anchor: o.kind == V2StaticPaymentScriptKind::P2wshKeyedAnchor,
		}
	}
}

impl PendingInput {
	fn to_output(&self) -> Result<V2StaticPaymentOutput, StaticRemoteSweepError> {
		let index = u16::try_from(self.outpoint.vout).map_err(|_| {
			StaticRemoteSweepError::OutpointNotSupported { outpoint: self.outpoint }
		})?;
		Ok(V2StaticPaymentOutput {
			outpoint: LdkOutPoint { txid: self.outpoint.txid, index },
			output: self.output.clone(),
			key_index: self.key_index,
			kind: if self.keyed_anchor {
				V2StaticPaymentScriptKind::P2wshKeyedAnchor
			} else {
				V2StaticPaymentScriptKind::P2wpkh
			},
		})
	}
}

/// A signed sweep not yet seen to confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingSweep {
	tx: Transaction,
	fee_rate_sat_per_kwu: u64,
	inputs: Vec<PendingInput>,
}

impl_writeable_tlv_based!(PendingSweep, {
	(0, tx, required),
	(2, fee_rate_sat_per_kwu, required),
	(4, inputs, required_vec),
});

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PendingSweeps {
	sweeps: Vec<PendingSweep>,
}

impl_writeable_tlv_based!(PendingSweeps, {
	(0, sweeps, optional_vec),
});

impl PendingSweep {
	fn swept_sats(&self) -> u64 {
		self.tx.output.iter().map(|o| o.value.to_sat()).sum()
	}

	fn fee_sats(&self) -> u64 {
		let spent: u64 = self.inputs.iter().map(|i| i.output.value.to_sat()).sum();
		spent.saturating_sub(self.swept_sats())
	}

	fn batch(&self) -> SweptBatch {
		SweptBatch {
			txid: self.tx.compute_txid(),
			swept_sats: self.swept_sats(),
			fee_sats: self.fee_sats(),
		}
	}

	/// The replacement BIP 125 allows at `fee_rate`: a higher fee rate (rule 3) paying for its own
	/// relay on top of the replaced fee (rule 4).
	fn replacement(&self, fee_rate: FeeRate) -> Result<Option<Batch>, StaticRemoteSweepError> {
		if fee_rate.to_sat_per_kwu() <= self.fee_rate_sat_per_kwu {
			return Ok(None);
		}
		let outputs =
			self.inputs.iter().map(PendingInput::to_output).collect::<Result<Vec<_>, _>>()?;
		let inputs_weight = outputs.iter().map(input_weight).sum();
		let vsize = sweep_weight(outputs.len(), inputs_weight).div_ceil(4);
		let increment = (vsize * 4 * INCREMENTAL_RELAY_FEE_SAT_PER_1000_WEIGHT).div_ceil(1000);
		Ok(Batch::new(outputs, fee_rate)
			.filter(|batch| batch.fee_sats >= self.fee_sats().saturating_add(increment)))
	}
}

fn checked_fee_rate(
	fee_rate: FeeRate, limit: Option<FeeRate>,
) -> Result<FeeRate, StaticRemoteSweepError> {
	let floor = FeeRate::from_sat_per_kwu(u64::from(FEERATE_FLOOR_SATS_PER_KW));
	if fee_rate < floor {
		return Err(StaticRemoteSweepError::FeeRateBelowFloor { fee_rate, floor });
	}
	match limit {
		Some(limit) if fee_rate > limit => {
			Err(StaticRemoteSweepError::FeeRateOverLimit { fee_rate, limit })
		},
		_ => Ok(fee_rate),
	}
}

impl WalletKeysManager {
	fn static_remote_scripts(&self) -> Vec<Script> {
		self.inner.v2_counterparty_closed_balance_spks()
	}

	fn sign_static_remote_sweep(
		&self, outputs: &[V2StaticPaymentOutput], destination: ScriptBuf, fee_rate: FeeRate,
		height: u32,
	) -> Result<Transaction, StaticRemoteSweepError> {
		let error = || StaticRemoteSweepError::Signing { inputs: outputs.len(), fee_rate };
		let feerate = u32::try_from(fee_rate.to_sat_per_kwu()).map_err(|_| error())?;
		let locktime = LockTime::from_height(height).unwrap_or(LockTime::ZERO);
		let secp_ctx = bitcoin::secp256k1::Secp256k1::new();
		self.inner
			.sign_v2_static_payment_outputs(outputs, destination, feerate, locktime, &secp_ctx)
			.map_err(|()| error())
	}
}

impl Wallet {
	/// Makes a sweep, whose inputs are not the wallet's, known to it ahead of the next sync.
	async fn record_static_remote_sweep(&self, tx: Transaction) -> Result<(), Error> {
		let mut locked_persister = self.persister.lock().await;
		self.input_owners.fail_stop().admit()?;
		let (events, tip_height, change_set) = {
			let mut locked_wallet = self.inner.lock().expect("lock");
			let seen_at = Self::next_seen_at(&locked_wallet, &tx);
			let events = locked_wallet.apply_unconfirmed_txs_events([(tx, seen_at)]);
			let tip_height = locked_wallet.latest_checkpoint().height();
			(events, tip_height, locked_wallet.take_staged().unwrap_or_default())
		};
		locked_persister.persist_changeset(change_set).await.map_err(|e| {
			log_warn!(self.logger, "Failed to persist wallet: {}", e);
			Error::PersistenceFailed
		})?;
		let (_, settled_ids) =
			self.update_payment_store(events, tip_height).await.map_err(|e| {
				log_warn!(self.logger, "Failed to update payment store: {}", e);
				Error::PersistenceFailed
			})?;
		for id in settled_ids {
			self.remove_entry_of_settled_payment(id).await;
		}
		Ok(())
	}
}

impl Node {
	/// Finds the `to_remote` outputs of channels the counterparty force-closed, using only the
	/// seed, and sweeps the confirmed ones into the on-chain wallet.
	///
	/// Scripts of this node's `ChannelMonitor`s and outputs its output sweeper tracks are left to
	/// them. A sweep is recorded before it is broadcast: calling again rebroadcasts it, or, given
	/// a `fee_rate` high enough for BIP 125, replaces it. `fee_rate` defaults to the channel
	/// funding estimate and `max_fee_rate` bounds either. With `dry_run`, nothing is signed,
	/// written or broadcast.
	///
	/// This looks up 2,000 scripts and blocks until done, for up to ten minutes on a rate-limited
	/// server. Concurrent calls run one after another. Needs an Esplora chain source.
	pub fn sweep_v2_static_remote_outputs(
		&self, fee_rate: Option<FeeRate>, max_fee_rate: Option<FeeRate>, dry_run: bool,
	) -> Result<StaticRemoteSweepReport, StaticRemoteSweepError> {
		if !*self.is_running.read().expect("lock") {
			return Err(StaticRemoteSweepError::Node { source: Error::NotRunning });
		}
		self.runtime.block_on(self.sweep_static_remote(fee_rate, max_fee_rate, dry_run))
	}

	async fn sweep_static_remote(
		&self, requested_fee_rate: Option<FeeRate>, max_fee_rate: Option<FeeRate>, dry_run: bool,
	) -> Result<StaticRemoteSweepReport, StaticRemoteSweepError> {
		let _single_flight = self.static_remote_sweep_lock.lock().await;
		self.fail_stop.admit().map_err(|source| StaticRemoteSweepError::Node { source })?;
		let fee_rate = checked_fee_rate(
			requested_fee_rate.unwrap_or_else(|| {
				self.fee_estimator.estimate_fee_rate(ConfirmationTarget::ChannelFunding)
			}),
			max_fee_rate,
		)?;

		let backend = self.chain_source.static_remote_sweep_backend()?;
		let paced =
			self.config.network != bitcoin::Network::Regtest && !is_loopback(&backend.server_url);
		let requests = Requests {
			client: backend.client.clone(),
			pace: Arc::new(Mutex::new(Pace::new(paced, Instant::now()))),
			timeout: backend.request_timeout,
		};

		let mut pending = self.read_pending_sweeps().await?;
		let scripts = self.keys_manager.static_remote_scripts();
		let scanned_scripts = scripts.len() as u32;
		let reads = async {
			let found = scan(&requests, scripts, backend.concurrency).await?;
			let mut settled = HashSet::new();
			for sweep in &pending.sweeps {
				if is_settled(&requests, sweep).await? {
					settled.insert(sweep.tx.compute_txid());
				}
			}
			Ok::<_, StaticRemoteSweepError>((found, settled))
		};
		let (found, settled) =
			tokio::time::timeout(SCAN_TIMEOUT, reads).await.map_err(|_| {
				StaticRemoteSweepError::ScanTimeout { timeout_secs: SCAN_TIMEOUT.as_secs() }
			})??;

		if !settled.is_empty() {
			pending.sweeps.retain(|sweep| !settled.contains(&sweep.tx.compute_txid()));
			if !dry_run {
				self.write_pending_sweeps(&pending).await?;
			}
		}

		// Read after the scan, so that an output handed over while it ran is left alone too.
		let (tracked_scripts, tracked_outpoints) = self.tracked_static_remote_outputs();
		let pending_outpoints = pending
			.sweeps
			.iter()
			.flat_map(|sweep| sweep.inputs.iter().map(|input| input.outpoint))
			.collect();
		let found = classify(found, &tracked_scripts, &tracked_outpoints, &pending_outpoints)?;

		let mut report = StaticRemoteSweepReport {
			scanned_scripts,
			outputs_found: found.outputs,
			unconfirmed_outputs_count: found.unconfirmed_count,
			unconfirmed_sats: found.unconfirmed_sats,
			..Default::default()
		};
		let (batches, skipped) = plan(found.confirmed, fee_rate);
		report.skipped_uneconomic_outputs = skipped;

		if dry_run {
			report.pending_sweeps = pending.sweeps.iter().map(PendingSweep::batch).collect();
			report.previewed_sweeps = batches
				.iter()
				.map(|batch| PreviewedSweep {
					inputs: batch.outputs.len() as u32,
					swept_sats: batch.swept_sats,
					fee_sats: batch.fee_sats,
				})
				.collect();
			return Ok(report);
		}

		let height = self.channel_manager.current_best_block().height;
		for index in 0..pending.sweeps.len() {
			let previous = pending.sweeps[index].clone();
			let replacement = match requested_fee_rate {
				Some(_) => previous.replacement(fee_rate)?,
				None => None,
			};
			match replacement {
				Some(batch) => {
					let destination = previous.tx.output[0].script_pubkey.clone();
					pending.sweeps[index] =
						self.sign_batch(&batch, destination, fee_rate, height)?;
					self.write_pending_sweeps(&pending).await?;
					let sweep = &pending.sweeps[index];
					if let Err(source) = broadcast(&backend, &sweep.tx).await {
						let txid = sweep.tx.compute_txid();
						if source.is_rejection() {
							// The replaced sweep is still the one in the mempool.
							pending.sweeps[index] = previous;
							self.restore_pending_sweeps(&pending).await;
							return Err(StaticRemoteSweepError::BroadcastFailed { txid, source });
						}
						return Err(StaticRemoteSweepError::BroadcastAmbiguous { txid, source });
					}
					self.record_broadcast_sweep(sweep).await?;
					report.new_sweeps.push(sweep.batch());
				},
				None => {
					match broadcast(&backend, &previous.tx).await {
						Ok(()) => self.record_broadcast_sweep(&previous).await?,
						Err(e) => log_warn!(
							self.logger,
							"Failed to rebroadcast static remote sweep {}: {}",
							previous.tx.compute_txid(),
							e
						),
					}
					report.pending_sweeps.push(previous.batch());
				},
			}
		}

		for batch in batches {
			let destination = self
				.wallet
				.get_new_address()
				.await
				.map_err(|source| StaticRemoteSweepError::Destination { source })?
				.script_pubkey();
			let sweep = self.sign_batch(&batch, destination, fee_rate, height)?;
			let txid = sweep.tx.compute_txid();
			pending.sweeps.push(sweep.clone());
			self.write_pending_sweeps(&pending).await?;
			if let Err(source) = broadcast(&backend, &sweep.tx).await {
				if source.is_rejection() {
					pending.sweeps.pop();
					self.restore_pending_sweeps(&pending).await;
					return Err(StaticRemoteSweepError::BroadcastFailed { txid, source });
				}
				return Err(StaticRemoteSweepError::BroadcastAmbiguous { txid, source });
			}
			self.record_broadcast_sweep(&sweep).await?;
			log_info!(self.logger, "Broadcast static remote sweep {}", txid);
			report.new_sweeps.push(sweep.batch());
		}

		Ok(report)
	}

	fn sign_batch(
		&self, batch: &Batch, destination: ScriptBuf, fee_rate: FeeRate, height: u32,
	) -> Result<PendingSweep, StaticRemoteSweepError> {
		let tx = self.keys_manager.sign_static_remote_sweep(
			&batch.outputs,
			destination,
			fee_rate,
			height,
		)?;
		Ok(PendingSweep {
			tx,
			fee_rate_sat_per_kwu: fee_rate.to_sat_per_kwu(),
			inputs: batch.outputs.iter().map(PendingInput::from).collect(),
		})
	}

	async fn record_broadcast_sweep(
		&self, sweep: &PendingSweep,
	) -> Result<(), StaticRemoteSweepError> {
		self.wallet.record_static_remote_sweep(sweep.tx.clone()).await.map_err(|source| {
			StaticRemoteSweepError::WalletRecord { txid: sweep.tx.compute_txid(), source }
		})
	}

	/// The scripts and outputs LDK will spend itself.
	fn tracked_static_remote_outputs(&self) -> (HashSet<ScriptBuf>, HashSet<OutPoint>) {
		let scripts = self
			.chain_monitor
			.list_monitors()
			.into_iter()
			.filter_map(|channel_id| {
				self.chain_monitor
					.get_monitor(channel_id)
					.ok()
					.and_then(|monitor| monitor.get_counterparty_payment_script())
			})
			.collect();
		let outpoints = self
			.output_sweeper
			.tracked_spendable_outputs()
			.into_iter()
			.map(|tracked| tracked.descriptor.spendable_outpoint().into_bitcoin_outpoint())
			.collect();
		(scripts, outpoints)
	}

	async fn read_pending_sweeps(&self) -> Result<PendingSweeps, StaticRemoteSweepError> {
		match KVStore::read(&*self.kv_store, RECORD_NAMESPACE, "", RECORD_KEY).await {
			Ok(bytes) => PendingSweeps::read(&mut &bytes[..])
				.map_err(|source| StaticRemoteSweepError::CorruptRecord { source }),
			Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PendingSweeps::default()),
			Err(source) => Err(StaticRemoteSweepError::Store { write: false, source }),
		}
	}

	async fn write_pending_sweeps(
		&self, pending: &PendingSweeps,
	) -> Result<(), StaticRemoteSweepError> {
		KVStore::write(&*self.kv_store, RECORD_NAMESPACE, "", RECORD_KEY, pending.encode())
			.await
			.map_err(|source| StaticRemoteSweepError::Store { write: true, source })
	}

	/// Drops a refused sweep from the record. A failure only leaves it to be rebroadcast, so it
	/// does not replace the refusal the caller is about to get.
	async fn restore_pending_sweeps(&self, pending: &PendingSweeps) {
		if let Err(e) = self.write_pending_sweeps(pending).await {
			log_warn!(self.logger, "Failed to drop a refused static remote sweep: {}", e);
		}
	}
}

/// Whether a sweep confirmed, or never can because another transaction spent one of its inputs.
async fn is_settled(
	requests: &Requests, sweep: &PendingSweep,
) -> Result<bool, StaticRemoteSweepError> {
	let txid = sweep.tx.compute_txid();
	let status = requests
		.read(ChainQuery::SweepStatus { txid }, |client| async move {
			client.get_tx_status(&txid).await
		})
		.await?;
	if status.confirmed {
		return Ok(true);
	}
	for input in &sweep.inputs {
		let outpoint = input.outpoint;
		let spend = requests
			.read(ChainQuery::SpendStatus { outpoint }, |client| async move {
				client.get_output_status(&outpoint.txid, u64::from(outpoint.vout)).await
			})
			.await?;
		if spend.is_some_and(|s| s.status.is_some_and(|status| status.confirmed)) {
			return Ok(true);
		}
	}
	Ok(false)
}

async fn broadcast(backend: &SweepBackend, tx: &Transaction) -> Result<(), RequestError> {
	match tokio::time::timeout(backend.broadcast_timeout, backend.client.broadcast(tx)).await {
		Ok(result) => result.map_err(RequestError::Client),
		Err(_) => Err(RequestError::TimedOut { timeout_secs: backend.broadcast_timeout.as_secs() }),
	}
}

#[cfg(test)]
mod tests {
	use std::sync::LazyLock;

	use bitcoin::secp256k1::Secp256k1;
	use bitcoin::Amount;
	use esplora_client::api::UtxoStatus;
	use lightning::sign::KeysManager;

	use super::*;

	const RATE: FeeRate = FeeRate::from_sat_per_kwu(1_000);
	const KINDS: [V2StaticPaymentScriptKind; 2] =
		[V2StaticPaymentScriptKind::P2wpkh, V2StaticPaymentScriptKind::P2wshKeyedAnchor];

	fn keys() -> KeysManager {
		KeysManager::new(&[7; 32], 0, 0, true)
	}

	/// The two scripts of the first key, derived once: all 2,000 take seconds in a debug build.
	static SCRIPTS: LazyLock<[Script; 2]> = LazyLock::new(|| {
		let scripts = keys().v2_counterparty_closed_balance_spks();
		KINDS.map(|kind| {
			scripts.iter().find(|(index, k, _)| *index == 0 && *k == kind).unwrap().clone()
		})
	});

	fn script(kind: V2StaticPaymentScriptKind) -> Script {
		SCRIPTS[usize::from(kind == V2StaticPaymentScriptKind::P2wshKeyedAnchor)].clone()
	}

	fn output(vout: u16, sats: u64, kind: V2StaticPaymentScriptKind) -> V2StaticPaymentOutput {
		let (key_index, kind, script_pubkey) = script(kind);
		V2StaticPaymentOutput {
			outpoint: LdkOutPoint { txid: Txid::from_byte_array([1; 32]), index: vout },
			output: TxOut { value: Amount::from_sat(sats), script_pubkey },
			key_index,
			kind,
		}
	}

	fn utxo(vout: u32, sats: u64, confirmed: bool) -> Utxo {
		Utxo {
			txid: Txid::from_byte_array([1; 32]),
			vout,
			status: UtxoStatus {
				confirmed,
				block_height: None,
				block_hash: None,
				block_time: None,
			},
			value: Amount::from_sat(sats),
		}
	}

	fn sign(outputs: &[V2StaticPaymentOutput], fee_rate: FeeRate) -> Transaction {
		keys()
			.sign_v2_static_payment_outputs(
				outputs,
				placeholder_destination(),
				fee_rate.to_sat_per_kwu() as u32,
				LockTime::ZERO,
				&Secp256k1::new(),
			)
			.unwrap()
	}

	fn pending(outputs: &[V2StaticPaymentOutput], fee_rate: FeeRate) -> PendingSweep {
		PendingSweep {
			tx: sign(outputs, fee_rate),
			fee_rate_sat_per_kwu: fee_rate.to_sat_per_kwu(),
			inputs: outputs.iter().map(PendingInput::from).collect(),
		}
	}

	#[test]
	fn previewed_fee_is_the_signed_fee() {
		for count in [1, 2, 252, 253] {
			let outputs: Vec<_> =
				(0..count).map(|i| output(i, 10_000, KINDS[usize::from(i % 2)])).collect();
			let batch = Batch::new(outputs.clone(), RATE).unwrap();
			let tx = sign(&outputs, RATE);
			assert_eq!(total_value(&outputs) - tx.output[0].value.to_sat(), batch.fee_sats);
			assert_eq!(tx.output[0].value.to_sat(), batch.swept_sats);
		}
	}

	#[test]
	fn unconfirmed_and_tracked_outputs_are_not_swept() {
		let p2wpkh = script(V2StaticPaymentScriptKind::P2wpkh);
		let anchor = script(V2StaticPaymentScriptKind::P2wshKeyedAnchor);
		let found = vec![
			(p2wpkh.clone(), utxo(0, 1_000, true)),
			(p2wpkh.clone(), utxo(1, 2_000, false)),
			(p2wpkh.clone(), utxo(2, 3_000, true)),
			(p2wpkh.clone(), utxo(3, 4_000, true)),
			(anchor.clone(), utxo(4, 5_000, true)),
		];
		let outpoint = |vout| OutPoint { txid: Txid::from_byte_array([1; 32]), vout };
		let classified = classify(
			found,
			&HashSet::from([anchor.2]),
			&HashSet::from([outpoint(2)]),
			&HashSet::from([outpoint(3)]),
		)
		.unwrap();
		assert_eq!(classified.confirmed, vec![output(0, 1_000, V2StaticPaymentScriptKind::P2wpkh)]);
		assert_eq!(classified.outputs, 3);
		assert_eq!((classified.unconfirmed_count, classified.unconfirmed_sats), (1, 2_000));
	}

	#[test]
	fn outputs_not_worth_their_input_fee_are_skipped() {
		let kind = V2StaticPaymentScriptKind::P2wpkh;
		let marginal = fee_for(input_weight(&output(0, 0, kind)), RATE);
		let (batches, skipped) =
			plan(vec![output(0, marginal, kind), output(1, 50_000, kind)], RATE);
		assert_eq!(skipped, 1);
		assert_eq!(batches.len(), 1);
		assert_eq!(batches[0].outputs, vec![output(1, 50_000, kind)]);

		let (batches, skipped) = plan(vec![output(0, marginal + 1, kind)], RATE);
		assert_eq!((batches.len(), skipped), (0, 1));
	}

	#[test]
	fn batches_stay_within_the_standard_weight() {
		let outputs: Vec<_> =
			(0..1_600).map(|i| output(i, 10_000, V2StaticPaymentScriptKind::P2wpkh)).collect();
		let (batches, skipped) = plan(outputs, RATE);
		assert_eq!(skipped, 0);
		assert_eq!(batches.len(), 2);
		assert_eq!(batches.iter().map(|b| b.outputs.len()).sum::<usize>(), 1_600);
		for batch in batches {
			let tx = sign(&batch.outputs, RATE);
			assert!(tx.weight().to_wu() <= u64::from(MAX_STANDARD_TX_WEIGHT));
		}
	}

	#[test]
	fn replacement_needs_a_higher_rate_which_pays_for_its_relay() {
		let outputs = [output(0, 100_000, V2StaticPaymentScriptKind::P2wpkh)];
		let sweep = pending(&outputs, RATE);
		let at = |rate| sweep.replacement(FeeRate::from_sat_per_kwu(rate)).unwrap();
		assert_eq!(at(999), None);
		assert_eq!(at(1_000), None);
		// 253 sat/kWU of increment are needed, rounded up to whole virtual bytes.
		assert_eq!(at(1_200), None);
		let replacement = at(1_260).unwrap();
		assert!(replacement.fee_sats >= sweep.fee_sats() + sweep.tx.weight().to_wu() * 253 / 1000);
		assert_eq!(replacement.outputs, outputs);
	}

	#[test]
	fn pending_sweeps_round_trip() {
		let outputs = [
			output(0, 100_000, V2StaticPaymentScriptKind::P2wpkh),
			output(1, 90_000, V2StaticPaymentScriptKind::P2wshKeyedAnchor),
		];
		let record = PendingSweeps { sweeps: vec![pending(&outputs, RATE)] };
		assert_eq!(PendingSweeps::read(&mut &record.encode()[..]), Ok(record.clone()));
		let decoded: Vec<_> =
			record.sweeps[0].inputs.iter().map(|i| i.to_output().unwrap()).collect();
		assert_eq!(decoded, outputs);
		assert_eq!(
			PendingSweeps::read(&mut &PendingSweeps::default().encode()[..]),
			Ok(PendingSweeps::default())
		);
	}

	#[test]
	fn fee_rate_is_bounded() {
		let rate = |r| FeeRate::from_sat_per_kwu(r);
		assert!(matches!(
			checked_fee_rate(rate(252), None),
			Err(StaticRemoteSweepError::FeeRateBelowFloor { .. })
		));
		assert!(matches!(
			checked_fee_rate(rate(501), Some(rate(500))),
			Err(StaticRemoteSweepError::FeeRateOverLimit { fee_rate, limit })
				if fee_rate == rate(501) && limit == rate(500)
		));
		assert_eq!(checked_fee_rate(rate(500), Some(rate(500))).unwrap(), rate(500));
	}

	#[test]
	fn only_a_bad_request_is_a_rejection() {
		let http = |status| {
			RequestError::Client(esplora_client::Error::HttpResponse {
				status,
				message: String::new(),
			})
		};
		let timeout = RequestError::TimedOut { timeout_secs: 1 };
		assert!(http(400).is_rejection() && !http(400).is_transient());
		for error in [http(429), http(500), http(503), timeout] {
			assert!(error.is_transient() && !error.is_rejection(), "{:?}", error);
		}
		assert!(http(429).is_rate_limit() && !http(503).is_rate_limit());
		assert!(!http(404).is_transient() && !http(404).is_rejection());
	}

	#[test]
	fn pace_slows_once_per_burst_and_only_when_enabled() {
		let now = Instant::now();
		let mut pace = Pace::new(true, now);
		let (_, generation) = pace.reserve(now);
		pace.rate_limited(generation);
		pace.rate_limited(generation);
		assert_eq!(pace.interval, FIRST_PACE);
		assert_eq!(pace.reserve(now).0, now);
		assert_eq!(pace.reserve(now).0, now + FIRST_PACE);
		let (_, generation) = pace.reserve(now);
		pace.rate_limited(generation);
		pace.rate_limited(generation.wrapping_add(1));
		assert_eq!(pace.interval, MAX_PACE);

		let mut pace = Pace::new(false, now);
		let (_, generation) = pace.reserve(now);
		pace.rate_limited(generation);
		assert_eq!(pace.interval, Duration::ZERO);
	}

	#[test]
	fn loopback_is_the_exact_host() {
		for url in [
			"http://127.0.0.1:3002",
			"http://localhost/api",
			"http://[::1]:3002",
			"http://user:pw@127.0.0.1",
			"127.0.0.1:3002",
		] {
			assert!(is_loopback(url), "{}", url);
		}
		for url in [
			"https://blockstream.info/api",
			"http://127.0.0.1.example.com",
			"http://localhost@example.com",
			"http://10.0.0.1",
		] {
			assert!(!is_loopback(url), "{}", url);
		}
	}
}
