// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::fmt;

use bitcoin::{FeeRate, ScriptBuf, Transaction, Txid};
use lightning::chain::chaininterface::FEERATE_FLOOR_SATS_PER_KW;
use lightning::ln::msgs::DecodeError;
use lightning::util::ser::Readable;
use lightning::{impl_writeable_tlv_based, impl_writeable_tlv_based_enum};

use crate::hex_utils;
use crate::payment::{OnchainOperationId, PreparedOnchainTx};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedTxDecodeError {
	Decode(DecodeError),
	EmptyReplacesTxids,
	FeerateBelowFloor(u64),
	RequestedFeerateBelowFloor(u64),
	TrailingBytes(usize),
	ZeroMinConfirmations,
}

impl fmt::Display for PreparedTxDecodeError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Decode(err) => write!(f, "TLV decode failed: {:?}", err),
			Self::EmptyReplacesTxids => write!(f, "replaces_txids must not be empty"),
			Self::FeerateBelowFloor(rate) => {
				write!(f, "resolved feerate {} sat/kWu is below floor", rate)
			},
			Self::RequestedFeerateBelowFloor(rate) => {
				write!(f, "requested feerate {} sat/kWu is below floor", rate)
			},
			Self::TrailingBytes(len) => write!(f, "{} trailing bytes after record", len),
			Self::ZeroMinConfirmations => write!(f, "min_confirmations must not be Some(0)"),
		}
	}
}

pub(crate) fn prepared_tx_key(op_id: OnchainOperationId) -> String {
	format!("{}_{:08x}", hex_utils::to_string(&op_id.payment_id.0), op_id.version)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedSendKind {
	All,
	Exact { amount_sats: u64 },
	BumpRbf { replaces_txids: Vec<Txid> },
}

// Fork-private TLV tags: enum variants start at 253 and fields at 1_000_002.
impl_writeable_tlv_based_enum!(PreparedSendKind,
	(253, All) => {},
	(254, Exact) => {
		(1_000_002, amount_sats, required),
	},
	(255, BumpRbf) => {
		(1_000_002, replaces_txids, required_vec),
	},
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedSendRequest {
	pub(crate) script_pubkey: ScriptBuf,
	pub(crate) kind: PreparedSendKind,
	pub(crate) requested_feerate_sat_per_kwu: Option<u64>,
	pub(crate) min_confirmations: Option<u32>,
}

impl PreparedSendRequest {
	pub(crate) fn new(
		script_pubkey: ScriptBuf, kind: PreparedSendKind, requested_feerate: Option<FeeRate>,
		min_confirmations: Option<u32>,
	) -> Self {
		Self {
			script_pubkey,
			kind,
			requested_feerate_sat_per_kwu: requested_feerate.map(|r| r.to_sat_per_kwu()),
			min_confirmations: min_confirmations.filter(|&n| n > 0),
		}
	}
}

impl_writeable_tlv_based!(PreparedSendRequest, {
	(1_000_002, script_pubkey, required),
	(1_000_004, kind, required),
	(1_000_006, requested_feerate_sat_per_kwu, option),
	(1_000_008, min_confirmations, option),
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedOnchainTxRecord {
	pub(crate) tx: Transaction,
	pub(crate) request: PreparedSendRequest,
	pub(crate) amount_sats: u64,
	pub(crate) fee_sats: u64,
	pub(crate) feerate_sat_per_kwu: u64,
}

impl PreparedOnchainTxRecord {
	/// Whether a fee bump asking for `expected` and `recipient_amount_sats` repeats this record.
	pub(crate) fn repeats_bump(
		&self, expected: &PreparedSendRequest, recipient_amount_sats: u64,
	) -> bool {
		// Bumps persisted before the recipient was recorded have an empty script, and their
		// amount is the sum of the outputs that are not the wallet's.
		if self.request.script_pubkey.is_empty() {
			self.request
				== PreparedSendRequest { script_pubkey: ScriptBuf::new(), ..expected.clone() }
		} else {
			self.request == *expected && self.amount_sats == recipient_amount_sats
		}
	}
}

impl_writeable_tlv_based!(PreparedOnchainTxRecord, {
	(1_000_002, tx, required),
	(1_000_004, request, required),
	(1_000_006, amount_sats, required),
	(1_000_008, fee_sats, required),
	(1_000_010, feerate_sat_per_kwu, required),
});

impl PreparedOnchainTxRecord {
	pub(crate) fn decode(bytes: &[u8]) -> Result<Self, PreparedTxDecodeError> {
		let mut cursor = bytes;
		let record = Self::read(&mut cursor).map_err(PreparedTxDecodeError::Decode)?;
		if !cursor.is_empty() {
			return Err(PreparedTxDecodeError::TrailingBytes(cursor.len()));
		}
		let floor = FEERATE_FLOOR_SATS_PER_KW as u64;
		if record.feerate_sat_per_kwu < floor {
			return Err(PreparedTxDecodeError::FeerateBelowFloor(record.feerate_sat_per_kwu));
		}
		if let Some(rate) = record.request.requested_feerate_sat_per_kwu.filter(|&r| r < floor) {
			return Err(PreparedTxDecodeError::RequestedFeerateBelowFloor(rate));
		}
		if record.request.min_confirmations == Some(0) {
			return Err(PreparedTxDecodeError::ZeroMinConfirmations);
		}
		if matches!(
			&record.request.kind,
			PreparedSendKind::BumpRbf { replaces_txids } if replaces_txids.is_empty()
		) {
			return Err(PreparedTxDecodeError::EmptyReplacesTxids);
		}
		Ok(record)
	}

	pub(crate) fn summary(&self) -> PreparedOnchainTx {
		PreparedOnchainTx {
			txid: self.tx.compute_txid(),
			amount_sats: self.amount_sats,
			fee_sats: self.fee_sats,
			feerate_sat_per_kwu: self.feerate_sat_per_kwu,
		}
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::absolute::LockTime;
	use bitcoin::hashes::Hash;
	use bitcoin::transaction::Version;
	use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Txid, WPubkeyHash, Witness};
	use lightning::ln::channelmanager::PaymentId;
	use lightning::util::ser::Writeable;

	use super::*;

	fn sample_tx() -> Transaction {
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(10_000),
				script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([3; 20])),
			}],
		}
	}

	fn sample_record(
		kind: PreparedSendKind, requested_feerate: Option<FeeRate>, min_confirmations: Option<u32>,
		feerate_sat_per_kwu: u64,
	) -> PreparedOnchainTxRecord {
		let tx = sample_tx();
		let script_pubkey = tx.output[0].script_pubkey.clone();
		PreparedOnchainTxRecord {
			tx,
			request: PreparedSendRequest::new(
				script_pubkey,
				kind,
				requested_feerate,
				min_confirmations,
			),
			amount_sats: 10_000,
			fee_sats: 300,
			feerate_sat_per_kwu,
		}
	}

	#[test]
	fn key_format_is_hex_payment_id_and_padded_version() {
		let op_id = OnchainOperationId { payment_id: PaymentId([0xab; 32]), version: 0x12 };
		let key = prepared_tx_key(op_id);
		assert_eq!(key.len(), 73);
		assert_eq!(key, format!("{}_00000012", "ab".repeat(32)));
	}

	#[test]
	fn round_trips_exact_and_all_records() {
		let exact = sample_record(
			PreparedSendKind::Exact { amount_sats: 10_000 },
			Some(FeeRate::from_sat_per_kwu(500)),
			Some(1),
			500,
		);
		let decoded_exact = PreparedOnchainTxRecord::decode(&exact.encode()).unwrap();
		assert_eq!(decoded_exact, exact);
		assert_eq!(decoded_exact.summary().txid, exact.tx.compute_txid());
		assert_eq!(decoded_exact.summary().amount_sats, 10_000);
		assert_eq!(decoded_exact.summary().fee_sats, 300);
		assert_eq!(decoded_exact.summary().feerate_sat_per_kwu, 500);

		let all = sample_record(PreparedSendKind::All, None, Some(0), 253);
		assert_eq!(all.request.min_confirmations, None);
		let decoded_all = PreparedOnchainTxRecord::decode(&all.encode()).unwrap();
		assert_eq!(decoded_all, all);

		let all_none = sample_record(PreparedSendKind::All, None, None, 253);
		assert_eq!(decoded_all.request, all_none.request);
	}

	#[test]
	fn decode_rejects_corrupt_truncated_trailing_and_invalid_fields() {
		let valid = sample_record(
			PreparedSendKind::Exact { amount_sats: 10_000 },
			Some(FeeRate::from_sat_per_kwu(253)),
			Some(1),
			253,
		);
		let encoded = valid.encode();

		assert!(matches!(
			PreparedOnchainTxRecord::decode(&[0xff, 0x01]),
			Err(PreparedTxDecodeError::Decode(_))
		));
		assert!(matches!(
			PreparedOnchainTxRecord::decode(&encoded[..encoded.len() - 1]),
			Err(PreparedTxDecodeError::Decode(_))
		));
		let mut trailing = encoded.clone();
		trailing.push(0);
		assert_eq!(
			PreparedOnchainTxRecord::decode(&trailing),
			Err(PreparedTxDecodeError::TrailingBytes(1))
		);

		let mut low_resolved = valid.clone();
		low_resolved.feerate_sat_per_kwu = 252;
		assert_eq!(
			PreparedOnchainTxRecord::decode(&low_resolved.encode()),
			Err(PreparedTxDecodeError::FeerateBelowFloor(252))
		);

		let mut low_requested = valid.clone();
		low_requested.request.requested_feerate_sat_per_kwu = Some(252);
		assert_eq!(
			PreparedOnchainTxRecord::decode(&low_requested.encode()),
			Err(PreparedTxDecodeError::RequestedFeerateBelowFloor(252))
		);

		let mut zero_confs = valid.clone();
		zero_confs.request.min_confirmations = Some(0);
		assert_eq!(
			PreparedOnchainTxRecord::decode(&zero_confs.encode()),
			Err(PreparedTxDecodeError::ZeroMinConfirmations)
		);
	}

	#[test]
	fn round_trips_bump_rbf_and_rejects_empty_replaces_txids() {
		let txid_a = Txid::from_byte_array([1; 32]);
		let txid_b = Txid::from_byte_array([2; 32]);

		for replaces_txids in [vec![txid_a], vec![txid_a, txid_b]] {
			let tx = sample_tx();
			let record = PreparedOnchainTxRecord {
				tx,
				request: PreparedSendRequest::new(
					ScriptBuf::new(),
					PreparedSendKind::BumpRbf { replaces_txids: replaces_txids.clone() },
					Some(FeeRate::from_sat_per_kwu(750)),
					Some(1),
				),
				amount_sats: 10_000,
				fee_sats: 500,
				feerate_sat_per_kwu: 750,
			};
			let decoded = PreparedOnchainTxRecord::decode(&record.encode()).unwrap();
			assert_eq!(decoded, record);
			assert_eq!(decoded.request.script_pubkey, ScriptBuf::new());
			assert_eq!(decoded.request.kind, PreparedSendKind::BumpRbf { replaces_txids });
		}

		let empty = PreparedOnchainTxRecord {
			tx: sample_tx(),
			request: PreparedSendRequest::new(
				ScriptBuf::new(),
				PreparedSendKind::BumpRbf { replaces_txids: Vec::new() },
				Some(FeeRate::from_sat_per_kwu(750)),
				Some(1),
			),
			amount_sats: 10_000,
			fee_sats: 500,
			feerate_sat_per_kwu: 750,
		};
		assert_eq!(
			PreparedOnchainTxRecord::decode(&empty.encode()),
			Err(PreparedTxDecodeError::EmptyReplacesTxids)
		);
	}
}
