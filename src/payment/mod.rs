// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Objects for different types of payments.

pub(crate) mod asynchronous;
pub(crate) mod attempt;
mod bolt11;
mod bolt12;
mod forwarding;
pub(crate) mod forwarding_store;
#[cfg(feature = "unified-payments")]
mod hrn;
pub(crate) mod inbound_hash_index;
mod metadata;
mod onchain;
pub(crate) mod reservation;
mod spontaneous;
pub(crate) mod store;
pub(crate) mod tombstone;
#[cfg(feature = "unified-payments")]
mod unified;
pub(crate) mod validate;

pub use bolt11::Bolt11Payment;
pub(crate) use bolt12::NodeOffersMessageHandler;
pub use bolt12::{Bolt12Payment, PayerProofOptions};
pub use forwarding::{
	ChannelForwardingStats, ChannelForwardingStatsPage, ChannelPairForwardingStats,
	ChannelPairForwardingStatsId, ChannelPairForwardingStatsPage, ForwardedPaymentDetails,
	ForwardedPaymentDetailsPage, ForwardedPaymentId, ForwardingAnalytics,
};
#[cfg(feature = "unified-payments")]
pub(crate) use hrn::HRNResolver;
pub use inbound_hash_index::{InboundPaymentBatchItem, InboundPaymentLookup};
pub(crate) use metadata::PaymentMetadata;
pub use onchain::{
	DirectBumpOutcome, OnchainOperationId, OnchainPayment, OnchainSendEstimate, OnchainTxStatus,
	PreparedBroadcastOutcome, PreparedOnchainTx, SpliceBumpOutcome, SplitSkipReason,
	SplitUtxosOutcome, SplitUtxosPolicy, UnspentOutput, WalletTxDelta,
	MAX_ALLOWED_SPLIT_FEE_RATE_SAT_PER_VB, MAX_SPLIT_OUTPUT_COUNT, MIN_SPLIT_OUTPUT_COUNT,
	MIN_SPLIT_OUTPUT_SATS,
};
pub use spontaneous::SpontaneousPayment;
pub use store::{
	Channel, ConfirmationStatus, FailureProvenance, LSPS2Parameters, PageToken, PaymentDetails,
	PaymentDetailsPage, PaymentDirection, PaymentKind, PaymentRecord, PaymentStatus,
	TransactionType,
};
#[cfg(feature = "unified-payments")]
pub use unified::{UnifiedPayment, UnifiedPaymentResult};
