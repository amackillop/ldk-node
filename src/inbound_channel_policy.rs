// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Which inbound channel requests are refused before anything else is considered.

use std::fmt;

use bitcoin::secp256k1::PublicKey;
use lightning_types::features::ChannelTypeFeatures;

/// Which channel types inbound channels may use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZeroFeeCommitmentsPolicy {
	/// Any channel type LDK accepts.
	/// [`AnchorChannelsConfig::enable_zero_fee_commitments`] decides whether zero-fee
	/// commitments are among them.
	///
	/// [`AnchorChannelsConfig::enable_zero_fee_commitments`]: crate::config::AnchorChannelsConfig::enable_zero_fee_commitments
	#[default]
	Optional,
	/// Only zero-fee commitment channels. Zero-fee commitments are negotiated whether or not
	/// [`AnchorChannelsConfig::enable_zero_fee_commitments`] is set, so the chain source must be
	/// able to submit packages.
	///
	/// Keyed anchors (`option_anchors_zero_fee_htlc_tx`) are no longer offered, which also
	/// applies to channels we open: to a peer without zero-fee commitments they fall back to
	/// `option_static_remotekey`. Existing keyed-anchor channels are unaffected.
	///
	/// [`AnchorChannelsConfig::enable_zero_fee_commitments`]: crate::config::AnchorChannelsConfig::enable_zero_fee_commitments
	RequiredForInbound,
}

/// Why an inbound channel request is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InboundChannelRefusal {
	NotZeroFeeCommitments,
	PeerNotAllowed,
}

/// The text is sent to the refused peer.
impl fmt::Display for InboundChannelRefusal {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::NotZeroFeeCommitments => {
				write!(f, "Inbound channel must use zero-fee commitments.")
			},
			Self::PeerNotAllowed => {
				write!(f, "Inbound channels are only accepted from allowed peers.")
			},
		}
	}
}

pub(crate) fn check_inbound_channel(
	allowlist: Option<&[PublicKey]>, policy: ZeroFeeCommitmentsPolicy, peer: &PublicKey,
	channel_type: &ChannelTypeFeatures,
) -> Result<(), InboundChannelRefusal> {
	if allowlist.is_some_and(|allowed| !allowed.contains(peer)) {
		return Err(InboundChannelRefusal::PeerNotAllowed);
	}
	match policy {
		ZeroFeeCommitmentsPolicy::Optional => Ok(()),
		ZeroFeeCommitmentsPolicy::RequiredForInbound => channel_type
			.requires_anchor_zero_fee_commitments()
			.then_some(())
			.ok_or(InboundChannelRefusal::NotZeroFeeCommitments),
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::secp256k1::{Secp256k1, SecretKey};

	use super::InboundChannelRefusal::{NotZeroFeeCommitments, PeerNotAllowed};
	use super::ZeroFeeCommitmentsPolicy::{Optional, RequiredForInbound};
	use super::*;
	use crate::config::{default_user_config, Config};

	fn peer(byte: u8) -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	#[test]
	fn requiring_zero_fee_commitments_offers_them_and_not_keyed_anchors() {
		let offered = |policy| {
			let config = Config { zero_fee_commitments_policy: policy, ..Default::default() };
			let handshake = default_user_config(&config).channel_handshake_config;
			(
				handshake.negotiate_anchor_zero_fee_commitments,
				handshake.negotiate_anchors_zero_fee_htlc_tx,
			)
		};
		assert_eq!(offered(Optional), (false, true));
		assert_eq!(offered(RequiredForInbound), (true, false));
	}

	#[test]
	fn refusals() {
		let mut zero_fee = ChannelTypeFeatures::empty();
		zero_fee.set_anchor_zero_fee_commitments_required();
		let mut keyed_anchor = ChannelTypeFeatures::only_static_remote_key();
		keyed_anchor.set_anchors_zero_fee_htlc_tx_required();
		let legacy = ChannelTypeFeatures::only_static_remote_key();
		let (allowed, other) = (peer(1), peer(2));
		let only_allowed = [allowed];

		let check = |allowlist, policy, peer, channel_type| {
			check_inbound_channel(allowlist, policy, peer, channel_type)
		};
		assert_eq!(check(None, Optional, &other, &legacy), Ok(()));
		assert_eq!(check(Some(&only_allowed[..]), Optional, &allowed, &legacy), Ok(()));
		assert_eq!(
			check(Some(&only_allowed[..]), Optional, &other, &zero_fee),
			Err(PeerNotAllowed)
		);
		assert_eq!(check(Some(&[]), Optional, &allowed, &zero_fee), Err(PeerNotAllowed));
		assert_eq!(check(None, RequiredForInbound, &other, &zero_fee), Ok(()));
		for channel_type in [&keyed_anchor, &legacy] {
			assert_eq!(
				check(None, RequiredForInbound, &other, channel_type),
				Err(NotZeroFeeCommitments)
			);
		}
		assert_eq!(
			check(Some(&only_allowed[..]), RequiredForInbound, &other, &legacy),
			Err(PeerNotAllowed)
		);
	}
}
