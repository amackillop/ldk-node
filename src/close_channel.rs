// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Typed channel close errors and detailed close entry points.

use std::fmt;

use bitcoin::secp256k1::PublicKey;
use lightning::ln::types::ChannelId;
use lightning::util::errors::APIError;

use crate::logger::{log_debug, log_error, LdkLogger};
use crate::Node;

/// Error returned by [`Node::close_channel_detailed`] and [`Node::force_close_channel_detailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseChannelError {
	/// A cooperative close is already in progress on the channel.
	AlreadyClosing,
	/// No channel with the given identifier exists for the counterparty.
	ChannelNotFound,
	/// The node stopped after a persistence failure.
	FailStopped,
	/// The channel is waiting on an in-flight monitor update.
	MonitorUpdatePending,
	/// The node is not currently running.
	NotRunning,
	/// An unclassified error returned by LDK, preserving the original message.
	Other(String),
	/// The counterparty is currently disconnected.
	PeerDisconnected,
	/// Outbound HTLC updates are pending; process pending events first.
	PendingHtlcEvents,
	/// The channel is quiescent or negotiating quiescence.
	Quiescent,
}

impl fmt::Display for CloseChannelError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::AlreadyClosing => write!(f, "channel close is already in progress"),
			Self::ChannelNotFound => write!(f, "channel not found for counterparty"),
			Self::FailStopped => write!(f, "node stopped after a persistence failure"),
			Self::MonitorUpdatePending => write!(f, "channel is waiting on a monitor update"),
			Self::NotRunning => write!(f, "node is not running"),
			Self::Other(msg) => write!(f, "channel close failed: {msg}"),
			Self::PeerDisconnected => write!(f, "peer is disconnected"),
			Self::PendingHtlcEvents => write!(f, "channel has pending HTLC events"),
			Self::Quiescent => write!(f, "channel is quiescent"),
		}
	}
}

impl std::error::Error for CloseChannelError {}

/// Maps an LDK channel-close [`APIError`] to a typed [`CloseChannelError`].
pub(crate) fn classify_close_api_error(api_err: &APIError) -> CloseChannelError {
	match api_err {
		APIError::ChannelUnavailable { err } => {
			if err.contains("No such channel") || err.contains("No such peer") {
				CloseChannelError::ChannelNotFound
			} else if err.contains("Shutdown already in progress") {
				CloseChannelError::AlreadyClosing
			// Check monitor update before peer disconnect because Channel::get_shutdown mentions
			// both after ChannelManager already rejects disconnected peers separately.
			} else if err.contains("waiting on a monitor update") {
				CloseChannelError::MonitorUpdatePending
			} else if err.contains("peer is disconnected") {
				CloseChannelError::PeerDisconnected
			} else {
				CloseChannelError::Other(err.clone())
			}
		},
		APIError::APIMisuseError { err } => {
			if err.contains("Shutdown already in progress") {
				CloseChannelError::AlreadyClosing
			} else if err.contains("quiescent") {
				CloseChannelError::Quiescent
			} else if err.contains("pending HTLCs") {
				CloseChannelError::PendingHtlcEvents
			} else {
				CloseChannelError::Other(err.clone())
			}
		},
		_ => CloseChannelError::Other(format!("{api_err:?}")),
	}
}

fn check_close_preconditions(node: &Node) -> Result<(), CloseChannelError> {
	// Fail-stop clears `is_running`; report FailStopped first so callers see the true cause.
	if node.fail_stop.is_set() {
		return Err(CloseChannelError::FailStopped);
	}
	if !*node.is_running.read().expect("lock") {
		return Err(CloseChannelError::NotRunning);
	}
	Ok(())
}

fn log_and_classify(
	node: &Node, op: &str, channel_id: &ChannelId, api_err: APIError,
) -> CloseChannelError {
	let classified = classify_close_api_error(&api_err);
	match &classified {
		CloseChannelError::Other(_) => {
			log_error!(node.logger, "Failed to {} channel {}: {:?}", op, channel_id, api_err);
		},
		_ => {
			log_debug!(
				node.logger,
				"Failed to {} channel {}: {} ({:?})",
				op,
				channel_id,
				classified,
				api_err
			);
		},
	}
	classified
}

pub(crate) fn close_channel_detailed(
	node: &Node, channel_id: &ChannelId, counterparty_node_id: PublicKey,
) -> Result<(), CloseChannelError> {
	check_close_preconditions(node)?;
	node.channel_manager
		.close_channel(channel_id, &counterparty_node_id)
		.map_err(|api_err| log_and_classify(node, "close", channel_id, api_err))
}

pub(crate) fn force_close_channel_detailed(
	node: &Node, channel_id: &ChannelId, counterparty_node_id: PublicKey, reason: Option<String>,
) -> Result<(), CloseChannelError> {
	check_close_preconditions(node)?;
	node.channel_manager
		.force_close_broadcasting_latest_txn(
			channel_id,
			&counterparty_node_id,
			reason.unwrap_or_default(),
		)
		.map_err(|api_err| log_and_classify(node, "force-close", channel_id, api_err))
}

#[cfg(test)]
mod tests {
	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
	use bitcoin::Network;
	use lightning::chain::ChannelMonitorUpdateStatus;
	use lightning::get_event_msg;
	use lightning::io;
	use lightning::ln::functional_test_utils::{
		check_added_monitors, create_announced_chan_between_nodes, create_chanmon_cfgs,
		create_network, create_node_cfgs, create_node_chanmgrs, get_htlc_update_msgs,
	};
	use lightning::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
	use lightning::ln::outbound_payment::RecipientOnionFields;
	use lightning::ln::types::ChannelId;
	use lightning::routing::router::{find_route, RouteParameters};
	use lightning::util::errors::APIError;
	use lightning::util::test_utils::TestScorer;

	use super::{classify_close_api_error, CloseChannelError};
	use crate::builder::NodeBuilder;
	use crate::config::Config;
	use crate::entropy::NodeEntropy;
	use crate::fail_stop::FailStopOperation;
	use crate::io::test_utils::{random_storage_path, InMemoryStore};

	fn test_pubkey(byte: u8) -> PublicKey {
		let secp = Secp256k1::new();
		PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	fn make_test_node() -> crate::Node {
		let mut config = Config::default();
		config.network = Network::Regtest;
		config.storage_dir_path = random_storage_path().to_str().unwrap().to_owned();
		NodeBuilder::from_config(config)
			.build_with_store(NodeEntropy::from_seed_bytes([42; 64]), InMemoryStore::new())
			.unwrap()
	}

	#[test]
	fn channel_not_found_from_unknown_peer_and_unknown_channel() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node1_id = nodes[1].node.get_our_node_id();
		let unknown_peer = test_pubkey(9);
		let bogus_chan = ChannelId([0xaa; 32]);

		let err = nodes[0].node.close_channel(&bogus_chan, &unknown_peer).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::ChannelNotFound);

		let err = nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&bogus_chan, &unknown_peer, String::new())
			.unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::ChannelNotFound);

		let _chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;
		let err = nodes[0].node.close_channel(&bogus_chan, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::ChannelNotFound);

		let err = nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&bogus_chan, &node1_id, String::new())
			.unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::ChannelNotFound);
	}

	#[test]
	fn peer_disconnected_on_coop_close_and_force_close_succeeds() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		nodes[0].node.peer_disconnected(node1_id);
		let err = nodes[0].node.close_channel(&chan_id, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::PeerDisconnected);

		nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&chan_id, &node1_id, "offline close".to_owned())
			.unwrap();
		check_added_monitors(&nodes[0], 1);
		let _ = nodes[0].node.get_and_clear_pending_events();
		let _ = nodes[0].node.get_and_clear_pending_msg_events();
	}

	#[test]
	fn monitor_update_pending_from_in_flight_htlc_update() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node0_id = nodes[0].node.get_our_node_id();
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		// nodes[0] holds the channel balance, so send 0 -> 1 and pause node 1's monitor update.
		let (route_params, payment_hash, _payment_preimage, payment_secret) =
			lightning::ln::functional_test_utils::get_payment_preimage_hash(
				&nodes[1],
				Some(10_000),
				None,
			)
			.pipe_to_params(node1_id, 10_000);
		let scorer = TestScorer::new();
		let route = find_route(
			&node0_id,
			&route_params,
			&nodes[0].network_graph,
			None,
			nodes[0].logger,
			&scorer,
			&Default::default(),
			&[1; 32],
		)
		.unwrap();
		let onion = RecipientOnionFields::secret_only(payment_secret, 10_000);
		nodes[0]
			.node
			.send_payment_with_route(
				route,
				payment_hash,
				onion,
				lightning::ln::channelmanager::PaymentId(payment_hash.0),
			)
			.unwrap();
		check_added_monitors(&nodes[0], 1);
		let updates = get_htlc_update_msgs(&nodes[0], &node1_id);

		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
		for add in updates.update_add_htlcs {
			nodes[1].node.handle_update_add_htlc(node0_id, &add);
		}
		nodes[1].node.handle_commitment_signed_batch_test(node0_id, &updates.commitment_signed);
		check_added_monitors(&nodes[1], 1);

		let err = nodes[1].node.close_channel(&chan_id, &node0_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::MonitorUpdatePending);

		chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
		let _ = nodes[0].node.get_and_clear_pending_msg_events();
		let _ = nodes[1].node.get_and_clear_pending_msg_events();
		let _ = nodes[0].node.get_and_clear_pending_events();
		let _ = nodes[1].node.get_and_clear_pending_events();
	}

	trait TupleParams {
		fn pipe_to_params(
			self, payee: PublicKey, amount_msat: u64,
		) -> (
			RouteParameters,
			lightning::types::payment::PaymentHash,
			lightning::types::payment::PaymentPreimage,
			lightning::types::payment::PaymentSecret,
		);
	}

	impl TupleParams
		for (
			lightning::types::payment::PaymentPreimage,
			lightning::types::payment::PaymentHash,
			lightning::types::payment::PaymentSecret,
		)
	{
		fn pipe_to_params(
			self, payee: PublicKey, amount_msat: u64,
		) -> (
			RouteParameters,
			lightning::types::payment::PaymentHash,
			lightning::types::payment::PaymentPreimage,
			lightning::types::payment::PaymentSecret,
		) {
			let (preimage, hash, secret) = self;
			let params = RouteParameters::from_payment_params_and_value(
				lightning::routing::router::PaymentParameters::from_node_id(payee, 42),
				amount_msat,
			);
			(params, hash, preimage, secret)
		}
	}

	#[test]
	fn already_closing_local_and_remote() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let _node0_id = nodes[0].node.get_our_node_id();
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		nodes[0].node.close_channel(&chan_id, &node1_id).unwrap();
		let err = nodes[0].node.close_channel(&chan_id, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::AlreadyClosing);
		let _ = nodes[0].node.get_and_clear_pending_msg_events();

		// Remote shutdown on a fresh channel.
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node0_id = nodes[0].node.get_our_node_id();
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		nodes[1].node.close_channel(&chan_id, &node0_id).unwrap();
		let shutdown = get_event_msg!(nodes[1], MessageSendEvent::SendShutdown, node0_id);
		nodes[0].node.handle_shutdown(node1_id, &shutdown);
		let err = nodes[0].node.close_channel(&chan_id, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::AlreadyClosing);
		let _ = nodes[0].node.get_and_clear_pending_msg_events();

		// Also cover the ChannelUnavailable remote-shutdown wording directly, since
		// handle_shutdown marks both remote and local shutdown flags.
		assert_eq!(
			classify_close_api_error(&APIError::ChannelUnavailable {
				err: "Shutdown already in progress by remote".to_owned(),
			}),
			CloseChannelError::AlreadyClosing
		);
	}

	#[test]
	fn quiescent_channel_close_error() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		nodes[0].node.maybe_propose_quiescence(&node1_id, &chan_id).unwrap();
		let _stfu = get_event_msg!(nodes[0], MessageSendEvent::SendStfu, node1_id);
		let err = nodes[0].node.close_channel(&chan_id, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::Quiescent);
	}

	#[test]
	fn pending_htlc_events_error() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let node1_id = nodes[1].node.get_our_node_id();
		let chan_id = create_announced_chan_between_nodes(&nodes, 0, 1).2;

		let (route_params, payment_hash, _payment_preimage, payment_secret) =
			lightning::ln::functional_test_utils::get_payment_preimage_hash(
				&nodes[1],
				Some(10_000),
				None,
			)
			.pipe_to_params(node1_id, 10_000);
		let scorer = TestScorer::new();
		let route = find_route(
			&nodes[0].node.get_our_node_id(),
			&route_params,
			&nodes[0].network_graph,
			None,
			nodes[0].logger,
			&scorer,
			&Default::default(),
			&[2; 32],
		)
		.unwrap();
		let onion = RecipientOnionFields::secret_only(payment_secret, 10_000);
		nodes[0]
			.node
			.send_payment_with_route(
				route,
				payment_hash,
				onion,
				lightning::ln::channelmanager::PaymentId(payment_hash.0),
			)
			.unwrap();
		check_added_monitors(&nodes[0], 1);

		let err = nodes[0].node.close_channel(&chan_id, &node1_id).unwrap_err();
		assert_eq!(classify_close_api_error(&err), CloseChannelError::PendingHtlcEvents);

		// Drain update messages so test teardown stays clean.
		let _ = get_htlc_update_msgs(&nodes[0], &node1_id);
	}

	#[test]
	fn not_running_and_fail_stopped_on_real_node() {
		let node = make_test_node();
		let chan_id = ChannelId([1; 32]);
		let cp = test_pubkey(3);

		assert_eq!(node.close_channel_detailed(&chan_id, cp), Err(CloseChannelError::NotRunning));
		assert_eq!(
			node.force_close_channel_detailed(&chan_id, cp, None),
			Err(CloseChannelError::NotRunning)
		);

		let error = io::Error::new(io::ErrorKind::Other, "injected write failure");
		let _ = node
			.fail_stop
			.arm(
				FailStopOperation::PaymentSentWrite,
				lightning::ln::channelmanager::PaymentId([9; 32]),
			)
			.observe::<()>(Err(error));

		assert_eq!(node.close_channel_detailed(&chan_id, cp), Err(CloseChannelError::FailStopped));
		assert_eq!(
			node.force_close_channel_detailed(&chan_id, cp, Some("reason".to_owned())),
			Err(CloseChannelError::FailStopped)
		);
	}

	#[test]
	fn unclassified_api_errors_preserve_message_and_display() {
		let unavailable =
			APIError::ChannelUnavailable { err: "Failed to get shutdown scriptpubkey".to_owned() };
		let mapped = classify_close_api_error(&unavailable);
		assert_eq!(
			mapped,
			CloseChannelError::Other("Failed to get shutdown scriptpubkey".to_owned())
		);
		assert!(mapped.to_string().contains("Failed to get shutdown scriptpubkey"));

		let misuse = APIError::APIMisuseError {
			err: "Cannot override shutdown script for a channel with one already set".to_owned(),
		};
		assert_eq!(
			classify_close_api_error(&misuse),
			CloseChannelError::Other(
				"Cannot override shutdown script for a channel with one already set".to_owned()
			)
		);

		let other = APIError::APIMisuseError { err: "unexpected error".to_owned() };
		assert_eq!(
			classify_close_api_error(&other),
			CloseChannelError::Other("unexpected error".to_owned())
		);

		let script_err = APIError::IncompatibleShutdownScript {
			script: lightning::ln::script::ShutdownScript::new_p2wpkh(
				&bitcoin::WPubkeyHash::from_byte_array([7; 20]),
			),
		};
		match classify_close_api_error(&script_err) {
			CloseChannelError::Other(msg) => {
				assert!(msg.contains("Provided a scriptpubkey format not accepted by peer"));
			},
			other => panic!("expected Other, got {other:?}"),
		}
	}
}
