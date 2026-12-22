// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! A payment that must not be sent twice: numbered attempts of one record.

#![cfg(not(feature = "uniffi"))]

mod common;

use std::time::Duration;

use bitcoin::hashes::sha256::Hash as Sha256Hash;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::Amount;
use common::{
	expect_channel_ready_event, expect_payment_claimable_event, expect_payment_received_event,
	expect_payment_successful_event, generate_blocks_and_wait, open_channel,
	premine_and_distribute_funds, random_chain_source, random_config, setup_bitcoind_and_electrsd,
	setup_node, TestConfig, TestNode, TestStoreType,
};
use electrsd::{corepc_node::Node as BitcoinD, ElectrsD};
use ldk_node::payment::PaymentStatus;
use ldk_node::{Event, NodeError};
use lightning::ln::channelmanager::PaymentId;
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescription, Description};
use lightning_types::payment::{PaymentHash, PaymentPreimage};

/// The ID attempt `attempt` of the payment for `hash` is handed off under, as the node derives it.
fn attempt_id(hash: &PaymentHash, attempt: u32) -> PaymentId {
	if attempt == 0 {
		return PaymentId(hash.0);
	}
	let mut engine = Sha256Hash::engine();
	engine.input(b"ldk-node/attempt");
	engine.input(&hash.0);
	engine.input(&attempt.to_be_bytes());
	PaymentId(Sha256Hash::from_engine(engine).to_byte_array())
}

/// A payer with a 1M sat channel to a receiver that holds BOLT11 payments for manual claiming.
async fn payer_and_holder(bitcoind: &BitcoinD, electrsd: &ElectrsD) -> (TestNode, TestNode) {
	payer_and_holder_with_config(bitcoind, electrsd, random_config()).await
}

/// Like [`payer_and_holder`], with the payer built from `payer_config`.
async fn payer_and_holder_with_config(
	bitcoind: &BitcoinD, electrsd: &ElectrsD, payer_config: TestConfig,
) -> (TestNode, TestNode) {
	let chain_source = random_chain_source(bitcoind, electrsd);
	let payer = setup_node(&chain_source, payer_config);
	let mut config = random_config();
	config.node_config.manually_handle_unknown_bolt11_payments = true;
	let holder = setup_node(&chain_source, config);

	let address = payer.onchain_payment().new_address().unwrap();
	premine_and_distribute_funds(
		&bitcoind.client,
		&electrsd.client,
		vec![address],
		Amount::from_sat(2_125_000),
	)
	.await;
	payer.sync_wallets().unwrap();
	open_channel(&payer, &holder, 1_000_000, false, electrsd).await;
	generate_blocks_and_wait(&bitcoind.client, &electrsd.client, 6).await;
	payer.sync_wallets().unwrap();
	holder.sync_wallets().unwrap();
	expect_channel_ready_event!(payer, holder.node_id());
	expect_channel_ready_event!(holder, payer.node_id());
	(payer, holder)
}

fn held_invoice(holder: &TestNode, preimage: PaymentPreimage) -> (PaymentHash, Bolt11Invoice) {
	let hash = PaymentHash(Sha256Hash::hash(&preimage.0).to_byte_array());
	let description = Bolt11InvoiceDescription::Direct(Description::new("held".into()).unwrap());
	let invoice = holder
		.bolt11_payment()
		.receive_variable_amount_for_hash(&description.into(), 3600, hash)
		.unwrap();
	(hash, invoice)
}

/// Takes the `PaymentFailed` a synchronous failure publishes for the record.
async fn expect_rollback(payer: &TestNode, record_id: PaymentId) {
	let event = tokio::time::timeout(Duration::from_secs(60), payer.next_event_async())
		.await
		.expect("no PaymentFailed");
	match event {
		Event::PaymentFailed { payment_id, .. } => assert_eq!(payment_id, record_id),
		other => panic!("expected PaymentFailed, got {:?}", other),
	}
	payer.event_handled().unwrap();
}

const AMOUNT_MSAT: u64 = 10_000_000;
// More than the channel holds, so routing fails before anything is handed to a peer.
const UNROUTABLE_MSAT: u64 = 5_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_attempt_after_the_first_binds_its_events_to_the_record() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder) = payer_and_holder(&bitcoind, &electrsd).await;

	let preimage = PaymentPreimage([0x61; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);

	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, UNROUTABLE_MSAT, None),
		Err(NodeError::RouteNotFound)
	);
	expect_rollback(&payer, record_id).await;
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Failed);

	let sent = payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	assert_eq!(sent, record_id);
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(payer.payment(&attempt_id(&hash, 1)).unwrap(), None);

	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);

	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);
	payer.stop().unwrap();
	payer.start().unwrap();
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	// Attempt 1 fails at the receiver instead: its failure releases the record by the record's ID.
	let preimage = PaymentPreimage([0x62; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, UNROUTABLE_MSAT, None),
		Err(NodeError::RouteNotFound)
	);
	expect_rollback(&payer, record_id).await;
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().fail_for_id(inbound_id).unwrap();
	let event = tokio::time::timeout(Duration::from_secs(60), payer.next_event_async())
		.await
		.expect("no PaymentFailed");
	match event {
		Event::PaymentFailed { payment_id, .. } => assert_eq!(payment_id, record_id),
		other => panic!("expected PaymentFailed, got {:?}", other),
	}
	payer.event_handled().unwrap();
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Failed);

	payer.stop().unwrap();
	holder.stop().unwrap();
}

/// Pays `invoice` on its `attempt`-th send, the earlier ones failing to route.
async fn pay_on_attempt(
	payer: &TestNode, holder: &TestNode, hash: PaymentHash, invoice: &Bolt11Invoice,
	preimage: PaymentPreimage, attempt: u32,
) {
	for _ in 0..attempt {
		assert_eq!(
			payer.bolt11_payment().send_using_amount(invoice, UNROUTABLE_MSAT, None),
			Err(NodeError::RouteNotFound)
		);
		expect_rollback(payer, PaymentId(hash.0)).await;
	}
	payer.bolt11_payment().send_using_amount(invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);
	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, PaymentId(hash.0), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_removed_success_ldk_still_lists_refuses_the_next_send() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	let (payer, holder) = payer_and_holder(&bitcoind, &electrsd).await;

	let mut removed = Vec::new();
	for (attempt, byte) in [(0, 0x71), (1, 0x72)] {
		let preimage = PaymentPreimage([byte; 32]);
		let (hash, invoice) = held_invoice(&holder, preimage);
		let record_id = PaymentId(hash.0);
		pay_on_attempt(&payer, &holder, hash, &invoice, preimage, attempt).await;
		assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);

		payer.remove_payment(&record_id).unwrap();
		assert_eq!(
			payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
			Err(NodeError::DuplicatePayment)
		);
		assert_eq!(payer.payment(&record_id).unwrap(), None);
		removed.push((record_id, invoice));
	}

	// LDK persists what it lists, so a restart changes nothing.
	payer.stop().unwrap();
	payer.start().unwrap();
	for (record_id, invoice) in removed {
		assert_eq!(
			payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
			Err(NodeError::DuplicatePayment)
		);
		assert_eq!(payer.payment(&record_id).unwrap(), None);
	}

	payer.stop().unwrap();
	holder.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_held_send_survives_a_rebuild_and_settles_once() {
	let (bitcoind, electrsd) = setup_bitcoind_and_electrsd();
	// A store that outlives the node, to build the payer again from it.
	let mut payer_config = random_config();
	payer_config.store_type = TestStoreType::Sqlite;
	let (payer, holder) =
		payer_and_holder_with_config(&bitcoind, &electrsd, payer_config.clone()).await;

	let preimage = PaymentPreimage([0x81; 32]);
	let (hash, invoice) = held_invoice(&holder, preimage);
	let record_id = PaymentId(hash.0);
	payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None).unwrap();
	let (inbound_id, _) = expect_payment_claimable_event!(holder, hash, AMOUNT_MSAT);

	// The build finds the attempt in the restored manager, and keeps its reservation (J0).
	payer.stop().unwrap();
	drop(payer);
	let chain_source = random_chain_source(&bitcoind, &electrsd);
	let payer = setup_node(&chain_source, payer_config);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Pending);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	holder.bolt11_payment().claim_for_id(inbound_id, preimage).unwrap();
	expect_payment_received_event!(holder, AMOUNT_MSAT);
	expect_payment_successful_event!(payer, record_id, None);
	assert_eq!(payer.payment(&record_id).unwrap().unwrap().status, PaymentStatus::Succeeded);
	assert_eq!(
		payer.bolt11_payment().send_using_amount(&invoice, AMOUNT_MSAT, None),
		Err(NodeError::DuplicatePayment)
	);

	payer.stop().unwrap();
	holder.stop().unwrap();
}
