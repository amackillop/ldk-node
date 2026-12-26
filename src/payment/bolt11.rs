// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Holds a payment handler allowing to create and pay [BOLT 11] invoices.
//!
//! [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md

use std::sync::{Arc, RwLock};

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use lightning::ln::channelmanager::{
	Bolt11InvoiceParameters, OptionalBolt11PaymentParams, PaymentId,
};
use lightning::ln::outbound_payment::{
	Bolt11PaymentError, RecipientOnionFields, RetryableSendFailure,
};
use lightning::routing::router::{
	PaymentParameters, RouteParameters, RouteParametersConfig, Router as _,
};
use lightning_invoice::{
	Bolt11Invoice as LdkBolt11Invoice, Bolt11InvoiceDescription as LdkBolt11InvoiceDescription,
};
use lightning_types::payment::{PaymentHash, PaymentPreimage};

use crate::config::{apply_route_parameters_config, Config};
use crate::connection::ConnectionManager;
use crate::data_store::UpdatableObject;
use crate::error::Error;
use crate::fail_stop::FailStopCell;
use crate::ffi::{maybe_deref, maybe_try_convert_enum, maybe_wrap};
use crate::liquidity::{LSPS2Offer, LiquiditySource};
use crate::logger::{log_debug, log_error, log_info, LdkLogger, Logger};
use crate::payment::attempt::attempt_id;
use crate::payment::inbound_hash_index::InboundPaymentHashIndex;
use crate::payment::reservation::{refused_hand_off, Reservations};
use crate::payment::store::{
	PaymentDetails, PaymentDetailsUpdate, PaymentDirection, PaymentKind, PaymentStatus,
};
use crate::payment::validate::{check_invoice, InvoiceRefusal};
use crate::peer_store::{PeerInfo, PeerStore};
use crate::runtime::Runtime;
use crate::types::{ChannelManager, PaymentStore, Router};

#[cfg(not(feature = "uniffi"))]
type Bolt11Invoice = LdkBolt11Invoice;
#[cfg(feature = "uniffi")]
type Bolt11Invoice = Arc<crate::ffi::Bolt11Invoice>;

#[cfg(not(feature = "uniffi"))]
type Bolt11InvoiceDescription = LdkBolt11InvoiceDescription;
#[cfg(feature = "uniffi")]
type Bolt11InvoiceDescription = crate::ffi::Bolt11InvoiceDescription;

/// A payment handler allowing to create and pay [BOLT 11] invoices.
///
/// Should be retrieved by calling [`Node::bolt11_payment`].
///
/// [BOLT 11]: https://github.com/lightning/bolts/blob/master/11-payment-encoding.md
/// [`Node::bolt11_payment`]: crate::Node::bolt11_payment
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Bolt11Payment {
	runtime: Arc<Runtime>,
	channel_manager: Arc<ChannelManager>,
	connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
	liquidity_source: Arc<LiquiditySource<Arc<Logger>>>,
	payment_store: Arc<PaymentStore>,
	reservations: Arc<Reservations>,
	inbound_payment_hash_index: Arc<InboundPaymentHashIndex>,
	router: Arc<Router>,
	peer_store: Arc<PeerStore<Arc<Logger>>>,
	config: Arc<Config>,
	is_running: Arc<RwLock<bool>>,
	fail_stop: Arc<FailStopCell>,
	logger: Arc<Logger>,
}

/// Why [`Bolt11Payment::fail_for_id`] refused an ID.
enum ManualFailRefusal {
	NotInbound,
	Unknown,
	UnsupportedKind,
}

impl Bolt11Payment {
	pub(crate) fn new(
		runtime: Arc<Runtime>, channel_manager: Arc<ChannelManager>,
		connection_manager: Arc<ConnectionManager<Arc<Logger>>>,
		liquidity_source: Arc<LiquiditySource<Arc<Logger>>>, payment_store: Arc<PaymentStore>,
		reservations: Arc<Reservations>, inbound_payment_hash_index: Arc<InboundPaymentHashIndex>,
		router: Arc<Router>, peer_store: Arc<PeerStore<Arc<Logger>>>, config: Arc<Config>,
		is_running: Arc<RwLock<bool>>, fail_stop: Arc<FailStopCell>, logger: Arc<Logger>,
	) -> Self {
		Self {
			runtime,
			channel_manager,
			connection_manager,
			liquidity_source,
			payment_store,
			reservations,
			inbound_payment_hash_index,
			router,
			peer_store,
			config,
			is_running,
			fail_stop,
			logger,
		}
	}

	pub(crate) fn receive_inner(
		&self, amount_msat: Option<u64>, invoice_description: &LdkBolt11InvoiceDescription,
		expiry_secs: u32, manual_claim_payment_hash: Option<PaymentHash>,
		min_final_cltv_expiry_delta: Option<u16>,
	) -> Result<LdkBolt11Invoice, Error> {
		let invoice_params = Bolt11InvoiceParameters {
			amount_msats: amount_msat,
			description: invoice_description.clone(),
			invoice_expiry_delta_secs: Some(expiry_secs),
			payment_hash: manual_claim_payment_hash,
			min_final_cltv_expiry_delta,
			..Default::default()
		};

		match self.channel_manager.create_bolt11_invoice(invoice_params) {
			Ok(inv) => {
				log_info!(self.logger, "Invoice created: {}", inv);
				Ok(inv)
			},
			Err(e) => {
				log_error!(self.logger, "Failed to create invoice: {}", e);
				Err(Error::InvoiceCreationFailed)
			},
		}
	}

	fn receive_via_jit_channel_inner(
		&self, amount_msat: Option<u64>, description: &LdkBolt11InvoiceDescription,
		expiry_secs: u32, payment_hash: Option<PaymentHash>, offer: Option<LSPS2Offer>,
	) -> Result<LdkBolt11Invoice, Error> {
		let connection_manager = Arc::clone(&self.connection_manager);
		let res = self.runtime.block_on(async move {
			if let Some(amount_msat) = amount_msat {
				self.liquidity_source
					.lsps2_client()
					.lsps2_receive_to_jit_channel(
						amount_msat,
						description,
						expiry_secs,
						payment_hash,
						offer,
						connection_manager,
					)
					.await
			} else {
				self.liquidity_source
					.lsps2_client()
					.lsps2_receive_variable_amount_to_jit_channel(
						description,
						expiry_secs,
						payment_hash,
						connection_manager,
					)
					.await
			}
		});
		let (invoice, chosen_lsp) = res?;

		// Persist the chosen LSP peer to make sure we reconnect on restart.
		let peer_info = PeerInfo { node_id: chosen_lsp.node_id, address: chosen_lsp.address };
		self.runtime.block_on(self.peer_store.add_peer(peer_info))?;

		Ok(invoice)
	}
}

impl Bolt11Payment {
	fn send_internal(
		&self, invoice: &LdkBolt11Invoice, amount_msat: Option<u64>,
		route_parameters: Option<RouteParametersConfig>,
		declared_total_mpp_value_msat_override: Option<u64>, invalid_amount_log: &'static str,
	) -> Result<PaymentId, Error> {
		let payment_amount_msat = check_invoice(
			invoice,
			self.config.network,
			amount_msat,
			declared_total_mpp_value_msat_override,
		)
		.map_err(|refusal| {
			match refusal {
				InvoiceRefusal::WrongNetwork { .. } => log_error!(
					self.logger,
					"Failed to send payment: invoice is for a different network"
				),
				_ => log_error!(self.logger, "{}: {:?}", invalid_amount_log, refusal),
			}
			Error::from(refusal)
		})?;

		let payment_hash = invoice.payment_hash();
		let payment_id = PaymentId(payment_hash.0);
		let route_params_config =
			route_parameters.or(self.config.route_parameters).unwrap_or_default();
		let retry_strategy = self.config.payment_retry_strategy;
		let kind = PaymentKind::Bolt11 {
			hash: payment_hash,
			preimage: None,
			secret: Some(*invoice.payment_secret()),
			counterparty_skimmed_fee_msat: None,
		};
		let record = PaymentDetails::new(
			payment_id,
			kind,
			Some(payment_amount_msat),
			None,
			PaymentDirection::Outbound,
			PaymentStatus::Pending,
		);
		let attempt = self.runtime.block_on(self.reservations.reserve(
			record,
			Some(payment_hash),
			invoice.amount_milli_satoshis(),
		))?;
		self.runtime.block_on(self.reservations.admit_hand_off())?;

		let optional_params = OptionalBolt11PaymentParams {
			retry_strategy,
			route_params_config,
			declared_total_mpp_value_msat_override,
			..Default::default()
		};
		match self.channel_manager.pay_for_bolt11_invoice(
			invoice,
			attempt_id(&payment_hash, attempt),
			amount_msat,
			optional_params,
		) {
			Ok(()) => {
				let payee_pubkey = invoice.recover_payee_pub_key();
				log_info!(
					self.logger,
					"Initiated sending {} msat to {}",
					payment_amount_msat,
					payee_pubkey
				);
				Ok(payment_id)
			},
			Err(Bolt11PaymentError::SendingFailed(RetryableSendFailure::DuplicatePayment)) => {
				log_error!(self.logger, "Failed to send payment: LDK already knows its ID");
				Err(self
					.runtime
					.block_on(self.reservations.end_duplicate_hand_off(payment_id, attempt)))
			},
			Err(e) => {
				log_error!(self.logger, "Failed to send payment: {:?}", e);
				let (error, reason) = match e {
					Bolt11PaymentError::InvalidAmount => (Error::InvalidInvoice, None),
					Bolt11PaymentError::UnsupportedChain => (Error::InvalidNetwork, None),
					Bolt11PaymentError::SendingFailed(failure) => refused_hand_off(failure),
				};
				Err(self.runtime.block_on(self.reservations.roll_back(
					payment_id,
					attempt,
					Some(payment_hash),
					reason,
					error,
				)))
			},
		}
	}

	fn estimate_routing_fee_internal(
		&self, invoice: &LdkBolt11Invoice, amount_msat: Option<u64>,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<u64, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let payment_amount_msat = check_invoice(invoice, self.config.network, amount_msat, None)
			.map_err(|refusal| {
				log_error!(self.logger, "Failed to estimate routing fee: {:?}", refusal);
				Error::from(refusal)
			})?;
		if payment_amount_msat == 0 {
			log_error!(self.logger, "Failed to estimate routing fee: the amount is zero");
			return Err(Error::InvalidAmount);
		}

		let payment_params = PaymentParameters::from_bolt11_invoice(invoice);
		let mut route_params =
			RouteParameters::from_payment_params_and_value(payment_params, payment_amount_msat);
		if let Some(config) = route_parameters.as_ref().or(self.config.route_parameters.as_ref()) {
			apply_route_parameters_config(&mut route_params, config);
		}

		let mut recipient_onion =
			RecipientOnionFields::secret_only(*invoice.payment_secret(), payment_amount_msat);
		recipient_onion.payment_metadata = invoice.payment_metadata().cloned();
		let best_block_height = self.channel_manager.current_best_block().height;
		route_params.set_max_path_length(&recipient_onion, false, best_block_height).map_err(
			|()| {
				log_error!(
					self.logger,
					"Failed to estimate routing fee: the onion has no room for a path"
				);
				Error::RouteNotFound
			},
		)?;

		let usable_channels = self.channel_manager.list_usable_channels();
		let first_hops: Vec<_> = usable_channels.iter().collect();
		self.router
			.find_route(
				&self.channel_manager.get_our_node_id(),
				&route_params,
				Some(&first_hops),
				self.channel_manager.compute_inflight_htlcs(),
			)
			.map(|route| route.get_total_fees())
			.map_err(|e| {
				log_debug!(self.logger, "Failed to estimate routing fee: {}", e);
				Error::RouteNotFound
			})
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Bolt11Payment {
	/// Send a payment given an invoice.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send(
		&self, invoice: &Bolt11Invoice, route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		self.send_internal(
			invoice,
			None,
			route_parameters,
			None,
			"Failed to send payment due to the given invoice being \"zero-amount\". Please use send_using_amount instead.",
		)
	}

	/// Send a payment given an invoice and an amount in millisatoshis.
	///
	/// This will fail if the amount given is less than the value required by the given invoice.
	///
	/// This can be used to pay a so-called "zero-amount" invoice, i.e., an invoice that leaves the
	/// amount paid to be determined by the user.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_using_amount(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		if let Some(invoice_amount_msat) = invoice.amount_milli_satoshis() {
			if amount_msat < invoice_amount_msat {
				log_error!(
					self.logger,
					"Failed to pay as the given amount needs to be at least the invoice amount: required {}msat, gave {}msat.", invoice_amount_msat, amount_msat);
				return Err(Error::InvalidAmount);
			}
		}

		self.send_internal(
			invoice,
			Some(amount_msat),
			route_parameters,
			None,
			"Failed to send payment due to amount given being insufficient.",
		)
	}

	/// Send a payment given an invoice and an amount lower than the invoice amount.
	///
	/// This uses LDK's partial MPP support by declaring the invoice amount as the total MPP value
	/// while only sending `amount_msat` from this node. The receiving node must be willing to
	/// accept underpaying HTLCs for the payment to complete.
	///
	/// This will fail if the invoice is a zero-amount invoice, or if the amount given is greater
	/// than or equal to the value required by the invoice. Use [`Self::send_using_amount`] instead
	/// when paying a zero-amount invoice or paying at least the invoice amount.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_using_amount_underpaying(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<PaymentId, Error> {
		self.fail_stop.admit()?;
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let invoice_amount_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
			log_error!(self.logger, "Failed to underpay as the given invoice is \"zero-amount\".");
			Error::InvalidInvoice
		})?;

		if amount_msat >= invoice_amount_msat {
			log_error!(
				self.logger,
				"Failed to underpay as the given amount needs to be less than the invoice amount: required less than {}msat, gave {}msat.",
				invoice_amount_msat,
				amount_msat
			);
			return Err(Error::InvalidAmount);
		}

		self.send_internal(
			invoice,
			Some(amount_msat),
			route_parameters,
			Some(invoice_amount_msat),
			"Failed to send payment due to amount given being insufficient.",
		)
	}

	/// Allows to attempt manually claiming a payment with the given preimage after a
	/// [`PaymentClaimable`] event has been emitted.
	///
	/// This should be called in response to a [`PaymentClaimable`] event as soon as the preimage is
	/// available.
	///
	/// For every payment, the caller must verify that the event's `claimable_amount_msat` meets
	/// their expectations before calling, including payments for invoices created before upgrading.
	/// Calling this method approves claiming the payment reported by the event.
	///
	/// Will check that the payment is known and that the given preimage matches its payment hash
	/// before attempting to claim the payment, and will return an error otherwise.
	///
	/// When claiming the payment has succeeded, a [`PaymentReceived`] event will be emitted.
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`PaymentReceived`]: crate::Event::PaymentReceived
	pub fn claim_for_id(
		&self, payment_id: PaymentId, preimage: PaymentPreimage,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let details =
			self.runtime.block_on(self.payment_store.get(&payment_id))?.ok_or_else(|| {
				log_error!(
					self.logger,
					"Failed to manually claim unknown payment with ID: {}",
					payment_id
				);
				Error::InvalidPaymentId
			})?;

		if details.direction != PaymentDirection::Inbound {
			log_error!(
				self.logger,
				"Failed to manually claim non-inbound payment with ID {}",
				payment_id
			);
			return Err(Error::InvalidPaymentId);
		}

		let payment_hash = match details.kind {
			PaymentKind::Bolt11 { hash, .. } => hash,
			_ => {
				log_error!(
					self.logger,
					"Failed to manually claim payment with ID {} of unsupported kind",
					payment_id
				);
				return Err(Error::InvalidPaymentId);
			},
		};

		let expected_payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
		if expected_payment_hash != payment_hash {
			log_error!(
				self.logger,
				"Failed to manually claim payment as the given preimage doesn't match the hash {}",
				payment_hash
			);
			return Err(Error::InvalidPaymentPreimage);
		}

		self.runtime.block_on(async {
			let claim_guard = self.inbound_payment_hash_index.lock_claim().await;
			self.inbound_payment_hash_index
				.record_if_not_claimed_locked(
					&claim_guard,
					&self.payment_store,
					&payment_hash,
					payment_id,
				)
				.await?;
			self.channel_manager.claim_funds(preimage);
			Ok(())
		})
	}

	/// Allows to manually fail a payment after a [`PaymentClaimable`] event has been emitted.
	///
	/// This should be called in response to a [`PaymentClaimable`] event if the payment needs to be
	/// failed back, e.g., if the correct preimage can't be retrieved in time before the claim
	/// deadline has been reached.
	///
	/// Will check that the payment is known before failing the payment, and will return an error
	/// otherwise.
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	pub fn fail_for_id(&self, payment_id: PaymentId) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		// Decided under the store's mutation lock, so no writer lands between the check and the
		// write.
		let mut checked = Err(ManualFailRefusal::Unknown);
		let written = self.runtime.block_on(self.payment_store.mutate(&payment_id, |current| {
			let details = current?;
			if details.direction != PaymentDirection::Inbound {
				checked = Err(ManualFailRefusal::NotInbound);
				return None;
			}
			let PaymentKind::Bolt11 { hash, .. } = details.kind else {
				checked = Err(ManualFailRefusal::UnsupportedKind);
				return None;
			};
			checked = Ok(hash);
			let mut failed = details.clone();
			let update = PaymentDetailsUpdate {
				status: Some(PaymentStatus::Failed),
				..PaymentDetailsUpdate::new(payment_id)
			};
			failed.update(update).then_some(failed)
		}));

		let payment_hash = match (checked, written) {
			(Ok(hash), Ok(_)) => hash,
			(Ok(hash), Err(e)) => {
				log_error!(
					self.logger,
					"Failed to manually fail payment with hash {}: {}",
					hash,
					e
				);
				return Err(e);
			},
			(Err(_), Err(e)) => {
				log_error!(
					self.logger,
					"Failed to manually fail payment with ID {}: {}",
					payment_id,
					e
				);
				return Err(e);
			},
			(Err(ManualFailRefusal::Unknown), Ok(_)) => {
				log_error!(
					self.logger,
					"Failed to manually fail unknown payment with ID {}",
					payment_id,
				);
				return Err(Error::InvalidPaymentId);
			},
			(Err(ManualFailRefusal::NotInbound), Ok(_)) => {
				log_error!(
					self.logger,
					"Failed to manually fail non-inbound payment with ID {}",
					payment_id
				);
				return Err(Error::InvalidPaymentId);
			},
			(Err(ManualFailRefusal::UnsupportedKind), Ok(_)) => {
				log_error!(
					self.logger,
					"Failed to manually fail payment with ID {} of unsupported kind",
					payment_id
				);
				return Err(Error::InvalidPaymentId);
			},
		};

		self.channel_manager.fail_htlc_backwards(&payment_hash);
		Ok(())
	}

	/// Returns a payable invoice that can be used to request and receive a payment of the amount
	/// given.
	///
	/// The inbound payment will be automatically claimed upon arrival.
	pub fn receive(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice =
			self.receive_inner(Some(amount_msat), &description, expiry_secs, None, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request a payment of the amount
	/// given for the given payment hash.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	pub fn receive_for_hash(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
			None,
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Same as [`receive_for_hash`], but requires the payment's final HTLC to leave at least
	/// `min_final_cltv_expiry_delta` blocks until it expires, giving the user that much more time
	/// to obtain the preimage.
	///
	/// The invoice requests three blocks more than the given value, to allow for blocks being
	/// connected while the payment is in flight, and an HTLC arriving with fewer than
	/// `min_final_cltv_expiry_delta` blocks left is failed back without a [`PaymentClaimable`]
	/// event.
	///
	/// [`receive_for_hash`]: Self::receive_for_hash
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	pub fn receive_for_hash_with_min_final_cltv_expiry_delta(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash, min_final_cltv_expiry_delta: u16,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
			Some(min_final_cltv_expiry_delta),
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request and receive a payment for which the
	/// amount is to be determined by the user, also known as a "zero-amount" invoice.
	///
	/// The inbound payment will be automatically claimed upon arrival.
	pub fn receive_variable_amount(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_inner(None, &description, expiry_secs, None, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can be used to request a payment for the given payment hash
	/// and the amount to be determined by the user, also known as a "zero-amount" invoice.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	pub fn receive_variable_amount_for_hash(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32, payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		let description = maybe_try_convert_enum(description)?;
		let invoice =
			self.receive_inner(None, &description, expiry_secs, Some(payment_hash), None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a payment of
	/// the amount given when additional inbound liquidity is needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// We choose the cheapest offer and return [`Error::LiquidityFeeTooHigh`] if its opening fee
	/// exceeds `amount_msat` or the configured [`Config::lsps2_max_total_lsp_fee_limit_msat`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn receive_via_jit_channel(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_via_jit_channel_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			None,
			None,
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a payment of
	/// the amount given when additional inbound liquidity is needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// We choose the cheapest offer and return [`Error::LiquidityFeeTooHigh`] if its opening fee
	/// exceeds `amount_msat` or the configured [`Config::lsps2_max_total_lsp_fee_limit_msat`].
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives. The check that
	/// [`counterparty_skimmed_fee_msat`] is within the limits is performed *before* emitting the event.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	/// [`counterparty_skimmed_fee_msat`]: crate::payment::PaymentKind::Bolt11::counterparty_skimmed_fee_msat
	pub fn receive_via_jit_channel_for_hash(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_via_jit_channel_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			Some(payment_hash),
			None,
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Fetches the offers of the configured [LSPS2]-compliant LSPs to open a just-in-time (JIT)
	/// channel. An LSP that doesn't answer is left out, unless none does.
	///
	/// All offers are returned, whatever their fees and the payment sizes they cover, so that the
	/// caller can apply a policy of its own and buy one via [`receive_via_jit_channel_with_offer`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	/// [`receive_via_jit_channel_with_offer`]: Self::receive_via_jit_channel_with_offer
	pub fn lsps2_offers(&self) -> Result<Vec<LSPS2Offer>, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let connection_manager = Arc::clone(&self.connection_manager);
		let lsps2_client = self.liquidity_source.lsps2_client();
		self.runtime.block_on(async move { lsps2_client.lsps2_offers(connection_manager).await })
	}

	/// Returns a payable invoice as [`receive_via_jit_channel`] does, buying the given offer instead
	/// of choosing the cheapest.
	///
	/// The inbound payment is only accepted if the LSP withholds at most the offer's opening fee for
	/// `amount_msat`.
	///
	/// Returns [`Error::LiquidityFeeTooHigh`] if that fee exceeds `amount_msat` or the configured
	/// [`Config::lsps2_max_total_lsp_fee_limit_msat`], and [`Error::LiquidityRequestFailed`] if the
	/// offer doesn't cover `amount_msat` or `expiry_secs`, or if the LSP refuses or doesn't answer.
	/// Returns [`Error::LiquiditySourceUnavailable`] if the offer's LSP isn't configured or wasn't
	/// reached yet.
	/// The request is not retried, as an offer the LSP no longer honors needs to be fetched and
	/// chosen anew.
	///
	/// [`receive_via_jit_channel`]: Self::receive_via_jit_channel
	pub fn receive_via_jit_channel_with_offer(
		&self, amount_msat: u64, description: &Bolt11InvoiceDescription, expiry_secs: u32,
		offer: LSPS2Offer,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_via_jit_channel_inner(
			Some(amount_msat),
			&description,
			expiry_secs,
			None,
			Some(offer),
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a variable
	/// amount payment, also known as a "zero-amount" invoice, when additional inbound liquidity is
	/// needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// The configured LSPS2 fee limit is enforced when the payment arrives.
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	pub fn receive_variable_amount_via_jit_channel(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let invoice =
			self.receive_via_jit_channel_inner(None, &description, expiry_secs, None, None)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns a payable invoice that can use a just-in-time (JIT) channel to receive a variable
	/// amount payment, also known as a "zero-amount" invoice, when additional inbound liquidity is
	/// needed.
	///
	/// The invoice only advertises the configured [LSPS2]-compliant LSP's intercept route. The payment
	/// may instead use pre-existing channels if the payer independently knows a route to the
	/// recipient, in which case no new channel is opened.
	///
	/// Invoice creation fails if no configured LSP advertises opening parameters that remain valid
	/// for at least `expiry_secs`.
	///
	/// The configured LSPS2 fee limit is enforced when the payment arrives.
	///
	/// The inbound payment will only be accepted if
	/// [`Config::manually_handle_unknown_bolt11_payments`] is enabled. We will then emit a
	/// [`PaymentClaimable`] event once the inbound payment arrives. The check that
	/// [`counterparty_skimmed_fee_msat`] is within the limits is performed *before* emitting the event.
	///
	/// **Warning:** it is the user's responsibility to never reuse the same payment hash.
	/// Reusing a payment hash is unsafe and can lead to loss of funds. We do not detect or reject
	/// duplicates for this API.
	///
	/// **Note:** users *MUST* handle this event and claim the payment manually via
	/// [`claim_for_id`] as soon as they have obtained access to the preimage of the given
	/// payment hash. If they're unable to obtain the preimage, they *MUST* immediately fail the
	/// payment via [`fail_for_id`].
	///
	/// [LSPS2]: https://github.com/BitcoinAndLightningLayerSpecs/lsp/blob/main/LSPS2/README.md
	/// [`PaymentClaimable`]: crate::Event::PaymentClaimable
	/// [`Config::manually_handle_unknown_bolt11_payments`]: crate::config::Config::manually_handle_unknown_bolt11_payments
	/// [`claim_for_id`]: Self::claim_for_id
	/// [`fail_for_id`]: Self::fail_for_id
	/// [`counterparty_skimmed_fee_msat`]: crate::payment::PaymentKind::Bolt11::counterparty_skimmed_fee_msat
	pub fn receive_variable_amount_via_jit_channel_for_hash(
		&self, description: &Bolt11InvoiceDescription, expiry_secs: u32, payment_hash: PaymentHash,
	) -> Result<Bolt11Invoice, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}
		let description = maybe_try_convert_enum(description)?;
		let invoice = self.receive_via_jit_channel_inner(
			None,
			&description,
			expiry_secs,
			Some(payment_hash),
			None,
		)?;
		Ok(maybe_wrap(invoice))
	}

	/// Returns the routing fee, in millisatoshis, of a route that would pay the given invoice now.
	///
	/// This is a read-only dry run: nothing is sent, reserved or recorded. A later [`Self::send`]
	/// may take another route or fail, as liquidity and the network graph change.
	///
	/// An expired invoice is not rejected.
	///
	/// `route_parameters`, if given, replace the node-wide [`Config::route_parameters`].
	pub fn estimate_routing_fee(
		&self, invoice: &Bolt11Invoice, route_parameters: Option<RouteParametersConfig>,
	) -> Result<u64, Error> {
		let invoice = maybe_deref(invoice);
		self.estimate_routing_fee_internal(invoice, None, route_parameters)
	}

	/// Like [`Self::estimate_routing_fee`], for a payment of `amount_msat` millisatoshis, as
	/// [`Self::send_using_amount`] would make it.
	///
	/// This will fail if the amount given is less than the value required by the given invoice.
	pub fn estimate_routing_fee_using_amount(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<u64, Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		if let Some(invoice_amount_msat) = invoice.amount_milli_satoshis() {
			if amount_msat < invoice_amount_msat {
				log_error!(
					self.logger,
					"Failed to estimate routing fee as the given amount needs to be at least the invoice amount: required {}msat, gave {}msat.",
					invoice_amount_msat,
					amount_msat
				);
				return Err(Error::InvalidAmount);
			}
		}

		self.estimate_routing_fee_internal(invoice, Some(amount_msat), route_parameters)
	}

	/// Sends payment probes over all paths of a route that would be used to pay the given invoice.
	///
	/// This may be used to send "pre-flight" probes, i.e., to train our scorer before conducting
	/// the actual payment. Note this is only useful if there likely is sufficient time for the
	/// probe to settle before sending out the actual payment, e.g., when waiting for user
	/// confirmation in a wallet UI.
	///
	/// Otherwise, there is a chance the probe could take up some liquidity needed to complete the
	/// actual payment. Users should therefore be cautious and might avoid sending probes if
	/// liquidity is scarce and/or they don't expect the probe to return before they send the
	/// payment. To mitigate this issue, channels with available liquidity less than the required
	/// amount times [`Config::probing_liquidity_limit_multiplier`] won't be used to send
	/// pre-flight probes.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	pub fn send_probes(
		&self, invoice: &Bolt11Invoice, route_parameters: Option<RouteParametersConfig>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let payment_params = PaymentParameters::from_bolt11_invoice(invoice);

		let amount_msat = invoice.amount_milli_satoshis().ok_or_else(|| {
			log_error!(self.logger, "Failed to send probes due to the given invoice being \"zero-amount\". Please use send_probes_using_amount instead.");
			Error::InvalidInvoice
		})?;

		let mut route_params =
			RouteParameters::from_payment_params_and_value(payment_params, amount_msat);

		if let Some(config) = route_parameters.as_ref().or(self.config.route_parameters.as_ref()) {
			apply_route_parameters_config(&mut route_params, config);
		}

		let liquidity_limit_multiplier = Some(self.config.probing_liquidity_limit_multiplier);

		self.channel_manager
			.send_preflight_probes(route_params, liquidity_limit_multiplier)
			.map_err(|e| {
				log_error!(self.logger, "Failed to send payment probes: {:?}", e);
				Error::ProbeSendingFailed
			})?;

		Ok(())
	}

	/// Sends payment probes over all paths of a route that would be used to pay the given
	/// zero-value invoice using the given amount.
	///
	/// This can be used to send pre-flight probes for a so-called "zero-amount" invoice, i.e., an
	/// invoice that leaves the amount paid to be determined by the user.
	///
	/// If `route_parameters` are provided they will override the default as well as the
	/// node-wide parameters configured via [`Config::route_parameters`] on a per-field basis.
	///
	/// See [`Self::send_probes`] for more information.
	pub fn send_probes_using_amount(
		&self, invoice: &Bolt11Invoice, amount_msat: u64,
		route_parameters: Option<RouteParametersConfig>,
	) -> Result<(), Error> {
		if !*self.is_running.read().expect("lock") {
			return Err(Error::NotRunning);
		}

		let invoice = maybe_deref(invoice);
		let payment_params = PaymentParameters::from_bolt11_invoice(invoice);

		if let Some(invoice_amount_msat) = invoice.amount_milli_satoshis() {
			if amount_msat < invoice_amount_msat {
				log_error!(
					self.logger,
					"Failed to send probes as the given amount needs to be at least the invoice amount: required {}msat, gave {}msat.",
					invoice_amount_msat,
					amount_msat
				);
				return Err(Error::InvalidAmount);
			}
		}

		let mut route_params =
			RouteParameters::from_payment_params_and_value(payment_params, amount_msat);

		if let Some(config) = route_parameters.as_ref().or(self.config.route_parameters.as_ref()) {
			apply_route_parameters_config(&mut route_params, config);
		}

		let liquidity_limit_multiplier = Some(self.config.probing_liquidity_limit_multiplier);

		self.channel_manager
			.send_preflight_probes(route_params, liquidity_limit_multiplier)
			.map_err(|e| {
				log_error!(self.logger, "Failed to send payment probes: {:?}", e);
				Error::ProbeSendingFailed
			})?;

		Ok(())
	}
}
