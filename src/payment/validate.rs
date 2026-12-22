// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! What a send checks before it writes anything: the refusals LDK makes synchronously for a bad
//! call, so that such a call leaves no record, index entry or event (D8, G6).

use std::time::Duration;

use bitcoin::constants::ChainHash;
use bitcoin::Network;
use lightning::offers::offer::{Amount, Offer};
use lightning_invoice::Bolt11Invoice;

use crate::Error;

/// The most a payment can carry: 21 million bitcoin. LDK's own constant is crate-private
/// (`lightning/src/ln/msgs.rs`, `MAX_VALUE_MSAT`).
pub(crate) const MAX_VALUE_MSAT: u64 = 21_000_000 * 100_000_000 * 1_000;

/// Why a BOLT11 send is refused before anything is written, mirroring
/// `OutboundPayments::pay_for_bolt11_invoice` (`lightning/src/ln/outbound_payment.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvoiceRefusal {
	/// The caller pays less than the invoice asks, outside a declared partial payment.
	AmountBelowInvoice { invoice_msat: u64, amount_msat: u64 },
	/// Neither the invoice nor the caller names an amount.
	AmountMissing,
	/// A declared MPP total below what this node sends, or below the invoice's amount.
	DeclaredTotalTooLow { declared_total_msat: u64 },
	/// The invoice is for another network than the node's.
	WrongNetwork { network: Network },
}

impl From<InvoiceRefusal> for Error {
	fn from(refusal: InvoiceRefusal) -> Self {
		match refusal {
			InvoiceRefusal::AmountBelowInvoice { .. }
			| InvoiceRefusal::AmountMissing
			| InvoiceRefusal::DeclaredTotalTooLow { .. } => Error::InvalidInvoice,
			InvoiceRefusal::WrongNetwork { .. } => Error::InvalidNetwork,
		}
	}
}

/// Returns the amount a BOLT11 send pays, or why LDK would refuse it.
pub(crate) fn check_invoice(
	invoice: &Bolt11Invoice, network: Network, amount_msat: Option<u64>,
	declared_total_msat: Option<u64>,
) -> Result<u64, InvoiceRefusal> {
	if !invoice.is_valid_for_network(network) {
		return Err(InvoiceRefusal::WrongNetwork { network });
	}
	let invoice_msat = invoice.amount_milli_satoshis();
	let amount_msat = match (invoice_msat, amount_msat) {
		(Some(amount_msat), None) | (None, Some(amount_msat)) => amount_msat,
		(Some(invoice_msat), Some(amount_msat))
			if amount_msat < invoice_msat && declared_total_msat.is_none() =>
		{
			return Err(InvoiceRefusal::AmountBelowInvoice { invoice_msat, amount_msat });
		},
		(Some(_), Some(amount_msat)) => amount_msat,
		(None, None) => return Err(InvoiceRefusal::AmountMissing),
	};
	match declared_total_msat {
		Some(declared_total_msat)
			if declared_total_msat < amount_msat
				|| invoice_msat.is_some_and(|invoice_msat| declared_total_msat < invoice_msat) =>
		{
			Err(InvoiceRefusal::DeclaredTotalTooLow { declared_total_msat })
		},
		_ => Ok(amount_msat),
	}
}

/// Why a BOLT 12 send is refused before anything is written, mirroring what
/// `InvoiceRequestBuilder` refuses (`lightning/src/offers/invoice_request.rs`, `build_with_checks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfferRefusal {
	/// The amount is below the offer's amount times the quantity.
	AmountBelowOffer { required_msat: u64, amount_msat: u64 },
	/// The amount, or the offer's amount times the quantity, is over [`MAX_VALUE_MSAT`].
	AmountTooLarge,
	/// The offer has expired.
	Expired,
	/// The offer does not support the node's chain.
	UnsupportedChain,
	/// The offer is denominated in a currency other than bitcoin.
	UnsupportedCurrency,
	/// The caller asks for a quantity the offer does not support.
	UnsupportedQuantity { quantity: u64 },
}

impl From<OfferRefusal> for Error {
	fn from(refusal: OfferRefusal) -> Self {
		match refusal {
			OfferRefusal::AmountBelowOffer { .. } | OfferRefusal::AmountTooLarge => {
				Error::InvalidAmount
			},
			OfferRefusal::Expired => Error::InvoiceRequestCreationFailed,
			OfferRefusal::UnsupportedChain => Error::InvalidNetwork,
			OfferRefusal::UnsupportedCurrency => Error::UnsupportedCurrency,
			OfferRefusal::UnsupportedQuantity { .. } => Error::InvalidQuantity,
		}
	}
}

/// Checks a BOLT 12 send of `amount_msat` (`None` pays the offer's amount) for `quantity` items
/// at `now`, a duration since the Unix epoch.
///
/// A `None` quantity is never refused: LDK requests one item for an offer that expects a
/// quantity (`ChannelManager::pay_for_offer`).
pub(crate) fn check_offer(
	offer: &Offer, network: Network, amount_msat: Option<u64>, quantity: Option<u64>, now: Duration,
) -> Result<(), OfferRefusal> {
	if offer.is_expired_no_std(now) {
		return Err(OfferRefusal::Expired);
	}
	if !offer.supports_chain(ChainHash::using_genesis_block(network)) {
		return Err(OfferRefusal::UnsupportedChain);
	}
	if let Some(quantity) = quantity {
		if !offer.expects_quantity() || !offer.is_valid_quantity(quantity) {
			return Err(OfferRefusal::UnsupportedQuantity { quantity });
		}
	}
	let offer_msat = match offer.amount() {
		None => 0,
		Some(Amount::Bitcoin { amount_msats }) => amount_msats,
		Some(Amount::Currency { .. }) => return Err(OfferRefusal::UnsupportedCurrency),
	};
	let required_msat =
		offer_msat.checked_mul(quantity.unwrap_or(1)).ok_or(OfferRefusal::AmountTooLarge)?;
	let amount_msat = amount_msat.unwrap_or(required_msat);
	if amount_msat < required_msat {
		return Err(OfferRefusal::AmountBelowOffer { required_msat, amount_msat });
	}
	if amount_msat > MAX_VALUE_MSAT {
		return Err(OfferRefusal::AmountTooLarge);
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::num::NonZeroU64;
	use std::time::{SystemTime, UNIX_EPOCH};

	use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
	use lightning::offers::offer::{OfferBuilder, Quantity};
	use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
	use lightning_types::payment::PaymentHash;

	use super::*;

	fn now() -> Duration {
		SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
	}

	fn signing_key() -> SecretKey {
		SecretKey::from_slice(&[0x42; 32]).unwrap()
	}

	fn invoice(currency: Currency, amount_msat: Option<u64>) -> Bolt11Invoice {
		let builder = InvoiceBuilder::new(currency)
			.description("x".into())
			.payment_hash(PaymentHash([1; 32]))
			.payment_secret(PaymentSecret([2; 32]))
			.duration_since_epoch(now())
			.min_final_cltv_expiry_delta(144);
		let builder = match amount_msat {
			Some(amount_msat) => builder.amount_milli_satoshis(amount_msat),
			None => builder,
		};
		builder
			.build_signed(|hash| Secp256k1::new().sign_ecdsa_recoverable(hash, &signing_key()))
			.unwrap()
	}

	fn payee() -> PublicKey {
		PublicKey::from_secret_key(&Secp256k1::new(), &signing_key())
	}

	#[test]
	fn an_invoice_for_another_network_is_refused() {
		let mainnet = invoice(Currency::Bitcoin, Some(1_000));
		assert_eq!(
			check_invoice(&mainnet, Network::Testnet, None, None),
			Err(InvoiceRefusal::WrongNetwork { network: Network::Testnet })
		);
		let testnet = invoice(Currency::BitcoinTestnet, Some(1_000));
		assert_eq!(check_invoice(&testnet, Network::Testnet4, None, None), Ok(1_000));
		assert_eq!(
			Error::from(InvoiceRefusal::WrongNetwork { network: Network::Testnet }),
			Error::InvalidNetwork
		);
	}

	#[test]
	fn an_invoice_amount_follows_the_rules_ldk_applies() {
		let fixed = invoice(Currency::BitcoinTestnet, Some(1_000));
		let open = invoice(Currency::BitcoinTestnet, None);
		let network = Network::Testnet;
		assert_eq!(check_invoice(&fixed, network, None, None), Ok(1_000));
		assert_eq!(check_invoice(&fixed, network, Some(1_500), None), Ok(1_500));
		assert_eq!(
			check_invoice(&fixed, network, Some(999), None),
			Err(InvoiceRefusal::AmountBelowInvoice { invoice_msat: 1_000, amount_msat: 999 })
		);
		assert_eq!(check_invoice(&open, network, Some(5), None), Ok(5));
		assert_eq!(check_invoice(&open, network, None, None), Err(InvoiceRefusal::AmountMissing));
		// A declared partial payment may send less than the invoice, never declare less.
		assert_eq!(check_invoice(&fixed, network, Some(400), Some(1_000)), Ok(400));
		assert_eq!(
			check_invoice(&fixed, network, Some(400), Some(999)),
			Err(InvoiceRefusal::DeclaredTotalTooLow { declared_total_msat: 999 })
		);
		assert_eq!(
			check_invoice(&open, network, Some(400), Some(399)),
			Err(InvoiceRefusal::DeclaredTotalTooLow { declared_total_msat: 399 })
		);
		assert_eq!(Error::from(InvoiceRefusal::AmountMissing), Error::InvalidInvoice);
	}

	#[test]
	fn an_offer_quantity_is_checked_only_when_given() {
		let expects = OfferBuilder::new(payee())
			.chain(Network::Testnet)
			.amount_msats(1_000)
			.supported_quantity(Quantity::Bounded(NonZeroU64::new(3).unwrap()))
			.build()
			.unwrap();
		let single =
			OfferBuilder::new(payee()).chain(Network::Testnet).amount_msats(1_000).build().unwrap();
		let network = Network::Testnet;
		assert_eq!(check_offer(&expects, network, None, None, now()), Ok(()));
		assert_eq!(check_offer(&expects, network, None, Some(3), now()), Ok(()));
		for quantity in [0, 4] {
			assert_eq!(
				check_offer(&expects, network, None, Some(quantity), now()),
				Err(OfferRefusal::UnsupportedQuantity { quantity })
			);
		}
		assert_eq!(
			check_offer(&single, network, None, Some(1), now()),
			Err(OfferRefusal::UnsupportedQuantity { quantity: 1 })
		);
		assert_eq!(
			Error::from(OfferRefusal::UnsupportedQuantity { quantity: 1 }),
			Error::InvalidQuantity
		);
	}

	#[test]
	fn an_offer_amount_covers_every_item_and_stays_under_the_maximum() {
		let expects = OfferBuilder::new(payee())
			.chain(Network::Testnet)
			.amount_msats(1_000)
			.supported_quantity(Quantity::Unbounded)
			.build()
			.unwrap();
		let open = OfferBuilder::new(payee()).chain(Network::Testnet).build().unwrap();
		let network = Network::Testnet;
		assert_eq!(check_offer(&expects, network, Some(3_000), Some(3), now()), Ok(()));
		assert_eq!(
			check_offer(&expects, network, Some(2_999), Some(3), now()),
			Err(OfferRefusal::AmountBelowOffer { required_msat: 3_000, amount_msat: 2_999 })
		);
		assert_eq!(
			check_offer(&expects, network, None, Some(u64::MAX), now()),
			Err(OfferRefusal::AmountTooLarge)
		);
		assert_eq!(check_offer(&open, network, Some(MAX_VALUE_MSAT), None, now()), Ok(()));
		assert_eq!(
			check_offer(&open, network, Some(MAX_VALUE_MSAT + 1), None, now()),
			Err(OfferRefusal::AmountTooLarge)
		);
		assert_eq!(Error::from(OfferRefusal::AmountTooLarge), Error::InvalidAmount);
	}

	#[test]
	fn an_expired_offer_or_one_for_another_chain_is_refused() {
		let expiring = OfferBuilder::new(payee())
			.chain(Network::Testnet)
			.amount_msats(1_000)
			.absolute_expiry(now() + Duration::from_secs(60));
		let expiring = expiring.build().unwrap();
		let network = Network::Testnet;
		assert_eq!(check_offer(&expiring, network, None, None, now()), Ok(()));
		assert_eq!(
			check_offer(&expiring, network, None, None, now() + Duration::from_secs(61)),
			Err(OfferRefusal::Expired)
		);
		assert_eq!(
			check_offer(&expiring, Network::Bitcoin, None, None, now()),
			Err(OfferRefusal::UnsupportedChain)
		);
		assert_eq!(Error::from(OfferRefusal::Expired), Error::InvoiceRequestCreationFailed);
		assert_eq!(Error::from(OfferRefusal::UnsupportedChain), Error::InvalidNetwork);
	}
}
