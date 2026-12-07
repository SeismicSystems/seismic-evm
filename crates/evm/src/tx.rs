//! Transaction abstractions for EVM execution.
//!
//! This module provides traits and implementations for converting various transaction formats
//! into a unified transaction environment ([`TxEnv`]) that the EVM can execute. The main purpose
//! of these traits is to enable flexible transaction input while maintaining type safety.

use alloy_consensus::{
    crypto::secp256k1, transaction::Recovered, EthereumTxEnvelope, TxEip1559, TxEip2930, TxEip4844,
    TxEip7702, TxLegacy,
};
use alloy_eips::{
    eip2718::WithEncoded,
    eip7702::{RecoveredAuthority, RecoveredAuthorization},
    Typed2718,
};
use alloy_primitives::{Address, Bytes, TxKind};
use revm::{context::TxEnv, context_interface::either::Either};
use seismic_alloy_consensus::{SeismicTxEnvelope, TxSeismic, SEISMIC_TX_TYPE_ID};
use seismic_revm::SeismicTransaction;

// The envelope conversions below price signatures with seismic-alloy's constant while the txpool
// and the handler use seismic-revm's: fail the build if the two definitions ever diverge.
const _: () = assert!(
    seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS
        == seismic_revm::handler::ML_DSA_65_SIGNATURE_GAS
);

/// Preserve the authenticated consensus payment choice in the execution environment.
pub const fn gas_payment_to_env(
    payment: seismic_alloy_consensus::GasPayment,
) -> seismic_revm::GasPayment {
    match payment {
        seismic_alloy_consensus::GasPayment::Auto => seismic_revm::GasPayment::Auto,
        seismic_alloy_consensus::GasPayment::Native => seismic_revm::GasPayment::Native,
        seismic_alloy_consensus::GasPayment::Token(token) => seismic_revm::GasPayment::Token(token),
    }
}

/// Trait marking types that can be converted into a transaction environment.
///
/// This is the primary trait that enables flexible transaction input for the EVM. The EVM's
/// associated type `Evm::Tx` must implement this trait, and the `transact` method accepts
/// any type implementing [`IntoTxEnv<Evm::Tx>`](IntoTxEnv).
///
/// # Example
///
/// ```ignore
/// // Direct TxEnv usage
/// let tx_env = TxEnv { caller: address, gas_limit: 100_000, ... };
/// evm.transact(tx_env)?;
///
/// // Using a recovered transaction
/// let recovered = tx.recover_signer()?;
/// evm.transact(recovered)?;
///
/// // Using a transaction with encoded bytes
/// let with_encoded = WithEncoded::new(recovered, encoded_bytes);
/// evm.transact(with_encoded)?;
/// ```
pub trait IntoTxEnv<TxEnv> {
    /// Converts `self` into [`TxEnv`].
    fn into_tx_env(self) -> TxEnv;
}

impl IntoTxEnv<Self> for TxEnv {
    fn into_tx_env(self) -> Self {
        self
    }
}

/// A helper trait to allow implementing [`IntoTxEnv`] for types that build transaction environment
/// by cloning data.
#[auto_impl::auto_impl(&)]
pub trait ToTxEnv<TxEnv> {
    /// Builds a [`TxEnv`] from `self`.
    fn to_tx_env(&self) -> TxEnv;
}

impl<T, TxEnv> IntoTxEnv<TxEnv> for T
where
    T: ToTxEnv<TxEnv>,
{
    fn into_tx_env(self) -> TxEnv {
        self.to_tx_env()
    }
}

impl<L, R, TxEnv> ToTxEnv<TxEnv> for Either<L, R>
where
    L: ToTxEnv<TxEnv>,
    R: ToTxEnv<TxEnv>,
{
    fn to_tx_env(&self) -> TxEnv {
        match self {
            Self::Left(l) => l.to_tx_env(),
            Self::Right(r) => r.to_tx_env(),
        }
    }
}

#[cfg(feature = "op")]
impl<T> IntoTxEnv<Self> for op_revm::OpTransaction<T>
where
    T: revm::context_interface::transaction::Transaction,
{
    fn into_tx_env(self) -> Self {
        self
    }
}

impl<T: revm::context::Transaction> IntoTxEnv<Self> for seismic_revm::SeismicTransaction<T> {
    fn into_tx_env(self) -> Self {
        self
    }
}

impl IntoTxEnv<TxEnv> for seismic_revm::SeismicTransaction<TxEnv> {
    fn into_tx_env(self) -> TxEnv {
        self.base
    }
}

/// Helper trait for building a transaction environment from a recovered transaction.
///
/// This trait enables the conversion of consensus transaction types (which have been recovered
/// with their sender address) into the EVM's transaction environment. It's automatically used
/// when a [`Recovered<T>`] type is passed to the EVM's `transact` method.
///
/// The expectation is that any recovered consensus transaction can be converted into the
/// transaction type that the EVM operates on (typically [`TxEnv`]).
///
/// # Implementation
///
/// This trait is implemented for all standard Ethereum transaction types ([`TxLegacy`],
/// [`TxEip2930`], [`TxEip1559`], [`TxEip4844`], [`TxEip7702`]) and transaction envelopes
/// ([`EthereumTxEnvelope`]).
///
/// # Example
///
/// ```ignore
/// // Recover the signer from a transaction
/// let recovered = tx.recover_signer()?;
///
/// // The recovered transaction can now be used with the EVM
/// // This works because Recovered<T> implements IntoTxEnv when T implements FromRecoveredTx
/// evm.transact(recovered)?;
/// ```
pub trait FromRecoveredTx<Tx> {
    /// Builds a [`TxEnv`] from a transaction and a sender address.
    fn from_recovered_tx(tx: &Tx, sender: Address) -> Self;
}

impl<TxEnv, T> FromRecoveredTx<&T> for TxEnv
where
    TxEnv: FromRecoveredTx<T>,
{
    fn from_recovered_tx(tx: &&T, sender: Address) -> Self {
        TxEnv::from_recovered_tx(tx, sender)
    }
}

impl<T, TxEnv: FromRecoveredTx<T>> ToTxEnv<TxEnv> for Recovered<T> {
    fn to_tx_env(&self) -> TxEnv {
        TxEnv::from_recovered_tx(self.inner(), self.signer())
    }
}

impl FromRecoveredTx<TxLegacy> for TxEnv {
    fn from_recovered_tx(tx: &TxLegacy, caller: Address) -> Self {
        let TxLegacy { chain_id, nonce, gas_price, gas_limit, to, value, input } = tx;
        Self {
            tx_type: tx.ty(),
            caller,
            gas_limit: *gas_limit,
            gas_price: *gas_price,
            kind: *to,
            value: *value,
            data: input.clone(),
            nonce: *nonce,
            chain_id: *chain_id,
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxLegacy> for TxEnv {
    fn from_encoded_tx(tx: &TxLegacy, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl FromRecoveredTx<TxEip2930> for TxEnv {
    fn from_recovered_tx(tx: &TxEip2930, caller: Address) -> Self {
        let TxEip2930 { chain_id, nonce, gas_price, gas_limit, to, value, access_list, input } = tx;
        Self {
            tx_type: tx.ty(),
            caller,
            gas_limit: *gas_limit,
            gas_price: *gas_price,
            kind: *to,
            value: *value,
            data: input.clone(),
            chain_id: Some(*chain_id),
            nonce: *nonce,
            access_list: access_list.clone(),
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxEip2930> for TxEnv {
    fn from_encoded_tx(tx: &TxEip2930, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl FromRecoveredTx<TxEip1559> for TxEnv {
    fn from_recovered_tx(tx: &TxEip1559, caller: Address) -> Self {
        let TxEip1559 {
            chain_id,
            nonce,
            gas_limit,
            to,
            value,
            input,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            access_list,
        } = tx;
        Self {
            tx_type: tx.ty(),
            caller,
            gas_limit: *gas_limit,
            gas_price: *max_fee_per_gas,
            kind: *to,
            value: *value,
            data: input.clone(),
            nonce: *nonce,
            chain_id: Some(*chain_id),
            gas_priority_fee: Some(*max_priority_fee_per_gas),
            access_list: access_list.clone(),
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxEip1559> for TxEnv {
    fn from_encoded_tx(tx: &TxEip1559, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl FromRecoveredTx<TxEip4844> for TxEnv {
    fn from_recovered_tx(tx: &TxEip4844, caller: Address) -> Self {
        let TxEip4844 {
            chain_id,
            nonce,
            gas_limit,
            to,
            value,
            input,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            access_list,
            blob_versioned_hashes,
            max_fee_per_blob_gas,
        } = tx;
        Self {
            tx_type: tx.ty(),
            caller,
            gas_limit: *gas_limit,
            gas_price: *max_fee_per_gas,
            kind: TxKind::Call(*to),
            value: *value,
            data: input.clone(),
            nonce: *nonce,
            chain_id: Some(*chain_id),
            gas_priority_fee: Some(*max_priority_fee_per_gas),
            access_list: access_list.clone(),
            blob_hashes: blob_versioned_hashes.clone(),
            max_fee_per_blob_gas: *max_fee_per_blob_gas,
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxEip4844> for TxEnv {
    fn from_encoded_tx(tx: &TxEip4844, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl FromRecoveredTx<TxEip7702> for TxEnv {
    fn from_recovered_tx(tx: &TxEip7702, caller: Address) -> Self {
        let TxEip7702 {
            chain_id,
            nonce,
            gas_limit,
            to,
            value,
            input,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            access_list,
            authorization_list,
        } = tx;
        Self {
            tx_type: tx.ty(),
            caller,
            gas_limit: *gas_limit,
            gas_price: *max_fee_per_gas,
            kind: TxKind::Call(*to),
            value: *value,
            data: input.clone(),
            nonce: *nonce,
            chain_id: Some(*chain_id),
            gas_priority_fee: Some(*max_priority_fee_per_gas),
            access_list: access_list.clone(),
            authorization_list: authorization_list
                .iter()
                .map(|auth| {
                    Either::Right(RecoveredAuthorization::new_unchecked(
                        auth.inner().clone(),
                        auth.signature()
                            .ok()
                            .and_then(|signature| {
                                secp256k1::recover_signer(&signature, auth.signature_hash()).ok()
                            })
                            .map_or(RecoveredAuthority::Invalid, RecoveredAuthority::Valid),
                    ))
                })
                .collect(),
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxEip7702> for TxEnv {
    fn from_encoded_tx(tx: &TxEip7702, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl FromRecoveredTx<TxSeismic> for TxEnv {
    fn from_recovered_tx(tx: &TxSeismic, caller: Address) -> Self {
        Self {
            tx_type: SEISMIC_TX_TYPE_ID,
            caller,
            gas_limit: tx.gas_limit,
            gas_price: tx.gas_price,
            kind: tx.to,
            value: tx.value,
            data: tx.input.clone(),
            nonce: tx.nonce,
            chain_id: Some(tx.chain_id),
            authorization_list: tx
                .authorization_list
                .iter()
                .map(|auth| {
                    Either::Right(RecoveredAuthorization::new_unchecked(
                        auth.inner().clone(),
                        auth.signature()
                            .ok()
                            .and_then(|signature| {
                                secp256k1::recover_signer(&signature, auth.signature_hash()).ok()
                            })
                            .map_or(RecoveredAuthority::Invalid, RecoveredAuthority::Valid),
                    ))
                })
                .collect(),
            ..Default::default()
        }
    }
}

impl FromTxWithEncoded<TxSeismic> for TxEnv {
    fn from_encoded_tx(tx: &TxSeismic, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

/// Helper trait to abstract over different [`Recovered<T>`] implementations.
///
/// Implemented for [`Recovered<T>`], `Recovered<&T>`, `&Recovered<T>`, `&Recovered<&T>`
#[auto_impl::auto_impl(&)]
pub trait RecoveredTx<T> {
    /// Returns the transaction.
    fn tx(&self) -> &T;

    /// Returns the signer of the transaction.
    fn signer(&self) -> &Address;
}

impl<T> RecoveredTx<T> for Recovered<&T> {
    fn tx(&self) -> &T {
        self.inner()
    }

    fn signer(&self) -> &Address {
        self.signer_ref()
    }
}

impl<T> RecoveredTx<T> for Recovered<T> {
    fn tx(&self) -> &T {
        self.inner()
    }

    fn signer(&self) -> &Address {
        self.signer_ref()
    }
}

impl<Tx, T: RecoveredTx<Tx>> RecoveredTx<Tx> for WithEncoded<T> {
    fn tx(&self) -> &Tx {
        self.1.tx()
    }

    fn signer(&self) -> &Address {
        self.1.signer()
    }
}

impl<L, R, Tx> RecoveredTx<Tx> for Either<L, R>
where
    L: RecoveredTx<Tx>,
    R: RecoveredTx<Tx>,
{
    fn tx(&self) -> &Tx {
        match self {
            Self::Left(l) => l.tx(),
            Self::Right(r) => r.tx(),
        }
    }

    fn signer(&self) -> &Address {
        match self {
            Self::Left(l) => l.signer(),
            Self::Right(r) => r.signer(),
        }
    }
}

/// Helper trait for building a transaction environment from a transaction with its encoded form.
///
/// This trait enables the conversion of consensus transaction types along with their EIP-2718
/// encoded bytes into the EVM's transaction environment. It's automatically used when a
/// [`WithEncoded<Recovered<T>>`](WithEncoded) type is passed to the EVM's `transact` method.
///
/// The main purpose of this trait is to allow preserving the original encoded transaction data
/// alongside the parsed transaction, which can be useful for:
/// - Signature verification
/// - Transaction hash computation
/// - Re-encoding for network propagation
/// - Optimism transaction handling (which requires encoded data, for Data availability costs).
///
/// # Implementation
///
/// Most implementations simply delegate to [`FromRecoveredTx`], ignoring the encoded bytes.
/// However, specialized implementations (like Optimism's `OpTransaction`) may use the encoded
/// data for additional functionality.
///
/// # Example
///
/// ```ignore
/// // Create a transaction with its encoded form
/// let encoded_bytes = tx.encoded_2718();
/// let recovered = tx.recover_signer()?;
/// let with_encoded = WithEncoded::new(recovered, encoded_bytes);
///
/// // The transaction with encoded data can be used with the EVM
/// evm.transact(with_encoded)?;
/// ```
pub trait FromTxWithEncoded<Tx> {
    /// Builds a [`TxEnv`] from a transaction, its sender, and encoded transaction bytes.
    fn from_encoded_tx(tx: &Tx, sender: Address, encoded: Bytes) -> Self;
}

impl<TxEnv, T> FromTxWithEncoded<&T> for TxEnv
where
    TxEnv: FromTxWithEncoded<T>,
{
    fn from_encoded_tx(tx: &&T, sender: Address, encoded: Bytes) -> Self {
        TxEnv::from_encoded_tx(tx, sender, encoded)
    }
}

impl<T, TxEnv: FromTxWithEncoded<T>> ToTxEnv<TxEnv> for WithEncoded<Recovered<T>> {
    fn to_tx_env(&self) -> TxEnv {
        let recovered = &self.1;
        TxEnv::from_encoded_tx(recovered.inner(), recovered.signer(), self.encoded_bytes().clone())
    }
}

impl<T, TxEnv: FromTxWithEncoded<T>> ToTxEnv<TxEnv> for WithEncoded<&Recovered<T>> {
    fn to_tx_env(&self) -> TxEnv {
        TxEnv::from_encoded_tx(self.value(), *self.value().signer(), self.encoded_bytes().clone())
    }
}

impl<Eip4844: AsRef<TxEip4844>> FromTxWithEncoded<EthereumTxEnvelope<Eip4844>> for TxEnv {
    fn from_encoded_tx(tx: &EthereumTxEnvelope<Eip4844>, caller: Address, encoded: Bytes) -> Self {
        match tx {
            EthereumTxEnvelope::Legacy(tx) => Self::from_encoded_tx(tx.tx(), caller, encoded),
            EthereumTxEnvelope::Eip1559(tx) => Self::from_encoded_tx(tx.tx(), caller, encoded),
            EthereumTxEnvelope::Eip2930(tx) => Self::from_encoded_tx(tx.tx(), caller, encoded),
            EthereumTxEnvelope::Eip4844(tx) => {
                Self::from_encoded_tx(tx.tx().as_ref(), caller, encoded)
            }
            EthereumTxEnvelope::Eip7702(tx) => Self::from_encoded_tx(tx.tx(), caller, encoded),
        }
    }
}

impl<Eip4844: AsRef<TxEip4844>> FromRecoveredTx<EthereumTxEnvelope<Eip4844>> for TxEnv {
    fn from_recovered_tx(tx: &EthereumTxEnvelope<Eip4844>, sender: Address) -> Self {
        match tx {
            EthereumTxEnvelope::Legacy(tx) => Self::from_recovered_tx(tx.tx(), sender),
            EthereumTxEnvelope::Eip1559(tx) => Self::from_recovered_tx(tx.tx(), sender),
            EthereumTxEnvelope::Eip2930(tx) => Self::from_recovered_tx(tx.tx(), sender),
            EthereumTxEnvelope::Eip4844(tx) => Self::from_recovered_tx(tx.tx().as_ref(), sender),
            EthereumTxEnvelope::Eip7702(tx) => Self::from_recovered_tx(tx.tx(), sender),
        }
    }
}

#[cfg(feature = "op")]
mod op {
    use super::*;
    use alloy_eips::{Encodable2718, Typed2718};
    use alloy_primitives::{Address, Bytes};
    use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
    use op_revm::{transaction::deposit::DepositTransactionParts, OpTransaction};
    use revm::context::TxEnv;

    impl FromRecoveredTx<OpTxEnvelope> for TxEnv {
        fn from_recovered_tx(tx: &OpTxEnvelope, caller: Address) -> Self {
            match tx {
                OpTxEnvelope::Legacy(tx) => Self::from_recovered_tx(tx.tx(), caller),
                OpTxEnvelope::Eip1559(tx) => Self::from_recovered_tx(tx.tx(), caller),
                OpTxEnvelope::Eip2930(tx) => Self::from_recovered_tx(tx.tx(), caller),
                OpTxEnvelope::Eip7702(tx) => Self::from_recovered_tx(tx.tx(), caller),
                OpTxEnvelope::Deposit(tx) => Self::from_recovered_tx(tx.inner(), caller),
            }
        }
    }

    impl FromRecoveredTx<TxDeposit> for TxEnv {
        fn from_recovered_tx(tx: &TxDeposit, caller: Address) -> Self {
            let TxDeposit {
                to,
                value,
                gas_limit,
                input,
                source_hash: _,
                from: _,
                mint: _,
                is_system_transaction: _,
            } = tx;
            Self {
                tx_type: tx.ty(),
                caller,
                gas_limit: *gas_limit,
                kind: *to,
                value: *value,
                data: input.clone(),
                ..Default::default()
            }
        }
    }

    impl FromTxWithEncoded<OpTxEnvelope> for TxEnv {
        fn from_encoded_tx(tx: &OpTxEnvelope, caller: Address, _encoded: Bytes) -> Self {
            Self::from_recovered_tx(tx, caller)
        }
    }

    impl FromTxWithEncoded<OpTxEnvelope> for OpTransaction<TxEnv> {
        fn from_encoded_tx(tx: &OpTxEnvelope, caller: Address, encoded: Bytes) -> Self {
            let base = TxEnv::from_recovered_tx(tx, caller);

            let deposit = if let OpTxEnvelope::Deposit(tx) = tx {
                DepositTransactionParts {
                    source_hash: tx.source_hash,
                    mint: Some(tx.mint),
                    is_system_transaction: tx.is_system_transaction,
                }
            } else {
                Default::default()
            };

            Self { base, enveloped_tx: Some(encoded), deposit }
        }
    }

    impl FromRecoveredTx<OpTxEnvelope> for OpTransaction<TxEnv> {
        fn from_recovered_tx(tx: &OpTxEnvelope, sender: Address) -> Self {
            let encoded = tx.encoded_2718();
            Self::from_encoded_tx(tx, sender, encoded.into())
        }
    }
}

impl FromTxWithEncoded<SeismicTxEnvelope> for SeismicTransaction<TxEnv> {
    fn from_encoded_tx(tx: &SeismicTxEnvelope, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

/// Required by `SeismicAlloyReceiptBuilder` (which sets `Transaction = SeismicTxEnvelope`).
/// Must live in this crate due to the orphan rule.
/// Note: the production path in seismic-reth uses `FromRecoveredTx<SeismicTransactionSigned>`
/// instead.
impl FromRecoveredTx<SeismicTxEnvelope> for SeismicTransaction<TxEnv> {
    fn from_recovered_tx(tx: &SeismicTxEnvelope, sender: Address) -> Self {
        let tx_hash = tx.tx_hash();
        let base = match tx {
            SeismicTxEnvelope::Legacy(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
            SeismicTxEnvelope::Eip2930(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
            SeismicTxEnvelope::Eip1559(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
            SeismicTxEnvelope::Eip4844(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
            SeismicTxEnvelope::Eip7702(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
            SeismicTxEnvelope::Seismic(tx) => TxEnv::from_recovered_tx(tx.tx(), sender),
        };
        let (gas_payment, signed_read) = match tx {
            SeismicTxEnvelope::Seismic(tx) => {
                (gas_payment_to_env(tx.tx().gas_payment), tx.tx().seismic_elements.signed_read)
            }
            _ => (seismic_revm::GasPayment::Auto, false),
        };
        let signature_gas = tx.signature().intrinsic_gas();
        Self {
            base,
            tx_hash,
            decryption_failed: false,
            wire_input: None,
            signed_read,
            gas_payment,
            signature_gas,
        }
    }
}

/// Converts a bare, unsigned [`TxSeismic`] body.
///
/// No signature is available at this level, so `signature_gas` is `0` (the transaction is priced
/// as ECDSA even if it was signed with ML-DSA-65) and `tx_hash` is zero. Signed transactions must
/// go through the [`SeismicTxEnvelope`] conversions, which populate both.
impl FromRecoveredTx<TxSeismic> for SeismicTransaction<TxEnv> {
    fn from_recovered_tx(tx: &TxSeismic, sender: Address) -> Self {
        Self {
            base: TxEnv::from_recovered_tx(tx, sender),
            gas_payment: gas_payment_to_env(tx.gas_payment),
            signed_read: tx.seismic_elements.signed_read,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702};
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Signature, B256, U256};
    use seismic_alloy_consensus::{PqSignature, SeismicSignature, ML_DSA_65_SIGNATURE_GAS};

    #[test]
    fn all_seismic_conversion_routes_preserve_payment_and_signed_read() {
        use alloy_eips::Encodable2718;
        use seismic_alloy_consensus::GasPayment;
        let sender = Address::repeat_byte(0x11);
        let ecdsa_sig =
            SeismicSignature::Ecdsa(Signature::new(U256::from(1), U256::from(2), false));
        let pq_sig = SeismicSignature::MlDsa65(PqSignature::default());
        for (sig, expected_sig_gas) in
            [(ecdsa_sig.clone(), 0u64), (pq_sig.clone(), ML_DSA_65_SIGNATURE_GAS)]
        {
            for gas_payment in [
                GasPayment::Auto,
                GasPayment::Native,
                GasPayment::Token(Address::repeat_byte(0x77)),
            ] {
                let mut tx = TxSeismic { gas_payment, ..Default::default() };
                tx.seismic_elements.signed_read = true;
                let direct = SeismicTransaction::<TxEnv>::from_recovered_tx(&tx, sender);
                assert_eq!(direct.gas_payment, gas_payment_to_env(gas_payment));
                assert!(direct.signed_read);
                assert_eq!(direct.signature_gas, 0);
                let envelope = SeismicTxEnvelope::from(tx.into_signed(sig.clone()));
                let recovered = SeismicTransaction::<TxEnv>::from_recovered_tx(&envelope, sender);
                let encoded = SeismicTransaction::<TxEnv>::from_encoded_tx(
                    &envelope,
                    sender,
                    envelope.encoded_2718().into(),
                );
                assert_eq!(recovered.gas_payment, direct.gas_payment);
                assert_eq!(encoded.gas_payment, direct.gas_payment);
                assert!(recovered.signed_read && encoded.signed_read);
                assert_eq!(recovered.signature_gas, expected_sig_gas);
                assert_eq!(encoded.signature_gas, expected_sig_gas);
                assert_eq!(recovered.tx_hash, *envelope.tx_hash());
                assert_eq!(encoded.tx_hash, recovered.tx_hash);
            }
        }
        let raw_ecdsa = Signature::new(U256::from(1), U256::from(2), false);
        // All 6 ECDSA transaction types carry signature_gas == 0.
        let ecdsa_envelopes = [
            SeismicTxEnvelope::from(TxLegacy::default().into_signed(raw_ecdsa)),
            SeismicTxEnvelope::from(TxEip2930::default().into_signed(ecdsa_sig.clone())),
            SeismicTxEnvelope::from(TxEip1559::default().into_signed(ecdsa_sig.clone())),
            SeismicTxEnvelope::from(TxEip4844::default().into_signed(raw_ecdsa)),
            SeismicTxEnvelope::from(TxEip7702::default().into_signed(raw_ecdsa)),
            SeismicTxEnvelope::from(TxSeismic::default().into_signed(ecdsa_sig)),
        ];
        for envelope in ecdsa_envelopes {
            let env = SeismicTransaction::<TxEnv>::from_recovered_tx(&envelope, sender);
            assert_eq!(env.gas_payment, seismic_revm::GasPayment::Auto);
            assert!(!env.signed_read);
            assert_eq!(env.signature_gas, 0);
        }
        // All 3 PQ-capable transaction types carry signature_gas == ML_DSA_65_SIGNATURE_GAS.
        let pq_envelopes = [
            SeismicTxEnvelope::from(TxEip2930::default().into_signed(pq_sig.clone())),
            SeismicTxEnvelope::from(TxEip1559::default().into_signed(pq_sig.clone())),
            SeismicTxEnvelope::from(TxSeismic::default().into_signed(pq_sig)),
        ];
        for envelope in pq_envelopes {
            let env = SeismicTransaction::<TxEnv>::from_recovered_tx(&envelope, sender);
            assert_eq!(env.signature_gas, ML_DSA_65_SIGNATURE_GAS);
        }
    }

    #[test]
    fn recovered_seismic_transaction_preserves_authorization_list() {
        let authorization = Authorization {
            chain_id: U256::from(5123),
            address: Address::with_last_byte(2),
            nonce: 7,
        };
        let signature =
            secp256k1::sign_message(B256::repeat_byte(1), authorization.signature_hash())
                .expect("sign authorization");
        let signed_authorization = authorization.into_signed(signature);
        let sender = signed_authorization.recover_authority().expect("recover authority");
        let tx = TxSeismic {
            chain_id: 5123,
            gas_limit: 100_000,
            to: TxKind::Call(Address::with_last_byte(3)),
            authorization_list: vec![signed_authorization.clone()],
            ..Default::default()
        };

        let tx_env = TxEnv::from_recovered_tx(&tx, sender);

        assert_eq!(tx_env.authorization_list.len(), 1);
        let authorizations: Vec<_> = tx_env
            .authorization_list
            .into_iter()
            .map(|authorization| {
                authorization.either(|signed| signed.into_recovered(), |auth| auth)
            })
            .collect();
        assert_eq!(authorizations, vec![signed_authorization.into_recovered()]);
    }

    struct MyTxEnv;
    struct MyTransaction;

    impl IntoTxEnv<Self> for MyTxEnv {
        fn into_tx_env(self) -> Self {
            self
        }
    }

    impl FromRecoveredTx<MyTransaction> for MyTxEnv {
        fn from_recovered_tx(_tx: &MyTransaction, _sender: Address) -> Self {
            Self
        }
    }

    impl FromTxWithEncoded<MyTransaction> for MyTxEnv {
        fn from_encoded_tx(_tx: &MyTransaction, _sender: Address, _encoded: Bytes) -> Self {
            Self
        }
    }

    const fn assert_env<T: IntoTxEnv<MyTxEnv>>() {}
    const fn assert_recoverable<T: RecoveredTx<MyTransaction>>() {}

    #[test]
    const fn test_into_tx_env() {
        assert_env::<MyTxEnv>();
        assert_env::<&Recovered<MyTransaction>>();
        assert_env::<&Recovered<&MyTransaction>>();
    }

    #[test]
    const fn test_into_encoded_tx_env() {
        assert_env::<WithEncoded<Recovered<MyTransaction>>>();
        assert_env::<&WithEncoded<Recovered<MyTransaction>>>();

        assert_recoverable::<Recovered<MyTransaction>>();
        assert_recoverable::<WithEncoded<Recovered<MyTransaction>>>();
    }
}
