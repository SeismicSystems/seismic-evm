use super::*;
use alloy_consensus::{TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};

#[test]
fn test_dual_signature_transfer_gas_accounting() {
    let mut state = StateBuilder::new_with_database(InMemoryDB::default()).build();
    let setup = setup_test(&mut state);
    let mut cfg = CfgEnv::new_with_spec(SeismicSpecId::MERCURY);
    cfg.chain_id = 5124;
    let evm =
        setup.evm_factory.create_evm(&mut state, EvmEnv::new(cfg, BlockEnv::default().into()));
    let mut executor = setup.executor_factory.create_executor(evm, setup.ctx.clone());
    executor.apply_pre_execution_changes().unwrap();

    let recipient = Address::repeat_byte(0x99);

    // 1. ECDSA Legacy transfer -> 21,000 gas (signature_gas == 0)
    let legacy = TxLegacy {
        chain_id: Some(5124),
        nonce: 0,
        gas_price: 1_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(recipient),
        value: U256::from(1),
        input: Bytes::new(),
    };
    let legacy_sig = sign_prehash_ecdsa(
        &SignableTransaction::<Signature>::signature_hash(&legacy),
        &setup.ecdsa_signing_key,
    );
    let legacy_env = SeismicTxEnvelope::from(legacy.into_signed(legacy_sig));
    let gas = executor
        .execute_transaction(Recovered::new_unchecked(&legacy_env, setup.ecdsa_signer))
        .unwrap();
    assert_eq!(gas, 21_000);

    // 2. ECDSA EIP-2930 transfer -> 21,000 gas (signature_gas == 0)
    let eip2930_ecdsa = TxEip2930 {
        chain_id: 5124,
        nonce: 1,
        gas_price: 1_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(recipient),
        value: U256::from(1),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sig = SeismicSignature::Ecdsa(sign_prehash_ecdsa(
        &SignableTransaction::<Signature>::signature_hash(&eip2930_ecdsa),
        &setup.ecdsa_signing_key,
    ));
    let env = SeismicTxEnvelope::from(eip2930_ecdsa.into_signed(sig));
    let gas =
        executor.execute_transaction(Recovered::new_unchecked(&env, setup.ecdsa_signer)).unwrap();
    assert_eq!(gas, 21_000);

    // 3. ECDSA EIP-1559 transfer -> 21,000 gas (signature_gas == 0)
    let eip1559_ecdsa = TxEip1559 {
        chain_id: 5124,
        nonce: 2,
        gas_limit: 21_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(recipient),
        value: U256::from(1),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sig = SeismicSignature::Ecdsa(sign_prehash_ecdsa(
        &SignableTransaction::<Signature>::signature_hash(&eip1559_ecdsa),
        &setup.ecdsa_signing_key,
    ));
    let env = SeismicTxEnvelope::from(eip1559_ecdsa.into_signed(sig));
    let gas =
        executor.execute_transaction(Recovered::new_unchecked(&env, setup.ecdsa_signer)).unwrap();
    assert_eq!(gas, 21_000);

    // 4. ECDSA EIP-4844 transfer -> 21,000 gas (signature_gas == 0)
    let eip4844_ecdsa = TxEip4844 {
        chain_id: 5124,
        nonce: 3,
        gas_limit: 21_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: recipient,
        value: U256::from(1),
        access_list: Default::default(),
        blob_versioned_hashes: vec![
            B256::with_last_byte(1)
                | B256::from_slice(&{
                    let mut h = [0u8; 32];
                    h[0] = 0x01;
                    h
                }),
        ],
        max_fee_per_blob_gas: 1_000_000_000,
        input: Bytes::new(),
    };
    let sig = sign_prehash_ecdsa(
        &SignableTransaction::<Signature>::signature_hash(&eip4844_ecdsa),
        &setup.ecdsa_signing_key,
    );
    let env = SeismicTxEnvelope::from(eip4844_ecdsa.into_signed(sig));
    let gas =
        executor.execute_transaction(Recovered::new_unchecked(&env, setup.ecdsa_signer)).unwrap();
    assert_eq!(gas, 21_000);

    // 5. ECDSA EIP-7702 transfer (with 1 authorization) -> 21,000 + 25,000 = 46,000 gas
    let auth = alloy_eips::eip7702::Authorization {
        chain_id: U256::from(5124),
        address: recipient,
        nonce: 0,
    };
    let auth_sig = sign_prehash_ecdsa(&auth.signature_hash(), &setup.ecdsa_signing_key);
    let eip7702_ecdsa = TxEip7702 {
        chain_id: 5124,
        nonce: 4,
        gas_limit: 100_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: recipient,
        value: U256::from(1),
        access_list: Default::default(),
        authorization_list: vec![auth.into_signed(auth_sig)],
        input: Bytes::new(),
    };
    let sig = sign_prehash_ecdsa(
        &SignableTransaction::<Signature>::signature_hash(&eip7702_ecdsa),
        &setup.ecdsa_signing_key,
    );
    let env = SeismicTxEnvelope::from(eip7702_ecdsa.into_signed(sig));
    let gas =
        executor.execute_transaction(Recovered::new_unchecked(&env, setup.ecdsa_signer)).unwrap();
    assert_eq!(gas, 21_000 + 25_000);

    // 6. ML-DSA-65 EIP-2930 transfer -> 21,000 + 84,176 = 105,176 gas
    let eip2930_pq = TxEip2930 {
        chain_id: 5124,
        nonce: 0,
        gas_price: 1_000_000_000,
        gas_limit: 21_000 + ML_DSA_65_SIGNATURE_GAS,
        to: TxKind::Call(recipient),
        value: U256::from(1),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sig = SeismicSignature::ml_dsa65_sign(
        &setup.signing_key,
        &SignableTransaction::<SeismicSignature>::signature_hash(&eip2930_pq),
    )
    .unwrap();
    let env = SeismicTxEnvelope::from(eip2930_pq.into_signed(sig));
    let gas = executor.execute_transaction(Recovered::new_unchecked(&env, setup.signer)).unwrap();
    assert_eq!(gas, 21_000 + ML_DSA_65_SIGNATURE_GAS);

    // 7. ML-DSA-65 EIP-1559 transfer -> 21,000 + 84,176 = 105,176 gas
    let eip1559_pq = TxEip1559 {
        chain_id: 5124,
        nonce: 1,
        gas_limit: 21_000 + ML_DSA_65_SIGNATURE_GAS,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(recipient),
        value: U256::from(1),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sig = SeismicSignature::ml_dsa65_sign(
        &setup.signing_key,
        &SignableTransaction::<SeismicSignature>::signature_hash(&eip1559_pq),
    )
    .unwrap();
    let env = SeismicTxEnvelope::from(eip1559_pq.into_signed(sig));
    let gas = executor.execute_transaction(Recovered::new_unchecked(&env, setup.signer)).unwrap();
    assert_eq!(gas, 21_000 + ML_DSA_65_SIGNATURE_GAS);

    // 8. ECDSA Seismic (0x4A) encrypted tx executes with signature_gas == 0
    let elements = TxSeismicElements {
        encapsulated_key: setup.encapsulated_key.clone(),
        encryption_nonce: U96::from_be_slice(&setup.encryption_nonce.0),
        message_version: 0,
        recent_block_hash: B256::ZERO,
        expires_at_block: 1_000_000,
        signed_read: false,
    };
    let mut seismic_ecdsa = sample_seismic_tx_with_sender_and_elements(
        &setup,
        setup.ecdsa_signer,
        "hello ecdsa",
        elements.clone(),
    );
    // Re-encrypt with nonce = 5 (matching AEAD metadata).
    let pt_bytes = Bytes::from_static(b"hello ecdsa");
    let meta = TxSeismicMetadata {
        sender: setup.ecdsa_signer,
        legacy_fields: TxLegacyFields {
            chain_id: 5124,
            nonce: 5,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
        },
        seismic_elements: elements.clone(),
    };
    seismic_ecdsa.nonce = 5;
    seismic_ecdsa.input = meta.client_encrypt(&pt_bytes, &setup.shared_secret).unwrap();
    let ecdsa_tokens: u64 = seismic_ecdsa.input.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum();
    let expected_ecdsa_4a = 21_000 + 10 * ecdsa_tokens;
    let ecdsa_4a_env = get_ecdsa_tx_envelope(&setup, seismic_ecdsa);
    let gas_ecdsa_4a = executor
        .execute_transaction(Recovered::new_unchecked(&ecdsa_4a_env, setup.ecdsa_signer))
        .unwrap();
    assert_eq!(gas_ecdsa_4a, expected_ecdsa_4a);

    // 9. ML-DSA-65 Seismic (0x4A) encrypted tx executes with signature_gas == 84,176
    let mut seismic_pq = sample_seismic_tx_with_sender_and_elements(
        &setup,
        setup.signer,
        "hello ecdsa",
        elements.clone(),
    );
    let meta_pq = TxSeismicMetadata {
        sender: setup.signer,
        legacy_fields: TxLegacyFields {
            chain_id: 5124,
            nonce: 2,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
        },
        seismic_elements: elements,
    };
    seismic_pq.nonce = 2;
    seismic_pq.input = meta_pq.client_encrypt(&pt_bytes, &setup.shared_secret).unwrap();
    let pq_tokens: u64 = seismic_pq.input.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum();
    let expected_pq_4a = 21_000 + 10 * pq_tokens + ML_DSA_65_SIGNATURE_GAS;
    let pq_4a_env = get_tx_envelope(&setup, seismic_pq);
    let gas_pq_4a =
        executor.execute_transaction(Recovered::new_unchecked(&pq_4a_env, setup.signer)).unwrap();
    assert_eq!(gas_pq_4a, expected_pq_4a);
}

#[test]
fn test_wire_calldata_metering_with_decrypted_contract_execution_both_signatures() {
    // Contract echoes its full calldata: CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY CALLDATASIZE
    // PUSH0 RETURN
    let echo_code = Bytecode::new_legacy(alloy_primitives::bytes!("365f5f37365ff3"));
    let contract = Address::repeat_byte(0x42);
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        contract,
        AccountInfo {
            code_hash: echo_code.hash_slow(),
            code: Some(echo_code),
            nonce: 1,
            ..Default::default()
        },
    );
    let mut state = StateBuilder::new_with_database(db).build();
    let setup = setup_test(&mut state);
    let mut cfg = CfgEnv::new_with_spec(SeismicSpecId::MERCURY);
    cfg.chain_id = 5124;
    let evm =
        setup.evm_factory.create_evm(&mut state, EvmEnv::new(cfg, BlockEnv::default().into()));
    let mut executor = setup.executor_factory.create_executor(evm, setup.ctx.clone());
    executor.apply_pre_execution_changes().unwrap();

    let plaintext = Bytes::from_static(b"short");
    let elements = TxSeismicElements {
        encapsulated_key: setup.encapsulated_key.clone(),
        encryption_nonce: U96::from_be_slice(&setup.encryption_nonce.0),
        message_version: 0,
        recent_block_hash: B256::ZERO,
        expires_at_block: 1_000_000,
        signed_read: false,
    };

    // Helper to build a 0x4A call to `contract` and check both echoed plaintext and
    // Prague floor gas metered on signed ciphertext + per-signature gas.
    for (is_pq, signer) in [(false, setup.ecdsa_signer), (true, setup.signer)] {
        let meta = TxSeismicMetadata {
            sender: signer,
            legacy_fields: TxLegacyFields {
                chain_id: 5124,
                nonce: 0,
                to: TxKind::Call(contract),
                value: U256::ZERO,
            },
            seismic_elements: elements.clone(),
        };
        let ciphertext = meta.client_encrypt(&plaintext, &setup.shared_secret).unwrap();
        // Ciphertext includes AES-GCM 16-byte tag, so it is strictly longer than plaintext.
        assert!(ciphertext.len() > plaintext.len());
        let tokens: u64 = ciphertext.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum();
        let expected_sig_gas = if is_pq { ML_DSA_65_SIGNATURE_GAS } else { 0 };
        let expected_floor_gas = 21_000 + 10 * tokens + expected_sig_gas;

        let tx = TxSeismic {
            chain_id: 5124,
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 1_000_000,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
            to: TxKind::Call(contract),
            value: U256::ZERO,
            input: ciphertext,
            seismic_elements: elements.clone(),
            authorization_list: vec![],
        };
        let envelope =
            if is_pq { get_tx_envelope(&setup, tx) } else { get_ecdsa_tx_envelope(&setup, tx) };
        let mut returned = Bytes::new();
        let gas_used = executor
            .execute_transaction_with_result_closure(
                Recovered::new_unchecked(&envelope, signer),
                |result| {
                    assert!(result.is_success(), "echo contract must succeed: {result:?}");
                    returned = result.output().cloned().unwrap_or_default();
                },
            )
            .unwrap();
        assert_eq!(returned, plaintext, "contract must receive decrypted plaintext");
        assert_eq!(
            gas_used, expected_floor_gas,
            "gas must be metered on signed wire ciphertext + signature_gas (is_pq={is_pq})"
        );
    }
}
