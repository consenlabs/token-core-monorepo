//! Exercises the production synchronous PSBT path against an in-process APDU
//! substitute. The substitute cannot open HID or connect to a real device.
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::psbt::Psbt;
use bitcoin::util::sighash::SighashCache;
use bitcoin::{
    Address, EcdsaSighashType, Network, OutPoint, PackedLockTime, PublicKey, Script, Sequence,
    Transaction, TxIn, TxOut, Witness,
};
use coin_bitcoin::btcapi::PsbtInput;
use ikc_device::device_binding::KEY_MANAGER;
use secp256k1::{Message, Secp256k1, SecretKey};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

static TEST_LOCK: Mutex<()> = Mutex::new(());

const DEST: &str = "bc1q9x6q5phzggl976srhuvnkjzwdtfu27tqld9tdw4hpvcgguw5g7xqp88l3g";
const ACCOUNT: &str = "m/84'/0'/0'";

fn extract_signed_body(apdu: &[u8]) -> &[u8] {
    let data = &apdu[5..5 + apdu[4] as usize];
    assert_eq!(data[0], 0);
    let offset = 2 + data[1] as usize;
    assert_eq!(data[offset], 1);
    assert_eq!(data[offset + 1] as usize, data.len() - offset - 2);
    &data[offset + 2..]
}

fn funding_transaction(script_pubkey: Script, value: u64) -> Transaction {
    Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: vec![TxIn {
            witness: Witness::from_vec(vec![vec![1; 32]]),
            ..TxIn::default()
        }],
        output: vec![
            TxOut {
                value: 1_000,
                script_pubkey: script_pubkey.clone(),
            },
            TxOut {
                value: 2_000,
                script_pubkey: script_pubkey.clone(),
            },
            TxOut {
                value,
                script_pubkey,
            },
        ],
    }
}

fn checked_proof(trace: &[Vec<u8>], outpoint: OutPoint, sequence: Sequence) -> Transaction {
    let chunks: Vec<_> = trace.iter().filter(|apdu| apdu[1] == 0x53).collect();
    assert!(chunks.len() > 1);
    let mut body = Vec::new();
    for (index, apdu) in chunks.iter().enumerate() {
        let p1 = if index == 0 { 0 } else { 0x80 };
        let p2 = if index == chunks.len() - 1 { 0x80 } else { 0 };
        assert_eq!(apdu[..4], [0x80, 0x53, p1, p2]);
        let raw = extract_signed_body(apdu);
        assert_eq!(raw[..2], [p1, p2]);
        assert!(raw.len() <= 162);
        if index == 0 {
            assert!(raw.len() > 44);
        }
        assert_host_signature(apdu);
        body.extend_from_slice(&raw[2..]);
    }
    assert_eq!(body[..2], [1, 0]);
    assert_eq!(&body[2..38], &serialize(&outpoint));
    assert_eq!(&body[38..42], &serialize(&sequence));
    let previous_tx: Transaction = deserialize(&body[42..]).unwrap();
    assert_eq!(previous_tx.txid(), outpoint.txid);
    assert!(previous_tx
        .input
        .iter()
        .all(|input| input.witness.is_empty()));
    previous_tx
}

fn assert_host_signature(apdu: &[u8]) {
    let secp = Secp256k1::new();
    let host_key = SecretKey::from_slice(&[2; 32]).unwrap();
    let host_pub = secp256k1::PublicKey::from_secret_key(&secp, &host_key);
    let signature_end = 7 + apdu[6] as usize;
    let signature = secp256k1::ecdsa::Signature::from_der(&apdu[7..signature_end]).unwrap();
    let digest = sha256d::Hash::hash(&apdu[signature_end..]);
    secp.verify_ecdsa(
        &Message::from_slice(&digest[..]).unwrap(),
        &signature,
        &host_pub,
    )
    .unwrap();
}

#[derive(Clone, Copy)]
enum ProofCase {
    Valid,
    Missing,
    WrongTxid,
    WrongVout,
    MismatchedOutput,
    OldAppletWithoutReceipt,
    InvalidReceipt,
    UnexpectedIntermediateData,
}

fn receipt_for(index: u8) -> [u8; 32] {
    [0x40 + index; 32]
}

fn proof_response(apdu: &[u8], proof_case: ProofCase, index: &mut u8) -> String {
    if apdu[2] == 0 {
        *index = extract_signed_body(apdu)[3];
    }
    if apdu[3] == 0 {
        return if matches!(proof_case, ProofCase::UnexpectedIntermediateData) {
            "009000".to_owned()
        } else {
            "9000".to_owned()
        };
    }

    match proof_case {
        ProofCase::OldAppletWithoutReceipt => "9000".to_owned(),
        ProofCase::InvalidReceipt => format!("{}9000", "zz".repeat(32)),
        _ => format!("{}9000", hex::encode(receipt_for(*index))),
    }
}

fn assert_sign_receipt(apdu: &[u8], index: u8, outpoint: OutPoint) {
    let body = &apdu[5..5 + apdu[4] as usize];
    assert_eq!(&body[1..37], serialize(&outpoint));
    let path_len_offset = 1 + body[0] as usize;
    let path_end = path_len_offset + 1 + body[path_len_offset] as usize;
    assert_eq!(
        &body[path_len_offset + 1..path_end],
        format!("{}/0/0", ACCOUNT).as_bytes()
    );
    assert_eq!(&body[path_end..], receipt_for(index));
}

fn run_case(
    version: &str,
    is_p2wsh: bool,
    extra_outputs: usize,
    legacy_input: bool,
    proof_case: ProofCase,
    multiple_inputs: bool,
) -> (
    anyhow::Result<coin_bitcoin::btcapi::PsbtOutput>,
    Vec<Vec<u8>>,
    Transaction,
    Script,
    PublicKey,
) {
    let secp = Secp256k1::new();
    let signing_key = SecretKey::from_slice(&[1; 32]).unwrap();
    let public = PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &signing_key));
    let input_address = if legacy_input {
        Address::p2pkh(&public, Network::Bitcoin)
    } else {
        Address::p2wpkh(&public, Network::Bitcoin).unwrap()
    };
    let input_script = input_address.script_pubkey();
    let recipient = if is_p2wsh {
        Address::from_str(DEST).unwrap().script_pubkey()
    } else {
        let other = SecretKey::from_slice(&[3; 32]).unwrap();
        let other_public = PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &other));
        Address::p2wpkh(&other_public, Network::Bitcoin)
            .unwrap()
            .script_pubkey()
    };
    let mut outputs = vec![TxOut {
        value: 5000,
        script_pubkey: recipient.clone(),
    }];
    for index in 0..extra_outputs {
        let script_pubkey = if index == 0 {
            input_script.clone()
        } else {
            recipient.clone()
        };
        outputs.push(TxOut {
            value: 100 + index as u64,
            script_pubkey,
        });
    }
    let input_value = outputs.iter().map(|output| output.value).sum::<u64>() + 1000;
    let funding = funding_transaction(input_script.clone(), input_value);
    let mut previous_txs = vec![funding];
    if multiple_inputs {
        let nested = Address::p2shwpkh(&public, Network::Bitcoin).unwrap();
        previous_txs.push(funding_transaction(nested.script_pubkey(), 2_600));
    }
    let tx = Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: previous_txs
            .iter()
            .enumerate()
            .map(|(index, funding)| TxIn {
                previous_output: OutPoint {
                    txid: funding.txid(),
                    vout: 2,
                },
                sequence: Sequence(0xfffffffd - index as u32),
                ..TxIn::default()
            })
            .collect(),
        output: outputs,
    };
    let mut signatures = Vec::new();
    let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
    let script_code = Address::p2wpkh(&public, Network::Bitcoin)
        .unwrap()
        .script_pubkey()
        .p2wpkh_script_code()
        .unwrap();
    for (index, funding) in previous_txs.into_iter().enumerate() {
        let input_value = funding.output[2].value;
        let sighash = if legacy_input {
            SighashCache::new(&tx)
                .legacy_signature_hash(index, &input_script, EcdsaSighashType::All.to_u32())
                .unwrap()
        } else {
            SighashCache::new(&tx)
                .segwit_signature_hash(index, &script_code, input_value, EcdsaSighashType::All)
                .unwrap()
        };
        signatures.push(
            secp.sign_ecdsa(&Message::from_slice(&sighash[..]).unwrap(), &signing_key)
                .serialize_compact(),
        );
        psbt.inputs[index].witness_utxo = Some(funding.output[2].clone());
        psbt.inputs[index].non_witness_utxo = Some(funding);
    }
    match proof_case {
        ProofCase::Missing => psbt.inputs[0].non_witness_utxo = None,
        ProofCase::WrongTxid => psbt.inputs[0].non_witness_utxo.as_mut().unwrap().version = 1,
        ProofCase::WrongVout => psbt.unsigned_tx.input[0].previous_output.vout = 4,
        ProofCase::MismatchedOutput => psbt.inputs[0].witness_utxo.as_mut().unwrap().value += 1,
        _ => {}
    }
    KEY_MANAGER.lock().pri_key = vec![2; 32];
    let records = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let capture = Arc::clone(&records);
    let version = version.to_owned();
    let uncompressed = public.inner.serialize_uncompressed();
    let mut proof_index = 0;
    let mut signature_index = 0;
    ikc_transport::p2wsh_test_mock::install(Box::new(move |apdu, timeout| {
        let bytes = hex::decode(apdu)?;
        capture.lock().unwrap().push(bytes.clone());
        let response = if bytes[0..2] == [0, 0xa4] {
            if bytes.len() > 5 && bytes[5..] == [0x69, 0x5f, 0x62, 0x74, 0x63, 0] {
                if version == "read failed" {
                    return Err(anyhow::anyhow!("read failed"));
                }
                format!("{}9000", hex::encode(version.as_bytes()))
            } else {
                "9000".to_string()
            }
        } else {
            match bytes[1] {
                0x43 => format!("{}{}9000", hex::encode(uncompressed), "00".repeat(32)),
                0x53 => proof_response(&bytes, proof_case, &mut proof_index),
                0x50 => "9000".to_string(),
                0x52 => {
                    let expected_timeout = if bytes[3] == 0x80 { 120 } else { 20 };
                    assert_eq!(timeout, expected_timeout);
                    "9000".to_string()
                }
                0x32 | 0x45 => {
                    let signature = signatures[signature_index];
                    signature_index += 1;
                    format!("00{}009000", hex::encode(signature))
                }
                other => return Err(anyhow::anyhow!("unexpected mock APDU INS {:02x}", other)),
            }
        };
        Ok(response)
    }));
    let result = coin_bitcoin::psbt::sign_psbt(
        ACCOUNT,
        PsbtInput {
            psbt: hex::encode(serialize(&psbt)),
            auto_finalize: true,
        },
        Network::Bitcoin,
    );
    ikc_transport::p2wsh_test_mock::clear();
    KEY_MANAGER.lock().pri_key.clear();
    let transcript = records.lock().unwrap().clone();
    (result, transcript, tx, input_script, public)
}

#[test]
fn psbt_propagates_version_read_failure_for_all_outputs() {
    let _guard = TEST_LOCK.lock().unwrap();
    for is_p2wsh in [true, false] {
        let (result, trace, _, _, _) =
            run_case("read failed", is_p2wsh, 0, false, ProofCase::Valid, false);
        assert_eq!(result.err().unwrap().to_string(), "read failed");
        assert!(!trace.iter().any(|a| (0x52..=0x56).contains(&a[1])));
    }
}

#[test]
fn psbt_version_check_precedes_hashing_and_rejects_legacy_applets() {
    let _guard = TEST_LOCK.lock().unwrap();
    for is_p2wsh in [true, false] {
        let (result, trace, _, _, _) =
            run_case("1.6.12", is_p2wsh, 0, false, ProofCase::Valid, false);
        assert_eq!(result.err().unwrap().to_string(), "upgrade_applet");
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x4b, 0x4c, 0x52, 0x53, 0x32].contains(&apdu[1])));
    }
}

#[test]
fn psbt_sends_all_outputs_in_order_and_signs_only_after_confirmation() {
    let _guard = TEST_LOCK.lock().unwrap();
    for (is_p2wsh, extra_outputs) in [(false, 0), (true, 1), (true, 5)] {
        let (result, trace, unsigned, input_script, public) = run_case(
            "1.6.13",
            is_p2wsh,
            extra_outputs,
            false,
            ProofCase::Valid,
            false,
        );
        let signed: Psbt = deserialize(&hex::decode(result.unwrap().psbt).unwrap()).unwrap();
        let tx = signed.extract_tx();
        assert_eq!(tx.output, unsigned.output);
        if extra_outputs > 0 {
            assert_eq!(tx.output[1].script_pubkey, input_script);
        }
        let input_value = tx.output.iter().map(|output| output.value).sum::<u64>() + 1000;
        let witness = tx.input[0].witness.to_vec();
        let sig =
            secp256k1::ecdsa::Signature::from_der(&witness[0][..witness[0].len() - 1]).unwrap();
        let hash = SighashCache::new(&tx)
            .segwit_signature_hash(
                0,
                &input_script.p2wpkh_script_code().unwrap(),
                input_value,
                EcdsaSighashType::All,
            )
            .unwrap();
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_slice(&hash[..]).unwrap(),
                &sig,
                &public.inner,
            )
            .unwrap();

        let id = trace
            .iter()
            .rposition(|apdu| apdu[0..2] == [0, 0xa4])
            .unwrap();
        let proof = trace.iter().position(|apdu| apdu[1] == 0x53).unwrap();
        let preview = trace.iter().position(|apdu| apdu[1] == 0x52).unwrap();
        let sign = trace.iter().position(|apdu| apdu[1] == 0x32).unwrap();
        assert!(id < proof && proof < preview && preview < sign);
        assert_sign_receipt(&trace[sign], 0, unsigned.input[0].previous_output);
        let previous = checked_proof(
            &trace,
            unsigned.input[0].previous_output,
            unsigned.input[0].sequence,
        );
        assert_eq!(previous.output[2].value, input_value);
        assert_eq!(previous.output[2].script_pubkey, input_script);
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x4b, 0x4c].contains(&apdu[1])));

        let mut body = Vec::new();
        for (index, apdu) in trace[preview..sign].iter().enumerate() {
            let phase = if preview + index == sign - 1 { 0x80 } else { 0 };
            assert_eq!(apdu[..4], [0x80, 0x52, index as u8, phase]);
            let raw = extract_signed_body(apdu);
            assert_eq!(raw[..2], [index as u8, phase]);
            assert!(raw.len() <= 162);
            if phase == 0 {
                assert_eq!(raw.len(), 162);
            }
            assert_host_signature(apdu);
            body.extend_from_slice(&raw[2..]);
        }
        assert_eq!(body[0], 0);
        assert_eq!(&body[1..5], &unsigned.version.to_le_bytes());
        assert_eq!(body[5], 1);
        assert_eq!(&body[6..10], &serialize(&unsigned.lock_time));
        assert_eq!(&body[10..], &serialize(&unsigned.output));
        assert_eq!(sign - preview, (body.len() + 159) / 160);
    }
}

#[test]
fn psbt_oversize_preview_returns_error_without_a_signing_command() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (result, trace, _, _, _) = run_case("1.6.13", true, 14, false, ProofCase::Valid, false);
    assert!(result
        .err()
        .unwrap()
        .to_string()
        .contains("psbt_preview_exceeds_output_data_limit"));
    assert!(!trace.iter().any(|apdu| [0x52, 0x32].contains(&apdu[1])));
}

#[test]
fn legacy_psbt_hash_commands_send_only_inputs_after_output_confirmation() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (result, trace, unsigned, input_script, _) =
        run_case("1.6.13", true, 1, true, ProofCase::Valid, false);
    assert!(result.is_ok());
    let preview = trace.iter().rposition(|apdu| apdu[1] == 0x52).unwrap();
    let hash = trace.iter().position(|apdu| apdu[1] == 0x50).unwrap();
    let sign = trace.iter().position(|apdu| apdu[1] == 0x45).unwrap();
    assert!(preview < hash && hash < sign);
    let sign_apdu = &trace[sign];
    assert_eq!(
        &sign_apdu[5..5 + sign_apdu[4] as usize],
        format!("{}/0/0", ACCOUNT).as_bytes()
    );
    let mut expected_input = unsigned.input[0].clone();
    expected_input.script_sig = input_script;
    let apdu = &trace[hash];
    assert_eq!(&apdu[5..5 + apdu[4] as usize], &serialize(&expected_input));
}

#[test]
fn psbt_rejects_missing_or_inconsistent_previous_transactions_before_proving_inputs() {
    let _guard = TEST_LOCK.lock().unwrap();
    for (fixture, expected) in [
        (ProofCase::Missing, "btc_missing_previous_transaction"),
        (
            ProofCase::WrongTxid,
            "btc_previous_transaction_txid_mismatch",
        ),
        (
            ProofCase::WrongVout,
            "btc_previous_transaction_vout_not_found",
        ),
        (
            ProofCase::MismatchedOutput,
            "btc_previous_transaction_output_mismatch",
        ),
    ] {
        let (result, trace, _, _, _) = run_case("1.6.13", false, 0, false, fixture, false);
        assert!(result.err().unwrap().to_string().contains(expected));
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x53, 0x52, 0x32].contains(&apdu[1])));
    }
}

fn run_ordinary(
    version: &str,
    is_p2wsh: bool,
    proof_case: ProofCase,
    multiple_inputs: bool,
) -> (
    anyhow::Result<coin_bitcoin::common::TxSignResult>,
    Vec<Vec<u8>>,
    Script,
) {
    use coin_bitcoin::transaction::{BtcTransaction, Utxo};
    let secp = Secp256k1::new();
    let signing_key = SecretKey::from_slice(&[1; 32]).unwrap();
    let public = PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &signing_key));
    let input = Address::p2wpkh(&public, Network::Bitcoin).unwrap();
    let dest = if is_p2wsh {
        Address::from_str(DEST).unwrap()
    } else {
        let other = SecretKey::from_slice(&[3; 32]).unwrap();
        Address::p2wpkh(
            &PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &other)),
            Network::Bitcoin,
        )
        .unwrap()
    };
    let mut previous_txs = vec![funding_transaction(input.script_pubkey(), 6000)];
    let mut sources = vec![input.clone()];
    if multiple_inputs {
        let nested = Address::p2shwpkh(&public, Network::Bitcoin).unwrap();
        previous_txs.push(funding_transaction(nested.script_pubkey(), 2_600));
        sources.push(nested);
    }
    let mut outputs = vec![TxOut {
        value: 5000,
        script_pubkey: dest.script_pubkey(),
    }];
    if multiple_inputs {
        outputs.push(TxOut {
            value: 2600,
            script_pubkey: input.script_pubkey(),
        });
    }
    let tx = Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: previous_txs
            .iter()
            .map(|funding| TxIn {
                previous_output: OutPoint {
                    txid: funding.txid(),
                    vout: 2,
                },
                ..TxIn::default()
            })
            .collect(),
        output: outputs,
    };
    let mut signatures = Vec::new();
    let script_code = input.script_pubkey().p2wpkh_script_code().unwrap();
    for (index, previous_tx) in previous_txs.iter().enumerate() {
        let sighash = SighashCache::new(&tx)
            .segwit_signature_hash(
                index,
                &script_code,
                previous_tx.output[2].value,
                EcdsaSighashType::All,
            )
            .unwrap();
        signatures.push(
            secp.sign_ecdsa(&Message::from_slice(&sighash[..]).unwrap(), &signing_key)
                .serialize_compact(),
        );
    }
    KEY_MANAGER.lock().pri_key = vec![2; 32];
    let records = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let capture = Arc::clone(&records);
    let version = version.to_owned();
    let uncompressed = public.inner.serialize_uncompressed();
    let mut proof_index = 0;
    let mut signature_index = 0;
    ikc_transport::p2wsh_test_mock::install(Box::new(move |apdu, _| {
        let bytes = hex::decode(apdu)?;
        capture.lock().unwrap().push(bytes.clone());
        if bytes[0..2] == [0, 0xa4] {
            return Ok(if bytes.len() > 5 {
                format!("{}9000", hex::encode(version.as_bytes()))
            } else {
                "9000".to_owned()
            });
        }
        Ok(match bytes[1] {
            0x43 => format!("{}{}9000", hex::encode(uncompressed), "00".repeat(32)),
            0x53 => proof_response(&bytes, proof_case, &mut proof_index),
            0x41 => "9000".to_string(),
            0x32 => {
                let signature = signatures[signature_index];
                signature_index += 1;
                format!("00{}009000", hex::encode(signature))
            }
            other => {
                return Err(anyhow::anyhow!(
                    "unexpected ordinary APDU INS {:02x}",
                    other
                ))
            }
        })
    }));
    let transfer = BtcTransaction {
        to: dest.to_string(),
        amount: 5000,
        fee: 1000,
        chain_type: "BITCOIN".to_owned(),
        unspents: tx
            .input
            .iter()
            .zip(&previous_txs)
            .zip(&sources)
            .map(|((txin, previous_tx), source)| Utxo {
                txhash: txin.previous_output.txid.to_string(),
                vout: if matches!(proof_case, ProofCase::WrongVout) {
                    4
                } else {
                    2
                },
                amount: previous_tx.output[2].value
                    + u64::from(matches!(proof_case, ProofCase::MismatchedOutput)),
                address: source.to_string(),
                script_pubkey: hex::encode(source.script_pubkey().as_bytes()),
                derive_path: format!("{}/0/0", ACCOUNT),
                sequence: 0xffffffff,
            })
            .collect(),
    };
    if matches!(proof_case, ProofCase::WrongTxid) {
        previous_txs[0].version = 1;
    }
    let previous_transactions = if matches!(proof_case, ProofCase::Missing) {
        vec![]
    } else {
        previous_txs.iter().map(serialize).collect()
    };
    let result = transfer.sign_transaction_with_previous_transactions(
        "MAINNET",
        ACCOUNT,
        None,
        None,
        "VERSION_0",
        &previous_transactions,
    );
    ikc_transport::p2wsh_test_mock::clear();
    KEY_MANAGER.lock().pri_key.clear();
    let transcript = records.lock().unwrap().clone();
    (result, transcript, dest.script_pubkey())
}

#[test]
fn ordinary_gate_rejects_old_applet_for_any_output_type() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (old, old_trace, _) = run_ordinary("1.6.12", true, ProofCase::Valid, false);
    assert!(old.is_err());
    assert!(!old_trace
        .iter()
        .any(|a| [0x31, 0x53, 0x41, 0x32].contains(&a[1])));
    for version in ["1.6.13", "1.7.0", "1.10.0"] {
        let (result, trace, expected) = run_ordinary(version, true, ProofCase::Valid, false);
        let result = result.unwrap();
        let tx: Transaction = deserialize(&hex::decode(result.signature).unwrap()).unwrap();
        assert_eq!(tx.output[0].script_pubkey, expected);
        assert!(tx.output[0].script_pubkey.is_v0_p2wsh());
        let witness = tx.input[0].witness.to_vec();
        let public = PublicKey::from_slice(&witness[1]).unwrap();
        let input_script = Address::p2wpkh(&public, Network::Bitcoin)
            .unwrap()
            .script_pubkey();
        let hash = SighashCache::new(&tx)
            .segwit_signature_hash(
                0,
                &input_script.p2wpkh_script_code().unwrap(),
                6000,
                EcdsaSighashType::All,
            )
            .unwrap();
        let sig =
            secp256k1::ecdsa::Signature::from_der(&witness[0][..witness[0].len() - 1]).unwrap();
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_slice(&hash[..]).unwrap(),
                &sig,
                &public.inner,
            )
            .unwrap();
        assert!(!trace.iter().any(|a| a[1] == 0x31));
        let hash = trace.iter().position(|a| a[1] == 0x53).unwrap();
        let preview = trace.iter().position(|a| a[1] == 0x41).unwrap();
        let sign = trace.iter().position(|a| a[1] == 0x32).unwrap();
        assert!(hash < preview && preview < sign);
        assert_sign_receipt(&trace[sign], 0, tx.input[0].previous_output);
        let proved = checked_proof(&trace, tx.input[0].previous_output, tx.input[0].sequence);
        assert_eq!(proved.output[2].value, 6000);
        assert_eq!(proved.output[2].script_pubkey, input_script);
        let raw = extract_signed_body(&trace[preview]);
        assert_eq!(&raw[raw.len() - 9..raw.len() - 1], &[0; 8]);
        assert!(extract_signed_body(&trace[preview])
            .windows(expected.len())
            .any(|w| w == expected.as_bytes()));
    }
    let (old_other, trace, _) = run_ordinary("1.6.12", false, ProofCase::Valid, false);
    assert!(old_other.is_err());
    assert!(!trace
        .iter()
        .any(|a| [0x31, 0x53, 0x41, 0x32].contains(&a[1])));
}

#[test]
fn ordinary_btc_requires_matching_funding_data() {
    let _guard = TEST_LOCK.lock().unwrap();
    for (fixture, expected) in [
        (
            ProofCase::Missing,
            "btc_requires_one_previous_transaction_per_input",
        ),
        (
            ProofCase::WrongTxid,
            "btc_previous_transaction_txid_mismatch",
        ),
        (
            ProofCase::WrongVout,
            "btc_previous_transaction_vout_not_found",
        ),
        (
            ProofCase::MismatchedOutput,
            "btc_previous_transaction_output_mismatch",
        ),
    ] {
        let (result, trace, _) = run_ordinary("1.6.13", false, fixture, false);
        assert!(result.err().unwrap().to_string().contains(expected));
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x53, 0x41, 0x32].contains(&apdu[1])));
    }
}

#[test]
fn each_input_receipt_is_returned_on_native_and_nested_segwit_signatures() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (result, trace, unsigned, _, _) =
        run_case("1.6.13", false, 0, false, ProofCase::Valid, true);
    let signed: Psbt = deserialize(&hex::decode(result.unwrap().psbt).unwrap()).unwrap();
    let finalized = signed.extract_tx();
    assert!(finalized.input[0].script_sig.is_empty());
    assert!(!finalized.input[1].script_sig.is_empty());
    assert_matching_receipts(&trace, &unsigned);

    let (result, trace, _) = run_ordinary("1.6.13", false, ProofCase::Valid, true);
    let signed: Transaction =
        deserialize(&hex::decode(result.unwrap().signature).unwrap()).unwrap();
    assert!(signed.input[0].script_sig.is_empty());
    assert!(!signed.input[1].script_sig.is_empty());
    assert_matching_receipts(&trace, &signed);
}

fn assert_matching_receipts(trace: &[Vec<u8>], tx: &Transaction) {
    let first_proof_chunks: Vec<_> = trace
        .iter()
        .filter(|apdu| apdu[1] == 0x53 && apdu[2] == 0)
        .collect();
    let signatures: Vec<_> = trace.iter().filter(|apdu| apdu[1] == 0x32).collect();
    assert_eq!(first_proof_chunks.len(), 2);
    assert_eq!(signatures.len(), 2);
    for (index, input) in tx.input.iter().enumerate() {
        let proof = extract_signed_body(first_proof_chunks[index]);
        assert_eq!(&proof[2..4], &[2, index as u8]);
        assert_eq!(&proof[4..40], serialize(&input.previous_output));
        assert_sign_receipt(signatures[index], index as u8, input.previous_output);
    }
    assert_eq!(signatures[0][2], 0);
    assert_eq!(signatures[1][2], 0x80);
}

#[test]
fn receipt_protocol_errors_stop_ordinary_and_psbt_before_preview() {
    let _guard = TEST_LOCK.lock().unwrap();
    for (fixture, expected) in [
        (
            ProofCase::OldAppletWithoutReceipt,
            "btc_input_proof_receipt_missing",
        ),
        (ProofCase::InvalidReceipt, "btc_input_proof_invalid_receipt"),
        (
            ProofCase::UnexpectedIntermediateData,
            "btc_input_proof_unexpected_response_data",
        ),
    ] {
        let (ordinary, trace, _) = run_ordinary("1.6.13", false, fixture, false);
        assert!(ordinary.err().unwrap().to_string().contains(expected));
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x41, 0x32].contains(&apdu[1])));

        let (psbt, trace, _, _, _) = run_case("1.6.13", false, 0, false, fixture, false);
        assert!(psbt.err().unwrap().to_string().contains(expected));
        assert!(!trace
            .iter()
            .any(|apdu| [0x31, 0x52, 0x32].contains(&apdu[1])));
    }

    let (legacy, trace, _, _, _) = run_case(
        "1.6.13",
        false,
        0,
        true,
        ProofCase::OldAppletWithoutReceipt,
        false,
    );
    assert!(legacy
        .err()
        .unwrap()
        .to_string()
        .contains("btc_input_proof_receipt_missing"));
    assert!(!trace
        .iter()
        .any(|apdu| [0x52, 0x50, 0x45].contains(&apdu[1])));
}

#[test]
fn mock_transport_without_handler_fails_closed() {
    let _guard = TEST_LOCK.lock().unwrap();
    ikc_transport::p2wsh_test_mock::clear();
    let err = ikc_transport::message::send_apdu("00".to_owned()).unwrap_err();
    assert_eq!(err.to_string(), "offline APDU mock is not installed");
    assert!(ikc_transport::hid_api::hid_connect("imKey Pro").is_err());
}
