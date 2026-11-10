//! Host-only APDU transcript tests for the two async BTC signing entry points.
use super::sign_psbt_async;
use crate::btcapi::PsbtInput;
use crate::transaction::{BtcTransaction, Utxo};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::SighashCache;
use bitcoin::{
    absolute, transaction, Address, Amount, CompressedPublicKey, EcdsaSighashType, Network,
    OutPoint, Transaction, TxIn, TxOut,
};
use futures_lite::future::block_on;
use ikc_device::async_device_manager::{AsyncApduTransport, BoxFutureResult, TransportProfile};
use ikc_device::device_binding::KEY_MANAGER;
use std::cell::RefCell;
use std::str::FromStr;
use std::sync::Mutex;

const ACCOUNT: &str = "m/84'/0'/0'";
const DEST: &str = "bc1q9x6q5phzggl976srhuvnkjzwdtfu27tqld9tdw4hpvcgguw5g7xqp88l3g";
const SELECT_ISD: &[u8] = &[0, 0xa4, 4, 0, 0];
const SELECT_BTC: &[u8] = &[0, 0xa4, 4, 0, 5, 0x69, 0x5f, 0x62, 0x74, 0x63, 0];

// Only serialize test fixtures. The signer needs to acquire KEY_MANAGER itself.
fn with_test_key<T>(run: impl FnOnce() -> T) -> T {
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    struct RestoreKey(Vec<u8>);
    impl Drop for RestoreKey {
        fn drop(&mut self) {
            KEY_MANAGER.lock().pri_key = std::mem::take(&mut self.0);
        }
    }
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = RestoreKey(std::mem::replace(
        &mut KEY_MANAGER.lock().pri_key,
        vec![2; 32],
    ));
    run()
}

fn public_key(byte: u8) -> CompressedPublicKey {
    let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
    CompressedPublicKey(PublicKey::from_secret_key(&Secp256k1::new(), &secret))
}

fn input_address() -> Address {
    Address::p2wpkh(&public_key(1), Network::Bitcoin)
}

fn unsigned_psbt() -> Psbt {
    let tx = Transaction {
        version: transaction::Version(2),
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                vout: 0,
                ..OutPoint::null()
            },
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(5000),
            script_pubkey: Address::from_str(DEST)
                .unwrap()
                .require_network(Network::Bitcoin)
                .unwrap()
                .script_pubkey(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(6000),
        script_pubkey: input_address().script_pubkey(),
    });
    psbt
}

fn signing_message(tx: &Transaction) -> Message {
    let hash = SighashCache::new(tx)
        .p2wpkh_signature_hash(
            0,
            &input_address().script_pubkey(),
            Amount::from_sat(6000),
            EcdsaSighashType::All,
        )
        .unwrap();
    Message::from_digest(hash.to_byte_array())
}

struct MockTransport {
    version: String,
    reject_preview: bool,
    trace: RefCell<Vec<Vec<u8>>>,
}

impl MockTransport {
    fn new(version: &str, reject_preview: bool) -> Self {
        Self {
            version: version.to_owned(),
            reject_preview,
            trace: RefCell::default(),
        }
    }
}

impl AsyncApduTransport for MockTransport {
    fn profile(&self) -> TransportProfile {
        TransportProfile::WebUsb
    }

    fn send_apdu<'a>(&'a self, apdu: &'a str, _timeout: i32) -> BoxFutureResult<'a, String> {
        Box::pin(async move {
            let bytes = hex::decode(apdu)?;
            self.trace.borrow_mut().push(bytes.clone());
            Ok(match bytes.as_slice() {
                SELECT_ISD => "9000".to_owned(),
                SELECT_BTC => format!("{}9000", hex::encode(&self.version)),
                [0x80, 0x43, ..] => format!(
                    "{}{}9000",
                    hex::encode(public_key(1).0.serialize_uncompressed()),
                    "00".repeat(32)
                ),
                [0x80, 0x41 | 0x4c, ..] if self.reject_preview => "6940".to_owned(),
                [0x80, 0x31 | 0x41 | 0x4b | 0x4c, ..] => "9000".to_owned(),
                [0x80, 0x32, ..] => {
                    let signature = Secp256k1::new().sign_ecdsa(
                        &signing_message(&unsigned_psbt().unsigned_tx),
                        &SecretKey::from_slice(&[1; 32]).unwrap(),
                    );
                    format!("00{}009000", hex::encode(signature.serialize_compact()))
                }
                _ => panic!("unexpected APDU: {}", apdu),
            })
        })
    }
}

fn signed_body(apdu: &[u8]) -> &[u8] {
    let data = &apdu[5..5 + usize::from(apdu[4])];
    assert_eq!(data[0], 0);
    let offset = 2 + usize::from(data[1]);
    assert_eq!(data[offset], 1);
    assert_eq!(usize::from(data[offset + 1]), data.len() - offset - 2);
    &data[offset + 2..]
}

fn assert_version_query(trace: &[Vec<u8>]) {
    let mut queries = trace
        .iter()
        .enumerate()
        .filter(|(_, cmd)| cmd.as_slice() == SELECT_ISD);
    let (index, _) = queries.next().expect("missing version query");
    assert_eq!(trace[index + 1], SELECT_BTC);
    assert!(queries.next().is_none());
}

fn check_signing_flow(
    sign: impl Fn(&MockTransport) -> anyhow::Result<Transaction>,
    preview_commands: &[u8],
    check_preview: impl Fn(&[Vec<u8>], &TxOut),
) {
    for version in ["1.6.11", "1.6.12-beta"] {
        let old = MockTransport::new(version, false);
        assert_eq!(sign(&old).unwrap_err().to_string(), "upgrade_applet");
        let trace = old.trace.into_inner();
        assert_version_query(&trace);
        assert!(trace.iter().all(|cmd| matches!(cmd[1], 0xa4 | 0x43)));
    }

    let rejected = MockTransport::new("1.6.12", true);
    assert_eq!(
        sign(&rejected).unwrap_err().to_string(),
        "imkey_user_not_confirmed"
    );
    let trace = rejected.trace.into_inner();
    assert_eq!(trace.last().unwrap()[1], *preview_commands.last().unwrap());
    assert!(!trace.iter().any(|cmd| cmd[1] == 0x32));

    for version in ["1.6.12", "1.10.0"] {
        let transport = MockTransport::new(version, false);
        let tx = sign(&transport).unwrap();
        assert_eq!(tx.output, unsigned_psbt().unsigned_tx.output);
        assert!(tx.output[0].script_pubkey.is_p2wsh());
        let witness = &tx.input[0].witness;
        let sig = bitcoin::ecdsa::Signature::from_slice(&witness[0]).unwrap();
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        assert_eq!(witness[1], public_key(1).0.serialize());
        Secp256k1::verification_only()
            .verify_ecdsa(&signing_message(&tx), &sig.signature, &public_key(1).0)
            .unwrap();

        let trace = transport.trace.into_inner();
        let first_hash = trace.iter().position(|cmd| cmd[1] == 0x31).unwrap();
        assert_version_query(&trace[..first_hash]);
        assert!(trace[..first_hash]
            .iter()
            .all(|cmd| matches!(cmd[1], 0xa4 | 0x43)));
        let commands = &trace[first_hash..];
        // Exact instruction order also forbids SELECT during hash preparation or preview.
        let expected = [&[0x31; 4][..], preview_commands, &[0x32]].concat();
        assert_eq!(
            commands.iter().map(|cmd| cmd[1]).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            commands[..4].iter().map(|cmd| cmd[2]).collect::<Vec<_>>(),
            [0x40, 0x80, 0x20, 0x21]
        );
        check_preview(&commands[4..commands.len() - 1], &tx.output[0]);
    }
}

fn sign_psbt(transport: &MockTransport, psbt: Psbt) -> anyhow::Result<Transaction> {
    let input = PsbtInput {
        psbt: hex::encode(psbt.serialize()),
        auto_finalize: true,
    };
    let output = block_on(sign_psbt_async(transport, ACCOUNT, input, Network::Bitcoin))?;
    Ok(Psbt::deserialize(&hex::decode(output.psbt)?)?.extract_tx()?)
}

#[test]
fn sign_psbt_async_checks_version_and_preview() {
    with_test_key(|| {
        check_signing_flow(
            |transport| sign_psbt(transport, unsigned_psbt()),
            &[0x4b, 0x4c],
            |commands, output| {
                let summary = signed_body(&commands[0]);
                assert_eq!(summary[13..21], 5000u64.to_be_bytes());
                assert_eq!(summary[21..29], 1000u64.to_be_bytes());
                assert_eq!(
                    summary[29..61],
                    sha256::Hash::hash(&serialize(output)).to_byte_array()
                );
                assert_eq!(summary[61..], [0, 1]);
                let page = signed_body(&commands[1]);
                assert_eq!(page[..6], [0; 6]);
                assert_eq!(page[6..14], 5000u64.to_le_bytes());
                assert_eq!(page[14..17], [36, b'b', 34]);
                assert_eq!(&page[17..], output.script_pubkey.as_bytes());
            },
        );

        // No P2WSH recipient: an old applet must still reach the confirmation page.
        let mut psbt = unsigned_psbt();
        psbt.unsigned_tx.output[0].script_pubkey =
            Address::p2wpkh(&public_key(3), Network::Bitcoin).script_pubkey();
        let transport = MockTransport::new("1.6.11", true);
        assert_eq!(
            sign_psbt(&transport, psbt).unwrap_err().to_string(),
            "imkey_user_not_confirmed"
        );
        assert!(!transport.trace.borrow().iter().any(|cmd| cmd == SELECT_ISD));
    });
}

#[test]
fn sign_transaction_async_checks_version_and_preview() {
    with_test_key(|| {
        let transfer = BtcTransaction {
            to: DEST.to_owned(),
            amount: 5000,
            fee: 1000,
            chain_type: "BITCOIN".to_owned(),
            unspents: vec![Utxo {
                txhash: "00".repeat(32),
                vout: 0,
                amount: 6000,
                address: input_address().to_string(),
                script_pubkey: hex::encode(input_address().script_pubkey().as_bytes()),
                derive_path: format!("{ACCOUNT}/0/0"),
                sequence: 0xffffffff,
            }],
        };
        check_signing_flow(
            |transport| {
                let signed = block_on(transfer.sign_transaction_async(
                    transport,
                    "MAINNET",
                    ACCOUNT,
                    None,
                    None,
                    "VERSION_0",
                ))?;
                Ok(deserialize(&hex::decode(signed.signature)?)?)
            },
            &[0x41],
            |commands, output| {
                let body = signed_body(&commands[0]);
                assert_eq!(body[..6], [2, 0, 0, 0, 1, 1]);
                assert_eq!(body[6..body.len() - 17], serialize(output));
                assert_eq!(body[body.len() - 9..body.len() - 1], 1000u64.to_be_bytes());
                assert_eq!(body.last(), Some(&b'b'));
            },
        );
    });
}

#[test]
fn interrupted_p2wsh_steps_invalidate_confirmation() {
    use super::PsbtSigner;
    use futures_lite::future::poll_once;

    struct Interrupted(u8);
    impl AsyncApduTransport for Interrupted {
        fn profile(&self) -> TransportProfile {
            TransportProfile::WebUsb
        }

        fn send_apdu<'a>(&'a self, apdu: &'a str, _: i32) -> BoxFutureResult<'a, String> {
            Box::pin(async move {
                let cmd = hex::decode(apdu)?;
                if cmd[1] == self.0 {
                    return std::future::pending().await;
                }
                match cmd.as_slice() {
                    SELECT_BTC => Ok(format!("{}9000", hex::encode("1.6.12"))),
                    [0x80, 0x31, ..] => Err(anyhow::anyhow!("prepare failed")),
                    SELECT_ISD | [0x80, 0x4b, ..] => Ok("9000".to_owned()),
                    _ => panic!("unexpected APDU: {}", apdu),
                }
            })
        }
    }

    with_test_key(|| {
        block_on(async {
            let mut psbt = unsigned_psbt();
            let t = MockTransport::new("1.6.12", false);
            let net = Network::Bitcoin;
            let mut signer = PsbtSigner::new_async(&t, &mut psbt, ACCOUNT, false, net, false)
                .await
                .unwrap();
            signer.prevouts().unwrap();
            assert!(signer.tx_preview_async(&t, net).await.is_err());
            for fault in [0x00, 0x31, 0x4c, 0x32] {
                signer.calc_tx_hash_async(&t).await.unwrap();
                signer.tx_preview_async(&t, net).await.unwrap();
                let interrupted = Interrupted(fault);
                match fault {
                    0x00 => assert_eq!(
                        signer
                            .calc_tx_hash_async(&interrupted)
                            .await
                            .unwrap_err()
                            .to_string(),
                        "prepare failed"
                    ),
                    0x31 => {
                        let mut preparing = Box::pin(signer.calc_tx_hash_async(&interrupted));
                        assert!(poll_once(&mut preparing).await.is_none());
                        assert!(signer.p2wsh_preview_state.try_lock().is_ok());
                        assert!(signer.tx_preview_async(&t, net).await.is_err());
                        assert!(signer.calc_tx_hash_async(&t).await.is_err());
                    }
                    0x4c => {
                        signer.calc_tx_hash_async(&t).await.unwrap();
                        assert!(poll_once(signer.tx_preview_async(&interrupted, net))
                            .await
                            .is_none());
                    }
                    _ => {
                        let keys = [public_key(1).to_string()];
                        assert!(poll_once(signer.sign_async(&interrupted, &keys))
                            .await
                            .is_none());
                    }
                }
                assert_eq!(
                    signer.sign_async(&t, &[]).await.unwrap_err().to_string(),
                    "imkey_user_not_confirmed"
                );
                assert_eq!(
                    signer.sign(&[]).unwrap_err().to_string(),
                    "imkey_user_not_confirmed"
                );
                assert!(signer.tx_preview_async(&t, net).await.is_err());
            }
            signer.calc_tx_hash_async(&t).await.unwrap();
            let rejected = MockTransport::new("1.6.12", true);
            assert!(signer.tx_preview_async(&rejected, net).await.is_err());
            assert!(signer.tx_preview_async(&t, net).await.is_err());
            assert_eq!(
                signer.sign_async(&t, &[]).await.unwrap_err().to_string(),
                "imkey_user_not_confirmed"
            );
        });
    });
}
