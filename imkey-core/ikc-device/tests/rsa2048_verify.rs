//! External hardware verification suite for `RsaVerifyApplet` (imkey-applet Issue #31).
//!
//! Uses `ikc-transport`'s real USB-HID transport (`hid_connect` / `send_apdu_timeout`) to verify
//! all COS RSA-2048 & ECDSA P-256 requirements on a physical imKey Pro test device:
//!   - A1: RSA-2048 CRT private key support & RSA-4096 probing
//!   - A2: External RSA-2048 CRT private key import (`setP/setQ/setDP1/setDQ1/setPQ`)
//!   - A3: RSASSA-PKCS1-v1_5 + SHA-256 pre-computed hash signing via
//!         `Cipher.ALG_RSA_NOPAD` (MODE_ENCRYPT / MODE_DECRYPT),
//!         `Cipher.ALG_RSA_PKCS1` (MODE_ENCRYPT), and `Signature.signPreComputedHash`.
//!         `Signature.ALG_RSA_SHA_256_PKCS1` signs the original message as a baseline.
//!   - A4: On-chip `KeyPair(ALG_RSA_CRT, 2048).genKeyPair()` + timing + pubkey export + sign verify
//!   - A5: ECDSA P-256 (`secp256r1`) WebAuthn assertion verification (`authenticatorData || SHA-256(clientDataJSON)`)
//!   - A6: Per-operation latency measurements (ms)
//!   - Storage: EEPROM key persistence across power cycles + `CoinManager.PersonalizeData` capacity probe + monotonic counter
//!
//! RSA responses are read in 128-byte chunks for compatibility with the verification Applet.

use anyhow::{anyhow, bail, ensure, Context, Result};
use ikc_transport::hid_api::hid_connect;
use ikc_transport::message::send_apdu_timeout;
use num_bigint_dig::Sign;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::{BigUint, PaddingScheme, PublicKey, PublicKeyParts, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::convert::TryInto;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// -----------------------------------------------------------------------------
// Configurable test parameters (can also override via environment variables)
// -----------------------------------------------------------------------------

const DEFAULT_DEVICE_MODEL: &str = "imKey Pro";
/// Default Instance AID for RsaVerifyApplet: ASCII "i_rsa"
const DEFAULT_RSA_VERIFY_AID: &str = "695F727361";
const REQUIRED_APPLET_VERSION: &str = "1.1.00";
/// Default APDU timeout (seconds) for normal commands
const DEFAULT_TIMEOUT_SEC: i32 = 30;
/// Extended APDU timeout (seconds) for on-chip RSA-2048 keypair generation
const KEYGEN_TIMEOUT_SEC: i32 = 120;
const APDU_SELECT_ISD: &str = "00A4040000";
const APDU_COS_GET_AVAILABLE_MEMORY: &str = "80CB800005DFFF02814600";
const COS_AVAILABLE_MEMORY_BYTES: usize = 12;

// APDU constants matching ConstantsRsaVerify.java
const CLA: u8 = 0x80;
const INS_GET_INFO: u8 = 0x01;
const INS_PROBE_CAPS: u8 = 0x10;
const INS_RSA_IMPORT_CRT: u8 = 0x20;
const INS_RSA_SIGN: u8 = 0x22;
const INS_RSA_GEN_KEYPAIR: u8 = 0x23;
const INS_RSA_GET_PUBKEY: u8 = 0x24;
const INS_P256_SET_PUBKEY: u8 = 0x30;
const INS_P256_VERIFY: u8 = 0x31;
const INS_PROBE_SECURE_AREA: u8 = 0x40;
const INS_READ_BUFFER: u8 = 0x50;
const INS_COUNTER_INC: u8 = 0x51;

const P2_FLAG_BUFFERED: u8 = 0x80;
const KEY_SLOT_IMPORTED: u8 = 0x00;
const KEY_SLOT_GENERATED: u8 = 0x01;
const RSA2048_BYTES: usize = 256;
const RSA_SIGNATURE_CHUNK: u8 = 128;
const RSA_MODE_MESSAGE: u8 = 0x04;
const RSA_MODES: [(u8, &str); 5] = [
    (0x06, "Signature.signPreComputedHash"),
    (0x01, "Cipher.ALG_RSA_NOPAD + MODE_ENCRYPT"),
    (0x02, "Cipher.ALG_RSA_NOPAD + MODE_DECRYPT"),
    (0x03, "Cipher.ALG_RSA_PKCS1 + MODE_ENCRYPT"),
    (RSA_MODE_MESSAGE, "Signature.ALG_RSA_SHA_256_PKCS1"),
];

// Verified fallback NIST P-256 WebAuthn vector (used only if `openssl` CLI is unavailable)
const FALLBACK_P256_PUB_W_HEX: &str =
    "042ABF2E813B07405440BA17E50C6D7CBC7CE5CFA1B27A1AD16DAE32A3ACB58334776CA6191CFED5DF70C355D2E4D7DCF19429343A2508A5A21A664F1B068AE1B4";
const FALLBACK_AUTH_DATA_HEX: &str =
    "42424242424242424242424242424242424242424242424242424242424242420500000001";
const FALLBACK_CLIENT_DATA_JSON: &str = r#"{"type":"webauthn.get","challenge":"imkey-rsa2048-cos-verify","origin":"https://sign.imkey.im"}"#;
const FALLBACK_P256_DER_SIG_HEX: &str =
    "3044022100EC31373CD7B4CC020971E6CF74C782D07C3AC72F5BBE15ED52F24EA860F0A767021F2ED08AA0BC5A0583821C0D10A02ECBDFF330579829644DD3797967108A4C29";

static HID_INIT: OnceLock<Result<(), String>> = OnceLock::new();
static CARD_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_card_for_test() -> MutexGuard<'static, ()> {
    CARD_TEST_LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

// -----------------------------------------------------------------------------
// APDU transport & formatting helpers
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ApduResp {
    data: Vec<u8>,
    sw: u16,
    elapsed_ms: f64,
}

#[derive(Debug, PartialEq, Eq)]
struct CosRemainingSpace {
    ram_cod_bytes: u32,
    ram_cor_bytes: u32,
    rom_nvm_bytes: u32,
}

fn parse_cos_remaining_space(resp: &ApduResp) -> Result<CosRemainingSpace> {
    if resp.sw != 0x9000 || resp.data.len() != COS_AVAILABLE_MEMORY_BYTES {
        bail!(
            "GET AVAILABLE MEMORY: SW={:04X}, expected {} data bytes, got {}, data={}",
            resp.sw,
            COS_AVAILABLE_MEMORY_BYTES,
            resp.data.len(),
            hex::encode_upper(&resp.data)
        );
    }
    Ok(CosRemainingSpace {
        ram_cod_bytes: u32::from_be_bytes(resp.data[0..4].try_into().unwrap()),
        ram_cor_bytes: u32::from_be_bytes(resp.data[4..8].try_into().unwrap()),
        rom_nvm_bytes: u32::from_be_bytes(resp.data[8..12].try_into().unwrap()),
    })
}

fn target_aid() -> String {
    env::var("IMKEY_RSA_AID").unwrap_or_else(|_| DEFAULT_RSA_VERIFY_AID.to_string())
}

fn verbose_apdu() -> bool {
    env::var("IMKEY_VERBOSE_APDU")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn connect_hid_once() -> Result<()> {
    HID_INIT
        .get_or_init(|| hid_connect(DEFAULT_DEVICE_MODEL).map_err(|err| format!("{err:#}")))
        .as_ref()
        .map(|_| ())
        .map_err(|err| anyhow!("hid_connect({DEFAULT_DEVICE_MODEL}) failed: {err}"))
}

fn build_apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: u8) -> String {
    assert!(
        data.len() <= 255,
        "Short APDU Lc overflow: {} bytes",
        data.len()
    );
    let mut raw = Vec::with_capacity(6 + data.len());
    raw.push(cla);
    raw.push(ins);
    raw.push(p1);
    raw.push(p2);
    if !data.is_empty() {
        raw.push(data.len() as u8);
        raw.extend_from_slice(data);
    }
    raw.push(le);
    hex::encode_upper(raw)
}

fn transmit(apdu_hex: &str, timeout_sec: i32) -> Result<ApduResp> {
    if verbose_apdu() {
        println!("  >> APDU ({}B): {}", apdu_hex.len() / 2, apdu_hex);
    }
    let start = Instant::now();
    let resp_hex = send_apdu_timeout(apdu_hex.to_string(), timeout_sec)
        .map_err(|e| anyhow!("send_apdu_timeout failed: {:?}", e))?;
    let mut elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    if verbose_apdu() {
        println!("  << RESP ({:.1} ms): {}", elapsed_ms, resp_hex);
    }

    let mut raw =
        hex::decode(&resp_hex).with_context(|| format!("Invalid hex response: {}", resp_hex))?;
    if raw.len() < 2 {
        bail!("Response too short (<2 bytes): {}", resp_hex);
    }

    let mut sw = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]);
    let mut data = raw[..raw.len() - 2].to_vec();

    // Auto-handle T=0 GET RESPONSE (61xx) if returned by transport/COS
    for _ in 0..4 {
        if sw & 0xFF00 != 0x6100 {
            break;
        }
        let rem = (sw & 0x00FF) as u8;
        let get_resp = build_apdu(0x00, 0xC0, 0x00, 0x00, &[], rem);
        let t2 = Instant::now();
        let next_hex = send_apdu_timeout(get_resp, timeout_sec)
            .map_err(|e| anyhow!("GET RESPONSE failed: {:?}", e))?;
        elapsed_ms += t2.elapsed().as_secs_f64() * 1000.0;
        raw = hex::decode(&next_hex)?;
        if raw.len() < 2 {
            bail!("GET RESPONSE too short: {}", next_hex);
        }
        sw = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]);
        data.extend_from_slice(&raw[..raw.len() - 2]);
    }

    if sw & 0xFF00 == 0x6100 {
        bail!("Too many GET RESPONSE continuations");
    }

    Ok(ApduResp {
        data,
        sw,
        elapsed_ms,
    })
}

fn step_read_cos_remaining_space() -> Result<(CosRemainingSpace, Vec<u8>, f64)> {
    connect_hid_once()?;
    let select = transmit(APDU_SELECT_ISD, DEFAULT_TIMEOUT_SEC)?;
    if select.sw != 0x9000 {
        bail!(
            "SELECT ISD: SW={:04X}, data={}",
            select.sw,
            hex::encode_upper(&select.data)
        );
    }
    let resp = transmit(APDU_COS_GET_AVAILABLE_MEMORY, DEFAULT_TIMEOUT_SEC)?;
    let space = parse_cos_remaining_space(&resp)?;
    Ok((space, resp.data, resp.elapsed_ms))
}

fn select_verify_applet() -> Result<()> {
    connect_hid_once()?;
    let aid_bytes = hex::decode(target_aid()).context("Invalid IMKEY_RSA_AID hex")?;
    if !(5..=16).contains(&aid_bytes.len()) {
        bail!("IMKEY_RSA_AID must contain 5 to 16 bytes");
    }
    let apdu = build_apdu(
        0x00,
        0xA4,
        0x04,
        0x00,
        &aid_bytes,
        REQUIRED_APPLET_VERSION.len() as u8,
    );
    let resp = transmit(&apdu, DEFAULT_TIMEOUT_SEC)?;
    require_response(
        &resp,
        REQUIRED_APPLET_VERSION.len(),
        "SELECT RsaVerifyApplet",
    )?;
    if resp.data != REQUIRED_APPLET_VERSION.as_bytes() {
        bail!(
            "SELECT RsaVerifyApplet: expected version {REQUIRED_APPLET_VERSION}, got {}",
            String::from_utf8_lossy(&resp.data)
        );
    }
    println!(
        "[PASS] SELECT RsaVerifyApplet {} ({REQUIRED_APPLET_VERSION})",
        target_aid()
    );
    Ok(())
}

fn require_response(resp: &ApduResp, expected_len: usize, name: &str) -> Result<()> {
    if resp.sw != 0x9000 || resp.data.len() != expected_len {
        bail!(
            "{name}: SW={:04X}, expected {expected_len} data bytes, got {}",
            resp.sw,
            resp.data.len()
        );
    }
    Ok(())
}

fn apdu_tuple(data: &[u8]) -> (u8, u16) {
    (data[0], u16::from_be_bytes([data[1], data[2]]))
}

fn require_ok_tuple(data: &[u8], name: &str) -> Result<()> {
    let (err_type, reason) = apdu_tuple(data);
    if (err_type, reason) != (0, 0) {
        bail!("{name}: {}", fmt_err_tuple(err_type, reason));
    }
    Ok(())
}

fn read_buffered_sig() -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(RSA2048_BYTES);
    for off in [0, RSA_SIGNATURE_CHUNK] {
        let apdu = build_apdu(
            CLA,
            INS_READ_BUFFER,
            off,
            RSA_SIGNATURE_CHUNK,
            &[],
            RSA_SIGNATURE_CHUNK,
        );
        let resp = transmit(&apdu, DEFAULT_TIMEOUT_SEC)?;
        require_response(&resp, RSA_SIGNATURE_CHUNK as usize, "INS_READ_BUFFER")?;
        out.extend_from_slice(&resp.data);
    }
    Ok(out)
}

fn fmt_err_tuple(err_type: u8, reason: u16) -> String {
    match err_type {
        0x00 if reason == 0 => "OK".to_string(),
        0x01 => {
            let name = match reason {
                1 => "ILLEGAL_VALUE",
                2 => "UNINITIALIZED_KEY",
                3 => "NO_SUCH_ALGORITHM",
                4 => "INVALID_INIT",
                5 => "ILLEGAL_USE",
                _ => "UNKNOWN",
            };
            format!("CryptoException({}=0x{:04X})", name, reason)
        }
        0x02 => {
            let name = match reason {
                1 => "ILLEGAL_VALUE",
                2 => "NO_TRANSIENT_SPACE",
                3 => "ILLEGAL_TRANSIENT",
                4 => "ILLEGAL_AID",
                5 => "NO_RESOURCE",
                6 => "ILLEGAL_USE",
                _ => "UNKNOWN",
            };
            format!("SystemException({}=0x{:04X})", name, reason)
        }
        0x03 => format!("ISOException(SW=0x{:04X})", reason),
        0x04 => format!("CardRuntimeException(0x{:04X})", reason),
        _ => format!(
            "OtherException(type=0x{:02X}, reason=0x{:04X})",
            err_type, reason
        ),
    }
}

fn cap_name(cap_id: u8) -> &'static str {
    match cap_id {
        0x01 => "KeyBuilder.TYPE_RSA_CRT_PRIVATE (2048)",
        0x02 => "KeyBuilder.TYPE_RSA_PRIVATE (2048)",
        0x03 => "KeyBuilder.TYPE_RSA_PUBLIC (2048)",
        0x04 => "KeyBuilder.TYPE_RSA_CRT_PRIVATE (4096)",
        0x05 => "KeyBuilder.TYPE_RSA_PRIVATE (4096)",
        0x06 => "KeyBuilder.TYPE_RSA_PUBLIC (4096)",
        0x07 => "Cipher.ALG_RSA_NOPAD",
        0x08 => "Cipher.ALG_RSA_PKCS1",
        0x09 => "Signature.ALG_RSA_SHA_256_PKCS1",
        0x0A => "KeyPair(ALG_RSA_CRT, 2048)",
        0x0B => "KeyPair(ALG_RSA_CRT, 4096)",
        0x0C => "KeyBuilder.TYPE_EC_FP_PUBLIC (256) + P-256",
        0x0D => "Signature.ALG_ECDSA_SHA_256",
        0x0E => "MessageDigest.ALG_SHA_256",
        _ => "Unknown Capability",
    }
}

// -----------------------------------------------------------------------------
// Cryptographic test material helpers (RSA-2048 CRT + P-256 WebAuthn)
// -----------------------------------------------------------------------------

fn biguint_to_fixed_be(v: &BigUint, len: usize) -> Result<Vec<u8>> {
    let raw = v.to_bytes_be();
    if raw.len() > len {
        bail!("BigUint length {} exceeds target {} bytes", raw.len(), len);
    }
    let mut out = vec![0u8; len];
    out[len - raw.len()..].copy_from_slice(&raw);
    Ok(out)
}

#[derive(Debug, Clone)]
struct Rsa2048CrtMaterial {
    p: Vec<u8>,
    q: Vec<u8>,
    dp1: Vec<u8>,
    dq1: Vec<u8>,
    pq: Vec<u8>,
    n: Vec<u8>,
    e: Vec<u8>,
    priv_key: RsaPrivateKey,
}

fn generate_rsa2048_crt_material() -> Result<Rsa2048CrtMaterial> {
    let mut rng = OsRng;
    let mut priv_key = RsaPrivateKey::new(&mut rng, 2048).context("RSA-2048 keygen failed")?;
    priv_key.precompute().context("RSA CRT precompute failed")?;

    let primes = priv_key.primes();
    if primes.len() < 2 {
        bail!("Expected 2 RSA primes, got {}", primes.len());
    }
    let p_bn = &primes[0];
    let q_bn = &primes[1];
    let dp1_bn = priv_key.dp().ok_or_else(|| anyhow!("Missing CRT dp1"))?;
    let dq1_bn = priv_key.dq().ok_or_else(|| anyhow!("Missing CRT dq1"))?;
    let qinv_int = priv_key.qinv().ok_or_else(|| anyhow!("Missing CRT qinv"))?;
    let (sign, qinv_bytes) = qinv_int.to_bytes_be();
    if sign == Sign::Minus {
        bail!("Unexpected negative CRT qinv");
    }
    let pq_bn = BigUint::from_bytes_be(&qinv_bytes);

    let p = biguint_to_fixed_be(p_bn, 128)?;
    let q = biguint_to_fixed_be(q_bn, 128)?;
    let dp1 = biguint_to_fixed_be(dp1_bn, 128)?;
    let dq1 = biguint_to_fixed_be(dq1_bn, 128)?;
    let pq = biguint_to_fixed_be(&pq_bn, 128)?;
    let n = biguint_to_fixed_be(priv_key.n(), 256)?;
    let e = priv_key.e().to_bytes_be();

    Ok(Rsa2048CrtMaterial {
        p,
        q,
        dp1,
        dq1,
        pq,
        n,
        e,
        priv_key,
    })
}

fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(msg);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

#[derive(Debug, Clone)]
struct WebAuthnP256Vector {
    pub_w_65: Vec<u8>,
    auth_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signed_data: Vec<u8>,
    der_sig: Vec<u8>,
    source: &'static str,
}

fn generate_webauthn_p256_vector() -> Result<WebAuthnP256Vector> {
    // Prefer fresh ephemeral key/signature via `openssl` CLI when available
    if let Ok(vec) = generate_webauthn_p256_via_openssl() {
        return Ok(vec);
    }
    fixed_webauthn_p256_vector()
}

fn fixed_webauthn_p256_vector() -> Result<WebAuthnP256Vector> {
    let pub_w_65 = hex::decode(FALLBACK_P256_PUB_W_HEX)?;
    let auth_data = hex::decode(FALLBACK_AUTH_DATA_HEX)?;
    let client_data_json = FALLBACK_CLIENT_DATA_JSON.as_bytes().to_vec();
    let client_hash = sha256_bytes(&client_data_json);
    let mut signed_data = auth_data.clone();
    signed_data.extend_from_slice(&client_hash);
    let der_sig = hex::decode(FALLBACK_P256_DER_SIG_HEX)?;

    Ok(WebAuthnP256Vector {
        pub_w_65,
        auth_data,
        client_data_json,
        signed_data,
        der_sig,
        source: "built-in verified fallback",
    })
}

fn generate_webauthn_p256_via_openssl() -> Result<WebAuthnP256Vector> {
    let tmp_dir = env::temp_dir().join(format!(
        "imkey_p256_verify_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir(&tmp_dir)?;

    let res = (|| -> Result<WebAuthnP256Vector> {
        let kp_pem = tmp_dir.join("ec.pem");
        let pub_der = tmp_dir.join("pub.der");
        let msg_bin = tmp_dir.join("msg.bin");
        let sig_der = tmp_dir.join("sig.der");

        let mut auth_data = vec![0x42u8; 32];
        auth_data.extend_from_slice(&[0x05, 0x00, 0x00, 0x00, 0x01]);
        let client_data_json = FALLBACK_CLIENT_DATA_JSON.as_bytes().to_vec();
        let client_hash = sha256_bytes(&client_data_json);
        let mut signed_data = auth_data.clone();
        signed_data.extend_from_slice(&client_hash);

        let st1 = Command::new("openssl")
            .args([
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
            ])
            .arg(&kp_pem)
            .output()?;
        if !st1.status.success() {
            bail!("openssl ecparam failed");
        }
        let st2 = Command::new("openssl")
            .args(["ec", "-in"])
            .arg(&kp_pem)
            .args(["-pubout", "-outform", "DER", "-out"])
            .arg(&pub_der)
            .output()?;
        if !st2.status.success() {
            bail!("openssl ec -pubout failed");
        }
        fs::write(&msg_bin, &signed_data)?;
        let st3 = Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(&kp_pem)
            .args(["-out"])
            .arg(&sig_der)
            .arg(&msg_bin)
            .output()?;
        if !st3.status.success() {
            bail!("openssl dgst -sign failed");
        }

        let spki = fs::read(&pub_der)?;
        if spki.len() < 65 {
            bail!("Unexpected SPKI DER length: {}", spki.len());
        }
        let pub_w_65 = spki[spki.len() - 65..].to_vec();
        if pub_w_65[0] != 0x04 {
            bail!("Expected 0x04 uncompressed P-256 point");
        }
        let der_sig = fs::read(&sig_der)?;

        Ok(WebAuthnP256Vector {
            pub_w_65,
            auth_data,
            client_data_json,
            signed_data,
            der_sig,
            source: "fresh openssl prime256v1",
        })
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn build_msg_sig_payload(msg: &[u8], der_sig: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + msg.len() + 1 + der_sig.len());
    payload.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    payload.extend_from_slice(msg);
    payload.push(der_sig.len() as u8);
    payload.extend_from_slice(der_sig);
    payload
}

// -----------------------------------------------------------------------------
// Reusable verification step implementations
// -----------------------------------------------------------------------------

#[derive(Debug)]
struct InfoSnapshot {
    version: String,
    mem_persistent: u16,
    mem_reset: u16,
    mem_deselect: u16,
    flags: u8,
    counter: u32,
    last_out_len: u16,
}

fn step_get_info() -> Result<InfoSnapshot> {
    let resp = transmit(
        &build_apdu(CLA, INS_GET_INFO, 0x00, 0x00, &[], 19),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&resp, 19, "INS_GET_INFO")?;
    let d = &resp.data;
    Ok(InfoSnapshot {
        version: String::from_utf8_lossy(&d[0..6]).to_string(),
        mem_persistent: u16::from_be_bytes([d[6], d[7]]),
        mem_reset: u16::from_be_bytes([d[8], d[9]]),
        mem_deselect: u16::from_be_bytes([d[10], d[11]]),
        flags: d[12],
        counter: u32::from_be_bytes([d[13], d[14], d[15], d[16]]),
        last_out_len: u16::from_be_bytes([d[17], d[18]]),
    })
}

fn print_info(label: &str, info: &InfoSnapshot) {
    println!(
        "[INFO] {} -> ver={}, Persistent={}B (0x7FFF=32KB+), ResetRAM={}B, DeselectRAM={}B, flags=0x{:02X} (imported={}, generated={}, p256={}, objDel={}), counter={}, lastOutLen={}",
        label,
        info.version,
        info.mem_persistent,
        info.mem_reset,
        info.mem_deselect,
        info.flags,
        (info.flags & 0x01) != 0,
        (info.flags & 0x02) != 0,
        (info.flags & 0x04) != 0,
        (info.flags & 0x10) != 0,
        info.counter,
        info.last_out_len
    );
}

type Capability = (u8, u8, u16);

fn require_rsa2048_capability(caps: &[Capability]) -> Result<()> {
    match caps.iter().find(|(id, _, _)| *id == 0x01) {
        Some((_, 0, 0)) => Ok(()),
        Some((_, err_type, reason)) => bail!(
            "RSA-2048 CRT KeyBuilder: {}",
            fmt_err_tuple(*err_type, *reason)
        ),
        None => bail!("Missing RSA-2048 CRT capability"),
    }
}

fn step_probe_caps() -> Result<Vec<Capability>> {
    let resp = transmit(
        &build_apdu(CLA, INS_PROBE_CAPS, 0x00, 0x00, &[], 56),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&resp, 56, "INS_PROBE_CAPS")?;
    println!(
        "\n[A1/A3/A4/A5] Capability matrix ({:.1} ms RTT)",
        resp.elapsed_ms
    );
    let mut results = Vec::with_capacity(14);
    for (id, chunk) in (1..=14).zip(resp.data.chunks_exact(4)) {
        let cid = chunk[0];
        if cid != id {
            bail!("Capability matrix entry {id:02X} returned {cid:02X}");
        }
        let (err_type, reason) = apdu_tuple(&chunk[1..]);
        println!(
            "  0x{cid:02X} {:44} : {}",
            cap_name(cid),
            fmt_err_tuple(err_type, reason)
        );
        results.push((cid, err_type, reason));
    }
    Ok(results)
}

fn rsa_mode_payload<'a>(mode: u8, message: &'a [u8], digest: &'a [u8; 32]) -> &'a [u8] {
    if mode == RSA_MODE_MESSAGE {
        message
    } else {
        digest
    }
}

fn rsa_sign_on_card(mode: u8, key_slot: u8, payload: &[u8]) -> Result<Option<(Vec<u8>, f64)>> {
    let resp = transmit(
        &build_apdu(
            CLA,
            INS_RSA_SIGN,
            mode,
            key_slot | P2_FLAG_BUFFERED,
            payload,
            5,
        ),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&resp, 5, "INS_RSA_SIGN")?;
    let (err_type, reason) = apdu_tuple(&resp.data);
    if err_type == 1 && matches!(reason, 1 | 3 | 4 | 5) {
        println!(
            "  Mode 0x{mode:02X}: REJECTED ({})",
            fmt_err_tuple(err_type, reason)
        );
        return Ok(None);
    }
    require_ok_tuple(&resp.data, "INS_RSA_SIGN")?;
    let out_len = u16::from_be_bytes([resp.data[3], resp.data[4]]) as usize;
    if out_len != RSA2048_BYTES {
        bail!("INS_RSA_SIGN: expected {RSA2048_BYTES} signature bytes, got {out_len}");
    }
    let sig = read_buffered_sig()?;
    Ok(Some((sig, resp.elapsed_ms)))
}

fn step_android_import() -> Result<Rsa2048CrtMaterial> {
    println!("\n[A2] Android external RSA-2048 CRT import");
    let mat = generate_rsa2048_crt_material()?;
    let clr = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_CRT, 0x00, 0x00, &[], 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&clr, 4, "CRT clearKey")?;
    require_ok_tuple(&clr.data, "CRT clearKey")?;
    if clr.data[3] != 0 {
        bail!("CRT clearKey left the key initialized");
    }
    for (p1, name, bytes) in [
        (0x01, "P", &mat.p),
        (0x02, "Q", &mat.q),
        (0x03, "DP1", &mat.dp1),
        (0x04, "DQ1", &mat.dq1),
        (0x05, "PQ", &mat.pq),
    ] {
        let resp = transmit(
            &build_apdu(CLA, INS_RSA_IMPORT_CRT, p1, 0x00, bytes, 4),
            DEFAULT_TIMEOUT_SEC,
        )?;
        require_response(&resp, 4, name)?;
        require_ok_tuple(&resp.data, name)?;
        let initialized = u8::from(p1 == 0x05);
        if resp.data[3] != initialized {
            bail!(
                "Import CRT {name}: isInitialized={}, expected {initialized}",
                resp.data[3]
            );
        }
        println!(
            "  Import {name:3} (128B): initialized={initialized} ({:.1} ms RTT)",
            resp.elapsed_ms
        );
    }
    let status = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_CRT, 0x10, 0x00, &[], 6),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&status, 6, "CRT import status")?;
    require_ok_tuple(&status.data, "CRT import status")?;
    if status.data[3..] != [1, 0x08, 0x00] {
        bail!(
            "Expected initialized RSA-2048 key, got {}",
            hex::encode_upper(status.data)
        );
    }
    Ok(mat)
}

fn step_android_sign(mat: &Rsa2048CrtMaterial) -> Result<u8> {
    println!("\n[A3/A6] Android RSASSA-PKCS1-v1_5 SHA-256 signing");
    let message = b"imKey-Android-APK-v2-Signing-Payload-Test-2026";
    let digest = sha256_bytes(message);
    let expected = mat
        .priv_key
        .sign(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest)?;
    check_android_signatures(&expected, |mode| {
        let payload = rsa_mode_payload(mode, message, &digest);
        rsa_sign_on_card(mode, KEY_SLOT_IMPORTED, payload)
    })
}

fn check_android_signatures(
    expected: &[u8],
    mut sign: impl FnMut(u8) -> Result<Option<(Vec<u8>, f64)>>,
) -> Result<u8> {
    let mut prehash_mode = None;
    let mut failures = Vec::new();
    for (mode, label) in RSA_MODES {
        match sign(mode) {
            Ok(Some((sig, ms))) if sig == expected => {
                println!("  0x{mode:02X} {label}: PASS, exact match ({ms:.1} ms RTT)");
                if mode != RSA_MODE_MESSAGE {
                    prehash_mode.get_or_insert(mode);
                }
            }
            Ok(Some((_, ms))) => {
                println!("  0x{mode:02X} {label}: MISMATCH ({ms:.1} ms RTT)");
                failures.push(format!("{mode:02X}: signature mismatch"));
            }
            Ok(None) => {}
            Err(err) => failures.push(format!("{mode:02X}: {err:#}")),
        }
    }
    if !failures.is_empty() {
        bail!("RSA signing errors: {}", failures.join("; "));
    }
    prehash_mode.context("No precomputed hash mode matched the host RSA-2048 signature")
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PublicKeyEvidence {
    modulus_hex: String,
    exponent_hex: String,
}

impl PublicKeyEvidence {
    fn new(modulus: &[u8], exponent: &[u8]) -> Self {
        Self {
            modulus_hex: hex::encode_upper(modulus),
            exponent_hex: hex::encode_upper(exponent),
        }
    }

    fn verification_key(&self) -> Result<RsaPublicKey> {
        let modulus = BigUint::from_bytes_be(&hex::decode(&self.modulus_hex)?);
        let exponent = BigUint::from_bytes_be(&hex::decode(&self.exponent_hex)?);
        if modulus.bits() != 2048 {
            bail!(
                "Expected 2048-bit public modulus, got {} bits",
                modulus.bits()
            );
        }
        RsaPublicKey::new(modulus, exponent).context("Invalid RSA public key")
    }
}

fn read_generated_public_key(expected_exp_len: Option<usize>) -> Result<PublicKeyEvidence> {
    let mut modulus = Vec::with_capacity(RSA2048_BYTES);
    for part in [0x01, 0x02] {
        let resp = transmit(
            &build_apdu(
                CLA,
                INS_RSA_GET_PUBKEY,
                part,
                0x00,
                &[],
                RSA_SIGNATURE_CHUNK,
            ),
            DEFAULT_TIMEOUT_SEC,
        )?;
        ensure!(resp.sw != 0x6985, "The generated RSA key slot is empty");
        require_response(
            &resp,
            RSA_SIGNATURE_CHUNK as usize,
            "INS_RSA_GET_PUBKEY modulus",
        )?;
        modulus.extend_from_slice(&resp.data);
    }
    // A short APDU with Le=0x00 allows up to 256 response bytes.
    let exp_le = expected_exp_len.map_or(0x00, |len| len as u8);
    let exp = transmit(
        &build_apdu(CLA, INS_RSA_GET_PUBKEY, 0x03, 0x00, &[], exp_le),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if let Some(expected) = expected_exp_len {
        require_response(&exp, expected, "INS_RSA_GET_PUBKEY exponent")?;
    } else {
        ensure!(
            exp.sw == 0x9000 && (1..=RSA2048_BYTES).contains(&exp.data.len()),
            "INS_RSA_GET_PUBKEY exponent: SW={:04X}, got {} data bytes",
            exp.sw,
            exp.data.len()
        );
    }
    Ok(PublicKeyEvidence::new(&modulus, &exp.data))
}

fn step_rsa_keygen(p1: u8, expected_mod_len: u16) -> Result<Option<(f64, usize)>> {
    let gen = transmit(
        &build_apdu(CLA, INS_RSA_GEN_KEYPAIR, p1, 0x00, &[], 7),
        KEYGEN_TIMEOUT_SEC,
    )?;
    let Some(exp_len) = rsa_keygen_exponent_len(&gen, expected_mod_len)? else {
        return Ok(None);
    };
    println!(
        "  genKeyPair: N={expected_mod_len}B, E={exp_len}B, {:.1} ms RTT",
        gen.elapsed_ms
    );
    Ok(Some((gen.elapsed_ms, exp_len)))
}

fn rsa_keygen_exponent_len(gen: &ApduResp, expected_mod_len: u16) -> Result<Option<usize>> {
    require_response(gen, 7, "INS_RSA_GEN_KEYPAIR")?;
    if apdu_tuple(&gen.data) == (0x01, 0x0003) {
        return Ok(None);
    }
    require_ok_tuple(&gen.data, "genKeyPair")?;
    let mod_len = u16::from_be_bytes([gen.data[3], gen.data[4]]);
    let exp_len = u16::from_be_bytes([gen.data[5], gen.data[6]]);
    if mod_len != expected_mod_len || exp_len == 0 || exp_len > mod_len {
        bail!("Unexpected generated key lengths: N={mod_len}, E={exp_len}");
    }
    Ok(Some(exp_len as usize))
}

#[derive(Debug, Serialize, Deserialize)]
struct SlotEvidence {
    public: PublicKeyEvidence,
    mode: u8,
}

fn step_ios_onchip_keygen_and_sign(modes: &[u8]) -> Result<(SlotEvidence, f64, f64)> {
    println!("\n[A4/A6] iOS on-chip RSA-2048 CRT key generation and verification");
    let (keygen_ms, expected_exp_len) = step_rsa_keygen(0x00, RSA2048_BYTES as u16)?
        .context("RSA-2048 CRT genKeyPair: CryptoException(NO_SUCH_ALGORITHM=0x0003)")?;
    let public = read_generated_public_key(Some(expected_exp_len))?;
    let pub_key = public.verification_key()?;
    let message = b"imKey-iOS-Distribution-CSR-Test-Payload-2026";
    let digest = sha256_bytes(message);
    for &mode in modes {
        if let Some((sig, ms)) = rsa_sign_on_card(
            mode,
            KEY_SLOT_GENERATED,
            rsa_mode_payload(mode, message, &digest),
        )? {
            pub_key
                .verify(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest, &sig)
                .with_context(|| format!("Mode 0x{mode:02X}: host RSA verification failed"))?;
            println!("  Mode 0x{mode:02X}: verified with exported public key ({ms:.1} ms RTT)");
            return Ok((SlotEvidence { public, mode }, keygen_ms, ms));
        }
    }
    bail!("No signing mode verified with the generated public key")
}

fn ios_sign_modes(prehash_mode: Option<u8>) -> Result<Vec<u8>> {
    if let Ok(value) = env::var("IMKEY_RSA_SIGN_MODE") {
        let mode = u8::from_str_radix(&value, 16).context("Invalid IMKEY_RSA_SIGN_MODE")?;
        if !RSA_MODES.iter().any(|(supported, _)| *supported == mode) {
            bail!("Invalid IMKEY_RSA_SIGN_MODE: {value}");
        }
        return Ok(vec![mode]);
    }
    let mut modes = vec![RSA_MODE_MESSAGE];
    if let Some(mode) = prehash_mode {
        modes.push(mode);
    }
    for (mode, _) in RSA_MODES {
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    Ok(modes)
}

fn step_webauthn_p256_verify() -> Result<f64> {
    println!("\n=== [A5/A6] WebAuthn ECDSA P-256 (secp256r1) External Signature Verification ===");
    let vec = generate_webauthn_p256_vector()?;
    println!(
        "  Vector source: {} (W=65B, authData={}B, clientDataJSON={}B, derSig={}B)",
        vec.source,
        vec.auth_data.len(),
        vec.client_data_json.len(),
        vec.der_sig.len()
    );

    let set_r = transmit(
        &build_apdu(CLA, INS_P256_SET_PUBKEY, 0x00, 0x00, &vec.pub_w_65, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if set_r.sw != 0x9000
        || set_r.data.len() != 4
        || apdu_tuple(&set_r.data) != (0, 0)
        || set_r.data[3] != 1
    {
        bail!(
            "INS_P256_SET_PUBKEY failed: SW=0x{:04X}, data={}",
            set_r.sw,
            hex::encode_upper(&set_r.data)
        );
    }

    // 1. Single-shot: authenticatorData || SHA-256(clientDataJSON)
    let single_payload = build_msg_sig_payload(&vec.signed_data, &vec.der_sig);
    let v_ok = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &single_payload, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_ok.sw != 0x9000
        || v_ok.data.len() != 4
        || apdu_tuple(&v_ok.data) != (0, 0)
        || v_ok.data[3] != 1
    {
        bail!(
            "P-256 single-shot valid verify FAILED: SW=0x{:04X}, data={}",
            v_ok.sw,
            hex::encode_upper(&v_ok.data)
        );
    }
    println!(
        "  [PASS] Single-shot WebAuthn verify (valid): ok=1 ({:.1} ms)",
        v_ok.elapsed_ms
    );

    // 2. Streaming: authData -> SHA-256(clientDataJSON) + derSig
    let s1 = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x01, 0x00, &vec.auth_data[..32], 3),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&s1, 3, "P-256 stream init")?;
    require_ok_tuple(&s1.data, "P-256 stream init")?;
    let update = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x02, 0x00, &vec.auth_data[32..], 3),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&update, 3, "P-256 stream update")?;
    require_ok_tuple(&update.data, "P-256 stream update")?;
    let client_hash = sha256_bytes(&vec.client_data_json);
    let tail_payload = build_msg_sig_payload(&client_hash, &vec.der_sig);
    let s2 = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x03, 0x00, &tail_payload, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if s2.sw != 0x9000 || s2.data.len() != 4 || apdu_tuple(&s2.data) != (0, 0) || s2.data[3] != 1 {
        bail!("P-256 streaming valid verify FAILED");
    }
    println!(
        "  [PASS] Streaming WebAuthn verify (valid): ok=1 ({:.1} ms)",
        s1.elapsed_ms + update.elapsed_ms + s2.elapsed_ms
    );

    // 3. On-card SHA-256(clientDataJSON) WebAuthn raw mode
    let mut raw_wa = Vec::new();
    raw_wa.push(vec.auth_data.len() as u8);
    raw_wa.extend_from_slice(&vec.auth_data);
    raw_wa.push(vec.client_data_json.len() as u8);
    raw_wa.extend_from_slice(&vec.client_data_json);
    raw_wa.push(vec.der_sig.len() as u8);
    raw_wa.extend_from_slice(&vec.der_sig);
    let v_raw = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x10, 0x00, &raw_wa, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_raw.sw != 0x9000
        || v_raw.data.len() != 4
        || apdu_tuple(&v_raw.data) != (0, 0)
        || v_raw.data[3] != 1
    {
        bail!(
            "P-256 on-card SHA-256(clientDataJSON) verify FAILED: SW=0x{:04X}, data={}",
            v_raw.sw,
            hex::encode_upper(&v_raw.data)
        );
    }
    println!(
        "  [PASS] On-card SHA-256(clientDataJSON) verify (valid): ok=1 ({:.1} ms)",
        v_raw.elapsed_ms
    );

    // 4. Negative check: tampered message
    let mut bad_msg = vec.signed_data.clone();
    bad_msg[0] ^= 0x01;
    let bad_payload = build_msg_sig_payload(&bad_msg, &vec.der_sig);
    let v_bad = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &bad_payload, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_bad.sw != 0x9000
        || v_bad.data.len() != 4
        || apdu_tuple(&v_bad.data) != (0, 0)
        || v_bad.data[3] != 0
    {
        bail!(
            "P-256 negative test (tampered msg) FAILED: expected ok=0, got {}",
            hex::encode_upper(&v_bad.data)
        );
    }
    println!("  [PASS] Negative check (tampered message): ok=0");

    // 5. Negative check: tampered signature
    let mut bad_sig = vec.der_sig.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    let bad_sig_payload = build_msg_sig_payload(&vec.signed_data, &bad_sig);
    let v_bad2 = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &bad_sig_payload, 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_bad2.sw != 0x9000
        || v_bad2.data.len() != 4
        || apdu_tuple(&v_bad2.data) != (0, 0)
        || v_bad2.data[3] != 0
    {
        bail!(
            "P-256 negative test (tampered sig) FAILED: expected ok=0, got {}",
            hex::encode_upper(&v_bad2.data)
        );
    }
    println!("  [PASS] Negative check (tampered signature): ok=0");

    Ok(v_ok.elapsed_ms)
}

const PERSONALIZE_PROBE_OFFSETS: [u16; 16] = [
    0, 64, 74, 127, 128, 255, 256, 383, 511, 512, 639, 640, 767, 768, 1023, 1024,
];
const PERSONALIZE_RSA_RANGES: [(u16, u16); 3] = [(75, 256), (331, 256), (587, 128)];

fn step_probe_personalize_readonly() -> Result<bool> {
    println!("\n[Storage] CoinManager.PersonalizeData read-only probe");
    let resp = transmit(
        &build_apdu(CLA, INS_PROBE_SECURE_AREA, 0x00, 0x00, &[], 80),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&resp, 80, "INS_PROBE_SECURE_AREA offsets")?;
    for (expected, chunk) in PERSONALIZE_PROBE_OFFSETS
        .iter()
        .copied()
        .zip(resp.data.chunks_exact(5))
    {
        let off = u16::from_be_bytes([chunk[0], chunk[1]]);
        if off != expected {
            bail!("PersonalizeData probe: expected offset {expected}, got {off}");
        }
        let (err_type, reason) = apdu_tuple(&chunk[2..]);
        println!("  offset={off:4}: {}", fmt_err_tuple(err_type, reason));
    }
    let mut all_readable = true;
    for (offset, len) in PERSONALIZE_RSA_RANGES {
        let [off_hi, off_lo] = offset.to_be_bytes();
        let [len_hi, len_lo] = len.to_be_bytes();
        let range = transmit(
            &build_apdu(
                CLA,
                INS_PROBE_SECURE_AREA,
                0x01,
                0x00,
                &[off_hi, off_lo, len_hi, len_lo],
                3,
            ),
            DEFAULT_TIMEOUT_SEC,
        )?;
        require_response(&range, 3, "INS_PROBE_SECURE_AREA range")?;
        let (err_type, reason) = apdu_tuple(&range.data);
        all_readable &= (err_type, reason) == (0, 0);
        println!(
            "  range={offset}..={}: {}",
            offset + len - 1,
            fmt_err_tuple(err_type, reason)
        );
    }
    Ok(all_readable)
}

fn increment_counter(previous: u32) -> Result<u32> {
    let expected = previous
        .checked_add(1)
        .context("Counter already at u32::MAX")?;
    let resp = transmit(
        &build_apdu(CLA, INS_COUNTER_INC, 0x00, 0x00, &[], 4),
        DEFAULT_TIMEOUT_SEC,
    )?;
    require_response(&resp, 4, "INS_COUNTER_INC")?;
    let actual = u32::from_be_bytes(resp.data.as_slice().try_into()?);
    if actual != expected {
        bail!("Counter: expected {expected} after {previous}, got {actual}");
    }
    let readback = step_get_info()?.counter;
    if readback != actual {
        bail!("Counter readback: expected {actual}, got {readback}");
    }
    Ok(actual)
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistenceSnapshot {
    aid: String,
    version: String,
    imported: SlotEvidence,
    generated: SlotEvidence,
    counter: u32,
}

fn snapshot_path() -> PathBuf {
    env::var_os("IMKEY_RSA_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("rsa2048-persistence.json"))
}

fn read_snapshot() -> Result<PersistenceSnapshot> {
    let path = snapshot_path();
    let data = fs::read(&path).with_context(|| format!("Cannot read {}", path.display()))?;
    let snapshot: PersistenceSnapshot =
        serde_json::from_slice(&data).with_context(|| format!("Invalid {}", path.display()))?;
    ensure!(
        snapshot.aid.eq_ignore_ascii_case(&target_aid()),
        "Snapshot AID mismatch"
    );
    ensure!(
        snapshot.version == REQUIRED_APPLET_VERSION,
        "Snapshot applet version mismatch"
    );
    Ok(snapshot)
}

fn write_snapshot(path: &Path, snapshot: &PersistenceSnapshot) -> Result<()> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let mut name = path
        .file_name()
        .context("Snapshot path has no file name")?
        .to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), stamp));
    let temp = path.with_file_name(name);
    let raw = serde_json::to_vec_pretty(snapshot)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let result = file.write_all(&raw).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.with_context(|| format!("Cannot publish snapshot {}", path.display()))
}

fn verify_persistence_signature(slot: u8, evidence: &SlotEvidence) -> Result<()> {
    if !RSA_MODES.iter().any(|(mode, _)| *mode == evidence.mode)
        || (slot == KEY_SLOT_IMPORTED && evidence.mode == RSA_MODE_MESSAGE)
    {
        bail!(
            "Snapshot contains invalid signing mode 0x{:02X}",
            evidence.mode
        );
    }
    let mut challenge = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut challenge)
        .context("Cannot generate post-reset challenge")?;
    let digest = sha256_bytes(&challenge);
    let payload = rsa_mode_payload(evidence.mode, &challenge, &digest);
    let (sig, ms) = rsa_sign_on_card(evidence.mode, slot, payload)?
        .context("Mode saved in the snapshot was rejected after reset")?;
    evidence
        .public
        .verification_key()?
        .verify(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest, &sig)
        .context("Signature failed verification with the pre-power-cycle public key")?;
    println!("  Slot {slot}: verified with pre-power-cycle public key ({ms:.1} ms RTT)");
    Ok(())
}

// -----------------------------------------------------------------------------
// Offline self-test (no physical device required)
// -----------------------------------------------------------------------------

#[test]
fn test_offline_cos_remaining_space_parser() {
    assert_eq!(APDU_SELECT_ISD, "00A4040000");
    assert_eq!(APDU_COS_GET_AVAILABLE_MEMORY, "80CB800005DFFF02814600");

    let response = |sw, data: Vec<u8>| ApduResp {
        data,
        sw,
        elapsed_ms: 0.0,
    };
    for (data, expected) in [
        ("00000C8B00000C8B00005D84", (3211, 3211, 23940)),
        ("00001000000010000001E000", (4096, 4096, 122880)),
    ] {
        let space = parse_cos_remaining_space(&response(0x9000, hex::decode(data).unwrap()))
            .expect("valid COS memory response");
        assert_eq!(
            (
                space.ram_cod_bytes,
                space.ram_cor_bytes,
                space.rom_nvm_bytes
            ),
            expected
        );
    }

    for (sw, data) in [
        (0x6985, vec![0xAB; 12]),
        (0x6982, vec![0xAB; 12]),
        (0x9000, vec![0xAB; 6]),
        (0x9000, vec![0xAB; 11]),
        (0x9000, vec![0xAB; 13]),
    ] {
        let error = parse_cos_remaining_space(&response(sw, data.clone()))
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("SW={sw:04X}")), "{}", error);
        assert!(error.contains(&format!("got {}", data.len())), "{}", error);
        assert!(error.contains(&hex::encode_upper(data)), "{}", error);
    }
}

#[test]
fn test_offline_rsa2048_crt_and_apdu_codec() {
    let mat = generate_rsa2048_crt_material().expect("RSA-2048 CRT material generation failed");
    assert_eq!(mat.p.len(), 128);
    assert_eq!(mat.q.len(), 128);
    assert_eq!(mat.dp1.len(), 128);
    assert_eq!(mat.dq1.len(), 128);
    assert_eq!(mat.pq.len(), 128);
    assert_eq!(mat.n.len(), 256);

    // Verify CRT mathematical invariants: P*Q == N and (Q * PQ) mod P == 1
    let p = BigUint::from_bytes_be(&mat.p);
    let q = BigUint::from_bytes_be(&mat.q);
    let pq = BigUint::from_bytes_be(&mat.pq);
    let n = BigUint::from_bytes_be(&mat.n);
    assert_eq!(&p * &q, n, "P * Q must equal N");
    assert_eq!(
        (&q * &pq) % &p,
        BigUint::from(1u32),
        "(Q * PQ) mod P must equal 1"
    );

    // Verify PKCS#1 v1.5 + SHA-256 sign & verify round-trip
    let msg = b"imKey-offline-rsa2048-selftest";
    let digest = sha256_bytes(msg);
    let sig = mat
        .priv_key
        .sign(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest)
        .expect("Host RSA sign failed");
    assert_eq!(sig.len(), 256);
    let pub_key = RsaPublicKey::new(n, BigUint::from_bytes_be(&mat.e)).expect("Invalid pubkey");
    pub_key
        .verify(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest, &sig)
        .expect("Host RSA verify failed");

    // Verify P-256 WebAuthn vector structure
    let wa = generate_webauthn_p256_vector().expect("WebAuthn P-256 vector generation failed");
    assert_eq!(wa.pub_w_65.len(), 65);
    assert_eq!(wa.pub_w_65[0], 0x04);
    assert_eq!(wa.signed_data.len(), wa.auth_data.len() + 32);
    assert!(wa.der_sig.len() >= 68 && wa.der_sig[0] == 0x30);

    // Verify short APDU encoding
    let select_hex = build_apdu(
        0x00,
        0xA4,
        0x04,
        0x00,
        &hex::decode(DEFAULT_RSA_VERIFY_AID).unwrap(),
        6,
    );
    assert_eq!(select_hex, "00A4040005695F72736106");
    let import_p_hex = build_apdu(CLA, INS_RSA_IMPORT_CRT, 0x01, 0x00, &mat.p, 4);
    assert_eq!(import_p_hex.len(), (6 + 128) * 2);
}

#[test]
fn test_offline_android_acceptance_requires_prehash_and_rejects_wrong_signatures() {
    let expected = [1; RSA2048_BYTES];
    let pass = |mode| {
        Some((
            if mode == 2 {
                expected
            } else {
                [2; RSA2048_BYTES]
            }
            .to_vec(),
            1.0,
        ))
    };

    let working = check_android_signatures(&expected, |mode| {
        Ok(if mode == 2 { pass(mode) } else { None })
    });
    assert_eq!(working.unwrap(), 2);
    let baseline_only = check_android_signatures(&expected, |mode| {
        Ok((mode == RSA_MODE_MESSAGE).then(|| (expected.to_vec(), 1.0)))
    });
    assert!(baseline_only
        .unwrap_err()
        .to_string()
        .contains("No precomputed hash mode"));

    let wrong = check_android_signatures(&expected, |mode| {
        Ok(if mode == 2 || mode == 6 {
            pass(mode)
        } else {
            None
        })
    });
    assert!(wrong
        .unwrap_err()
        .to_string()
        .contains("06: signature mismatch"));
}

#[test]
fn test_offline_rsa_keygen_distinguishes_unsupported_from_errors() {
    let response = |sw, data: &[u8]| ApduResp {
        data: data.to_vec(),
        sw,
        elapsed_ms: 1.0,
    };
    let supported = [0, 0, 0, 2, 0, 0, 3];
    let unsupported = [1, 0, 3, 0, 0, 0, 0];
    let no_resource = [2, 0, 5, 0, 0, 0, 0];

    assert_eq!(
        rsa_keygen_exponent_len(&response(0x9000, &supported), 512).unwrap(),
        Some(3)
    );
    assert_eq!(
        rsa_keygen_exponent_len(&response(0x9000, &unsupported), 512).unwrap(),
        None
    );
    assert!(rsa_keygen_exponent_len(&response(0x9000, &no_resource), 512).is_err());
    assert!(rsa_keygen_exponent_len(&response(0x6A81, &unsupported), 512).is_err());
    assert!(rsa_keygen_exponent_len(&response(0x9000, &unsupported[..3]), 512).is_err());
    assert!(rsa_keygen_exponent_len(&response(0x9000, &supported), 256).is_err());
}

#[test]
fn test_offline_fixed_p256_signature_with_openssl_if_available() {
    match Command::new("openssl").arg("version").output() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("OpenSSL CLI unavailable; skipped independent P-256 verification");
            return;
        }
        result => assert!(result.expect("OpenSSL version failed").status.success()),
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("imkey-p256-vector-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let results = (|| -> Result<(bool, bool)> {
        let vector = fixed_webauthn_p256_vector()?;
        // DER SubjectPublicKeyInfo for id-ecPublicKey / prime256v1 and its uncompressed point.
        let mut spki = hex::decode("3059301306072A8648CE3D020106082A8648CE3D030107034200")?;
        spki.extend_from_slice(&vector.pub_w_65);
        let public_key = dir.join("public.der");
        let signature = dir.join("signature.der");
        let message = dir.join("message.bin");
        fs::write(&public_key, spki)?;
        fs::write(&signature, vector.der_sig)?;
        let verify = |data: &[u8]| -> Result<bool> {
            fs::write(&message, data)?;
            let result = Command::new("openssl")
                .args(["dgst", "-sha256", "-keyform", "DER", "-verify"])
                .arg(&public_key)
                .arg("-signature")
                .arg(&signature)
                .arg(&message)
                .output()?;
            Ok(result.status.success())
        };
        let mut altered = vector.signed_data.clone();
        altered[0] ^= 1;
        Ok((verify(&vector.signed_data)?, verify(&altered)?))
    })();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(results.unwrap(), (true, false));
}

#[test]
fn test_offline_persistence_snapshot_and_validation() {
    assert_eq!(
        rsa_mode_payload(RSA_MODE_MESSAGE, b"original", &[0xA5; 32]),
        b"original"
    );
    assert_eq!(
        rsa_mode_payload(0x06, b"original", &[0xA5; 32]),
        &[0xA5; 32]
    );
    assert!(require_rsa2048_capability(&[(1, 0, 0)]).is_ok());
    assert!(require_rsa2048_capability(&[(1, 1, 3)]).is_err());
    assert!(require_rsa2048_capability(&[(4, 0, 0)]).is_err());
    assert!(require_ok_tuple(&[0, 1, 0], "capability").is_err());
    assert!(require_response(
        &ApduResp {
            data: vec![],
            sw: 0x9000,
            elapsed_ms: 0.0
        },
        4,
        "short response"
    )
    .is_err());
    let evidence = || SlotEvidence {
        public: PublicKeyEvidence::new(&[0xA5; RSA2048_BYTES], &[1, 0, 1]),
        mode: 0x06,
    };
    let mut snapshot = PersistenceSnapshot {
        aid: DEFAULT_RSA_VERIFY_AID.to_string(),
        version: REQUIRED_APPLET_VERSION.to_string(),
        imported: evidence(),
        generated: evidence(),
        counter: 42,
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = env::temp_dir().join(format!(
        "imkey-snapshot-{}-{stamp}.json",
        std::process::id()
    ));
    write_snapshot(&path, &snapshot).unwrap();
    snapshot.counter = 43;
    write_snapshot(&path, &snapshot).unwrap();
    let raw = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let decoded: PersistenceSnapshot = serde_json::from_slice(&raw).unwrap();
    assert_eq!(decoded.imported.public, snapshot.imported.public);
    assert_eq!(decoded.generated.mode, 0x06);
    assert_eq!(decoded.counter, 43);
    assert!(decoded.imported.public.verification_key().is_ok());
    assert!(PublicKeyEvidence::new(&[0xA5; 128], &[1, 0, 1])
        .verification_key()
        .is_err());
}

// -----------------------------------------------------------------------------
// Physical imKey Pro device tests (run with an exact filter and `--ignored`).
// -----------------------------------------------------------------------------

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_01_select_and_info() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    print_info("Initial", &step_get_info().expect("GET_INFO failed"));
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_02_probe_capabilities() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    require_rsa2048_capability(&step_probe_caps().expect("PROBE_CAPS failed")).expect("A1 failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_03_android_import_and_sign() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    let mat = step_android_import().expect("A2 failed");
    step_android_sign(&mat).expect("A3 failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_04_ios_onchip_keygen_and_sign() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    let modes = ios_sign_modes(None).expect("Invalid RSA signing mode");
    step_ios_onchip_keygen_and_sign(&modes).expect("A4 failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_05_webauthn_p256_verify() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    step_webauthn_p256_verify().expect("A5 failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_06_probe_personalize_area_readonly() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    if step_probe_personalize_readonly().expect("PersonalizeData response invalid") {
        println!(
            "All ranges 75..=714 report readable; allocation and write permissions are unverified"
        );
    } else {
        println!("INCONCLUSIVE: one or more ranges in 75..=714 are not confirmed readable");
    }
}

#[test]
#[ignore = "optional RSA-4096 key generation on a physical test device"]
fn test_device_07_probe_rsa4096_keygen() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    match step_rsa_keygen(0x02, 512).expect("RSA-4096 genKeyPair probe failed") {
        Some(_) => println!("[SUPPORTED] RSA-4096 CRT genKeyPair"),
        None => println!(
            "[UNSUPPORTED] RSA-4096 CRT genKeyPair: CryptoException(NO_SUCH_ALGORITHM=0x0003)"
        ),
    }
}

#[test]
#[ignore = "run only after capturing a snapshot and unplugging and reconnecting the test device"]
fn test_device_08_post_reset_persistence() {
    let _card = lock_card_for_test();
    let snapshot = read_snapshot().expect("Cannot load reset snapshot");
    select_verify_applet().expect("SELECT failed");
    let info = step_get_info().expect("GET_INFO failed");
    print_info("Post-reset", &info);
    assert_eq!(
        info.last_out_len, 0,
        "Transient signature buffer retained state across reset"
    );
    assert_eq!(
        info.counter, snapshot.counter,
        "Counter changed across reset"
    );
    assert_eq!(
        info.flags & 0x03,
        0x03,
        "RSA slots lost initialization across reset"
    );
    let generated =
        read_generated_public_key(Some(snapshot.generated.public.exponent_hex.len() / 2))
            .expect("Post-reset public key readback failed");
    assert_eq!(
        generated, snapshot.generated.public,
        "Generated public key changed across reset"
    );
    verify_persistence_signature(KEY_SLOT_IMPORTED, &snapshot.imported)
        .expect("Imported RSA key did not persist");
    verify_persistence_signature(KEY_SLOT_GENERATED, &snapshot.generated)
        .expect("Generated RSA key did not persist");
    let counter = increment_counter(info.counter).expect("Post-reset counter increment failed");
    println!(
        "[PASS] Counter persisted at {} and advanced to {counter}",
        snapshot.counter
    );
}

#[test]
#[ignore = "requires an imKey Pro with a generated RSA-2048 key"]
fn test_device_09_export_generated_rsa2048_signature() -> Result<()> {
    let _card = lock_card_for_test();
    select_verify_applet()?;
    let public = read_generated_public_key(None)?;
    let public_key = public.verification_key()?;
    let message = b"imKey COS RSA-2048 signature verification";
    let (signature, elapsed_ms) = rsa_sign_on_card(RSA_MODE_MESSAGE, KEY_SLOT_GENERATED, message)?
        .context("Generated key did not accept SHA-256/PKCS#1 v1.5 message signing")?;
    public_key
        .verify(
            PaddingScheme::new_pkcs1v15_sign::<Sha256>(),
            &sha256_bytes(message),
            &signature,
        )
        .context("Host verification of the COS signature failed")?;
    let mut changed_message = *message;
    changed_message[0] ^= 1;
    ensure!(
        public_key
            .verify(
                PaddingScheme::new_pkcs1v15_sign::<Sha256>(),
                &sha256_bytes(&changed_message),
                &signature,
            )
            .is_err(),
        "Host verification accepted an altered message"
    );

    let pem = public_key.to_public_key_pem(LineEnding::LF)?;
    let output = if let Some(path) = env::var_os("IMKEY_RSA_SIGNING_SAMPLE_DIR") {
        PathBuf::from(path)
    } else {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("rsa2048-signature-{stamp}"))
    };
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(&output)
        .with_context(|| format!("Cannot create new sample directory {}", output.display()))?;
    fs::write(output.join("message.txt"), message)?;
    fs::write(output.join("public-key.pem"), pem)?;
    fs::write(output.join("signature.bin"), signature)?;
    println!(
        "[PASS] COS signature verified; altered message rejected ({elapsed_ms:.1} ms signing RTT)"
    );
    println!("[PASS] Signature sample exported to {}", output.display());
    Ok(())
}

#[test]
#[ignore = "requires physical imKey Pro (queries COS ISD available RAM and ROM/NVM)"]
fn test_device_10_read_cos_remaining_space() -> Result<()> {
    let _card = lock_card_for_test();
    let (space, data, elapsed_ms) = step_read_cos_remaining_space()?;
    println!("COS available memory response: {}", hex::encode_upper(data));
    println!("GET AVAILABLE MEMORY RTT: {elapsed_ms:.2} ms");
    for (label, bytes) in [
        ("RAM COD", space.ram_cod_bytes),
        ("RAM COR", space.ram_cor_bytes),
        ("ROM/NVM", space.rom_nvm_bytes),
    ] {
        println!("{label}: {bytes} B ({:.2} KB)", bytes as f64 / 1024.0);
    }
    Ok(())
}

fn required_result<T>(label: &str, result: &Result<T>) -> bool {
    match result {
        Ok(_) => {
            println!("| {label} | PASS |");
            true
        }
        Err(err) => {
            println!("| {label} | FAIL: {err:#} |");
            false
        }
    }
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_run_all() {
    let _card = lock_card_for_test();
    select_verify_applet().expect("SELECT failed");
    let before = step_get_info();
    if let Ok(info) = &before {
        print_info("Before", info);
    }

    let a1 = step_probe_caps().and_then(|caps| require_rsa2048_capability(&caps));
    let a2 = step_android_import();
    let a3 = match &a2 {
        Ok(mat) => step_android_sign(mat),
        Err(_) => Err(anyhow!("Blocked by RSA CRT import")),
    };
    let a4 = ios_sign_modes(a3.as_ref().ok().copied())
        .and_then(|modes| step_ios_onchip_keygen_and_sign(&modes));
    let a5 = step_webauthn_p256_verify();
    let storage = step_probe_personalize_readonly();
    let counter = match &before {
        Ok(info) => increment_counter(info.counter),
        Err(err) => Err(anyhow!("Initial GET_INFO failed: {err:#}")),
    };

    let after = step_get_info().and_then(|info| {
        print_info("After", &info);
        if let Ok(start) = &before {
            println!("  Free memory before -> after: persistent {} -> {} B, reset {} -> {} B, deselect {} -> {} B; flags {:02X} -> {:02X}",
                start.mem_persistent, info.mem_persistent,
                start.mem_reset, info.mem_reset,
                start.mem_deselect, info.mem_deselect,
                start.flags, info.flags);
        }
        if info.flags & 0x07 != 0x07 {
            bail!("Expected both RSA keys and P-256 key initialized, got flags {:02X}", info.flags);
        }
        if let Ok(value) = &counter {
            if info.counter != *value {
                bail!("Final counter {}, expected {value}", info.counter);
            }
        }
        Ok(info)
    });

    println!("\n| Issue #31 | Result |");
    println!("| --- | --- |");
    let pass = required_result("A1 RSA-2048 CRT KeyBuilder", &a1)
        & required_result("A2 RSA-2048 CRT external import", &a2)
        & required_result("A3 RSA-2048 PKCS#1 v1.5 precomputed-hash signing", &a3)
        & required_result(
            "A4 RSA-2048 on-card key generation and independent verification",
            &a4,
        )
        & required_result(
            "A5 P-256 WebAuthn positive and negative signature checks",
            &a5,
        )
        & required_result(
            "Persistent counter write/readback before power cycle",
            &counter,
        )
        & required_result("Final initialization flags and counter", &after);
    if let (Ok((_, keygen_ms, sign_ms)), Ok(p256_ms)) = (&a4, &a5) {
        println!("| A6 APDU RTT | RSA keygen {keygen_ms:.1} ms / RSA signing {sign_ms:.1} ms / P-256 {p256_ms:.1} ms. All successful imported RSA modes logged above. |");
    } else {
        println!("| A6 APDU RTT | Incomplete. Available timings logged above. |");
    }
    let storage_response_valid = match storage {
        Ok(true) => {
            println!("| PersonalizeData 75..=714 | Readable; free allocation and write permission unverified |");
            true
        }
        Ok(false) => {
            println!("| PersonalizeData 75..=714 | Inconclusive; one or more ranges not confirmed readable |");
            true
        }
        Err(err) => {
            println!("| PersonalizeData 75..=714 | Invalid probe response: {err:#} |");
            false
        }
    };
    assert!(
        pass && storage_response_valid,
        "Issue #31 checks did not pass; power-cycle snapshot was not updated"
    );

    let imported = a2.expect("A2 failed");
    let snapshot = PersistenceSnapshot {
        aid: target_aid(),
        version: REQUIRED_APPLET_VERSION.to_string(),
        imported: SlotEvidence {
            public: PublicKeyEvidence::new(&imported.n, &imported.e),
            mode: a3.expect("A3 failed"),
        },
        generated: a4.expect("A4 failed").0,
        counter: counter.expect("Counter check failed"),
    };
    let path = snapshot_path();
    write_snapshot(&path, &snapshot).expect("Snapshot write failed");
    println!("Saved public persistence evidence to {}", path.display());
    println!("Power off and reconnect the device, then run test_device_08_post_reset_persistence");
}
