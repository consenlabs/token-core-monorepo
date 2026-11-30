//! External hardware verification suite for `RsaVerifyApplet` (imkey-applet Issue #31).
//!
//! Uses `ikc-transport`'s real USB-HID transport (`hid_connect` / `send_apdu_timeout`) to verify
//! all COS RSA-2048 & ECDSA P-256 requirements on a physical imKey Pro test device:
//!   - A1: RSA-2048 CRT private key support & RSA-4096 probing
//!   - A2: External RSA-2048 CRT private key import (`setP/setQ/setDP1/setDQ1/setPQ`)
//!   - A3: RSASSA-PKCS1-v1_5 + SHA-256 pre-computed hash signing via
//!         `Cipher.ALG_RSA_NOPAD` (MODE_ENCRYPT / MODE_DECRYPT),
//!         `Cipher.ALG_RSA_PKCS1` (MODE_ENCRYPT), and `Signature.ALG_RSA_SHA_256_PKCS1` baseline
//!   - A4: On-chip `KeyPair(ALG_RSA_CRT, 2048).genKeyPair()` + timing + pubkey export + sign verify
//!   - A5: ECDSA P-256 (`secp256r1`) WebAuthn assertion verification (`authenticatorData || SHA-256(clientDataJSON)`)
//!   - A6: Per-operation latency measurements (ms)
//!   - Storage: EEPROM key persistence across power cycles + `CoinManager.PersonalizeData` capacity probe + monotonic counter
//!
//! IMPORTANT HID NOTE:
//!   `ikc-transport/src/hid_api.rs::read_device_response` currently computes
//!   `msg_size = (buf[5] as u8) + (buf[6] as u8)` (instead of big-endian u16), which truncates
//!   responses >= 256 bytes. Therefore this test suite uses buffered 128-byte chunked reads
//!   (`P2 |= 0x80` + `INS_READ_BUFFER`) by default so every HID response is <= 130 bytes and works
//!   reliably without modifying production `ikc-transport`.

use anyhow::{anyhow, bail, Context, Result};
use ikc_transport::hid_api::hid_connect;
use ikc_transport::message::send_apdu_timeout;
use num_bigint_dig::Sign;
use rand::rngs::OsRng;
use rsa::{BigUint, PaddingScheme, PublicKey, PublicKeyParts, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::process::Command;
use std::sync::Once;
use std::time::Instant;

// -----------------------------------------------------------------------------
// Configurable test parameters (can also override via environment variables)
// -----------------------------------------------------------------------------

const DEFAULT_DEVICE_MODEL: &str = "imKey Pro";
/// Default Instance AID for RsaVerifyApplet: ASCII "i_rsa"
const DEFAULT_RSA_VERIFY_AID: &str = "695F727361";
/// Use buffered 128B chunk mode for 256B RSA signatures (avoids hid_api.rs >=256B length bug)
const USE_BUFFERED_MODE: bool = true;
/// Default APDU timeout (seconds) for normal commands
const DEFAULT_TIMEOUT_SEC: i32 = 30;
/// Extended APDU timeout (seconds) for on-chip RSA-2048 keypair generation
const KEYGEN_TIMEOUT_SEC: i32 = 120;

// APDU constants matching ConstantsRsaVerify.java
const CLA: u8 = 0x80;
const INS_GET_INFO: u8 = 0x01;
const INS_PROBE_CAPS: u8 = 0x10;
const INS_RSA_IMPORT_CRT: u8 = 0x20;
const INS_RSA_IMPORT_PUB: u8 = 0x21;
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

// Verified fallback NIST P-256 WebAuthn vector (used only if `openssl` CLI is unavailable)
const FALLBACK_P256_PUB_W_HEX: &str =
    "042ABF2E813B07405440BA17E50C6D7CBC7CE5CFA1B27A1AD16DAE32A3ACB58334776CA6191CFED5DF70C355D2E4D7DCF19429343A2508A5A21A664F1B068AE1B4";
const FALLBACK_AUTH_DATA_HEX: &str =
    "42424242424242424242424242424242424242424242424242424242424242420500000001";
const FALLBACK_CLIENT_DATA_JSON: &str = r#"{"type":"webauthn.get","challenge":"imkey-rsa2048-cos-verify","origin":"https://sign.imkey.im"}"#;
const FALLBACK_P256_DER_SIG_HEX: &str =
    "3044022100EC31373CD7B4CC020971E6CF74C782D07C3AC72F5BBE15ED52F24EA860F0A767021F2ED08AA0BC5A0583821C0D10A02ECBDFF330579829644DD3797967108A4C29";

static HID_INIT: Once = Once::new();

// -----------------------------------------------------------------------------
// APDU transport & formatting helpers
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ApduResp {
    data: Vec<u8>,
    sw: u16,
    elapsed_ms: f64,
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
    let mut init_err: Option<String> = None;
    HID_INIT.call_once(|| {
        if let Err(e) = hid_connect(DEFAULT_DEVICE_MODEL) {
            init_err = Some(format!("{:?}", e));
        }
    });
    if let Some(err) = init_err {
        bail!("hid_connect(\"{}\") failed: {}", DEFAULT_DEVICE_MODEL, err);
    }
    Ok(())
}

fn build_apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> String {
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
    if let Some(le_byte) = le {
        raw.push(le_byte);
    }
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
    while (sw & 0xFF00) == 0x6100 {
        let rem = (sw & 0x00FF) as u8;
        let get_resp = build_apdu(0x00, 0xC0, 0x00, 0x00, &[], Some(rem));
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

    Ok(ApduResp {
        data,
        sw,
        elapsed_ms,
    })
}

fn select_verify_applet() -> Result<String> {
    connect_hid_once()?;
    let aid_bytes = hex::decode(target_aid()).context("Invalid IMKEY_RSA_AID hex")?;
    let apdu = build_apdu(0x00, 0xA4, 0x04, 0x00, &aid_bytes, None);
    let resp = transmit(&apdu, DEFAULT_TIMEOUT_SEC)?;
    if resp.sw != 0x9000 {
        bail!(
            "SELECT RsaVerifyApplet ({}) failed: SW=0x{:04X}",
            target_aid(),
            resp.sw
        );
    }
    let version = String::from_utf8_lossy(&resp.data).to_string();
    Ok(version)
}

fn read_buffered_sig(total_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(total_len);
    let mut off = 0usize;
    while off < total_len {
        let chunk = std::cmp::min(128, total_len - off) as u8;
        let apdu = build_apdu(CLA, INS_READ_BUFFER, off as u8, chunk, &[], Some(chunk));
        let resp = transmit(&apdu, DEFAULT_TIMEOUT_SEC)?;
        if resp.sw != 0x9000 {
            bail!(
                "INS_READ_BUFFER failed at off={}: SW=0x{:04X}",
                off,
                resp.sw
            );
        }
        if resp.data.is_empty() {
            bail!("INS_READ_BUFFER returned 0 bytes at off={}", off);
        }
        out.extend_from_slice(&resp.data);
        off += resp.data.len();
    }
    Ok(out)
}

fn fmt_err_tuple(err_type: u8, reason: u16) -> String {
    match err_type {
        0x00 => "OK".to_string(),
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
    // Fallback to pre-verified NIST P-256 vector (works on Windows even without openssl in PATH)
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
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(&tmp_dir)?;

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
        &build_apdu(CLA, INS_GET_INFO, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if resp.sw != 0x9000 || resp.data.len() < 19 {
        bail!(
            "INS_GET_INFO failed: SW=0x{:04X}, len={}",
            resp.sw,
            resp.data.len()
        );
    }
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

fn step_probe_caps() -> Result<Vec<(u8, u8, u16)>> {
    let resp = transmit(
        &build_apdu(CLA, INS_PROBE_CAPS, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if resp.sw != 0x9000 || resp.data.len() % 4 != 0 {
        bail!(
            "INS_PROBE_CAPS failed: SW=0x{:04X}, len={}",
            resp.sw,
            resp.data.len()
        );
    }
    println!(
        "\n=== [A1/A3/A4/A5] COS Capability Matrix ({:.1} ms) ===",
        resp.elapsed_ms
    );
    let mut results = Vec::new();
    for chunk in resp.data.chunks_exact(4) {
        let cid = chunk[0];
        let err_type = chunk[1];
        let reason = u16::from_be_bytes([chunk[2], chunk[3]]);
        println!(
            "  0x{:02X} {:44} : {}",
            cid,
            cap_name(cid),
            fmt_err_tuple(err_type, reason)
        );
        results.push((cid, err_type, reason));
    }
    Ok(results)
}

fn rsa_sign_on_card(
    mode: u8,
    key_slot: u8,
    payload: &[u8],
) -> Result<(Result<Vec<u8>, String>, f64)> {
    let p2 = key_slot
        | if USE_BUFFERED_MODE {
            P2_FLAG_BUFFERED
        } else {
            0x00
        };
    let resp = transmit(
        &build_apdu(CLA, INS_RSA_SIGN, mode, p2, payload, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if resp.sw != 0x9000 {
        return Ok((Err(format!("SW=0x{:04X}", resp.sw)), resp.elapsed_ms));
    }
    if USE_BUFFERED_MODE {
        if resp.data.len() < 5 {
            return Ok((
                Err(format!("short meta len={}", resp.data.len())),
                resp.elapsed_ms,
            ));
        }
        let err_type = resp.data[0];
        let reason = u16::from_be_bytes([resp.data[1], resp.data[2]]);
        if err_type != 0 {
            return Ok((Err(fmt_err_tuple(err_type, reason)), resp.elapsed_ms));
        }
        let out_len = u16::from_be_bytes([resp.data[3], resp.data[4]]) as usize;
        let sig = read_buffered_sig(out_len)?;
        Ok((Ok(sig), resp.elapsed_ms))
    } else {
        if resp.data.len() == 3 {
            let err_type = resp.data[0];
            let reason = u16::from_be_bytes([resp.data[1], resp.data[2]]);
            return Ok((Err(fmt_err_tuple(err_type, reason)), resp.elapsed_ms));
        }
        Ok((Ok(resp.data), resp.elapsed_ms))
    }
}

fn step_android_import_and_sign() -> Result<(Option<u8>, Vec<(u8, &'static str, String, f64)>)> {
    println!(
        "\n=== [A2/A3/A6] Android External RSA-2048 CRT Import & Pre-Computed Hash Signing ==="
    );
    let mat = generate_rsa2048_crt_material()?;

    // Clear previous imported key
    let clr = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_CRT, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if clr.sw != 0x9000 {
        bail!("CRT clearKey failed: SW=0x{:04X}", clr.sw);
    }

    // Import P, Q, DP1, DQ1, PQ (each 128B)
    for (p1, name, bytes) in [
        (0x01u8, "P", &mat.p),
        (0x02u8, "Q", &mat.q),
        (0x03u8, "DP1", &mat.dp1),
        (0x04u8, "DQ1", &mat.dq1),
        (0x05u8, "PQ", &mat.pq),
    ] {
        let r = transmit(
            &build_apdu(CLA, INS_RSA_IMPORT_CRT, p1, 0x00, bytes, None),
            DEFAULT_TIMEOUT_SEC,
        )?;
        if r.sw != 0x9000 || r.data.len() < 4 || r.data[0] != 0 {
            let detail = if r.data.len() >= 3 {
                fmt_err_tuple(r.data[0], u16::from_be_bytes([r.data[1], r.data[2]]))
            } else {
                format!("SW=0x{:04X}", r.sw)
            };
            bail!("Import CRT {} failed: {}", name, detail);
        }
        println!(
            "  Import {:3} (128B): OK, isInitialized={} ({:.1} ms)",
            name, r.data[3], r.elapsed_ms
        );
    }

    // Import matching public key (optional, enables on-card self-verify mode 0x05)
    let _ = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_PUB, 0x01, 0x00, &mat.n[..128], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    let _ = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_PUB, 0x02, 0x00, &mat.n[128..], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    let _ = transmit(
        &build_apdu(CLA, INS_RSA_IMPORT_PUB, 0x03, 0x00, &mat.e, None),
        DEFAULT_TIMEOUT_SEC,
    )?;

    // Compute reference RSASSA-PKCS1-v1_5 + SHA-256 signature locally on host
    let message = b"imKey-Android-APK-v2-Signing-Payload-Test-2026";
    let digest = sha256_bytes(message);
    let expected_sig = mat
        .priv_key
        .sign(PaddingScheme::new_pkcs1v15_sign::<Sha256>(), &digest)
        .context("Host reference RSA signing failed")?;
    assert_eq!(expected_sig.len(), 256);

    let modes: [(u8, &str, &[u8]); 4] = [
        (0x01, "Cipher.ALG_RSA_NOPAD + MODE_ENCRYPT", &digest),
        (0x02, "Cipher.ALG_RSA_NOPAD + MODE_DECRYPT", &digest),
        (0x03, "Cipher.ALG_RSA_PKCS1 + MODE_ENCRYPT", &digest),
        (0x04, "Signature.ALG_RSA_SHA_256_PKCS1 (baseline)", message),
    ];

    let mut working_prehash_mode: Option<u8> = None;
    let mut summary = Vec::new();
    for (mode, label, input) in modes {
        let (outcome, ms) = rsa_sign_on_card(mode, KEY_SLOT_IMPORTED, input)?;
        match outcome {
            Ok(sig) => {
                let exact = sig == expected_sig;
                let status = if exact {
                    if mode <= 0x03 && working_prehash_mode.is_none() {
                        working_prehash_mode = Some(mode);
                    }
                    "PASS (bit-exact match)".to_string()
                } else {
                    format!("FAIL (mismatch! got {}B)", sig.len())
                };
                println!(
                    "  Mode 0x{:02X} {:42} : {} ({:.1} ms)",
                    mode, label, status, ms
                );
                summary.push((mode, label, status, ms));
            }
            Err(err) => {
                println!(
                    "  Mode 0x{:02X} {:42} : UNSUPPORTED ({}, {:.1} ms)",
                    mode, label, err, ms
                );
                summary.push((mode, label, format!("UNSUPPORTED: {}", err), ms));
            }
        }
    }

    // On-card self-verify (valid message)
    let sv = transmit(
        &build_apdu(CLA, INS_RSA_SIGN, 0x05, KEY_SLOT_IMPORTED, message, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if sv.sw == 0x9000 && sv.data.len() >= 4 && sv.data[0] == 0 {
        println!(
            "  On-card RSA self-verify (valid msg): ok={} ({:.1} ms)",
            sv.data[3], sv.elapsed_ms
        );
    }

    Ok((working_prehash_mode, summary))
}

fn step_ios_onchip_keygen_and_sign(sign_mode: u8) -> Result<(f64, f64)> {
    println!("\n=== [A4] iOS On-Chip RSA-2048 CRT KeyPair Generation & Verification ===");
    println!("  Calling KeyPair(ALG_RSA_CRT, 2048).genKeyPair() ... (may take several seconds)");
    let gen = transmit(
        &build_apdu(CLA, INS_RSA_GEN_KEYPAIR, 0x00, 0x00, &[], None),
        KEYGEN_TIMEOUT_SEC,
    )?;
    if gen.sw != 0x9000 || gen.data.len() < 7 {
        bail!(
            "INS_RSA_GEN_KEYPAIR failed: SW=0x{:04X}, len={}",
            gen.sw,
            gen.data.len()
        );
    }
    if gen.data[0] != 0 {
        let reason = u16::from_be_bytes([gen.data[1], gen.data[2]]);
        bail!("genKeyPair error: {}", fmt_err_tuple(gen.data[0], reason));
    }
    let mod_len = u16::from_be_bytes([gen.data[3], gen.data[4]]);
    let exp_len = u16::from_be_bytes([gen.data[5], gen.data[6]]);
    println!(
        "  [PASS] genKeyPair(ALG_RSA_CRT, 2048): modLen={}B, expLen={}B, elapsed={:.1} ms ({:.2} s)",
        mod_len,
        exp_len,
        gen.elapsed_ms,
        gen.elapsed_ms / 1000.0
    );

    // Export public key (N in two 128B chunks + E)
    let n1 = transmit(
        &build_apdu(CLA, INS_RSA_GET_PUBKEY, 0x01, 0x00, &[], Some(0x80)),
        DEFAULT_TIMEOUT_SEC,
    )?;
    let n2 = transmit(
        &build_apdu(CLA, INS_RSA_GET_PUBKEY, 0x02, 0x00, &[], Some(0x80)),
        DEFAULT_TIMEOUT_SEC,
    )?;
    let e_resp = transmit(
        &build_apdu(CLA, INS_RSA_GET_PUBKEY, 0x03, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if n1.sw != 0x9000 || n2.sw != 0x9000 || e_resp.sw != 0x9000 {
        bail!(
            "INS_RSA_GET_PUBKEY failed: SW=({:04X},{:04X},{:04X})",
            n1.sw,
            n2.sw,
            e_resp.sw
        );
    }
    let mut n_bytes = Vec::with_capacity(256);
    n_bytes.extend_from_slice(&n1.data);
    n_bytes.extend_from_slice(&n2.data);
    let e_bytes = e_resp.data;
    println!(
        "  Exported pubkey: N={}B (prefix={}), E={}",
        n_bytes.len(),
        hex::encode_upper(&n_bytes[..8]),
        hex::encode_upper(&e_bytes)
    );

    let pub_key = RsaPublicKey::new(
        BigUint::from_bytes_be(&n_bytes),
        BigUint::from_bytes_be(&e_bytes),
    )
    .context("Invalid exported RSA public key")?;

    let ios_msg = b"imKey-iOS-Distribution-CSR-Test-Payload-2026";
    let ios_hash = sha256_bytes(ios_msg);
    let payload: &[u8] = if sign_mode == 0x04 {
        ios_msg
    } else {
        &ios_hash
    };

    let (outcome, sign_ms) = rsa_sign_on_card(sign_mode, KEY_SLOT_GENERATED, payload)?;
    let sig = outcome
        .map_err(|e| anyhow!("On-chip key sign failed (mode 0x{:02X}): {}", sign_mode, e))?;
    pub_key
        .verify(
            PaddingScheme::new_pkcs1v15_sign::<Sha256>(),
            &ios_hash,
            &sig,
        )
        .context("Host verification of on-chip RSA-2048 signature FAILED")?;
    println!(
        "  [PASS] Host verified on-chip RSA-2048 signature (mode 0x{:02X}, {:.1} ms)",
        sign_mode, sign_ms
    );

    Ok((gen.elapsed_ms, sign_ms))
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
        &build_apdu(CLA, INS_P256_SET_PUBKEY, 0x00, 0x00, &vec.pub_w_65, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if set_r.sw != 0x9000 || set_r.data.len() < 4 || set_r.data[0] != 0 || set_r.data[3] != 1 {
        bail!(
            "INS_P256_SET_PUBKEY failed: SW=0x{:04X}, data={}",
            set_r.sw,
            hex::encode_upper(&set_r.data)
        );
    }

    // 1. Single-shot: authenticatorData || SHA-256(clientDataJSON)
    let single_payload = build_msg_sig_payload(&vec.signed_data, &vec.der_sig);
    let v_ok = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &single_payload, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_ok.sw != 0x9000 || v_ok.data.len() < 4 || v_ok.data[0] != 0 || v_ok.data[3] != 1 {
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
        &build_apdu(CLA, INS_P256_VERIFY, 0x01, 0x00, &vec.auth_data, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    let client_hash = sha256_bytes(&vec.client_data_json);
    let tail_payload = build_msg_sig_payload(&client_hash, &vec.der_sig);
    let s2 = transmit(
        &build_apdu(CLA, INS_P256_VERIFY, 0x03, 0x00, &tail_payload, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if s1.sw != 0x9000 || s2.sw != 0x9000 || s2.data.len() < 4 || s2.data[0] != 0 || s2.data[3] != 1
    {
        bail!("P-256 streaming valid verify FAILED");
    }
    println!(
        "  [PASS] Streaming WebAuthn verify (valid): ok=1 ({:.1} ms)",
        s1.elapsed_ms + s2.elapsed_ms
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
        &build_apdu(CLA, INS_P256_VERIFY, 0x10, 0x00, &raw_wa, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_raw.sw != 0x9000 || v_raw.data.len() < 4 || v_raw.data[0] != 0 || v_raw.data[3] != 1 {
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
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &bad_payload, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_bad.sw != 0x9000 || v_bad.data.len() < 4 || v_bad.data[0] != 0 || v_bad.data[3] != 0 {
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
        &build_apdu(CLA, INS_P256_VERIFY, 0x00, 0x00, &bad_sig_payload, None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if v_bad2.sw != 0x9000 || v_bad2.data.len() < 4 || v_bad2.data[0] != 0 || v_bad2.data[3] != 0 {
        bail!(
            "P-256 negative test (tampered sig) FAILED: expected ok=0, got {}",
            hex::encode_upper(&v_bad2.data)
        );
    }
    println!("  [PASS] Negative check (tampered signature): ok=0");

    Ok(v_ok.elapsed_ms)
}

fn step_probe_personalize_readonly() -> Result<i32> {
    println!("\n=== [Storage] CoinManager.PersonalizeData Read-Only Capacity Probe ===");
    let resp = transmit(
        &build_apdu(CLA, INS_PROBE_SECURE_AREA, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )?;
    if resp.sw != 0x9000 || resp.data.len() % 5 != 0 {
        bail!(
            "INS_PROBE_SECURE_AREA failed: SW=0x{:04X}, len={}",
            resp.sw,
            resp.data.len()
        );
    }
    let mut max_ok: i32 = -1;
    for chunk in resp.data.chunks_exact(5) {
        let off = u16::from_be_bytes([chunk[0], chunk[1]]);
        let et = chunk[2];
        let reason = u16::from_be_bytes([chunk[3], chunk[4]]);
        println!("  offset={:4} : {}", off, fmt_err_tuple(et, reason));
        if et == 0 {
            max_ok = off as i32;
        }
    }
    println!(
        "  [SUMMARY] Max readable PersonalizeData offset probed = {} (RSA-2048 CRT requires >= 640 bytes)",
        max_ok
    );
    Ok(max_ok)
}

// -----------------------------------------------------------------------------
// Offline self-test (no physical device required)
// -----------------------------------------------------------------------------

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
        None,
    );
    assert_eq!(select_hex, "00A4040005695F727361");
    let import_p_hex = build_apdu(CLA, INS_RSA_IMPORT_CRT, 0x01, 0x00, &mat.p, None);
    assert_eq!(import_p_hex.len(), (5 + 128) * 2);
}

// -----------------------------------------------------------------------------
// Physical imKey Pro device tests (run with `-- --ignored --nocapture`)
// -----------------------------------------------------------------------------

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_01_select_and_info() {
    let ver = select_verify_applet().expect("SELECT failed");
    println!(
        "[PASS] SELECT RsaVerifyApplet ({}) -> version={}",
        target_aid(),
        ver
    );
    let info = step_get_info().expect("GET_INFO failed");
    print_info("Initial", &info);
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_02_probe_capabilities() {
    select_verify_applet().expect("SELECT failed");
    let caps = step_probe_caps().expect("PROBE_CAPS failed");
    let rsa2048_crt = caps
        .iter()
        .find(|(id, _, _)| *id == 0x01)
        .expect("Missing cap 0x01");
    assert_eq!(
        rsa2048_crt.1,
        0x00,
        "A1 FAILED: KeyBuilder.TYPE_RSA_CRT_PRIVATE (2048) returned {}",
        fmt_err_tuple(rsa2048_crt.1, rsa2048_crt.2)
    );
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_03_android_import_and_sign() {
    select_verify_applet().expect("SELECT failed");
    let (working_mode, _) = step_android_import_and_sign().expect("Android import/sign failed");
    assert!(
        working_mode.is_some(),
        "A3 FAILED: None of the pre-computed hash RSA signing modes (0x01/0x02/0x03) succeeded!"
    );
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_04_ios_onchip_keygen_and_sign() {
    select_verify_applet().expect("SELECT failed");
    // Defaults to mode 0x01 (ALG_RSA_NOPAD + MODE_ENCRYPT); override via IMKEY_RSA_SIGN_MODE=02 or 03 if needed
    let mode = env::var("IMKEY_RSA_SIGN_MODE")
        .ok()
        .and_then(|s| u8::from_str_radix(&s, 16).ok())
        .unwrap_or(0x01);
    step_ios_onchip_keygen_and_sign(mode).expect("iOS on-chip keygen/sign failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_05_webauthn_p256_verify() {
    select_verify_applet().expect("SELECT failed");
    step_webauthn_p256_verify().expect("WebAuthn P-256 verification failed");
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_06_probe_personalize_area_readonly() {
    select_verify_applet().expect("SELECT failed");
    step_probe_personalize_readonly().expect("PersonalizeData read-only probe failed");
}

#[test]
#[ignore = "BLANK TEST CARD ONLY: writes, verifies, and restores PersonalizeData"]
fn test_device_07_probe_personalize_area_write_restore() {
    select_verify_applet().expect("SELECT failed");
    let offset: u16 = env::var("IMKEY_PROBE_OFFSET")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(128);
    let len: u8 = env::var("IMKEY_PROBE_LEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(32);

    let mut req = Vec::with_capacity(7);
    req.extend_from_slice(b"RSAT");
    req.extend_from_slice(&offset.to_be_bytes());
    req.push(len);

    let resp = transmit(
        &build_apdu(CLA, INS_PROBE_SECURE_AREA, 0x02, 0x00, &req, None),
        DEFAULT_TIMEOUT_SEC,
    )
    .expect("Write-restore probe APDU failed");
    println!(
        "[WRITE-RESTORE] offset={}, len={} -> SW=0x{:04X}, data={}",
        offset,
        len,
        resp.sw,
        hex::encode_upper(&resp.data)
    );
    if resp.sw == 0x9000 && resp.data.len() >= 4 {
        let et = resp.data[0];
        let reason = u16::from_be_bytes([resp.data[1], resp.data[2]]);
        println!(
            "  Result: {}, readback_match={}",
            fmt_err_tuple(et, reason),
            resp.data[3]
        );
    }
}

#[test]
#[ignore = "Run AFTER unplugging & replugging physical imKey Pro to verify EEPROM persistence"]
fn test_device_08_post_reset_persistence() {
    select_verify_applet().expect("SELECT failed");
    let info = step_get_info().expect("GET_INFO failed");
    print_info("Post-Reset", &info);
    assert_ne!(
        info.flags & 0x01,
        0,
        "Imported RSA-2048 CRT key did NOT persist across power cycle!"
    );
    assert_ne!(
        info.flags & 0x02,
        0,
        "On-chip generated RSA-2048 CRT key did NOT persist across power cycle!"
    );

    let mode = env::var("IMKEY_RSA_SIGN_MODE")
        .ok()
        .and_then(|s| u8::from_str_radix(&s, 16).ok())
        .unwrap_or(0x01);
    let hash = sha256_bytes(b"post-power-cycle-persistence-check");
    for (slot, label) in [
        (KEY_SLOT_IMPORTED, "Imported RSA-2048"),
        (KEY_SLOT_GENERATED, "On-chip RSA-2048"),
    ] {
        let (res, ms) = rsa_sign_on_card(mode, slot, &hash).expect("APDU failed");
        let sig = res.unwrap_or_else(|e| panic!("Post-reset sign failed for {}: {}", label, e));
        assert_eq!(sig.len(), 256);
        println!(
            "[PASS] Post-reset {} signed 256B cleanly ({:.1} ms)",
            label, ms
        );
    }

    let c_resp = transmit(
        &build_apdu(CLA, INS_COUNTER_INC, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )
    .expect("COUNTER_INC failed");
    assert_eq!(c_resp.sw, 0x9000);
    let new_cnt = u32::from_be_bytes([
        c_resp.data[0],
        c_resp.data[1],
        c_resp.data[2],
        c_resp.data[3],
    ]);
    assert_eq!(new_cnt, info.counter + 1);
    println!(
        "[PASS] Post-reset monotonic counter incremented: {} -> {}",
        info.counter, new_cnt
    );
}

#[test]
#[ignore = "requires physical imKey Pro with RsaVerifyApplet installed"]
fn test_device_run_all() {
    let ver = select_verify_applet().expect("SELECT failed");
    println!(
        "[PASS] SELECT RsaVerifyApplet ({}) -> version={}",
        target_aid(),
        ver
    );

    let info_before = step_get_info().expect("GET_INFO before failed");
    print_info("Before", &info_before);

    let caps = step_probe_caps().expect("PROBE_CAPS failed");
    let (working_mode, sign_summary) =
        step_android_import_and_sign().expect("Android sign flow failed");
    let ios_mode = working_mode.unwrap_or(0x01);
    let (keygen_ms, ios_sign_ms) =
        step_ios_onchip_keygen_and_sign(ios_mode).expect("iOS keygen flow failed");
    let p256_ms = step_webauthn_p256_verify().expect("P-256 verify flow failed");
    let max_pers_off = step_probe_personalize_readonly().expect("PersonalizeData probe failed");

    let c_resp = transmit(
        &build_apdu(CLA, INS_COUNTER_INC, 0x00, 0x00, &[], None),
        DEFAULT_TIMEOUT_SEC,
    )
    .expect("COUNTER_INC failed");
    let counter_val = if c_resp.sw == 0x9000 && c_resp.data.len() == 4 {
        u32::from_be_bytes([
            c_resp.data[0],
            c_resp.data[1],
            c_resp.data[2],
            c_resp.data[3],
        ])
    } else {
        0
    };
    let info_after = step_get_info().expect("GET_INFO after failed");
    print_info("After", &info_after);

    let cap_status = |id: u8| -> String {
        caps.iter()
            .find(|(c, _, _)| *c == id)
            .map(|(_, et, rsn)| fmt_err_tuple(*et, *rsn))
            .unwrap_or_else(|| "N/A".to_string())
    };

    println!("\n================ Issue #31 Markdown Verification Report ================");
    println!("| 项目 | 结果 | 耗时 / 备注 |");
    println!("| --- | --- | --- |");
    println!(
        "| A1: RSA-2048 CRT 私钥 (`TYPE_RSA_CRT_PRIVATE 2048`) | {} | — |",
        cap_status(0x01)
    );
    println!(
        "| A1: RSA-4096 CRT 探测 (`TYPE_RSA_CRT_PRIVATE 4096`) | {} | — |",
        cap_status(0x04)
    );
    println!(
        "| A2: 外部 RSA-2048 CRT 导入 (`setP/Q/DP1/DQ1/PQ`) | PASS | 5 x 128B 导入并初始化成功 |"
    );
    for (mode, label, st, ms) in &sign_summary {
        println!(
            "| A3: 签名 Mode `0x{:02X}` ({}) | {} | {:.1} ms |",
            mode, label, st, ms
        );
    }
    println!("| A4: 片内生成 RSA-2048 CRT (`KeyPair.genKeyPair`) | PASS | 生成 {:.1} ms / 签名 {:.1} ms |", keygen_ms, ios_sign_ms);
    println!(
        "| A5: WebAuthn ECDSA P-256 外部验签 | PASS | 单包 {:.1} ms (含正反例与片内 SHA-256) |",
        p256_ms
    );
    println!("| 存储: `CoinManager.PersonalizeData` 只读边界 | max_offset={} | RSA-2048 CRT 需 >= 640B |", max_pers_off);
    println!("| 存储: EEPROM 剩余 / RAM 剩余 / 单调计数器 | counter={} | Persistent={}B, ResetRAM={}B, DeselectRAM={}B |",
        counter_val, info_after.mem_persistent, info_after.mem_reset, info_after.mem_deselect);
    println!("========================================================================\n");
    println!("下一步：请拔插设备完全断电重连，执行 `test_device_08_post_reset_persistence` 验证掉电持久化。");
}
