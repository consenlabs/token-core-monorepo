use crate::transaction::Utxo;
use crate::Result;
use bitcoin::base58;
use bitcoin::secp256k1::{ecdsa::Signature, Message, PublicKey as Secp256k1PublicKey, Secp256k1};
use bitcoin::{Network, PublicKey};
use ikc_common::apdu::{ApduCheck, BtcApdu, CoinCommonApdu};
use ikc_common::error::{CoinError, CommonError};
use ikc_common::utility::sha256_hash;
use ikc_device::async_device_manager::AsyncApduTransport;
use ikc_transport::message::send_apdu;
use std::str::FromStr;

// Version 1.6.12 and later must contain the P2WSH display fix.
pub(crate) fn ensure_p2wsh_version(script: &bitcoin::Script, version: &str) -> Result<()> {
    if !script.is_p2wsh() {
        return Ok(());
    }
    let mut parts = version.split('.');
    let parsed = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None)
            if [a, b, c]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) =>
        {
            match (a.parse::<u32>(), b.parse::<u32>(), c.parse::<u32>()) {
                (Ok(a), Ok(b), Ok(c)) => Some((a, b, c)),
                _ => None,
            }
        }
        _ => None,
    };
    if parsed.is_none_or(|v| v < (1, 6, 12)) {
        return Err(CommonError::UpgradeApplet.into());
    }
    Ok(())
}

/**
get utxo public key
*/
pub fn get_utxo_pub_key(utxos: &Vec<Utxo>) -> Result<Vec<String>> {
    let mut utxo_pub_key_vec: Vec<String> = vec![];
    for utxo in utxos {
        let xpub_data = get_xpub_data(&utxo.derive_path, false)?;
        //parsing xpub data
        let derive_pub_key = public_key_from_xpub_response(&xpub_data)?;

        let mut public_key = PublicKey::from_str(derive_pub_key)?;
        public_key.compressed = true;

        utxo_pub_key_vec.push(public_key.to_string());
    }
    Ok(utxo_pub_key_vec)
}

pub async fn get_utxo_pub_key_async<T>(transport: &T, utxos: &Vec<Utxo>) -> Result<Vec<String>>
where
    T: AsyncApduTransport + ?Sized,
{
    let mut utxo_pub_key_vec: Vec<String> = vec![];
    for utxo in utxos {
        let xpub_data = get_xpub_data_async(transport, &utxo.derive_path, false).await?;
        let derive_pub_key = public_key_from_xpub_response(&xpub_data)?;

        let mut public_key = PublicKey::from_str(derive_pub_key)?;
        public_key.compressed = true;

        utxo_pub_key_vec.push(public_key.to_string());
    }
    Ok(utxo_pub_key_vec)
}

pub fn public_key_from_xpub_response(xpub_data: &str) -> Result<&str> {
    xpub_data
        .get(..130)
        .ok_or_else(|| CoinError::GetXpubError.into())
}

/**
get xpub
*/
pub fn get_xpub_data(path: &str, verify_flag: bool) -> Result<String> {
    let select_response = send_apdu(BtcApdu::select_applet()?)?;
    ApduCheck::check_response(&select_response)?;
    let xpub_data = send_apdu(BtcApdu::get_xpub(path, verify_flag)?)?;
    ApduCheck::check_response(&xpub_data)?;
    Ok(xpub_data)
}

pub async fn get_xpub_data_async<T>(transport: &T, path: &str, verify_flag: bool) -> Result<String>
where
    T: AsyncApduTransport + ?Sized,
{
    let select_apdu = BtcApdu::select_applet()?;
    let select_response = transport.send_apdu(&select_apdu, 20).await?;
    ApduCheck::check_response(&select_response)?;

    let xpub_apdu = BtcApdu::get_xpub(path, verify_flag)?;
    let xpub_data = transport.send_apdu(&xpub_apdu, 20).await?;
    ApduCheck::check_response(&xpub_data)?;
    Ok(xpub_data)
}

/**
select btc applet
 */
pub fn select_btc_applet() -> Result<()> {
    let select_response = send_apdu(BtcApdu::select_applet()?)?;
    ApduCheck::check_response(&select_response)?;
    Ok(())
}

pub async fn select_btc_applet_async<T>(transport: &T) -> Result<()>
where
    T: AsyncApduTransport + ?Sized,
{
    let select_apdu = BtcApdu::select_applet()?;
    let select_response = transport.send_apdu(&select_apdu, 20).await?;
    ApduCheck::check_response(&select_response)?;
    Ok(())
}

/**
sign verify
*/
pub fn secp256k1_sign_verify(public: &[u8], signed: &[u8], message: &[u8]) -> Result<bool> {
    let secp = Secp256k1::new();
    //build public
    let public_obj = Secp256k1PublicKey::from_slice(public)?;
    //build message
    let hash_result = sha256_hash(message);
    let message_obj = Message::from_digest_slice(hash_result.as_ref())?;
    //build signature obj
    let mut sig_obj = Signature::from_der(signed)?;
    sig_obj.normalize_s();
    //verify
    Ok(secp
        .verify_ecdsa(&message_obj, &sig_obj, &public_obj)
        .is_ok())
}

/**
get address version
*/
pub fn get_address_version(network: Network, address: &str) -> Result<u8> {
    let version = match network {
        Network::Bitcoin => {
            if address.starts_with('1')
                || address.starts_with('3')
                || address.starts_with('D')
                || address.starts_with('A')
            {
                let address_bytes = base58::decode(address)?;
                address_bytes.as_slice()[0]
            } else if address.starts_with("bc1") {
                b'b'
            } else {
                return Err(CoinError::AddressTypeMismatch.into());
            }
        }
        Network::Testnet => {
            if address.starts_with('m') || address.starts_with('n') || address.starts_with('2') {
                let address_bytes = base58::decode(address)?;
                address_bytes.as_slice()[0]
            } else if address.starts_with("tb1") {
                b't'
            } else {
                return Err(CoinError::AddressTypeMismatch.into());
            }
        }
        _ => {
            return Err(CoinError::ImkeySdkIllegalArgument.into());
        }
    };
    Ok(version)
}

pub struct TxSignResult {
    pub signature: String,
    pub tx_hash: String,
    pub wtx_id: String,
}

#[cfg(test)]
mod test {
    use crate::common::{ensure_p2wsh_version, get_address_version};
    use bitcoin::{Network, ScriptBuf};

    #[test]
    fn p2wsh_version_checks_minimum_and_format() {
        let script =
            ScriptBuf::from_bytes(hex::decode(format!("0020{}", "11".repeat(32))).unwrap());
        for version in [
            "1.6.11",
            "1.6.9",
            "1.6.0",
            "1.+6.12",
            "1.6.4294967296",
            "",
            "1.6",
            "1.6.12-extra",
            "1.6.12.1",
            "banana",
        ] {
            assert_eq!(
                ensure_p2wsh_version(&script, version)
                    .unwrap_err()
                    .to_string(),
                "upgrade_applet",
                "{}",
                version
            );
        }
        for version in ["1.6.12", "1.6.13", "1.7.0", "1.10.0", "2.0.0"] {
            assert!(
                ensure_p2wsh_version(&script, version).is_ok(),
                "{}",
                version
            );
        }
    }

    #[test]
    fn get_address_version_test() {
        let address_version =
            get_address_version(Network::Bitcoin, "3CVD68V71no5jn2UZpLLq6hASpXu1jrByt");
        assert!(address_version.is_ok());
        assert_eq!(5, address_version.ok().unwrap());

        let address_version =
            get_address_version(Network::Bitcoin, "2CVD68V71no5jn2UZpLLq6hASpXu1jrByt");
        assert_eq!(
            format!("{}", address_version.err().unwrap()),
            "address_type_mismatch"
        );

        let address_version =
            get_address_version(Network::Testnet, "3CVD68V71no5jn2UZpLLq6hASpXu1jrByt");
        assert_eq!(
            format!("{}", address_version.err().unwrap()),
            "address_type_mismatch"
        );

        let address_version =
            get_address_version(Network::Regtest, "3CVD68V71no5jn2UZpLLq6hASpXu1jrByt");
        assert_eq!(
            format!("{}", address_version.err().unwrap()),
            "imkey_sdk_illegal_argument"
        );
    }
}
