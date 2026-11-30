use super::error::HidError;
use crate::message::send_apdu;
use crate::Result;
use anyhow::{anyhow, ensure};
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use hidapi::{HidApi, HidDevice};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
lazy_static! {
    pub static ref HID_API: Mutex<HidApi> =
        Mutex::new(HidApi::new().expect("hid_initialization_error"));
    pub static ref HID_DEVICE: Mutex<Vec<HidDevice>> = Mutex::new(vec![]);
}

const DEV_VID: u16 = 0x096e;
const DEV_PID: u16 = 0x0891;
const REPORT_SIZE: usize = 64;
const CHANNEL: [u8; 4] = [0, 0, 0, 1];
const FIRST_HEADER_LEN: usize = 7;
const CONT_HEADER_LEN: usize = 5;
const MAX_CONT_REPORTS: usize = u8::MAX as usize + 1;
const MAX_MESSAGE_LEN: usize =
    REPORT_SIZE - FIRST_HEADER_LEN + MAX_CONT_REPORTS * (REPORT_SIZE - CONT_HEADER_LEN);

pub fn hid_send(apdu: &String, timeout: i32) -> Result<String> {
    let devices = HID_DEVICE.lock();
    let device = devices
        .first()
        .ok_or(HidError::DeviceConnectInterfaceNotCalled)?;
    let timeout_ms = timeout
        .checked_mul(1000)
        .filter(|ms| *ms >= 0)
        .ok_or_else(|| anyhow!("invalid HID response timeout: {} seconds", timeout))?;
    send_device_message(device, &hex::decode(apdu)?)?;
    let response = read_device_response(timeout_ms, |buf, remaining_ms| {
        Ok(device.read_timeout(buf, remaining_ms)?)
    })?;
    Ok(hex::encode_upper(response))
}

fn first_write_read_device_response(device: &HidDevice) -> Result<()> {
    let command = [0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0x00, 0x00];
    ensure!(
        device.write(&command)? >= command.len(),
        "incomplete HID handshake write"
    );
    let mut buf = [0; REPORT_SIZE];
    if device.read_timeout(&mut buf, 300_000)? == 0 {
        return Err(HidError::DeviceDataReadTimeOut.into());
    }
    Ok(())
}

fn read_device_response(
    timeout_ms: i32,
    mut read_report: impl FnMut(&mut [u8], i32) -> Result<usize>,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut buf = [0; REPORT_SIZE];
    let first_len = read_report(&mut buf, timeout_ms)?;
    if first_len == 0 {
        return Err(HidError::DeviceDataReadTimeOut.into());
    }
    ensure!(
        (FIRST_HEADER_LEN..=REPORT_SIZE).contains(&first_len),
        "invalid HID initial report length: {}",
        first_len
    );
    let msg_len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
    ensure!(
        msg_len <= MAX_MESSAGE_LEN,
        "invalid HID payload length: {}",
        msg_len
    );
    let channel = [buf[0], buf[1], buf[2], buf[3]];
    let first_end = first_len.min(FIRST_HEADER_LEN + msg_len);
    ensure!(
        first_len == REPORT_SIZE || first_end == FIRST_HEADER_LEN + msg_len,
        "truncated HID initial report"
    );

    let mut data = Vec::with_capacity(msg_len);
    data.extend_from_slice(&buf[FIRST_HEADER_LEN..first_end]);
    let mut sequence = 0;
    while data.len() < msg_len {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HidError::DeviceDataReadTimeOut.into());
        }
        // Round up so a positive sub-millisecond remainder still allows a read.
        let remaining_ms = ((remaining.as_nanos() + 999_999) / 1_000_000) as i32;
        let report_len = read_report(&mut buf, remaining_ms)?;
        if report_len == 0 {
            return Err(HidError::DeviceDataReadTimeOut.into());
        }
        ensure!(
            (CONT_HEADER_LEN..=REPORT_SIZE).contains(&report_len)
                && buf[..4] == channel
                && buf[4] as usize == sequence,
            "invalid HID continuation report at sequence {}",
            sequence
        );
        let take = (msg_len - data.len()).min(REPORT_SIZE - CONT_HEADER_LEN);
        ensure!(
            report_len >= CONT_HEADER_LEN + take,
            "truncated HID continuation report"
        );
        data.extend_from_slice(&buf[CONT_HEADER_LEN..CONT_HEADER_LEN + take]);
        sequence += 1;
    }
    Ok(data)
}

fn write_device_message(
    msg: &[u8],
    mut write_report: impl FnMut(&[u8]) -> Result<usize>,
) -> Result<()> {
    ensure!(
        msg.len() <= MAX_MESSAGE_LEN,
        "HID payload too large: {}",
        msg.len()
    );
    // Leading report ID for hidapi writes. Windows may pad short reports and return the padded size.
    let mut report = [0; REPORT_SIZE + 1];
    report[1..5].copy_from_slice(&CHANNEL);
    report[5] = 0x83;
    report[6..8].copy_from_slice(&(msg.len() as u16).to_be_bytes());
    let first_len = msg.len().min(REPORT_SIZE - FIRST_HEADER_LEN);
    report[8..8 + first_len].copy_from_slice(&msg[..first_len]);
    ensure!(
        write_report(&report[..8 + first_len])? >= 8 + first_len,
        "incomplete HID initial write"
    );

    for (sequence, chunk) in msg[first_len..]
        .chunks(REPORT_SIZE - CONT_HEADER_LEN)
        .enumerate()
    {
        report[5] = sequence as u8;
        report[6..6 + chunk.len()].copy_from_slice(chunk);
        ensure!(
            write_report(&report[..6 + chunk.len()])? >= 6 + chunk.len(),
            "incomplete HID continuation write"
        );
    }
    Ok(())
}

fn send_device_message(device: &HidDevice, msg: &[u8]) -> Result<()> {
    write_device_message(msg, |report| Ok(device.write(report)?))
}

pub fn hid_connect(_device_model_name: &str) -> Result<()> {
    //get hid initialization obj
    let hid_api = HID_API.lock();

    //connect device
    match hid_api.open(DEV_VID, DEV_PID) {
        Ok(hid_device) => {
            // println!("device connected!!!");
            first_write_read_device_response(&hid_device)?;
            drop(hid_api);
            let mut hid_device_obj = HID_DEVICE.lock();
            *hid_device_obj = vec![hid_device];
            drop(hid_device_obj);
            send_apdu("00A40400".to_string())?;
            return Ok(());
        }
        Err(err) => {
            // println!("device connect failed : {}", err);
            drop(hid_api);
            //Check if the connection is normal
            match send_apdu("00A40400".to_string()) {
                Ok(_apdu_res) => {
                    return Ok(());
                }
                Err(_err) => {
                    return Err(err.into());
                }
            }
        }
    };
}

#[cfg(test)]
mod test {
    use crate::hid_api::hid_connect;
    use crate::message::send_apdu;

    use super::{read_device_response, write_device_message, HidError};

    #[test]
    fn hid_reports_round_trip_across_size_boundaries() {
        for size in [0, 1, 57, 58, 116, 117, 255, 256, 258, 512] {
            let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let mut reports = Vec::new();
            write_device_message(&payload, |report| {
                reports.push(report[1..].to_vec());
                Ok(report.len())
            })
            .unwrap();
            assert_eq!(&reports[0][5..7], &(size as u16).to_be_bytes());
            let mut reports = reports.into_iter();
            let received = read_device_response(50, |buf, ms| {
                assert!((1..=50).contains(&ms));
                let report = reports.next().unwrap();
                buf[..report.len()].copy_from_slice(&report);
                Ok(report.len())
            })
            .unwrap();
            assert_eq!(received, payload);
            assert!(reports.next().is_none());
        }
    }

    #[test]
    fn hid_reports_reject_timeout_truncation_and_wrong_sequence() {
        let timeout = read_device_response(50, |_, _| Ok(0)).unwrap_err();
        assert_eq!(
            timeout.downcast_ref::<HidError>(),
            Some(&HidError::DeviceDataReadTimeOut)
        );

        let mut calls = 0;
        let timeout = read_device_response(50, |buf, _| {
            calls += 1;
            buf[6] = 58;
            Ok(if calls == 1 { 64 } else { 0 })
        })
        .unwrap_err();
        assert_eq!(
            timeout.downcast_ref::<HidError>(),
            Some(&HidError::DeviceDataReadTimeOut)
        );

        for (reported, sequence) in [(5, 0), (6, 1)] {
            let mut calls = 0;
            assert!(read_device_response(50, |buf, _| {
                calls += 1;
                buf[6] = 58;
                buf[4] = if calls == 1 { 0x83 } else { sequence };
                Ok(if calls == 1 { 64 } else { reported })
            })
            .is_err());
        }
        assert!(write_device_message(&[1], |report| Ok(report.len() - 1)).is_err());
        write_device_message(&[1], |_| Ok(65)).unwrap();
    }

    #[test]
    fn hid_test() {
        let connect_result = hid_connect("imKey Pro");
        match connect_result {
            Ok(()) => {
                assert!(send_apdu("00A4040000".to_string()).is_ok());
                assert!(send_apdu("00A404007500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100".to_string()).is_ok())
            }
            Err(err) => println!("{}", err),
        }
    }

    #[test]
    fn hid_connect_test() {
        //device is empty test
        assert!(send_apdu("00A4040000".to_string()).is_err());

        //Test equipment has been connected and connected again
        let connect_result = hid_connect("imKey Pro");
        if connect_result.is_ok() {
            assert!(hid_connect("imKey Pro").is_ok());
        }
    }

    #[test]
    #[ignore]
    fn hid_device_is_empty_test() {
        assert!(send_apdu("00A4040000".to_string()).is_err()); //same test in hid_connect_test
    }
}
