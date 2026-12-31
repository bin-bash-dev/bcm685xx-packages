// SPDX-License-Identifier: GPL-2.0-or-later
//! Silicon Labs ZGM130S Z-Wave 700 SerialAPI probe over BCM68580 HS_UART (`/dev/ttyHS0`).
//!
//! Performs a non-destructive `FUNC_ID_ZW_GET_VERSION` (0x15) handshake using raw POSIX termios
//! (115200 8N1) and immediately closes the serial port so `ser2net` / Z-Wave JS UI can hold
//! exclusive ownership whenever TCP passthrough is enabled.

use crate::config::{now_unix_secs, ZwaveStateSnapshot};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

const SOF: u8 = 0x01;
const ACK: u8 = 0x06;
const CAN: u8 = 0x18;
const TYPE_REQ: u8 = 0x00;
const TYPE_RES: u8 = 0x01;
const FUNC_ZW_GET_VERSION: u8 = 0x15;

pub fn zwave_checksum(payload_without_sof: &[u8]) -> u8 {
    let mut c: u8 = 0xFF;
    for &b in payload_without_sof {
        c ^= b;
    }
    c
}

pub fn build_serialapi_req(func_id: u8, params: &[u8]) -> Vec<u8> {
    let len = (3 + params.len()) as u8;
    let mut frame = Vec::with_capacity(2 + len as usize);
    frame.push(SOF);
    frame.push(len);
    frame.push(TYPE_REQ);
    frame.push(func_id);
    frame.extend_from_slice(params);
    let chk = zwave_checksum(&frame[1..]);
    frame.push(chk);
    frame
}

pub fn lib_type_name(lib: u8) -> &'static str {
    match lib {
        1 => "Static Controller",
        2 => "Controller",
        3 => "Enhanced Slave",
        4 => "Slave",
        5 => "Installer",
        6 => "Routing Slave",
        7 => "Bridge Controller",
        8 => "Device Under Test",
        _ => "Unknown",
    }
}

/// Parse a `FUNC_ID_ZW_GET_VERSION` SerialAPI response frame (`SOF len 0x01 0x15 <ascii\0> <lib_type> <chk>`).
pub fn parse_get_version_frame(buf: &[u8]) -> Option<(String, u8)> {
    let pos = buf.iter().position(|&b| b == SOF)?;
    let rest = &buf[pos..];
    if rest.len() < 6 {
        return None;
    }
    let len = rest[1] as usize;
    if len < 4 || rest.len() < len + 2 {
        return None;
    }
    let expected_chk = zwave_checksum(&rest[1..1 + len]);
    if rest[1 + len] != expected_chk {
        return None;
    }
    if rest[2] != TYPE_RES || rest[3] != FUNC_ZW_GET_VERSION {
        return None;
    }
    let data = &rest[4..1 + len];
    if data.len() < 2 {
        return None;
    }
    let lib_type = data[data.len() - 1];
    let ver_bytes = &data[..data.len() - 1];
    let nul = ver_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ver_bytes.len());
    let ver = String::from_utf8_lossy(&ver_bytes[..nul]).trim().to_string();
    Some((ver, lib_type))
}

fn configure_termios_115200(fd: i32) -> std::io::Result<()> {
    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tio) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        libc::cfmakeraw(&mut tio);
        libc::cfsetispeed(&mut tio, libc::B115200);
        libc::cfsetospeed(&mut tio, libc::B115200);
        tio.c_cflag |= libc::CLOCAL | libc::CREAD | libc::CS8;
        tio.c_cflag &= !(libc::PARENB | libc::CSTOPB | libc::CRTSCTS);
        tio.c_cc[libc::VMIN] = 0;
        tio.c_cc[libc::VTIME] = 3; // 300ms read timeout
        if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        libc::tcflush(fd, libc::TCIOFLUSH);
    }
    Ok(())
}

pub fn probe_zwave(dev_path: &str, ser2net_enabled: bool, ser2net_port: u16) -> ZwaveStateSnapshot {
    let mut snap = ZwaveStateSnapshot {
        present: Path::new(dev_path).exists(),
        device: dev_path.to_string(),
        ser2net_enabled,
        ser2net_port,
        last_probe_ts: now_unix_secs(),
        ..Default::default()
    };
    if !snap.present {
        snap.last_error = format!("Device {dev_path} not found");
        return snap;
    }

    let mut file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(dev_path)
    {
        Ok(f) => f,
        Err(e) => {
            snap.last_error = format!("open failed: {e}");
            return snap;
        }
    };

    let fd = file.as_raw_fd();
    if let Err(e) = configure_termios_115200(fd) {
        snap.last_error = format!("termios failed: {e}");
        return snap;
    }

    let req = build_serialapi_req(FUNC_ZW_GET_VERSION, &[]);
    let mut rx = Vec::with_capacity(128);
    let mut tmp = [0u8; 64];

    for attempt in 0..2 {
        rx.clear();
        unsafe {
            libc::tcflush(fd, libc::TCIFLUSH);
        }
        if attempt > 0 {
            let _ = file.write_all(&[CAN]); // clear parser state on retry
            let _ = file.flush();
            std::thread::sleep(Duration::from_millis(50));
            unsafe {
                libc::tcflush(fd, libc::TCIFLUSH);
            }
        }
        let _ = file.write_all(&req);
        let _ = file.flush();

        // Accumulate across 1-byte IRQ chunks from BCM68580 HS_UART (RFL=1) until full frame arrives
        let deadline = Instant::now() + Duration::from_millis(600);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        while rx.len() < 128 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem_ms = (deadline - now).as_millis().min(200) as libc::c_int;
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc < 0 {
                break;
            }
            if rc == 0 {
                continue;
            }
            match file.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    rx.extend_from_slice(&tmp[..n]);
                    if let Some((ver, lib)) = parse_get_version_frame(&rx) {
                        let _ = file.write_all(&[ACK]);
                        let _ = file.flush();
                        snap.version = ver;
                        snap.lib_type = lib;
                        snap.lib_name = lib_type_name(lib).to_string();
                        snap.last_error.clear();
                        return snap;
                    }
                }
                Err(_) => break,
            }
        }
    }

    snap.last_error = if rx.is_empty() {
        "No SerialAPI response (check ser2net lock or ZGM130S reset)".to_string()
    } else {
        let preview: Vec<String> = rx.iter().take(16).map(|b| format!("{b:02X}")).collect();
        format!(
            "Unexpected SerialAPI bytes ({} B: {})",
            rx.len(),
            preview.join(" ")
        )
    };
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zwave_frame_roundtrip() {
        let req = build_serialapi_req(FUNC_ZW_GET_VERSION, &[]);
        assert_eq!(req, vec![0x01, 0x03, 0x00, 0x15, 0xE9]);

        // Live-captured ZGM130S response from Sony NSD-G3000T /dev/ttyHS0:
        // ACK + SOF + len(16) + RES + FUNC_ZW_GET_VERSION + "Z-Wave 7.13\0" + lib_type=7 (Bridge Controller) + chk(0x95)
        let real_resp: [u8; 19] = [
            0x06, 0x01, 0x10, 0x01, 0x15, 0x5a, 0x2d, 0x57, 0x61, 0x76, 0x65, 0x20, 0x37, 0x2e,
            0x31, 0x33, 0x00, 0x07, 0x95,
        ];
        // Verify incremental 1-byte accumulation never yields prematurely and parses on byte 19
        let mut acc = Vec::new();
        for (idx, &b) in real_resp.iter().enumerate() {
            acc.push(b);
            if idx + 1 < real_resp.len() {
                assert!(parse_get_version_frame(&acc).is_none());
            } else {
                let parsed = parse_get_version_frame(&acc).expect("valid version frame");
                assert_eq!(parsed.0, "Z-Wave 7.13");
                assert_eq!(parsed.1, 7);
                assert_eq!(lib_type_name(parsed.1), "Bridge Controller");
            }
        }
    }
}
