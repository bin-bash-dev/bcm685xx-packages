// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust Linux Raw HCI (`AF_BLUETOOTH`, `BTPROTO_HCI`) passive LE scanner +
//! Xiaomi MiBeacon (`0xFE95`, v2–v5 AES-128-CCM) & BTHome v2 (`0xFCD2`) decoder.
//!
//! Directly drives the onboard BCM20703A2 Bluetooth 4.2 adapter (`hci0`) on the
//! Sony NSD-G3000T with zero D-Bus or external Bluetooth library dependencies.

use aes::Aes128;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U12, U4};
use ccm::Ccm;

use crate::config::{now_unix_secs, BleDeviceState, RuntimeConfig, RuntimeState};
use crate::hw;
use crate::matter_node::MAX_BLE_BRIDGE_SLOTS;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

type Aes128Ccm4 = Ccm<Aes128, U4, U12>;

const AF_BLUETOOTH: libc::c_int = 31;
const BTPROTO_HCI: libc::c_int = 1;
const SOL_HCI: libc::c_int = 0;
const HCI_FILTER: libc::c_int = 2;

// HCI ioctl request codes (from <bluetooth/hci.h>)
const HCIDEVUP: libc::c_ulong = 0x4004_48c9;

// HCI packet indicators
const HCI_COMMAND_PKT: u8 = 0x01;
const HCI_EVENT_PKT: u8 = 0x04;
const EVT_LE_META_EVENT: u8 = 0x3E;

// LE HCI opcodes (OGF=0x08)
const OCF_LE_SET_SCAN_PARAMS: u16 = (0x08 << 10) | 0x000B;
const OCF_LE_SET_SCAN_ENABLE: u16 = (0x08 << 10) | 0x000C;

#[repr(C)]
struct SockAddrHci {
    hci_family: u16,
    hci_dev: u16,
    hci_channel: u16,
}

#[repr(C)]
struct HciFilter {
    type_mask: u32,
    event_mask: [u32; 2],
    opcode: u16,
}

#[derive(Debug, Clone, Default)]
pub struct DecodedReading {
    pub protocol: &'static str,
    pub product_id: u16,
    pub is_mesh: bool,
    pub encrypted: bool,
    pub decrypted: bool,
    pub temp_c: Option<f32>,
    pub humidity_pct: Option<f32>,
    pub battery_pct: Option<u8>,
    pub illuminance_lux: Option<u32>,
    pub contact_open: Option<bool>,
    pub motion: Option<bool>,
    pub last_event: Option<String>,
}

pub fn format_mac_le(mac_le: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac_le[5], mac_le[4], mac_le[3], mac_le[2], mac_le[1], mac_le[0]
    )
}

pub fn parse_hex_key16(hex_str: &str) -> Option<[u8; 16]> {
    let clean: String = hex_str
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if clean.len() != 32 {
        return None;
    }
    let mut key = [0u8; 16];
    for i in 0..16 {
        key[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(key)
}

pub fn xiaomi_model_name(pid: u16, is_mesh: bool) -> String {
    match pid {
        0x055B => "LYWSD03MMC (Mi Temp/Humid 2)".into(),
        0x01AA => "LYWSDCGQ (Mi Temp/Humid)".into(),
        0x045B => "LYWSD02MMC (Mi Clock Temp)".into(),
        0x0576 => "CGD1 (Qingping Alarm Temp)".into(),
        0x0347 => "CGG1 (Qingping E-Ink Temp)".into(),
        0x0B48 => "CGG1-M (Qingping Temp)".into(),
        0x098B => "MCCGQ02HL (Mi Door/Window 2)".into(),
        0x0A8D => "RTCGQ02LM (Mi Motion 2)".into(),
        0x069E => "SJWS01LM (Mi Water Leak)".into(),
        0x03BC => "GCLS002 (Mi Light Sensor)".into(),
        0x0098 => "HHCCJCY01 (Mi Flora)".into(),
        0x1203 => "XMWSDJ04MMC (Mi Temp 3)".into(),
        0x2832 => "MJWSD05MMC (Mi Temp 3 Mini)".into(),
        _ if is_mesh => format!("Xiaomi Mesh 0x{pid:04X}"),
        _ => format!("MiBeacon 0x{pid:04X}"),
    }
}

/// Extract 16-bit Service Data AD structures (`type == 0x16`) from a BLE advertising payload.
pub fn extract_service_data(ad: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < ad.len() {
        let len = ad[i] as usize;
        if len == 0 || i + 1 + len > ad.len() {
            break;
        }
        let ad_type = ad[i + 1];
        let body = &ad[i + 2..i + 1 + len];
        if ad_type == 0x16 && body.len() >= 2 {
            let uuid = u16::from_le_bytes([body[0], body[1]]);
            out.push((uuid, body[2..].to_vec()));
        }
        i += 1 + len;
    }
    out
}

/// Parse an HCI LE Meta Event (`0x04, 0x3E, ...`) into `(mac_le, rssi, service_data_list)`.
pub fn parse_hci_le_adv_packet(pkt: &[u8]) -> Vec<([u8; 6], i16, Vec<(u16, Vec<u8>)>)> {
    if pkt.len() < 5 || pkt[0] != HCI_EVENT_PKT || pkt[1] != EVT_LE_META_EVENT {
        return Vec::new();
    }
    let plen = pkt[2] as usize;
    if plen == 0 || 3 + plen > pkt.len() {
        return Vec::new();
    }
    let body = &pkt[3..3 + plen];
    let subevent = body[0];
    let mut out = Vec::new();

    match subevent {
        // LE Advertising Report (0x02)
        0x02 if body.len() >= 2 => {
            let num = body[1] as usize;
            let mut pos = 2usize;
            for _ in 0..num {
                if pos + 9 > body.len() {
                    break;
                }
                let addr_le = &body[pos + 2..pos + 8];
                let dlen = body[pos + 8] as usize;
                let dstart = pos + 9;
                let dend = dstart + dlen;
                if dend >= body.len() {
                    break;
                }
                let svcs = extract_service_data(&body[dstart..dend]);
                let rssi = (body[dend] as i8) as i16;
                if !svcs.is_empty() {
                    if let Ok(mac_le) = <[u8; 6]>::try_from(addr_le) {
                        out.push((mac_le, rssi, svcs));
                    }
                }
                pos = dend + 1;
            }
        }
        // LE Extended Advertising Report (0x0D)
        0x0D if body.len() >= 2 => {
            let num = body[1] as usize;
            let mut pos = 2usize;
            for _ in 0..num {
                if pos + 24 > body.len() {
                    break;
                }
                let addr_le = &body[pos + 3..pos + 9];
                let rssi = (body[pos + 13] as i8) as i16;
                let dlen = body[pos + 23] as usize;
                let dstart = pos + 24;
                let dend = dstart + dlen;
                if dend > body.len() {
                    break;
                }
                let svcs = extract_service_data(&body[dstart..dend]);
                if !svcs.is_empty() {
                    if let Ok(mac_le) = <[u8; 6]>::try_from(addr_le) {
                        out.push((mac_le, rssi, svcs));
                    }
                }
                pos = dend;
            }
        }
        _ => {}
    }
    out
}

/// Decrypt Xiaomi MiBeacon v4/v5 ciphertext with AES-128-CCM (12-byte nonce, 4-byte MIC, AAD=[0x11]).
pub fn decrypt_mibeacon_v45(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    mic: &[u8; 4],
) -> Option<Vec<u8>> {
    let cipher = Aes128Ccm4::new_from_slice(key).ok()?;
    let mut buf = ciphertext.to_vec();
    let tag = ccm::Tag::<U4>::try_from(mic.as_slice()).ok()?;
    let nonce_arr = ccm::Nonce::<U12>::try_from(nonce.as_slice()).ok()?;
    cipher
        .decrypt_inout_detached(&nonce_arr, &[0x11], buf.as_mut_slice().into(), &tag)
        .ok()?;
    Some(buf)
}

fn decode_mibeacon_objects(mut objs: &[u8], out: &mut DecodedReading) {
    while objs.len() >= 3 {
        let obj_id = u16::from_le_bytes([objs[0], objs[1]]);
        let obj_len = objs[2] as usize;
        if 3 + obj_len > objs.len() {
            break;
        }
        let val = &objs[3..3 + obj_len];
        match (obj_id, obj_len) {
            (0x1004, 2) => {
                let raw = i16::from_le_bytes([val[0], val[1]]);
                out.temp_c = Some(raw as f32 / 10.0);
            }
            (0x1006, 2) => {
                let raw = u16::from_le_bytes([val[0], val[1]]);
                out.humidity_pct = Some(raw as f32 / 10.0);
            }
            (0x100D, 4) => {
                let t = i16::from_le_bytes([val[0], val[1]]);
                let h = u16::from_le_bytes([val[2], val[3]]);
                out.temp_c = Some(t as f32 / 10.0);
                out.humidity_pct = Some(h as f32 / 10.0);
            }
            (0x100A, 1) => {
                out.battery_pct = Some(val[0].min(100));
            }
            (0x1007, 3) => {
                let lux = (val[0] as u32) | ((val[1] as u32) << 8) | ((val[2] as u32) << 16);
                out.illuminance_lux = Some(lux);
            }
            (0x1019, 1) => {
                out.contact_open = Some(val[0] != 0);
            }
            (0x000F, 3) => {
                let lux = (val[0] as u32) | ((val[1] as u32) << 8) | ((val[2] as u32) << 16);
                out.motion = Some(true);
                out.illuminance_lux = Some(lux);
            }
            (0x100F, 1) => {
                out.motion = Some(val[0] != 0);
            }
            (0x1001, 3) => {
                let btn = u16::from_le_bytes([val[0], val[1]]);
                let kind = match val[2] {
                    0 => "single",
                    1 => "double",
                    2 => "long",
                    _ => "press",
                };
                out.last_event = Some(format!("btn{btn}:{kind}"));
            }
            _ => {}
        }
        objs = &objs[3 + obj_len..];
    }
}

/// Decode a Xiaomi MiBeacon (`0xFE95`) service data payload.
pub fn decode_mibeacon(
    data: &[u8],
    adv_mac_le: &[u8; 6],
    bindkey: Option<&[u8; 16]>,
) -> Option<([u8; 6], DecodedReading)> {
    if data.len() < 5 {
        return None;
    }
    let frame_ctrl = u16::from_le_bytes([data[0], data[1]]);
    let product_id = u16::from_le_bytes([data[2], data[3]]);
    let frame_cnt = data[4];
    let version = (frame_ctrl >> 12) & 0x0F;
    if !(2..=5).contains(&version) {
        return None;
    }
    let is_encrypted = (frame_ctrl & 0x0008) != 0;
    let has_mac = (frame_ctrl & 0x0010) != 0;
    let has_cap = (frame_ctrl & 0x0020) != 0;
    let has_obj = (frame_ctrl & 0x0040) != 0;
    let is_mesh = (frame_ctrl & 0x0080) != 0;

    let mut pos = 5usize;
    let mut mac_le = *adv_mac_le;
    if has_mac {
        if pos + 6 > data.len() {
            return None;
        }
        mac_le.copy_from_slice(&data[pos..pos + 6]);
        pos += 6;
    }
    if has_cap {
        if pos >= data.len() {
            return None;
        }
        let cap = data[pos];
        pos += 1;
        if (cap & 0x20) != 0 {
            if pos + 2 > data.len() {
                return None;
            }
            pos += 2;
        }
    }

    let mut reading = DecodedReading {
        protocol: if is_mesh { "MiBeacon-Mesh" } else { "MiBeacon" },
        product_id,
        is_mesh,
        encrypted: is_encrypted,
        decrypted: !is_encrypted,
        ..Default::default()
    };

    if has_obj && pos < data.len() {
        let payload = &data[pos..];
        if !is_encrypted {
            decode_mibeacon_objects(payload, &mut reading);
        } else if version >= 4 && payload.len() >= 8 {
            if let Some(key) = bindkey {
                let ct_len = payload.len() - 7;
                let ct = &payload[..ct_len];
                let ext_cnt = &payload[ct_len..ct_len + 3];
                let mic: [u8; 4] = payload[ct_len + 3..ct_len + 7].try_into().ok()?;
                let mut nonce = [0u8; 12];
                nonce[0..6].copy_from_slice(&mac_le);
                nonce[6] = data[2];
                nonce[7] = data[3];
                nonce[8] = frame_cnt;
                nonce[9..12].copy_from_slice(ext_cnt);
                if let Some(pt) = decrypt_mibeacon_v45(key, &nonce, ct, &mic) {
                    reading.decrypted = true;
                    decode_mibeacon_objects(&pt, &mut reading);
                }
            }
        }
    }

    Some((mac_le, reading))
}

/// Decode an unencrypted BTHome v2 (`0xFCD2`) service data payload (open smart-home standard).
pub fn decode_bthome_v2(data: &[u8]) -> Option<DecodedReading> {
    if data.len() < 2 {
        return None;
    }
    let info = data[0];
    let version = (info >> 5) & 0x07;
    let encrypted = (info & 0x01) != 0;
    if version != 2 {
        return None;
    }
    let mut reading = DecodedReading {
        protocol: "BTHome-v2",
        product_id: 0xFCD2,
        encrypted,
        decrypted: !encrypted,
        ..Default::default()
    };
    if encrypted {
        return Some(reading);
    }

    let mut i = 1usize;
    while i < data.len() {
        let obj = data[i];
        i += 1;
        match obj {
            0x00 if i < data.len() => i += 1, // packet id
            0x01 if i < data.len() => {
                reading.battery_pct = Some(data[i].min(100));
                i += 1;
            }
            0x02 if i + 2 <= data.len() => {
                let raw = i16::from_le_bytes([data[i], data[i + 1]]);
                reading.temp_c = Some(raw as f32 * 0.01);
                i += 2;
            }
            0x03 if i + 2 <= data.len() => {
                let raw = u16::from_le_bytes([data[i], data[i + 1]]);
                reading.humidity_pct = Some(raw as f32 * 0.01);
                i += 2;
            }
            0x2E if i < data.len() => {
                reading.humidity_pct = Some(data[i] as f32);
                i += 1;
            }
            0x45 if i + 2 <= data.len() => {
                let raw = i16::from_le_bytes([data[i], data[i + 1]]);
                reading.temp_c = Some(raw as f32 * 0.1);
                i += 2;
            }
            0x21 if i < data.len() => {
                reading.motion = Some(data[i] != 0);
                i += 1;
            }
            0x1A | 0x2D if i < data.len() => {
                reading.contact_open = Some(data[i] != 0);
                i += 1;
            }
            _ => break,
        }
    }
    Some(reading)
}

fn send_hci_cmd(fd: libc::c_int, opcode: u16, params: &[u8]) {
    let mut pkt = Vec::with_capacity(4 + params.len());
    pkt.push(HCI_COMMAND_PKT);
    pkt.extend_from_slice(&opcode.to_le_bytes());
    pkt.push(params.len() as u8);
    pkt.extend_from_slice(params);
    unsafe {
        let _ = libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len());
    }
}

fn open_hci_scanner(hci_idx: u16) -> Result<libc::c_int, String> {
    unsafe {
        let fd = libc::socket(AF_BLUETOOTH, libc::SOCK_RAW | libc::SOCK_CLOEXEC, BTPROTO_HCI);
        if fd < 0 {
            return Err(format!("socket(AF_BLUETOOTH) failed: {}", std::io::Error::last_os_error()));
        }
        // Best-effort bring interface up (ignore EALREADY)
        let _ = libc::ioctl(fd, HCIDEVUP as _, hci_idx as libc::c_ulong);

        let addr = SockAddrHci {
            hci_family: AF_BLUETOOTH as u16,
            hci_dev: hci_idx,
            hci_channel: 0,
        };
        if libc::bind(
            fd,
            &addr as *const SockAddrHci as *const libc::sockaddr,
            std::mem::size_of::<SockAddrHci>() as libc::socklen_t,
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("bind(hci{hci_idx}) failed: {err}"));
        }

        let mut flt = HciFilter {
            type_mask: 1u32 << HCI_EVENT_PKT,
            event_mask: [0, 0],
            opcode: 0,
        };
        let ev = EVT_LE_META_EVENT as usize;
        flt.event_mask[ev / 32] |= 1u32 << (ev % 32);
        let _ = libc::setsockopt(
            fd,
            SOL_HCI,
            HCI_FILTER,
            &flt as *const HciFilter as *const libc::c_void,
            std::mem::size_of::<HciFilter>() as libc::socklen_t,
        );

        // Passive LE scan: type=0x00 (passive), interval=0x0060 (60ms), window=0x0030 (30ms),
        // own_addr_type=0x00 (public), filter_policy=0x00 (accept all)
        send_hci_cmd(fd, OCF_LE_SET_SCAN_PARAMS, &[0x00, 0x60, 0x00, 0x30, 0x00, 0x00, 0x00]);
        std::thread::sleep(std::time::Duration::from_millis(20));
        // Enable LE scan, filter_duplicates=0x00
        send_hci_cmd(fd, OCF_LE_SET_SCAN_ENABLE, &[0x01, 0x00]);
        Ok(fd)
    }
}

pub fn run_ble_thread(
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
    stop: Arc<AtomicBool>,
) {
    let hci_name = format!("hci{}", cfg.ble_hci_index);

    // Pre-populate configured bindkeys & Matter bridge slots (0..MAX_BLE_BRIDGE_SLOTS)
    let mut key_map: HashMap<String, ([u8; 16], String)> = HashMap::new();
    let mut slot_map: HashMap<String, usize> = HashMap::new();
    let mut name_map: HashMap<String, String> = HashMap::new();
    let mut next_slot = 0usize;

    for dev in &cfg.ble_devices {
        let mac = dev.mac.trim().to_uppercase();
        if mac.is_empty() {
            continue;
        }
        if !dev.name.trim().is_empty() {
            name_map.insert(mac.clone(), dev.name.trim().to_string());
        }
        if let Some(k) = parse_hex_key16(&dev.bindkey) {
            key_map.insert(mac.clone(), (k, dev.name.trim().to_string()));
        }
        if dev.bridge_matter && next_slot < MAX_BLE_BRIDGE_SLOTS {
            slot_map.insert(mac.clone(), next_slot);
            next_slot += 1;
        }
    }

    if let Ok(mut s) = state.write() {
        s.ble.enabled = true;
        s.ble.hci_dev = hci_name.clone();
        for (mac, &slot) in &slot_map {
            let label = name_map
                .get(mac)
                .cloned()
                .unwrap_or_else(|| format!("BLE {}", &mac[mac.len().saturating_sub(5)..]));
            s.ble.devices.insert(
                mac.clone(),
                BleDeviceState {
                    mac: mac.clone(),
                    name: label,
                    model: "Configured BLE Sensor".into(),
                    protocol: "MiBeacon".into(),
                    has_bindkey: key_map.contains_key(mac),
                    bridge_slot: Some(slot),
                    ..Default::default()
                },
            );
        }
    }

    let fd = match open_hci_scanner(cfg.ble_hci_index) {
        Ok(fd) => {
            log::info!("BLE passive HCI scanner active on {hci_name}");
            if let Ok(mut s) = state.write() {
                s.ble.hci_up = true;
                s.ble.last_error.clear();
            }
            if cfg.panel_leds {
                let night = state.read().map(|s| s.router_hw.night_mode).unwrap_or(false);
                if !night {
                    hw::set_led("blue:ble", true);
                }
            }
            fd
        }
        Err(e) => {
            log::warn!("BLE scanner unavailable on {hci_name}: {e}");
            if let Ok(mut s) = state.write() {
                s.ble.hci_up = false;
                s.ble.last_error = e;
            }
            return;
        }
    };

    let mut buf = [0u8; 512];
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };

    while !stop.load(Ordering::Relaxed) {
        let rc = unsafe { libc::poll(&mut pfd, 1, 500) };
        if rc <= 0 {
            continue;
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            continue;
        }

        let reports = parse_hci_le_adv_packet(&buf[..n as usize]);
        if reports.is_empty() {
            continue;
        }
        let now = now_unix_secs();

        if let Ok(mut s) = state.write() {
            for (adv_mac, rssi, svcs) in reports {
                s.ble.packets_total = s.ble.packets_total.saturating_add(1);
                for (uuid, payload) in svcs {
                    let parsed = match uuid {
                        0xFE95 => {
                            let adv_mac_str = format_mac_le(&adv_mac);
                            let key_opt = key_map.get(&adv_mac_str).map(|(k, _)| k);
                            let r = decode_mibeacon(&payload, &adv_mac, key_opt);
                            if let Some((ref real_mac_le, _)) = r {
                                let real_mac_str = format_mac_le(real_mac_le);
                                if key_opt.is_none() && real_mac_str != adv_mac_str {
                                    if let Some((k, _)) = key_map.get(&real_mac_str) {
                                        decode_mibeacon(&payload, &adv_mac, Some(k))
                                    } else {
                                        r
                                    }
                                } else {
                                    r
                                }
                            } else {
                                None
                            }
                        }
                        0xFCD2 => decode_bthome_v2(&payload).map(|r| (adv_mac, r)),
                        _ => None,
                    };

                    let Some((mac_le, rd)) = parsed else {
                        continue;
                    };
                    let mac_str = format_mac_le(&mac_le);

                    if rd.protocol.starts_with("MiBeacon") {
                        s.ble.mibeacon_total = s.ble.mibeacon_total.saturating_add(1);
                        if rd.encrypted {
                            if rd.decrypted {
                                s.ble.mibeacon_decrypted =
                                    s.ble.mibeacon_decrypted.saturating_add(1);
                            } else {
                                s.ble.mibeacon_key_missing =
                                    s.ble.mibeacon_key_missing.saturating_add(1);
                            }
                        }
                    } else if rd.protocol == "BTHome-v2" {
                        s.ble.bthome_total = s.ble.bthome_total.saturating_add(1);
                    }

                    // Cap table size to 64 discovered devices to bound RAM strictly
                    if !s.ble.devices.contains_key(&mac_str) && s.ble.devices.len() >= 64 {
                        continue;
                    }

                    let default_model = if rd.protocol.starts_with("MiBeacon") {
                        xiaomi_model_name(rd.product_id, rd.is_mesh)
                    } else {
                        "BTHome v2 Sensor".into()
                    };
                    let default_name = name_map.get(&mac_str).cloned().unwrap_or_else(|| {
                        format!(
                            "{} {}",
                            default_model.split(' ').next().unwrap_or("BLE"),
                            &mac_str[mac_str.len().saturating_sub(5)..]
                        )
                    });

                    let entry = s
                        .ble
                        .devices
                        .entry(mac_str.clone())
                        .or_insert_with(|| BleDeviceState {
                            mac: mac_str.clone(),
                            name: default_name.clone(),
                            model: default_model.clone(),
                            protocol: rd.protocol.to_string(),
                            product_id: rd.product_id,
                            has_bindkey: key_map.contains_key(&mac_str),
                            bridge_slot: slot_map.get(&mac_str).copied(),
                            ..Default::default()
                        });

                    entry.model = default_model;
                    entry.protocol = rd.protocol.to_string();
                    entry.product_id = rd.product_id;
                    entry.rssi = rssi;
                    entry.encrypted = rd.encrypted;
                    entry.decrypted = rd.decrypted;
                    entry.has_bindkey = key_map.contains_key(&mac_str);
                    if let Some(t) = rd.temp_c {
                        entry.temp_c = Some(t);
                    }
                    if let Some(h) = rd.humidity_pct {
                        entry.humidity_pct = Some(h);
                    }
                    if let Some(b) = rd.battery_pct {
                        entry.battery_pct = Some(b);
                    }
                    if let Some(l) = rd.illuminance_lux {
                        entry.illuminance_lux = Some(l);
                    }
                    if let Some(c) = rd.contact_open {
                        entry.contact_open = Some(c);
                    }
                    if let Some(m) = rd.motion {
                        entry.motion = Some(m);
                    }
                    if let Some(ev) = rd.last_event {
                        entry.last_event = Some(ev);
                    }
                    entry.packets = entry.packets.saturating_add(1);
                    entry.last_seen_ts = now;
                }
            }
        }
    }

    send_hci_cmd(fd, OCF_LE_SET_SCAN_ENABLE, &[0x00, 0x00]);
    unsafe {
        libc::close(fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccm::aead::AeadInOut;

    #[test]
    fn test_mibeacon_v5_aes_ccm_roundtrip_temp_humid() {
        let key: [u8; 16] = [
            0x23, 0x1d, 0x39, 0xc1, 0xd7, 0xcc, 0x1a, 0xb1,
            0xae, 0xe2, 0x24, 0xcd, 0x09, 0x6d, 0xb9, 0x32,
        ];
        let mac_le: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0xC1, 0xA4];
        let pid: u16 = 0x055B; // LYWSD03MMC
        let frame_cnt: u8 = 0x42;
        let ext_cnt: [u8; 3] = [0x01, 0x00, 0x00];

        // Plaintext MiBeacon object: 0x100D (Temp + Humid), len=4, 24.6C (246), 55.2% (552)
        let mut pt = vec![0x0D, 0x10, 0x04, 246, 0, 0x28, 0x02];
        let mut nonce = [0u8; 12];
        nonce[0..6].copy_from_slice(&mac_le);
        nonce[6..8].copy_from_slice(&pid.to_le_bytes());
        nonce[8] = frame_cnt;
        nonce[9..12].copy_from_slice(&ext_cnt);

        let cipher = Aes128Ccm4::new_from_slice(&key).unwrap();
        let nonce_arr = ccm::Nonce::<U12>::try_from(nonce.as_slice()).unwrap();
        let tag = cipher
            .encrypt_inout_detached(&nonce_arr, &[0x11], pt.as_mut_slice().into())
            .unwrap();

        // Build full 0xFE95 frame: v5 (0x5000) | has_obj (0x40) | has_mac (0x10) | encrypted (0x08) = 0x5058
        let mut frame = Vec::new();
        frame.extend_from_slice(&0x5058u16.to_le_bytes());
        frame.extend_from_slice(&pid.to_le_bytes());
        frame.push(frame_cnt);
        frame.extend_from_slice(&mac_le);
        frame.extend_from_slice(&pt);
        frame.extend_from_slice(&ext_cnt);
        frame.extend_from_slice(tag.as_slice());

        let (dec_mac, rd) = decode_mibeacon(&frame, &[0; 6], Some(&key)).expect("decode ok");
        assert_eq!(format_mac_le(&dec_mac), "A4:C1:33:44:55:66");
        assert!(rd.encrypted && rd.decrypted);
        assert_eq!(rd.temp_c, Some(24.6));
        assert_eq!(rd.humidity_pct, Some(55.2));
    }

    #[test]
    fn test_bthome_v2_decode() {
        // v2 unencrypted (0x40), battery 88%, temp 23.45C (2345 = 0x0929), humid 48.10% (4810 = 0x12CA)
        let data = [0x40, 0x01, 88, 0x02, 0x29, 0x09, 0x03, 0xCA, 0x12];
        let rd = decode_bthome_v2(&data).expect("bthome ok");
        assert_eq!(rd.battery_pct, Some(88));
        assert!((rd.temp_c.unwrap() - 23.45).abs() < 0.01);
        assert!((rd.humidity_pct.unwrap() - 48.10).abs() < 0.01);
    }

    #[test]
    fn test_hci_le_adv_mibeacon_v5_mesh_packet() {
        // Real HCI LE Advertising Report packet structure (0x04 0x3E 0x20 0x02 ...) with -68 dBm (0xBC)
        let pkt: [u8; 35] = [
            0x04, 0x3e, 0x20, 0x02, 0x01, 0x00, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x14,
            0x02, 0x01, 0x06, 0x10, 0x16, 0x95, 0xfe, 0x90, 0x54, 0x01, 0x54, 0x00, 0x66, 0x55,
            0x44, 0x33, 0x22, 0x11, 0x0e, 0x00, 0xbc,
        ];
        let reps = parse_hci_le_adv_packet(&pkt);
        assert_eq!(reps.len(), 1);
        let (mac, rssi, svcs) = &reps[0];
        assert_eq!(format_mac_le(mac), "11:22:33:44:55:66");
        assert_eq!(*rssi, -68);
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].0, 0xFE95);
        let (_, rd) = decode_mibeacon(&svcs[0].1, mac, None).expect("mesh beacon ok");
        assert!(rd.is_mesh);
        assert_eq!(rd.protocol, "MiBeacon-Mesh");
        assert_eq!(rd.product_id, 0x5401);
        assert_eq!(xiaomi_model_name(rd.product_id, rd.is_mesh), "Xiaomi Mesh 0x5401");
    }
}
