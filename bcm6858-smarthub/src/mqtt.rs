// SPDX-License-Identifier: GPL-2.0-or-later
//! Minimal pure-Rust MQTT 3.1.1 TCP client for Home Assistant Auto-Discovery.
//!
//! Zero external MQTT crate dependencies; publishes QoS 0 retained discovery configs
//! and periodic router + BLE sensor state topics.

use crate::config::{MqttCfg, RuntimeState};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn push_mqtt_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(65535) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&bytes[..len as usize]);
}

pub fn build_connect_packet(client_id: &str, user: &str, pass: &str, keepalive: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    push_mqtt_str(&mut payload, "MQTT");
    payload.push(4); // Protocol Level 4 = MQTT 3.1.1
    let mut flags: u8 = 0x02; // CleanSession
    if !user.is_empty() {
        flags |= 0x80;
        if !pass.is_empty() {
            flags |= 0x40;
        }
    }
    payload.push(flags);
    payload.extend_from_slice(&keepalive.to_be_bytes());
    push_mqtt_str(&mut payload, client_id);
    if !user.is_empty() {
        push_mqtt_str(&mut payload, user);
        if !pass.is_empty() {
            push_mqtt_str(&mut payload, pass);
        }
    }

    let mut pkt = Vec::with_capacity(payload.len() + 5);
    pkt.push(0x10); // CONNECT
    encode_remaining_len(payload.len(), &mut pkt);
    pkt.extend_from_slice(&payload);
    pkt
}

pub fn build_publish_packet(topic: &str, body: &[u8], retain: bool) -> Vec<u8> {
    let mut var = Vec::with_capacity(topic.len() + 2 + body.len());
    push_mqtt_str(&mut var, topic);
    var.extend_from_slice(body);

    let mut pkt = Vec::with_capacity(var.len() + 5);
    pkt.push(if retain { 0x31 } else { 0x30 }); // PUBLISH QoS 0
    encode_remaining_len(var.len(), &mut pkt);
    pkt.extend_from_slice(&var);
    pkt
}

fn mqtt_connect(cfg: &MqttCfg) -> Result<TcpStream, String> {
    let addr = format!("{}:{}", cfg.host.trim(), cfg.port);
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let cid = if cfg.client_id.trim().is_empty() {
        "sony-g3000t-smarthub"
    } else {
        cfg.client_id.trim()
    };
    let pkt = build_connect_packet(cid, cfg.username.trim(), &cfg.password, 60);
    stream
        .write_all(&pkt)
        .map_err(|e| format!("CONNECT write: {e}"))?;
    let mut ack = [0u8; 4];
    stream
        .read_exact(&mut ack)
        .map_err(|e| format!("CONNACK read: {e}"))?;
    if ack[0] != 0x20 || ack[1] != 0x02 || ack[3] != 0x00 {
        return Err(format!("CONNACK rejected (rc={})", ack[3]));
    }
    Ok(stream)
}

fn publish_all(stream: &mut TcpStream, cfg: &MqttCfg, snap: &RuntimeState, send_discovery: bool) -> Result<u64, String> {
    let prefix = if cfg.discovery_prefix.trim().is_empty() {
        "homeassistant"
    } else {
        cfg.discovery_prefix.trim()
    };
    let mut count = 0u64;

    let dev_obj = serde_json::json!({
        "identifiers": ["sony_nsd_g3000t_smarthub"],
        "name": "Sony NSD-G3000T SmartHub",
        "manufacturer": "Sony / BCM68580 OpenWrt",
        "model": "NSD-G3000T"
    });

    if send_discovery {
        let sensors = [
            ("soc_temp", "SoC Temperature", "temperature", "°C", "{{ value_json.soc_temp_c }}"),
            ("phy10g_temp", "10G PHY Temperature", "temperature", "°C", "{{ value_json.phy10g_temp_c }}"),
        ];
        for (id, name, dclass, unit, tpl) in sensors {
            let topic = format!("{prefix}/sensor/g3000t_{id}/config");
            let payload = serde_json::json!({
                "name": name,
                "unique_id": format!("g3000t_{id}"),
                "state_topic": "bcm6858_smarthub/router/state",
                "device_class": dclass,
                "unit_of_measurement": unit,
                "value_template": tpl,
                "device": dev_obj
            });
            let pkt = build_publish_packet(&topic, payload.to_string().as_bytes(), true);
            stream.write_all(&pkt).map_err(|e| format!("write: {e}"))?;
            count += 1;
        }
    }

    let router_payload = serde_json::json!({
        "mode": snap.mode,
        "soc_temp_c": snap.router_hw.soc_temp_c,
        "phy10g_temp_c": snap.router_hw.phy10g_temp_c,
        "night_mode": snap.router_hw.night_mode,
        "wifi_enabled": snap.router_hw.wifi_enabled,
        "matter_commissioned": snap.matter.commissioned,
        "matter_fabrics": snap.matter.fabrics_count,
        "ble_devices": snap.ble.devices.len(),
    });
    let pkt = build_publish_packet(
        "bcm6858_smarthub/router/state",
        router_payload.to_string().as_bytes(),
        true,
    );
    stream.write_all(&pkt).map_err(|e| format!("write: {e}"))?;
    count += 1;

    for dev in snap.ble.devices.values() {
        let slug = dev.mac.replace(':', "").to_lowercase();
        if send_discovery && dev.temp_c.is_some() {
            let topic = format!("{prefix}/sensor/g3000t_ble_{slug}_t/config");
            let payload = serde_json::json!({
                "name": format!("{} Temperature", dev.name),
                "unique_id": format!("g3000t_ble_{slug}_t"),
                "state_topic": format!("bcm6858_smarthub/ble/{slug}/state"),
                "device_class": "temperature",
                "unit_of_measurement": "°C",
                "value_template": "{{ value_json.temp_c }}",
                "device": {
                    "identifiers": [format!("ble_{slug}")],
                    "name": dev.name,
                    "model": dev.model,
                    "via_device": "sony_nsd_g3000t_smarthub"
                }
            });
            let pkt = build_publish_packet(&topic, payload.to_string().as_bytes(), true);
            stream.write_all(&pkt).map_err(|e| format!("write: {e}"))?;
            count += 1;
        }
        if send_discovery && dev.humidity_pct.is_some() {
            let topic = format!("{prefix}/sensor/g3000t_ble_{slug}_h/config");
            let payload = serde_json::json!({
                "name": format!("{} Humidity", dev.name),
                "unique_id": format!("g3000t_ble_{slug}_h"),
                "state_topic": format!("bcm6858_smarthub/ble/{slug}/state"),
                "device_class": "humidity",
                "unit_of_measurement": "%",
                "value_template": "{{ value_json.humidity_pct }}",
                "device": {
                    "identifiers": [format!("ble_{slug}")],
                    "name": dev.name,
                    "model": dev.model,
                    "via_device": "sony_nsd_g3000t_smarthub"
                }
            });
            let pkt = build_publish_packet(&topic, payload.to_string().as_bytes(), true);
            stream.write_all(&pkt).map_err(|e| format!("write: {e}"))?;
            count += 1;
        }
        let body = serde_json::json!({
            "name": dev.name,
            "model": dev.model,
            "protocol": dev.protocol,
            "rssi": dev.rssi,
            "temp_c": dev.temp_c,
            "humidity_pct": dev.humidity_pct,
            "battery_pct": dev.battery_pct,
            "illuminance_lux": dev.illuminance_lux,
            "contact_open": dev.contact_open,
            "motion": dev.motion,
        });
        let pkt = build_publish_packet(
            &format!("bcm6858_smarthub/ble/{slug}/state"),
            body.to_string().as_bytes(),
            false,
        );
        stream.write_all(&pkt).map_err(|e| format!("write: {e}"))?;
        count += 1;
    }

    Ok(count)
}

pub fn run_mqtt_thread(cfg: MqttCfg, state: Arc<RwLock<RuntimeState>>, stop: Arc<AtomicBool>) {
    if !cfg.enabled || cfg.host.trim().is_empty() {
        return;
    }
    let broker = format!("{}:{}", cfg.host.trim(), cfg.port);
    if let Ok(mut s) = state.write() {
        s.mqtt.enabled = true;
        s.mqtt.broker = broker.clone();
    }

    let interval = Duration::from_secs(cfg.publish_interval_secs.max(5));
    let mut stream: Option<TcpStream> = None;
    let mut discovery_sent = false;
    let mut last_pub = Instant::now() - interval;

    while !stop.load(Ordering::Relaxed) {
        if stream.is_none() {
            match mqtt_connect(&cfg) {
                Ok(st) => {
                    log::info!("MQTT connected to {broker}");
                    stream = Some(st);
                    discovery_sent = false;
                    if let Ok(mut s) = state.write() {
                        s.mqtt.connected = true;
                        s.mqtt.last_error.clear();
                    }
                }
                Err(e) => {
                    if let Ok(mut s) = state.write() {
                        s.mqtt.connected = false;
                        s.mqtt.last_error = e;
                    }
                    std::thread::sleep(Duration::from_secs(10));
                    continue;
                }
            }
        }

        if last_pub.elapsed() >= interval {
            let snap = match state.read() {
                Ok(g) => g.clone(),
                Err(_) => break,
            };
            if let Some(st) = stream.as_mut() {
                match publish_all(st, &cfg, &snap, !discovery_sent) {
                    Ok(n) => {
                        discovery_sent = true;
                        last_pub = Instant::now();
                        if let Ok(mut s) = state.write() {
                            s.mqtt.published_count = s.mqtt.published_count.saturating_add(n);
                            s.mqtt.last_error.clear();
                        }
                    }
                    Err(e) => {
                        log::warn!("MQTT publish error: {e}");
                        stream = None;
                        if let Ok(mut s) = state.write() {
                            s.mqtt.connected = false;
                            s.mqtt.last_error = e;
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mqtt_packet_framing() {
        let c = build_connect_packet("g3000t", "u", "p", 60);
        assert_eq!(c[0], 0x10);
        assert_eq!(&c[4..8], b"MQTT");
        let p = build_publish_packet("a/b", b"hi", true);
        assert_eq!(p[0], 0x31);
        assert_eq!(p[1], 7); // 2 + 3 + 2
    }
}
