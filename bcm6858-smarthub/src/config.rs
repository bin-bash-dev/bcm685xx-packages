// SPDX-License-Identifier: GPL-2.0-or-later
//! Configuration schema and shared runtime state for `bcm6858-smarthub`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_STATE_PATH: &str = "/var/run/bcm6858-smarthub/state.json";
pub const DEFAULT_CMD_PATH: &str = "/var/run/bcm6858-smarthub/cmd";
pub const DEFAULT_KV_BASE: &str = "/etc/bcm6858-smarthub";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BleDeviceCfg {
    /// Colon-separated MAC address (uppercase, e.g. "A4:C1:38:11:22:33")
    pub mac: String,
    /// Human-readable label shown in LuCI and Matter BridgedDeviceBasicInformation
    pub name: String,
    /// Optional 32-hex-char Xiaomi MiBeacon bindkey for AES-128-CCM decryption
    pub bindkey: String,
    /// Whether to expose this sensor on one of the Matter bridged endpoints (EP 6..9)
    pub bridge_matter: bool,
}

impl Default for BleDeviceCfg {
    fn default() -> Self {
        Self {
            mac: String::new(),
            name: String::new(),
            bindkey: String::new(),
            bridge_matter: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoRuleCfg {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Trigger: "soc_temp_gt" | "phy_temp_gt" | "ble_temp_gt" | "ble_temp_lt" | "ble_humid_gt"
    pub trigger: String,
    /// Optional BLE MAC filter for ble_* triggers (empty = any BLE sensor)
    pub target_mac: String,
    /// Numeric threshold (Celsius or %RH)
    pub threshold: f32,
    /// Action: "led_alarm_on" | "led_alarm_off" | "night_mode_on" | "night_mode_off" | "mqtt_alert"
    pub action: String,
    /// Minimum seconds between repeated triggers
    pub cooldown_secs: u64,
}

impl Default for AutoRuleCfg {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            trigger: "soc_temp_gt".to_string(),
            target_mac: String::new(),
            threshold: 80.0,
            action: "led_alarm_on".to_string(),
            cooldown_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MqttCfg {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub discovery_prefix: String,
    pub client_id: String,
    pub publish_interval_secs: u64,
}

impl Default for MqttCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".to_string(),
            port: 1883,
            username: String::new(),
            password: String::new(),
            discovery_prefix: "homeassistant".to_string(),
            client_id: "sony-g3000t-smarthub".to_string(),
            publish_interval_secs: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub device_name: String,
    /// Matter 12-bit discriminator (0..4095)
    pub discriminator: u16,
    /// Matter 27-bit setup passcode (valid non-trivial Matter PIN)
    pub passcode: u32,
    /// Matter UDP port (default 5540)
    pub matter_port: u16,
    /// Bare-PCB safety lock: refuses turning Wi-Fi radio ON while true
    pub wifi_rf_lock: bool,
    /// Enable front-panel LED indicators (green:smarthome / blue:ble)
    pub panel_leds: bool,
    /// Enable native BlueZ raw HCI BLE/MiBeacon/BTHome passive scanner
    pub ble_enabled: bool,
    pub ble_hci_index: u16,
    pub ble_offline_secs: u64,
    /// Z-Wave 700 (ZGM130S) serial device path
    pub zwave_device: String,
    pub zwave_ser2net_enabled: bool,
    pub zwave_ser2net_port: u16,
    /// Paths
    pub kv_base_dir: String,
    pub state_file: String,
    pub cmd_file: String,
    /// Configured BLE devices (bindkeys & Matter bridge selections)
    pub ble_devices: Vec<BleDeviceCfg>,
    /// Local offline automation rules
    pub rules: Vec<AutoRuleCfg>,
    /// Optional MQTT Auto-Discovery bridge
    pub mqtt: MqttCfg,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            device_name: "Sony G3000T".to_string(),
            discriminator: 3840,
            passcode: 20202021,
            matter_port: 5540,
            wifi_rf_lock: true,
            panel_leds: true,
            ble_enabled: true,
            ble_hci_index: 0,
            ble_offline_secs: 900,
            zwave_device: "/dev/ttyHS0".to_string(),
            zwave_ser2net_enabled: false,
            zwave_ser2net_port: 3333,
            kv_base_dir: DEFAULT_KV_BASE.to_string(),
            state_file: DEFAULT_STATE_PATH.to_string(),
            cmd_file: DEFAULT_CMD_PATH.to_string(),
            ble_devices: Vec::new(),
            rules: Vec::new(),
            mqtt: MqttCfg::default(),
        }
    }
}

impl RuntimeConfig {
    pub fn load_or_default(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
                log::warn!("Invalid config {}: {} (using defaults)", path.display(), e);
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn kv_dir(&self) -> PathBuf {
        PathBuf::from(&self.kv_base_dir).join("kv-hub")
    }

    /// Matter spec forbids certain trivial passcodes; sanitize user input cleanly.
    pub fn sanitized_passcode(&self) -> u32 {
        const INVALID: &[u32] = &[
            0, 11111111, 22222222, 33333333, 44444444, 55555555, 66666666, 77777777, 88888888,
            99999999, 12345678, 87654321,
        ];
        if self.passcode == 0 || self.passcode > 99_999_998 || INVALID.contains(&self.passcode) {
            20202021
        } else {
            self.passcode
        }
    }

    pub fn sanitized_discriminator(&self) -> u16 {
        self.discriminator & 0x0FFF
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BleDeviceState {
    pub mac: String,
    pub name: String,
    pub model: String,
    pub protocol: String,
    pub product_id: u16,
    pub rssi: i16,
    pub encrypted: bool,
    pub decrypted: bool,
    pub has_bindkey: bool,
    pub bridge_slot: Option<usize>,
    pub temp_c: Option<f32>,
    pub humidity_pct: Option<f32>,
    pub battery_pct: Option<u8>,
    pub illuminance_lux: Option<u32>,
    pub contact_open: Option<bool>,
    pub motion: Option<bool>,
    pub last_event: Option<String>,
    pub packets: u64,
    pub last_seen_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FabricInfo {
    pub index: u8,
    pub vendor_id: u16,
    pub fabric_id: String,
    pub node_id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MatterEndpointInfo {
    pub endpoint: u16,
    pub name: String,
    pub kind: String,
    pub reachable: bool,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MatterStateSnapshot {
    pub running: bool,
    pub mode: String,
    pub vid: u16,
    pub pid: u16,
    pub discriminator: u16,
    pub passcode: u32,
    pub qr_text: String,
    pub qr_svg: String,
    pub pairing_code: String,
    pub commissioned: bool,
    pub comm_window_open: bool,
    pub fabrics_count: usize,
    pub fabrics: Vec<FabricInfo>,
    pub endpoints: Vec<MatterEndpointInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BleStateSnapshot {
    pub enabled: bool,
    pub hci_dev: String,
    pub hci_up: bool,
    pub packets_total: u64,
    pub mibeacon_total: u64,
    pub mibeacon_decrypted: u64,
    pub mibeacon_key_missing: u64,
    pub bthome_total: u64,
    pub last_error: String,
    pub devices: BTreeMap<String, BleDeviceState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ZwaveStateSnapshot {
    pub present: bool,
    pub device: String,
    pub version: String,
    pub lib_type: u8,
    pub lib_name: String,
    pub ser2net_enabled: bool,
    pub ser2net_port: u16,
    pub last_probe_ts: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RouterHwSnapshot {
    pub night_mode: bool,
    pub wifi_enabled: bool,
    pub wifi_rf_lock: bool,
    pub wifi_lock_blocked_cnt: u64,
    pub soc_temp_c: Option<f32>,
    pub phy10g_temp_c: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutoEvent {
    pub ts: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutomationSnapshot {
    pub rules_count: usize,
    pub triggers_total: u64,
    pub recent_events: Vec<AutoEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MqttSnapshot {
    pub enabled: bool,
    pub connected: bool,
    pub broker: String,
    pub published_count: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeState {
    pub version: String,
    pub mode: String,
    pub pid: u32,
    pub started_ts: u64,
    pub updated_ts: u64,
    pub router_hw: RouterHwSnapshot,
    pub matter: MatterStateSnapshot,
    pub ble: BleStateSnapshot,
    pub zwave: ZwaveStateSnapshot,
    pub automation: AutomationSnapshot,
    pub mqtt: MqttSnapshot,
}

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn atomic_write_json<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
