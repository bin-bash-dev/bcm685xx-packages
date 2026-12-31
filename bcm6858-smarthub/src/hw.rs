// SPDX-License-Identifier: GPL-2.0-or-later
//! Sony NSD-G3000T / BCM68580 hardware abstraction:
//!   - Live SoC (PVT/thermal_zone0) and 10G PHY (BCM84891L) temperature readings
//!   - Front-panel LED control (Night Mode toggle + smart-home/BLE indicators)
//!   - Wi-Fi UCI radio switch with strict bare-PCB RF safety lock enforcement

use std::fs;
use std::path::Path;
use std::process::Command;

const NIGHT_MODE_LEDS: &[&str] = &[
    "green:mode",
    "green:wan",
    "green:line",
    "green:smarthome",
    "blue:ble",
    "green:wps",
];

fn read_sysfs_i32(path: &str) -> Option<i32> {
    fs::read_to_string(path).ok()?.trim().parse::<i32>().ok()
}

/// Read SoC die temperature in degrees Celsius.
pub fn read_soc_temp_c() -> Option<f32> {
    // Prefer hwmon bcm6858_pvt / bcm6858_soc, fallback to thermal_zone0
    for idx in 0..6 {
        let name_path = format!("/sys/class/hwmon/hwmon{idx}/name");
        if let Ok(name) = fs::read_to_string(&name_path) {
            let n = name.trim();
            if n == "bcm6858_pvt" || n == "bcm6858_soc" {
                if let Some(mc) = read_sysfs_i32(&format!("/sys/class/hwmon/hwmon{idx}/temp1_input"))
                {
                    if mc > -40000 && mc < 150000 {
                        return Some(mc as f32 / 1000.0);
                    }
                }
            }
        }
    }
    let mc = read_sysfs_i32("/sys/class/thermal/thermal_zone0/temp")?;
    if mc > -40000 && mc < 150000 {
        Some(mc as f32 / 1000.0)
    } else {
        None
    }
}

/// Read 10G RJ45 PHY (BCM84891L) temperature in degrees Celsius.
pub fn read_phy10g_temp_c() -> Option<f32> {
    for idx in 0..8 {
        let name_path = format!("/sys/class/hwmon/hwmon{idx}/name");
        if let Ok(name) = fs::read_to_string(&name_path) {
            if name.trim().eq_ignore_ascii_case("bcm84891l") {
                if let Some(mc) = read_sysfs_i32(&format!("/sys/class/hwmon/hwmon{idx}/temp1_input"))
                {
                    if mc > -40000 && mc < 150000 {
                        return Some(mc as f32 / 1000.0);
                    }
                }
            }
        }
    }
    None
}

/// Convert Celsius float to Matter TemperatureMeasurement `MeasuredValue` (0.01 C units).
pub fn celsius_to_matter(c: f32) -> i16 {
    (c * 100.0).round().clamp(-27315.0, 32767.0) as i16
}

/// Convert %RH float (0..100) to Matter RelativeHumidityMeasurement `MeasuredValue` (0.01% units).
pub fn humidity_to_matter(pct: f32) -> u16 {
    (pct * 100.0).round().clamp(0.0, 10000.0) as u16
}

pub fn set_led(name: &str, on: bool) {
    let dir = format!("/sys/class/leds/{name}");
    if !Path::new(&dir).exists() {
        return;
    }
    let _ = fs::write(format!("{dir}/trigger"), "none");
    let _ = fs::write(format!("{dir}/brightness"), if on { "255" } else { "0" });
}

/// Apply router Night Mode: when `night_on == true`, turn front-panel LEDs off;
/// when `night_on == false`, restore steady `green:mode` (matching stock Sony G3000T)
/// and optional smart-home / BLE status LEDs.
pub fn apply_night_mode(night_on: bool, panel_leds: bool, ble_up: bool, hub_active: bool) {
    if night_on {
        for led in NIGHT_MODE_LEDS {
            set_led(led, false);
        }
    } else {
        set_led("green:mode", true);
        if panel_leds {
            set_led("green:smarthome", hub_active);
            set_led("blue:ble", ble_up);
        }
    }
}

pub fn set_alarm_led(on: bool) {
    set_led("red:alarm", on);
}

/// Query current Wi-Fi enabled state from UCI (true if either radio0 or radio1 is enabled).
pub fn read_wifi_enabled() -> bool {
    let r0 = uci_get("wireless.radio0.disabled").unwrap_or_else(|| "1".to_string());
    let r1 = uci_get("wireless.radio1.disabled").unwrap_or_else(|| "1".to_string());
    r0.trim() == "0" || r1.trim() == "0"
}

/// Set Wi-Fi enabled state via UCI, strictly enforcing `wifi_rf_lock` to protect bare PCBs
/// without antennas attached. Returns `Ok(actual_enabled)` or `Err(reason)` if blocked by lock.
pub fn set_wifi_enabled(enable: bool, wifi_rf_lock: bool) -> Result<bool, String> {
    if enable && wifi_rf_lock {
        log::warn!("Blocked Wi-Fi RF enable request: bare-PCB wifi_rf_lock is active");
        return Err("Blocked by bare-PCB RF safety lock (wifi_rf_lock=1)".to_string());
    }
    let val = if enable { "0" } else { "1" };
    let _ = Command::new("uci")
        .args(["set", &format!("wireless.radio0.disabled={val}")])
        .status();
    let _ = Command::new("uci")
        .args(["set", &format!("wireless.radio1.disabled={val}")])
        .status();
    let _ = Command::new("uci").args(["commit", "wireless"]).status();
    let _ = Command::new("wifi").arg("reload").status();
    Ok(enable)
}

fn uci_get(key: &str) -> Option<String> {
    let out = Command::new("uci").args(["-q", "get", key]).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}
