// SPDX-License-Identifier: GPL-2.0-or-later
//! `bcm6858-smarthub`: Pure Open-Source Smart Home Hub for Home Assistant & Apple Home
//! on Broadcom BCM68580 / Sony NSD-G3000T (Matter 1.4 Bridge, BLE, Z-Wave 700, HA MQTT).

#![recursion_limit = "1024"]

mod automation;
mod ble;
mod config;
mod hw;
mod matter_node;
mod mqtt;
mod zwave;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use config::{now_unix_secs, RuntimeConfig, RuntimeState};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::Relaxed);
}

fn print_usage() {
    eprintln!(
        "bcm6858-smarthub v{}\n\
         Usage:\n\
           bcm6858-smarthub run [--config <path>]\n\
           bcm6858-smarthub zwave-probe [--device /dev/ttyHS0]\n\
           bcm6858-smarthub qr [--discriminator 3840] [--passcode 20202021]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    env_logger::init_from_env(
        env_logger::Env::default().filter_or(env_logger::DEFAULT_FILTER_ENV, "info"),
    );

    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("run");

    match sub {
        "-h" | "--help" | "help" => {
            print_usage();
            return;
        }
        "-V" | "--version" => {
            println!("bcm6858-smarthub {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        "zwave-probe" => {
            let mut dev = "/dev/ttyHS0".to_string();
            let mut i = 2;
            while i + 1 < args.len() {
                if args[i] == "--device" {
                    dev = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let snap = zwave::probe_zwave(&dev, false, 0);
            println!("{}", serde_json::to_string_pretty(&snap).unwrap_or_default());
            return;
        }
        "qr" => {
            let mut disc = 3840u16;
            let mut pass = 20202021u32;
            let mut i = 2;
            while i + 1 < args.len() {
                match args[i].as_str() {
                    "--discriminator" => disc = args[i + 1].parse().unwrap_or(3840),
                    "--passcode" => pass = args[i + 1].parse().unwrap_or(20202021),
                    _ => {}
                }
                i += 2;
            }
            let pid = matter_node::PID_HUB;
            let q = matter_node::build_qr_bundle(0xFFF1, pid, disc, pass);
            let out = serde_json::json!({
                "mode": "hub",
                "vid": 0xFFF1,
                "pid": pid,
                "discriminator": disc & 0x0FFF,
                "passcode": pass,
                "qr_text": q.qr_text,
                "pairing_code": q.pairing_code,
                "qr_svg": q.qr_svg,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            return;
        }
        "run" => {}
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }

    let mut cfg_path = PathBuf::from("/etc/bcm6858-smarthub/runtime.json");
    let mut i = 2;
    while i + 1 < args.len() {
        if args[i] == "--config" {
            cfg_path = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            i += 1;
        }
    }

    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
    }

    let cfg = Arc::new(RuntimeConfig::load_or_default(&cfg_path));
    let stop = Arc::new(AtomicBool::new(false));

    let mut init_state = RuntimeState {
        version: env!("CARGO_PKG_VERSION").to_string(),
        mode: "hub".to_string(),
        pid: std::process::id(),
        started_ts: now_unix_secs(),
        updated_ts: now_unix_secs(),
        ..Default::default()
    };
    init_state.router_hw.wifi_rf_lock = cfg.wifi_rf_lock;
    init_state.router_hw.wifi_enabled = hw::read_wifi_enabled();
    init_state.router_hw.soc_temp_c = hw::read_soc_temp_c();
    init_state.router_hw.phy10g_temp_c = hw::read_phy10g_temp_c();

    // Probe Z-Wave ZGM130S cleanly once at startup if ser2net does not currently hold the port
    if cfg.zwave_ser2net_enabled {
        init_state.zwave = config::ZwaveStateSnapshot {
            present: std::path::Path::new(&cfg.zwave_device).exists(),
            device: cfg.zwave_device.clone(),
            version: "Held by ser2net TCP bridge".into(),
            lib_type: 1,
            lib_name: "Static Controller (ser2net)".into(),
            ser2net_enabled: true,
            ser2net_port: cfg.zwave_ser2net_port,
            last_probe_ts: now_unix_secs(),
            last_error: String::new(),
        };
    } else {
        init_state.zwave = zwave::probe_zwave(&cfg.zwave_device, false, cfg.zwave_ser2net_port);
    }

    if cfg.panel_leds {
        hw::set_led("green:smarthome", true);
    }

    let state = Arc::new(RwLock::new(init_state));

    // Signal forwarder thread
    let stop_sig = stop.clone();
    std::thread::spawn(move || {
        while !STOP_FLAG.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        stop_sig.store(true, Ordering::Relaxed);
    });

    // Background BLE MiBeacon / BTHome raw HCI scanner
    let ble_handle = if cfg.ble_enabled {
        let c = cfg.clone();
        let s = state.clone();
        let st = stop.clone();
        Some(std::thread::spawn(move || ble::run_ble_thread(c, s, st)))
    } else {
        None
    };

    // Background Home Assistant MQTT Auto-Discovery publisher
    let mqtt_handle = if cfg.mqtt.enabled {
        let m = cfg.mqtt.clone();
        let s = state.clone();
        let st = stop.clone();
        Some(std::thread::spawn(move || mqtt::run_mqtt_thread(m, s, st)))
    } else {
        None
    };

    // Run Matter 1.4 stack on main thread (single-threaded futures_lite executor, ultra-low RAM)
    let res = matter_node::run_matter_daemon(cfg.clone(), state.clone(), stop.clone());
    stop.store(true, Ordering::Relaxed);

    if cfg.panel_leds {
        hw::set_led("green:smarthome", false);
        hw::set_led("blue:ble", false);
    }

    if let Some(h) = ble_handle {
        let _ = h.join();
    }
    if let Some(h) = mqtt_handle {
        let _ = h.join();
    }

    if let Err(e) = res {
        log::error!("bcm6858-smarthub exiting with error: {e:?}");
        std::process::exit(1);
    }
}
