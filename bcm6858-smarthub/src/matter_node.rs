// SPDX-License-Identifier: GPL-2.0-or-later
//! Matter 1.4 Aggregator Bridge Node for Home Assistant & Apple Home
//! powered by pure-Rust Apache-2.0 `rs-matter` with built-in mDNS (zero Avahi/D-Bus).

use core::pin::pin;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use rs_matter::basic_info::BasicInfoConfig;
use rs_matter::crypto::{default_crypto, Crypto};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, EffectVariantEnum, OnOffHooks, StartUpOnOffEnum};
use rs_matter::dm::clusters::decl::bridged_device_basic_information::{
    self, AttributeId as BridgedAttrId, ClusterHandler as _, KeepActiveRequest,
};
use rs_matter::dm::clusters::decl::relative_humidity_measurement::{
    self, AttributeId as HumidAttrId, ClusterHandler as _,
};
use rs_matter::dm::clusters::decl::temperature_measurement::{
    self, AttributeId as TempAttrId, ClusterHandler as _,
};
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::clusters::groups::{self, ClusterHandler as _};
use rs_matter::dm::devices::test::{DAC_PRIVKEY, TEST_DEV_ATT, TEST_VID};
use rs_matter::dm::devices::{
    DEV_TYPE_AGGREGATOR, DEV_TYPE_BRIDGED_NODE, DEV_TYPE_HUMIDITY_SENSOR,
    DEV_TYPE_ON_OFF_PLUG_IN_UNIT, DEV_TYPE_TEMPERATURE_SENSOR,
};
use rs_matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter::dm::networks::eth::EthNetwork;
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{
    Async, AttrChangeNotifier, Cluster, DataModel, Dataver, EmptyHandler, Endpoint, InvokeContext,
    Node, ReadContext, WriteContext,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::pairing::qr::{no_optional_data, CommFlowType, NoOptionalData, Qr, QrPayload};
use rs_matter::pairing::{
    BasicCommData, DevCommData, DiscoveryCapabilities, Spake2pVerifierPassword,
    Spake2pVerifierPasswordRef,
};
use rs_matter::persist::DirKvBlobStore;
use rs_matter::sc::pase::{CommWindowState, MAX_COMM_WINDOW_TIMEOUT_SECS};
use rs_matter::stack::eth::PreexistingEthernet;
use rs_matter::stack::net::std::StdNetStack;
use rs_matter::stack::MatterStack;
use rs_matter::tlv::{Nullable, TLVBuilderParent, Utf8Str, Utf8StrBuilder};
use rs_matter::transport::network::mdns::builtin::BuiltinMdns;
use rs_matter::utils::futures::{select, Coalesce};
use rs_matter::utils::init::InitMaybeUninit;
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::{clusters, devices, root_endpoint, with, Matter};
use static_cell::StaticCell;

use crate::automation::AutomationEngine;
use crate::config::{
    atomic_write_json, now_unix_secs, FabricInfo, MatterEndpointInfo, RuntimeConfig, RuntimeState,
};
use crate::hw;

pub const PID_HUB: u16 = 0x8001;
pub const MAX_BLE_BRIDGE_SLOTS: usize = 4;

const BUMP_SIZE: usize = 48 * 1024;
static MATTER_STACK: StaticCell<MatterStack<BUMP_SIZE, EthNetwork>> = StaticCell::new();

struct DummyNotifier;
impl AttrChangeNotifier for DummyNotifier {
    fn notify_attr_changed(&self, _endpoint_id: u16, _cluster_id: u32, _attr_id: u32) {}
    fn notify_cluster_changed(&self, _endpoint_id: u16, _cluster_id: u32) {}
    fn notify_endpoint_changed(&self, _endpoint_id: u16) {}
    fn notify_all_changed(&self) {}
}

pub struct QrBundle {
    pub qr_text: String,
    pub pairing_code: String,
    pub qr_svg: String,
}

/// Generate standard Matter `MT:...` payload, 11-digit Verhoeff manual pairing code, and crisp SVG.
pub fn build_qr_bundle(vid: u16, pid: u16, discriminator: u16, passcode: u32) -> QrBundle {
    let pw_bytes = passcode.to_le_bytes();
    let comm = BasicCommData {
        password: Spake2pVerifierPassword::new_from_ref(Spake2pVerifierPasswordRef::new(&pw_bytes)),
        discriminator: discriminator & 0x0FFF,
    };
    let pairing_code = comm.compute_pretty_pairing_code().to_string();

    // Omit optional TLV serial_no ("") so the payload is the canonical 22-char
    // standard Matter QR (`MT:...`, 11 raw bytes, QR Version 2 25x25) accepted
    // by all strict Matter commissioners.
    let payload = QrPayload::new(
        DiscoveryCapabilities::IP,
        CommFlowType::Standard,
        comm,
        vid,
        pid,
        "",
        no_optional_data as NoOptionalData,
    );

    let mut str_buf = [0u8; 256];
    let qr_text = payload
        .as_str(&mut str_buf)
        .map(|(s, _)| s.to_string())
        .unwrap_or_default();

    let qr_svg = render_qr_svg(&qr_text);
    QrBundle {
        qr_text,
        pairing_code,
        qr_svg,
    }
}

pub fn render_qr_svg(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut tmp = [0u8; 1024];
    let mut out = [0u8; 1024];
    let qr = match Qr::compute(text, &mut tmp, &mut out) {
        Ok(q) => q,
        Err(_) => return String::new(),
    };
    let sz = qr.size() as i32;
    // ISO/IEC 18004 mandates at least a 4-module white quiet zone around QR codes
    let border = 4i32;
    let total = sz + border * 2;
    let mut path = String::with_capacity((sz * sz) as usize * 6);
    for y in 0..sz {
        for x in 0..sz {
            if qr.get_module(x, y) {
                use core::fmt::Write as _;
                let _ = write!(path, "M{},{}h1v1h-1z", x + border, y + border);
            }
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\"><rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#000000\"/></svg>"
    )
}

/* ==================== Router Control OnOff Hooks ==================== */

struct NightModeHooks {
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
}

impl OnOffHooks for NightModeHooks {
    const CLUSTER: Cluster<'static> = on_off::FULL_CLUSTER
        .with_revision(6)
        .with_attrs(with!(required))
        .with_cmds(with!(
            on_off::CommandId::Off | on_off::CommandId::On | on_off::CommandId::Toggle
        ));
    const ON_OFF: bool = false;
    const START_UP_ON_OFF: Option<StartUpOnOffEnum> = None;

    fn set_on_off(&self, on: bool) {
        let ble_up = if let Ok(mut s) = self.state.write() {
            s.router_hw.night_mode = on;
            s.ble.hci_up
        } else {
            false
        };
        hw::apply_night_mode(on, self.cfg.panel_leds, ble_up, true);
        log::info!("Matter NightMode -> {}", if on { "ON (LEDs off)" } else { "OFF" });
    }

    async fn handle_off_with_effect(&self, _effect: EffectVariantEnum) {
        self.set_on_off(false);
    }
}

struct WifiSwitchHooks {
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
}

impl OnOffHooks for WifiSwitchHooks {
    const CLUSTER: Cluster<'static> = on_off::FULL_CLUSTER
        .with_revision(6)
        .with_attrs(with!(required))
        .with_cmds(with!(
            on_off::CommandId::Off | on_off::CommandId::On | on_off::CommandId::Toggle
        ));
    const ON_OFF: bool = false;
    const START_UP_ON_OFF: Option<StartUpOnOffEnum> = None;

    fn set_on_off(&self, on: bool) {
        match hw::set_wifi_enabled(on, self.cfg.wifi_rf_lock) {
            Ok(actual) => {
                if let Ok(mut s) = self.state.write() {
                    s.router_hw.wifi_enabled = actual;
                }
                log::info!("Matter Wi-Fi Radio -> {}", if actual { "ON" } else { "OFF" });
            }
            Err(msg) => {
                if let Ok(mut s) = self.state.write() {
                    s.router_hw.wifi_enabled = false;
                    s.router_hw.wifi_lock_blocked_cnt =
                        s.router_hw.wifi_lock_blocked_cnt.saturating_add(1);
                }
                log::warn!("Matter Wi-Fi Radio blocked: {msg}");
            }
        }
    }

    async fn handle_off_with_effect(&self, _effect: EffectVariantEnum) {
        self.set_on_off(false);
    }
}

/* ==================== Live Temperature & Humidity Handlers ==================== */

#[derive(Clone, Copy)]
enum SensorSource {
    Soc,
    Phy10g,
    BleSlot(usize),
}

struct TempSensorHandler {
    dataver: Dataver,
    source: SensorSource,
    state: Arc<RwLock<RuntimeState>>,
}

impl TempSensorHandler {
    fn new(dataver: Dataver, source: SensorSource, state: Arc<RwLock<RuntimeState>>) -> Self {
        Self {
            dataver,
            source,
            state,
        }
    }

    fn adapt(self) -> temperature_measurement::HandlerAdaptor<Self> {
        temperature_measurement::HandlerAdaptor(self)
    }
}

impl temperature_measurement::ClusterHandler for TempSensorHandler {
    const CLUSTER: Cluster<'static> = temperature_measurement::FULL_CLUSTER
        .with_revision(4)
        .with_attrs(with!(
            TempAttrId::MeasuredValue | TempAttrId::MinMeasuredValue | TempAttrId::MaxMeasuredValue
        ));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, Error> {
        let val = self.state.read().ok().and_then(|s| match self.source {
            SensorSource::Soc => s.router_hw.soc_temp_c,
            SensorSource::Phy10g => s.router_hw.phy10g_temp_c,
            SensorSource::BleSlot(slot) => s
                .ble
                .devices
                .values()
                .find(|d| d.bridge_slot == Some(slot))
                .and_then(|d| d.temp_c),
        });
        Ok(match val {
            Some(c) => Nullable::some(hw::celsius_to_matter(c)),
            None => Nullable::none(),
        })
    }

    fn min_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, Error> {
        Ok(Nullable::some(-4000)) // -40.00 C
    }

    fn max_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<i16>, Error> {
        Ok(Nullable::some(12500)) // 125.00 C
    }
}

struct HumidSensorHandler {
    dataver: Dataver,
    slot: usize,
    state: Arc<RwLock<RuntimeState>>,
}

impl HumidSensorHandler {
    fn new(dataver: Dataver, slot: usize, state: Arc<RwLock<RuntimeState>>) -> Self {
        Self {
            dataver,
            slot,
            state,
        }
    }

    fn adapt(self) -> relative_humidity_measurement::HandlerAdaptor<Self> {
        relative_humidity_measurement::HandlerAdaptor(self)
    }
}

impl relative_humidity_measurement::ClusterHandler for HumidSensorHandler {
    const CLUSTER: Cluster<'static> = relative_humidity_measurement::FULL_CLUSTER
        .with_revision(3)
        .with_attrs(with!(
            HumidAttrId::MeasuredValue
                | HumidAttrId::MinMeasuredValue
                | HumidAttrId::MaxMeasuredValue
        ));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<u16>, Error> {
        let val = self.state.read().ok().and_then(|s| {
            s.ble
                .devices
                .values()
                .find(|d| d.bridge_slot == Some(self.slot))
                .and_then(|d| d.humidity_pct)
        });
        Ok(match val {
            Some(h) => Nullable::some(hw::humidity_to_matter(h)),
            None => Nullable::none(),
        })
    }

    fn min_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<u16>, Error> {
        Ok(Nullable::some(0))
    }

    fn max_measured_value(&self, _ctx: impl ReadContext) -> Result<Nullable<u16>, Error> {
        Ok(Nullable::some(10000)) // 100.00%
    }
}

/* ==================== BridgedDeviceBasicInformation ==================== */

#[derive(Clone)]
enum BridgedTarget {
    Static {
        vendor: &'static str,
        product: &'static str,
        label: &'static str,
        uid: &'static str,
    },
    BleSlot(usize),
}

struct BridgedInfoHandler {
    dataver: Dataver,
    target: BridgedTarget,
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
}

impl BridgedInfoHandler {
    fn new_static(
        dataver: Dataver,
        vendor: &'static str,
        product: &'static str,
        label: &'static str,
        uid: &'static str,
        cfg: Arc<RuntimeConfig>,
        state: Arc<RwLock<RuntimeState>>,
    ) -> Self {
        Self {
            dataver,
            target: BridgedTarget::Static {
                vendor,
                product,
                label,
                uid,
            },
            cfg,
            state,
        }
    }

    fn new_ble(
        dataver: Dataver,
        slot: usize,
        cfg: Arc<RuntimeConfig>,
        state: Arc<RwLock<RuntimeState>>,
    ) -> Self {
        Self {
            dataver,
            target: BridgedTarget::BleSlot(slot),
            cfg,
            state,
        }
    }

    fn adapt(self) -> bridged_device_basic_information::HandlerAdaptor<Self> {
        bridged_device_basic_information::HandlerAdaptor(self)
    }
}

impl bridged_device_basic_information::ClusterHandler for BridgedInfoHandler {
    const CLUSTER: Cluster<'static> = bridged_device_basic_information::FULL_CLUSTER
        .with_revision(4)
        .with_attrs(with!(
            BridgedAttrId::VendorName
                | BridgedAttrId::ProductName
                | BridgedAttrId::NodeLabel
                | BridgedAttrId::Reachable
                | BridgedAttrId::UniqueID
        ));

    fn dataver(&self) -> u32 {
        self.dataver.get()
    }

    fn dataver_changed(&self) {
        self.dataver.changed();
    }

    fn vendor_name<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: Utf8StrBuilder<P>,
    ) -> Result<P, Error> {
        let s = match &self.target {
            BridgedTarget::Static { vendor, .. } => *vendor,
            BridgedTarget::BleSlot(_) => "Xiaomi / BLE",
        };
        builder.set(s).map_err(Into::into)
    }

    fn product_name<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: Utf8StrBuilder<P>,
    ) -> Result<P, Error> {
        match &self.target {
            BridgedTarget::Static { product, .. } => builder.set(product).map_err(Into::into),
            BridgedTarget::BleSlot(slot) => {
                let model = self
                    .state
                    .read()
                    .ok()
                    .and_then(|s| {
                        s.ble
                            .devices
                            .values()
                            .find(|d| d.bridge_slot == Some(*slot))
                            .map(|d| d.model.clone())
                    })
                    .unwrap_or_else(|| format!("BLE Sensor Slot {}", slot + 1));
                builder.set(&model).map_err(Into::into)
            }
        }
    }

    fn node_label<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: Utf8StrBuilder<P>,
    ) -> Result<P, Error> {
        match &self.target {
            BridgedTarget::Static { label, .. } => builder.set(label).map_err(Into::into),
            BridgedTarget::BleSlot(slot) => {
                let lbl = self
                    .state
                    .read()
                    .ok()
                    .and_then(|s| {
                        s.ble
                            .devices
                            .values()
                            .find(|d| d.bridge_slot == Some(*slot))
                            .map(|d| d.name.clone())
                    })
                    .unwrap_or_else(|| format!("BLE Sensor {}", slot + 1));
                builder.set(&lbl).map_err(Into::into)
            }
        }
    }

    fn set_node_label(&self, _ctx: impl WriteContext, _value: Utf8Str<'_>) -> Result<(), Error> {
        Ok(())
    }

    fn reachable(&self, _ctx: impl ReadContext) -> Result<bool, Error> {
        match &self.target {
            BridgedTarget::Static { .. } => Ok(true),
            BridgedTarget::BleSlot(slot) => {
                let now = now_unix_secs();
                let offline_s = self.cfg.ble_offline_secs.max(60);
                let ok = self
                    .state
                    .read()
                    .ok()
                    .and_then(|s| {
                        s.ble
                            .devices
                            .values()
                            .find(|d| d.bridge_slot == Some(*slot))
                            .map(|d| d.last_seen_ts > 0 && now.saturating_sub(d.last_seen_ts) <= offline_s)
                    })
                    .unwrap_or(false);
                Ok(ok)
            }
        }
    }

    fn unique_id<P: TLVBuilderParent>(
        &self,
        _ctx: impl ReadContext,
        builder: Utf8StrBuilder<P>,
    ) -> Result<P, Error> {
        match &self.target {
            BridgedTarget::Static { uid, .. } => builder.set(uid).map_err(Into::into),
            BridgedTarget::BleSlot(slot) => {
                let uid = format!("g3000t-ble-slot-{}", slot + 1);
                builder.set(&uid).map_err(Into::into)
            }
        }
    }

    fn handle_keep_active(
        &self,
        _ctx: impl InvokeContext,
        _request: KeepActiveRequest<'_>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

/* ==================== Static Node Topologies ==================== */

const HUB_NODE: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(eth),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_AGGREGATOR),
            clusters!(desc::DescHandler::CLUSTER),
        ),
        Endpoint::new(
            2,
            devices!(DEV_TYPE_ON_OFF_PLUG_IN_UNIT, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                NightModeHooks::CLUSTER
            ),
        ),
        Endpoint::new(
            3,
            devices!(DEV_TYPE_ON_OFF_PLUG_IN_UNIT, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                groups::GroupsHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                WifiSwitchHooks::CLUSTER
            ),
        ),
        Endpoint::new(
            4,
            devices!(DEV_TYPE_TEMPERATURE_SENSOR, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER
            ),
        ),
        Endpoint::new(
            5,
            devices!(DEV_TYPE_TEMPERATURE_SENSOR, DEV_TYPE_BRIDGED_NODE),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER
            ),
        ),
        Endpoint::new(
            6,
            devices!(
                DEV_TYPE_TEMPERATURE_SENSOR,
                DEV_TYPE_HUMIDITY_SENSOR,
                DEV_TYPE_BRIDGED_NODE
            ),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER,
                HumidSensorHandler::CLUSTER
            ),
        ),
        Endpoint::new(
            7,
            devices!(
                DEV_TYPE_TEMPERATURE_SENSOR,
                DEV_TYPE_HUMIDITY_SENSOR,
                DEV_TYPE_BRIDGED_NODE
            ),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER,
                HumidSensorHandler::CLUSTER
            ),
        ),
        Endpoint::new(
            8,
            devices!(
                DEV_TYPE_TEMPERATURE_SENSOR,
                DEV_TYPE_HUMIDITY_SENSOR,
                DEV_TYPE_BRIDGED_NODE
            ),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER,
                HumidSensorHandler::CLUSTER
            ),
        ),
        Endpoint::new(
            9,
            devices!(
                DEV_TYPE_TEMPERATURE_SENSOR,
                DEV_TYPE_HUMIDITY_SENSOR,
                DEV_TYPE_BRIDGED_NODE
            ),
            clusters!(
                desc::DescHandler::CLUSTER,
                BridgedInfoHandler::CLUSTER,
                TempSensorHandler::CLUSTER,
                HumidSensorHandler::CLUSTER
            ),
        ),
    ],
};

fn hub_data_model<'a, OH1: OnOffHooks, OH2: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    mut rand: impl rand::Rng + Copy,
    night: &'a on_off::OnOffHandler<'a, OH1, LH>,
    wifi: &'a on_off::OnOffHandler<'a, OH2, LH>,
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
) -> impl DataModel + 'a {
    let ep2_info = BridgedInfoHandler::new_static(
        Dataver::new_rand(&mut rand),
        "Sony / BCM68580",
        "NSD-G3000T Panel LED",
        "G3000T Night Mode",
        "g3000t-ep2-night",
        cfg.clone(),
        state.clone(),
    );
    let ep3_info = BridgedInfoHandler::new_static(
        Dataver::new_rand(&mut rand),
        "Sony / BCM68580",
        "BCM43684 Wi-Fi 6",
        "G3000T Wi-Fi Switch",
        "g3000t-ep3-wifi",
        cfg.clone(),
        state.clone(),
    );
    let ep4_info = BridgedInfoHandler::new_static(
        Dataver::new_rand(&mut rand),
        "Sony / BCM68580",
        "BCM68580 PVT Thermal",
        "G3000T SoC Temp",
        "g3000t-ep4-soctemp",
        cfg.clone(),
        state.clone(),
    );
    let ep5_info = BridgedInfoHandler::new_static(
        Dataver::new_rand(&mut rand),
        "Sony / BCM68580",
        "BCM84891L 10G PHY",
        "G3000T 10G PHY Temp",
        "g3000t-ep5-phytemp",
        cfg.clone(),
        state.clone(),
    );

    (
        HUB_NODE,
        EmptyHandler
            .chain(
                |e, _| e == ROOT_ENDPOINT_ID,
                Async(MatterStack::<0, EthNetwork>::root_handler(matter, &(), rand)),
            )
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new_aggregator(Dataver::new_rand(&mut rand)).adapt()),
            )
            // EP 2: Night Mode LED Switch
            .chain(
                |e, c| e == 2 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 2 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 2 && c == NightModeHooks::CLUSTER.id,
                Async(on_off::HandlerAdaptor(night)),
            )
            .chain(
                |e, c| e == 2 && c == BridgedInfoHandler::CLUSTER.id,
                Async(ep2_info.adapt()),
            )
            // EP 3: Wi-Fi Radio Switch (RF-lock protected)
            .chain(
                |e, c| e == 3 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 3 && c == groups::GroupsHandler::CLUSTER.id,
                Async(groups::GroupsHandler::new(Dataver::new_rand(&mut rand), matter).adapt()),
            )
            .chain(
                |e, c| e == 3 && c == WifiSwitchHooks::CLUSTER.id,
                Async(on_off::HandlerAdaptor(wifi)),
            )
            .chain(
                |e, c| e == 3 && c == BridgedInfoHandler::CLUSTER.id,
                Async(ep3_info.adapt()),
            )
            // EP 4: SoC Temperature
            .chain(
                |e, c| e == 4 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 4 && c == BridgedInfoHandler::CLUSTER.id,
                Async(ep4_info.adapt()),
            )
            .chain(
                |e, c| e == 4 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::Soc, state.clone()).adapt()),
            )
            // EP 5: 10G PHY Temperature
            .chain(
                |e, c| e == 5 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 5 && c == BridgedInfoHandler::CLUSTER.id,
                Async(ep5_info.adapt()),
            )
            .chain(
                |e, c| e == 5 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::Phy10g, state.clone()).adapt()),
            )
            // EP 6..9: 4 Bridged BLE Sensor Slots (Temp + Humidity)
            .chain(
                |e, c| e == 6 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 6 && c == BridgedInfoHandler::CLUSTER.id,
                Async(BridgedInfoHandler::new_ble(Dataver::new_rand(&mut rand), 0, cfg.clone(), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 6 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::BleSlot(0), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 6 && c == HumidSensorHandler::CLUSTER.id,
                Async(HumidSensorHandler::new(Dataver::new_rand(&mut rand), 0, state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 7 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 7 && c == BridgedInfoHandler::CLUSTER.id,
                Async(BridgedInfoHandler::new_ble(Dataver::new_rand(&mut rand), 1, cfg.clone(), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 7 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::BleSlot(1), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 7 && c == HumidSensorHandler::CLUSTER.id,
                Async(HumidSensorHandler::new(Dataver::new_rand(&mut rand), 1, state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 8 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 8 && c == BridgedInfoHandler::CLUSTER.id,
                Async(BridgedInfoHandler::new_ble(Dataver::new_rand(&mut rand), 2, cfg.clone(), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 8 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::BleSlot(2), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 8 && c == HumidSensorHandler::CLUSTER.id,
                Async(HumidSensorHandler::new(Dataver::new_rand(&mut rand), 2, state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 9 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 9 && c == BridgedInfoHandler::CLUSTER.id,
                Async(BridgedInfoHandler::new_ble(Dataver::new_rand(&mut rand), 3, cfg.clone(), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 9 && c == TempSensorHandler::CLUSTER.id,
                Async(TempSensorHandler::new(Dataver::new_rand(&mut rand), SensorSource::BleSlot(3), state.clone()).adapt()),
            )
            .chain(
                |e, c| e == 9 && c == HumidSensorHandler::CLUSTER.id,
                Async(HumidSensorHandler::new(Dataver::new_rand(&mut rand), 3, state.clone()).adapt()),
            ),
    )
}

fn snapshot_endpoints(cfg: &RuntimeConfig, s: &RuntimeState) -> Vec<MatterEndpointInfo> {
    let soc_str = s
        .router_hw
        .soc_temp_c
        .map(|t| format!("{t:.1} °C"))
        .unwrap_or_else(|| "N/A".into());
    let phy_str = s
        .router_hw
        .phy10g_temp_c
        .map(|t| format!("{t:.1} °C"))
        .unwrap_or_else(|| "N/A".into());
    let night_str = if s.router_hw.night_mode { "ON" } else { "OFF" }.to_string();
    let wifi_str = if s.router_hw.wifi_rf_lock {
        format!("{} (RF-Lock)", if s.router_hw.wifi_enabled { "ON" } else { "OFF" })
    } else if s.router_hw.wifi_enabled {
        "ON".into()
    } else {
        "OFF".into()
    };

    let now = now_unix_secs();
    let offline_s = cfg.ble_offline_secs.max(60);
    let mut eps = vec![
        MatterEndpointInfo {
            endpoint: 1,
            name: "SmartHub Bridge".into(),
            kind: "Aggregator".into(),
            reachable: true,
            value: format!("{} BLE devices", s.ble.devices.len()),
        },
        MatterEndpointInfo {
            endpoint: 2,
            name: "Night Mode (LEDs)".into(),
            kind: "Bridged OnOff".into(),
            reachable: true,
            value: night_str,
        },
        MatterEndpointInfo {
            endpoint: 3,
            name: "Wi-Fi Radio Switch".into(),
            kind: "Bridged OnOff".into(),
            reachable: true,
            value: wifi_str,
        },
        MatterEndpointInfo {
            endpoint: 4,
            name: "BCM68580 SoC Temp".into(),
            kind: "Bridged TempSensor".into(),
            reachable: s.router_hw.soc_temp_c.is_some(),
            value: soc_str,
        },
        MatterEndpointInfo {
            endpoint: 5,
            name: "BCM84891L 10G PHY Temp".into(),
            kind: "Bridged TempSensor".into(),
            reachable: s.router_hw.phy10g_temp_c.is_some(),
            value: phy_str,
        },
    ];
    for slot in 0..MAX_BLE_BRIDGE_SLOTS {
        let ep = 6 + slot as u16;
        if let Some(dev) = s.ble.devices.values().find(|d| d.bridge_slot == Some(slot)) {
            let reach = dev.last_seen_ts > 0 && now.saturating_sub(dev.last_seen_ts) <= offline_s;
            let mut parts = Vec::new();
            if let Some(t) = dev.temp_c {
                parts.push(format!("{t:.1}°C"));
            }
            if let Some(h) = dev.humidity_pct {
                parts.push(format!("{h:.1}%"));
            }
            if let Some(b) = dev.battery_pct {
                parts.push(format!("{b}%"));
            }
            eps.push(MatterEndpointInfo {
                endpoint: ep,
                name: dev.name.clone(),
                kind: "Bridged BLE Sensor".into(),
                reachable: reach,
                value: if parts.is_empty() {
                    "Waiting data".into()
                } else {
                    parts.join(" · ")
                },
            });
        } else {
            eps.push(MatterEndpointInfo {
                endpoint: ep,
                name: format!("BLE Bridge Slot {}", slot + 1),
                kind: "Bridged BLE Sensor".into(),
                reachable: false,
                value: "Unassigned".into(),
            });
        }
    }
    eps
}

fn sync_matter_state(
    matter: &Matter<'_>,
    cfg: &RuntimeConfig,
    state: &Arc<RwLock<RuntimeState>>,
    auto_eng: &mut AutomationEngine,
) {
    let commissioned = matter.has_fabrics();
    let comm_window_open = matches!(matter.comm_window_state(), CommWindowState::Open { .. });
    let fabrics: Vec<FabricInfo> = matter.with_state(|st| {
        st.fabrics
            .iter()
            .map(|f| FabricInfo {
                index: f.fab_idx().get(),
                vendor_id: f.vendor_id(),
                fabric_id: format!("0x{:016x}", f.fabric_id()),
                node_id: format!("0x{:016x}", f.node_id()),
                label: f.label().to_string(),
            })
            .collect()
    });

    let soc_t = hw::read_soc_temp_c();
    let phy_t = hw::read_phy10g_temp_c();
    let wifi_en = hw::read_wifi_enabled();

    if let Ok(mut s) = state.write() {
        s.updated_ts = now_unix_secs();
        s.router_hw.soc_temp_c = soc_t;
        s.router_hw.phy10g_temp_c = phy_t;
        s.router_hw.wifi_enabled = wifi_en;
        s.router_hw.wifi_rf_lock = cfg.wifi_rf_lock;

        s.matter.running = true;
        s.matter.commissioned = commissioned;
        s.matter.comm_window_open = comm_window_open;
        s.matter.fabrics_count = fabrics.len();
        s.matter.fabrics = fabrics;
        s.matter.endpoints = snapshot_endpoints(cfg, &s);

        let _ = auto_eng.evaluate(cfg, &mut s);
        let _ = atomic_write_json(Path::new(&cfg.state_file), &*s);
    }
}

pub fn run_matter_daemon(
    cfg: Arc<RuntimeConfig>,
    state: Arc<RwLock<RuntimeState>>,
    stop: Arc<AtomicBool>,
) -> Result<(), Error> {
    let pid = PID_HUB;
    let disc = cfg.sanitized_discriminator();
    let pass = cfg.sanitized_passcode();

    let qr = build_qr_bundle(TEST_VID, pid, disc, pass);
    log::info!(
        "Starting Matter SmartHub Bridge (VID=0x{:04x} PID=0x{:04x} disc={} code={} qr={})",
        TEST_VID,
        pid,
        disc,
        qr.pairing_code,
        qr.qr_text
    );

    if let Ok(mut s) = state.write() {
        s.matter.mode = "hub".to_string();
        s.matter.vid = TEST_VID;
        s.matter.pid = pid;
        s.matter.discriminator = disc;
        s.matter.passcode = pass;
        s.matter.qr_text = qr.qr_text.clone();
        s.matter.qr_svg = qr.qr_svg.clone();
        s.matter.pairing_code = qr.pairing_code.clone();
    }

    let prod_name: &'static str =
        Box::leak(format!("{} SmartHub", cfg.device_name).into_boxed_str());
    let dev_name: &'static str = Box::leak(cfg.device_name.clone().into_boxed_str());

    let dev_det: &'static BasicInfoConfig<'static> = Box::leak(Box::new(BasicInfoConfig {
        vid: TEST_VID,
        pid,
        hw_ver: 1,
        hw_ver_str: "BCM68580-B0",
        sw_ver: 1,
        sw_ver_str: "1.0.0-openwrt",
        serial_no: "G3000T-OPENWRT",
        manufacturing_date: "20260101",
        product_name: prod_name,
        vendor_name: "Sony / OpenWrt",
        device_name: dev_name,
        ..BasicInfoConfig::new()
    }));

    let pw_bytes = pass.to_le_bytes();
    let comm_data = DevCommData::Passcode(BasicCommData {
        password: Spake2pVerifierPassword::new_from_ref(Spake2pVerifierPasswordRef::new(&pw_bytes)),
        discriminator: disc,
    });

    let stack = MATTER_STACK
        .uninit()
        .init_with(MatterStack::init(dev_det, comm_data, &TEST_DEV_ATT));

    let kv_dir = cfg.kv_dir();
    let _ = fs::create_dir_all(&kv_dir);
    let mut store = DirKvBlobStore::new(kv_dir.clone());
    let crypto = default_crypto(rand::rng(), DAC_PRIVKEY);
    let mut rand_gen = crypto.rand()?;

    futures_lite::future::block_on(stack.startup(&crypto, &mut store))?;
    let kv = stack.kv(store);

    let night_handler = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand_gen),
        2,
        rs_matter::persist::VENDOR_KEYS_START + 0x20,
        NightModeHooks {
            cfg: cfg.clone(),
            state: state.clone(),
        },
    );
    let wifi_handler = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand_gen),
        3,
        rs_matter::persist::VENDOR_KEYS_START + 0x21,
        WifiSwitchHooks {
            cfg: cfg.clone(),
            state: state.clone(),
        },
    );

    let mut auto_eng = AutomationEngine::new();
    sync_matter_state(stack.matter(), &cfg, &state, &mut auto_eng);

    let cmd_path = cfg.cmd_file.clone();
    let matter_ref = stack.matter();
    let ctrl_task = async {
        loop {
            Timer::after(Duration::from_secs(2)).await;
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Ok(raw) = fs::read_to_string(&cmd_path) {
                let _ = fs::remove_file(&cmd_path);
                let cmd = raw.trim();
                log::info!("Control command received: {cmd}");
                match cmd {
                    "open_window" => {
                        let _ = matter_ref.close_comm_window(&DummyNotifier);
                        if let Err(e) = matter_ref.open_basic_comm_window(
                            MAX_COMM_WINDOW_TIMEOUT_SECS,
                            &crypto,
                            &DummyNotifier,
                        ) {
                            log::warn!("open_basic_comm_window error: {e:?}");
                        }
                    }
                    "close_window" => {
                        let _ = matter_ref.close_comm_window(&DummyNotifier);
                    }
                    "factory_reset" => {
                        log::warn!("Matter factory_reset requested");
                        let _ = fs::remove_dir_all(&kv_dir);
                        let _ = fs::create_dir_all(&kv_dir);
                        return Err(Error::from(ErrorCode::Failure));
                    }
                    "night_on" => {
                        if let Ok(mut s) = state.write() {
                            s.router_hw.night_mode = true;
                        }
                        hw::apply_night_mode(true, cfg.panel_leds, false, true);
                    }
                    "night_off" => {
                        let ble_up = state.read().map(|s| s.ble.hci_up).unwrap_or(false);
                        if let Ok(mut s) = state.write() {
                            s.router_hw.night_mode = false;
                        }
                        hw::apply_night_mode(false, cfg.panel_leds, ble_up, true);
                    }
                    _ => {}
                }
            }
            sync_matter_state(matter_ref, &cfg, &state, &mut auto_eng);
        }
    };

    let eth = PreexistingEthernet::new(
        StdNetStack::new(),
        SysNetifs,
        &(),
        BuiltinMdns::new(),
    );

    let matter_fut = pin!(stack.run_eth(
        eth,
        &crypto,
        hub_data_model(
            stack.matter(),
            rand_gen,
            &night_handler,
            &wifi_handler,
            cfg.clone(),
            state.clone(),
        ),
        kv,
        (),
    ));
    let ctrl_fut = pin!(ctrl_task);
    futures_lite::future::block_on(select(matter_fut, ctrl_fut).coalesce())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matter_qr_and_svg_generation() {
        let q_hub = build_qr_bundle(TEST_VID, PID_HUB, 3840, 20202021);
        assert_eq!(q_hub.qr_text, "MT:-24J0AFN00KA0648G00");
        assert_eq!(q_hub.qr_text.len(), 22);
        assert_eq!(q_hub.pairing_code, "3497-011-2332");
        assert!(q_hub.qr_svg.starts_with("<svg "));
        assert!(q_hub.qr_svg.contains("viewBox=\"0 0 33 33\"")); // 25x25 Ver2 + 4x2 quiet zone
        assert!(q_hub.qr_svg.contains("fill=\"#000000\""));
        assert!(q_hub.qr_svg.contains("</svg>"));
    }
}
