<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 Language: **English** | [简体中文](README.zh-CN.md)

# bcm685xx-packages — Broadcom BCM685xx Open SoC Enablement Feed

100% pure-source (`GPL-2.0-or-later`), zero-binary-blob out-of-tree OpenWrt / ImmortalWrt
package feed for **Broadcom BCM685xx** (`BCM68560_B1` TEWA-1108V / FiberHome HG5382A3
and `BCM68580_B0` Sony NSD-G3000T) optical gateways running mainline **Linux 6.18+**.

## Supported Platforms

| Platform | SoC / CPU | XRDP / Runner | Ethernet | Optics / PON |
| --- | --- | --- | --- | --- |
| **TEWA-1108V** | `BCM68560_B1` · 2× Brahma-B53 (`500..1700 MHz` Dynamic Turbo) | 8-Core (2-Quad) GEN4 v41 · 512×256b TCAM · 2,048 HASH · 160-Queue QM · 2 MiB PSRAM | `eth0` 2.5G YT8821C/RTL8221B + `eth1..eth3` 1G EGPHY | Semtech `GN28L97B` BOSA (`XG-PON1` / `10G-EPON` / `GPON` / `EPON`) + `Si32192` FXS |
| **FiberHome HG5382A3** | `BCM68560_B1` · 2× Brahma-B53 (`500..1700 MHz` Dynamic Turbo) | 8-Core (2-Quad) GEN4 v41 · 512×256b TCAM · 2,048 HASH · 160-Queue QM · 2 MiB PSRAM | `eth0` 2.5G RTL8221B + `eth1..eth3` 1G EGPHY | UX3361 / `fiberhomebdbob` BOSA (`XG-PON1` / `10G-EPON` / `GPON` / `EPON`) + USB 3.0/2.0 |
| **Sony NSD-G3000T** | `BCM68580_B0` · 4× Brahma-B53 (`187..1500 MHz`) | 16-Core (4-Quad) GEN4 · 1,024×256b TCAM (banked) · 6,144 HASH · 288-Queue QM · 4 MiB PSRAM | `eth0..eth2` 1G QEGPHY + `eth3` 10G XFI (`BCM84891L`) | Fixed SFF-8472 10G optical module (`XGS-PON` 10G/10G + `XG-PON1` / `10G-EPON` / `GPON` / `EPON`) + Wi-Fi 6 WFO |

## Clean-Room & Zero-Blob Architecture

- **Zero proprietary firmware blobs**: Every Runner microcode, PON transceiver /
  OMCI / CTC OAM stack, and Si32192 FXS SLIC backend (`JMPEN=0` silicon ROM DSP)
  is built strictly from clean-room `GPL-2.0-or-later` source code.
- **Native Linux 6.18 interfaces**: Standard `netdev` / `nf_flow_table`, `hwmon`
  & thermal zones, `leds-triggers`, `/dev/fxs0` character device, `ubus`/`rpcd`
  ucode backends, and pure-DOM bilingual (`zh_Hans` / `en`) LuCI views compatible
  with Vantage, Argon, and Bootstrap (Light & Dark).

## Package Layout

| Package | Contents |
| --- | --- |
| `bcm6856-sys/` | `kmod-bcm6856-sys`: Multi-SoC platform driver supporting `BCM68560_B1` (PMC v3.1 Maestro DQM, `BIU_PLL 0x0026` `500..1650 MHz` + AVS `900..1035 mV`, 19-domain BPCM, HW LAN LEDs) and `BCM68580_B0` (PMC v2 DQM + PROCMON SSBM, exact B0 PVT die temp & 7 rails, 27-domain BPCM + safe USB3/PCIe0/PCIe2 UBUS4 bring-up, Quad Brahma-B53 9-step N/32 `187..1500 MHz` cpufreq + `BIU_PLL 0x001e` telemetry, CCI-400 S3 snoop verification, Dying Gasp `GIC_SPI 29`, and Reset Status) |
| `luci-app-bcm685xx-oc/` | Standalone bilingual LuCI CPU Frequency / Overclocking & AVS cockpit (`系统 → CPU 超频与调压`): dynamic sysfs frequency & voltage bounds (`500..1650 MHz` + AVS on `BCM68560`, `187..1500 MHz` N/32 duty-cycle scaling on `BCM68580`), `HW_WDT` anti-bootloop guard on boot persistence, dynamic `nproc` bit-exact SHA-256 stability verification, and live per-CPU `PMCCNTR_EL0` / `BIU_PLL` / `SWREG` telemetry |
| `bcm6856-rnr-offload/` | `kmod-bcm6856-rnr-offload`, `bcm6856-rnr-offload`, `luci-app-bcm6856-rnr`: Multi-SoC clean-room Runner ISA assembler (`rnr-asm.py --arch bcm6856\|bcm6858`) & microcode installed to `/lib/firmware/{bcm6856,bcm6858}/`, 8-core (2-Quad) & 16-core (4 non-contiguous Quads) Runner dataplane, dual-stack IPv4/IPv6 NATC flow offload, 512/1,024×256-bit Hardware TCAM (`DEBUG_BUS_SELECT` banking on 68580), 2,048/6,144 HASH, 160/288-queue QM, Core 1 CNPL trTCM QoS, Core 2 L7 DPI, Core 3/7 RSS RX DMA, Core 4 L2 HASH FDB, Core 5 DoS shield, and Core 6 M2U |
| `bcm6856-pon/` | `kmod-bcm6856-pon`, `bcm6856-pon`: pure-source 10G PON (`XGS-PON` 10G/10G on `BCM68580`, plus `XG-PON1` / `10G-EPON` / `GPON` / `EPON`) Eagle ONU10G SerDes/MAC + Semtech `GN28L97B` BOSA and standard SFF-8472 optical module A0h/A2h DDM telemetry, unified OMCI + CTC OAM daemon (`bcm6856-omcid`), and board-aware PON/LINE & LOS/ALARM LED controller |
| `luci-app-bcm6856-pon/` | Bilingual LuCI ONU cockpit (optical status, hardware identity, line/LOID/SN authentication, MIB & diagnostics) |
| `bcm6856-fxs/` | `kmod-bcm6856-fxs`, `bcm6856-fxs-tools`: zero-blob BCM6856 PCM/NCO/ISI/IUDMA (`GIC_SPI 114`, HSSPI CS7) + Silicon Labs Si32192-FM1 ROM DSP driver, `/dev/fxs0`, `/sys/class/fxs/fxs0/*`, Bell 202 Type-I CID, `fxs0` LED trigger, and `bcm6856-fxs-ctl` diagnostic CLI |
| `bcm6856-fxs-sip/` | Pure-C11 SIP/UDP user agent (`fxs-sipd`) with Digest MD5, 100rel/PRACK, RFC 4733 & Goertzel DTMF, 256-tap Q15 NLMS echo canceller, sequence-aware jitter buffer + PLC, and G.711 PCMA/PCMU RTP |
| `bcm6856-fxs-h248/` | Pure-C11 H.248.1 / MEGACO (RFC 3525) carrier voice gateway (`fxs-h248d`) with primary/backup MGC failover, Bell 202 CID, and shared NLMS/PLC media engine |
| `luci-app-bcm6856-fxs/` | Bilingual LuCI FXS telephony & VoIP cockpit (SLIC/VBAT telemetry, ringing/tone tests, bit-exact PCM loopback self-test, SIP/IMS & H.248 management) |
| `bcm6858-smarthub/` & `luci-app-bcm6858-smarthub/` | Pure-Rust Smart Home Hub for `BCM68580` / Sony NSD-G3000T (Matter 1.4 Aggregator Bridge, BlueZ HCI MiBeacon/BTHome BLE gateway, ZGM130S Z-Wave 700, local automation & Home Assistant MQTT auto-discovery) with LuCI UI |
| `luci-lib-bcm685xx-ui/` | Shared multi-theme LuCI design system (`.bcm-*` / `--bcm-*` tokens, Vantage/Argon/Bootstrap Light & Dark, monochrome SVG icons, charts, tabular KPIs) |
| `bcm685xx-toys/` | 4 zero-dependency pure-C11 helpers: `bcm685xx-iptv-msd` (Multicast/FCC/RTSP→HTTP hub), `bcm685xx-iptv-m2u-joiner` (IGMPv2/v3 keeper), `bcm685xx-mwan-tcn` (362-param 1D-TCN + CBF shield), `bcm685xx-fault-logd` (PON/Runner/XRDP/thermal JSONL blackbox) |
| `luci-app-bcm685xx-iptv/` | Full IPTV suite (routed/bridge/single-wire, Error-1302 anti-MAC-flap, DHCP Option 60/61/121/249, 4 unicast proxy engines, M3U converter, Runner Core 6 `m2u_tunnel` hardware M2U offload) |
| `luci-app-bcm685xx-pon-bridge/` | One-click PON L2 bridge & multi-service (Internet/IPTV/VoIP/TR069) wizard wired to `bcm6856-pon` & Runner Core 4 `hash_l2_fdb`, with dynamic `eth0`/`pon0` uplink detection and atomic snapshot rollback |
| `luci-app-bcm685xx-qos/` | Hardware Smart QoS, Network Security & Network Behavior Audit suite (11 views across 3 dedicated Network menus: Core 0 TCAM `#32–#63`, Core 1 CNPL trTCM + 8-Queue TX QoS, Core 2 L7 DPI + 378-app catalog, Core 4 HASH FDB anti-spoof lock, Core 5 14-item DoS shield, CAKE/ETS/FQ-CoDel + autorate, NAS/Syslog behavior audit) |
| `luci-app-bcm685xx-multiwan/` | Multi-WAN load balancer & service orchestrator (7 pool algorithms, zero-rehash sticky sessions, same-VLAN macvlan multi-dial, 5-ISP CIDR + 378-app split routing, 1D-TCN forecasting, Auto-Pilot, Core 0 TCAM `#24–#31` `proxy_bypass`, and dual-stack NATC failover flow correlation & flush) |
| `luci-app-bcm685xx-client-stats/` | Per-client IPv4/IPv6 live RX/TX rate, session total, active flow, and NATC hardware-offload telemetry (Status Overview widget + dedicated Client Traffic dashboard) |
| `luci-app-bcm685xx-status-temp/` | Compact inline LuCI Status Overview temperature row reading BCM685xx SoC PVT die temp and BOSA / SFF-8472 optical transceiver temp |

## Usage as OpenWrt / ImmortalWrt Feed

Add to `feeds.conf` in `bcm685xx-immortalwrt`:

```sh
src-git bcm685xx https://github.com/crysister/bcm685xx-packages.git;main
# Or for local development:
# src-link bcm685xx /absolute/path/to/bcm685xx-packages
```

Update and install:

```sh
./scripts/feeds update bcm685xx
./scripts/feeds install -a -p bcm685xx
```

## Silicon Verification Highlights (`BCM68560_B1`)

- **XRDP + 8-Core Runner GEN4 v41**: 2.5G `YT8821C` + 3×1G EGPHY verified live (`SBPM GL_BAC=0x60`, 32 MiB FPM DDR TX pool, `fpm_errors=0`, dual-stack NATC IPv4/IPv6 offload, 512×256b Hardware TCAM `0x82e00000`, Core 3/7 dual-CPU RSS RX DMA, and BPCM per-core gating).
- **Brahma-B53 CPU Overclocking & PMC v3.1 AVS**: Live-verified `BIU_PLL (0x0026)` VCO/Ch0 frequency scaling (`500..1650 MHz`, `PMCCNTR_EL0` verified `1600.01 MHz` / `1650.01 MHz`, hard-capped at `1650 MHz`), Maestro PMC v3.1 DQM closed-loop `1.0D` AVS voltage tuning (`922 → 974 → 1003 mV`, hard-capped at `1035 mV`), 3-stage thermal guard (`88 °C / 95 °C / 102 °C`), `HW_WDT` anti-bootloop guard, and bit-exact dual-core SHA-256 stress verification (`1400 MHz` Runner `RDPPLL` & `50 MHz` arch timer untouched).
- **10G PON + BOSA**: Verified `GN28L97B` NVMEM calibration, live optical telemetry, WAN_TOP SerDes/PMI, and OMCI/OAM daemon stack.
- **Zero-Blob FXS (`Si32192-FM1`)**: Verified HSSPI CS7 ISI (`ID=0xaa`, `JMPEN=0x00`), LCCB DC-DC `-59 V` regulation / `>70 V` 25 Hz ring boost / safe discharge to `<5 V`, `200 Hz` `GIC_SPI 114` IUDMA interrupts (`dma_errors=0`), and 100% bit-exact 1 kHz 16-bit PCM loopback (`peak=16384`, `RESULT: PASS`).

## License

All kernel modules, userspace tools/daemons, scripts, and LuCI applications are
licensed under **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`; see [LICENSE](LICENSE)
and individual file SPDX headers).
