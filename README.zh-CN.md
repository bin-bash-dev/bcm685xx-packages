<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 语言切换：**简体中文** | [English](README.md)

# bcm685xx-packages — Broadcom BCM685xx 开源芯片使能与软件源套件

100% 纯源码（`GPL-2.0-or-later`）、零闭源二进制的 OpenWrt / ImmortalWrt 外部软件源（Feed），面向运行主线 **Linux 6.18+** 的 **Broadcom BCM685xx** 光网关设备（天翼 TEWA-1108V、烽火 HG5382A3、索尼 NSD-G3000T）。

---

## 支持的硬件平台

| 平台 | SoC / CPU | XRDP / Runner 硬件加速核 | 以太网口 | 光模块 / 10G PON 与外设 |
| --- | --- | --- | --- | --- |
| **天翼 TEWA-1108V** | `BCM68560_B1` · 双核 Brahma-B53（动态睿频 `500..1700 MHz` + AVS） | 8 核（2-Quad）GEN4 v41 · 512×256b TCAM · 2,048 HASH · 160 队列 QM · 2 MiB PSRAM | `eth0` 2.5G `YT8821C`/`RTL8221B` + `eth1..eth3` 1G EGPHY | Semtech `GN28L97B` BOSA（`XG-PON1` / `10G-EPON` / `GPON` / `EPON`）+ `Si32192` FXS 语音口 |
| **烽火 HG5382A3** | `BCM68560_B1` · 双核 Brahma-B53（动态睿频 `500..1700 MHz` + AVS） | 8 核（2-Quad）GEN4 v41 · 512×256b TCAM · 2,048 HASH · 160 队列 QM · 2 MiB PSRAM | `eth0` 2.5G `RTL8221B` + `eth1..eth3` 1G EGPHY | UX3361 / 烽火 `fiberhomebdbob` BOSA（`XG-PON1` / `10G-EPON` / `GPON` / `EPON`）+ USB 3.0/2.0 |
| **索尼 NSD-G3000T** | `BCM68580_B0` · 四核 Brahma-B53（`187..1500 MHz`） | 16 核（4-Quad）GEN4 · 1,024×256b 分体 TCAM · 6,144 HASH · 288 队列 QM · 4 MiB PSRAM | `eth0..eth2` 1G QEGPHY + `eth3` 10G XFI（`BCM84891L`） | 固定 SFF-8472 10G 光模块（`XGS-PON` 10G/10G + `XG-PON1` / `10G-EPON` / `GPON` / `EPON`）+ 双频 BCM43684 Wi-Fi 6 + BLE/Z-Wave |

---

## 净室纯源码与零闭源架构

- **零专有二进制固件**：所有 Runner 微码与汇编器、10G PON 光模块 / PLOAM / MPCP / OMCI / CTC OAM 协议栈，以及 Si32192 FXS 语音驱动（`JMPEN=0` 硅片 ROM DSP）均严格由净室 `GPL-2.0-or-later` 源码编译生成。
- **原生 Linux 6.18 与现代 LuCI 接口**：采用标准 `netdev` / `nf_flow_table`、`hwmon` 与热管理区、`leds-triggers`、`/dev/fxs0` 字符设备、`ubus`/`rpcd` ucode 后端，以及纯 DOM 中英双语（`zh_Hans` / `en`）LuCI 界面，兼容 Vantage、Argon、Bootstrap 的亮色与暗色主题。

---

## 软件包总览

| 软件包目录 | 功能与包含组件 |
| --- | --- |
| `bcm6856-sys/` | `kmod-bcm6856-sys`：多 SoC 平台驱动。支持 `BCM68560_B1`（PMC v3.1 Maestro DQM、`BIU_PLL 0x0026` `500..1700 MHz` 动态睿频 + AVS 闭环调压 `900..1035 mV` + 16 组 ARS 环振 SP 硅片体质评估、19 域 BPCM、硬件 LAN LED）与 `BCM68580_B0`（PMC v2 DQM + PROCMON SSBM、B0 PVT 芯片结温与 7 路电源轨、27 域 BPCM + USB3/PCIe0/PCIe2 UBUS4 使能、四核 9 档 N/32 `187..1500 MHz` cpufreq、CCI-400 S3 监听校验、掉电告警 Dying Gasp `GIC_SPI 29` 与复位原因遥测） |
| `luci-app-bcm685xx-oc/` | 中英双语「系统 → CPU 动态睿频与超频」控制台：自适应动态睿频策略（`500..1700 MHz` + 相对增压 AVS 曲线与五级 Precision Boost 温控）、SP 硅片体质分、交互式 V/F 压频表与能效曲线、`HW_WDT` 硬件看门狗防变砖回退护盾、多核逐位校验 SHA-256 压测与实时 `PMCCNTR_EL0`/`BIU_PLL`/`SWREG` 遥测 |
| `bcm6856-rnr-offload/` | `kmod-bcm6856-rnr-offload`、`bcm6856-rnr-offload`、`luci-app-bcm6856-rnr`：多 SoC 净室 Runner ISA 汇编器（`rnr-asm.py --arch bcm6856\|bcm6858`）与 `/lib/firmware/{bcm6856,bcm6858}/` 微码；8 核（2-Quad）与 16 核（4-Quad）数据面引擎、IPv4/IPv6 双栈 NATC 硬件流卸载、512/1,024×256-bit 硬件 TCAM、2,048/6,144 HASH、160/288 队列 QM、Core 1 CNPL trTCM QoS、Core 2 L7 DPI、Core 3/7 双核 RSS RX DMA、Core 4 L2 HASH FDB、Core 5 DoS 硬件防护、Core 6 组播转单播 M2U；在 `BCM68580` 上额外提供 Core 8/9 双频 Wi-Fi 6 WFO 硬件卸载与 Quad 3（Core 12 AQM/CoDel/PIE、Core 13 硬件 NetFlow + 1024-TCAM DNS/SNI、Core 14 64 KiB 硬件抓包 Tap 与 1ms 微突发遥测） |
| `bcm6856-pon/` | `kmod-bcm6856-pon`、`bcm6856-pon`：纯源码 10G PON 全协议栈（`XGS-PON` 10G/10G、`XG-PON1` 10G/2.5G、`10G-EPON` 对称/非对称、`GPON`、`EPON`）Eagle ONU10G SerDes/MAC 驱动 + Semtech `GN28L97B` / 烽火 UX3361 BOSA 与标准 SFF-8472 光模块 DDM 监控；完整实现 G.987.3 / G.9807.1 Registration ID AES-CMAC 密钥派生、ME 332 双向加密与 OMCI MIC 校验、XGS-PON EqD/Burst Profile 适配、10G-EPON XIF 上行 AES-128 / IEEE 802.3 FEC / CTC 3.0 OAM 与多 LLID 调度；内置统一 OMCI/OAM 守护进程 `bcm6856-omcid` 与人眼安全暗纤互锁 |
| `luci-app-bcm6856-pon/` | 中英双语 LuCI ONU 控制台（实时光链路状态与人眼安全发光确认、按光模块物理能力自动过滤协议、硬件身份/SN/LOID/RegID 认证、五层 L0–L4 逐级诊断与 OMCI/OAM MIB 视图） |
| `bcm6856-fxs/` | `kmod-bcm6856-fxs`、`bcm6856-fxs-tools`：零闭源 BCM6856 PCM/NCO/ISI/IUDMA（`GIC_SPI 114`，HSSPI CS7）+ Silicon Labs `Si32192-FM1` ROM DSP 驱动，提供 `/dev/fxs0`、Bell 202 来电显示、`fxs0` LED 触发器与 `bcm6856-fxs-ctl` 诊断工具 |
| `bcm6856-fxs-sip/` | 纯 C11 SIP/UDP 语音客户端（`fxs-sipd`），支持 Digest MD5、100rel/PRACK、RFC 4733 & Goertzel DTMF、256 抽头 Q15 NLMS 回声消除、抖动缓冲 + PLC 丢包补偿与 G.711 PCMA/PCMU RTP |
| `bcm6856-fxs-h248/` | 纯 C11 H.248.1 / MEGACO（RFC 3525）运营商语音网关（`fxs-h248d`），支持主备 MGC 故障切换、Bell 202 来电显示及共享 NLMS/PLC 媒体引擎 |
| `luci-app-bcm6856-fxs/` | 中英双语 LuCI FXS 固话与 VoIP 控制台（SLIC/VBAT 遥测、振铃/拨号音测试、逐位 PCM 环回自检、SIP/IMS 与 H.248 管理） |
| `bcm6858-smarthub/` & `luci-app-bcm6858-smarthub/` | 面向 `BCM68580` / 索尼 NSD-G3000T 的纯 Rust 智能家居中枢（Matter 1.4 聚合桥接、BlueZ HCI MiBeacon/BTHome 蓝牙网关、ZGM130S Z-Wave 700、本地自动化与 Home Assistant MQTT 自动发现）及配套 LuCI 界面 |
| `luci-lib-bcm685xx-ui/` | 共享多主题 LuCI 设计系统（`.bcm-*` / `--bcm-*` 令牌、兼容 Vantage/Argon/Bootstrap 明暗主题、单色 SVG 图标、图表与数据卡片） |
| `bcm685xx-toys/` | 4 个零依赖纯 C11 辅助守护进程：`bcm685xx-iptv-msd`（组播/FCC/RTSP 转 HTTP）、`bcm685xx-iptv-m2u-joiner`（IGMPv2/v3 维持）、`bcm685xx-mwan-tcn`（362 参数 1D-TCN 流量预测 + CBF 保护）、`bcm685xx-fault-logd`（PON/Runner/XRDP/温控 JSONL 黑匣子） |
| `luci-app-bcm685xx-iptv/` | 完整 IPTV 套件（路由/桥接/单线复用、1302 防 MAC 漂移、DHCP Option 60/61/121/249、4 种单播代理引擎、M3U 转换器、Runner Core 6 `m2u_tunnel` 硬件组播转单播） |
| `luci-app-bcm685xx-pon-bridge/` | 一键 PON L2 桥接与多业务（宽带/IPTV/VoIP/TR069）配置向导，联动 `bcm6856-pon` 与 Runner Core 4 `hash_l2_fdb`，支持动态上行口探测与原子快照回滚 |
| `luci-app-bcm685xx-qos/` | 硬件智能流控、网络安全防护与网络行为审计套件（分布于网络菜单 3 个独立子项共 11 个视图：Core 0 TCAM `#32–#63`、Core 1 CNPL trTCM + 8 队列 TX QoS、Core 2 L7 DPI + 378 应用库、Core 4 HASH FDB 防伪造锁、Core 5 14 项 DoS 硬件防护、CAKE/ETS/FQ-CoDel + 自动调速、NAS/Syslog 审计） |
| `luci-app-bcm685xx-multiwan/` | 多线负载均衡与策略分流引擎（7 种选路算法、零重哈希粘滞会话、同 VLAN macvlan 多拨、五大运营商 CIDR + 378 应用分流、1D-TCN 预测、自动巡航、Core 0 TCAM `#24–#31` 代理旁路 `proxy_bypass`、双栈 NATC 故障切换流同步清理） |
| `luci-app-bcm685xx-client-stats/` | 终端级 IPv4/IPv6 实时收发速率、累计流量、活跃连接与 NATC 硬件卸载率统计（状态概览小组件 + 独立终端流量面板） |
| `luci-app-bcm685xx-status-temp/` | 紧凑型 LuCI 状态概览温度行，实时读取 BCM685xx 芯片结温与 BOSA / SFF-8472 光模块温度 |

---

## 作为 OpenWrt / ImmortalWrt Feed 引入

在 `bcm685xx-immortalwrt` 的 `feeds.conf` 中添加：

```sh
src-git bcm685xx https://github.com/crysister/bcm685xx-packages.git;main
# 或使用本地开发目录：
# src-link bcm685xx /绝对路径/bcm685xx-packages
```

更新并安装软件包索引：

```sh
./scripts/feeds update bcm685xx
./scripts/feeds install -a -p bcm685xx
```

---

## 实机芯片验证亮点

- **XRDP + 多核 Runner 硬件转发**：在 `BCM68560_B1`（TEWA-1108V / HG5382A3）与 `BCM68580_B0`（NSD-G3000T）上均完成实机验证，支持 2.5G/10G 以太网、IPv4/IPv6 双栈 NATC 流表卸载、512/1024 槽硬件 TCAM、多核 RSS RX DMA 与 BPCM 单核电源门控。
- **Brahma-B53 动态睿频与 PMC v3.1 AVS**：实机验证 `BIU_PLL (0x0026)` 动态频率缩放（`500..1700 MHz`，`PMCCNTR_EL0` 硬件周期计数精确校验）、Maestro PMC v3.1 闭环 `1.0D` 相对增压（硬上限 `1035 mV`）、五级 Precision Boost 温控与 `HW_WDT` 防变砖回退，且完全隔离 `1400 MHz` Runner `RDPPLL` 与 `50 MHz` 系统定时器。
- **10G PON 全协议控制面与硬件自检**：完成 `GN28L97B` / `UX3361` BOSA 校准读取、WAN_TOP SerDes/PMI 锁定、暗纤人眼安全互锁、GPON/EPON 硬件环回自检（`20/20 PASS`）以及 XG-PON1 / XGS-PON / 10G-EPON 完整认证与加密管线自测。
- **零闭源 FXS 语音（`Si32192-FM1`）**：实机验证 HSSPI CS7 ISI（`ID=0xaa`, `JMPEN=0x00`）、LCCB 升降压 `-59 V` / `>70 V` 25 Hz 振铃、`200 Hz` IUDMA 中断（零丢帧）与 100% 逐位一致的 1 kHz 16-bit PCM 环回自检。

---

## 开源协议

本软件源所有内核模块、用户态工具/守护进程、脚本及 LuCI 应用均采用 **GNU General Public License v2.0 or later**（`GPL-2.0-or-later`）许可，详见 [LICENSE](LICENSE) 及各源码文件头的 SPDX 声明。
