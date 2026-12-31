// SPDX-License-Identifier: GPL-2.0-or-later
// Sony NSD-G3000T / BCM68580 Pure Open-Source SmartHub LuCI Console
// Home Assistant & Apple Home (Matter 1.4 Bridge, HA MQTT, BLE MiBeacon/BTHome, Z-Wave 700, Local Automation & SPU-M Crypto)

'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require ui';
'require bcm685xx-ui.ui as bui';

var callStatus = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'status' });
var callSaveConfig = rpc.declare({
	object: 'luci.bcm6858-smarthub',
	method: 'save_config',
	params: [
		'enabled', 'device_name', 'discriminator', 'passcode',
		'wifi_rf_lock', 'panel_leds', 'ble_enabled',
		'zwave_ser2net_enabled', 'zwave_ser2net_port',
		'mqtt_enabled', 'mqtt_host', 'mqtt_port', 'mqtt_username',
		'mqtt_password', 'mqtt_discovery_prefix', 'mqtt_interval'
	]
});
var callMatterCmd = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'matter_cmd', params: ['action'] });
var callSaveBle = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'save_ble_device', params: ['mac', 'name', 'bindkey', 'bridge_matter'] });
var callDelBle = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'delete_ble_device', params: ['mac'] });
var callSaveRule = rpc.declare({
	object: 'luci.bcm6858-smarthub',
	method: 'save_rule',
	params: ['id', 'name', 'enabled', 'trigger', 'target_mac', 'threshold', 'action', 'cooldown_secs']
});
var callDelRule = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'delete_rule', params: ['id'] });
var callZwaveProbe = rpc.declare({ object: 'luci.bcm6858-smarthub', method: 'zwave_probe' });

var INPUT_STYLE = 'width:100%;height:32px;padding:0 10px;border-radius:7px;border:1px solid var(--bcm-line);background:var(--bcm-elevated);color:var(--bcm-text);font-size:12px;box-sizing:border-box';
var CARD_STYLE = 'background:var(--bcm-surface);border:1px solid var(--bcm-line);border-radius:12px;padding:16px;margin-bottom:14px';
var BTN_STYLE = 'height:32px;padding:0 14px;border-radius:7px;border:1px solid var(--bcm-line);background:var(--bcm-elevated);color:var(--bcm-text);font-size:12px;font-weight:600;cursor:pointer';
var BTN_PRI = 'height:32px;padding:0 14px;border-radius:7px;border:1px solid #2563eb;background:#2563eb;color:#ffffff;font-size:12px;font-weight:600;cursor:pointer';
var BTN_DANGER = 'height:32px;padding:0 14px;border-radius:7px;border:1px solid #dc2626;background:rgba(220,38,38,0.12);color:#ef4444;font-size:12px;font-weight:600;cursor:pointer';

function badge(text, tone) {
	var colors = {
		ok:   'background:rgba(16,185,129,0.14);color:#10b981;border:1px solid rgba(16,185,129,0.35)',
		warn: 'background:rgba(245,158,11,0.14);color:#f59e0b;border:1px solid rgba(245,158,11,0.35)',
		err:  'background:rgba(239,68,68,0.14);color:#ef4444;border:1px solid rgba(239,68,68,0.35)',
		info: 'background:rgba(59,130,246,0.14);color:#60a5fa;border:1px solid rgba(59,130,246,0.35)',
		mute: 'background:var(--bcm-elevated);color:var(--bcm-muted);border:1px solid var(--bcm-line)'
	};
	return E('span', {
		style: 'display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;' + (colors[tone] || colors.mute)
	}, text);
}

function kpiTile(label, val, sub, tone) {
	return E('div', {
		style: 'background:var(--bcm-elevated);border:1px solid var(--bcm-line);border-radius:10px;padding:12px 14px;min-width:0'
	}, [
		E('div', { style: 'font-size:11px;color:var(--bcm-muted);margin-bottom:4px' }, label),
		E('div', { style: 'font-size:18px;font-weight:700;font-family:var(--bcm-font-mono);color:' + (tone || 'var(--bcm-text)') }, val),
		sub ? E('div', { style: 'font-size:11px;color:var(--bcm-muted);margin-top:3px' }, sub) : ''
	]);
}

function fmtAge(ts) {
	if (!ts) return '-';
	var d = Math.max(0, Math.floor(Date.now() / 1000) - ts);
	if (d < 60) return d + 's 前';
	if (d < 3600) return Math.floor(d / 60) + 'm 前';
	return Math.floor(d / 3600) + 'h 前';
}

return view.extend({
	activeTab: 'matter',
	lastData: null,
	zwaveOverride: null,

	load: function () {
		return callStatus().catch(function () { return {}; });
	},

	saveAll: function (patch) {
		var self = this;
		var c = Object.assign({}, (this.lastData && this.lastData.config) || {}, patch || {});
		return callSaveConfig(
			!!c.enabled,
			c.device_name || 'Sony G3000T',
			parseInt(c.discriminator, 10) || 3840,
			parseInt(c.passcode, 10) || 20202021,
			!!c.wifi_rf_lock,
			!!c.panel_leds,
			!!c.ble_enabled,
			!!c.zwave_ser2net_enabled,
			parseInt(c.zwave_ser2net_port, 10) || 3333,
			!!c.mqtt_enabled,
			c.mqtt_host || '127.0.0.1',
			parseInt(c.mqtt_port, 10) || 1883,
			c.mqtt_username || '',
			c.mqtt_password || '',
			c.mqtt_discovery_prefix || 'homeassistant',
			parseInt(c.mqtt_interval, 10) || 15
		).then(function () {
			ui.addNotification(null, E('p', '配置已保存并重载 SmartHub 服务'), 'info');
			setTimeout(function () { self.refreshNow(); }, 1500);
		}).catch(function (err) {
			ui.addNotification(null, E('p', '保存失败: ' + err), 'error');
		});
	},

	refreshNow: function () {
		var self = this;
		return callStatus().then(function (d) {
			self.lastData = d;
			self.renderActiveTab();
		}).catch(function () {});
	},

	renderMatterTab: function (d) {
		var self = this;
		var cfg = d.config || {};
		var st = d.state || {};
		var m = st.matter || {};
		var hw = st.router_hw || {};
		var mqtt = st.mqtt || {};

		var qrBox = E('div', {
			style: 'width:240px;height:240px;background:#ffffff;border-radius:10px;padding:8px;display:flex;align-items:center;justify-content:center;border:1px solid var(--bcm-line);flex-shrink:0;box-sizing:border-box'
		});
		if (m.qr_svg) {
			// Render as data-URI <img> so LuCI dark-theme CSS can never override SVG fills/contrast
			var qrSrc = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(m.qr_svg)));
			qrBox.appendChild(E('img', {
				src: qrSrc,
				alt: 'Matter Setup QR Code',
				style: 'width:224px;height:224px;display:block;background:#ffffff;image-rendering:pixelated'
			}));
		} else {
			qrBox.appendChild(E('span', { style: 'color:#64748b;font-size:12px' }, '等待服务生成二维码...'));
		}

		var overviewCard = E('div', { style: CARD_STYLE }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px' }, [
				E('div', {}, [
					E('div', { style: 'font-size:14px;font-weight:700' }, 'Home Assistant / Apple 家庭 开源智能中枢状态'),
					E('div', { style: 'font-size:12px;color:var(--bcm-muted);margin-top:2px' },
						'纯本地局域网运行：通过 Matter 1.4 扫码或 MQTT 自动发现接入 Home Assistant，并原生暴露蓝牙传感器、Z-Wave 700 与路由器硬件控制')
				]),
				badge(d.running ? 'SmartHub 在线' : '服务已停止', d.running ? 'ok' : 'err')
			]),
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px' }, [
				kpiTile('守护进程', d.running ? '运行中' : '已停止', 'PID ' + (st.pid || '-') + ' · Matter Bridge', d.running ? '#10b981' : '#ef4444'),
				kpiTile('Matter 1.4 状态', m.commissioned ? ('已入网 (' + (m.fabrics_count || 0) + ')') : '待扫码配网', m.comm_window_open ? '配网窗口已打开 (可扫码)' : '配网窗口已关闭', m.commissioned ? '#10b981' : '#f59e0b'),
				kpiTile('HA MQTT 桥接', mqtt.connected ? '已连接' : (cfg.mqtt_enabled ? '重连中' : '未启用'), mqtt.connected ? mqtt.broker : '在“MQTT/SPU”页配置', mqtt.connected ? '#10b981' : 'var(--bcm-muted)'),
				kpiTile('SoC / 10G PHY 温度',
					(hw.soc_temp_c != null ? hw.soc_temp_c.toFixed(1) : '-') + ' / ' + (hw.phy10g_temp_c != null ? hw.phy10g_temp_c.toFixed(1) : '-') + ' °C',
					'实时上报至 HA / Matter'),
				kpiTile('裸板 Wi-Fi 射频锁', cfg.wifi_rf_lock ? '已锁定保护' : '已解锁',
					'拦截次数: ' + (hw.wifi_lock_blocked_cnt || 0), cfg.wifi_rf_lock ? '#f59e0b' : '#10b981')
			])
		]);

		var pairCard = E('div', { style: CARD_STYLE }, [
			E('div', { style: 'font-size:14px;font-weight:700;margin-bottom:12px' }, 'Home Assistant / Apple 家庭 Matter 1.4 扫码入网'),
			E('div', { style: 'display:flex;gap:18px;flex-wrap:wrap;align-items:flex-start' }, [
				qrBox,
				E('div', { style: 'flex:1;min-width:240px' }, [
					E('div', { style: 'display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap' }, [
						badge('Matter 1.4 Aggregator Bridge (PID 0x8001)', 'info'),
						badge(m.comm_window_open ? '配网窗口 OPEN' : '配网窗口 CLOSED', m.comm_window_open ? 'ok' : 'mute'),
						badge('VID 0xFFF1 (Open-Source)', 'warn')
					]),
					E('div', { style: 'margin-bottom:8px;font-size:12px;color:var(--bcm-muted)' },
						'11 位手动配对码（Home Assistant / Apple 家庭均可直接输入）：'),
					E('div', {
						style: 'font-size:22px;font-weight:700;font-family:var(--bcm-font-mono);letter-spacing:1px;margin-bottom:8px'
					}, m.pairing_code || '3497-011-2332'),
					E('div', { style: 'font-size:11px;font-family:var(--bcm-font-mono);color:var(--bcm-muted);margin-bottom:12px;word-break:break-all' },
						'QR Payload: ' + (m.qr_text || '-')),
					E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px' }, [
						E('button', {
							style: BTN_PRI,
							click: function () {
								callMatterCmd('open_window').then(function () {
									ui.addNotification(null, E('p', '已打开 15 分钟 Matter 配网窗口，现在可在 Home Assistant 或 Apple 家庭中添加'), 'info');
									setTimeout(function () { self.refreshNow(); }, 2200);
								});
							}
						}, '打开 15 分钟配网窗口'),
						E('button', {
							style: BTN_STYLE,
							click: function () {
								callMatterCmd(hw.night_mode ? 'night_off' : 'night_on').then(function () {
									setTimeout(function () { self.refreshNow(); }, 1500);
								});
							}
						}, hw.night_mode ? '关闭夜间模式 (恢复面板灯)' : '开启夜间模式 (熄灭面板灯)'),
						E('button', {
							style: BTN_STYLE,
							click: function () {
								self.saveAll({ wifi_rf_lock: !cfg.wifi_rf_lock });
							}
						}, cfg.wifi_rf_lock ? '解除裸板 Wi-Fi 安全锁 (已装天线)' : '启用裸板 Wi-Fi 安全锁'),
						E('button', {
							style: BTN_DANGER,
							click: function () {
								if (!confirm('确认重置 Matter 配网凭证？重置后需在 Home Assistant / Apple 家庭中重新扫码。')) return;
								callMatterCmd('factory_reset').then(function () {
									ui.addNotification(null, E('p', '已触发 Matter 重置，服务将自动拉起并重新打开配网窗口'), 'info');
									setTimeout(function () { self.refreshNow(); }, 3500);
								});
							}
						}, '重置 Matter 配网')
					]),
					E('div', { style: 'font-size:11px;color:var(--bcm-muted);line-height:1.55' },
						'接入说明：在 Home Assistant（设置 → 设备与服务 → Matter → 添加设备）输入上方 11 位配对码或扫码即可；Apple 家庭扫码如提示“未认证配件”点“仍然添加”即可。也可以在“HA MQTT”标签页启用 MQTT 自动发现实现零扫码自动接入。')
				])
			])
		]);

		var epRows = (m.endpoints || []).map(function (ep) {
			return E('tr', {}, [
				E('td', { style: 'padding:8px;font-family:var(--bcm-font-mono)' }, 'EP ' + ep.endpoint),
				E('td', { style: 'padding:8px;font-weight:600' }, ep.name),
				E('td', { style: 'padding:8px;color:var(--bcm-muted)' }, ep.kind),
				E('td', { style: 'padding:8px' }, badge(ep.reachable ? '在线' : '离线/未绑定', ep.reachable ? 'ok' : 'mute')),
				E('td', { style: 'padding:8px;font-family:var(--bcm-font-mono)' }, ep.value)
			]);
		});

		var fabRows = (m.fabrics || []).map(function (f) {
			return E('tr', {}, [
				E('td', { style: 'padding:6px 8px' }, '#' + f.index),
				E('td', { style: 'padding:6px 8px;font-family:var(--bcm-font-mono)' }, '0x' + (f.vendor_id || 0).toString(16).toUpperCase()),
				E('td', { style: 'padding:6px 8px;font-family:var(--bcm-font-mono)' }, f.fabric_id),
				E('td', { style: 'padding:6px 8px;font-family:var(--bcm-font-mono)' }, f.node_id),
				E('td', { style: 'padding:6px 8px' }, f.label || '-')
			]);
		});

		var epCard = E('div', { style: CARD_STYLE }, [
			E('div', { style: 'font-size:14px;font-weight:700;margin-bottom:10px' }, 'Matter 暴露端点列表（同步至 Home Assistant / Apple 家庭）'),
			E('table', { style: 'width:100%;border-collapse:collapse;font-size:12px' }, [
				E('thead', {}, E('tr', { style: 'border-bottom:1px solid var(--bcm-line);text-align:left;color:var(--bcm-muted)' }, [
					E('th', { style: 'padding:6px 8px' }, '端点'),
					E('th', { style: 'padding:6px 8px' }, '名称'),
					E('th', { style: 'padding:6px 8px' }, 'Matter 类型'),
					E('th', { style: 'padding:6px 8px' }, '可达性'),
					E('th', { style: 'padding:6px 8px' }, '实时状态')
				])),
				E('tbody', {}, epRows.length ? epRows : [E('tr', {}, E('td', { colspan: 5, style: 'padding:12px;color:var(--bcm-muted)' }, '等待服务上报端点...'))])
			]),
			fabRows.length ? E('div', { style: 'margin-top:14px' }, [
				E('div', { style: 'font-size:13px;font-weight:700;margin-bottom:6px' }, '已加入的 Matter Fabric（生态控制器）'),
				E('table', { style: 'width:100%;border-collapse:collapse;font-size:12px' }, [
					E('thead', {}, E('tr', { style: 'border-bottom:1px solid var(--bcm-line);text-align:left;color:var(--bcm-muted)' }, [
						E('th', { style: 'padding:6px 8px' }, 'Index'),
						E('th', { style: 'padding:6px 8px' }, 'VID'),
						E('th', { style: 'padding:6px 8px' }, 'Fabric ID'),
						E('th', { style: 'padding:6px 8px' }, 'Node ID'),
						E('th', { style: 'padding:6px 8px' }, '标签')
					])),
					E('tbody', {}, fabRows)
				])
			]) : ''
		]);

		return E('div', {}, [overviewCard, pairCard, epCard]);
	},

	renderBleTab: function (d) {
		var self = this;
		var cfg = d.config || {};
		var ble = (d.state && d.state.ble) || {};
		var devs = ble.devices || {};
		var macs = Object.keys(devs).sort();

		var inMac = E('input', { style: INPUT_STYLE, placeholder: 'AA:BB:CC:DD:EE:FF' });
		var inName = E('input', { style: INPUT_STYLE, placeholder: '客厅温湿度计' });
		var inKey = E('input', { style: INPUT_STYLE, placeholder: '32 位十六进制 MiBeacon bindkey (未加密可留空)' });
		var inBridge = E('input', { type: 'checkbox', checked: true });

		var rows = macs.map(function (mac) {
			var x = devs[mac];
			var reading = [];
			if (x.temp_c != null) reading.push(x.temp_c.toFixed(1) + '°C');
			if (x.humidity_pct != null) reading.push(x.humidity_pct.toFixed(1) + '%');
			if (x.battery_pct != null) reading.push('电量 ' + x.battery_pct + '%');
			if (x.illuminance_lux != null) reading.push(x.illuminance_lux + ' lx');
			if (x.contact_open != null) reading.push(x.contact_open ? '门窗开' : '门窗关');
			if (x.motion != null) reading.push(x.motion ? '有人移动' : '静止');
			if (x.last_event) reading.push(x.last_event);
			return E('tr', { style: 'border-bottom:1px solid var(--bcm-line)' }, [
				E('td', { style: 'padding:8px;font-family:var(--bcm-font-mono)' }, mac),
				E('td', { style: 'padding:8px' }, [
					E('div', { style: 'font-weight:600' }, x.name || mac),
					E('div', { style: 'font-size:11px;color:var(--bcm-muted)' }, x.model + ' · ' + x.protocol)
				]),
				E('td', { style: 'padding:8px;font-family:var(--bcm-font-mono)' },
					(x.rssi != null && x.rssi < 0) ? (x.rssi + ' dBm') : 'ROM (N/A)'),
				E('td', { style: 'padding:8px' },
					x.encrypted
						? badge(x.decrypted ? '已解密' : '缺 bindkey', x.decrypted ? 'ok' : 'warn')
						: badge('明文广播', 'info')),
				E('td', { style: 'padding:8px;font-family:var(--bcm-font-mono)' }, reading.join(' · ') || '-'),
				E('td', { style: 'padding:8px' }, x.bridge_slot != null ? badge('EP ' + (6 + x.bridge_slot), 'ok') : badge('未桥接', 'mute')),
				E('td', { style: 'padding:8px;color:var(--bcm-muted)' }, fmtAge(x.last_seen_ts)),
				E('td', { style: 'padding:8px;white-space:nowrap' }, [
					E('button', {
						style: BTN_STYLE + ';height:26px;padding:0 8px;margin-right:4px',
						click: function () {
							inMac.value = mac;
							inName.value = x.name || '';
							var found = (cfg.ble_devices || []).filter(function (c) { return c.mac === mac; })[0];
							inKey.value = found ? (found.bindkey || '') : '';
							inBridge.checked = x.bridge_slot != null;
						}
					}, '配置'),
					E('button', {
						style: BTN_DANGER + ';height:26px;padding:0 8px',
						click: function () {
							callDelBle(mac).then(function () { setTimeout(function () { self.refreshNow(); }, 1500); });
						}
					}, '移除')
				])
			]);
		});

		return E('div', {}, [
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px' }, [
					E('div', { style: 'font-size:14px;font-weight:700' }, '板载 BCM20703A2 蓝牙网关 (MiBeacon v2–v5 AES-CCM & BTHome v2)'),
					badge(ble.hci_up ? (ble.hci_dev + ' 扫描中') : '未激活', ble.hci_up ? 'ok' : 'warn')
				]),
				E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px' }, [
					kpiTile('收到广播包', String(ble.packets_total || 0), '原始 HCI LE Report'),
					kpiTile('MiBeacon 帧', String(ble.mibeacon_total || 0), '解密成功 ' + (ble.mibeacon_decrypted || 0)),
					kpiTile('缺密钥帧', String(ble.mibeacon_key_missing || 0), '请在下方填入 bindkey'),
					kpiTile('BTHome v2', String(ble.bthome_total || 0), '已发现设备 ' + macs.length)
				])
			]),
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'font-size:13px;font-weight:700;margin-bottom:10px' }, '添加 / 更新 BLE 设备密钥与 Matter 桥接（最多 4 路 EP 6..9，同时通过 HA MQTT 自动发现上报）'),
				E('div', { style: 'display:grid;grid-template-columns:1fr 1fr 1.6fr auto auto;gap:8px;align-items:center' }, [
					inMac, inName, inKey,
					E('label', { style: 'font-size:12px;display:flex;align-items:center;gap:6px;white-space:nowrap' }, [inBridge, '桥接到 Matter']),
					E('button', {
						style: BTN_PRI,
						click: function () {
							callSaveBle(inMac.value, inName.value, inKey.value, inBridge.checked).then(function (res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', '已保存 BLE 设备配置并重启服务'), 'info');
									setTimeout(function () { self.refreshNow(); }, 1800);
								} else {
									ui.addNotification(null, E('p', (res && res.error) || '保存失败'), 'error');
								}
							});
						}
					}, '保存绑定')
				])
			]),
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'font-size:13px;font-weight:700;margin-bottom:8px' }, '在线发现的 BLE 传感器'),
				E('table', { style: 'width:100%;border-collapse:collapse;font-size:12px' }, [
					E('thead', {}, E('tr', { style: 'border-bottom:1px solid var(--bcm-line);text-align:left;color:var(--bcm-muted)' }, [
						E('th', { style: 'padding:6px 8px' }, 'MAC'),
						E('th', { style: 'padding:6px 8px' }, '设备 / 型号'),
						E('th', { style: 'padding:6px 8px' }, 'RSSI'),
						E('th', { style: 'padding:6px 8px' }, '加密'),
						E('th', { style: 'padding:6px 8px' }, '实时读数'),
						E('th', { style: 'padding:6px 8px' }, 'Matter 槽位'),
						E('th', { style: 'padding:6px 8px' }, '活跃'),
						E('th', { style: 'padding:6px 8px' }, '操作')
					])),
					E('tbody', {}, rows.length ? rows : [E('tr', {}, E('td', { colspan: 8, style: 'padding:14px;color:var(--bcm-muted)' }, '尚未监听到周围 MiBeacon / BTHome 广播（确认蓝牙扫描已开启且周围有 BLE 传感器）'))])
				])
			])
		]);
	},

	renderZwaveTab: function (d) {
		var self = this;
		var cfg = d.config || {};
		var zw = this.zwaveOverride || (d.state && d.state.zwave) || {};
		var inPort = E('input', { style: INPUT_STYLE + ';width:120px', type: 'number', value: String(cfg.zwave_ser2net_port || 3333) });
		var inEn = E('input', { type: 'checkbox', checked: !!cfg.zwave_ser2net_enabled });

		return E('div', {}, [
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px' }, [
					E('div', { style: 'font-size:14px;font-weight:700' }, '板载 Silicon Labs ZGM130S Z-Wave 700 控制器 (/dev/ttyHS0)'),
					badge(zw.present ? '串口在线' : '未检测到串口', zw.present ? 'ok' : 'err')
				]),
				E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-bottom:14px' }, [
					kpiTile('串口设备', zw.device || '/dev/ttyHS0', 'BCM68580 HS_UART 115200 8N1'),
					kpiTile('Z-Wave 协议栈版本', zw.version || '-', zw.lib_name || '等待握手'),
					kpiTile('ser2net TCP 透传', cfg.zwave_ser2net_enabled ? ('已开启 :' + (cfg.zwave_ser2net_port || 3333)) : '已关闭',
						'供 Home Assistant / Z-Wave JS UI 直连')
				]),
				E('div', { style: 'display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding-top:10px;border-top:1px solid var(--bcm-line)' }, [
					E('label', { style: 'display:flex;align-items:center;gap:6px;font-size:12px' }, [inEn, '启用 ser2net TCP 透传']),
					E('span', { style: 'font-size:12px;color:var(--bcm-muted)' }, 'TCP 端口:'),
					inPort,
					E('button', {
						style: BTN_PRI,
						click: function () {
							self.zwaveOverride = null;
							self.saveAll({ zwave_ser2net_enabled: inEn.checked, zwave_ser2net_port: parseInt(inPort.value, 10) || 3333 });
						}
					}, '应用透传设置'),
					E('button', {
						style: BTN_STYLE,
						click: function () {
							callZwaveProbe().then(function (r) {
								if (r && r.ok && r.result) {
									self.zwaveOverride = r.result;
									self.renderActiveTab();
									ui.addNotification(null, E('p', 'ZGM130S 握手返回: ' + (r.result.version || r.result.last_error)), 'info');
								} else {
									ui.addNotification(null, E('p', '探测失败: ' + ((r && r.error) || 'unknown')), 'error');
								}
							});
						}
					}, '立即 SerialAPI 握手探测')
				]),
				cfg.zwave_ser2net_enabled ? E('div', {
					style: 'margin-top:12px;padding:10px 12px;border-radius:8px;background:var(--bcm-elevated);font-family:var(--bcm-font-mono);font-size:12px'
				}, 'Z-Wave JS UI 串口地址：tcp://' + (d.lan_ip || '192.168.1.1') + ':' + (cfg.zwave_ser2net_port || 3333)) : ''
			])
		]);
	},

	renderAutoSpuTab: function (d) {
		var self = this;
		var cfg = d.config || {};
		var st = d.state || {};
		var auto = st.automation || {};
		var mqtt = st.mqtt || {};
		var spu = d.spu || {};

		var rName = E('input', { style: INPUT_STYLE, placeholder: '规则名称 (如 PHY 高温告警)' });
		var rTrig = E('select', { style: INPUT_STYLE }, [
			E('option', { value: 'soc_temp_gt' }, 'SoC 温度高于 (°C)'),
			E('option', { value: 'phy_temp_gt' }, '10G PHY 温度高于 (°C)'),
			E('option', { value: 'ble_temp_gt' }, 'BLE 温度高于 (°C)'),
			E('option', { value: 'ble_temp_lt' }, 'BLE 温度低于 (°C)'),
			E('option', { value: 'ble_humid_gt' }, 'BLE 湿度高于 (%)')
		]);
		var rThr = E('input', { style: INPUT_STYLE, type: 'number', value: '80' });
		var rAct = E('select', { style: INPUT_STYLE }, [
			E('option', { value: 'led_alarm_on' }, '点亮红灯 (red:alarm)'),
			E('option', { value: 'led_alarm_off' }, '熄灭红灯'),
			E('option', { value: 'night_mode_on' }, '开启夜间模式'),
			E('option', { value: 'night_mode_off' }, '关闭夜间模式'),
			E('option', { value: 'mqtt_alert' }, '推送 MQTT 告警')
		]);

		var ruleRows = (cfg.rules || []).map(function (r) {
			return E('tr', { style: 'border-bottom:1px solid var(--bcm-line)' }, [
				E('td', { style: 'padding:6px 8px;font-weight:600' }, r.name),
				E('td', { style: 'padding:6px 8px;font-family:var(--bcm-font-mono)' }, r.trigger + ' ' + r.threshold),
				E('td', { style: 'padding:6px 8px;font-family:var(--bcm-font-mono)' }, r.action),
				E('td', { style: 'padding:6px 8px' }, r.cooldown_secs + 's'),
				E('td', { style: 'padding:6px 8px' }, E('button', {
					style: BTN_DANGER + ';height:24px;padding:0 8px',
					click: function () { callDelRule(r.id).then(function () { setTimeout(function () { self.refreshNow(); }, 1500); }); }
				}, '删除'))
			]);
		});

		var mEn = E('input', { type: 'checkbox', checked: !!cfg.mqtt_enabled });
		var mHost = E('input', { style: INPUT_STYLE, value: cfg.mqtt_host || '127.0.0.1', placeholder: 'Broker IP' });
		var mPort = E('input', { style: INPUT_STYLE, type: 'number', value: String(cfg.mqtt_port || 1883) });
		var mUser = E('input', { style: INPUT_STYLE, value: cfg.mqtt_username || '', placeholder: '用户名 (可选)' });
		var mPass = E('input', { style: INPUT_STYLE, type: 'password', value: cfg.mqtt_password || '', placeholder: '密码 (可选)' });

		var algChips = (spu.algs_sample || []).map(function (a) {
			return E('span', {
				style: 'display:inline-block;padding:2px 7px;margin:2px;border-radius:6px;background:var(--bcm-elevated);border:1px solid var(--bcm-line);font-family:var(--bcm-font-mono);font-size:11px'
			}, a);
		});

		return E('div', {}, [
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px' }, [
					E('div', { style: 'font-size:14px;font-weight:700' }, 'BCM68580 SPU-M 硬件加解密与 PDC DMA 引擎监控'),
					badge(spu.present ? ('SPU-M 在线 · ' + (spu.algs_count || 0) + ' 个硬件算法') : '未检测到 SPU-M', spu.present ? 'ok' : 'warn')
				]),
				E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin-bottom:10px' }, [
					kpiTile('PDC DMA 请求/响应', (spu.pdc_requests || 0) + ' / ' + (spu.pdc_responses || 0), '溢出错误 ' + (spu.pdc_overflow || 0)),
					kpiTile('GICv2 IRQ 150', String(spu.irq_count || 0), 'OFIFO 水位 ' + (spu.ofifo_high_water || 0)),
					kpiTile('Cipher / Hash', (spu.cipher_ops || 0) + ' / ' + (spu.hash_ops || 0), 'HMAC ' + (spu.hmac_ops || 0) + ' · AEAD ' + (spu.aead_ops || 0)),
					kpiTile('硬件吞吐字节', (spu.bytes_req || 0) + ' / ' + (spu.bytes_resp || 0), 'Req / Resp Bytes')
				]),
				algChips.length ? E('div', { style: 'margin-top:6px' }, [
					E('div', { style: 'font-size:11px;color:var(--bcm-muted);margin-bottom:4px' }, '内核已注册的 *-iproc 硬件加密算法（前 24 项）：'),
					E('div', {}, algChips)
				]) : ''
			]),
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px' }, [
					E('div', { style: 'font-size:14px;font-weight:700' }, '本地纯离线自动化规则'),
					badge('累计触发 ' + (auto.triggers_total || 0) + ' 次', 'info')
				]),
				E('div', { style: 'display:grid;grid-template-columns:1.2fr 1.2fr 0.6fr 1.1fr auto;gap:8px;margin-bottom:10px' }, [
					rName, rTrig, rThr, rAct,
					E('button', {
						style: BTN_PRI,
						click: function () {
							callSaveRule('', rName.value || '规则', true, rTrig.value, '', parseFloat(rThr.value) || 80, rAct.value, 60)
								.then(function () { setTimeout(function () { self.refreshNow(); }, 1500); });
						}
					}, '添加规则')
				]),
				E('table', { style: 'width:100%;border-collapse:collapse;font-size:12px' }, [
					E('tbody', {}, ruleRows.length ? ruleRows : [E('tr', {}, E('td', { style: 'padding:8px;color:var(--bcm-muted)' }, '暂无本地自动化规则'))])
				])
			]),
			E('div', { style: CARD_STYLE }, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px' }, [
					E('div', { style: 'font-size:14px;font-weight:700' }, 'Home Assistant MQTT 自动发现桥接'),
					badge(mqtt.connected ? ('已连接 ' + mqtt.broker) : (cfg.mqtt_enabled ? ('重连中: ' + (mqtt.last_error || '')) : '未启用'), mqtt.connected ? 'ok' : 'mute')
				]),
				E('div', { style: 'display:grid;grid-template-columns:auto 1.2fr 0.6fr 1fr 1fr auto;gap:8px;align-items:center' }, [
					E('label', { style: 'font-size:12px;display:flex;align-items:center;gap:5px;white-space:nowrap' }, [mEn, '启用']),
					mHost, mPort, mUser, mPass,
					E('button', {
						style: BTN_PRI,
						click: function () {
							self.saveAll({
								mqtt_enabled: mEn.checked,
								mqtt_host: mHost.value,
								mqtt_port: parseInt(mPort.value, 10) || 1883,
								mqtt_username: mUser.value,
								mqtt_password: mPass.value
							});
						}
					}, '保存 MQTT')
				])
			])
		]);
	},

	renderActiveTab: function () {
		if (!this.tabBody || !this.lastData) return;
		var d = this.lastData;
		var node;
		if (this.activeTab === 'ble') node = this.renderBleTab(d);
		else if (this.activeTab === 'zwave') node = this.renderZwaveTab(d);
		else if (this.activeTab === 'autospu') node = this.renderAutoSpuTab(d);
		else node = this.renderMatterTab(d);
		dom.content(this.tabBody, node);
	},

	render: function (data) {
		var self = this;
		this.lastData = data || {};
		this.tabBody = E('div', {});

		var tabs = [
			{ id: 'matter',  label: '总览与 HA / Matter 接入' },
			{ id: 'ble',     label: '蓝牙 BLE (MiBeacon / BTHome)' },
			{ id: 'zwave',   label: 'Z-Wave 700 (ZGM130S)' },
			{ id: 'autospu', label: 'HA MQTT · 自动化 · SPU-M 加密' }
		];

		var tabBar = E('div', {
			style: 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px;border-bottom:1px solid var(--bcm-line);padding-bottom:10px'
		}, tabs.map(function (t) {
			var btn = E('button', {
				'data-tab': t.id,
				style: (self.activeTab === t.id ? BTN_PRI : BTN_STYLE),
				click: function () {
					self.activeTab = t.id;
					tabBar.querySelectorAll('button').forEach(function (b) {
						b.setAttribute('style', b.getAttribute('data-tab') === self.activeTab ? BTN_PRI : BTN_STYLE);
					});
					self.renderActiveTab();
				}
			}, t.label);
			return btn;
		}));

		this.renderActiveTab();

		poll.add(function () {
			var ae = document.activeElement;
			if (ae && (ae.tagName === 'INPUT' || ae.tagName === 'SELECT' || ae.tagName === 'TEXTAREA'))
				return Promise.resolve();
			return callStatus().then(function (fresh) {
				var prev = self.lastData;
				self.lastData = fresh;
				// Avoid flickering the Matter QR image while scanning unless pairing/mode state actually changed
				if (self.activeTab === 'matter' && prev && prev.state && prev.state.matter && fresh && fresh.state && fresh.state.matter) {
					var pm = prev.state.matter, nm = fresh.state.matter;
					var ph = prev.state.router_hw || {}, nh = fresh.state.router_hw || {};
					if (pm.qr_text && pm.qr_text === nm.qr_text &&
						pm.commissioned === nm.commissioned &&
						pm.comm_window_open === nm.comm_window_open &&
						pm.fabrics_count === nm.fabrics_count &&
						ph.night_mode === nh.night_mode &&
						ph.wifi_rf_lock === nh.wifi_rf_lock) {
						return;
					}
				}
				self.renderActiveTab();
			}).catch(function () {});
		}, 6);

		return E('div', { class: 'bcm-page', style: 'max-width:1180px;margin:0 auto;padding:8px 4px' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px' }, [
				E('div', {}, [
					E('h2', { style: 'margin:0;font-size:20px;font-weight:700' }, 'Sony NSD-G3000T 智能家居中枢 (Pure Open-Source)'),
					E('div', { style: 'font-size:12px;color:var(--bcm-muted);margin-top:2px' },
						'Home Assistant / Apple 家庭 Matter 1.4 网桥 · HA MQTT · BCM20703A2 蓝牙 · ZGM130S Z-Wave 700 · BCM68580 SPU-M')
				]),
				E('button', { style: BTN_STYLE, click: function () { self.refreshNow(); } }, '刷新状态')
			]),
			tabBar,
			this.tabBody
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
