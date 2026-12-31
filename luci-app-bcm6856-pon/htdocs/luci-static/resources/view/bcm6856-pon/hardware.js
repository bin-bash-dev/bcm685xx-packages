// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require dom';
'require ui';
'require bcm6856-pon.common as pon';

function normCmp(val, ci) {
	var s = String(val == null ? '' : val).trim();
	return ci ? s.toLowerCase() : s;
}

function sourceBadge(facVal, actVal, ci, readonly, srcHint) {
	if (readonly)
		return pon.badge(_('Factory Read-Only'), 'muted');
	if (!pon.isSet(actVal))
		return pon.badge(_('Unset'), 'muted');
	if (srcHint === 'uci')
		return pon.badge(_('[Overridden]'), 'warn');
	if (srcHint === 'factory')
		return pon.badge(_('[Factory]'), 'good');
	if (srcHint === 'default')
		return pon.badge(_('[Board Default]'), 'muted');
	if (pon.isSet(facVal) && normCmp(facVal, ci) === normCmp(actVal, ci))
		return pon.badge(_('[Factory]'), 'good');
	if (!pon.isSet(facVal))
		return pon.badge(_('[Board Default]'), 'muted');
	return pon.badge(_('[Overridden]'), 'warn');
}

function crcBadge(crc, valid) {
	if (!pon.isSet(crc) && valid === undefined)
		return pon.badge(_('Not Present'), 'muted');
	if (valid === false)
		return pon.badge(_('CRC Mismatch'), 'danger');
	return pon.badge(_('CRC32 Verified'), 'good');
}

return view.extend({
	fetchData: function() {
		return Promise.all([
			pon.callFactoryIdentity().catch(function() { return null; }),
			pon.callStatus().catch(function() { return null; }),
			pon.callOptical().catch(function() { return null; }),
			pon.callBoard().catch(function() { return {}; }),
			pon.callNetworkDevices().catch(function() { return null; })
		]).then(function(res) {
			return {
				factoryRes: res[0],
				statusRes: res[1],
				opticalRes: res[2],
				board: res[3] || {},
				netDevs: res[4]
			};
		});
	},

	load: function() {
		pon.ensureCss();
		return this.fetchData();
	},

	buildBody: function(data) {
		var fRes = (data && data.factoryRes) || {};
		var sRes = (data && data.statusRes) || {};
		var oRes = Object.assign({}, sRes.optical || {}, (data && data.opticalRes) || {});
		var board = (data && data.board) || {};

		var rawKv = pon.parseKvRaw(fRes.raw);
		var fac = Object.assign({}, rawKv, fRes.factory || fRes.nvmem || {});
		var sources = fRes.sources || {};
		var cfg = (sRes.config && typeof sRes.config === 'object') ? sRes.config : {};
		var hw = (sRes.hardware && typeof sRes.hardware === 'object') ? sRes.hardware : {};
		var rt = Object.assign({}, fRes.runtime || fRes.active || sRes.identity || {});
		var cal = Object.assign({}, rawKv, hw, fRes.calibration || sRes.calibration || oRes.calibration || {});

		var boardFac = pon.pick(fac, [ 'board_id', 'board', 'board_name' ]) || fRes.board;
		var boardAct = pon.pick(rt, [ 'board_id', 'board', 'board_name' ]) || boardFac;
		var devSnFac = pon.pick(fac, [ 'device_sn', 'dev_sn', 'sn' ]);
		var devSnAct = pon.pick(rt, [ 'device_sn', 'dev_sn', 'sn' ]) || devSnFac;
		var gponSnFac = pon.pick(fac, [ 'gpon_sn', 'serial_number', 'pon_sn' ]);
		var gponSnAct = pon.pick(rt, [ 'serial_number', 'gpon_sn', 'pon_sn' ]) || gponSnFac;
		var eponMacFac = pon.pick(fac, [ 'epon_mac', 'onu_mac', 'base_mac', 'pon_mac', 'mac' ]);
		var eponMacAct = pon.pick(rt, [ 'onu_mac', 'epon_mac', 'pon_mac', 'mac' ]) || eponMacFac;
		var bobChipFac = pon.pick(fac, [ 'bob_chiptype', 'bob_chip_type', 'bob_chip', 'chip_type', 'transceiver' ]);
		var socName = (sRes && sRes.soc_name) || 'BCM685xx';
		var bobChipAct = pon.pick(oRes, [ 'model', 'part', 'chip_type' ]) || bobChipFac || _('Optical Transceiver');
		var bobFcsnFac = pon.pick(fac, [ 'bob_fcsn', 'fcsn' ]);
		var bobFcsnAct = pon.pick(rt, [ 'bob_fcsn', 'fcsn' ]) || bobFcsnFac;

		var priCrc = pon.pick(cal, [ 'cal_primary_crc32', 'primary_crc32', 'bosa_cal_crc32', 'crc32' ]);
		var priValid = cal.primary_valid !== undefined ? pon.flag(cal.primary_valid) :
			(fRes.bosa_cal_valid !== undefined && fRes.bosa_cal_valid !== null ? pon.flag(fRes.bosa_cal_valid) :
				(fac.bosa_cal_valid !== undefined && fac.bosa_cal_valid !== null ? pon.flag(fac.bosa_cal_valid) :
					(pon.isSet(priCrc) ? true : undefined)));
		var bakCrc = pon.pick(cal, [ 'cal_backup_crc32', 'backup_crc32', 'bosa_bak_crc32' ]);
		var bakValid = cal.backup_valid !== undefined ? pon.flag(cal.backup_valid) : (pon.isSet(bakCrc) ? true : undefined);

		var vendorFac = pon.pick(fac, [ 'vendor_id' ]);
		var vendorAct = pon.pick(rt, [ 'vendor_id' ]) || vendorFac;
		var oamModelFac = pon.pick(fac, [ 'oam_model' ]);
		var oamModelAct = pon.pick(rt, [ 'oam_model' ]) || oamModelFac;
		var equipFac = pon.pick(fac, [ 'equipment_id' ]);
		var equipAct = pon.pick(rt, [ 'equipment_id' ]) || equipFac;
		var hwVerFac = pon.pick(fac, [ 'hardware_version', 'hw_version' ]);
		var hwVerAct = pon.pick(rt, [ 'hardware_version', 'hw_version' ]) || hwVerFac;
		var swVerFac = pon.pick(fac, [ 'software_version', 'sw_version' ]);
		var swVerAct = pon.pick(rt, [ 'software_version', 'sw_version' ]) || swVerFac;

		var hasActiveMode = pon.isSet(sRes.active_mode) && String(sRes.active_mode).toLowerCase() !== 'none';
		var txHwCap = pon.textVal(sRes.tx_hw_cap || fRes.tx_hw_cap || (sRes.kernel_status && sRes.kernel_status.tx_hw_cap), '2.5g_asym_1577_1270nm');
		var is10gSym = String(txHwCap).toLowerCase() === '10g_sym_1577_1270nm';
		var fmtMode = function(m) {
			if (is10gSym && String(m || '').toLowerCase() === 'epon-d10g')
				return _('10G EPON (Sym / Asym)');
			return pon.modeLabel(m);
		};
		var activeModeStr = hasActiveMode ? fmtMode(sRes.active_mode) : _('Not Locked (None)');
		var cfgModeStr = fmtMode(sRes.configured_mode || sRes.mode || cfg.mode);
		var wavelength = pon.textVal(sRes.optical_wavelength || fRes.optical_wavelength || (sRes.kernel_status && sRes.kernel_status.optical_wavelength), '1577/1270nm');
		var supportedModes = pon.supportedModesFrom(sRes, fRes);
		var supportsMode = function(m) { return supportedModes.indexOf(m) !== -1; };
		var supportedLabels = supportedModes.filter(function(m) { return m !== 'auto'; }).map(fmtMode);

		/* Top 3-card summary grid */
		var topCards = pon.grid([
			pon.card(_('Device Info'), null, pon.rows([
				[ _('Model'), board.model || 'Broadcom BCM685xx' ],
				[ _('SoC'), 'Broadcom ' + socName + ' (XRDP GEN4)' ],
				[ _('System'), board.system || 'ARMv8 Cortex-A53' ],
				[ _('Kernel'), pon.value(board.kernel) ],
				[ _('Firmware'), (board.release && board.release.description) || _('Not provided') ]
			])),
			pon.card(_('Active PON Identity'), null, [
				pon.rows([
					[ 'ONU MAC', pon.value(eponMacAct) ],
					[ _('ITU-T SN'), pon.value(gponSnAct) ],
					[ _('Active Protocol'), activeModeStr ],
					[ _('Configured Mode'), cfgModeStr ],
					[ _('Supported Protocols'), supportedLabels.length ? supportedLabels.join(' / ') : _('Auto Detect') ],
					[ _('TX Hardware Capability'), pon.txHwCapLabel(txHwCap, wavelength) ],
					[ _('Vendor / Equipment'), E('span', {}, [
						pon.value(vendorAct) + ' / ' + pon.value(equipAct),
						' ',
						sourceBadge(vendorFac, vendorAct, false, false, sources.vendor_id)
					]) ]
				]),
				pon.note(_('Identity overrides can be set under Line & Authentication; leave empty to restore factory values.')),
				pon.link(_('Configure Identity & Auth'), 'admin/onu/config')
			]),
			pon.card(_('Optical Calibration / Telemetry'), null, [
				pon.rows([
					[ _('Config Status'), priValid === true ? _('Configured') : (priValid === false ? _('Unconfigured') : _('Not provided')) ],
					[ _('Transceiver Model'), pon.value(bobChipAct) ],
					[ _('Temperature'), pon.fmtTemp(oRes.temperature_c) ],
					[ _('Voltage'), pon.fmtVolt(oRes.voltage_v) ],
					[ _('Tx Bias'), pon.fmtMa(oRes.tx_bias_ma) ],
					[ _('Tx Optical Power'), pon.fmtDbm(oRes.tx_power_dbm) ],
					[ _('Rx Optical Power'), pon.fmtDbm(oRes.rx_power_dbm) ]
				]),
				pon.note(_('Temperature, voltage, and optical power come from SFF-8472 A2h DDM (%s); — is shown when TX/RX is off or absent.').format(bobChipAct))
			])
		]);

		/* Eagle ONU10G Dual-PLL SerDes, Hardware PON MAC & pon0 Silicon Card */
		var sd = (sRes.serdes && typeof sRes.serdes === 'object') ? sRes.serdes : {};
		var pmi = (sd.pmi && typeof sd.pmi === 'object') ? sd.pmi : {};
		var mac = (sRes.mac && typeof sRes.mac === 'object') ? sRes.mac : {};
		var p0 = (sRes.pon0 && typeof sRes.pon0 === 'object') ? sRes.pon0 : {};
		var hs = (sRes.hw_selftest && typeof sRes.hw_selftest === 'object') ? sRes.hw_selftest : {};
		var pllBadges = E('span', { class: 'tyf-led-inline' }, [
			pon.badge('PLL0 ' + (pon.flag(sd.pll0_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.pll0_locked) ? 'good' : 'muted'),
			pon.badge('PLL1 ' + (pon.flag(sd.pll1_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.pll1_locked) ? 'good' : 'muted'),
			pon.badge('CDR ' + (pon.flag(sd.cdr_locked) ? _('Locked') : _('Unlocked')), pon.flag(sd.cdr_locked) ? 'good' : 'muted'),
			pon.badge(_('MAC Clocked') + ': ' + (pon.flag(sd.mac_clocked) ? _('Locked') : _('Unlocked')), pon.flag(sd.mac_clocked) ? 'good' : 'muted')
		]);
		var siliconCard = pon.card(
			_('Eagle ONU10G SerDes & Hardware PON MAC Silicon'),
			pon.badge(pon.flag(sd.serdes_pll_lock || sd.pll_lock) ? _('Dual-PLL Locked') : _('PLL Standby'),
				pon.flag(sd.serdes_pll_lock || sd.pll_lock) ? 'good' : 'muted'),
			[
				pon.rows([
					[ _('Eagle ONU10G Dual-PLL'), pllBadges ],
					[ _('Dual-PLL Mode / Digital Loopback'),
						(pon.flag(sd.dual_pll_mode) ? _('Enabled') : _('Single-PLL')) + ' / ' +
						(pon.flag(sd.dig_lpbk) ? _('Active') : _('Off')) ],
					[ _('PMI IDs (0xd0b9 / d0b1 / d100)'),
						E('span', { class: 'tyf-mono' }, [
							pon.value(pmi.d0b9 || sd.pmi_id_d0b9) + ' / ' +
							pon.value(pmi.d0b1 || sd.pmi_id_d0b1) + ' / ' +
							pon.value(pmi.d100 || sd.pmi_id_d100)
						]) ],
					[ _('PMI Lock Status (PLL0 / PLL1 / CDR 0xd128)'),
						E('span', { class: 'tyf-mono' }, [
							pon.value(pmi.pll0_sts || sd.pmi_pll0_sts) + ' / ' +
							pon.value(pmi.pll1_sts || sd.pmi_pll1_sts) + ' / ' +
							pon.value(pmi.cdr_sts || sd.pmi_cdr_sts)
						]) ],
					[ _('Hardware PON MAC'),
						(pon.flag(mac.hw_active) ? _('Active') : _('Standby')) + ' · ' +
						fmtMode(mac.hw_mode && mac.hw_mode !== 'none' ? mac.hw_mode : 'none') + ' · ' +
						_('Regs Safe') + ': ' + (pon.flag(mac.mac_regs_safe) ? _('Yes') : _('Gated')) ],
					[ _('Laser Inhibit Mask / LLID Mask'),
						E('span', { class: 'tyf-mono' }, [
							pon.value(mac.laser_inhibit_mask) + ' / ' + pon.value(mac.llid_registered_mask)
						]) ],
					[ _('XRDP WAN Netdev (pon0)'),
						p0.present
							? E('span', { class: 'tyf-mono' }, [
								(p0.operstate || 'unknown') + ' · carrier=' + (pon.flag(p0.carrier) ? '1' : '0') +
								' · MTU ' + pon.value(p0.mtu) + ' · ' + pon.value(p0.address)
							])
							: pon.badge(_('Not Present'), 'muted') ],
					[ _('Dark-Fiber HW Loopback Selftest'),
						E('span', {}, [
							pon.badge(String(hs.result || 'IDLE').toUpperCase() === 'PASS' ? _('PASS') :
								(String(hs.result || '').toUpperCase() === 'FAIL' ? _('FAIL') : _('Not Run')),
								String(hs.result || '').toUpperCase() === 'PASS' ? 'good' :
									(String(hs.result || '').toUpperCase() === 'FAIL' ? 'danger' : 'muted')),
							hs.detail ? (' ' + hs.detail) : ''
						]) ]
				]),
				pon.note(_('Pure-source PMI SerDes bring-up (zero proprietary uCode blob). Register reads of GPON/NGPON/EPON MAC blocks remain clock-gated until Eagle PLL lock is verified.'))
			]
		);

		/* Factory NVMEM vs Active Runtime Identity comparison table */
		var idRows = [
			{ name: _('Board ID'), fac: boardFac, act: boardAct, ci: false, ro: true },
			{ name: _('Device SN'), fac: devSnFac, act: devSnAct, ci: false, ro: true },
			{ name: _('GPON SN (ITU-T)'), fac: gponSnFac, act: gponSnAct, ci: true, ro: false, src: sources.serial_number },
			{ name: _('EPON MAC Address'), fac: eponMacFac, act: eponMacAct, ci: true, ro: false, src: sources.onu_mac },
			{ name: _('BoB Chip Type'), fac: bobChipFac, act: bobChipAct, ci: false, ro: true },
			{ name: _('BoB FCSN'), fac: bobFcsnFac, act: bobFcsnAct, ci: false, ro: true },
			{ name: _('Vendor ID (OMCI / OAM)'), fac: vendorFac, act: vendorAct, ci: false, ro: false, src: sources.vendor_id },
			{ name: _('OAM Model ID'), fac: oamModelFac, act: oamModelAct, ci: false, ro: false, src: sources.oam_model },
			{ name: _('Equipment ID'), fac: equipFac, act: equipAct, ci: false, ro: false, src: sources.equipment_id },
			{ name: _('Hardware Version'), fac: hwVerFac, act: hwVerAct, ci: false, ro: false, src: sources.hardware_version },
			{ name: _('Software Version'), fac: swVerFac, act: swVerAct, ci: false, ro: false, src: sources.software_version }
		];

		var trs = idRows.map(function(r) {
			return E('tr', {}, [
				E('td', {}, [ E('strong', {}, [ r.name ]) ]),
				E('td', { class: 'tyf-mono' }, [ pon.value(r.fac) ]),
				E('td', { class: 'tyf-mono' }, [ pon.value(r.act) ]),
				E('td', {}, [ sourceBadge(r.fac, r.act, r.ci, r.ro, r.src) ])
			]);
		});

		trs.push(E('tr', {}, [
			E('td', {}, [ E('strong', {}, [ _('BOSA Calibration Primary CRC32') ]) ]),
			E('td', { class: 'tyf-mono' }, [ pon.textVal(priCrc, priValid === true ? _('Verified') : '—') ]),
			E('td', { class: 'tyf-mono' }, [ pon.textVal(cal.active_source || cal.source, _('ubi_factory Primary')) ]),
			E('td', {}, [ crcBadge(priCrc, priValid) ])
		]));
		trs.push(E('tr', {}, [
			E('td', {}, [ E('strong', {}, [ _('BOSA Calibration Backup CRC32') ]) ]),
			E('td', { class: 'tyf-mono' }, [ pon.value(bakCrc) ]),
			E('td', { class: 'tyf-mono' }, [ pon.isSet(bakCrc) ? _('Standby Fallback') : '—' ]),
			E('td', {}, [ crcBadge(bakCrc, bakValid) ])
		]));

		var compareCard = pon.card(
			_('Factory NVMEM (ubi_factory) vs Active Runtime Identity'),
			pon.badge(_('Read-Only NVMEM'), 'good'),
			[
				E('div', { class: 'tyf-fe-table-wrap', style: 'max-height:none' }, [
					E('table', { class: 'tyf-fe-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [ _('Parameter') ]),
								E('th', {}, [ _('Factory NVMEM (ubi_factory)') ]),
								E('th', {}, [ _('Active Runtime') ]),
								E('th', {}, [ _('Data Source') ])
							])
						]),
						E('tbody', {}, trs)
					])
				]),
				pon.note(_('Factory NVMEM (ubi_factory) is strictly read-only and never written by ImmortalWrt. Clear any override in Line & Authentication to restore factory defaults.'))
			]
		);

		/* Optical Transceiver Hardware Capability Table (dynamic from detected BoB) */
		var capRows = [
			[
				'XG-PON1 (ITU-T G.987)',
				'10 Gbps DS / 2.5 Gbps US',
				'1577 nm / 1270 nm',
				supportsMode('xgpon') ? pon.badge(_('Supported'), 'good') : pon.badge(_('Wavelength Limited'), 'warn'),
				supportsMode('xgpon')
					? _('Native burst-mode 2.5G upstream driver on detected 1577/1270 nm optics + %s WAN SerDes.').format(socName)
					: _('%s MAC supports XG-PON1; installed optical transceiver is filtered for 1490/1310 nm.').format(socName)
			],
			[
				is10gSym ? (_('10G EPON (Sym / Asym)') + ' (802.3av)') : '10G-EPON Asymmetric (802.3av)',
				is10gSym ? '10 Gbps DS / 10 Gbps US' : '10 Gbps DS / 1.25 Gbps US',
				'1577 nm / 1270 nm',
				supportsMode('epon-d10g') ? pon.badge(_('Supported'), 'good') : pon.badge(_('Wavelength Limited'), 'warn'),
				supportsMode('epon-d10g')
					? (is10gSym
						? _('Supported by detected 10G/10G symmetric 1577/1270 nm optics and %s 10G-EPON MAC (supports 10G/10G symmetric and 10G/1G asymmetric).').format(socName)
						: _('Supported by detected 1577/1270 nm dual-rate receiver and 1.25G/2.5G upstream burst TX driver.'))
					: _('%s MAC supports 10G-EPON; installed optical transceiver is filtered for 1490/1310 nm.').format(socName)
			],
			[
				'GPON (ITU-T G.984)',
				'2.5 Gbps DS / 1.25 Gbps US',
				'1490 nm / 1310 nm',
				supportsMode('gpon') ? pon.badge(_('Supported'), 'good') : pon.badge(_('Wavelength Limited'), 'warn'),
				supportsMode('gpon')
					? _('Supported by detected 1490/1310 nm optical transceiver and %s GPON MAC.').format(socName)
					: _('%s MAC supports GPON; installed optics are filtered for 1577/1270 nm 10G PON (hidden in configuration).').format(socName)
			],
			[
				'EPON (IEEE 802.3ah)',
				'1.25 Gbps DS / 1.25 Gbps US',
				'1490 nm / 1310 nm',
				supportsMode('epon') ? pon.badge(_('Supported'), 'good') : pon.badge(_('Wavelength Limited'), 'warn'),
				supportsMode('epon')
					? _('Supported by detected 1490/1310 nm optical transceiver and %s 1G EPON MAC.').format(socName)
					: _('%s MAC supports 1G EPON; installed optics are filtered for 1577/1270 nm 10G PON (hidden in configuration).').format(socName)
			],
			[
				'XGS-PON (ITU-T G.9807.1)',
				'10 Gbps DS / 10 Gbps US',
				'1577 nm / 1270 nm',
				supportsMode('xgspon') ? pon.badge(_('Supported'), 'good') : pon.badge(_('Unsupported'), 'danger'),
				supportsMode('xgspon')
					? _('Supported by detected 10G/10G symmetric optics and %s XGS-PON MAC + Eagle ONU10G SerDes.').format(socName)
					: _('Unsupported by installed hardware: TX burst laser driver or SoC is rated up to 2.5G US only (not 10G US).')
			]
		];

		var capCard = pon.card(
			_('Optical Transceiver Hardware Capability'),
			pon.badge(bobChipAct + ' · ' + pon.txHwCapLabel(txHwCap, wavelength), 'good'),
			[
				E('div', { class: 'tyf-fe-table-wrap', style: 'max-height:none' }, [
					E('table', { class: 'tyf-fe-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [ _('PON Standard') ]),
								E('th', {}, [ _('Line Rate') ]),
								E('th', {}, [ _('Wavelengths') ]),
								E('th', {}, [ _('Support') ]),
								E('th', {}, [ _('Hardware Notes') ])
							])
						]),
						E('tbody', {}, capRows.map(function(r) {
							return E('tr', {}, [
								E('td', {}, [ E('strong', {}, [ r[0] ]) ]),
								E('td', { class: 'tyf-mono' }, [ r[1] ]),
								E('td', { class: 'tyf-mono' }, [ r[2] ]),
								E('td', {}, [ r[3] ]),
								E('td', {}, [ r[4] ])
							]);
						}))
					])
				])
			]
		);

		/* Port MAC Addresses card */
		var portList = pon.collectPorts(data && data.netDevs, null);
		var macCard = portList.length ? pon.card(
			_('Port MAC Addresses'),
			null,
			pon.rows(portList.map(function(p) {
				return [ p.role ? (p.name + ' (' + p.role + ')') : p.name, pon.value(p.mac) ];
			}))
		) : null;

		return E('div', {}, [
			(!data || (!data.factoryRes && !data.statusRes))
				? E('p', { class: 'alert-message warning' }, [ _('Failed to read PON identity.') ])
				: null,
			topCards,
			siliconCard,
			compareCard,
			capCard,
			macCard,
			pon.note(_('Preserves the native factory identity and calibration import flow. This page does not write MTD/UBI partitions or read identity data from other devices.'))
		]);
	},

	render: function(initial) {
		var self = this;
		pon.ensureCss();
		var boardModel = (initial && initial.board && initial.board.model) || 'Broadcom BCM685xx';
		var liveHost = E('div', { class: 'tyf-live' }, [ this.buildBody(initial) ]);
		var updatedEl = E('span', { class: 'tyf-updated' }, [
			_('Updated %s').format(new Date().toLocaleTimeString())
		]);

		function refresh() {
			return self.fetchData().then(function(next) {
				dom.content(liveHost, self.buildBody(next));
				updatedEl.textContent = _('Updated %s').format(new Date().toLocaleTimeString());
			});
		}

		return E('div', { class: 'tyf-pon cbi-map' }, [
			pon.pageHeader(
				boardModel,
				_('Hardware Identity'),
				_('Reads the active hardware identity and ubi_factory NVMEM calibration without writing to factory partitions or exporting credentials.'),
				updatedEl,
				ui.createHandlerFn(self, refresh)
			),
			liveHost
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
