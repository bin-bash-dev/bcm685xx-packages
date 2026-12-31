// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require dom';
'require bcm6856-pon.common as pon';

function byteLimit(limit) {
	return function(section, text) {
		if (!text)
			return true;
		if (/[\x00-\x1f\x7f]/.test(text))
			return _('Control characters are not allowed.');
		return new TextEncoder().encode(text).length <= limit || _('Maximum %d bytes allowed.').format(limit);
	};
}

function asciiOrHexLimit(maxBytes) {
	var maxHex = maxBytes * 2;
	var hexRe = new RegExp('^(?:[0-9a-fA-F]{2}){1,' + maxBytes + '}$');
	return function(section, text) {
		if (!text)
			return true;
		if (hexRe.test(text))
			return true;
		if (/[\x00-\x1f\x7f]/.test(text))
			return _('Control characters are not allowed.');
		return new TextEncoder().encode(text).length <= maxBytes ||
			_('Enter up to %d ASCII bytes or up to %d even-length hex characters.').format(maxBytes, maxHex);
	};
}

function parseOmccVersion(text) {
	var t = String(text || '').trim();
	if (!t)
		return null;
	var n;
	if (/^0x[0-9a-f]{2}$/i.test(t))
		n = parseInt(t.slice(2), 16);
	else if (/^[0-9]+$/.test(t))
		n = parseInt(t, 10);
	else
		return null;
	if (!isFinite(n) || n < 0x80 || n > 0xb4)
		return null;
	return '0x' + n.toString(16).padStart(2, '0');
}

function validateHexU16(section, text) {
	if (!text)
		return true;
	var t = String(text).trim();
	var n;
	if (/^0x[0-9a-f]{1,4}$/i.test(t))
		n = parseInt(t.slice(2), 16);
	else if (/^[0-9]+$/.test(t))
		n = parseInt(t, 10);
	else
		return _('Enter a 16-bit hex value (e.g. 0x0a01) or integer between 0 and 65535.');
	return (isFinite(n) && n >= 0 && n <= 0xffff) ||
		_('Enter a 16-bit hex value (e.g. 0x0a01) or integer between 0 and 65535.');
}

var OLT_PRESETS = [
	{
		id: 'huawei_ma5800',
		title: _('Huawei MA5800 XG-PON'),
		desc: _('Enables Extended OMCI (0x0B), OMCC 0xb0, Huawei private ME 350/351/0xFF32 compatibility, SN||SN default PSK fallback, VEIP 0x0a01, and IPTV fraglist-GRO protection.'),
		options: {
			olt_profile: 'huawei_ma5800',
			mode: 'xgpon',
			carrier: 'auto',
			onu_type: 'hgu',
			omcc_version: '0xb0',
			omci_extended: '1',
			disable_enhanced_security: '0',
			zero_psk_mode: 'sn_repeat',
			veip_entity_id: '0x0a01',
			huawei_compat: '1',
			loid_pad_omci: 'trailing',
			disable_fraglist_gro: '1'
		}
	},
	{
		id: 'zte_c300',
		title: _('ZTE C300/C600 XG-PON'),
		desc: _('Configures Extended OMCI (0x0B), OMCC 0xb0, ME 332 dual-mode (ITU-16 + ZTE-17) with zero16 fallback, ME 247:0 stub, standard CTC OUI 11:11:11, and IPTV fraglist-GRO protection.'),
		options: {
			olt_profile: 'zte_c300',
			mode: 'xgpon',
			carrier: 'auto',
			onu_type: 'hgu',
			omcc_version: '0xb0',
			omci_extended: '1',
			disable_enhanced_security: '0',
			zero_psk_mode: 'zero16',
			veip_entity_id: '0x0a01',
			huawei_compat: '0',
			oam_oui: '11:11:11',
			loid_pad_omci: 'trailing',
			disable_fraglist_gro: '1'
		}
	},
	{
		id: 'nokia_alcl',
		title: _('Nokia ALCL 7360 HGU'),
		desc: _('Selects ALCL 7360 ISAM HGU template: VEIP 0xff01, OMCC 0xb2, Extended OMCI (0x0B), Circuit Pack 0xFFFF / ANI-G 0x8001, and IPTV fraglist-GRO protection.'),
		options: {
			olt_profile: 'nokia_alcl',
			mode: 'xgpon',
			carrier: 'auto',
			onu_type: 'hgu',
			omcc_version: '0xb2',
			omci_extended: '1',
			disable_enhanced_security: '0',
			zero_psk_mode: 'zero16',
			veip_entity_id: '0xff01',
			huawei_compat: '0',
			loid_pad_omci: 'trailing',
			disable_fraglist_gro: '1'
		}
	},
	{
		id: 'ctc_10gepon',
		title: _('China Telecom 10G-EPON'),
		desc: _('Configures 10G-EPON Asymmetric, CTC 2.1/3.0 OAM (OUI 11:11:11), 54-byte CTC SN format, leading-zero LOID padding, and LOID auth mode.'),
		options: {
			olt_profile: 'ctc_10gepon',
			mode: 'epon-d10g',
			carrier: 'ctc',
			operator_id: 'CTC',
			auth_mode: 'loid',
			onu_type: 'hgu',
			epon_sn_format: 'ctc54',
			oam_oui: '11:11:11',
			loid_pad_oam: 'leading',
			huawei_compat: '0',
			force_service_ready: '0',
			disable_fraglist_gro: '1'
		}
	},
	{
		id: 'cu_epon',
		title: _('China Unicom EPON / Huawei'),
		desc: _('Configures 10G-EPON Asymmetric for China Unicom / Huawei OLTs: Huawei OUI bc:61:4e, 0xE7 dynamic auth compatibility, 54-byte Huawei SN block, and auto auth fallback.'),
		options: {
			olt_profile: 'cu_epon',
			mode: 'epon-d10g',
			carrier: 'cuc',
			operator_id: 'CU',
			auth_mode: 'auto',
			onu_type: 'hgu',
			epon_sn_format: 'huawei54',
			oam_oui: 'bc:61:4e',
			loid_pad_oam: 'leading',
			huawei_compat: '1',
			force_service_ready: '0',
			disable_fraglist_gro: '1'
		}
	},
	{
		id: 'cmcc_xgpon',
		title: _('China Mobile XG-PON'),
		desc: _('Configures XG-PON1 for China Mobile lines: Password/Registration ID auth mode (hides CTC 0xFFFA), OMCC 0xb0, Extended OMCI (0x0B), and zero16 PSK fallback.'),
		options: {
			olt_profile: 'cmcc_xgpon',
			mode: 'xgpon',
			carrier: 'cmcc',
			operator_id: 'CMCC',
			auth_mode: 'password',
			onu_type: 'hgu',
			omcc_version: '0xb0',
			omci_extended: '1',
			disable_enhanced_security: '0',
			zero_psk_mode: 'zero16',
			veip_entity_id: '0x0a01',
			huawei_compat: '0',
			disable_fraglist_gro: '1'
		}
	}
];

return view.extend({
	load: function() {
		pon.ensureCss();
		return Promise.all([
			uci.load('pon').catch(function() { return null; }),
			pon.callFactoryIdentity().catch(function() { return {}; }),
			pon.callStatus().catch(function() { return null; }),
			pon.callBoard().catch(function() { return {}; })
		]);
	},

	applyPreset: function(preset) {
		if (!uci.get('pon', 'pon'))
			uci.add('pon', 'pon', 'pon');
		Object.keys(preset.options).forEach(function(k) {
			uci.set('pon', 'pon', k, preset.options[k]);
		});
		return uci.save().then(function() {
			return uci.changes();
		}).then(function(changes) {
			var hasChanges = changes && Object.keys(changes).length > 0;
			return hasChanges ? uci.apply(10) : Promise.resolve();
		}).then(function() {
			if (ui.changes && typeof ui.changes.init === 'function')
				ui.changes.init();
			return pon.callApply().catch(function() { return null; });
		}).then(function() {
			ui.addNotification(null, E('p', {}, [
				_('Preset "%s" applied cleanly (LOID, SN, MAC, and passwords were preserved).').format(preset.title)
			]), 'info');
			window.location.reload();
		}).catch(function(err) {
			ui.addNotification(_('Apply Error'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
		});
	},

	render: function(data) {
		var self = this;
		pon.ensureCss();
		var facRes = data[1] || {};
		var stRes = data[2] || null;
		var board = data[3] || {};
		var fac = facRes.factory || facRes.nvmem || facRes || {};
		var defs = facRes.defaults || {};
		var supportedModes = pon.supportedModesFrom(stRes, facRes);
		var supportsMode = function(mode) { return supportedModes.indexOf(mode) !== -1; };
		var bobChip = pon.pick((stRes && stRes.optical) || {}, [ 'model', 'part' ]) ||
			pon.pick(fac, [ 'bob_chiptype', 'bob_chip_type' ]) ||
			pon.pick(facRes.runtime || {}, [ 'bob_chip_type' ]) || _('Optical Transceiver');
		var wavelength = (stRes && stRes.optical_wavelength) || facRes.optical_wavelength || '1577/1270nm';
		var txHwCap = String(
			(stRes && (stRes.tx_hw_cap || (stRes.kernel_status && stRes.kernel_status.tx_hw_cap))) ||
			facRes.tx_hw_cap || ''
		).toLowerCase();
		var is10gSym = (txHwCap === '10g_sym_1577_1270nm');
		var epon10gLabel = is10gSym ? _('10G EPON (Sym / Asym)') : _('10G EPON (Asymmetric)');
		var concreteModeLabels = supportedModes.filter(function(m) { return m !== 'auto'; }).map(function(m) {
			return (m === 'epon-d10g' && is10gSym) ? epon10gLabel : pon.modeLabel(m);
		});

		if (!uci.get('pon', 'pon'))
			uci.add('pon', 'pon', 'pon');

		var m = new form.Map(
			'pon',
			_('Line Configuration'),
			_('Enter only the parameters required by your ISP. Changes take effect after Save & Apply; the optical link may briefly reconnect.')
		);
		if (!L.hasViewPermission())
			m.readonly = true;

		var s = m.section(form.NamedSection, 'pon', 'pon');
		s.anonymous = true;
		s.addremove = false;

		s.tab('general', _('General & Mode'));
		s.tab('auth', _('Authentication'), _('All authentication parameters are optional. Fields left empty automatically inherit verified factory defaults from ubi_factory NVMEM.'));
		s.tab('omci', _('OMCI & Device Identity'));
		s.tab('presets', _('Quick Presets / Reset'));

		/* ===== Tab 1: General & Mode ===== */
		var o = s.taboption('general', form.Flag, 'enabled', _('Enable Optical Link'));
		o.default = '1';
		o.rmempty = false;
		o.description = _('Master switch for BCM685xx optical PON initialization and OMCI/OAM daemon.');

		var MODE_OPTIONS = [
			[ 'auto', _('Auto Detect') ],
			[ 'xgspon', _('XGS-PON (10G DS / 10G US)') ],
			[ 'xgpon', _('XG-PON (10G DS / 2.5G US)') ],
			[ 'epon-d10g', epon10gLabel ],
			[ 'gpon', 'GPON' ],
			[ 'epon', 'EPON' ]
		];

		o = s.taboption('general', form.ListValue, 'mode', _('Line Protocol'));
		MODE_OPTIONS.forEach(function(opt) {
			if (supportsMode(opt[0]))
				o.value(opt[0], opt[1]);
		});
		o.default = 'auto';
		o.rmempty = false;
		o.load = function(section_id) {
			var v = form.ListValue.prototype.load.call(this, section_id);
			if (v && !supportsMode(String(v).toLowerCase()))
				return 'auto';
			return v;
		};
		o.description = _('Filtered automatically by detected optical transceiver (%s, %s). Supported: %s.').format(
			bobChip,
			wavelength,
			concreteModeLabels.length ? concreteModeLabels.join(' / ') : _('Auto Detect')
		);

		var OLT_PROFILE_OPTIONS = [
			[ 'auto', _('Auto (Standard G.988 / CTC 3.0)'), null ],
			[ 'huawei_ma5800', _('Huawei MA5800 XG-PON'), 'xgpon' ],
			[ 'zte_c300', _('ZTE C300/C600 XG-PON'), 'xgpon' ],
			[ 'fiberhome', _('FiberHome AN5516 / AN6000'), null ],
			[ 'nokia_alcl', _('Nokia ALCL 7360 HGU'), 'xgpon' ],
			[ 'ctc_10gepon', _('China Telecom 10G-EPON'), 'epon-d10g' ],
			[ 'cu_epon', _('China Unicom EPON / Huawei'), 'epon-d10g' ],
			[ 'cmcc_xgpon', _('China Mobile XG-PON'), 'xgpon' ]
		];

		o = s.taboption('general', form.ListValue, 'olt_profile', _('OLT Compatibility Profile'));
		OLT_PROFILE_OPTIONS.forEach(function(opt) {
			if (!opt[2] || supportsMode(opt[2]))
				o.value(opt[0], opt[1]);
		});
		o.default = 'auto';
		o.rmempty = false;
		o.description = _('Select an OLT compatibility profile or use one-click buttons under Quick Presets / Reset to populate recommended parameters.');

		o = s.taboption('general', form.Value, 'llid_count', _('EPON Logical Links'));
		o.datatype = 'and(uinteger,range(1,32))';
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		[ 'auto', 'epon-d10g', 'epon' ].forEach(function(em) {
			if (supportsMode(em))
				o.depends('mode', em);
		});
		o.description = _('Usually 1.');

		o = s.taboption('general', form.DummyValue, '_laser_safety_notice', _('Laser TX Eye-Safety Control'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var txWl = pon.txWavelengthLabel(stRes, facRes);
			return E('div', { style: 'padding:10px 12px;border-radius:var(--tyf-radius-ctl,6px);border:1px solid var(--tyf-border);background:var(--tyf-inset);font-size:12.5px;line-height:1.6' }, [
				E('strong', {}, [ _('Protected Control:') ]),
				' ',
				_('For Class 1/1M %s eye-safety and anti-rogue-ONU protection, laser_tx_enable is managed with an explicit confirmation interlock on the Status page.').format(txWl),
				' ',
				E('a', { href: L.url('admin/onu/status'), style: 'font-weight:600' }, [ _('Open Laser Control on Status Page →') ])
			]);
		};

		/* ===== Tab 2: Authentication ===== */
		o = s.taboption('auth', form.ListValue, 'auth_mode', _('Authentication Mode'));
		o.value('auto', _('Auto Detect'));
		o.value('loid', _('LOID Authentication'));
		o.value('password', _('PLOAM Password / Registration ID'));
		o.value('mac', _('EPON Pure MAC Authentication'));
		o.default = 'auto';
		o.rmempty = false;
		o.description = _('Controls whether CTC LOID ME 0xFFFA is exposed (hidden on pure Password/SN lines to avoid false OLT rejection) and EPON OAM auth fallback.');

		o = s.taboption('auth', form.Value, 'serial_number', _('ONU Serial Number (SN)'));
		o.validate = function(section, text) {
			if (!text)
				return true;
			return /^(?:[\x21-\x7e]{4}[0-9a-fA-F]{8}|[0-9a-fA-F]{16})$/.test(text) ||
				_('Please enter a valid 12-char SN or 16-char hex SN.');
		};
		pon.bindFactoryField(o, 'serial_number', fac, defs, {
			factoryKey: 'gpon_sn',
			caseInsensitive: true,
			placeholder: 'TYGC12345678',
			extraDesc: _('Supports 12-char SN or 16-char hex.')
		});

		o = s.taboption('auth', form.Value, 'onu_mac', _('ONU MAC Address'));
		o.datatype = 'macaddr';
		o.validate = function(section, text) {
			if (!text)
				return true;
			if (!/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(text))
				return _('Enter a valid MAC address (XX:XX:XX:XX:XX:XX).');
			if ((parseInt(text.slice(0, 2), 16) & 1) || /^00(?::00){5}$/.test(text))
				return _('Please enter a non-zero unicast MAC address, or leave empty to use the factory identity.');
			return true;
		};
		pon.bindFactoryField(o, 'onu_mac', fac, defs, {
			factoryKey: 'epon_mac',
			caseInsensitive: true,
			placeholder: _('Leave empty for factory MAC'),
			extraDesc: _('Used for EPON / 10G-EPON MPCP registration.')
		});

		o = s.taboption('auth', form.Value, 'ploam_password', _('PLOAM Password'));
		o.password = true;
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = asciiOrHexLimit(10);
		o.description = _('GPON legacy PLOAM password (G.984, up to 10 ASCII bytes or 20 hex chars).');

		o = s.taboption('auth', form.Value, 'registration_id', 'Registration ID');
		o.password = true;
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = asciiOrHexLimit(36);
		o.description = _('ITU-T G.987 XG-PON1 Registration ID (up to 36 ASCII bytes or 72 even-length hex chars).');

		o = s.taboption('auth', form.Value, 'loid', 'LOID');
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = byteLimit(24);
		o.description = _('China Telecom / Unicom / Mobile Logical ONU Identifier (up to 24 bytes).');

		o = s.taboption('auth', form.Value, 'loid_password', _('LOID Password'));
		o.password = true;
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = byteLimit(12);
		o.description = _('Optional password paired with LOID (up to 12 bytes).');

		o = s.taboption('auth', form.ListValue, 'loid_pad_omci', _('OMCI LOID Padding'));
		o.value('trailing', _('Trailing Null Pad (Default)'));
		o.value('leading', _('Leading Null Pad'));
		o.default = 'trailing';
		o.rmempty = false;
		o.description = _('Byte alignment used for LOID/Password in OMCI ME 0xFFFA (G.988/CTC).');

		o = s.taboption('auth', form.ListValue, 'loid_pad_oam', _('EPON OAM LOID Padding'));
		o.value('leading', _('Leading Null Pad (CTC Default)'));
		o.value('trailing', _('Trailing Null Pad'));
		o.default = 'leading';
		o.rmempty = false;
		o.description = _('Byte alignment used for LOID/Password in EPON CTC OAM Auth Response.');

		o = s.taboption('auth', form.Value, 'omci_psk', _('OMCI Enhanced Auth PSK'));
		o.password = true;
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = function(section, text) {
			return !text || /^[0-9a-fA-F]{32}$/.test(text) || _('Please enter a 32-char hexadecimal key.');
		};
		o.description = _('Enter the 32-char hex key when required by your ISP for G.988 Class 332 enhanced security.');

		o = s.taboption('auth', form.ListValue, 'zero_psk_mode', _('ME 332 Default PSK Mode'));
		o.value('zero16', _('16-Byte All-Zero Key (Default)'));
		o.value('sn_repeat', _('SN || SN (Huawei Default)'));
		o.value('cmac_zero', _('AES-CMAC Zero Fallback'));
		o.default = 'zero16';
		o.rmempty = false;
		o.description = _('Fallback PSK strategy when OMCI Enhanced Auth PSK is empty and OLT initiates ME 332 mutual authentication.');

		o = s.taboption('auth', form.Value, 'oam_auth_info', _('EPON OAM Auth Info (c7/0005)'));
		o.password = true;
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Optional');
		o.validate = asciiOrHexLimit(10);
		o.description = _('Optional 10-byte (or 20-char hex) credential returned for EPON CTC OAM branch 0xc7 leaf 0x0005.');

		/* ===== Tab 3: OMCI & Device Identity ===== */
		o = s.taboption('omci', form.ListValue, 'carrier', _('Carrier Profile'));
		o.value('auto', _('Auto Detect'));
		o.value('ctc', _('China Telecom (CTC)'));
		o.value('cuc', _('China Unicom (CUC)'));
		o.value('cmcc', _('China Mobile (CMCC)'));
		o.default = 'auto';
		o.rmempty = false;
		o.description = _('Selects carrier-specific OMCI/OAM extensions such as ME 0xFFF9 (CTC) vs ME 0xFFB1 (CUC).');

		o = s.taboption('omci', form.ListValue, 'onu_type', _('ONU Device Type'));
		o.value('hgu', _('HGU (Home Gateway Unit)'));
		o.value('sfu', _('SFU (Single Family Unit / Bridge)'));
		o.value('sbu', _('SBU (Single Business Unit)'));
		o.default = 'hgu';
		o.rmempty = false;
		o.description = _('Reported via carrier capability ME (0xFFF9 / 0xFFB1) and VEIP/UNI topology.');

		o = s.taboption('omci', form.Value, 'vendor_id', _('Vendor ID'));
		o.validate = byteLimit(4);
		pon.bindFactoryField(o, 'vendor_id', fac, defs, {
			placeholder: 'TYGC',
			extraDesc: _('4-byte ASCII Vendor ID reported in OMCI ONU-G (ME 256) and CTC OAM.')
		});

		o = s.taboption('omci', form.Value, 'oam_model', _('OAM Model ID'));
		o.validate = byteLimit(16);
		pon.bindFactoryField(o, 'oam_model', fac, defs, {
			placeholder: 'BCM685xx',
			extraDesc: _('EPON CTC OAM Model identifier (up to 16 bytes).')
		});

		o = s.taboption('omci', form.Value, 'equipment_id', _('Equipment ID'));
		o.validate = byteLimit(20);
		pon.bindFactoryField(o, 'equipment_id', fac, defs, {
			placeholder: 'BCM685xx',
			extraDesc: _('Up to 20 bytes reported in OMCI ONU2-G (ME 257).')
		});

		o = s.taboption('omci', form.Value, 'hardware_version', _('Hardware Version'));
		o.validate = byteLimit(16);
		pon.bindFactoryField(o, 'hardware_version', fac, defs, {
			placeholder: 'V1.0',
			extraDesc: _('Up to 14 bytes in ITU-T modes, up to 16 bytes in EPON modes.')
		});

		o = s.taboption('omci', form.Value, 'software_version', _('Software Version'));
		o.validate = byteLimit(16);
		pon.bindFactoryField(o, 'software_version', fac, defs, {
			placeholder: 'ImmortalWrt618',
			extraDesc: _('Up to 14 bytes in ITU-T modes, up to 16 bytes in EPON modes.')
		});

		o = s.taboption('omci', form.Value, 'software_version_1', _('Standby Software Version (ME 7:1)'));
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Leave empty to mirror primary version');
		o.validate = byteLimit(14);
		o.description = _('Optional secondary software image version reported in OMCI Software Image ME 7 instance 1 (up to 14 bytes).');

		o = s.taboption('omci', form.Value, 'operator_id', _('OMCI Operator ID'));
		o.rmempty = true;
		o.retain = true;
		o.placeholder = _('Leave empty for default');
		o.validate = byteLimit(4);
		o.description = _('Enter if required by your ISP, up to 4 bytes (e.g. CTC / CU / CMCC).');

		o = s.taboption('omci', form.Value, 'omcc_version', _('OMCC Version'));
		[
			[ '0x80', '0x80 (G.984.4)' ],
			[ '0x86', _('0x86 (Compatibility)') ],
			[ '0x96', '0x96' ],
			[ '0xa0', _('0xa0 (G.988 Default)') ],
			[ '0xa3', '0xa3' ],
			[ '0xb0', _('0xb0 (XG-PON1 Extended)') ],
			[ '0xb2', _('0xb2 (ALCL / G.988 Amd.2)') ],
			[ '0xb4', '0xb4' ]
		].forEach(function(item) { o.value(item[0], item[1]); });
		o.validate = function(section, text) {
			return !text || parseOmccVersion(text) !== null || _('Enter an OMCC version between 0x80 and 0xb4, or leave empty to use the factory/default value.');
		};
		pon.bindFactoryField(o, 'omcc_version', fac, defs, {
			caseInsensitive: true,
			normalize: function(v) { return parseOmccVersion(v) || v; },
			extraDesc: _('Usually keep the factory or default value. Try 0x80 or 0x86 if the OLT rejects OMCI provisioning.')
		});

		o = s.taboption('omci', form.Flag, 'omci_extended', _('Enable Extended OMCI (0x0B)'));
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		o.description = _('Supports ITU-T G.988 Extended OMCI (Device ID 0x0B, variable length up to 1980 bytes) alongside Baseline 0x0A.');

		o = s.taboption('omci', form.Flag, 'disable_enhanced_security', _('Disable OMCI Enhanced Security (Class 332)'));
		o.default = '0';
		o.rmempty = false;
		o.retain = true;
		o.description = _('Not disabled by default. Enable only if the line does not support enhanced security; independent of OMCC version.');

		o = s.taboption('omci', form.Value, 'veip_entity_id', _('VEIP Entity ID (ME 329)'));
		o.value('0x0a01', _('0x0a01 (Standard / Huawei / ZTE)'));
		o.value('0x0701', _('0x0701 (FiberHome / Alt HGU)'));
		o.value('0xff01', _('0xff01 (Nokia ALCL HGU)'));
		o.default = '0x0a01';
		o.rmempty = false;
		o.retain = true;
		o.validate = validateHexU16;
		o.description = _('Managed Entity ID for Virtual Ethernet Interface Point (ME 329). Use 0xff01 for Nokia ALCL 7360 ISAM HGU templates.');

		o = s.taboption('omci', form.Value, 'vendor_product_code', _('Vendor Product Code (ONU2-G Attr 3)'));
		o.default = '0x0000';
		o.rmempty = false;
		o.retain = true;
		o.validate = validateHexU16;
		o.description = _('16-bit Vendor Product Code reported in OMCI ONU2-G (ME 257) Attribute 3.');

		o = s.taboption('omci', form.Flag, 'huawei_compat', _('Huawei OLT Compatibility Mode'));
		o.default = '0';
		o.rmempty = false;
		o.retain = true;
		o.description = _('Enables Huawei private OMCI MEs (350/351/0xFF32/0xFF42), relaxed short Create handling, and EPON 0xE7 / 88-byte LOID compatibility.');

		o = s.taboption('omci', form.ListValue, 'epon_sn_format', _('EPON OAM ONU-SN Format (c7/0001)'));
		o.value('auto', _('Auto Detect'));
		o.value('short8', _('Short 8-Byte SN'));
		o.value('ctc54', _('CTC 54-Byte Identity Block'));
		o.value('huawei54', _('Huawei 54-Byte Identity Block'));
		o.default = 'auto';
		o.rmempty = false;
		o.description = _('Response format for EPON CTC OAM ONU-SN (0xc7/0x0001).');

		o = s.taboption('omci', form.Value, 'oam_oui', _('EPON OAM Organization OUI'));
		o.value('11:11:11', _('11:11:11 (CTC Standard)'));
		o.value('bc:61:4e', _('bc:61:4e (Huawei Private OAM)'));
		o.default = '11:11:11';
		o.rmempty = false;
		o.retain = true;
		o.validate = function(section, text) {
			return !text || /^[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}$/.test(text) ||
				_('Enter a 3-byte OUI formatted as XX:XX:XX.');
		};
		o.description = _('OUI negotiated in EPON Extended OAM Info TLV (strictly decoupled from MPCP MAC).');

		o = s.taboption('omci', form.Flag, 'force_service_ready', _('Force Data-Path Service Ready'));
		o.default = '0';
		o.rmempty = false;
		o.retain = true;
		o.description = _('Bypasses OAM/OMCI service-ready gating for legacy or pure-MAC OLTs that do not send explicit auth success.');

		o = s.taboption('omci', form.Flag, 'disable_fraglist_gro', _('Disable Fraglist GRO on PON Interfaces'));
		o.default = '1';
		o.rmempty = false;
		o.retain = true;
		o.description = _('Recommended ON. Automatically disables rx-gro-list via ethtool on PON/IPTV interfaces to prevent 4K multicast IPTV packet loss.');

		/* ===== Tab 4: Quick Presets / Reset ===== */
		o = s.taboption('presets', form.DummyValue, '_isp_presets', _('One-Click OLT & Carrier Compatibility Presets'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var activeProf = uci.get('pon', 'pon', 'olt_profile') || 'auto';
			var visiblePresets = OLT_PRESETS.filter(function(p) {
				return !p.options || !p.options.mode || supportsMode(p.options.mode);
			});
			return E('div', {}, [
				pon.note(_('Click a preset to apply field-proven OLT compatibility options and immediately reload the driver & daemon. Your LOID, SN, MAC, and passwords are NEVER overwritten.')),
				E('div', { class: 'tyf-preset-grid' }, visiblePresets.map(function(preset) {
					var isCurrent = activeProf === preset.id;
					return E('div', { class: 'tyf-preset-card' }, [
						E('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px' }, [
							E('h4', { style: 'margin:0' }, [ preset.title ]),
							isCurrent ? pon.badge(_('Active'), 'good') : null
						]),
						E('p', {}, [ preset.desc ]),
						E('div', { style: 'margin-top:10px' }, [
							E('button', {
								type: 'button',
								class: 'cbi-button ' + (isCurrent ? '' : 'cbi-button-action'),
								disabled: !L.hasViewPermission(),
								click: ui.createHandlerFn(self, function() {
									return self.applyPreset(preset);
								})
							}, [ isCurrent ? _('Re-Apply Preset') : _('Apply Preset') ])
						])
					]);
				}))
			]);
		};

		o = s.taboption('presets', form.Button, '_reset_factory_overrides', _('Restore Factory NVMEM Identity'));
		o.inputtitle = _('Clear Identity Overrides');
		o.inputstyle = 'reset';
		o.description = _('Clears custom UCI overrides for OLT profile, SN, EPON MAC, Vendor ID, OAM Model, Equipment ID, HW/SW versions, and OMCC version so the device falls back to read-only ubi_factory NVMEM values. Authentication credentials (LOID/passwords) are preserved.');
		o.onclick = ui.createHandlerFn(self, function() {
			var keys = [
				'olt_profile', 'serial_number', 'onu_mac', 'vendor_id', 'oam_model',
				'equipment_id', 'hardware_version', 'software_version',
				'software_version_1', 'omcc_version'
			];
			keys.forEach(function(k) { uci.unset('pon', 'pon', k); });
			return uci.save().then(function() {
				return uci.changes();
			}).then(function(changes) {
				var hasChanges = changes && Object.keys(changes).length > 0;
				return hasChanges ? uci.apply(10) : Promise.resolve();
			}).then(function() {
				if (ui.changes && typeof ui.changes.init === 'function')
					ui.changes.init();
				return pon.callApply().catch(function() { return null; });
			}).then(function() {
				ui.addNotification(null, E('p', {}, [ _('Identity overrides cleared; factory NVMEM defaults restored and applied.') ]), 'info');
				window.location.reload();
			});
		});

		return m.render().then(function(formEl) {
			var boardModel = board.model || 'Broadcom BCM685xx';
			var updatedEl = E('span', { class: 'tyf-updated' }, [
				_('Updated %s').format(new Date().toLocaleTimeString())
			]);
			var liveHost = E('div', { class: 'tyf-live' });

			function refreshBanner() {
				return pon.callStatus().then(function(next) {
					dom.content(liveHost, pon.ponLinkPanel(next, null, { onRefresh: refreshBanner }));
					updatedEl.textContent = _('Updated %s').format(new Date().toLocaleTimeString());
				}).catch(function() {});
			}

			if (stRes)
				liveHost.appendChild(pon.ponLinkPanel(stRes, null, { onRefresh: refreshBanner }));

			return E('div', { class: 'tyf-pon cbi-map' }, [
				pon.pageHeader(
					boardModel,
					_('Line & Authentication'),
					_('Uses native device configuration. Modify only ISP-required parameters; the optical link may briefly reconnect when applied.'),
					updatedEl,
					ui.createHandlerFn(self, refreshBanner)
				),
				liveHost,
				E('section', { class: 'tyf-config' }, [ formEl ])
			]);
		});
	},

	handleSaveApply: function(ev) {
		var self = this;
		return self.handleSave(ev).then(function() {
			return uci.changes();
		}).then(function(changes) {
			var hasChanges = changes && Object.keys(changes).length > 0;
			return hasChanges ? uci.apply(10) : Promise.resolve();
		}).then(function() {
			if (ui.changes && typeof ui.changes.init === 'function')
				ui.changes.init();
			return pon.callApply();
		}).then(function(res) {
			var ok = !res || res.ok !== false;
			ui.addNotification(null, E('p', {}, [
				ok
					? _('PON configuration saved and applied to BCM685xx driver & OMCI daemon.')
					: _('Configuration saved, but live apply returned: %s').format(res.error || res.message || '')
			]), ok ? 'info' : 'warning');
		}).catch(function(err) {
			ui.addNotification(_('Apply Error'), E('p', {}, [ String((err && err.message) || err) ]), 'danger');
		});
	}
});
