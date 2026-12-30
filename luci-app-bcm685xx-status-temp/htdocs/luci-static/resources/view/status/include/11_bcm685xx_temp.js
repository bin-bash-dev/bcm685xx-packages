// SPDX-License-Identifier: GPL-2.0-or-later
// Compact Broadcom BCM685xx SoC PVT & Optical BOSA temperature row for LuCI Status Overview.

'use strict';
'require baseclass';
'require rpc';
'require view.status.include.10_system as systemInclude';

var callTempStatus = rpc.declare({
	object: 'luci.bcm685xx-status-temp',
	method: 'status',
	expect: { '': {} },
	reject: true
});

function toneColor(c) {
	if (c >= 80)
		return 'var(--bcm-err, var(--v-err, #e11d48))';
	if (c >= 65)
		return 'var(--bcm-warn, var(--v-warn, #d97706))';
	return 'var(--bcm-ok, var(--v-ok, #059669))';
}

function sensorLabel(name, source) {
	var s = String(name || '');
	if (/soc|die|cpu|pvt|bcm685[68]-soc|tz/i.test(s))
		return _('SoC');
	if (/10g\s*phy|bcm848/i.test(s))
		return _('10G PHY');
	if (/optical\s*pon|sfp/i.test(s))
		return _('Optical PON');
	if (/bosa|gn28|opt|pon/i.test(s))
		return _('Optical BOSA');
	if (/phy|yt88|eth|switch/i.test(s))
		return _('PHY');
	if (/wifi|wlan|ieee80211/i.test(s))
		return _('Wi-Fi');
	return s || (source === 'hwmon' ? _('Sensor') : _('Thermal Zone'));
}

function collectSensors(hw) {
	var sensors = [];
	if (!hw)
		return sensors;

	var seenSoc = false;
	var seenBosa = false;

	if (Array.isArray(hw.zones)) {
		hw.zones.forEach(function (z) {
			if (!z || z.temp_mC == null)
				return;
			var mc = Number(z.temp_mC);
			if (!isFinite(mc) || mc <= -50000 || mc >= 150000)
				return;
			var tag = String(z.name || '') + ' ' + String(z.chip || '');
			if (/soc|die|pvt|bcm685[68]-soc/i.test(tag))
				seenSoc = true;
			if (/bosa|gn28|sfp|opt/i.test(tag))
				seenBosa = true;
			sensors.push({
				label: sensorLabel(z.name || z.chip, z.source),
				detail: z.chip && z.chip !== z.name ? String(z.chip) : String(z.name || z.source || ''),
				tempC: mc / 1000
			});
		});
	}

	if (!seenSoc && hw.die_temp_mC != null && isFinite(Number(hw.die_temp_mC))) {
		sensors.unshift({
			label: _('SoC'),
			detail: hw.soc_name || 'pvt',
			tempC: Number(hw.die_temp_mC) / 1000
		});
	} else if (!sensors.length && hw.temperature_mC != null && isFinite(Number(hw.temperature_mC))) {
		sensors.push({
			label: _('SoC'),
			detail: hw.soc_name || 'pvt',
			tempC: Number(hw.temperature_mC) / 1000
		});
	}

	if (!seenBosa && hw.bosa_temp_mC != null && isFinite(Number(hw.bosa_temp_mC))) {
		sensors.push({
			label: _('Optical'),
			detail: 'SFF-8472',
			tempC: Number(hw.bosa_temp_mC) / 1000
		});
	}

	return sensors;
}

function renderTempCell(hw) {
	if (hw && hw.temperature_error)
		return _('Temperature read error');

	var sensors = collectSensors(hw);
	if (!sensors.length)
		return _('Temperature unavailable');

	var items = [];
	var multi = sensors.length > 1;

	sensors.forEach(function (s, idx) {
		var color = toneColor(s.tempC);
		var tip = s.detail ? (s.label + ' (' + s.detail + ')') : s.label;

		if (idx > 0) {
			items.push(E('span', {
				'aria-hidden': 'true',
				style: 'opacity:0.45;user-select:none'
			}, ['/']));
		}

		items.push(E('span', {
			title: tip,
			style: 'display:inline-flex;align-items:center;gap:5px;white-space:nowrap'
		}, [
			E('span', {
				'aria-hidden': 'true',
				style: 'width:7px;height:7px;border-radius:50%;flex-shrink:0;background:' + color
			}),
			multi ? E('span', { style: 'opacity:0.78' }, [s.label]) : '',
			E('span', {
				style: 'font-variant-numeric:tabular-nums lining-nums;font-weight:500'
			}, [s.tempC.toFixed(1) + ' °C'])
		]));
	});

	return E('span', {
		style: 'display:inline-flex;flex-wrap:wrap;align-items:center;gap:4px 10px'
	}, items);
}

if (systemInclude && !systemInclude.__bcm685xxPatched &&
	typeof(systemInclude.load) === 'function' &&
	typeof(systemInclude.render) === 'function') {
	var origLoad = systemInclude.load;
	var origRender = systemInclude.render;

	systemInclude.__bcm685xxPatched = true;

	systemInclude.load = function () {
		return Promise.all([
			origLoad.call(this),
			callTempStatus().catch(function (error) {
				return { temperature_error: (error && error.message) || 'RPC error' };
			})
		]).then(function (results) {
			return {
				__bcm685xxWrapper: true,
				orig: results[0],
				hardware: results[1]
			};
		});
	};

	systemInclude.render = function (data) {
		var wrapped = (data && data.__bcm685xxWrapper === true);
		var origData = wrapped ? data.orig : data;
		var hardware = wrapped ? data.hardware : null;
		var table = origRender.call(this, origData);

		if (table && typeof(table.querySelectorAll) === 'function') {
			var tempLabel = _('Temperature');
			var archLabel = _('Architecture');
			var targetLabel = _('Target Platform');
			var rows = table.querySelectorAll('tr, .tr');
			var targetRow = null;
			var hasTemp = false;

			for (var i = 0; i < rows.length; i++) {
				var cells = rows[i].querySelectorAll('td, .td');
				if (cells.length < 2)
					continue;

				var key = cells[0].textContent.trim();
				var val = cells[1].textContent || '';

				if (key === tempLabel || ((key === archLabel || key === targetLabel) && /°C/.test(val))) {
					hasTemp = true;
					break;
				}
				if (key === targetLabel && !targetRow)
					targetRow = rows[i];
			}

			if (!hasTemp) {
				var tempRow = E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, [tempLabel]),
					E('td', { 'class': 'td left' }, [renderTempCell(hardware)])
				]);
				if (targetRow && targetRow.parentNode)
					targetRow.parentNode.insertBefore(tempRow, targetRow);
				else
					table.appendChild(tempRow);
			}
		}

		return table;
	};
}

return baseclass.extend({
	title: '',
	render: function () {
		return null;
	}
});
