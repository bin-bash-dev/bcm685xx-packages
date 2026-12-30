// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 Phase A Platform Infrastructure, Thermal & BPCM Power-Gating Console
// (PMC v3.1/PVT hwmon, 19-domain BPCM gating, CCI-400 S3, Dying Gasp SPI 29, Si32192 SLIC, HW LAN LEDs, PMUv3).

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_accel_sys_v3';

var DOMAIN_DESC = {
	periph:        _('UART / GPIO / SPI / NAND / I2C peripherals'),
	memc:          _('DDR3 memory controller'),
	chip_clkrst:   _('SoC master clock & reset fabric'),
	usb30:         _('USB 3.0 / 2.0 XHCI host controller'),
	syspll:        _('System / Periph / HS-SPI PLL (200 / 400 MHz)'),
	rdppll:        _('XRDP / Runner PLL'),
	unipll:        _('UNIMAC / LPORT reference PLL'),
	pcie0:         _('PCIe root complex port 0'),
	pcie1:         _('PCIe root complex port 1'),
	pcie2:         _('PCIe root complex port 2'),
	spu:           _('SPU hardware crypto / IPsec engine'),
	sata:          _('SATA controller (unpopulated on PCB)'),
	lport:         _('LPORT 10G/1G MAC & Dual SerDes (feeds eth0..eth3 — Protected)'),
	xrdp:          _('XRDP shared NATC / SBPM / QM / BBH fabric'),
	xrdp_qm:       _('XRDP Queue Manager (288 queues — Protected)'),
	xrdp_rc0:      _('Runner Core 0 — live Ethernet & NATC fastpath (Protected)'),
	xrdp_rc1:      _('Runner Core 1 — programmable coprocessor worker'),
	xrdp_rc2:      _('Runner Core 2 — programmable coprocessor worker'),
	xrdp_rc3:      _('Runner Core 3 — programmable coprocessor worker'),
	xrdp_rc4:      _('Runner Core 4 — programmable coprocessor worker'),
	xrdp_rc5:      _('Runner Core 5 — programmable coprocessor worker'),
	xrdp_rc6:      _('Runner Core 6 — programmable coprocessor worker'),
	xrdp_rc7:      _('Runner Core 7 — programmable coprocessor worker'),
	xrdp_rc_quad0: _('Runner Quad 0 (Cores 0..3 — live Ethernet & NATC fastpath — Protected)'),
	xrdp_rc_quad1: _('Runner Quad 1 (Cores 4..7 — programmable coprocessor workers)'),
	xrdp_rc_quad2: _('Runner Quad 2 (Cores 8..11 — programmable coprocessor workers)'),
	xrdp_rc_quad3: _('Runner Quad 3 (Cores 12..15 — programmable coprocessor workers)'),
	orion_cpu0:    _('Brahma-B53 ARMv8 CPU core 0 (Protected)'),
	orion_cpu1:    _('Brahma-B53 ARMv8 CPU core 1 (Protected)'),
	orion_cpu2:    _('Brahma-B53 ARMv8 CPU core 2 (Protected)'),
	orion_cpu3:    _('Brahma-B53 ARMv8 CPU core 3 (Protected)'),
	orion_noncpu:  _('Brahma-B53 shared L2 cache & SCU (Protected)'),
	orion_ars:     _('Brahma-B53 ARS ring oscillators (AVS telemetry)'),
	biupll:        _('CPU BIU_PLL clock synthesizer (Protected)'),
	biu:           _('CPU Bus Interface Unit & N/32 divider (Protected)'),
	wan:           _('WAN / PON / QEGPHY SerDes (Protected)')
};

var CPU_PRESETS = [
	{ mhz: 1500, label: '1500 MHz', sub: _('Full Performance (mdiv 2)') },
	{ mhz: 1000, label: '1000 MHz', sub: _('Balanced Cool (mdiv 3)') },
	{ mhz: 750,  label: '750 MHz',  sub: _('Eco Quiet (mdiv 4)') },
	{ mhz: 500,  label: '500 MHz',  sub: _('Ultra-Cool Idle (mdiv 6)') }
];

return view.extend({
	load: function () {
		rui.loadCss();
		return Promise.resolve(null);
	},

	render: function () {
		rui.loadCss();

		var alertSlot = E('div');
		var msgSlot = E('div');
		var railsTableSlot = E('div');
		var bpcmTableSlot = E('div');

		var tempHist = [];
		var lastSys = null;
		var busy = false;
		var refreshInFlight = null;
		var pollFn = null;

		function flashMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone || '') : '');
		}

		function toggleDomain(domRec, nextOn) {
			if (busy || !domRec.gateable) return;
			var msg = nextOn
				? _('Power ON BPCM hardware domain %s (%s)?').format(domRec.name, domRec.dev)
				: _('Power-gate OFF BPCM hardware domain %s (%s) to save power and reduce SoC temperature?').format(domRec.name, domRec.dev);
			rui.confirmModal(_('BPCM Domain Power Control'), msg, {
				confirmLabel: nextOn ? _('Power ON') : _('Power OFF'),
				danger: !nextOn
			}).then(function (ok) {
				if (!ok) return;
				busy = true;
				syncInteractiveDisabled();
				flashMsg(_('Updating BPCM domain %s…').format(domRec.name), '');
				rui.callSafe(function () { return rui.callSetBpcmGate(domRec.name, nextOn); }).then(function (r) {
					busy = false;
					if (!r || r.__rpcError || r.ok === false) {
						flashMsg(_('BPCM control failed') + ((r && (r.error || r.__rpcError)) ? (': ' + (r.error || r.__rpcError)) : ''), 'err');
					} else {
						flashMsg(_('BPCM domain %s -> %s').format(domRec.name, nextOn ? _('ON') : _('OFF')), 'ok');
					}
					return refresh();
				});
			});
		}

		function toggleSlic(nextHold) {
			if (busy) return;
			busy = true;
			syncInteractiveDisabled();
			rui.callSafe(function () { return rui.callSetSlicReset(nextHold); }).then(function (r) {
				busy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('Failed to toggle Si32192 SLIC reset'), 'err');
				} else {
					flashMsg(nextHold
						? _('Si32192 FXS SLIC held in HW reset (GPIO 24 LOW, -100V DC-DC off)')
						: _('Si32192 FXS SLIC released from reset (GPIO 24 HIGH)'), 'ok');
				}
				return refresh();
			});
		}

		function setCpuFreq(mhz) {
			if (busy) return;
			busy = true;
			syncInteractiveDisabled();
			flashMsg(_('Switching Brahma-B53 CPU clock to %d MHz…').format(mhz), '');
			rui.callSafe(function () { return rui.callSetCpuFreq(mhz); }).then(function (r) {
				busy = false;
				if (!r || r.__rpcError || r.ok === false) {
					flashMsg(_('CPU clock change failed') + ((r && (r.error || r.__rpcError)) ? (': ' + (r.error || r.__rpcError)) : ''), 'err');
				} else {
					var rnrClk = (lastSys && lastSys.rnr_clock_mhz) ? lastSys.rnr_clock_mhz : 1000;
					var cciClk = (lastSys && lastSys.cpu_clock && lastSys.cpu_clock.ch2_khz)
						? Math.round(lastSys.cpu_clock.ch2_khz / 1000) : 750;
					flashMsg(_('Brahma-B53 CPU clock switched glitch-free to %d MHz (Runner %d MHz & CCI-400 %d MHz untouched)').format(mhz, rnrClk, cciClk), 'ok');
				}
				return refresh();
			});
		}

		/* Persistent Header */
		var hdrCpuPill = rui.pill(_('CPU %s').format('—'), 'accent');
		var hdrDiePill = rui.pill(_('SoC Die') + ' —', '');
		var hdrBpcmPill = rui.pill(_('BPCM Off') + ' —', '');
		var hdrDgPill = rui.pill(_('Dying Gasp Off'), 'warn');
		var headerEl = rui.header(_('Thermal & Power Gating'), {
			icon: 'thermometer',
			subtitle: _('BCM685xx PMC / PVT sensor telemetry, CPU frequency scaling, BPCM power gating, CCI-400 S3 & Dying Gasp'),
			badges: [hdrCpuPill, hdrDiePill, hdrBpcmPill, hdrDgPill],
			actions: [rui.button(_('Refresh'), { small: true, icon: 'refresh', onClick: refresh })]
		});
		var hdrSubEl = headerEl.querySelector('.rnr-subtitle');

		/* Persistent 4 KPI Cards with reusable in-place sparkline & GPU scaleX bars */
		var kDieVal = E('span', { 'class': 'rnr-kpi-val' }, ['—']);
		var kDieBadge = rui.pill('step_wise', '');
		var kDieSpark = rui.createSparkline({ height: 36, min: 40, max: 95, color: 'var(--rnr-ok)' });
		var kDieSub = E('span', {}, ['—']);

		var kBosaVal = E('span', { 'class': 'rnr-kpi-val' }, ['—']);
		var kBosaBadge = rui.pill(_('N/A'), '');
		var kBosaBarRight = E('span', { 'class': 'rnr-num' }, ['—']);
		var kBosaBarFill = E('div', { 'class': 'rnr-bar-fill', style: 'transform:scaleX(0);background:var(--rnr-ok)' });

		var kBpcmVal = E('span', { 'class': 'rnr-kpi-val' }, ['0']);
		var kBpcmUnit = E('span', { 'class': 'rnr-kpi-unit' }, ['/ —']);
		var kBpcmBadge = rui.pill('—', 'accent', { dot: false });
		var kBpcmBarRight = E('span', { 'class': 'rnr-num' }, ['0%']);
		var kBpcmBarFill = E('div', { 'class': 'rnr-bar-fill', style: 'transform:scaleX(0);background:var(--rnr-ok)' });

		var kCciVal = E('span', { 'class': 'rnr-kpi-val' }, [_('Off')]);
		var kCciUnit = E('span', { 'class': 'rnr-kpi-unit' }, ['']);
		var kCciBadge = rui.pill(_('Reset: —'), 'ok');
		var kCciSub = E('span', {}, ['—']);
		var kCciDelta = E('span', { 'class': 'rnr-num' }, ['0x0']);

		var kpiEl = rui.kpiGrid([
			E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [E('span', { 'class': 'rnr-kpi-label' }, [_('SoC Die Temperature')]), kDieBadge]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [kDieVal, E('span', { 'class': 'rnr-kpi-unit' }, ['°C'])]),
				kDieSpark.el,
				E('div', { 'class': 'rnr-kpi-sub' }, [kDieSub])
			]),
			E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [E('span', { 'class': 'rnr-kpi-label' }, [_('Optical Transceiver')]), kBosaBadge]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [kBosaVal, E('span', { 'class': 'rnr-kpi-unit' }, ['°C'])]),
				E('div', { 'class': 'rnr-bar-wrap' }, [
					E('div', { 'class': 'rnr-bar-meta' }, [E('span', {}, ['I2C0 0x51 · SFF-8472']), kBosaBarRight]),
					E('div', { 'class': 'rnr-bar-track' }, [kBosaBarFill])
				]),
				E('div', { 'class': 'rnr-kpi-sub' }, [E('span', {}, [_('Lock-free kernel sysfs telemetry')])])
			]),
			E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [E('span', { 'class': 'rnr-kpi-label' }, [_('BPCM Power-Gated Domains')]), kBpcmBadge]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [kBpcmVal, kBpcmUnit]),
				E('div', { 'class': 'rnr-bar-wrap' }, [
					E('div', { 'class': 'rnr-bar-meta' }, [E('span', {}, [_('Zero-Leakage Power Savings')]), kBpcmBarRight]),
					E('div', { 'class': 'rnr-bar-track' }, [kBpcmBarFill])
				]),
				E('div', { 'class': 'rnr-kpi-sub' }, [E('span', {}, [_('Core & WAN domains hardware-protected')])])
			]),
			E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [E('span', { 'class': 'rnr-kpi-label' }, [_('Coherency & Power Protection')]), kCciBadge]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [kCciVal, kCciUnit]),
				E('div', { 'class': 'rnr-kpi-sub' }, [kCciSub, kCciDelta])
			])
		], 4);

		/* Persistent CPU Clock Scaling Card (preset buttons never tear down across polls!) */
		var clkBadge = rui.pill('BIU_PLL · —', 'ok');
		var clkMeasEl = E('span', { 'class': 'rnr-mono', style: 'font-weight:600' }, ['—']);
		var clkCh0KeyEl = E('span', {}, [_('BIU_PLL VCO / Ch0')]);
		var clkCh0El = E('span', { 'class': 'rnr-mono' }, ['—']);
		var clkCh2El = E('span', { 'class': 'rnr-mono' }, ['—']);
		var clkPmcKeyEl = E('span', {}, [_('PMC Closed-Loop AVS')]);
		var clkMaestroPill = rui.pill('—', 'warn');
		var clkVcoreKeyEl = E('span', {}, [_('1.0D Vcore Telemetry')]);
		var clkSwregEl = E('span', { 'class': 'rnr-mono' }, ['—']);
		var clkThermPill = rui.pill('—', 'ok');
		var clkNoteEl = E('div', { style: 'font-size:12px;color:var(--rnr-text-2);margin-bottom:6px' }, ['']);
		var cpuBtns = {};
		var cpuBtnList = [];
		var cpuBtnsSig = '';
		var cpuBtnRow = E('div', { 'class': 'rnr-row', style: 'flex-wrap:wrap;gap:8px;margin-top:4px' });
		function rebuildCpuButtons(availMhz) {
			var list = (Array.isArray(availMhz) && availMhz.length)
				? availMhz.filter(function (m) { return m > 0 && m <= 1500; })
				: CPU_PRESETS.map(function (p) { return p.mhz; });
			if (!list.length)
				list = [1500, 1000, 750, 500];
			var sig = list.join(',');
			if (sig === cpuBtnsSig)
				return;
			cpuBtnsSig = sig;
			cpuBtns = {};
			cpuBtnList = list;
			var subMap = { 1500: _('Full Performance'), 1000: _('Balanced'), 750: _('Eco'), 500: _('Ultra-Cool'), 187: _('Min Idle') };
			dom.content(cpuBtnRow, list.map(function (mhz) {
				var lbl = mhz + ' MHz' + (subMap[mhz] ? (' · ' + subMap[mhz]) : '');
				var b = rui.button(lbl, {
					small: true,
					onClick: function () { setCpuFreq(mhz); }
				});
				cpuBtns[mhz] = b;
				return b;
			}));
		}
		rebuildCpuButtons(null);
		var ocLinkTxt = document.createTextNode(_('CPU Scaling & PMC AVS'));
		var ocLinkBtn = E('a', {
			'class': 'rnr-btn rnr-btn-sm',
			href: L.url('admin/system/bcm685xx_oc'),
			style: 'text-decoration:none'
		}, [rui.icon('zap', 13), ocLinkTxt]);
		var clkCard = rui.card(_('Brahma-B53 CPU Clock Scaling & PMC AVS'), [
			E('div', { 'class': 'rnr-grid rnr-grid-2', style: 'margin-bottom:10px' }, [
				rui.kvList([
					[_('Measured CPU Clock (PMCCNTR)'), clkMeasEl],
					[clkCh0KeyEl, clkCh0El],
					[_('BIU_PLL Ch2 (CCI-400 / BIU Bus)'), clkCh2El]
				]),
				rui.kvList([
					[clkPmcKeyEl, clkMaestroPill],
					[clkVcoreKeyEl, clkSwregEl],
					[_('Auto Thermal Throttle Guard'), clkThermPill]
				])
			]),
			clkNoteEl,
			cpuBtnRow
		], {
			compact: true, icon: 'cpu', badge: clkBadge, actions: [ocLinkBtn],
			subtitle: _('Real-time ARMv8 PMUv3 clock verification, glitch-free CPU frequency scaling, and PMC hardware AVS telemetry')
		});
		clkCard.style.display = 'none';

		/* Persistent Infrastructure Card (Si32192 SLIC switch never tears down!) */
		var infCciPill = rui.pill(_('Disabled'), 'warn');
		var infDgPill = rui.pill(_('Unarmed'), 'warn');
		var infRstEl = E('span', { 'class': 'rnr-mono' }, ['—']);
		var infLedsPill = rui.pill(_('Disabled'), '');
		var infPmuPill = rui.pill(_('Disabled'), 'warn');
		var infCryptoPill = rui.pill(_('Software Fallback'), 'warn');
		var infWdtPill = rui.pill(_('Disabled'), '');
		var infRngPill = rui.pill('iproc-rng200', 'ok');
		var slicStateTxt = E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [_('Released')]);
		var slicSwitch = rui.toggleSwitch(false, toggleSlic, { disabled: true, label: _('Si32192 SLIC Reset') });

		var railsBadge = rui.pill('PMC / PVT', '', { dot: false });
		var railsCard = rui.card(_('PMC / PVT Voltage Rails'), [railsTableSlot], {
			compact: true, icon: 'activity',
			badge: railsBadge,
			subtitle: _('Lock-free hardware ADC telemetry via PMC / PROCMON PVT sensors')
		});
		var infraKv = rui.kvList([
				[_('ARM CCI-400 S3 Snoop'), infCciPill],
				[_('Dying Gasp (GIC_SPI 29)'), infDgPill],
				[_('Last Boot Reset Cause'), infRstEl],
				[_('3-Port HW LAN LED Offload'), infLedsPill],
				[_('ARMv8 PMUv3 Counters'), infPmuPill],
				[_('Kernel Crypto (AES-CE / ChaCha20)'), infCryptoPill],
				[_('Hardware Watchdogs (WDT0 / WDT1)'), infWdtPill],
				[_('Hardware Entropy (RNG)'), infRngPill],
				[_('Si32192 FXS SLIC Power-Down (GPIO 24)'), E('div', { 'class': 'rnr-row', style: 'justify-content:flex-end;gap:8px' }, [
					slicStateTxt, slicSwitch
				])]
			]);
		var infraCard = rui.card(_('Platform Hardware Infrastructure'), [
			infraKv
		], {
			compact: true, icon: 'shield',
			subtitle: _('Phase A hardware offloads, brownout laser safety, and power-saving controls')
		});
		var infraGrid = E('div', { 'class': 'rnr-grid rnr-grid-2' }, [railsCard, infraCard]);

		/* Persistent BPCM Table (switches stay intact across 3s polls!) */
		var bpcmCard = rui.card(_('BPCM Hardware Power Gating'), [bpcmTableSlot], {
			compact: true, icon: 'power',
			subtitle: _('Hardware island power-gating via PMC PMB; core buses, LPORT, and WAN SerDes are locked against gating')
		});
		var bpcmRowsMap = {};
		var bpcmSig = '';

		function syncInteractiveDisabled() {
			var avail = !!(lastSys && lastSys.available);
			var activeMhz = (lastSys && lastSys.cpu_clock && lastSys.cpu_clock.active_mhz) || 1500;
			cpuBtnList.forEach(function (mhz) {
				if (cpuBtns[mhz]) cpuBtns[mhz].disabled = busy || (activeMhz === mhz);
			});
			var slicSupported = !(lastSys && lastSys.slic && lastSys.slic.supported === false);
			rui.updateToggleSwitch(slicSwitch, slicSwitch._checked, !avail || !slicSupported || busy);
			Object.keys(bpcmRowsMap).forEach(function (name) {
				var row = bpcmRowsMap[name];
				if (row.sw) rui.updateToggleSwitch(row.sw, row.sw._checked, busy);
			});
		}

		function updateHeader(sys) {
			var th = (sys && sys.thermals) || {};
			var bp = (sys && sys.bpcm_summary) || {};
			var dg = (sys && sys.dying_gasp) || {};
			var ck = (sys && sys.cpu_clock) || {};
			var soc = (sys && sys.soc_name) || 'BCM685xx';
			var pmcVer = ck.pmc_version || (sys && sys.is_6858 ? 'v2' : 'v3.1');
			var domTot = bp.total || 0;
			if (hdrSubEl && domTot > 0) {
				hdrSubEl.textContent = _('%s PMC %s / PVT telemetry, CPU frequency scaling, %d-domain BPCM power gating, CCI-400 S3 & Dying Gasp')
					.format(soc, pmcVer, domTot);
			}
			var dieStr = th.die_temp_c != null ? (th.die_temp_c.toFixed(1) + ' °C') : '—';
			var cpuStr = ck.active_mhz ? (ck.active_mhz + ' MHz') : '—';
			rui.updatePill(hdrCpuPill, _('CPU %s').format(cpuStr), ck.therm_throttled ? 'warn' : 'accent');
			rui.updatePill(hdrDiePill, _('SoC Die') + ' ' + dieStr, rui.tempTone(th.die_temp_c));
			rui.updatePill(hdrBpcmPill, _('BPCM Off %d/%d').format(bp.gateable_off || 0, bp.gateable_total || 0), (bp.gateable_off || 0) > 0 ? 'ok' : '');
			rui.updatePill(hdrDgPill, dg.armed ? _('Dying Gasp Armed') : _('Dying Gasp Off'), dg.armed ? 'ok' : 'warn');
		}

		function updateKpis(sys) {
			var th = (sys && sys.thermals) || {};
			var bp = (sys && sys.bpcm_summary) || {};
			var cci = (sys && sys.cci) || {};
			var dg = (sys && sys.dying_gasp) || {};
			var rst = (sys && sys.reset) || {};

			var dieC = th.die_temp_c;
			if (dieC != null && isFinite(dieC)) {
				tempHist.push(dieC);
				if (tempHist.length > 24) tempHist.shift();
			}
			var dieTone = rui.tempTone(dieC);
			var dieColor = dieTone === 'err' ? 'var(--rnr-err)' : (dieTone === 'warn' ? 'var(--rnr-warn)' : 'var(--rnr-ok)');
			kDieVal.textContent = dieC != null ? dieC.toFixed(1) : '—';
			rui.updatePill(kDieBadge, th.governor || 'step_wise', dieTone);
			kDieSpark.update(tempHist.length >= 2 ? tempHist : [dieC || 60, dieC || 60], dieColor);
			kDieSub.textContent = _('ADC %s · HOT 105°C · CRIT 130°C').format(th.die_adc != null ? String(th.die_adc) : '—');

			var bosaC = th.bosa_temp_c;
			var bosaTone = rui.tempTone(bosaC);
			kBosaVal.textContent = bosaC != null ? bosaC.toFixed(1) : '—';
			rui.updatePill(kBosaBadge, bosaC != null ? _('Online') : _('N/A'), bosaC != null ? bosaTone : '');
			kBosaBarRight.textContent = bosaC != null ? (bosaC.toFixed(1) + ' °C') : '—';
			kBosaBarFill.style.transform = 'scaleX(' + (bosaC != null ? Math.max(0, Math.min(1, bosaC / 100)).toFixed(4) : '0') + ')';
			kBosaBarFill.style.background = 'var(--rnr-' + (bosaTone || 'ok') + ')';

			var offCnt = bp.gateable_off || 0;
			var totGate = Math.max(1, bp.gateable_total || 11);
			kBpcmVal.textContent = String(offCnt);
			kBpcmUnit.textContent = '/ ' + String(bp.gateable_total || 11);
			rui.updatePill(kBpcmBadge, _('Total %d Domains').format(bp.total || 19), 'accent');
			kBpcmBarRight.textContent = Math.round((offCnt * 100) / totGate) + '%';
			kBpcmBarFill.style.transform = 'scaleX(' + Math.max(0, Math.min(1, offCnt / totGate)).toFixed(4) + ')';

			kCciVal.textContent = cci.s3_snoop ? 'CCI-400' : _('Off');
			kCciUnit.textContent = cci.s3_snoop ? 'S3' : '';
			rui.updatePill(kCciBadge, _('Reset: %s').format(rst.cause || '—'), rst.cause === 'HW_WDT' ? 'warn' : 'ok');
			kCciSub.textContent = _('Dying Gasp IRQ %s · Triggers %s').format(String(dg.irq || '—'), String(dg.count || 0));
			kCciDelta.textContent = cci.s3_ctrl || '0x0';
		}

		function updateCpuClock(sys) {
			var ck = (sys && sys.cpu_clock) || {};
			if (!ck.available) {
				clkCard.style.display = 'none';
				return;
			}
			clkCard.style.display = '';
			var is6858 = !!(sys && sys.is_6858);
			var pmbAddr = ck.biu_pll_pmb || (is6858 ? '0x001e' : '0x0026');
			var activeMhz = ck.active_mhz || 1500;
			var measMhz = ck.measured_khz != null ? (ck.measured_khz / 1000).toFixed(2) + ' MHz' : '—';
			var vcoMhz = ck.vco_khz != null ? Math.round(ck.vco_khz / 1000) : 3000;
			var ch2Mhz = ck.ch2_khz != null ? Math.round(ck.ch2_khz / 1000) : 750;
			var rnrCores = (sys && sys.rnr_cores) || (is6858 ? 16 : 8);
			var rnrClk = (sys && sys.rnr_clock_mhz) || (is6858 ? 1000 : 1400);
			var ocMax = ck.oc_max_mhz || (sys && sys.oc_max_mhz) || (is6858 ? 1500 : 1700);
			var dacHex = ck.swreg_1p0d_dac != null ? ('0x' + ck.swreg_1p0d_dac.toString(16).padStart(2, '0')) : '—';
			var dacMv = ck.swreg_1p0d_mv != null ? (ck.swreg_1p0d_mv.toFixed(1) + ' mV') : '—';
			var rails = (sys && sys.thermals && Array.isArray(sys.thermals.rails)) ? sys.thermals.rails : [];
			var rail1d = null;
			for (var ri = 0; ri < rails.length; ri++) {
				if (rails[ri] && String(rails[ri].name || '').indexOf('1.0D') >= 0) {
					rail1d = rails[ri];
					break;
				}
			}

			ocLinkTxt.textContent = ocMax > 1500
				? _('CPU Overclocking (Up to %d MHz)').format(ocMax)
				: _('CPU Scaling & PMC AVS');
			rui.updatePill(clkBadge,
				ck.therm_throttled ? _('Thermal Throttled · %d MHz').format(activeMhz) : _('BIU_PLL %s · %d MHz').format(pmbAddr, activeMhz),
				ck.therm_throttled ? 'warn' : (activeMhz > 1500 ? 'accent' : 'ok'));
			clkCh0KeyEl.textContent = _('BIU_PLL (%s) VCO / Ch0').format(pmbAddr);
			clkMeasEl.textContent = measMhz;
			clkCh0El.textContent = ck.biu_ratio
				? '%d MHz / %d MHz (%s %s · %s)'.format(vcoMhz, activeMhz, _('BIU'), ck.biu_ratio, ck.lock ? _('Locked') : _('Unlocked'))
				: '%d MHz / %d MHz (mdiv0=%s · %s)'.format(vcoMhz, activeMhz, ck.ch0_mdiv != null ? String(ck.ch0_mdiv) : '2', ck.lock ? _('Locked') : _('Unlocked'));
			clkCh2El.textContent = '%d MHz (mdiv2=%s · %s)'.format(ch2Mhz, ck.ch2_mdiv != null ? String(ck.ch2_mdiv) : '4', _('Isolated'));

			if (is6858 || ck.pmc_version === 'v2') {
				clkPmcKeyEl.textContent = _('PMC v2 DQM Hardware AVS');
				rui.updatePill(clkMaestroPill,
					ck.pmc_dqm_ok
						? _('Online · Rev %s').format(ck.pmc_rev || '—')
						: _('PMC DQM Offline'),
					ck.pmc_dqm_ok ? 'ok' : 'warn');
				clkVcoreKeyEl.textContent = _('PVT 1.0D Core Rail');
				clkSwregEl.textContent = rail1d
					? '%d mV · %s'.format(rail1d.mv, _('Hardware Closed-Loop AVS'))
					: _('Hardware Closed-Loop AVS');
				clkNoteEl.textContent = _('Glitch-free BIU N/32 duty-cycle scaling keeps VCO (%d MHz), CCI-400 (%d MHz), all %d Runner cores (%d MHz RDPPLL), and PMC v2 AVS completely untouched — zero packet drop and zero PLL unlock.')
					.format(vcoMhz, ch2Mhz, rnrCores, rnrClk);
			} else {
				clkPmcKeyEl.textContent = _('Maestro PMC v3.1 Closed-Loop AVS');
				rui.updatePill(clkMaestroPill,
					ck.maestro_alive ? _('Active (Main Loop · State 6)') : _('Inactive (State %d)').format(ck.maestro_state || 0),
					ck.maestro_alive ? 'ok' : 'warn');
				clkVcoreKeyEl.textContent = _('On-Chip SWREG 0 (1.0D Vcore)');
				clkSwregEl.textContent = ck.swreg_1p0d_dac != null
					? 'DAC %s (%s) · %s'.format(dacHex, dacMv, _('AVS Auto-Undervolted'))
					: _('Hardware Closed-Loop AVS');
				clkNoteEl.textContent = _('Glitch-free BIU_PLL Ch0 post-divider scaling keeps VCO (%d MHz), CCI-400 (%d MHz), all %d Runner cores (%d MHz RDPPLL), and PMC v3.1 AVS completely untouched — zero packet drop and zero PLL unlock.')
					.format(vcoMhz, ch2Mhz, rnrCores, rnrClk);
			}
			rui.updatePill(clkThermPill, ck.therm_throttled ? _('Throttled Active') : _('Armed (Thermal Step-Down Guard)'), ck.therm_throttled ? 'warn' : 'ok');

			rebuildCpuButtons(ck.avail_mhz);
			cpuBtnList.forEach(function (mhz) {
				var b = cpuBtns[mhz];
				if (!b) return;
				var isCur = activeMhz === mhz;
				b.disabled = busy || isCur;
				if (b.classList) b.classList.toggle('rnr-btn-primary', isCur);
			});
		}

		function updateInfra(sys) {
			var th = (sys && sys.thermals) || {};
			var ck = (sys && sys.cpu_clock) || {};
			var is6858 = !!(sys && sys.is_6858);
			rui.updatePill(railsBadge, is6858 || ck.pmc_version === 'v2' ? _('PMC v2 DQM (0x80200000)') : _('Keyhole kh=2 (0xffb20130)'), '');
			var rails = Array.isArray(th.rails) ? th.rails : [];
			var cci = (sys && sys.cci) || {};
			var dg = (sys && sys.dying_gasp) || {};
			var rst = (sys && sys.reset) || {};
			var slic = (sys && sys.slic) || {};
			var leds = (sys && sys.hw_lan_leds) || {};
			var pmu = (sys && sys.pmu) || {};
			var rng = (sys && sys.rng) || {};
			var crypto = (sys && sys.crypto) || {};
			var wdt = (sys && sys.watchdogs) || {};

			var railRows = rails.map(function (r) {
				var maxMv = r.mv > 2200 ? 3600 : (r.mv > 1200 ? 2000 : 1200);
				return [
					E('span', { 'class': 'rnr-mono', style: 'font-weight:600' }, [r.name]),
					(r.mv >= 1000 ? (r.mv / 1000).toFixed(3) + ' V' : r.mv + ' mV'),
					String(r.adc),
					rui.capacityBar(r.mv, maxMv, { tone: 'accent' })
				];
			});
			dom.content(railsTableSlot, rui.table([
				{ label: _('Rail') },
				{ label: _('Measured'), numeric: true, mono: true },
				{ label: _('ADC'), numeric: true, mono: true },
				{ label: _('Level') }
			], railRows, { emptyText: _('No active PVT voltage rails detected.') }));

			var slicSupported = slic.supported !== false;
			var ledsSupported = leds.supported !== false;
			var slicHeld = slic.held_reset === true;
			rui.updatePill(infCciPill, cci.s3_snoop ? _('Active') : _('Disabled'), cci.s3_snoop ? 'ok' : 'warn');
			rui.updatePill(infDgPill, dg.armed ? _('Armed · IRQ %d · cnt=%d').format(dg.irq || 19, dg.count || 0) : _('Unarmed'), dg.armed ? 'ok' : 'warn');
			infRstEl.textContent = (rst.cause || '—') + ' (' + (rst.reset_status || '0x0') + ')';
			rui.updatePill(infLedsPill, !ledsSupported ? _('N/A (PHY/Linux LEDs)') : (leds.enabled ? _('Active (eth1..3 · 0x148)') : _('Disabled')), leds.enabled ? 'ok' : '');
			rui.updatePill(infPmuPill, pmu.available ? _('%d HW Counters (%s)').format(pmu.counters || 7, pmu.device || 'a53') : _('Disabled'), pmu.available ? 'ok' : 'warn');
			rui.updatePill(infCryptoPill, (crypto.aes_ce && crypto.chacha20poly1305) ? _('AES-CE + ChaCha20-Poly1305 Ready') : (crypto.aes_ce ? _('AES-CE Only') : _('Software Fallback')),
				(crypto.aes_ce && crypto.chacha20poly1305) ? 'ok' : 'warn');
			rui.updatePill(infWdtPill, wdt.count >= 2 ? _('Dual Watchdog (WDT0 + WDT1)') : (wdt.wdt0 ? _('WDT0 Only') : _('Disabled')), wdt.count >= 2 ? 'ok' : '');
			rui.updatePill(infRngPill, rng.urngd_installed ? _('%s (+urngd)').format(rng.current || 'iproc-rng200') : _('%s (urngd removed)').format(rng.current || 'iproc-rng200'),
				rng.urngd_installed ? 'warn' : 'ok');
			var slicRow = slicSwitch.closest ? slicSwitch.closest('.rnr-kv-row') : null;
			if (slicRow) slicRow.style.display = slicSupported ? '' : 'none';
			var ledsRow = infLedsPill.closest ? infLedsPill.closest('.rnr-kv-row') : null;
			if (ledsRow) ledsRow.style.display = ledsSupported ? '' : 'none';
			slicStateTxt.textContent = slicSupported ? (slicHeld ? _('Reset Held (-100V Off)') : _('Released')) : _('Not Populated');
			rui.updateToggleSwitch(slicSwitch, slicHeld, !sys.available || !slicSupported || busy);
		}

		function updateBpcm(sys) {
			var list = (sys && sys.bpcm) || [];
			var sig = list.map(function (d) { return d.name + ':' + (d.gateable ? 1 : 0) + ':' + (d.rnr_en === true ? 1 : 0); }).join(',');

			if (sig !== bpcmSig) {
				bpcmSig = sig;
				bpcmRowsMap = {};
				var rows = list.map(function (d) {
					var statePill = d.zones === 0
						? rui.pill(_('Always On'), '', { dot: false })
						: rui.pill(d.on ? _('ON (%d/%d)').format(d.on_zones, d.zones) : _('POWER-GATED OFF'), d.on ? 'ok' : 'accent');
					var z0El = E('span', { 'class': 'rnr-mono' }, [d.z0 || '—']);
					var ctlCell, sw = null;
					var recHolder = { d: d };
					if (!d.gateable) {
						ctlCell = rui.pill(_('Protected'), '', { dot: false, icon: 'lock' });
					} else if (d.rnr_en === true) {
						ctlCell = rui.pill(_('Runner Active'), 'warn');
					} else {
						sw = rui.toggleSwitch(!!d.on, function (v) { toggleDomain(recHolder.d, v); }, {
							disabled: busy, label: d.name
						});
						ctlCell = sw;
					}
					bpcmRowsMap[d.name] = { statePill: statePill, z0El: z0El, sw: sw, recHolder: recHolder };
					return [
						E('span', { 'class': 'rnr-mono', style: 'font-weight:600' }, [d.name]),
						d.dev,
						statePill,
						z0El,
						E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [DOMAIN_DESC[d.name] || '—']),
						ctlCell
					];
				});

				dom.content(bpcmTableSlot, rui.table([
					{ label: _('Power Domain') },
					{ label: _('PMB Addr'), mono: true },
					{ label: _('Power State') },
					{ label: _('Zone 0 Reg'), mono: true },
					{ label: _('Hardware Function') },
					{ label: _('Power Control') }
				], rows, { emptyText: _('BPCM domain table unavailable (bcm6856_sys not loaded).') }));
			} else {
				list.forEach(function (d) {
					var row = bpcmRowsMap[d.name];
					if (!row) return;
					row.recHolder.d = d;
					if (d.zones > 0) {
						rui.updatePill(row.statePill,
							d.on ? _('ON (%d/%d)').format(d.on_zones, d.zones) : _('POWER-GATED OFF'),
							d.on ? 'ok' : 'accent');
					}
					row.z0El.textContent = d.z0 || '—';
					if (row.sw) rui.updateToggleSwitch(row.sw, !!d.on, busy);
				});
			}
		}

		function apply(sys) {
			if (!sys || sys.__rpcError) {
				updateHeader({});
				dom.content(alertSlot, rui.notice(_('Unable to query luci.bcm6856-rnr.sys_status'), 'err'));
				return;
			}
			lastSys = sys;
			dom.content(alertSlot, sys.available ? '' : rui.notice(_('bcm6856_sys kernel module is not loaded. Install kmod-bcm6856-sys to enable PVT/BPCM/CCI/Dying Gasp.'), 'warn'));
			updateHeader(sys);
			updateKpis(sys);
			updateCpuClock(sys);
			updateInfra(sys);
			updateBpcm(sys);
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(rui.callSysStatus).then(function (sys) {
				if (sys && !sys.__rpcError) rui.cacheSetThrottled(CACHE_KEY, sys, 15000);
				apply(sys);
			}).finally(function () { refreshInFlight = null; });
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerEl, alertSlot, msgSlot, kpiEl, clkCard, infraGrid, bpcmCard
		]);

		updateHeader({});
		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function stopPoll() {
			if (pollFn) { try { poll.remove(pollFn); } catch (e) {} pollFn = null; }
			if (typeof window !== 'undefined' && window.removeEventListener)
				window.removeEventListener('pagehide', stopPoll);
		}
		pollFn = function () {
			if (typeof document !== 'undefined') {
				if (document.hidden) return Promise.resolve();
				if (document.body && !document.body.contains(pageRoot)) { stopPoll(); return Promise.resolve(); }
			}
			return refresh();
		};
		poll.add(pollFn, POLL_SECONDS);
		window.addEventListener('pagehide', stopPoll, { once: true });
		return pageRoot;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
