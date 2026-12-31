// SPDX-License-Identifier: GPL-2.0-or-later
// Broadcom BCM68560_B1 XRDP 8-Core Runner GEN4 v41 Coprocessor Console:
// Pure 8-core coprocessor topology, 128-thread allocation, BPCM cluster profiles,
// on-demand Core 7 silicon bench, 2xQuad core cards, and hardware telemetry.

'use strict';
'require view';
'require dom';
'require poll';
'require bcm6856-rnr.ui as rui';

var POLL_SECONDS = 3;
var CACHE_KEY = 'bcm6856_rnr_status_v15';

var SCH_NAME_MAP = {
	0: '2SP+14RR',
	1: '4SP+12RR',
	2: '8SP+8RR',
	3: '16RR',
	4: '16SP'
};

var CORE0_ROLES = [
	{ id: 'natc_fastpath', label: _('NATC Hardware Fastpath') },
	{ id: 'host_bridge',   label: _('Host Bridge Mode') },
	{ id: 'telemetry',     label: _('Telemetry Only Mode') }
];

var CORE_BOUND_ROLE = {
	1: 'tx_qos_engine',
	2: 'l7_dpi',
	3: 'rx_dma_engine',
	4: 'hash_l2_fdb',
	5: 'dos_shield',
	6: 'm2u_tunnel',
	7: 'rx_dma_rss',
	8: 'wfo_5g_engine',
	9: 'wfo_2g_engine',
	10: 'fp_10g_dual',
	11: 'rx_dma_rss',
	12: 'qm_aqm_shaper',
	13: 'hw_netflow_filter',
	14: 'hw_tap_burst',
	15: 'rx_dma_rss'
};

var ROLE_LABEL_MAP = {
	natc_fastpath:     _('Dual-Stack NATC Fastpath'),
	host_bridge:       _('Host Bridge Mode'),
	telemetry:         _('Telemetry Only Mode'),
	idle:              _('BPCM Power-Gate Sleep'),
	tx_qos_engine:     _('Burst Pacer & 8Q TX QoS'),
	l7_dpi:            _('L7 DPI & Domain Audit'),
	geoip_dpi:         _('L7 DPI & Domain Audit'),
	rx_dma_engine:     _('128-Slot RX Q0 (CPU0)'),
	rx_dma_rss:        _('128-Slot RSS Q1 (CPU1)'),
	hash_l2_fdb:       _('HASH HW L2 FDB Engine'),
	dos_shield:        _('14-Check DoS HW Shield'),
	m2u_tunnel:        _('IPTV M2U & VXLAN/GRE'),
	wfo_5g_engine:     _('5GHz BCM43684 WFO'),
	wfo_2g_engine:     _('2.4GHz BCM43684 WFO'),
	fp_10g_dual:       _('10G eth3 + XGS-PON FP'),
	qm_aqm_shaper:     _('QM 288Q AQM / WRED'),
	hw_netflow_filter: _('NetFlow + 1024-TCAM'),
	hw_tap_burst:      _('HW Tap .pcap & Burst'),
	pcie_ubus_test:    _('PCIe UBUS4 Verify'),
	selftest:          _('Core ISA Self-Test'),
	silicon_bench:     _('On-Demand Silicon Verify')
};

function roleLabel(roleId, fallback, coreId) {
	if (roleId === 'rx_dma_rss') {
		if (coreId === 11) return _('128-Slot RSS Q2 (CPU2)');
		if (coreId === 15) return _('128-Slot RSS Q3 (CPU3)');
		return ROLE_LABEL_MAP.rx_dma_rss;
	}
	if (roleId && ROLE_LABEL_MAP[roleId])
		return ROLE_LABEL_MAP[roleId];
	return fallback || roleId || _('Idle');
}

function coreRoleOptions(id) {
	if (id === 0) return CORE0_ROLES;
	var bound = CORE_BOUND_ROLE[id];
	var opts = [{ id: 'idle', label: ROLE_LABEL_MAP.idle }];
	if (bound) opts.push({ id: bound, label: roleLabel(bound, bound, id) });
	return opts;
}

function threadTaskDesc(rec, t) {
	if (!rec.powered)
		return _('T%d · BPCM power-gated OFF (zero leakage)').format(t);
	var bound = !!((rec.tmask || 0) & (1 << t));
	if (!bound)
		return _('T%d · Standby 96B CNTXT hardware context (zero-cycle switch ready)').format(t);
	if (rec.id === 0) {
		if (t === 0) return _('T0 · DSPTCHR Ingress RX + Dual-Stack NATC Fastpath + Inter-Core Fan-Out');
		if (t === 1) return _('T1 · 64-Slot FPM DDR Host TX Ring Drainer (fallback)');
	}
	return _('T%d · Active %s packet-plane context').format(t, roleLabel(rec.role_id, rec.role, rec.id));
}

function normalizeCores(res) {
	var rawCores = (res && res.runner && Array.isArray(res.runner.cores)) ? res.runner.cores : [];
	var cl = (res && res.cluster) || {};
	var fp = (res && res.fastpath) || {};
	var mode = (res && res.mode) || 'natc_fastpath';
	var map = {};
	rawCores.forEach(function (c) {
		if (c && c.id != null) map[c.id] = c;
	});
	var totalCores = rui.isNum(cl.cores_total) ? cl.cores_total : (rawCores.length || 8);

	var list = [];
	for (var id = 0; id < totalCores; id++) {
		var src = map[id] || {};
		var online = src.online != null ? !!src.online : !!src.en;
		var clockOn = src.clock_on != null ? !!src.clock_on : online;
		var isProt = src.protected != null ? !!src.protected : (id === 0);
		var defaultRoleId = id === 0
			? (fp.enabled ? 'natc_fastpath' : (mode === 'telemetry' ? 'telemetry' : 'host_bridge'))
			: (online ? (CORE_BOUND_ROLE[id] || 'idle') : 'idle');
		var roleId = (ROLE_LABEL_MAP[src.role] ? src.role : defaultRoleId);
		var stalls = src.stalls != null
			? (rui.toNum(src.stalls) || 0)
			: ((rui.toNum(src.ld_stall) || 0) + (rui.toNum(src.acc_stall) || 0) +
				(rui.toNum(src.ldio_stall) || 0) + (rui.toNum(src.st_stall) || 0));
		var utilPct = null;
		if (online && clockOn)
			utilPct = rui.isNum(src.util_pct) ? Math.max(0, Math.min(100, src.util_pct)) : 0.0;
		var pkts = src.pkts != null ? rui.toNum(src.pkts)
			: (src.heartbeat != null ? rui.toNum(src.heartbeat)
			: (id === 0 && online ? (rui.toNum(fp.hits) || 0) + (rui.toNum(fp.v6_hits) || 0) +
				(rui.toNum(fp.miss) || 0) + (rui.toNum(fp.nonip) || 0) : 0));
		var ops = src.ops != null ? rui.toNum(src.ops) : (id === 0 ? (rui.toNum(fp.hits) || 0) + (rui.toNum(fp.v6_hits) || 0) : 0);
		var faults = src.faults != null ? (rui.toNum(src.faults) || 0) : (rui.toNum(src.overrun) || 0);
		var appName = src.app || (id === 0 ? (fp.fw_source || 'rnr_natc_fastpath') : roleId);
		var appState = src.app_state || (online ? (roleId === 'idle' ? 'idle' : 'active') : 'halted');
		var schVal = src.sch != null ? rui.toNum(src.sch) : (online ? 4 : 0);
		var tmaskVal = src.tmask != null ? (rui.toNum(src.tmask) || 0) : (online ? (id === 0 ? 3 : 1) : 0);
		var thrBound = src.threads_bound != null ? (rui.toNum(src.threads_bound) || 0) : rui.popcount16(tmaskVal);
		var poweredVal = src.powered != null ? !!src.powered : online;

		list.push({
			id: id,
			quad: src.quad != null ? src.quad : Math.floor(id / 4),
			present: src.present != null ? !!src.present : !!map[id],
			powered: poweredVal,
			en: !!src.en,
			online: online,
			clock_on: clockOn,
			protected: isProt,
			role_id: roleId,
			role: src.role || roleLabel(roleId, null, id),
			app: appName,
			app_state: appState,
			magic: src.magic || '0x00000000',
			util_pct: utilPct,
			hw_profiler: !!src.hw_profiler,
			ld_stall: rui.toNum(src.ld_stall) || 0,
			acc_stall: rui.toNum(src.acc_stall) || 0,
			ldio_stall: rui.toNum(src.ldio_stall) || 0,
			st_stall: rui.toNum(src.st_stall) || 0,
			jmp_miss: rui.toNum(src.jmp_miss) || 0,
			pkts: pkts,
			heartbeat: pkts,
			ops: ops,
			faults: faults,
			stalls: stalls,
			stats: Array.isArray(src.stats) ? src.stats : [],
			pc: src.pc || (id === 0 ? fp.core0_pc : '0x0000'),
			ret: src.ret || '0x0000',
			thr: src.thr != null ? src.thr : 0,
			tmask: tmaskVal,
			threads_bound: thrBound,
			idle_nt: src.idle_nt != null ? src.idle_nt : 1,
			usec_val: src.usec_val,
			sch: schVal,
			sch_name: src.sch_name || (poweredVal ? (SCH_NAME_MAP[schVal] || '16SP') : 'BPCM_OFF'),
			detail: src.detail || ''
		});
	}
	return list;
}

function normalizeCluster(res, cores) {
	var cl = (res && res.cluster) || {};
	var fp = (res && res.fastpath) || {};
	var coresTotal = rui.isNum(cl.cores_total) ? cl.cores_total : (cores.length || 8);
	var quadsTotal = rui.isNum(cl.quads_total) ? cl.quads_total : Math.max(2, Math.ceil(coresTotal / 4));
	var online = cores.filter(function (c) { return c.online; }).length;
	var utilVals = cores.filter(function (c) { return c.util_pct != null; }).map(function (c) { return c.util_pct; });
	var avgUtil = rui.isNum(cl.avg_util_pct)
		? cl.avg_util_pct
		: (utilVals.length ? (utilVals.reduce(function (a, b) { return a + b; }, 0) / utilVals.length) : 0);

	var thrBound = 0, thrReady = 0, thrGated = 0;
	var qOn = [], qB = [];
	for (var q = 0; q < quadsTotal; q++) { qOn.push(0); qB.push(0); }
	cores.forEach(function (c) {
		var tb = c.threads_bound || 0;
		var qi = (c.quad != null && c.quad < quadsTotal) ? c.quad : 0;
		if (c.online) qOn[qi]++;
		qB[qi] += tb;
		if (!c.powered) thrGated += 16;
		else { thrBound += tb; thrReady += (16 - tb); }
	});

	var fallbackQuads = [];
	for (var qi2 = 0; qi2 < quadsTotal; qi2++) {
		fallbackQuads.push({
			id: qi2,
			base: quadsTotal > 2
				? ('0x' + (0x82288000 + qi2 * 0x100000).toString(16))
				: ('0x' + (0x82d08400 + qi2 * 0x1000).toString(16)),
			cores_online: qOn[qi2],
			cores_total: 4,
			threads_bound: qB[qi2],
			threads_total: 64,
			sram_kb: 202
		});
	}

	var psramKb = rui.isNum(cl.sram_psram_kb) ? cl.sram_psram_kb : (quadsTotal > 2 ? 512 : 256);
	var imemKb = rui.isNum(cl.sram_imem_kb) ? cl.sram_imem_kb : (coresTotal * 32);
	var dmemCtxKb = (rui.isNum(cl.sram_dmem_kb) || rui.isNum(cl.sram_ctx_kb))
		? ((cl.sram_dmem_kb || 0) + (cl.sram_ctx_kb || 0)) : Math.round(coresTotal * 18.5);
	var totalKb = rui.isNum(cl.sram_total_kb) ? cl.sram_total_kb : (psramKb + imemKb + dmemCtxKb);

	return {
		soc: cl.soc || 'BCM685xx',
		arch: cl.arch || 'Runner GEN4 v41',
		quads_total: quadsTotal,
		cores_total: coresTotal,
		cores_online: rui.isNum(cl.cores_online) ? cl.cores_online : online,
		threads_per_core: rui.isNum(cl.threads_per_core) ? cl.threads_per_core : 16,
		threads_total: rui.isNum(cl.threads_total) ? cl.threads_total : (coresTotal * 16),
		threads_bound: rui.isNum(cl.threads_bound) ? cl.threads_bound : thrBound,
		threads_ready: rui.isNum(cl.threads_ready) ? cl.threads_ready : thrReady,
		threads_gated: rui.isNum(cl.threads_gated) ? cl.threads_gated : thrGated,
		quads: (Array.isArray(cl.quads) && cl.quads.length === quadsTotal) ? cl.quads : fallbackQuads,
		clock_mhz: rui.isNum(cl.clock_mhz) ? cl.clock_mhz : 1400,
		fw_name: cl.fw_name || fp.fw_source || 'rnr_natc_fastpath.bin',
		fw_bytes: rui.isNum(cl.fw_bytes) ? cl.fw_bytes : 4976,
		fw_words: rui.isNum(cl.fw_words) ? cl.fw_words : 1244,
		sram_psram_kb: psramKb,
		sram_imem_kb: imemKb,
		sram_dmem_ctx_kb: dmemCtxKb,
		sram_total_kb: totalKb,
		ddr_fpm_mb: rui.isNum(cl.ddr_fpm_mb) ? cl.ddr_fpm_mb : (quadsTotal > 2 ? 64 : 32),
		tcam_entries: rui.isNum(cl.tcam_entries) ? cl.tcam_entries : (quadsTotal > 2 ? 1024 : 512),
		hash_entries: rui.isNum(cl.hash_entries) ? cl.hash_entries : (quadsTotal > 2 ? 6208 : 2112),
		qm_queues: rui.isNum(cl.qm_queues) ? cl.qm_queues : (quadsTotal > 2 ? 288 : 160),
		avg_util_pct: avgUtil,
		worker_ctrl_available: cl.worker_ctrl_available != null ? !!cl.worker_ctrl_available : true
	};
}

return view.extend({
	load: function () {
		rui.loadCss();
		return Promise.resolve(null);
	},

	render: function () {
		rui.loadCss();

		var cards = {};
		var lastKey = '';
		var lastRes = null;
		var lastCores = [];
		var lastProfSig = '';
		var prevCoreHb = {};
		var coreUtilHistory = {};
		var benchBusy = false;
		var profileBusy = false;
		var refreshInFlight = null;
		var pollFn = null;

		var alertSlot = E('div', { 'class': 'rnr-stack' });
		var msgSlot = E('div', {});
		var topoSlot = E('div', {});
		var profileBenchSlot = E('div', {});
		var appStatsSlot = E('div', {});

		function showGlobalMsg(text, tone) {
			dom.content(msgSlot, text ? rui.notice(text, tone) : '');
		}

		function setCardMsg(st, text, tone) {
			if (st.msgTimer) { clearTimeout(st.msgTimer); st.msgTimer = null; }
			if (!text) {
				st.msg.textContent = '';
				st.msg.removeAttribute('title');
				st.msg.style.display = 'none';
				return;
			}
			st.msg.style.display = 'block';
			st.msg.textContent = text;
			st.msg.setAttribute('title', text);
			st.msg.style.color = tone === 'ok' ? 'var(--rnr-ok)' : (tone === 'err' ? 'var(--rnr-err)' : 'var(--rnr-text-3)');
			if (tone === 'ok') {
				st.msgTimer = setTimeout(function () {
					st.msgTimer = null;
					st.msg.textContent = '';
					st.msg.removeAttribute('title');
					st.msg.style.display = 'none';
				}, 6000);
			}
		}

		function setBusy(st, busy) {
			st.busy = busy;
			var isCore0 = st.id === 0;
			st.select.disabled = busy;
			st.applyBtn.disabled = busy;
			st.resetBtn.disabled = busy || isCore0;
			st.testBtn.disabled = busy || isCore0;
			st.powerBtn.disabled = busy || isCore0;
		}

		/* 1. Persistent Header (built ONCE, pills updated in-place) */
		var hdrSub = E('p', { 'class': 'rnr-subtitle' }, [
			_('Broadcom XRDP Runner Coprocessor Topology & Telemetry')
		]);
		var hdrPillCores = rui.pill('—', '');
		var hdrPillThr = rui.pill('—', 'accent');
		var hdrPillClk = rui.pill('—', 'ok');
		var hdrPillTemp = rui.pill('', 'ok');
		hdrPillTemp.style.display = 'none';

		var sleepBtn = rui.button(_('Sleep Idle Cores'), {
			icon: 'power',
			onClick: function () {
				rui.confirmModal(
					_('Sleep Idle Cores'),
					_('Halt all idle Runner worker cores that are not actively serving a role? Core 0 fastpath stays protected.'),
					{ confirmLabel: _('Sleep Now'), danger: true }
				).then(function (ok) {
					if (!ok) return;
					sleepBtn.disabled = true;
					showGlobalMsg(_('Putting idle Runner cores to sleep…'), '');
					rui.callSafe(rui.callSleepIdleCores).then(function (r) {
						sleepBtn.disabled = false;
						if (r && r.ok) {
							var cnt = r.count != null ? r.count : (Array.isArray(r.halted) ? r.halted.length : 0);
							showGlobalMsg(cnt > 0
								? _('%d idle Runner core(s) halted cleanly').format(cnt)
								: _('No active idle worker core needed halting'), 'ok');
						} else {
							showGlobalMsg((r && (r.error || r.__rpcError)) || _('Failed to sleep idle cores'), 'err');
						}
						refresh();
					});
				});
			}
		});

		var headerEl = E('div', { 'class': 'rnr-header' }, [
			E('div', { 'class': 'rnr-header-main' }, [
				E('div', { 'class': 'rnr-header-icon' }, [rui.icon('cpu', 18)]),
				E('div', { 'class': 'rnr-stack', style: 'gap:0' }, [
					E('h2', { 'class': 'rnr-title vt-repeat' }, [_('Runner Coprocessor')]),
					hdrSub
				])
			]),
			E('div', { 'class': 'rnr-header-meta' }, [
				hdrPillCores, hdrPillThr, hdrPillClk, hdrPillTemp,
				sleepBtn,
				rui.button(_('Refresh'), { icon: 'refresh', onClick: refresh })
			])
		]);

		function updateHeader(res, cluster) {
			var th = (res && res.sys && res.sys.thermals) || {};
			hdrSub.textContent = _('%s XRDP %s · %d Quads × 4 Cores × 16 HW Threads (%d Contexts)').format(
				cluster.soc, cluster.arch, cluster.quads_total, cluster.threads_total);
			rui.updatePill(hdrPillCores, _('%d×Quad · %d / %d Cores').format(
				cluster.quads_total, cluster.cores_online, cluster.cores_total),
				cluster.cores_online > 0 ? 'ok' : 'warn');
			rui.updatePill(hdrPillThr, _('Bound %d / %d Threads').format(cluster.threads_bound, cluster.threads_total), 'accent');
			rui.updatePill(hdrPillClk, String(cluster.clock_mhz) + ' MHz', 'ok');
			if (th.die_temp_c != null) {
				hdrPillTemp.style.display = '';
				rui.updatePill(hdrPillTemp, _('SoC Die') + ' ' + th.die_temp_c.toFixed(1) + ' °C', rui.tempTone(th.die_temp_c));
			} else {
				hdrPillTemp.style.display = 'none';
			}
		}

		/* 2. Persistent 4 KPI Cards (built ONCE, values/subs updated via .textContent) */
		function makeLiveKpi(label, iconName) {
			var valEl = E('span', { 'class': 'rnr-kpi-val' }, ['—']);
			var unitEl = E('span', { 'class': 'rnr-kpi-unit' }, ['']);
			var subEl = E('span', {}, ['—']);
			var el = E('div', { 'class': 'rnr-kpi' }, [
				E('div', { 'class': 'rnr-kpi-top' }, [
					E('span', { 'class': 'rnr-kpi-label' }, [label]),
					E('span', { 'class': 'rnr-card-icon' }, [rui.icon(iconName, 15)])
				]),
				E('div', { 'class': 'rnr-kpi-val-row' }, [valEl, unitEl]),
				E('div', { 'class': 'rnr-kpi-sub' }, [subEl])
			]);
			return { el: el, val: valEl, unit: unitEl, sub: subEl };
		}

		var kpiCores = makeLiveKpi(_('Runner Online Cores'), 'cpu');
		var kpiThr = makeLiveKpi(_('HW Thread Contexts'), 'layers');
		var kpiMem = makeLiveKpi(_('On-Chip + DDR3 HW Pools'), 'server');
		var kpiLoad = makeLiveKpi(_('HW Profiler Avg Load'), 'activity');
		var kpiEl = E('div', { 'class': 'rnr-grid rnr-grid-4' }, [
			kpiCores.el, kpiThr.el, kpiMem.el, kpiLoad.el
		]);

		function updateKpis(res, cluster, wdogOkCount, activeCount) {
			var fp = (res && res.fastpath) || {};
			var sbpm = (res && res.sbpm && res.sbpm.parsed) || {};
			var glBac = rui.toNum(sbpm.gl_bac);
			var hits = rui.toNum(fp.hits) || 0;
			var miss = rui.toNum(fp.miss) || 0;
			var hitRate = (hits + miss) > 0 ? ((hits / (hits + miss)) * 100).toFixed(1) + '%' : '—';
			var denom = activeCount > 0 ? activeCount : cluster.cores_total;
			var qParts = (cluster.quads || []).map(function (q) {
				return 'Q' + q.id + ':' + (q.cores_online || 0) + '/4';
			});

			kpiCores.val.textContent = String(cluster.cores_online);
			kpiCores.unit.textContent = '/ ' + cluster.cores_total;
			kpiCores.sub.textContent = qParts.join(' · ') + ' · ' + cluster.clock_mhz + ' MHz';

			kpiThr.val.textContent = String(cluster.threads_bound);
			kpiThr.unit.textContent = '/ ' + cluster.threads_total;
			kpiThr.sub.textContent = _('%d 0-Cycle Standby · %d BPCM Off · 16T/Core').format(cluster.threads_ready, cluster.threads_gated);

			kpiMem.val.textContent = rui.fmtNum(cluster.sram_total_kb) + ' KiB';
			kpiMem.unit.textContent = '';
			kpiMem.sub.textContent = _('+%d MiB FPM DDR3 TX · SBPM Used %s').format(cluster.ddr_fpm_mb || 32, glBac !== null ? rui.fmtNum(glBac) : '—');

			kpiLoad.val.textContent = cluster.avg_util_pct.toFixed(1) + '%';
			kpiLoad.unit.textContent = '';
			kpiLoad.sub.textContent = _('%d/%d Packet Engines Ready · Hit Rate %s').format(wdogOkCount, denom, hitRate);
		}

		/* 3. Dynamic Quad Containers (2 Quads on BCM68560, 4 Quads on BCM68580) */
		var quadBoxes = {};
		var quadsSlot = E('div', { 'class': 'rnr-stack', style: 'gap:16px' });

		var QUAD_DESC = {
			0: _('Primary Packet Pipeline (NATC / TX Burst Pacer / L7 DPI / 128-Slot RX Q0)'),
			1: _('L2 HASH FDB / 14-Check DoS Shield / IPTV M2U & VXLAN / 128-Slot RSS Q1'),
			2: _('Dual-Band BCM43684 WFO (5G/2.4G) / 10G eth3+pon0 Fastpath / 128-Slot RSS Q2 (CPU2)'),
			3: _('QM 288Q AQM Shaper / NetFlow + 1024-TCAM DNS-SNI / HW Tap .pcap & Burst / RSS Q3 (CPU3)')
		};

		function buildQuadSection(qInfo) {
			var qid = qInfo.id;
			var cStart = qid * 4;
			var cEnd = cStart + 3;
			var pillOn = rui.pill(_('Online 0 / 4'), '');
			var pillThr = rui.pill(_('Bound 0 / 64T'), 'accent');
			var pillSram = rui.pill(_('Private SRAM 202 KiB'), '', { dot: false });
			var grid = E('div', { 'class': 'rnr-grid rnr-grid-4' });
			var box = E('section', { 'class': 'rnr-quad-box' }, [
				E('div', { 'class': 'rnr-quad-head' }, [
					E('div', { 'class': 'rnr-card-title-wrap' }, [
						E('span', { 'class': 'rnr-card-icon' }, [rui.icon('layers', 16)]),
						E('div', {}, [
							E('h3', { 'class': 'rnr-quad-title' }, [_('Runner Quad %d · Cores %d–%d (64 HW Threads)').format(qid, cStart, cEnd)]),
							E('div', { 'class': 'rnr-quad-sub rnr-mono' }, ['RNR_QUAD' + qid + ' ' + (qInfo.base || '') + ' · ' + (QUAD_DESC[qid] || '')])
						])
					]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:wrap' }, [pillOn, pillThr, pillSram])
				]),
				grid
			]);
			return { box: box, grid: grid, pillOn: pillOn, pillThr: pillThr };
		}

		function updateWatchdog(rec) {
			var id = rec.id;
			var pkts = rui.isNum(rec.pkts) ? rec.pkts : 0;
			if (!rec.online || !rec.clock_on) {
				prevCoreHb[id] = null;
				return { state: 'off', pps: 0 };
			}
			var prev = prevCoreHb[id];
			var delta = (prev != null && pkts >= prev) ? (pkts - prev) : 0;
			var pps = Math.round(delta / POLL_SECONDS);
			prevCoreHb[id] = pkts;
			if (id > 0 && rec.magic && rec.magic !== '0x42434d36' && rec.magic !== '0x00000000')
				return { state: 'fault', pps: pps };
			if (id !== 0 && id !== 1 && id !== 4 && id !== 5 && rec.faults > 0)
				return { state: 'fault', pps: pps };
			return { state: delta > 0 ? 'active' : 'ready', pps: pps };
		}

		/* Topology Card */
		function renderTopology(res, cluster, cores) {
			var natc = (res && res.natc) || {};
			var fp = (res && res.fastpath) || {};
			var ctrs0 = (res && res.natc_ctrs_tbl0) || {};
			var qm = (res && res.qm && res.qm.parsed) || {};
			var ifaces = (res && res.unimac && Array.isArray(res.unimac.interfaces)) ? res.unimac.interfaces : [];
			var upCount = ifaces.filter(function (i) { return !!(i && i.carrier); }).length;
			var totalPorts = ifaces.length || 4;
			var activeFlows = rui.toNum(natc.active_flows) || 0;
			var qmBad = !!(qm.regs_inaccessible || qm.enable_ctrl === '0xdeadbeaf');
			var qmWred = (!qmBad && qm.wred_drops != null && qm.wred_drops !== 3735928495) ? (rui.toNum(qm.wred_drops) || 0) : 0;
			var qmCong = (!qmBad && qm.fpm_congest_drops != null && qm.fpm_congest_drops !== 3735928495) ? (rui.toNum(qm.fpm_congest_drops) || 0) : 0;
			var drops = (rui.toNum(fp.txfull) || 0) + qmWred + qmCong;

			var portSummary = ifaces.length
				? ifaces.map(function (it) {
					var sp = it.speed_mbps ? (it.speed_mbps >= 1000 ? (it.speed_mbps / 1000) + 'G' : it.speed_mbps + 'M') : 'Down';
					return it.name + ':' + (it.carrier ? sp : 'Down');
				}).join(' · ')
				: _('Live Ethernet & PON Ports');
			var sbpmBns = cluster.sram_psram_kb >= 512 ? '4,092' : '2,044';
			var flowNodes = [
				{
					title: 'MAC / BBH_RX',
					value: upCount > 0 ? _('%d Ports Up').format(upCount) : _('%d Physical Ports').format(totalPorts),
					sub: portSummary,
					tone: upCount > 0 ? 'ok' : '',
					active: upCount > 0
				},
				{
					title: 'DSPTCHR / REORDER / SBPM',
					value: _('32 VIQ · 1,024 Reorder'),
					sub: _('%d KiB PSRAM · %s×128B BNs').format(cluster.sram_psram_kb, sbpmBns),
					tone: 'ok',
					active: !!(res && res.driver_loaded)
				},
				{
					title: _('%d×Runner Quad · %d Threads').format(cluster.quads_total, cluster.threads_total),
					value: _('%d/%d Cores · %d/%d Bound').format(cluster.cores_online, cluster.cores_total, cluster.threads_bound, cluster.threads_total),
					sub: _('%d Quads × 4 Cores × 16 HW Threads').format(cluster.quads_total),
					tone: cluster.cores_online > 0 ? 'accent' : 'warn',
					active: cluster.cores_online > 0
				},
				{
					title: _('BBUS Shared Accelerators'),
					value: _('NATC %d · HASH %s · TCAM %d').format(activeFlows, rui.fmtNum(cluster.hash_entries), cluster.tcam_entries),
					sub: _('Tbl0 v4 + Tbl1 v6 · CNPL 96 · QM %dQ').format(cluster.qm_queues),
					tone: natc.tables_ready ? 'ok' : 'warn',
					active: !!natc.tables_ready
				}
			];

			function buildQuadSummary(titleTxt, qCores) {
				var qOnline = qCores.filter(function (c) { return c.online; }).length;
				var qBound = qCores.reduce(function (a, c) { return a + (c.threads_bound || 0); }, 0);
				var qReady = qCores.reduce(function (a, c) { return a + (c.powered ? (16 - (c.threads_bound || 0)) : 0); }, 0);
				var qGated = 64 - qBound - qReady;
				var boundPct = Math.max(qBound > 0 ? 4 : 0, (qBound / 64) * 100);
				var readyPct = Math.max(0, Math.min(100 - boundPct, (qReady / 64) * 100));

				var chips = qCores.map(function (c) {
					var activeList = [];
					for (var t = 0; t < 16; t++) {
						if ((c.tmask || 0) & (1 << t)) activeList.push('T' + t);
					}
					var txt = !c.powered
						? ('C' + c.id + ' · ' + _('Off'))
						: (activeList.length ? ('C' + c.id + ' ' + activeList.join('·') + ' (' + (c.sch_name || '16SP') + ')') : ('C' + c.id + ' · ' + _('Standby')));
					return E('span', {
						'class': 'rnr-qsum-chip' + (!c.powered ? ' is-off' : ''),
						title: _('Core %d · %s · %d/16 HW Threads Bound').format(c.id, roleLabel(c.role_id, c.role, c.id), c.threads_bound || 0)
					}, [rui.dot(c.online ? 'ok' : ''), document.createTextNode(txt)]);
				});

				return E('div', { 'class': 'rnr-qsum-card' }, [
					E('div', { 'class': 'rnr-between', style: 'gap:8px;flex-wrap:wrap' }, [
						E('span', { 'class': 'rnr-mono', style: 'font-size:12px;font-weight:600;color:var(--rnr-text)' }, [titleTxt]),
						E('span', { 'class': 'rnr-mono', style: 'font-size:11px;color:var(--rnr-text-2)' }, [
							_('%d/4 Cores · %d/64T Bound · %d Standby · %d Off').format(qOnline, qBound, qReady, qGated)
						])
					]),
					E('div', { 'class': 'rnr-qsum-bar', 'aria-hidden': 'true' }, [
						boundPct > 0 ? E('div', { 'class': 'rnr-qsum-seg-bound', style: 'width:' + boundPct.toFixed(1) + '%' }) : '',
						readyPct > 0 ? E('div', { 'class': 'rnr-qsum-seg-ready', style: 'width:' + readyPct.toFixed(1) + '%' }) : ''
					]),
					E('div', { 'class': 'rnr-qsum-chips' }, chips)
				]);
			}

			var memSegs = [
				{ label: 'SBPM PSRAM (0x82600000)', value: cluster.sram_psram_kb, text: rui.fmtNum(cluster.sram_psram_kb) + ' KiB', tone: 'accent' },
				{ label: _('%d× IMEM (32K/Core)').format(cluster.cores_total), value: cluster.sram_imem_kb, text: rui.fmtNum(cluster.sram_imem_kb) + ' KiB', tone: 'ok' },
				{ label: _('%d× DMEM + CNTXT + PRED (18.5K/Core)').format(cluster.cores_total), value: cluster.sram_dmem_ctx_kb, text: rui.fmtNum(cluster.sram_dmem_ctx_kb) + ' KiB', tone: 'warn', opacity: 0.85 }
			];

			var memBox = E('div', {
				'class': 'rnr-stack',
				style: 'gap:8px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)'
			}, [
				E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:8px' }, [
					E('span', { style: 'font-size:12px;font-weight:600;color:var(--rnr-text)' }, [
						_('3-Tier Silicon Memory Hierarchy (%s KiB On-Chip + %d MiB FPM DDR3)').format(rui.fmtNum(cluster.sram_total_kb), cluster.ddr_fpm_mb || 32)
					]),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-3)' }, [
						_('NATC Cache Hits %s · Fastpath Hits %s · Drops %s').format(rui.fmtNum(ctrs0.cache_hit), rui.fmtNum(fp.hits), rui.fmtNum(drops))
					])
				]),
				rui.stackedBar(memSegs, cluster.sram_total_kb, { legend: true })
			]);

			var quadSummaries = (cluster.quads || []).map(function (q) {
				var qStart = q.id * 4;
				return buildQuadSummary('Quad ' + q.id + ' · ' + (q.base || '') + ' (64T)', cores.slice(qStart, qStart + 4));
			});

			dom.content(topoSlot, rui.card(_('Broadcom XRDP %d×Quad · %d-Thread Topology & Memory Hierarchy').format(cluster.quads_total, cluster.threads_total), [
				rui.topologyFlow(flowNodes),
				E('div', { 'class': 'rnr-qsum-grid' }, quadSummaries),
				memBox
			], { compact: true, icon: 'layers' }));
		}

		/* Cluster Profiles & Core 7 Silicon Bench (memoized — zero DOM rebuild on steady polls) */
		function applyProfile(profId) {
			if (profileBusy) return;
			profileBusy = true;
			lastProfSig = '';
			showGlobalMsg(_('Switching cluster profile to %s…').format(profId), '');
			rui.callSafe(function () { return rui.callSetProfile(profId); }).then(function (r) {
				profileBusy = false;
				lastProfSig = '';
				if (r && r.ok)
					showGlobalMsg(_('Cluster profile switched to %s').format(profId), 'ok');
				else
					showGlobalMsg((r && (r.error || r.__rpcError)) || _('Profile switch failed'), 'err');
				refresh();
			});
		}

		function triggerBench() {
			if (benchBusy) return;
			benchBusy = true;
			lastProfSig = '';
			showGlobalMsg(_('Waking Core 7 via BPCM and running silicon ALU + NATC benchmark…'), '');
			if (lastRes) renderProfileBench(lastRes, lastCores);
			rui.callSafe(function () { return rui.callRunBench(7); }).then(function (r) {
				benchBusy = false;
				lastProfSig = '';
				if (r && r.ok)
					showGlobalMsg(_('Core 7 silicon benchmark passed (auto-returned to BPCM sleep)'), 'ok');
				else
					showGlobalMsg((r && (r.error || r.__rpcError)) || _('Core 7 silicon benchmark failed'), 'err');
				refresh();
			});
		}

		function renderProfileBench(res, cores) {
			var driverLoaded = !!(res && res.driver_loaded);
			var curProf = (res && res.profile) || 'balanced';
			var bench = (res && res.bench) || {};
			var c0 = cores && cores[0];
			var hwProfActive = !!(c0 && c0.hw_profiler);
			var sig = [driverLoaded, curProf, profileBusy, benchBusy, hwProfActive,
				bench.valid ? 1 : 0, bench.pass ? 1 : 0, bench.ts_ms || 0].join('|');
			if (sig === lastProfSig)
				return;
			lastProfSig = sig;

			var totalCores = cores ? cores.length : 8;
			var lastCoreIdx = Math.max(7, totalCores - 1);
			var profDefs = (totalCores >= 16) ? [
				{ id: 'balanced',    title: _('Balanced'),         desc: _('All 16 Option A engines ready (4-Quad RX DMA + 10G FP + Quad 3 AQM/NetFlow/Tap; Wi-Fi WFO opt-in)') },
				{ id: 'performance', title: _('Full Performance'), desc: _('All 16 Option A engines active + wire-speed Fake-IP QUIC HW drop on Core 0') },
				{ id: 'eco',         title: _('Fanless Eco'),      desc: _('Core 0 only, Cores 1–%d BPCM zero-leak off').format(lastCoreIdx) }
			] : [
				{ id: 'balanced',    title: _('Balanced'),         desc: _('Cores 0–4 active (NATC + Burst Pacer/QoS + L7 DPI + 128-Slot RX Q0 + HASH FDB), Cores 5–%d BPCM off').format(lastCoreIdx) },
				{ id: 'performance', title: _('Full Performance'), desc: _('All active worker roles online (Cores 0–7: + 14-Check DoS Shield + IPTV M2U/VXLAN + RX RSS Q1 + QUIC HW drop)') },
				{ id: 'eco',         title: _('Fanless Eco'),      desc: _('Core 0 only, Cores 1–%d BPCM zero-leak off').format(lastCoreIdx) }
			];

			var profBtns = E('div', { 'class': 'rnr-grid rnr-grid-3', style: 'gap:10px' }, profDefs.map(function (p) {
				var active = curProf === p.id;
				return E('div', {
					'class': 'rnr-feat-card',
					style: active ? 'border-color:var(--rnr-accent);background:var(--rnr-accent-soft)' : ''
				}, [
					E('div', { 'class': 'rnr-between', style: 'gap:8px' }, [
						E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [p.title]),
						active
							? rui.pill(_('Active'), 'ok')
							: rui.button(_('Apply'), {
								small: true,
								disabled: !driverLoaded || profileBusy,
								onClick: function () { applyProfile(p.id); }
							})
					]),
					E('div', { style: 'font-size:11.5px;color:var(--rnr-text-3);line-height:1.4' }, [p.desc])
				]);
			}));

			var benchBody;
			if (bench.valid) {
				var mpps1 = (bench.natc_kpps_1c / 1000).toFixed(2);
				var mpps4 = ((bench.natc_kpps_1c * 4) / 1000).toFixed(2);
				benchBody = E('div', { 'class': 'rnr-grid rnr-grid-4', style: 'gap:10px' }, [
					rui.kpiCard({
						label: _('Core 7 ALU / Bitfield'),
						value: rui.fmtNum(bench.alu_mips),
						unit: 'MIPS',
						sub: _('%s ops · %s µs').format(rui.fmtNum(bench.alu_ops), rui.fmtNum(bench.alu_us))
					}),
					rui.kpiCard({
						label: _('NATC Dual-Stack Latency'),
						value: rui.fmtNum(bench.natc_ns),
						unit: _('ns/lkp'),
						sub: _('%s lookups · %s faults').format(rui.fmtNum(bench.natc_lookups), rui.fmtNum(bench.faults))
					}),
					rui.kpiCard({
						label: _('NATC Projected Rate'),
						value: mpps1,
						unit: 'Mpps',
						sub: _('4-Core Pool ~%s Mpps').format(mpps4)
					}),
					rui.kpiCard({
						label: _('Silicon Proof'),
						value: bench.pass ? _('PASS') : _('FAIL'),
						badge: rui.pill(_('Auto BPCM Off'), 'accent', { dot: false }),
						sub: _('v4 %s · v6 %s · %s').format(rui.fmtNum(bench.natc_v4_hits), rui.fmtNum(bench.natc_v6_hits), bench.alu_csum || '—')
					})
				]);
			} else {
				benchBody = E('div', { style: 'font-size:12px;color:var(--rnr-text-3);padding:4px 2px' }, [
					_('Click Run Core 7 Silicon Bench to wake Core 7 on demand, measure real ALU MIPS and dual-stack NATC lookup latency, then automatically return Core 7 to BPCM power-gated sleep.')
				]);
			}

			var benchBar = E('div', {
				'class': 'rnr-stack',
				style: 'gap:10px;padding:10px 12px;border-radius:8px;background:var(--rnr-elevated)'
			}, [
				E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:8px' }, [
					E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap' }, [
						E('span', { style: 'font-size:12.5px;font-weight:600;color:var(--rnr-text)' }, [_('Core 7 On-Demand Silicon Benchmark')]),
						rui.pill(hwProfActive ? _('HW Cycle Profiler Active') : _('HW Profiler Standby'), hwProfActive ? 'ok' : '')
					]),
					rui.button(benchBusy ? _('Running…') : _('Run Core 7 Silicon Bench'), {
						small: true, icon: 'activity', disabled: !driverLoaded || benchBusy, onClick: triggerBench
					})
				]),
				benchBody
			]);

			dom.content(profileBenchSlot, rui.card(_('Cluster Profiles & Core 7 Silicon Verification'), [
				profBtns, benchBar
			], {
				compact: true,
				icon: 'cpu',
				subtitle: _('Switch %d-core BPCM power profiles or wake Core 7 on demand for ALU & dual-stack NATC verification (auto BPCM-OFF)').format(totalCores)
			}));
		}

		/* 4. Persistent Runner Core Cards (built ONCE, 100% in-place updates on 3s poll!) */
		function buildCoreCard(rec) {
			var st = { id: rec.id, selectDirty: false, busy: false, lastRec: null, lastThrSig: '' };

			st.rolePill = rui.pill('', '');
			st.statePill = rui.pill('', '');
			st.schPill = rui.pill('', '', { dot: false, title: _('Hardware Scheduler Policy (RNR_SCH_CFG)') });
			st.pcPill = rui.pill('', '', { dot: false, title: _('Current HW Thread & Program Counter (RNR_PC_STS)') });
			st.thrChips = E('div', { 'class': 'rnr-thr-chips' });
			st.thrMeta = E('span', { 'class': 'rnr-mono', style: 'font-size:10.5px;color:var(--rnr-text-3);white-space:nowrap;flex-shrink:0' }, ['0 / 16T']);
			st.thrBarFill = E('div', { 'class': 'rnr-thr-bar-fill', style: 'transform:scaleX(0)' });
			st.thrWrap = E('div', { 'class': 'rnr-thr-strip' }, [
				E('div', { 'class': 'rnr-thr-top' }, [st.thrChips, st.thrMeta]),
				E('div', { 'class': 'rnr-thr-bar', 'aria-hidden': 'true' }, [st.thrBarFill])
			]);
			st.utilVal = E('span', { 'class': 'rnr-num', style: 'font-size:19px;font-weight:600;color:var(--rnr-text)' }, ['—']);
			st.wdogDot = rui.dot('');
			st.wdogTxt = document.createTextNode(_('Stopped'));
			st.wdogStatus = E('span', {
				'class': 'rnr-row',
				style: 'gap:5px;flex-wrap:nowrap;font-size:11px;font-weight:500;white-space:nowrap;cursor:help;color:var(--rnr-text-3)'
			}, [st.wdogDot, st.wdogTxt]);

			st.spark = rui.createSparkline({ height: 36, min: 0, max: 100, color: 'var(--rnr-accent)' });

			var sramTip = _('Private Split SRAM: 32 KiB IMEM + 16 KiB DMEM + 1.5 KiB CNTXT (16×96B) + 1 KiB PRED = 50.5 KiB');
			st.kvPkts = E('span', { 'class': 'rnr-kv-val rnr-num' }, ['—']);
			st.kvFaultKey = E('span', { 'class': 'rnr-kv-key' }, [_('Stalls / Faults')]);
			st.kvFaultVal = E('span', { 'class': 'rnr-kv-val rnr-num', style: 'cursor:help' }, ['0 / 0']);
			st.kvAppVal = E('span', { 'class': 'rnr-kv-val rnr-mono', title: sramTip, style: 'cursor:help' }, ['—']);
			var kvEl = E('div', { 'class': 'rnr-kv' }, [
				E('div', { 'class': 'rnr-kv-row' }, [E('span', { 'class': 'rnr-kv-key' }, [_('Packets')]), st.kvPkts]),
				E('div', { 'class': 'rnr-kv-row' }, [st.kvFaultKey, st.kvFaultVal]),
				E('div', { 'class': 'rnr-kv-row' }, [E('span', { 'class': 'rnr-kv-key' }, [_('Microcode')]), st.kvAppVal])
			]);
			st.msg = E('div', { 'class': 'rnr-core-msg', style: 'display:none' });

			var roleOpts = coreRoleOptions(rec.id);
			st.select = E('select', { style: 'flex:1 1 auto;min-width:0' }, roleOpts.map(function (o) {
				return E('option', { value: o.id }, [o.label]);
			}));
			st.select.addEventListener('change', function () {
				var dirty = st.lastRec ? (st.select.value !== st.lastRec.role_id) : true;
				st.selectDirty = dirty;
				if (st.applyBtn && st.applyBtn.classList)
					st.applyBtn.classList.toggle('rnr-btn-primary', dirty);
			});

			st.applyBtn = rui.button(_('Apply'), {
				small: true,
				onClick: function () {
					if (st.busy) return;
					var role = st.select.value;
					setBusy(st, true);
					setCardMsg(st, _('Applying role…'), '');
					rui.callSafe(function () { return rui.callSetCoreRole(st.id, role); }).then(function (r) {
						setBusy(st, false);
						if (r && r.ok) {
							st.selectDirty = false;
							if (st.applyBtn && st.applyBtn.classList)
								st.applyBtn.classList.remove('rnr-btn-primary');
							setCardMsg(st, _('Core %d role set to %s').format(st.id, roleLabel(role, role, st.id)), 'ok');
							refresh();
						} else {
							setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Role update failed'), 'err');
						}
					});
				}
			});

			st.resetBtn = rui.button(_('Reset'), {
				small: true, icon: 'refresh', disabled: rec.id === 0,
				title: rec.id === 0 ? _('Core 0 fastpath is protected') : _('Reset Runner core'),
				onClick: function () {
					if (st.busy || st.id === 0) return;
					rui.confirmModal(
						_('Reset Core %d').format(st.id),
						_('Reset Runner Core %d now? Its current worker microcode will re-initialize.').format(st.id),
						{ confirmLabel: _('Reset'), danger: true }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, _('Resetting core…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, 'reset'); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok) {
								prevCoreHb[st.id] = null;
								setCardMsg(st, _('Core reset completed'), 'ok');
								refresh();
							} else {
								setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Reset failed'), 'err');
							}
						});
					});
				}
			});

			st.testBtn = rui.button(_('Self-Test'), {
				small: true, icon: 'activity', disabled: rec.id === 0,
				title: rec.id === 0 ? _('Use NATC Hardware Self-Test for Core 0') : _('Run worker core self-test'),
				onClick: function () {
					if (st.busy || st.id === 0) return;
					rui.confirmModal(
						_('Core %d Self-Test').format(st.id),
						_('Run pure-source ALU & heartbeat verification on Runner Core %d?').format(st.id),
						{ confirmLabel: _('Run Test'), danger: false }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, _('Running core self-test…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, 'selftest'); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok && r.passed !== false) {
								var parts = [];
								if (r.exec_us != null) parts.push(r.exec_us + ' µs');
								if (r.csum != null) parts.push(_('Checksum') + ' ' + rui.fmtCompactHex(r.csum));
								if (r.hb_delta != null) parts.push('HB +' + r.hb_delta);
								setCardMsg(st, parts.length
									? _('Self-test passed (%s)').format(parts.join(' · '))
									: (r.output || _('Self-test passed')), 'ok');
							} else {
								setCardMsg(st, (r && (r.error || r.output || r.__rpcError)) || _('Self-test failed'), 'err');
							}
							refresh();
						});
					});
				}
			});

			st.powerBtnTxt = document.createTextNode(rec.id === 0 ? _('Protected') : _('Power On'));
			st.powerBtn = E('button', {
				type: 'button',
				'class': 'rnr-btn rnr-btn-sm',
				disabled: rec.id === 0 ? 'disabled' : null,
				click: function () {
					if (st.busy || st.id === 0 || !st.lastRec) return;
					var haltNow = !!st.lastRec.online;
					var action = haltNow ? 'halt' : 'start';
					rui.confirmModal(
						haltNow ? _('Sleep Core %d').format(st.id) : _('Start Core %d').format(st.id),
						haltNow
							? _('Halt Runner Core %d and put it into sleep state?').format(st.id)
							: _('Wake and start Runner Core %d with its assigned microcode?').format(st.id),
						{ confirmLabel: haltNow ? _('Sleep') : _('Power On'), danger: haltNow }
					).then(function (ok) {
						if (!ok) return;
						setBusy(st, true);
						setCardMsg(st, haltNow ? _('Halting core…') : _('Starting core…'), '');
						rui.callSafe(function () { return rui.callCoreAction(st.id, action); }).then(function (r) {
							setBusy(st, false);
							if (r && r.ok) {
								setCardMsg(st, haltNow ? _('Core halted') : _('Core started'), 'ok');
								refresh();
							} else {
								setCardMsg(st, (r && (r.error || r.__rpcError)) || _('Action failed'), 'err');
							}
						});
					});
				}
			}, [rui.icon('power', 13), st.powerBtnTxt]);

			st.root = E('section', { 'class': 'rnr-card rnr-card-compact rnr-core-card' }, [
				E('div', { 'class': 'rnr-card-head rnr-core-head' }, [
					E('div', { 'class': 'rnr-card-title-wrap' }, [
						E('span', { 'class': 'rnr-card-icon' }, [rui.icon('cpu', 15)]),
						E('h3', { 'class': 'rnr-card-title rnr-num' }, [_('Core %d').format(rec.id)])
					]),
					E('span', {}, [st.rolePill])
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:5px;flex-wrap:nowrap;overflow:hidden' }, [
					st.statePill, st.schPill, st.pcPill
				]),
				st.thrWrap,
				E('div', { 'class': 'rnr-stack', style: 'gap:3px' }, [
					E('div', { 'class': 'rnr-between', style: 'gap:6px' }, [
						E('span', { style: 'font-size:11px;color:var(--rnr-text-3);text-transform:uppercase;letter-spacing:0.04em;white-space:nowrap' }, [_('Core Load')]),
						st.wdogStatus
					]),
					st.utilVal,
					st.spark.el
				]),
				kvEl,
				E('div', { 'class': 'rnr-stack rnr-core-ctl', style: 'gap:8px' }, [
					E('div', { 'class': 'rnr-row', style: 'flex-wrap:nowrap' }, [st.select, st.applyBtn]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [st.resetBtn, st.testBtn, st.powerBtn])
				]),
				st.msg
			]);

			cards[rec.id] = st;
			return st.root;
		}

		function updateCoreCard(st, rec, meta) {
			st.lastRec = rec;
			var isActiveRole = rec.online && rec.role_id !== 'idle';
			var roleTxt = roleLabel(rec.role_id, rec.role, rec.id);
			rui.updatePill(st.rolePill, roleTxt, isActiveRole ? 'accent' : '', roleTxt);

			var isBpcmOff = rec.id > 0 && rec.powered === false;
			var schTxt = rec.powered ? (rec.sch_name || '16SP') : _('Zero Leakage');
			var pcTxt = rec.online ? ('PC ' + (rec.pc || '0x0000')) : (isBpcmOff ? _('Gated') : _('Halted'));
			rui.updatePill(st.statePill, rec.online ? _('Online') : (isBpcmOff ? _('BPCM Off') : _('Offline')),
				rec.online ? 'ok' : (isBpcmOff ? 'accent' : ''));
			rui.updatePill(st.schPill, schTxt, rec.online ? 'accent' : '');
			rui.updatePill(st.pcPill, pcTxt, '');

			/* Update thread strip only when thread signature changes (GPU scaleX bar) */
			var tb = rec.threads_bound || 0;
			var thrSig = (rec.powered ? 1 : 0) + '|' + (rec.online ? 1 : 0) + '|' + (rec.tmask || 0) + '|' + (rec.thr || 0) + '|' + tb + '|' + rec.role_id;
			if (thrSig !== st.lastThrSig) {
				st.lastThrSig = thrSig;
				var chipNodes = [];
				if (!rec.powered) {
					chipNodes.push(E('span', { 'class': 'rnr-thr-rest' }, [_('16 HW Threads Gated')]));
					st.thrMeta.textContent = '0 / 16T';
					st.thrBarFill.style.transform = 'scaleX(0)';
				} else {
					for (var t = 0; t < 16; t++) {
						if ((rec.tmask || 0) & (1 << t)) {
							var isRun = rec.online && (t === (rec.thr || 0) || (rec.id === 0 && t === 0));
							chipNodes.push(E('span', {
								'class': 'rnr-thr-tag ' + (isRun ? 'is-run' : 'is-bound'),
								title: threadTaskDesc(rec, t)
							}, ['T' + t]));
						}
					}
					var freeCnt = Math.max(0, 16 - tb);
					chipNodes.push(E('span', {
						'class': 'rnr-thr-rest',
						title: _('%d standby 96B CNTXT hardware slots ready for zero-cycle switch').format(freeCnt)
					}, [_('+%d standby').format(freeCnt)]));
					st.thrMeta.textContent = tb + ' / 16T';
					var frac = Math.max(tb > 0 ? 0.08 : 0, tb / 16);
					st.thrBarFill.style.transform = 'scaleX(' + frac.toFixed(4) + ')';
				}
				dom.content(st.thrChips, chipNodes);
			}

			var utilPct = meta ? meta.utilPct : rec.util_pct;
			var wdogState = meta ? meta.wdogState : 'off';
			var pps = meta ? (meta.pps || 0) : 0;

			if (!rec.online || !rec.clock_on || utilPct == null) {
				st.utilVal.textContent = '—';
				st.utilVal.style.color = 'var(--rnr-text-3)';
			} else {
				st.utilVal.textContent = utilPct.toFixed(1) + '%';
				st.utilVal.style.color = 'var(--rnr-text)';
			}

			st.wdogStatus.setAttribute('title', _('Packets handled: %s').format(rec.pkts != null ? rui.fmtNum(rec.pkts) : '—'));
			if (wdogState === 'active') {
				st.wdogStatus.style.color = 'var(--rnr-ok)';
				st.wdogDot.className = 'rnr-dot rnr-dot-ok';
				st.wdogTxt.textContent = pps > 0 ? _('Processing · +%s/s').format(rui.fmtNum(pps)) : _('Processing');
			} else if (wdogState === 'ready') {
				st.wdogStatus.style.color = 'var(--rnr-ok)';
				st.wdogDot.className = 'rnr-dot rnr-dot-ok';
				st.wdogTxt.textContent = _('Packet-Driven Ready');
			} else if (wdogState === 'fault') {
				st.wdogStatus.style.color = 'var(--rnr-err)';
				st.wdogDot.className = 'rnr-dot rnr-dot-err';
				st.wdogTxt.textContent = _('Engine Fault');
			} else {
				st.wdogStatus.style.color = 'var(--rnr-text-3)';
				st.wdogDot.className = 'rnr-dot';
				st.wdogTxt.textContent = _('Stopped');
			}

			var hist = coreUtilHistory[rec.id];
			if (!Array.isArray(hist)) { hist = []; coreUtilHistory[rec.id] = hist; }
			hist.push(utilPct != null ? utilPct : 0);
			if (hist.length > 18) hist.shift();
			var strokeColor = wdogState === 'fault'
				? 'var(--rnr-err)'
				: (isActiveRole ? 'var(--rnr-accent)' : 'var(--rnr-text-3)');
			st.spark.update(hist, strokeColor);

			var faultLabel = rec.id === 0 ? _('Stalls / Tail-Drops')
				: (rec.role_id === 'tx_qos_engine' ? _('Stalls / Red-Drops')
				: (rec.role_id === 'hash_l2_fdb' ? _('Stalls / Spoof Alerts')
				: (rec.role_id === 'dos_shield' ? _('Stalls / Mitigations')
				: (rec.role_id === 'qm_aqm_shaper' ? _('Stalls / AQM Drops')
				: (rec.role_id === 'hw_netflow_filter' ? _('Stalls / Blocked')
				: (rec.role_id === 'hw_tap_burst' ? _('Stalls / Ring Drops')
				: ((rec.role_id === 'wfo_5g_engine' || rec.role_id === 'wfo_2g_engine') ? _('Stalls / WFO Faults')
				: _('Stalls / Faults'))))))));
			var stallTip = _('Pipeline Stalls (RNR_STALL_CNT1/2) · LD %s · ACC %s · IO %s · ST %s · JMP Miss %s').format(
				rui.fmtNum(rec.ld_stall || 0), rui.fmtNum(rec.acc_stall || 0),
				rui.fmtNum(rec.ldio_stall || 0), rui.fmtNum(rec.st_stall || 0),
				rui.fmtNum(rec.jmp_miss || 0));

			st.kvPkts.textContent = rui.fmtNum(rec.pkts);
			st.kvFaultKey.textContent = faultLabel;
			st.kvFaultVal.textContent = rui.fmtNum(rec.stalls) + ' / ' + rui.fmtNum(rec.faults);
			st.kvFaultVal.setAttribute('title', stallTip);
			st.kvAppVal.textContent = String(rec.app || '—');

			if (!st.selectDirty && rec.role_id)
				st.select.value = rec.role_id;

			var isCore0 = rec.id === 0;
			st.resetBtn.disabled = st.busy || isCore0;
			st.testBtn.disabled = st.busy || isCore0;
			st.powerBtn.disabled = st.busy || isCore0;
			st.powerBtnTxt.textContent = isCore0 ? _('Protected') : (rec.online ? _('Sleep') : _('Power On'));
			st.powerBtn.setAttribute('title', isCore0
				? _('Core 0 NATC fastpath cannot be halted')
				: (rec.online ? _('Halt worker core') : _('Start worker core')));
		}

		function ensureCards(cores, coreMeta, cluster) {
			var qList = (cluster && Array.isArray(cluster.quads) && cluster.quads.length) ? cluster.quads : [
				{ id: 0, base: '0x82d08400', cores_online: 0, threads_bound: 0 },
				{ id: 1, base: '0x82d09400', cores_online: 0, threads_bound: 0 }
			];
			var key = cores.map(function (c) { return String(c.id); }).join(',') + '|' + qList.length;
			if (key !== lastKey) {
				lastKey = key;
				cards = {};
				quadBoxes = {};
				var boxNodes = qList.map(function (q) {
					var qb = buildQuadSection(q);
					quadBoxes[q.id] = qb;
					var qCores = cores.slice(q.id * 4, q.id * 4 + 4);
					dom.content(qb.grid, qCores.map(buildCoreCard));
					return qb.box;
				});
				dom.content(quadsSlot, boxNodes);
			}
			cores.forEach(function (c) {
				if (cards[c.id]) updateCoreCard(cards[c.id], c, coreMeta[c.id]);
			});
			qList.forEach(function (q) {
				var qb = quadBoxes[q.id];
				if (!qb) return;
				rui.updatePill(qb.pillOn, _('Online %d / 4').format(q.cores_online || 0), (q.cores_online || 0) > 0 ? 'ok' : '');
				rui.updatePill(qb.pillThr, _('Bound %d / 64T').format(q.threads_bound || 0), 'accent');
			});
		}

		/* =====================================================================
		 * 4B. BCM68580-Only Panels (STRICTLY HIDDEN on 8-core BCM68560_B1):
		 *   - Dual-Band BCM43684 WFO (Cores 8/9)
		 *   - 4-Quad Symmetric RX DMA (CPU 0..3) & Core 10 Dual-10G Fastpath
		 *   - Quad 3 Specialist Engines (Core 12 QM AQM, Core 13 NetFlow/TCAM,
		 *     Core 14 HW Tap .pcap & 1ms Microburst)
		 * ===================================================================== */
		var canWrite = (typeof L !== 'undefined' && L.hasViewPermission) ? L.hasViewPermission() : true;
		var wfoBusy = false;
		var aqmBusy = false;
		var nfBusy = false;
		var tapBusy = false;
		var pcapBusy = false;

		function fmtRateKbps(kbps) {
			var n = rui.toNum(kbps) || 0;
			if (n >= 1000000) return (n / 1000000).toFixed(2) + ' Gbps';
			if (n >= 1000) return (n / 1000).toFixed(2) + ' Mbps';
			return rui.fmtNum(n) + ' kbps';
		}

		/* --- Panel A: Dual-Band BCM43684 WFO --- */
		var wfoStatePill = rui.pill(_('WFO Standby'), '');
		var wfoCtlCpuPill = rui.pill(_('D2H Ctl on CPU'), 'ok');
		var wfoFpmPill = rui.pill(_('FPM Pool Standby'), '', { dot: false });
		var wfoMasterSw = rui.toggleSwitch(false, function (nextOn) {
			if (wfoBusy || !canWrite) return;
			wfoBusy = true;
			sync6858Controls();
			showGlobalMsg(nextOn ? _('Enabling Dual-Band BCM43684 WFO offload…') : _('Disabling Dual-Band BCM43684 WFO offload…'), '');
			rui.callSafe(function () { return rui.callWfoCtrl(nextOn ? 'enable' : 'disable', -1); }).then(function (r) {
				wfoBusy = false;
				if (r && r.ok)
					showGlobalMsg(nextOn ? _('BCM43684 WFO offload enabled') : _('BCM43684 WFO offload disabled'), 'ok');
				else
					showGlobalMsg((r && (r.error || r.__rpcError)) || _('WFO control command failed'), 'err');
				refresh();
			});
		}, { disabled: true, label: _('Enable WFO') });

		var wfoPcieBtn = rui.button(_('PCIe UBUS4 Test'), {
			small: true, icon: 'activity', disabled: true,
			onClick: function () {
				if (wfoBusy || !canWrite) return;
				wfoBusy = true;
				sync6858Controls();
				showGlobalMsg(_('Running Quad 2 PCIe UBUS4 outbound/inbound BAR1/DDR verification…'), '');
				rui.callSafe(function () { return rui.callWfoCtrl('pcie_test', -1); }).then(function (r) {
					wfoBusy = false;
					if (r && r.ok)
						showGlobalMsg(_('PCIe UBUS4 Runner verification passed'), 'ok');
					else
						showGlobalMsg((r && (r.error || r.__rpcError)) || _('PCIe UBUS4 test failed'), 'err');
					refresh();
				});
			}
		});

		var wfoDbBtn = rui.button(_('Soft-Doorbell Test'), {
			small: true, icon: 'zap', disabled: true,
			onClick: function () {
				if (wfoBusy || !canWrite) return;
				wfoBusy = true;
				sync6858Controls();
				showGlobalMsg(_('Running BCM43684 H2D/D2H soft-doorbell verification on Cores 8 & 9…'), '');
				rui.callSafe(function () { return rui.callWfoCtrl('db_test', -1); }).then(function (r) {
					wfoBusy = false;
					if (r && r.ok)
						showGlobalMsg(_('WFO soft-doorbell verification passed'), 'ok');
					else
						showGlobalMsg((r && (r.error || r.__rpcError)) || _('WFO soft-doorbell test failed'), 'err');
					refresh();
				});
			}
		});

		var wfoKpiSlot = E('div', {});
		var wfoRadioSlots = [0, 1].map(function (rid) {
			var regPill = rui.pill(_('Not Registered'), '');
			var actPill = rui.pill(_('Standby'), '');
			var ctlPill = rui.pill(_('D2H Ctl on CPU'), 'ok', { dot: false });
			var sw = rui.toggleSwitch(false, function (nextOn) {
				if (wfoBusy || !canWrite) return;
				wfoBusy = true;
				sync6858Controls();
				showGlobalMsg(nextOn
					? _('Enabling WFO offload on Radio %d…').format(rid)
					: _('Disabling WFO offload on Radio %d…').format(rid), '');
				rui.callSafe(function () { return rui.callWfoCtrl(nextOn ? 'enable' : 'disable', rid); }).then(function (r) {
					wfoBusy = false;
					if (r && r.ok)
						showGlobalMsg(_('Radio %d WFO state updated').format(rid), 'ok');
					else
						showGlobalMsg((r && (r.error || r.__rpcError)) || _('Radio WFO toggle failed'), 'err');
					refresh();
				});
			}, { disabled: true, label: rid === 0 ? _('5GHz WFO') : _('2.4GHz WFO') });
			var bodySlot = E('div', {});
			var titleTxt = rid === 0
				? _('5 GHz Radio (wl0 · Core 8 · pcie0)')
				: _('2.4 GHz Radio (wl1 · Core 9 · pcie2)');
			var box = E('div', { 'class': 'rnr-feat-card' }, [
				E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:6px' }, [
					E('span', { style: 'font-size:13px;font-weight:600;color:var(--rnr-text)' }, [titleTxt]),
					E('div', { 'class': 'rnr-row', style: 'gap:6px' }, [regPill, actPill, sw])
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:6px' }, [ctlPill]),
				bodySlot
			]);
			return { id: rid, box: box, regPill: regPill, actPill: actPill, ctlPill: ctlPill, sw: sw, bodySlot: bodySlot, registered: false };
		});
		var wfoFrSlot = E('div', {});
		var wfoTestSlot = E('div', {});

		var wfoPanel = E('div', { style: 'display:none' }, [
			rui.card(_('Dual-Band BCM43684 Wi-Fi Flow Offload (WFO)'), [
				wfoKpiSlot,
				E('div', { 'class': 'rnr-grid rnr-grid-2' }, [wfoRadioSlots[0].box, wfoRadioSlots[1].box]),
				wfoFrSlot,
				wfoTestSlot
			], {
				compact: true,
				icon: 'wifi',
				subtitle: _('Runner Quad 2 Cores 8 (5GHz wl0) & 9 (2.4GHz wl1) PCIe HWA/iDMA flowring offload with D2H control path pinned to CPU'),
				actions: [
					wfoStatePill,
					wfoCtlCpuPill,
					wfoFpmPill,
					E('div', { 'class': 'rnr-row', style: 'gap:6px;padding:0 4px' }, [
						E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [_('WFO')]),
						wfoMasterSw
					]),
					wfoPcieBtn,
					wfoDbBtn
				]
			})
		]);

		/* --- Panel B: 4-Quad Symmetric RX DMA & Core 10 Dual-10G --- */
		var rxQuadSlot = E('div', {});
		var fp10gSlot = E('div', {});
		var rx10gPanel = E('div', { 'class': 'rnr-grid rnr-grid-2', style: 'display:none' }, [
			rxQuadSlot,
			fp10gSlot
		]);

		/* --- Panel C: Quad 3 Specialist Engines --- */
		/* C1: Core 12 QM 288-Queue AQM / WRED */
		var aqmStatePill = rui.pill(_('Standby'), '');
		var aqmModeSel = E('select', { style: 'width:130px' }, [
			E('option', { value: 'codel' }, ['CoDel']),
			E('option', { value: 'pie' }, ['PIE']),
			E('option', { value: 'wred' }, ['WRED'])
		]);
		var aqmModeBtn = rui.button(_('Apply Mode'), {
			small: true, disabled: true,
			onClick: function () {
				if (aqmBusy || !canWrite) return;
				var m = aqmModeSel.value;
				aqmBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callQmAqmCtrl('mode ' + m); }).then(function (r) {
					aqmBusy = false;
					showGlobalMsg((r && r.ok) ? _('QM AQM mode set to %s').format(m.toUpperCase()) : ((r && (r.error || r.__rpcError)) || _('QM AQM update failed')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});
		var aqmTargetIn = E('input', { type: 'number', min: '100', max: '1000000', placeholder: '5000', style: 'width:110px' });
		var aqmTargetBtn = rui.button(_('Set Target'), {
			small: true, disabled: true,
			onClick: function () {
				if (aqmBusy || !canWrite) return;
				var us = parseInt(aqmTargetIn.value, 10);
				if (isNaN(us) || us < 100 || us > 1000000) {
					showGlobalMsg(_('Target latency must be 100–1000000 µs'), 'warn');
					return;
				}
				aqmBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callQmAqmCtrl('target ' + us); }).then(function (r) {
					aqmBusy = false;
					showGlobalMsg((r && r.ok) ? _('QM AQM target latency set to %d µs').format(us) : ((r && (r.error || r.__rpcError)) || _('QM AQM update failed')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});
		var aqmEcnSw = rui.toggleSwitch(false, function (nextOn) {
			if (aqmBusy || !canWrite) return;
			aqmBusy = true;
			sync6858Controls();
			rui.callSafe(function () { return rui.callQmAqmCtrl('ecn ' + (nextOn ? '1' : '0')); }).then(function (r) {
				aqmBusy = false;
				showGlobalMsg((r && r.ok) ? (nextOn ? _('QM AQM ECN marking enabled') : _('QM AQM ECN marking disabled')) : ((r && (r.error || r.__rpcError)) || _('QM AQM update failed')), (r && r.ok) ? 'ok' : 'err');
				refresh();
			});
		}, { disabled: true, label: _('ECN Marking') });
		var aqmResetBtn = rui.button(_('Reset'), {
			small: true, icon: 'refresh', disabled: true,
			onClick: function () {
				if (aqmBusy || !canWrite) return;
				aqmBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callQmAqmCtrl('reset'); }).then(function (r) {
					aqmBusy = false;
					showGlobalMsg((r && r.ok) ? _('QM AQM counters reset') : ((r && (r.error || r.__rpcError)) || _('QM AQM reset failed')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});
		var aqmKpiSlot = E('div', {});
		var aqmTableSlot = E('div', {});

		var aqmCard = rui.card(_('Core 12 · QM 288-Queue AQM / WRED Shaper'), [
			E('div', { 'class': 'rnr-row', style: 'gap:10px;flex-wrap:wrap;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)' }, [
				E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2);white-space:nowrap' }, [_('Algorithm')]),
					aqmModeSel, aqmModeBtn
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2);white-space:nowrap' }, [_('Target (µs)')]),
					aqmTargetIn, aqmTargetBtn
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2);white-space:nowrap' }, [_('ECN Marking')]),
					aqmEcnSw
				])
			]),
			aqmKpiSlot,
			aqmTableSlot
		], {
			compact: true,
			icon: 'sliders',
			badge: aqmStatePill,
			actions: [aqmResetBtn],
			subtitle: _('Hardware Active Queue Management across 288 XRDP Queue Manager queues (CoDel / PIE / WRED + ECN)')
		});

		/* C2: Core 13 NetFlow + 1024-TCAM DNS/SNI Filter */
		var nfStatePill = rui.pill(_('Standby'), '');
		var nfActSel = E('select', { style: 'width:110px' }, [
			E('option', { value: 'drop' }, [_('Drop')]),
			E('option', { value: 'mark' }, [_('Mark')]),
			E('option', { value: 'audit' }, [_('Audit')])
		]);
		var nfDomIn = E('input', { type: 'text', maxlength: '55', placeholder: _('Domain pattern (e.g. ads.example.com)'), style: 'flex:1 1 200px;min-width:160px' });
		var nfAddBtn = rui.button(_('Add Domain Rule'), {
			small: true, kind: 'primary', icon: 'check', disabled: true,
			onClick: function () {
				if (nfBusy || !canWrite) return;
				var domVal = String(nfDomIn.value || '').trim();
				if (!domVal || !/^[A-Za-z0-9._*-]{1,55}$/.test(domVal)) {
					showGlobalMsg(_('Enter a valid domain pattern (1–55 chars, letters/digits/._*-)'), 'warn');
					return;
				}
				var act = nfActSel.value;
				nfBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callNetflowCtrl('add ' + act + ' ' + domVal); }).then(function (r) {
					nfBusy = false;
					if (r && r.ok) {
						nfDomIn.value = '';
						showGlobalMsg(_('Added DNS/SNI rule: %s %s').format(act, domVal), 'ok');
					} else {
						showGlobalMsg((r && (r.error || r.__rpcError)) || _('Failed to add DNS/SNI rule'), 'err');
					}
					refresh();
				});
			}
		});
		var nfClearBtn = rui.button(_('Clear Rules'), {
			small: true, kind: 'danger', icon: 'trash', disabled: true,
			onClick: function () {
				if (nfBusy || !canWrite) return;
				rui.confirmModal(_('Clear DNS/SNI Filter Rules'),
					_('Remove all Core 13 hardware DNS/SNI domain rules?'),
					{ confirmLabel: _('Clear Rules'), danger: true }
				).then(function (ok) {
					if (!ok || nfBusy) return;
					nfBusy = true;
					sync6858Controls();
					rui.callSafe(function () { return rui.callNetflowCtrl('clear'); }).then(function (r) {
						nfBusy = false;
						showGlobalMsg((r && r.ok) ? _('Cleared all Core 13 DNS/SNI rules') : ((r && (r.error || r.__rpcError)) || _('Clear failed')), (r && r.ok) ? 'ok' : 'err');
						refresh();
					});
				});
			}
		});
		var nfKpiSlot = E('div', {});
		var nfRulesSlot = E('div', {});
		var nfFlowsSlot = E('div', {});

		var nfCard = rui.card(_('Core 13 · HW NetFlow & 1024-TCAM DNS/SNI Filter'), [
			E('div', { 'class': 'rnr-row', style: 'gap:8px;flex-wrap:wrap;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)' }, [
				nfActSel, nfDomIn, nfAddBtn
			]),
			nfKpiSlot,
			E('div', { 'class': 'rnr-grid rnr-grid-2' }, [nfRulesSlot, nfFlowsSlot])
		], {
			compact: true,
			icon: 'shield',
			badge: nfStatePill,
			actions: [nfClearBtn],
			subtitle: _('Line-rate NetFlow accounting paired with 1024-entry TCAM DNS/TLS-SNI domain filtering')
		});

		/* C3: Core 14 Line-Rate HW Tap (.pcap) & 1ms Microburst Monitor */
		var tapStatePill = rui.pill(_('Tap OFF'), '');
		var tapRingPill = rui.pill(_('256×240B Ring'), '', { dot: false });
		var tapEnSw = rui.toggleSwitch(false, function (nextOn) {
			if (tapBusy || !canWrite) return;
			tapBusy = true;
			sync6858Controls();
			rui.callSafe(function () { return rui.callHwTapCtrl('enable ' + (nextOn ? '1' : '0')); }).then(function (r) {
				tapBusy = false;
				showGlobalMsg((r && r.ok) ? (nextOn ? _('Core 14 HW Tap capture enabled') : _('Core 14 HW Tap capture paused')) : ((r && (r.error || r.__rpcError)) || _('HW Tap toggle failed')), (r && r.ok) ? 'ok' : 'err');
				refresh();
			});
		}, { disabled: true, label: _('Enable HW Tap') });

		var tapPresetSel = E('select', { style: 'width:155px' }, [
			E('option', { value: '' }, [_('Port Mask Presets…')]),
			E('option', { value: '0x57' }, ['0x57 · ' + _('All Ports')]),
			E('option', { value: '0x50' }, ['0x50 · ' + _('10G eth3 + pon0')]),
			E('option', { value: '0x10' }, ['0x10 · eth3 (10G)']),
			E('option', { value: '0x40' }, ['0x40 · pon0 (XGS-PON)']),
			E('option', { value: '0x07' }, ['0x07 · eth0–eth2 (1G)'])
		]);
		var tapMaskIn = E('input', { type: 'text', maxlength: '8', placeholder: '0x57', style: 'width:90px' });
		tapPresetSel.addEventListener('change', function () {
			if (tapPresetSel.value) tapMaskIn.value = tapPresetSel.value;
		});
		var tapMaskBtn = rui.button(_('Apply Mask'), {
			small: true, disabled: true,
			onClick: function () {
				if (tapBusy || !canWrite) return;
				var mv = String(tapMaskIn.value || '').trim();
				if (!/^(?:0[xX])?[0-9a-fA-F]{1,4}$/.test(mv)) {
					showGlobalMsg(_('Port mask must be a valid hex value (e.g. 0x57)'), 'warn');
					return;
				}
				tapBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callHwTapCtrl('mask ' + mv); }).then(function (r) {
					tapBusy = false;
					showGlobalMsg((r && r.ok) ? _('HW Tap port mask set to %s').format(mv) : ((r && (r.error || r.__rpcError)) || _('Failed to set port mask')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});

		var tapThreshIn = E('input', { type: 'number', min: '1', max: '20000', placeholder: '1000', style: 'width:100px' });
		var tapThreshBtn = rui.button(_('Set Threshold'), {
			small: true, disabled: true,
			onClick: function () {
				if (tapBusy || !canWrite) return;
				var mbps = parseInt(tapThreshIn.value, 10);
				if (isNaN(mbps) || mbps < 1 || mbps > 20000) {
					showGlobalMsg(_('Microburst threshold must be 1–20000 Mbps'), 'warn');
					return;
				}
				tapBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callHwTapCtrl('thresh ' + mbps); }).then(function (r) {
					tapBusy = false;
					showGlobalMsg((r && r.ok) ? _('Microburst threshold set to %d Mbps').format(mbps) : ((r && (r.error || r.__rpcError)) || _('Failed to set threshold')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});

		var tapClearBtn = rui.button(_('Clear Ring'), {
			small: true, kind: 'danger', icon: 'trash', disabled: true,
			onClick: function () {
				if (tapBusy || !canWrite) return;
				tapBusy = true;
				sync6858Controls();
				rui.callSafe(function () { return rui.callHwTapCtrl('clear'); }).then(function (r) {
					tapBusy = false;
					showGlobalMsg((r && r.ok) ? _('HW Tap capture ring & burst history cleared') : ((r && (r.error || r.__rpcError)) || _('Clear failed')), (r && r.ok) ? 'ok' : 'err');
					refresh();
				});
			}
		});

		var tapPcapBtn = rui.button(_('Download .pcap'), {
			small: true, kind: 'primary', icon: 'download', disabled: true,
			onClick: function () {
				if (pcapBusy || !canWrite) return;
				pcapBusy = true;
				sync6858Controls();
				showGlobalMsg(_('Exporting hardware capture buffer (/sys/kernel/debug/bcm6856_rnr/hw_tap.pcap)…'), '');
				rui.callSafe(function () { return rui.callHwTapCtrl('pcap_b64'); }).then(function (r) {
					pcapBusy = false;
					sync6858Controls();
					if (r && r.ok && r.b64) {
						var ts = new Date().toISOString().replace(/[:.]/g, '-');
						rui.downloadBase64(r.b64, 'bcm68580-hw-tap-' + ts + '.pcap', 'application/vnd.tcpdump.pcap');
						showGlobalMsg(_('Downloaded hw_tap.pcap (%s)').format(rui.fmtBytes(r.bytes || 0)), 'ok');
					} else {
						showGlobalMsg((r && (r.error || r.__rpcError)) || _('Failed to export hw_tap.pcap'), 'err');
					}
				});
			}
		});

		var tapKpiSlot = E('div', {});
		var tapTableSlot = E('div', {});

		var tapCard = rui.card(_('Core 14 · Line-Rate HW Tap (.pcap) & 1ms Microburst Monitor'), [
			E('div', { 'class': 'rnr-row', style: 'gap:10px;flex-wrap:wrap;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)' }, [
				E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2);white-space:nowrap' }, [_('Port Mask')]),
					tapPresetSel, tapMaskIn, tapMaskBtn
				]),
				E('div', { 'class': 'rnr-row', style: 'gap:6px;flex-wrap:nowrap' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2);white-space:nowrap' }, [_('Burst Threshold (Mbps)')]),
					tapThreshIn, tapThreshBtn
				])
			]),
			tapKpiSlot,
			tapTableSlot
		], {
			compact: true,
			icon: 'activity',
			badge: tapStatePill,
			actions: [
				tapRingPill,
				E('div', { 'class': 'rnr-row', style: 'gap:6px;padding:0 4px' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-2)' }, [_('Capture')]),
					tapEnSw
				]),
				tapClearBtn,
				tapPcapBtn
			],
			subtitle: _('Zero-CPU 256-slot × 240B hardware packet tap with 1ms microburst peak detector and one-click .pcap export')
		});

		var quad3Panel = E('div', { 'class': 'rnr-stack', style: 'gap:16px;display:none' }, [
			aqmCard, nfCard, tapCard
		]);

		function sync6858Controls() {
			var drv = !!(lastRes && lastRes.driver_loaded);
			var wfoAvail = drv && !!(lastRes && lastRes.wfo && lastRes.wfo.available);
			var aqmAvail = drv && !!(lastRes && lastRes.qm_aqm && lastRes.qm_aqm.available);
			var nfAvail = drv && !!(lastRes && lastRes.netflow && lastRes.netflow.available);
			var tapAvail = drv && !!(lastRes && lastRes.hw_tap && lastRes.hw_tap.available);
			var pcapAvail = drv && !!(lastRes && lastRes.hw_tap && lastRes.hw_tap.pcap_available);

			rui.updateToggleSwitch(wfoMasterSw, wfoMasterSw._checked, !canWrite || !wfoAvail || wfoBusy);
			wfoPcieBtn.disabled = !canWrite || !drv || wfoBusy;
			wfoDbBtn.disabled = !canWrite || !wfoAvail || wfoBusy;
			wfoRadioSlots.forEach(function (rs) {
				rui.updateToggleSwitch(rs.sw, rs.sw._checked, !canWrite || !wfoAvail || !rs.registered || wfoBusy);
			});

			aqmModeSel.disabled = !canWrite || !aqmAvail || aqmBusy;
			aqmModeBtn.disabled = !canWrite || !aqmAvail || aqmBusy;
			aqmTargetIn.disabled = !canWrite || !aqmAvail || aqmBusy;
			aqmTargetBtn.disabled = !canWrite || !aqmAvail || aqmBusy;
			rui.updateToggleSwitch(aqmEcnSw, aqmEcnSw._checked, !canWrite || !aqmAvail || aqmBusy);
			aqmResetBtn.disabled = !canWrite || !aqmAvail || aqmBusy;

			nfActSel.disabled = !canWrite || !nfAvail || nfBusy;
			nfDomIn.disabled = !canWrite || !nfAvail || nfBusy;
			nfAddBtn.disabled = !canWrite || !nfAvail || nfBusy;
			nfClearBtn.disabled = !canWrite || !nfAvail || nfBusy;

			rui.updateToggleSwitch(tapEnSw, tapEnSw._checked, !canWrite || !tapAvail || tapBusy);
			tapPresetSel.disabled = !canWrite || !tapAvail || tapBusy;
			tapMaskIn.disabled = !canWrite || !tapAvail || tapBusy;
			tapMaskBtn.disabled = !canWrite || !tapAvail || tapBusy;
			tapThreshIn.disabled = !canWrite || !tapAvail || tapBusy;
			tapThreshBtn.disabled = !canWrite || !tapAvail || tapBusy;
			tapClearBtn.disabled = !canWrite || !tapAvail || tapBusy;
			tapPcapBtn.disabled = !canWrite || !pcapAvail || pcapBusy;
		}

		function renderWfoPanel(res) {
			var wfo = (res && res.wfo) || {};
			var eng = wfo.engine || {};
			var radios = Array.isArray(wfo.radios) ? wfo.radios : [];
			var flowrings = Array.isArray(wfo.flowrings) ? wfo.flowrings : [];
			var pt = wfo.pcie_test || {};
			var dt = wfo.db_test || {};
			var activeRadios = eng.radios_active || 0;

			rui.updatePill(wfoStatePill, eng.enabled ? _('WFO Enabled (%d/2)').format(activeRadios) : _('WFO Standby'), eng.enabled ? 'ok' : '');
			rui.updatePill(wfoFpmPill, eng.fpm_pool_ok ? _('FPM Pool OK') : _('FPM Pool Standby'), eng.fpm_pool_ok ? 'accent' : '');
			rui.updateToggleSwitch(wfoMasterSw, !!eng.enabled, !canWrite || !wfo.available || wfoBusy);

			dom.content(wfoKpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('Active WFO Radios'),
					value: String(activeRadios),
					unit: '/ 2',
					sub: _('Registered: %d / 2 BCM43684').format(radios.filter(function (r) { return r && r.registered; }).length)
				}),
				rui.kpiCard({
					label: _('Active Flowrings'),
					value: rui.fmtNum(eng.flowrings_total != null ? eng.flowrings_total : flowrings.length),
					sub: _('Offloaded: %s').format(rui.fmtNum(flowrings.filter(function (f) { return f && f.off; }).length))
				}),
				rui.kpiCard({
					label: _('WFO TX Offload'),
					value: rui.fmtNum(eng.tx_offload_pkts || 0),
					unit: _('pkts'),
					sub: _('FPM TX Freed %s').format(rui.fmtNum(eng.fpm_tx_freed || 0))
				}),
				rui.kpiCard({
					label: _('WFO RX Offload'),
					value: rui.fmtNum(eng.rx_offload_pkts || 0),
					unit: _('pkts'),
					sub: _('FPM RX Refill %s').format(rui.fmtNum(eng.fpm_rx_refill || 0))
				})
			], 4));

			var rMap = {};
			radios.forEach(function (r) { if (r && r.id != null) rMap[r.id] = r; });

			wfoRadioSlots.forEach(function (rs) {
				var r = rMap[rs.id] || { id: rs.id, registered: false, core: 8 + rs.id };
				var re = r.engine || {};
				rs.registered = !!r.registered;
				rui.updatePill(rs.regPill, r.registered ? _('Registered') : _('Not Registered'), r.registered ? 'ok' : '');
				rui.updatePill(rs.actPill, re.active ? _('Offload Active') : _('Standby'), re.active ? 'accent' : '');
				rui.updateToggleSwitch(rs.sw, !!re.active, !canWrite || !wfo.available || !r.registered || wfoBusy);

				if (!r.registered) {
					dom.content(rs.bodySlot, rui.kvList([
						[_('PCIe Device'), _('Not bound (load brcmfmac / enable radio)')],
						[_('Runner Core'), _('Core %d · Ready').format(r.core || (8 + rs.id))]
					]));
					return;
				}
				var capPills = E('div', { 'class': 'rnr-row', style: 'gap:4px;justify-content:flex-end' }, [
					rui.pill(r.hwa ? 'HWA RX' : 'No HWA', r.hwa ? 'ok' : '', { dot: false }),
					rui.pill(r.idma ? 'iDMA' : 'No iDMA', r.idma ? 'accent' : '', { dot: false }),
					rui.pill(r.bca_msi ? 'BCA MSI' : 'Std MSI', r.bca_msi ? 'ok' : '', { dot: false }),
					re.d2h_redir ? rui.pill(_('D2H Redir'), 'accent', { dot: false }) : ''
				]);
				dom.content(rs.bodySlot, rui.kvList([
					[_('PCIe Device / ID'), (r.dev || '—') + ' · ' + (r.pci_id || '—'), 'rnr-mono'],
					[_('BAR0 / BAR2'), (r.bar0 || '—') + ' · ' + (r.bar2 || '—'), 'rnr-mono'],
					[_('HW Features'), capPills],
					[_('TX / RX Offload'), _('%s TX (%s drop) · %s RX (%s slow)').format(
						rui.fmtNum(re.tx_pkts || 0), rui.fmtNum(re.tx_drops || 0),
						rui.fmtNum(re.rx_pkts || 0), rui.fmtNum(re.rx_slow || 0))],
					[_('TXCpl / RXCpl / Refill'), '%s / %s / %s'.format(
						rui.fmtNum(re.txcpl || 0), rui.fmtNum(re.rxcpl || 0), rui.fmtNum(re.rx_refill || 0))],
					[_('Runner Ops / Faults'), '%s / %s · %d %s'.format(
						rui.fmtNum(re.rnr_ops || 0), rui.fmtNum(re.rnr_faults || 0),
						re.flowrings || 0, _('flowrings'))]
				]));
			});

			var frRows = flowrings.map(function (f) {
				return [
					f.radio === 0 ? 'wl0 (5G)' : 'wl1 (2.4G)',
					'#' + String(f.id),
					String(f.ring),
					String(f.if_idx),
					String(f.prio),
					f.uc ? _('Unicast') : _('Multicast'),
					rui.pill(f.off ? _('HW Offload') : _('CPU Path'), f.off ? 'ok' : '', { dot: false }),
					E('span', { 'class': 'rnr-mono' }, [f.da || '—']),
					rui.fmtNum(f.tx || 0)
				];
			});
			dom.content(wfoFrSlot, rui.table([
				{ label: _('Radio'), mono: true },
				{ label: _('FlowID'), mono: true },
				{ label: _('Ring'), numeric: true },
				{ label: _('IF'), numeric: true },
				{ label: _('Prio'), numeric: true },
				{ label: _('Type') },
				{ label: _('Path') },
				{ label: _('Dest MAC'), mono: true },
				{ label: _('TX Packets'), numeric: true }
			], frRows, { emptyText: _('No active Wi-Fi flowrings reported. Flowrings appear automatically once Wi-Fi stations transmit.') }));

			var testBoxes = [];
			if (pt.valid) {
				var ptRows = (pt.radios || []).map(function (pr) {
					return [
						pr.pcie + ' (C' + pr.core + ')',
						pr.dev + ' (' + pr.id + ')',
						rui.pill(pr.pass ? _('PASS') : _('FAIL'), pr.pass ? 'ok' : 'err'),
						'out=' + (pr.out_ok ? '1' : '0') + ' bar1=' + (pr.bar1_ok ? '1' : '0') + ' ddr=' + (pr.ddr_ok ? '1' : '0'),
						'cpu=' + pr.cpu_id + ' rnr=' + pr.rnr_id,
						rui.fmtNum(pr.us || 0) + ' µs'
					];
				});
				testBoxes.push(E('div', { 'class': 'rnr-stack', style: 'gap:6px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)' }, [
					E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:6px' }, [
						E('span', { style: 'font-size:12px;font-weight:600' }, [_('PCIe UBUS4 Hardware Verification Result')]),
						rui.pill(pt.pass ? _('PASS') : _('FAIL'), pt.pass ? 'ok' : 'err')
					]),
					rui.table([
						{ label: _('Port / Core'), mono: true },
						{ label: _('Device'), mono: true },
						{ label: _('Result') },
						{ label: _('Checks'), mono: true },
						{ label: _('ChipID Readback'), mono: true },
						{ label: _('Elapsed'), numeric: true }
					], ptRows)
				]));
			}
			if (dt.valid) {
				var dtRows = (dt.radios || []).map(function (dr) {
					return [
						'radio' + dr.radio + ' (C' + dr.core + ')',
						rui.pill(dr.pass ? _('PASS') : _('FAIL'), dr.pass ? 'ok' : 'err'),
						'ctl=' + (dr.ctl_ok ? '1' : '0') + ' wake=' + (dr.wake_ok ? '1' : '0') + ' rst=' + (dr.restore_ok ? '1' : '0'),
						dr.ops || '—',
						(dr.magic || '—') + ' · ver ' + (dr.ver || '—'),
						rui.fmtNum(dr.us || 0) + ' µs'
					];
				});
				testBoxes.push(E('div', { 'class': 'rnr-stack', style: 'gap:6px;padding:10px 12px;border-radius:10px;background:var(--rnr-elevated)' }, [
					E('div', { 'class': 'rnr-between', style: 'flex-wrap:wrap;gap:6px' }, [
						E('span', { style: 'font-size:12px;font-weight:600' }, [_('WFO Soft-Doorbell Verification Result')]),
						rui.pill(dt.pass ? _('PASS') : _('FAIL'), dt.pass ? 'ok' : 'err')
					]),
					rui.table([
						{ label: _('Radio / Core'), mono: true },
						{ label: _('Result') },
						{ label: _('Checks'), mono: true },
						{ label: _('Ops Delta'), mono: true },
						{ label: _('Magic / FW Ver'), mono: true },
						{ label: _('Elapsed'), numeric: true }
					], dtRows)
				]));
			}
			dom.content(wfoTestSlot, testBoxes.length ? E('div', { 'class': 'rnr-stack', style: 'gap:10px' }, testBoxes) : '');
		}

		function renderRx10gPanel(res) {
			var rxq = (res && res.rx_quads) || {};
			var fp10 = (res && res.fp10g) || {};
			var quads = Array.isArray(rxq.quads) ? rxq.quads : [
				{ quad: 0, core: 3,  cpu: 0, gic_spi: 128, irq: 0, active: false, pkts: 0 },
				{ quad: 1, core: 7,  cpu: 1, gic_spi: 129, irq: 0, active: false, pkts: 0 },
				{ quad: 2, core: 11, cpu: 2, gic_spi: 130, irq: 0, active: false, pkts: 0 },
				{ quad: 3, core: 15, cpu: 3, gic_spi: 131, irq: 0, active: false, pkts: 0 }
			];
			var totRx = rxq.total_pkts || quads.reduce(function (a, q) { return a + (q.pkts || 0); }, 0);
			var segTones = ['accent', 'ok', 'warn', 'info'];
			var segs = quads.map(function (q, idx) {
				return {
					label: 'CPU' + q.cpu + ' (C' + q.core + ')',
					value: q.pkts || 0,
					text: rui.fmtNum(q.pkts || 0),
					tone: segTones[idx % 4]
				};
			});
			var rxRows = quads.map(function (q) {
				var pct = totRx > 0 ? ((q.pkts * 100) / totRx).toFixed(1) + '%' : '—';
				return [
					'Q' + q.quad + ' · ' + _('Core %d').format(q.core),
					'CPU ' + q.cpu + ' · GIC_SPI ' + q.gic_spi,
					q.irq ? ('IRQ ' + q.irq) : '—',
					rui.pill(q.active ? _('Active') : _('Standby'), q.active ? 'ok' : ''),
					rui.fmtNum(q.pkts || 0),
					pct
				];
			});
			dom.content(rxQuadSlot, rui.card(_('4-Quad Symmetric RX DMA (CPU 0..3)'), [
				totRx > 0 ? rui.stackedBar(segs, totRx, { legend: true }) : '',
				rui.table([
					{ label: _('Quad / Core'), mono: true },
					{ label: _('CPU / GIC SPI'), mono: true },
					{ label: _('Linux IRQ'), mono: true },
					{ label: _('State') },
					{ label: _('RX Packets'), numeric: true },
					{ label: _('Share'), numeric: true }
				], rxRows)
			], {
				compact: true,
				icon: 'network',
				badge: rui.pill(_('Mask %s · %d/4 Quads').format(rxq.mask_hex || '0x00', rxq.active_quads || 0), (rxq.active_quads || 0) >= 4 ? 'ok' : 'accent'),
				subtitle: _('Per-CPU 128-slot RX DMA rings distributed across Cores 3 / 7 / 11 / 15 (GIC_SPI 128–131)')
			}));

			var eth3Pkts = fp10.eth3_pkts || 0;
			var pon0Pkts = fp10.pon0_pkts || 0;
			var tot10g = Math.max(1, eth3Pkts + pon0Pkts);
			dom.content(fp10gSlot, rui.card(_('Core 10 · Dual-10G Fastpath (eth3 + pon0)'), [
				rui.kpiGrid([
					rui.kpiCard({
						label: _('eth3 · 10GBASE-T (Port 4)'),
						value: rui.fmtNum(eth3Pkts),
						unit: _('pkts'),
						bar: rui.capacityBar(eth3Pkts, tot10g, { tone: 'accent' }),
						sub: _('BCM84891L XFI 10G Copper')
					}),
					rui.kpiCard({
						label: _('pon0 · 10G XGS-PON (Port 6)'),
						value: rui.fmtNum(pon0Pkts),
						unit: _('pkts'),
						bar: rui.capacityBar(pon0Pkts, tot10g, { tone: 'ok' }),
						sub: _('10G Optical WAN Fastpath')
					})
				], 2),
				rui.kvList([
					[_('Core 10 Engine State'), rui.pill(fp10.active ? _('Active') : _('Standby'), fp10.active ? 'ok' : '')],
					[_('Combined 10G Fastpath'), rui.fmtNum(eth3Pkts + pon0Pkts) + ' ' + _('pkts'), 'rnr-mono']
				])
			], {
				compact: true,
				icon: 'zap',
				badge: rui.pill(fp10.active ? _('Core 10 Active') : _('Standby'), fp10.active ? 'ok' : ''),
				subtitle: _('Dedicated Quad 2 Core 10 wire-speed dual-10G fastpath between 10GBASE-T eth3 and XGS-PON pon0')
			}));
		}

		function renderQuad3Panel(res) {
			var activeEl = (typeof document !== 'undefined') ? document.activeElement : null;

			/* 1. Core 12 QM 288Q AQM */
			var aqm = (res && res.qm_aqm) || {};
			rui.updatePill(aqmStatePill, aqm.active ? _('%s Active · %dQ').format(String(aqm.mode || 'codel').toUpperCase(), aqm.qm_queues || 288) : _('Standby'), aqm.active ? 'ok' : '');
			if (activeEl !== aqmModeSel && aqm.mode)
				aqmModeSel.value = aqm.mode;
			if (activeEl !== aqmTargetIn && aqm.target_us != null)
				aqmTargetIn.value = String(aqm.target_us);
			rui.updateToggleSwitch(aqmEcnSw, !!aqm.ecn_en, !canWrite || !aqm.available || aqmBusy);

			dom.content(aqmKpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('AQM Packets / Ops'),
					value: rui.fmtNum(aqm.pkts || 0),
					sub: _('Ops %s · Faults %s').format(rui.fmtNum(aqm.ops || 0), rui.fmtNum(aqm.faults || 0))
				}),
				rui.kpiCard({
					label: _('ECN Marks'),
					value: rui.fmtNum(aqm.ecn_marks || 0),
					sub: aqm.ecn_en ? _('ECN Enabled') : _('ECN Disabled')
				}),
				rui.kpiCard({
					label: _('AQM Drops'),
					value: rui.fmtNum(aqm.aqm_drops || 0),
					sub: _('Target %s µs').format(rui.fmtNum(aqm.target_us || 5000))
				}),
				rui.kpiCard({
					label: _('Max Queue Depth'),
					value: rui.fmtNum(aqm.max_q_depth || 0),
					sub: _('Busiest Q%d · Total Queued %s').format(aqm.busiest_q || 0, rui.fmtNum(aqm.total_queued || 0))
				})
			], 4));

			var qList = Array.isArray(aqm.queues) ? aqm.queues : [];
			var maxPeak = Math.max(1, aqm.max_q_depth || 1);
			var qRows = qList.map(function (q) {
				return [
					'Q' + String(q.id),
					q.name || ('Q' + q.id),
					rui.fmtNum(q.depth || 0),
					rui.fmtNum(q.peak || 0),
					rui.fmtNum(q.marks || 0),
					rui.fmtNum(q.drops || 0),
					rui.capacityBar(q.depth || 0, Math.max(maxPeak, q.peak || 1), { tone: (q.drops || 0) > 0 ? 'warn' : 'accent' })
				];
			});
			dom.content(aqmTableSlot, rui.table([
				{ label: _('Queue'), mono: true },
				{ label: _('Name') },
				{ label: _('Depth'), numeric: true },
				{ label: _('Peak'), numeric: true },
				{ label: _('ECN Marks'), numeric: true },
				{ label: _('Drops'), numeric: true },
				{ label: _('Occupancy') }
			], qRows, { emptyText: _('No active non-empty QM queues reported.') }));

			/* 2. Core 13 NetFlow + 1024-TCAM DNS/SNI Filter */
			var nf = (res && res.netflow) || {};
			rui.updatePill(nfStatePill, nf.active ? _('Active · %d TCAM').format(nf.tcam_cap || 1024) : _('Standby'), nf.active ? 'ok' : '');
			dom.content(nfKpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('DNS/SNI Rules'),
					value: rui.fmtNum(nf.dns_rules || 0),
					unit: '/ 16',
					sub: _('TCAM Cap %s').format(rui.fmtNum(nf.tcam_cap || 1024))
				}),
				rui.kpiCard({
					label: _('TCAM Hits'),
					value: rui.fmtNum(nf.tcam_hits || 0),
					sub: _('Pkts %s · Ops %s').format(rui.fmtNum(nf.pkts || 0), rui.fmtNum(nf.ops || 0))
				}),
				rui.kpiCard({
					label: _('DNS / SNI Hits'),
					value: rui.fmtNum((nf.dns_hits || 0) + (nf.sni_hits || 0)),
					sub: _('DNS %s · SNI %s').format(rui.fmtNum(nf.dns_hits || 0), rui.fmtNum(nf.sni_hits || 0))
				}),
				rui.kpiCard({
					label: _('Blocked Packets'),
					value: rui.fmtNum(nf.blocked || 0),
					sub: _('Active Flows %s · Faults %s').format(rui.fmtNum(nf.active_flows || 0), rui.fmtNum(nf.faults || 0))
				})
			], 4));

			var nfRuleRows = (Array.isArray(nf.rules) ? nf.rules : []).map(function (r) {
				var tone = r.action === 'drop' ? 'err' : (r.action === 'mark' ? 'warn' : 'accent');
				return [
					'#' + String(r.id),
					rui.pill(r.action, tone, { dot: false }),
					E('span', { 'class': 'rnr-mono' }, [r.pat || '—']),
					rui.fmtNum(r.hits || 0),
					rui.button(_('Delete'), {
						small: true, kind: 'danger', disabled: !canWrite || nfBusy,
						onClick: function () {
							if (nfBusy || !canWrite) return;
							nfBusy = true;
							sync6858Controls();
							rui.callSafe(function () { return rui.callNetflowCtrl('del ' + r.id); }).then(function (resp) {
								nfBusy = false;
								showGlobalMsg((resp && resp.ok) ? _('Deleted DNS/SNI rule #%d').format(r.id) : ((resp && (resp.error || resp.__rpcError)) || _('Delete failed')), (resp && resp.ok) ? 'ok' : 'err');
								refresh();
							});
						}
					})
				];
			});
			dom.content(nfRulesSlot, rui.table([
				{ label: _('ID'), mono: true },
				{ label: _('Action') },
				{ label: _('Domain Pattern'), mono: true },
				{ label: _('Hits'), numeric: true },
				{ label: _('Control') }
			], nfRuleRows, { emptyText: _('No DNS/SNI filter rules configured.') }));

			var nfFlowRows = (Array.isArray(nf.flows) ? nf.flows : []).map(function (fl) {
				return [
					rui.pill(rui.fmtProto(fl.proto), 'accent', { dot: false }),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px' }, [fl.src || '—']),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px' }, [fl.dst || '—']),
					rui.fmtNum(fl.pkts || 0),
					rui.fmtBytes(fl.bytes || 0)
				];
			});
			dom.content(nfFlowsSlot, rui.table([
				{ label: _('Proto') },
				{ label: _('Source'), mono: true },
				{ label: _('Destination'), mono: true },
				{ label: _('Packets'), numeric: true },
				{ label: _('Bytes'), numeric: true }
			], nfFlowRows, { emptyText: _('No active NetFlow records captured yet.') }));

			/* 3. Core 14 Line-Rate HW Tap & 1ms Microburst */
			var tap = (res && res.hw_tap) || {};
			rui.updatePill(tapStatePill, tap.tap_en ? _('Capturing · %s').format(tap.port_mask || '0x0') : (tap.active ? _('Armed (Paused)') : _('Standby')), tap.tap_en ? 'ok' : (tap.active ? 'accent' : ''));
			rui.updatePill(tapRingPill, _('%d×%dB Ring').format(tap.ring_slots || 256, tap.snaplen || 240), '');
			rui.updateToggleSwitch(tapEnSw, !!tap.tap_en, !canWrite || !tap.available || tapBusy);
			if (activeEl !== tapMaskIn && tap.port_mask)
				tapMaskIn.value = tap.port_mask;
			if (activeEl !== tapThreshIn && tap.burst_thresh_mbps != null)
				tapThreshIn.value = String(tap.burst_thresh_mbps);

			dom.content(tapKpiSlot, rui.kpiGrid([
				rui.kpiCard({
					label: _('Captured / Ring'),
					value: rui.fmtNum(tap.captured || 0),
					unit: '/ ' + String(tap.ring_slots || 256),
					sub: _('Drops %s · Snaplen %dB').format(rui.fmtNum(tap.ring_drops || 0), tap.snaplen || 240)
				}),
				rui.kpiCard({
					label: _('Peak / Current Rate'),
					value: fmtRateKbps(tap.burst_peak_kbps || 0),
					sub: _('Current %s').format(fmtRateKbps(tap.burst_cur_kbps || 0))
				}),
				rui.kpiCard({
					label: _('Peak / Current PPS'),
					value: rui.fmtNum(tap.burst_peak_pps || 0),
					unit: 'pps',
					sub: _('Current %s pps').format(rui.fmtNum(tap.burst_cur_pps || 0))
				}),
				rui.kpiCard({
					label: _('1ms Microburst Events'),
					value: rui.fmtNum(tap.burst_events || 0),
					sub: _('Threshold %s Mbps · Faults %s').format(rui.fmtNum(tap.burst_thresh_mbps || 0), rui.fmtNum(tap.faults || 0))
				})
			], 4));

			var burstRows = (Array.isArray(tap.bursts) ? tap.bursts : []).map(function (b) {
				return [
					'#' + String(b.idx),
					(b.ifname || ('port' + b.port)) + ' (p' + b.port + ')',
					fmtRateKbps(b.kbps || 0),
					rui.fmtNum(b.pps || 0) + ' pps',
					rui.fmtNum(b.ts_ms || 0) + ' ms'
				];
			});
			dom.content(tapTableSlot, rui.table([
				{ label: _('Idx'), mono: true },
				{ label: _('Port'), mono: true },
				{ label: _('Burst Rate'), numeric: true },
				{ label: _('Burst PPS'), numeric: true },
				{ label: _('Timestamp'), numeric: true }
			], burstRows, { emptyText: _('No 1ms microburst threshold exceedances recorded.') }));
		}

		/* 5. Hardware Telemetry Table */
		function renderAppStats(res, cores) {
			var fp = (res && res.fastpath) || {};
			var rows = cores.map(function (c) {
				var detail;
				if (c.id === 0) {
					detail = _('PC %s · v4 %s · v6 %s · TCAM %s · Freed %s').format(
						c.pc || '0x0000',
						rui.fmtNum(fp.hits || 0), rui.fmtNum(fp.v6_hits || 0),
						rui.fmtNum(fp.tcam_hits || 0), rui.fmtNum(fp.freed || 0));
				} else if (c.powered === false) {
					detail = _('BPCM power-gated OFF (zero leakage)');
				} else if (!c.online) {
					detail = _('Halted · PC %s · Ready for pure-source worker').format(c.pc || '0x0001');
				} else {
					detail = _('PC %s · LD %s · ACC %s · IO %s · ST %s · JMP %s').format(
						c.pc || '0x0000',
						rui.fmtNum(c.ld_stall || 0), rui.fmtNum(c.acc_stall || 0),
						rui.fmtNum(c.ldio_stall || 0), rui.fmtNum(c.st_stall || 0),
						rui.fmtNum(c.jmp_miss || 0));
				}
				return [
					'Q' + c.quad + ' · ' + _('Core %d').format(c.id),
					roleLabel(c.role_id, c.role, c.id),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px' }, [
						c.powered ? ('%d/16 · %s · T%d'.format(c.threads_bound || 0, c.sch_name || '16SP', c.thr || 0)) : _('0/16 · BPCM Off')
					]),
					rui.pill(c.online ? _('Active') : (c.powered === false ? _('BPCM Off') : _('Sleeping')), c.online ? 'ok' : ''),
					rui.fmtNum(c.pkts),
					rui.fmtNum(c.stalls) + ' / ' + rui.fmtNum(c.faults),
					E('span', { 'class': 'rnr-mono', style: 'font-size:11.5px;color:var(--rnr-text-2);overflow-wrap:anywhere' }, [detail])
				];
			});

			var qCnt = Math.max(2, Math.ceil(cores.length / 4));
			dom.content(appStatsSlot, rui.card(_('Runner %d×Quad · %d-Thread Hardware Telemetry').format(qCnt, cores.length * 16), [
				rui.table([
					{ label: _('Quad / Core'), mono: true },
					{ label: _('Role') },
					{ label: _('Threads / Sched'), mono: true },
					{ label: _('Status') },
					{ label: _('Packets'), numeric: true },
					{ label: _('Stalls / Faults'), numeric: true },
					{ label: _('Pipeline Counters') }
				], rows, { emptyText: _('No Runner core telemetry reported.') })
			], {
				compact: true,
				icon: 'activity',
				subtitle: _('Per-core CNTXT thread binding, hardware scheduler state & RNR_STALL_CNT pipeline counters (business dashboards live in their own tabs)')
			}));
		}

		/* 6. Persistent Lazy Collapsible Diagnostics Drawer (ZERO JSON.stringify when closed!) */
		var diagTableSlot = E('div', {});
		var diagPre = E('pre', { 'class': 'rnr-pre' }, ['']);
		var diagDlBtn = rui.button(_('Download JSON Snapshot'), {
			small: true, icon: 'download',
			onClick: function () {
				var ts = new Date().toISOString().replace(/[:.]/g, '-');
				rui.callSafe(function () { return rui.callStatus('all'); }).then(function (full) {
					var payload = (full && !full.__rpcError) ? full : (lastRes || {});
					var soc = ((payload.cluster && payload.cluster.soc) || 'bcm685xx').toLowerCase();
					rui.downloadJson({ captured_at: new Date().toISOString(), status: payload }, soc + '-rnr-' + ts + '.json');
				});
			}
		});
		var diagFold = rui.fold(_('XRDP Registers & Diagnostic Telemetry'), 'bcm_rnr_diag', [
			E('div', { 'class': 'rnr-stack' }, [
				diagTableSlot,
				E('div', { 'class': 'rnr-between' }, [
					E('span', { style: 'font-size:12px;color:var(--rnr-text-3)' }, [_('Full RPC JSON Telemetry Snapshot')]),
					diagDlBtn
				]),
				diagPre
			])
		], { icon: 'terminal', defaultOpen: false });

		function renderDiagnostics(res, cores) {
			if (!diagFold.open || !res)
				return;
			var diagRows = (cores || []).map(function (c) {
				return [
					_('Core %d').format(c.id),
					roleLabel(c.role_id, c.role, c.id),
					rui.pill(c.online ? _('Online') : _('Offline'), c.online ? 'ok' : ''),
					c.util_pct != null ? (c.util_pct.toFixed(1) + '%') : '—',
					rui.fmtNum(c.pkts),
					String(c.pc || '—') + ' / ' + String(c.ret || '—'),
					rui.fmtNum(c.stalls) + ' / ' + rui.fmtNum(c.faults)
				];
			});
			dom.content(diagTableSlot, rui.table([
				{ label: _('Core'), mono: true },
				{ label: _('Role') },
				{ label: _('State') },
				{ label: _('Core Load'), numeric: true },
				{ label: _('Packets'), numeric: true },
				{ label: _('PC / Ret'), mono: true },
				{ label: _('Stalls / Faults'), numeric: true }
			], diagRows, { emptyText: _('No core records reported.') }));
			var prevScroll = diagPre.scrollTop || 0;
			diagPre.textContent = JSON.stringify(res, null, 2);
			if (prevScroll > 0) diagPre.scrollTop = prevScroll;
		}

		diagFold.addEventListener('toggle', function () {
			if (diagFold.open && lastRes)
				renderDiagnostics(lastRes, lastCores);
		});

		/* Master apply(res) */
		function apply(res) {
			if (!res || res.__rpcError) {
				var emptyCores = normalizeCores({});
				var emptyCluster = normalizeCluster({}, emptyCores);
				updateHeader({}, emptyCluster);
				dom.content(alertSlot, rui.notice(
					_('Unable to query luci.bcm6856-rnr RPC backend') + (res && res.__rpcError ? (': ' + res.__rpcError) : ''),
					'err'
				));
				return;
			}

			lastRes = res;
			if (!res.driver_loaded)
				dom.content(alertSlot, rui.notice(_('bcm6856_natc kernel module is not loaded. Hardware offload telemetry and controls are unavailable.'), 'warn'));
			else
				dom.content(alertSlot, '');

			var cores = normalizeCores(res);
			lastCores = cores;
			var cluster = normalizeCluster(res, cores);
			var coreMeta = {};
			var wdogOkCount = 0;
			var activeCount = 0;

			cores.forEach(function (c) {
				if (c.online && c.clock_on) activeCount++;
				var wd = updateWatchdog(c);
				if (wd.state === 'active' || wd.state === 'ready') wdogOkCount++;
				coreMeta[c.id] = { wdogState: wd.state, pps: wd.pps, utilPct: c.util_pct };
			});

			updateHeader(res, cluster);
			renderTopology(res, cluster, cores);
			updateKpis(res, cluster, wdogOkCount, activeCount);
			renderProfileBench(res, cores);
			ensureCards(cores, coreMeta, cluster);

			var is6858 = (cluster.cores_total >= 16 || res.is_6858 === true);
			wfoPanel.style.display = is6858 ? '' : 'none';
			rx10gPanel.style.display = is6858 ? '' : 'none';
			quad3Panel.style.display = is6858 ? '' : 'none';
			if (is6858) {
				renderWfoPanel(res);
				renderRx10gPanel(res);
				renderQuad3Panel(res);
				sync6858Controls();
			}

			renderAppStats(res, cores);
			renderDiagnostics(res, cores);
		}

		function refresh() {
			if (refreshInFlight) return refreshInFlight;
			refreshInFlight = rui.callSafe(function () { return rui.callStatus('dashboard'); }).then(function (res) {
				if (res && !res.__rpcError) rui.cacheSetThrottled(CACHE_KEY, res, 15000);
				apply(res);
			}).finally(function () {
				refreshInFlight = null;
			});
			return refreshInFlight;
		}

		var pageRoot = E('div', { 'class': 'bcm-rnr-page' }, [
			headerEl,
			alertSlot,
			msgSlot,
			topoSlot,
			kpiEl,
			profileBenchSlot,
			quadsSlot,
			wfoPanel,
			rx10gPanel,
			quad3Panel,
			appStatsSlot,
			diagFold
		]);

		var cached = rui.cacheGet(CACHE_KEY, 300000);
		if (cached) { try { apply(cached); } catch (e) {} }
		refresh();

		function onVisChange() {
			if (!document.hidden && pollFn) refresh();
		}

		function stopPoll() {
			if (pollFn) { try { poll.remove(pollFn); } catch (e) {} pollFn = null; }
			if (typeof document !== 'undefined' && document.removeEventListener)
				document.removeEventListener('visibilitychange', onVisChange);
			if (typeof window !== 'undefined' && window.removeEventListener) {
				window.removeEventListener('pagehide', stopPoll);
				window.removeEventListener('beforeunload', stopPoll);
			}
		}

		pollFn = function () {
			if (typeof document !== 'undefined') {
				if (document.hidden) return Promise.resolve();
				if (document.body && document.body.contains && !document.body.contains(pageRoot)) {
					stopPoll();
					return Promise.resolve();
				}
			}
			return refresh();
		};
		poll.add(pollFn, POLL_SECONDS);

		if (typeof document !== 'undefined' && document.addEventListener)
			document.addEventListener('visibilitychange', onVisChange);
		if (typeof window !== 'undefined' && window.addEventListener) {
			window.addEventListener('pagehide', stopPoll, { once: true });
			window.addEventListener('beforeunload', stopPoll, { once: true });
		}

		pageRoot._apply = apply;
		return pageRoot;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
