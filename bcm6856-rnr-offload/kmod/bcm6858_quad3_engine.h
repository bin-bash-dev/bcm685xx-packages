/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * BCM68580 B0 Quad 3 Advanced Packet-Plane Engines (Cores 12, 13, 14):
 *   - Core 12 (Role 14, qm_aqm_shaper)     : 288-queue QM AQM/WRED/CoDel/PIE
 *   - Core 13 (Role 15, hw_netflow_filter) : Hardware NetFlow + 1024-TCAM DNS/SNI
 *   - Core 14 (Role 16, hw_tap_burst)      : 64 KiB DDR HW Tap (.pcap) + 1ms Microburst
 *
 * Strictly gated on rnr->soc->soc_id == BCM685XX_RNR_SOC_6858 so BCM68560_B1
 * (tianyi_tewa_1108v) is 100% unaffected.
 *
 * Integration in bcm6856_natc.c (two supported state-storage modes):
 *   1. Default (zero struct edit in bcm6856_natc.h):
 *        #include "bcm6858_quad3_engine.h"
 *      right after rnr_wmb_read_bytes() in bcm6856_natc.c. State is kept in
 *      module-scoped g_bcm6858_q3 protected by rnr->lock.
 *   2. Embedded in struct bcm6856_rnr_dev:
 *      In bcm6856_natc.h before `struct bcm6856_rnr_dev`:
 *        #define BCM6858_QUAD3_TYPES_ONLY
 *        #include "bcm6858_quad3_engine.h"
 *        #undef BCM6858_QUAD3_TYPES_ONLY
 *        #define BCM6858_QUAD3_IN_RNR_DEV
 *      add `struct bcm6858_quad3_state q3;` inside `struct bcm6856_rnr_dev`,
 *      then `#include "bcm6858_quad3_engine.h"` after rnr_wmb_read_bytes().
 */

#ifndef _BCM6858_QUAD3_TYPES_DEFINED_
#define _BCM6858_QUAD3_TYPES_DEFINED_

#include <linux/types.h>

/* Quad 3 dedicated core indices (BCM68580 B0 16-core layout) */
#define BCM6858_Q3_CORE_QM_AQM		12U
#define BCM6858_Q3_CORE_NETFLOW		13U
#define BCM6858_Q3_CORE_HW_TAP		14U

/* Core 12 (Role 14: qm_aqm_shaper) SRAM map (matches rnr_quad3_roles.inc) */
#define Q12_WMB_LAST_LVL1		0x0080U
#define Q12_WMB_INITED			0x0084U
#define Q12_WMB_MARK_THRESH		0x0088U
#define Q12_WMB_DROP_THRESH		0x008cU
#define Q12_WMB_QSTATS_TBL		0x0200U	/* 12 x 32B (0x0200..0x037f) */
#define Q12_WATCH_QUEUES		12U
#define Q12_QSTATS_STRIDE		32U
#define Q12_AQM_MODE_CODEL		0U
#define Q12_AQM_MODE_PIE		1U
#define Q12_AQM_MODE_WRED		2U
#define Q12_DEFAULT_TARGET_US		5000U
#define Q12_MIN_TARGET_US		100U
#define Q12_MAX_TARGET_US		100000U

/* Core 13 (Role 15: hw_netflow_filter) SRAM map (matches rnr_quad3_roles.inc) */
#define Q13_WMB_CONS_IDX		0x0080U
#define Q13_WMB_FLOW_TBL		0x0200U	/* 16 x 32B (0x0200..0x03ff) */
#define Q13_WMB_RULES_TBL		0x0400U	/* 16 x 64B (0x0400..0x07ff) */
#define Q13_WMB_IN_RING			0x0800U	/* 32 x 64B (0x0800..0x0fff) */
#define Q13_MAX_RULES			16U
#define Q13_RULE_STRIDE			64U
#define Q13_RULE_PAT_MAX		54U
#define Q13_MAX_FLOWS			16U
#define Q13_FLOW_STRIDE			32U
#define Q13_SHOW_FLOWS_MAX		12U
#define Q13_ACT_DROP			0U
#define Q13_ACT_MARK			1U
#define Q13_ACT_AUDIT			2U

/* Core 14 (Role 16: hw_tap_burst) SRAM & DDR capture ring map */
#define Q14_WMB_CONS_IDX		0x0080U
#define Q14_WMB_HIST_HEAD		0x0084U
#define Q14_WMB_WIN_MS			0x0088U
#define Q14_WMB_WIN_BYTES		0x008cU
#define Q14_WMB_WIN_PKTS		0x0090U
#define Q14_WMB_WIN_PORT		0x0094U
#define Q14_WMB_WIN_TRIG		0x0098U
#define Q14_WMB_WIN_HSLOT		0x009cU
#define Q14_WMB_BURST_HIST		0x0200U	/* 8 x 16B (0x0200..0x027f) */
#define Q14_WMB_DMA_BUF			0x0300U	/* 256B staging buffer */
#define Q14_WMB_IN_RING			0x0800U	/* 16 x 256B (0x0800..0x17ff) */
#define Q14_BURST_HIST_SLOTS		8U
#define Q14_BURST_HIST_STRIDE		16U
#define Q14_TAP_MAGIC			0x54415031U	/* "TAP1" */
#define Q14_TAP_SNAPLEN			240U
#define Q14_TAP_SLOT_BYTES		256U
#define Q14_TAP_RING_SLOTS		256U
#define Q14_TAP_RING_BYTES		(Q14_TAP_RING_SLOTS * Q14_TAP_SLOT_BYTES) /* 64 KiB */
#define Q14_DEFAULT_PORT_MASK		0x7fU		/* ports 0..5 LAN + port 6 pon0 */
#define Q14_DEFAULT_THRESH_MBPS		500U
#define Q14_MIN_THRESH_MBPS		1U
#define Q14_MAX_THRESH_MBPS		10000U
#define Q14_PCAP_MAGIC_LE		0xa1b2c3d4U
#define Q14_PCAP_LINKTYPE_ETH		1U

struct bcm6858_q3_nf_rule {
	bool valid;
	u8 action;				/* Q13_ACT_DROP / MARK / AUDIT */
	u8 pat_len;				/* 1..Q13_RULE_PAT_MAX */
	u32 hits;
	char pat[56];				/* lowercase NUL-terminated suffix */
};

struct bcm6858_quad3_state {
	bool initialized;

	/* Core 12: qm_aqm_shaper (Role 14) */
	u8 aqm_mode;				/* 0=codel, 1=pie, 2=wred */
	u32 target_us;				/* 100..100000, default 5000 */
	bool ecn_en;				/* default true */
	u32 qm_peaks[BCM6858_QM_QUEUES];	/* cached peak across all 288 queues */

	/* Core 13: hw_netflow_filter (Role 15) */
	struct bcm6858_q3_nf_rule nf_rules[Q13_MAX_RULES];

	/* Core 14: hw_tap_burst (Role 16) */
	bool tap_en;
	u32 tap_port_mask;			/* default 0x7f */
	u32 burst_thresh_mbps;			/* default 500 */
	void *tap_ring_va;			/* 64 KiB coherent DDR ring */
	dma_addr_t tap_ring_pa;
	bool fp10g_burst_inited;
	u32 last_fp10g_eth3_bytes;
	u32 last_fp10g_pon0_bytes;
};

#endif /* _BCM6858_QUAD3_TYPES_DEFINED_ */

#ifndef BCM6858_QUAD3_TYPES_ONLY
#ifndef _BCM6858_QUAD3_ENGINE_IMPL_
#define _BCM6858_QUAD3_ENGINE_IMPL_

#ifndef BCM6858_QUAD3_IN_RNR_DEV
static struct bcm6858_quad3_state g_bcm6858_q3;
#endif

static inline struct bcm6858_quad3_state *
bcm6858_q3_state(struct bcm6856_rnr_dev *rnr)
{
#ifdef BCM6858_QUAD3_IN_RNR_DEV
	return &rnr->q3;
#else
	(void)rnr;
	return &g_bcm6858_q3;
#endif
}

static inline bool bcm6858_q3_is_supported(const struct bcm6856_rnr_dev *rnr)
{
	return rnr && rnr->soc && rnr->soc->soc_id == BCM685XX_RNR_SOC_6858;
}

static void bcm6858_q3_ensure_defaults(struct bcm6858_quad3_state *q3)
{
	if (q3->initialized)
		return;
	q3->aqm_mode = Q12_AQM_MODE_CODEL;
	q3->target_us = Q12_DEFAULT_TARGET_US;
	q3->ecn_en = true;
	q3->tap_en = false;
	q3->tap_port_mask = Q14_DEFAULT_PORT_MASK;
	q3->burst_thresh_mbps = Q14_DEFAULT_THRESH_MBPS;
	q3->initialized = true;
}

static inline bool bcm6858_q3_core_active(struct bcm6856_rnr_dev *rnr,
					  u32 core, u8 role)
{
	if (!bcm6858_q3_is_supported(rnr) || !rnr->rnr_workers || !rnr->rnr_regs)
		return false;
	if (core >= rnr->soc->num_cores || !rnr->cores[core].present)
		return false;
	return bcm6856_xrdp_rnr_is_powered(core) &&
	       rnr->cores[core].fw_loaded &&
	       rnr->cores[core].role == role;
}

static void bcm6858_q3_wake_and_wait_locked(struct bcm6856_rnr_dev *rnr,
					    u32 core, u32 max_polls_10us)
{
	void __iomem *regs = rnr_core_regs(rnr, core);
	u32 prev_seq, tries;

	if (!(readl(regs + RNR_GLOBAL_CTRL) & RNR_GLOBAL_CTRL_EN))
		return;

	prev_seq = rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ);
	writel(0U, regs + RNR_CPU_WAKEUP);
	wmb();

	for (tries = 0; tries < max_polls_10us; tries++) {
		if (rnr_wmb_read(rnr, core, RNR_WMB_DONE_SEQ) != prev_seq)
			break;
		udelay(10);
	}
}

/* =========================================================================
 * Core 12 (Role 14): qm_aqm_shaper — 288-Queue QM AQM / WRED / CoDel / PIE
 * ========================================================================= */

struct bcm6858_q12_watch_q {
	u16 qid;
	const char *name;
};

static const struct bcm6858_q12_watch_q bcm6858_q12_watch_list[Q12_WATCH_QUEUES] = {
	{   0U, "wan_us_tcont0" },
	{   1U, "wan_us_tcont1" },
	{  64U, "lan0_be"       },
	{  65U, "lan0_ef"       },
	{  72U, "lan1_be"       },
	{  80U, "lan2_be"       },
	{  88U, "lan3_be"       },
	{  96U, "port10g_be"    },
	{ 104U, "wifi_5g"       },
	{ 112U, "wifi_2g"       },
	{ 256U, "cpu_rx_hi"     },
	{ 266U, "abs_drop_q"    },
};

static const char *bcm6858_q12_mode_name(u8 mode)
{
	switch (mode) {
	case Q12_AQM_MODE_PIE:	return "pie";
	case Q12_AQM_MODE_WRED:	return "wred";
	default:		return "codel";
	}
}

static const char *bcm6858_q12_lookup_qname(u32 qid, char *tmp, size_t tmp_sz)
{
	u32 i;

	for (i = 0; i < Q12_WATCH_QUEUES; i++) {
		if (bcm6858_q12_watch_list[i].qid == qid)
			return bcm6858_q12_watch_list[i].name;
	}
	snprintf(tmp, tmp_sz, "qm_q%u", qid);
	return tmp;
}

static void bcm6858_q12_seed_watch_tbl_locked(struct bcm6856_rnr_dev *rnr)
{
	u32 i;

	for (i = 0; i < Q12_WATCH_QUEUES; i++) {
		u32 off = Q12_WMB_QSTATS_TBL + i * Q12_QSTATS_STRIDE;

		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 0U,
			      bcm6858_q12_watch_list[i].qid);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 4U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 8U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 12U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 16U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 20U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 24U, 0U);
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, off + 28U, 0U);
	}
	wmb();
}

static inline bool bcm6858_q12_qm_hw_ready(struct bcm6856_rnr_dev *rnr)
{
	return rnr && rnr->qm && readl(rnr->qm + QM_ENABLE_CTRL) != 0xdeadbeafU;
}

static void bcm6858_q12_write_cfg_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3 = bcm6858_q3_state(rnr);

	rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_CFG0, q3->aqm_mode);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_CFG1, q3->target_us);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_CFG2,
		      q3->ecn_en ? 1U : 0U);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_CFG3,
		      bcm6858_q12_qm_hw_ready(rnr) ? (u32)BCM6856_QM_BASE : 0U);
	wmb();
}

static int bcm6858_q3_start_qm_aqm_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;

	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	bcm6858_q12_seed_watch_tbl_locked(rnr);
	bcm6858_q12_write_cfg_locked(rnr);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_DONE_SEQ, 0U);
	wmb();

	rnr->cores[BCM6858_Q3_CORE_QM_AQM].role = BCM6858_ROLE_QM_AQM;
	writel(rnr->soc->rnr_ctrl_run,
	       rnr_core_regs(rnr, BCM6858_Q3_CORE_QM_AQM) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);

	/* Trigger one live UBUS4 QM sample pass to verify Core 12 + QM path */
	bcm6858_q3_wake_and_wait_locked(rnr, BCM6858_Q3_CORE_QM_AQM, 500U);
	return 0;
}

static ssize_t qm_aqm_status_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	struct bcm6858_q12_qrow {
		u32 qid;
		u32 depth;
		u32 peak;
		u32 marks;
		u32 drops;
	};
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	struct bcm6858_q12_qrow rows[Q12_WATCH_QUEUES] = {};
	u32 pkts = 0, ops = 0, ecn_marks = 0, aqm_drops = 0;
	u32 max_q_depth = 0, busiest_q = 0, total_queued = 0, faults = 0;
	u32 qm_queues, row_cnt = 0, i;
	bool active;
	ssize_t len = 0;

	if (!bcm6858_q3_is_supported(rnr))
		return sysfs_emit(buf, "active=0 supported=0\n");

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);
	qm_queues = min_t(u32, rnr->soc->qm_queues, BCM6858_QM_QUEUES);
	active = bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_QM_AQM,
					BCM6858_ROLE_QM_AQM);

	if (active) {
		void __iomem *regs = rnr_core_regs(rnr, BCM6858_Q3_CORE_QM_AQM);

		if (readl(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK)
			bcm6858_q3_wake_and_wait_locked(rnr,
							BCM6858_Q3_CORE_QM_AQM,
							30U);
		pkts = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_PKTS);
		ops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_OPS);
		faults = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_FAULTS);
		ecn_marks = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_STAT(0));
		aqm_drops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_STAT(1));
		max_q_depth = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_STAT(2));
		busiest_q = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_STAT(3));
		total_queued = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_STAT(4));
	}

	/* Scan all 288 hardware BCM68580 QM queues for global depth & peak telemetry */
	if (bcm6858_q12_qm_hw_ready(rnr)) {
		u32 hw_max = 0, hw_busy = 0, hw_tot = 0, hw_wred, q;

		for (q = 0; q < qm_queues; q++) {
			u32 d = readl(rnr->qm + QM_TOTAL_VALID_CNT(q)) & 0x1ffffU;

			if (d > q3->qm_peaks[q])
				q3->qm_peaks[q] = d;
			hw_tot += d;
			if (d > hw_max) {
				hw_max = d;
				hw_busy = q;
			}
			/* Surface any live non-empty queue first (up to 12 rows) */
			if (d > 0U && row_cnt < Q12_WATCH_QUEUES) {
				rows[row_cnt].qid = q;
				rows[row_cnt].depth = d;
				rows[row_cnt].peak = q3->qm_peaks[q];
				rows[row_cnt].marks = 0U;
				rows[row_cnt].drops = readl(rnr->qm + QM_DROP_CNT(q));
				row_cnt++;
			}
		}
		if (hw_max > max_q_depth) {
			max_q_depth = hw_max;
			busiest_q = hw_busy;
		}
		if (hw_tot > total_queued)
			total_queued = hw_tot;
		hw_wred = readl(rnr->qm + QM_WRED_DROP_CNT);
		aqm_drops += hw_wred;
	}

	/* Merge Core 12 SRAM per-queue table with watched queues up to 12 total lines */
	for (i = 0; i < Q12_WATCH_QUEUES; i++) {
		u32 off = Q12_WMB_QSTATS_TBL + i * Q12_QSTATS_STRIDE;
		u32 qid = bcm6858_q12_watch_list[i].qid;
		u32 s_depth = 0, s_peak = 0, s_marks = 0, s_drops = 0, hw_d = 0, hw_dr = 0;
		u32 j;
		bool merged = false;

		if (active) {
			u32 sq = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, off + 0U);

			if (sq < qm_queues)
				qid = sq;
			s_depth = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, off + 4U);
			s_peak = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, off + 8U);
			s_marks = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, off + 12U);
			s_drops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_QM_AQM, off + 16U);
		}
		if (bcm6858_q12_qm_hw_ready(rnr) && qid < qm_queues) {
			hw_d = readl(rnr->qm + QM_TOTAL_VALID_CNT(qid)) & 0x1ffffU;
			hw_dr = readl(rnr->qm + QM_DROP_CNT(qid));
			if (s_peak > q3->qm_peaks[qid])
				q3->qm_peaks[qid] = s_peak;
		}

		for (j = 0; j < row_cnt; j++) {
			if (rows[j].qid == qid) {
				if (s_depth > rows[j].depth)
					rows[j].depth = s_depth;
				if (s_peak > rows[j].peak)
					rows[j].peak = s_peak;
				rows[j].marks += s_marks;
				rows[j].drops += s_drops;
				merged = true;
				break;
			}
		}
		if (!merged && row_cnt < Q12_WATCH_QUEUES) {
			rows[row_cnt].qid = qid;
			rows[row_cnt].depth = max(s_depth, hw_d);
			rows[row_cnt].peak = max(s_peak,
						 qid < qm_queues ? q3->qm_peaks[qid] : 0U);
			rows[row_cnt].marks = s_marks;
			rows[row_cnt].drops = s_drops + hw_dr;
			row_cnt++;
		}
	}

	len += sysfs_emit_at(buf, len,
			     "active=%u core=12 role=qm_aqm_shaper qm_queues=%u mode=%s "
			     "target_us=%u ecn_en=%u pkts=%u ops=%u ecn_marks=%u aqm_drops=%u "
			     "max_q_depth=%u busiest_q=%u total_queued=%u faults=%u\n",
			     active ? 1U : 0U, qm_queues,
			     bcm6858_q12_mode_name(q3->aqm_mode),
			     q3->target_us, q3->ecn_en ? 1U : 0U,
			     pkts, ops, ecn_marks, aqm_drops,
			     max_q_depth, busiest_q, total_queued, faults);

	for (i = 0; i < row_cnt && len < PAGE_SIZE - 128; i++) {
		char qname_buf[16];
		const char *qname = bcm6858_q12_lookup_qname(rows[i].qid,
							     qname_buf,
							     sizeof(qname_buf));

		len += sysfs_emit_at(buf, len,
				     "q id=%u depth=%u peak=%u marks=%u drops=%u name=%s\n",
				     rows[i].qid, rows[i].depth, rows[i].peak,
				     rows[i].marks, rows[i].drops, qname);
	}
	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t qm_aqm_status_store(struct kobject *kobj,
				   struct kobj_attribute *attr,
				   const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	char kbuf[96], cmd[16], arg[32];
	char *p;
	u32 val;
	int ret = 0;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	if (!strcmp(p, "reset")) {
		memset(q3->qm_peaks, 0, sizeof(q3->qm_peaks));
		if (bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_QM_AQM,
					   BCM6858_ROLE_QM_AQM)) {
			u32 k;

			rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_PKTS, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_OPS, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, RNR_WMB_FAULTS, 0U);
			for (k = 0; k < 10U; k++)
				rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM,
					      RNR_WMB_STAT(k), 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_QM_AQM, Q12_WMB_INITED, 0U);
			bcm6858_q12_seed_watch_tbl_locked(rnr);
			bcm6858_q12_write_cfg_locked(rnr);
			bcm6858_q3_wake_and_wait_locked(rnr,
							BCM6858_Q3_CORE_QM_AQM,
							200U);
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (sscanf(p, "%15s %31s", cmd, arg) != 2) {
		mutex_unlock(&rnr->lock);
		return -EINVAL;
	}

	if (!strcmp(cmd, "mode")) {
		if (!strcmp(arg, "codel"))
			q3->aqm_mode = Q12_AQM_MODE_CODEL;
		else if (!strcmp(arg, "pie"))
			q3->aqm_mode = Q12_AQM_MODE_PIE;
		else if (!strcmp(arg, "wred"))
			q3->aqm_mode = Q12_AQM_MODE_WRED;
		else
			ret = -EINVAL;
	} else if (!strcmp(cmd, "target")) {
		if (kstrtou32(arg, 10, &val))
			ret = -EINVAL;
		else
			q3->target_us = clamp_t(u32, val,
						Q12_MIN_TARGET_US,
						Q12_MAX_TARGET_US);
	} else if (!strcmp(cmd, "ecn")) {
		if (kstrtou32(arg, 10, &val) || val > 1U)
			ret = -EINVAL;
		else
			q3->ecn_en = (val != 0U);
	} else {
		ret = -EINVAL;
	}

	if (!ret && bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_QM_AQM,
					   BCM6858_ROLE_QM_AQM)) {
		bcm6858_q12_write_cfg_locked(rnr);
		bcm6858_q3_wake_and_wait_locked(rnr, BCM6858_Q3_CORE_QM_AQM, 200U);
	}
	mutex_unlock(&rnr->lock);
	return ret ? ret : count;
}

/* =========================================================================
 * Core 13 (Role 15): hw_netflow_filter — NetFlow + 1024-TCAM DNS/SNI Filter
 * ========================================================================= */

static const char *bcm6858_q13_action_name(u8 act)
{
	switch (act) {
	case Q13_ACT_DROP:	return "drop";
	case Q13_ACT_MARK:	return "mark";
	default:		return "audit";
	}
}

static u32 bcm6858_q13_count_rules(const struct bcm6858_quad3_state *q3)
{
	u32 i, cnt = 0;

	for (i = 0; i < Q13_MAX_RULES; i++) {
		if (q3->nf_rules[i].valid)
			cnt++;
	}
	return cnt;
}

static void bcm6858_q13_sync_rule_sram_locked(struct bcm6856_rnr_dev *rnr,
					      u32 slot)
{
	struct bcm6858_quad3_state *q3 = bcm6858_q3_state(rnr);
	const struct bcm6858_q3_nf_rule *rule = &q3->nf_rules[slot];
	u32 off = Q13_WMB_RULES_TBL + slot * Q13_RULE_STRIDE;
	u8 entry[Q13_RULE_STRIDE] = {};

	if (!rule->valid) {
		/* Clear valid word 0 FIRST, then payload */
		rnr_wmb_write_bytes(rnr, BCM6858_Q3_CORE_NETFLOW, off, entry, 4U);
		wmb();
		rnr_wmb_write_bytes(rnr, BCM6858_Q3_CORE_NETFLOW, off + 4U,
				    entry + 4U, sizeof(entry) - 4U);
		wmb();
		return;
	}

	entry[0] = 1U;
	entry[1] = rule->action;
	entry[2] = rule->pat_len;
	entry[3] = 0U;
	put_unaligned_be32(rule->hits, entry + 4U);
	memcpy(entry + 8U, rule->pat, min_t(size_t, rule->pat_len, Q13_RULE_PAT_MAX));

	/* Publish payload (+4..63) FIRST, wmb(), word 0 (valid) LAST */
	rnr_wmb_write_bytes(rnr, BCM6858_Q3_CORE_NETFLOW, off + 4U,
			    entry + 4U, sizeof(entry) - 4U);
	wmb();
	rnr_wmb_write_bytes(rnr, BCM6858_Q3_CORE_NETFLOW, off, entry, 4U);
	wmb();
}

static void bcm6858_q13_sample_tcam_hits(struct bcm6856_rnr_dev *rnr,
					 u64 *hw_hits_out, u32 *fp_hits_out)
{
	u32 fp_hits = 0;

	*hw_hits_out = 0;
	*fp_hits_out = 0;

	if (rnr->tcam && rnr->tcam_ready) {
		unsigned long flags;

		spin_lock_irqsave(&rnr->tcam_lock, flags);
		rnr->tcam_srch256_acc += readl(tcam_ctrl_reg(rnr, TCAM_REL_SRCH_256_CNT));
		rnr->tcam_hit256_acc  += readl(tcam_ctrl_reg(rnr, TCAM_REL_HIT_256_CNT));
		rnr->tcam_srch512_acc += readl(tcam_ctrl_reg(rnr, TCAM_REL_SRCH_512_CNT));
		rnr->tcam_hit512_acc  += readl(tcam_ctrl_reg(rnr, TCAM_REL_HIT_512_CNT));
		*hw_hits_out = rnr->tcam_hit256_acc + rnr->tcam_hit512_acc;
		spin_unlock_irqrestore(&rnr->tcam_lock, flags);
	}
	bcm6856_xrdp_get_tcam_stats(&fp_hits, NULL, NULL, NULL, NULL);
	*fp_hits_out = fp_hits;
}

static void bcm6858_q13_sync_drops_xrdp_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3 = bcm6858_q3_state(rnr);
	char pats[Q13_MAX_RULES][56];
	u8 lens[Q13_MAX_RULES];
	u32 i, cnt = 0;

	for (i = 0; i < Q13_MAX_RULES; i++) {
		const struct bcm6858_q3_nf_rule *rule = &q3->nf_rules[i];

		if (rule->valid && rule->action == Q13_ACT_DROP &&
		    rule->pat_len > 0U) {
			u8 plen = min_t(u8, rule->pat_len, Q13_RULE_PAT_MAX);

			lens[cnt] = plen;
			memcpy(pats[cnt], rule->pat, plen);
			pats[cnt][plen] = '\0';
			cnt++;
		}
	}
	bcm6858_xrdp_sync_netflow_drops((const char (*)[56])pats, lens, cnt);
}

static int bcm6858_q3_start_netflow_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;
	u32 i;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;

	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	/* Detach XRDP producer and reset Q13_IN_RING before starting Core 13 */
	bcm6858_xrdp_set_netflow_core(false, NULL, NULL);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, Q13_WMB_CONS_IDX, 0U);
	for (i = 0; i < 32U; i++)
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW,
			      Q13_WMB_IN_RING + (i << 6), 0U);

	for (i = 0; i < Q13_MAX_RULES; i++)
		bcm6858_q13_sync_rule_sram_locked(rnr, i);

	rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_CFG0,
		      bcm6858_q13_count_rules(q3));
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_CFG1,
		      rnr->soc->tcam_max_entries);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_DONE_SEQ, 0U);
	wmb();

	rnr->cores[BCM6858_Q3_CORE_NETFLOW].role = BCM6858_ROLE_NETFLOW_FILTER;
	writel(rnr->soc->rnr_ctrl_run,
	       rnr_core_regs(rnr, BCM6858_Q3_CORE_NETFLOW) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);

	bcm6858_q3_wake_and_wait_locked(rnr, BCM6858_Q3_CORE_NETFLOW, 500U);

	/* Wire live XRDP RX/TX NetFlow + DNS/SNI drop feed into Core 13 */
	bcm6858_xrdp_set_netflow_core(
		true,
		rnr_worker_slice(rnr, BCM6858_Q3_CORE_NETFLOW) +
			BCM6856_RNR_SLICE_MEM_OFF,
		rnr_core_regs(rnr, BCM6858_Q3_CORE_NETFLOW) + RNR_CPU_WAKEUP);
	bcm6858_q13_sync_drops_xrdp_locked(rnr);
	return 0;
}

static ssize_t netflow_status_show(struct kobject *kobj,
				   struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	u64 tcam_hw_hits = 0;
	u32 fp_tcam_hits = 0;
	u32 pkts = 0, ops = 0, faults = 0;
	u32 sram_tcam_hits = 0, dns_hits = 0, sni_hits = 0, blocked = 0;
	u32 sram_active_flows = 0, sram_flow_cnt = 0;
	u32 dns_rules, active_flows, tcam_hits, i, fidx = 0;
	bool active;
	ssize_t len = 0;

	if (!bcm6858_q3_is_supported(rnr))
		return sysfs_emit(buf, "active=0 supported=0\n");

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);
	active = bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_NETFLOW,
					BCM6858_ROLE_NETFLOW_FILTER);

	bcm6858_q13_sample_tcam_hits(rnr, &tcam_hw_hits, &fp_tcam_hits);

	if (active) {
		pkts = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_PKTS);
		ops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_OPS);
		faults = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_FAULTS);
		sram_tcam_hits = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_STAT(0));
		dns_hits = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_STAT(1));
		sni_hits = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_STAT(2));
		blocked = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_STAT(3));
		sram_active_flows = rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_STAT(4));

		/* Pull live rule hit counters from Core 13 SRAM */
		for (i = 0; i < Q13_MAX_RULES; i++) {
			if (q3->nf_rules[i].valid) {
				u32 off = Q13_WMB_RULES_TBL + i * Q13_RULE_STRIDE;

				q3->nf_rules[i].hits =
					rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW,
						     off + 4U);
			}
		}

		/* Count populated NetFlow records in Core 13 Q13_FLOW_TBL */
		for (i = 0; i < Q13_MAX_FLOWS; i++) {
			u32 off = Q13_WMB_FLOW_TBL + i * Q13_FLOW_STRIDE;

			if (rnr_wmb_read(rnr, BCM6858_Q3_CORE_NETFLOW, off) & BIT(31))
				sram_flow_cnt++;
		}
	}

	dns_rules = bcm6858_q13_count_rules(q3);
	tcam_hits = sram_tcam_hits + (u32)tcam_hw_hits + fp_tcam_hits;
	active_flows = sram_flow_cnt ? max(sram_flow_cnt, sram_active_flows) :
		       rnr->active_flows;

	len += sysfs_emit_at(buf, len,
			     "active=%u core=13 role=hw_netflow_filter tcam_cap=%u "
			     "dns_rules=%u active_flows=%u pkts=%u ops=%u tcam_hits=%u "
			     "dns_hits=%u sni_hits=%u blocked=%u faults=%u\n",
			     active ? 1U : 0U, rnr->soc->tcam_max_entries,
			     dns_rules, active_flows, pkts, ops, tcam_hits,
			     dns_hits, sni_hits, blocked, faults);

	for (i = 0; i < Q13_MAX_RULES && len < PAGE_SIZE - 140; i++) {
		const struct bcm6858_q3_nf_rule *rule = &q3->nf_rules[i];

		if (!rule->valid)
			continue;
		len += sysfs_emit_at(buf, len,
				     "rule id=%u action=%s hits=%u pat=%s\n",
				     i, bcm6858_q13_action_name(rule->action),
				     rule->hits, rule->pat);
	}

	if (active && sram_flow_cnt > 0U) {
		for (i = 0; i < Q13_MAX_FLOWS && fidx < Q13_SHOW_FLOWS_MAX &&
		     len < PAGE_SIZE - 140; i++) {
			u8 raw[Q13_FLOW_STRIDE];
			u32 w0, sip, dip, ports, fpkts, fbytes;
			__be32 saddr4, daddr4;
			u8 proto;

			rnr_wmb_read_bytes(rnr, BCM6858_Q3_CORE_NETFLOW,
					   Q13_WMB_FLOW_TBL + i * Q13_FLOW_STRIDE,
					   raw, sizeof(raw));
			w0 = get_unaligned_be32(raw + 0U);
			if (!(w0 & BIT(31)))
				continue;
			proto = (u8)((w0 >> 16) & 0xffU);
			sip = get_unaligned_be32(raw + 4U);
			dip = get_unaligned_be32(raw + 8U);
			ports = get_unaligned_be32(raw + 12U);
			fpkts = get_unaligned_be32(raw + 16U);
			fbytes = get_unaligned_be32(raw + 20U);
			saddr4 = htonl(sip);
			daddr4 = htonl(dip);

			len += sysfs_emit_at(buf, len,
					     "flow idx=%u proto=%u src=%pI4:%u dst=%pI4:%u pkts=%u bytes=%u\n",
					     fidx, proto,
					     &saddr4, (ports >> 16) & 0xffffU,
					     &daddr4, ports & 0xffffU,
					     fpkts, fbytes);
			fidx++;
		}
	} else {
		/* Fallback: surface live hardware NATC flows from rnr->flow_ht */
		struct rhashtable_iter iter;
		struct bcm6856_flow_entry *e;

		rhashtable_walk_enter(&rnr->flow_ht, &iter);
		rhashtable_walk_start(&iter);
		while ((e = rhashtable_walk_next(&iter)) != NULL &&
		       fidx < Q13_SHOW_FLOWS_MAX && len < PAGE_SIZE - 160) {
			if (IS_ERR(e))
				continue;
			if (e->is_ipv6) {
				len += sysfs_emit_at(buf, len,
						     "flow idx=%u proto=%u src=[%pI6c]:%u dst=[%pI6c]:%u pkts=%u bytes=%u\n",
						     fidx, e->ip_proto,
						     &e->saddr6, ntohs(e->sport),
						     &e->daddr6, ntohs(e->dport),
						     (u32)e->last_stats.packets,
						     (u32)e->last_stats.bytes);
			} else {
				len += sysfs_emit_at(buf, len,
						     "flow idx=%u proto=%u src=%pI4:%u dst=%pI4:%u pkts=%u bytes=%u\n",
						     fidx, e->ip_proto,
						     &e->saddr4, ntohs(e->sport),
						     &e->daddr4, ntohs(e->dport),
						     (u32)e->last_stats.packets,
						     (u32)e->last_stats.bytes);
			}
			fidx++;
		}
		rhashtable_walk_stop(&iter);
		rhashtable_walk_exit(&iter);
	}

	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t netflow_status_store(struct kobject *kobj,
				    struct kobj_attribute *attr,
				    const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	char kbuf[128], cmd[16], act_str[16], dom[56];
	char *p;
	u32 id, i;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	if (!strcmp(p, "clear")) {
		bool active = bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_NETFLOW,
						     BCM6858_ROLE_NETFLOW_FILTER);

		memset(q3->nf_rules, 0, sizeof(q3->nf_rules));
		if (active) {
			for (i = 0; i < Q13_MAX_RULES; i++)
				bcm6858_q13_sync_rule_sram_locked(rnr, i);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_CFG0, 0U);
			wmb();
			bcm6858_q13_sync_drops_xrdp_locked(rnr);
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (sscanf(p, "%15s %u", cmd, &id) == 2 && !strcmp(cmd, "del")) {
		if (id >= Q13_MAX_RULES) {
			mutex_unlock(&rnr->lock);
			return -EINVAL;
		}
		memset(&q3->nf_rules[id], 0, sizeof(q3->nf_rules[id]));
		if (bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_NETFLOW,
					   BCM6858_ROLE_NETFLOW_FILTER)) {
			bcm6858_q13_sync_rule_sram_locked(rnr, id);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_CFG0,
				      bcm6858_q13_count_rules(q3));
			wmb();
			bcm6858_q13_sync_drops_xrdp_locked(rnr);
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (sscanf(p, "%15s %15s %54s", cmd, act_str, dom) == 3 &&
	    !strcmp(cmd, "add")) {
		size_t n = strlen(dom);
		u8 act;
		int slot = -1;

		if (!strcmp(act_str, "drop"))
			act = Q13_ACT_DROP;
		else if (!strcmp(act_str, "mark"))
			act = Q13_ACT_MARK;
		else if (!strcmp(act_str, "audit"))
			act = Q13_ACT_AUDIT;
		else {
			mutex_unlock(&rnr->lock);
			return -EINVAL;
		}

		if (n == 0 || n > Q13_RULE_PAT_MAX) {
			mutex_unlock(&rnr->lock);
			return -EINVAL;
		}
		for (i = 0; i < n; i++) {
			unsigned char ch = (unsigned char)dom[i];

			if (!isprint(ch) || isspace(ch)) {
				mutex_unlock(&rnr->lock);
				return -EINVAL;
			}
			if (ch >= 'A' && ch <= 'Z')
				dom[i] = (char)(ch + ('a' - 'A'));
		}

		/* Update existing matching domain in place, else allocate first free slot */
		for (i = 0; i < Q13_MAX_RULES; i++) {
			if (q3->nf_rules[i].valid && !strcmp(q3->nf_rules[i].pat, dom)) {
				slot = (int)i;
				break;
			}
		}
		if (slot < 0) {
			for (i = 0; i < Q13_MAX_RULES; i++) {
				if (!q3->nf_rules[i].valid) {
					slot = (int)i;
					break;
				}
			}
		}
		if (slot < 0) {
			mutex_unlock(&rnr->lock);
			return -ENOSPC;
		}

		q3->nf_rules[slot].valid = true;
		q3->nf_rules[slot].action = act;
		q3->nf_rules[slot].pat_len = (u8)n;
		strscpy(q3->nf_rules[slot].pat, dom, sizeof(q3->nf_rules[slot].pat));

		if (bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_NETFLOW,
					   BCM6858_ROLE_NETFLOW_FILTER)) {
			bcm6858_q13_sync_rule_sram_locked(rnr, (u32)slot);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_NETFLOW, RNR_WMB_CFG0,
				      bcm6858_q13_count_rules(q3));
			wmb();
			bcm6858_q13_sync_drops_xrdp_locked(rnr);
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	mutex_unlock(&rnr->lock);
	return -EINVAL;
}

/* =========================================================================
 * Core 14 (Role 16): hw_tap_burst — 64 KiB DDR HW Tap (.pcap) + 1ms Burst
 * ========================================================================= */

static inline u32 bcm6858_q14_build_cfg1(const struct bcm6858_quad3_state *q3)
{
	return ((q3->tap_port_mask & 0xffffU) << 8) | (q3->tap_en ? 1U : 0U);
}

static void bcm6858_q14_write_cfg_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3 = bcm6858_q3_state(rnr);
	u32 ddr_pa = (q3->tap_ring_va && q3->tap_ring_pa <= 0xffffffffULL) ?
		     (u32)q3->tap_ring_pa : 0U;
	u32 cfg1 = bcm6858_q14_build_cfg1(q3);

	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG0, ddr_pa);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG1, cfg1);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG2,
		      q3->burst_thresh_mbps);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG3,
		      (u32)ktime_to_ms(ktime_get_boottime()));
	wmb();
}

static int bcm6858_q3_start_hw_tap_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;
	u32 i;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;

	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	/* Detach XRDP producer and reset Q14_IN_RING before starting Core 14 */
	bcm6858_xrdp_set_hw_tap_core(false, NULL, NULL, 0U);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_CONS_IDX, 0U);
	for (i = 0; i < 16U; i++)
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP,
			      Q14_WMB_IN_RING + (i << 8), 0U);

	if (!q3->tap_ring_va && rnr->dev) {
		q3->tap_ring_va = dma_alloc_coherent(rnr->dev, Q14_TAP_RING_BYTES,
						     &q3->tap_ring_pa, GFP_KERNEL);
		if (!q3->tap_ring_va)
			dev_warn(rnr->dev,
				 "Core 14 hw_tap 64 KiB DDR ring alloc failed\n");
	}
	if (q3->tap_ring_va) {
		memset(q3->tap_ring_va, 0, Q14_TAP_RING_BYTES);
		dma_wmb();
	}

	bcm6858_q14_write_cfg_locked(rnr);
	rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_DONE_SEQ, 0U);
	wmb();

	rnr->cores[BCM6858_Q3_CORE_HW_TAP].role = BCM6858_ROLE_HW_TAP;
	writel(rnr->soc->rnr_ctrl_run,
	       rnr_core_regs(rnr, BCM6858_Q3_CORE_HW_TAP) + RNR_GLOBAL_CTRL);
	wmb();
	udelay(10);

	bcm6858_q3_wake_and_wait_locked(rnr, BCM6858_Q3_CORE_HW_TAP, 500U);

	/* Wire live XRDP RX/TX PCAP + 1ms microburst feed into Core 14 */
	bcm6858_xrdp_set_hw_tap_core(
		true,
		rnr_worker_slice(rnr, BCM6858_Q3_CORE_HW_TAP) +
			BCM6856_RNR_SLICE_MEM_OFF,
		rnr_core_regs(rnr, BCM6858_Q3_CORE_HW_TAP) + RNR_CPU_WAKEUP,
		bcm6858_q14_build_cfg1(q3));
	return 0;
}

static ssize_t hw_tap_status_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	u32 captured = 0, ring_drops = 0, ops = 0, faults = 0;
	u32 cur_kbps = 0, peak_kbps = 0, cur_pps = 0, peak_pps = 0, events = 0;
	bool active;
	ssize_t len = 0;
	u32 i;

	if (!bcm6858_q3_is_supported(rnr))
		return sysfs_emit(buf, "active=0 supported=0\n");

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);
	active = bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_HW_TAP,
					BCM6858_ROLE_HW_TAP);

	if (active) {
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG3,
			      (u32)ktime_to_ms(ktime_get_boottime()));
		captured = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_PKTS);
		ops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_OPS);
		faults = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_FAULTS);
		ring_drops = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(0));
		cur_kbps = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(1));
		peak_kbps = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(2));
		cur_pps = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(3));
		peak_pps = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(4));
		events = rnr_wmb_read(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_STAT(5));
	}

	len += sysfs_emit_at(buf, len,
			     "active=%u core=14 role=hw_tap_burst tap_en=%u port_mask=0x%02x "
			     "snaplen=%u ring_slots=%u captured=%u ring_drops=%u ops=%u "
			     "burst_cur_kbps=%u burst_peak_kbps=%u burst_cur_pps=%u "
			     "burst_peak_pps=%u burst_events=%u burst_thresh_mbps=%u faults=%u\n",
			     active ? 1U : 0U, q3->tap_en ? 1U : 0U,
			     q3->tap_port_mask, Q14_TAP_SNAPLEN, Q14_TAP_RING_SLOTS,
			     captured, ring_drops, ops,
			     cur_kbps, peak_kbps, cur_pps, peak_pps,
			     events, q3->burst_thresh_mbps, faults);

	if (active) {
		for (i = 0; i < Q14_BURST_HIST_SLOTS && len < PAGE_SIZE - 96; i++) {
			u8 raw[Q14_BURST_HIST_STRIDE];
			u32 h_kbps, h_pps, h_port, h_ts;

			rnr_wmb_read_bytes(rnr, BCM6858_Q3_CORE_HW_TAP,
					   Q14_WMB_BURST_HIST + i * Q14_BURST_HIST_STRIDE,
					   raw, sizeof(raw));
			h_kbps = get_unaligned_be32(raw + 0U);
			h_pps = get_unaligned_be32(raw + 4U);
			h_port = get_unaligned_be32(raw + 8U);
			h_ts = get_unaligned_be32(raw + 12U);
			if (!h_kbps && !h_pps && !h_ts)
				continue;
			len += sysfs_emit_at(buf, len,
					     "burst idx=%u kbps=%u pps=%u port=%u ts_ms=%u\n",
					     i, h_kbps, h_pps, h_port, h_ts);
		}
	}

	mutex_unlock(&rnr->lock);
	return len;
}

static ssize_t hw_tap_status_store(struct kobject *kobj,
				   struct kobj_attribute *attr,
				   const char *buf, size_t count)
{
	struct bcm6856_rnr_dev *rnr = g_bcm6856_rnr;
	struct bcm6858_quad3_state *q3;
	char kbuf[96], cmd[16], arg[32];
	char *p;
	u32 val;
	int ret = 0;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;
	if (count >= sizeof(kbuf))
		return -E2BIG;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	if (!strcmp(p, "clear")) {
		bool active = bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_HW_TAP,
						     BCM6858_ROLE_HW_TAP);
		u8 zero[Q14_BURST_HIST_STRIDE] = {};
		u32 i;

		if (active) {
			void __iomem *regs = rnr_core_regs(rnr, BCM6858_Q3_CORE_HW_TAP);
			int tries;

			/* Pause XRDP feed & gate tap_en while wiping ring + counters */
			bcm6858_xrdp_set_hw_tap_core(false, NULL, NULL, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG1,
				      (q3->tap_port_mask & 0xffffU) << 8);
			wmb();
			for (tries = 0; tries < 50; tries++) {
				if (readl(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK)
					break;
				udelay(10);
			}
		}

		if (q3->tap_ring_va) {
			memset(q3->tap_ring_va, 0, Q14_TAP_RING_BYTES);
			dma_wmb();
		}

		if (active) {
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_CONS_IDX, 0U);
			for (i = 0; i < 16U; i++)
				rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP,
					      Q14_WMB_IN_RING + (i << 8), 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_PKTS, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_FAULTS, 0U);
			for (i = 0; i < 10U; i++)
				rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP,
					      RNR_WMB_STAT(i), 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_HIST_HEAD, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_WIN_MS, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_WIN_BYTES, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_WIN_PKTS, 0U);
			rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, Q14_WMB_WIN_TRIG, 0U);
			for (i = 0; i < Q14_BURST_HIST_SLOTS; i++)
				rnr_wmb_write_bytes(rnr, BCM6858_Q3_CORE_HW_TAP,
						    Q14_WMB_BURST_HIST +
						    i * Q14_BURST_HIST_STRIDE,
						    zero, sizeof(zero));
			bcm6858_q14_write_cfg_locked(rnr);
			bcm6858_xrdp_set_hw_tap_core(
				true,
				rnr_worker_slice(rnr, BCM6858_Q3_CORE_HW_TAP) +
					BCM6856_RNR_SLICE_MEM_OFF,
				rnr_core_regs(rnr, BCM6858_Q3_CORE_HW_TAP) +
					RNR_CPU_WAKEUP,
				bcm6858_q14_build_cfg1(q3));
		}
		mutex_unlock(&rnr->lock);
		return count;
	}

	if (sscanf(p, "%15s %31s", cmd, arg) != 2) {
		mutex_unlock(&rnr->lock);
		return -EINVAL;
	}

	if (!strcmp(cmd, "enable")) {
		if (kstrtou32(arg, 10, &val) || val > 1U)
			ret = -EINVAL;
		else
			q3->tap_en = (val != 0U);
	} else if (!strcmp(cmd, "mask")) {
		if (kstrtou32(arg, 16, &val))
			ret = -EINVAL;
		else
			q3->tap_port_mask = val & 0xffffU;
	} else if (!strcmp(cmd, "thresh")) {
		if (kstrtou32(arg, 10, &val))
			ret = -EINVAL;
		else
			q3->burst_thresh_mbps = clamp_t(u32, val,
							Q14_MIN_THRESH_MBPS,
							Q14_MAX_THRESH_MBPS);
	} else {
		ret = -EINVAL;
	}

	if (!ret && bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_HW_TAP,
					   BCM6858_ROLE_HW_TAP)) {
		bcm6858_q14_write_cfg_locked(rnr);
		bcm6858_xrdp_set_hw_tap_core(
			true,
			rnr_worker_slice(rnr, BCM6858_Q3_CORE_HW_TAP) +
				BCM6856_RNR_SLICE_MEM_OFF,
			rnr_core_regs(rnr, BCM6858_Q3_CORE_HW_TAP) +
				RNR_CPU_WAKEUP,
			bcm6858_q14_build_cfg1(q3));
	}

	mutex_unlock(&rnr->lock);
	return ret ? ret : count;
}

/* =========================================================================
 * Debugfs Binary PCAP Export: /sys/kernel/debug/bcm6856_rnr/hw_tap.pcap
 *   Standard libpcap v2.4 LE global header (24B) + chronological packet records
 * ========================================================================= */

struct bcm6858_pcap_global_hdr {
	__le32 magic_number;
	__le16 version_major;
	__le16 version_minor;
	__le32 thiszone;
	__le32 sigfigs;
	__le32 snaplen;
	__le32 network;
} __packed;

struct bcm6858_pcap_rec_hdr {
	__le32 ts_sec;
	__le32 ts_usec;
	__le32 incl_len;
	__le32 orig_len;
} __packed;

struct bcm6858_pcap_slot_ref {
	u32 seq;
	u16 slot;
	u8 caplen;
	u16 origlen;
	u32 ts_ms;
};

struct bcm6858_pcap_snap {
	size_t len;
	u8 *buf;
};

static int bcm6858_hw_tap_pcap_open(struct inode *inode, struct file *file)
{
	struct bcm6856_rnr_dev *rnr = inode->i_private;
	struct bcm6858_quad3_state *q3;
	struct bcm6858_pcap_snap *snap;
	struct bcm6858_pcap_slot_ref *refs;
	struct bcm6858_pcap_global_hdr ghdr;
	size_t max_bytes = sizeof(ghdr) +
			   Q14_TAP_RING_SLOTS * (sizeof(struct bcm6858_pcap_rec_hdr) +
						 Q14_TAP_SNAPLEN);
	u32 nvalid = 0, i, j;

	if (!bcm6858_q3_is_supported(rnr))
		return -EOPNOTSUPP;

	snap = kzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return -ENOMEM;

	snap->buf = kvmalloc(max_bytes, GFP_KERNEL);
	if (!snap->buf) {
		kfree(snap);
		return -ENOMEM;
	}

	refs = kmalloc_array(Q14_TAP_RING_SLOTS, sizeof(*refs), GFP_KERNEL);
	if (!refs) {
		kvfree(snap->buf);
		kfree(snap);
		return -ENOMEM;
	}

	/* Always emit valid 24-byte libpcap v2.4 LE global header (even when 0 pkts) */
	ghdr.magic_number = cpu_to_le32(Q14_PCAP_MAGIC_LE);
	ghdr.version_major = cpu_to_le16(2U);
	ghdr.version_minor = cpu_to_le16(4U);
	ghdr.thiszone = cpu_to_le32(0U);
	ghdr.sigfigs = cpu_to_le32(0U);
	ghdr.snaplen = cpu_to_le32(Q14_TAP_SLOT_BYTES);
	ghdr.network = cpu_to_le32(Q14_PCAP_LINKTYPE_ETH);
	memcpy(snap->buf, &ghdr, sizeof(ghdr));
	snap->len = sizeof(ghdr);

	mutex_lock(&rnr->lock);
	q3 = bcm6858_q3_state(rnr);
	if (q3->tap_ring_va) {
		const u8 *ring = (const u8 *)q3->tap_ring_va;

		dma_rmb();
		for (i = 0; i < Q14_TAP_RING_SLOTS; i++) {
			const u8 *slot = ring + i * Q14_TAP_SLOT_BYTES;
			u32 magic = get_unaligned_be32(slot + 0U);
			u32 seq = get_unaligned_be32(slot + 4U);
			u32 ts_ms = get_unaligned_be32(slot + 8U);
			u32 meta = get_unaligned_be32(slot + 12U);
			u8 caplen = (u8)((meta >> 16) & 0xffU);
			u16 origlen = (u16)(meta & 0xffffU);

			if (magic != Q14_TAP_MAGIC || seq == 0U ||
			    caplen == 0U || caplen > Q14_TAP_SNAPLEN)
				continue;

			refs[nvalid].seq = seq;
			refs[nvalid].slot = (u16)i;
			refs[nvalid].caplen = caplen;
			refs[nvalid].origlen = max_t(u16, origlen, caplen);
			refs[nvalid].ts_ms = ts_ms;
			nvalid++;
		}

		/* Sort valid ring slots chronologically by monotonic seq */
		for (i = 1U; i < nvalid; i++) {
			struct bcm6858_pcap_slot_ref key = refs[i];

			j = i;
			while (j > 0U && (s32)(refs[j - 1U].seq - key.seq) > 0) {
				refs[j] = refs[j - 1U];
				j--;
			}
			refs[j] = key;
		}

		for (i = 0; i < nvalid; i++) {
			const u8 *slot = ring + (size_t)refs[i].slot * Q14_TAP_SLOT_BYTES;
			struct bcm6858_pcap_rec_hdr rhdr;
			size_t need = sizeof(rhdr) + refs[i].caplen;

			if (snap->len + need > max_bytes)
				break;
			rhdr.ts_sec = cpu_to_le32(refs[i].ts_ms / 1000U);
			rhdr.ts_usec = cpu_to_le32((refs[i].ts_ms % 1000U) * 1000U);
			rhdr.incl_len = cpu_to_le32(refs[i].caplen);
			rhdr.orig_len = cpu_to_le32(refs[i].origlen);
			memcpy(snap->buf + snap->len, &rhdr, sizeof(rhdr));
			snap->len += sizeof(rhdr);
			memcpy(snap->buf + snap->len, slot + 16U, refs[i].caplen);
			snap->len += refs[i].caplen;
		}
	}
	mutex_unlock(&rnr->lock);

	kfree(refs);
	file->private_data = snap;
	return 0;
}

static ssize_t bcm6858_hw_tap_pcap_read(struct file *file, char __user *ubuf,
					size_t count, loff_t *ppos)
{
	struct bcm6858_pcap_snap *snap = file->private_data;

	if (!snap || !snap->buf)
		return 0;
	return simple_read_from_buffer(ubuf, count, ppos, snap->buf, snap->len);
}

static int bcm6858_hw_tap_pcap_release(struct inode *inode, struct file *file)
{
	struct bcm6858_pcap_snap *snap = file->private_data;

	if (snap) {
		kvfree(snap->buf);
		kfree(snap);
		file->private_data = NULL;
	}
	return 0;
}

static const struct file_operations bcm6858_hw_tap_pcap_fops = {
	.owner = THIS_MODULE,
	.open = bcm6858_hw_tap_pcap_open,
	.read = bcm6858_hw_tap_pcap_read,
	.llseek = default_llseek,
	.release = bcm6858_hw_tap_pcap_release,
};

/* =========================================================================
 * Quad 3 Lifecycle: bcm6858_q3_init() / bcm6858_q3_exit()
 * ========================================================================= */

static int bcm6858_q3_init(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;

	if (!rnr)
		return -EINVAL;

	q3 = bcm6858_q3_state(rnr);
	memset(q3, 0, sizeof(*q3));
	bcm6858_q3_ensure_defaults(q3);

	/* Strictly no-op on BCM68560_B1 (tianyi_tewa_1108v) */
	if (!bcm6858_q3_is_supported(rnr))
		return 0;

	/* Zero uninitialized power-on QM counter SRAMs while QM is idle */
	if (bcm6858_q12_qm_hw_ready(rnr) &&
	    readl(rnr->qm + QM_ENABLE_CTRL) == 0U) {
		u32 q, nq = min_t(u32, rnr->soc->qm_queues, BCM6858_QM_QUEUES);

		for (q = 0; q < nq; q++) {
			writel_relaxed(0U, rnr->qm + QM_TOTAL_VALID_CNT(q));
			writel_relaxed(0U, rnr->qm + QM_TOTAL_VALID_CNT(q) + 4U);
			writel_relaxed(0U, rnr->qm + QM_DROP_CNT(q));
		}
		wmb();
	}

	q3->tap_ring_va = dma_alloc_coherent(rnr->dev, Q14_TAP_RING_BYTES,
					     &q3->tap_ring_pa, GFP_KERNEL);
	if (q3->tap_ring_va) {
		memset(q3->tap_ring_va, 0, Q14_TAP_RING_BYTES);
		dma_wmb();
	} else {
		dev_warn(rnr->dev,
			 "BCM68580 Quad 3 Core 14 64 KiB hw_tap DDR ring alloc failed\n");
	}

	if (!IS_ERR_OR_NULL(rnr->debugfs_dir))
		debugfs_create_file("hw_tap.pcap", 0444, rnr->debugfs_dir, rnr,
				    &bcm6858_hw_tap_pcap_fops);

	return 0;
}

static void bcm6858_q3_prof_tick_locked(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;

	if (!bcm6858_q3_is_supported(rnr))
		return;

	q3 = bcm6858_q3_state(rnr);
	bcm6858_q3_ensure_defaults(q3);

	/* Periodic non-blocking wake for Core 12 QM 288-queue AQM telemetry */
	if (bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_QM_AQM,
				   BCM6858_ROLE_QM_AQM)) {
		void __iomem *regs = rnr_core_regs(rnr, BCM6858_Q3_CORE_QM_AQM);

		if ((readl_relaxed(regs + RNR_GLOBAL_CTRL) & RNR_GLOBAL_CTRL_EN) &&
		    (readl_relaxed(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK))
			writel_relaxed(0U, regs + RNR_CPU_WAKEUP);
	}

	/* Keep Core 14 timestamp fresh & feed Core 10 10G fastpath byte deltas */
	if (bcm6858_q3_core_active(rnr, BCM6858_Q3_CORE_HW_TAP,
				   BCM6858_ROLE_HW_TAP)) {
		rnr_wmb_write(rnr, BCM6858_Q3_CORE_HW_TAP, RNR_WMB_CFG3,
			      (u32)ktime_to_ms(ktime_get_boottime()));

		if (bcm6858_q3_core_active(rnr, 10U, BCM6858_ROLE_FP_10G)) {
			u32 cur_eth3 = rnr_wmb_read(rnr, 10U, RNR_WMB_STAT(2));
			u32 cur_pon0 = rnr_wmb_read(rnr, 10U, RNR_WMB_STAT(3));

			if (q3->fp10g_burst_inited) {
				u32 d_eth3 = cur_eth3 - q3->last_fp10g_eth3_bytes;
				u32 d_pon0 = cur_pon0 - q3->last_fp10g_pon0_bytes;

				if (d_eth3 > 0U)
					bcm6858_xrdp_push_hw_tap_burst(4U, d_eth3);
				if (d_pon0 > 0U)
					bcm6858_xrdp_push_hw_tap_burst(6U, d_pon0);
			}
			q3->last_fp10g_eth3_bytes = cur_eth3;
			q3->last_fp10g_pon0_bytes = cur_pon0;
			q3->fp10g_burst_inited = true;
		}
	}
}

static void bcm6858_q3_exit(struct bcm6856_rnr_dev *rnr)
{
	struct bcm6858_quad3_state *q3;

	if (!bcm6858_q3_is_supported(rnr))
		return;

	bcm6858_xrdp_set_netflow_core(false, NULL, NULL);
	bcm6858_xrdp_set_hw_tap_core(false, NULL, NULL, 0U);

	q3 = bcm6858_q3_state(rnr);
	if (q3->tap_ring_va) {
		dma_free_coherent(rnr->dev, Q14_TAP_RING_BYTES,
				  q3->tap_ring_va, q3->tap_ring_pa);
		q3->tap_ring_va = NULL;
		q3->tap_ring_pa = 0;
	}
	q3->initialized = false;
}

#endif /* _BCM6858_QUAD3_ENGINE_IMPL_ */
#endif /* BCM6858_QUAD3_TYPES_ONLY */
