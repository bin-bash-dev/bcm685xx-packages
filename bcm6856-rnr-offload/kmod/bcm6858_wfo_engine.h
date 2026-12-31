/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * BCM68580 Rev B0 Dual BCM43684 Wi-Fi 6 Hardware Offload (WFO) Kernel Engine.
 *
 * Modular header intended to be included by bcm6856_natc.c (after
 * rnr_wmb_read/rnr_wmb_write and bcm6856_worker_set_role_locked).
 *
 * Architecture:
 *   - Radio 0 (pcie0, 5 GHz) -> Runner Core 8 (BCM6858_ROLE_WFO_5G)
 *   - Radio 1 (pcie2, 2.4 GHz) -> Runner Core 9 (BCM6858_ROLE_WFO_2G)
 *   - D2H CONTROL_COMPLETE (Ring 2) stays permanently on CPU MSI.
 *   - D2H TX_COMPLETE (Ring 3) and RX_COMPLETE (Ring 4) soft-doorbells are
 *     redirected to Core 8/9 CFG_CPU_WAKEUP when WFO is enabled and cleanly
 *     restored to CPU MSI on disable.
 *   - Hardware FPM Pool 2 (2048B, 512B chunks at rnr->fpm + 0x0208) supplies
 *     zero-collision packets tagged with pktid = BIT(31) | fpm_idx.
 *   - Coherent DDR TX Inject Ring (64 x 64B = 4 KiB) + RX Slowpath Ring
 *     (64 x 2048B = 128 KiB) per radio bridge ARM64 and Runner Core 8/9.
 */

#ifndef _BCM6858_WFO_ENGINE_H_
#define _BCM6858_WFO_ENGINE_H_

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/etherdevice.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/of_reserved_mem.h>
#include <net/checksum.h>

/* -------------------------------------------------------------------------
 * Shared Runner Core 8 / Core 9 SRAM Layout (synced with rnr_wfo_roles.inc)
 * ------------------------------------------------------------------------- */
#define WFO_SRAM_CFG_BASE		0x0080U
#define WFO_SRAM_ACTIVE			0x0080U
#define WFO_SRAM_BAR0_PA		0x0084U
#define WFO_SRAM_MB2_OFF		0x0088U
#define WFO_SRAM_DB1_2_OFF		0x008cU
#define WFO_SRAM_FPM_BASE_PA		0x0090U
#define WFO_SRAM_DMA_IDX_SZ		0x0094U
#define WFO_SRAM_TXINJ_PA		0x0098U
#define WFO_SRAM_TXINJ_CONS		0x009cU
#define WFO_SRAM_RXSLOW_PA		0x00a0U
#define WFO_SRAM_RXSLOW_PROD		0x00a4U
#define WFO_SRAM_R1_BUF_PA		0x00a8U
#define WFO_SRAM_R1_DEPTH		0x00acU
#define WFO_SRAM_R1_WPTR		0x00b0U
#define WFO_SRAM_R1_REFILL_REQ		0x00b4U
#define WFO_SRAM_R3_BUF_PA		0x00b8U
#define WFO_SRAM_R3_WIDX_PA		0x00bcU
#define WFO_SRAM_R3_RIDX_PA		0x00c0U
#define WFO_SRAM_R3_DEPTH		0x00c4U
#define WFO_SRAM_R3_RPTR		0x00c8U
#define WFO_SRAM_R4_BUF_PA		0x00ccU
#define WFO_SRAM_R4_WIDX_PA		0x00d0U
#define WFO_SRAM_R4_RIDX_PA		0x00d4U
#define WFO_SRAM_R4_DEPTH		0x00d8U
#define WFO_SRAM_R4_RPTR		0x00dcU
#define WFO_SRAM_FP_TXINJ_PA		0x00f8U
#define WFO_SRAM_FP_TXINJ_CONS		0x00fcU
#define WFO_SRAM_RADIO_ID		0x0100U
#define WFO_SRAM_IPC_DDR_PA		0x0104U
#define WFO_SRAM_US_PROD		0x0108U
#define WFO_SRAM_US_DRYRUN		0x0114U
#define WFO_SRAM_CUR_RX_META		0x0120U
#define WFO_SRAM_CUR_RX_PKTID		0x0124U
#define WFO_SRAM_DMA_US_PD		0x0910U

#define C1_SRAM_WFO_US_PKTS		0x0178U
#define C3_SRAM_WFO_DS_PKTS		0x0264U

#define WFO_SRAM_FR_TBL			0x0200U
#define WFO_SRAM_FR_STRIDE		32U
#define WFO_SRAM_FR_MAX			16U

/* Hardware FPM Pool 2 (2048B = 4 x 512B chunks on BCM68580 @ 0x82a00208) */
#define BCM6858_WFO_FPM_ALLOC_POOL2	0x0208U
#define BCM6858_WFO_FPM_CHUNK_SIZE	512U
#define BCM6858_WFO_FPM_BUF_SIZE	2048U
#define BCM6858_WFO_FPM_HEADROOM	32U	/* 10B pad + 22B DHDHDR before payload */
#define BCM6858_WFO_FPM_IDX_MASK	0x1ffffU

#define BCM6858_WFO_TXINJ_SLOTS		64U
#define BCM6858_WFO_RXSLOW_SLOTS	64U
#define BCM6858_WFO_HOST_RXQ_SLOTS	64U
#define BCM6858_WFO_TX_FLAGS_802_3	0x01U

/* Coherent DDR TX Inject slot (64B, LE32) */
struct bcm6858_wfo_txinj_slot {
	__le32 valid;			/* +0x00: 1=ready for Runner, 0=free */
	__le32 pktid;			/* +0x04: BIT(31) | fpm_idx */
	__le32 fpm_pa;			/* +0x08: 512B-aligned FPM DDR buffer PA */
	__le32 fr_meta;			/* +0x0c: slot[0:7]|ifid[8:12]|prio[16:18]|flags[24:30] */
	__le32 pay_len;			/* +0x10: payload len behind 14B eth hdr */
	__le32 rsvd0;			/* +0x14 */
	u8 eth_hdr[ETH_HLEN];		/* +0x18..+0x25: raw DA+SA+ethertype */
	u8 pad[26];			/* +0x26..+0x3f */
};

/* Coherent DDR RX Slowpath slot (2048B, LE32; valid is Beat 1 last word) */
struct bcm6858_wfo_rxslow_slot {
	__le32 pktid;			/* +0x00: BIT(31) | fpm_idx */
	__le32 meta;			/* +0x04: CWI32 RxComplete word0 */
	__le32 flags;			/* +0x08: 0=zero-copy in FPM DDR, 1=inline */
	__le32 valid;			/* +0x0c: 1=Runner produced, 0=host consumed */
	u8 inline_data[2032];		/* +0x10..+0x7ff */
};

struct bcm6858_wfo_host_rxcpl_item {
	u32 pktid;
	u16 data_len;
	u8 data_off;
	u8 ifid;
	u8 flags;
};

struct bcm6858_wfo_radio_state {
	spinlock_t lock;
	u32 radio_id;
	u32 core;			/* 8 = 5GHz, 9 = 2.4GHz */
	bool enabled;
	bool d2h_redir;

	struct bcm6858_wfo_flowring_desc flowrings[BCM6858_WFO_MAX_FLOWRINGS];
	bool offloaded[BCM6858_WFO_MAX_FLOWRINGS];
	s8 fr_sram_slot[BCM6858_WFO_MAX_FLOWRINGS];
	bool sram_slot_used[WFO_SRAM_FR_MAX];
	u64 fr_tx_pkts[BCM6858_WFO_MAX_FLOWRINGS];

	/* Host <-> Runner coherent DDR rings */
	struct bcm6858_wfo_txinj_slot *txinj_va;
	dma_addr_t txinj_pa;
	u32 txinj_prod;

	/* Core 0 -> Core 3 -> Core 8/9 NATC Fastpath TX ring (64 x 64B) */
	struct bcm6858_wfo_txinj_slot *fp_txinj_va;
	dma_addr_t fp_txinj_pa;

	struct bcm6858_wfo_rxslow_slot *rxslow_va;
	dma_addr_t rxslow_pa;
	u32 rxslow_cons;

	/* Deferred CPU-fallback FPM RxComplete queue (RCU -> workqueue) */
	struct bcm6858_wfo_host_rxcpl_item host_rxq[BCM6858_WFO_HOST_RXQ_SLOTS];
	u32 host_rxq_head;
	u32 host_rxq_tail;
	struct delayed_work rx_work;

	/* Cumulative counters (saved across disable/core reload) */
	u64 tx_pkts;
	u64 tx_drops;
	u64 rx_slow;
	u64 host_txcpl;
	u64 host_rxcpl;
	u64 host_rx_refill;
	u64 saved_rnr_rx_pkts;
	u64 saved_rnr_txcpl;
	u64 saved_rnr_rxcpl;
	u64 saved_rnr_rx_refill;
	u64 saved_rnr_fp_tx;
	u64 saved_rnr_us_natc;
};

struct bcm6858_wfo_engine {
	struct bcm6856_rnr_dev *rnr;
	bool registered;
	bool fpm_pool_ok;
	phys_addr_t fpm_phys;
	size_t fpm_size;
	void *fpm_pool;
	struct bcm6858_wfo_radio_state radio[BCM6858_WFO_MAX_RADIOS];
};

static struct bcm6858_wfo_engine g_wfo_eng;

static inline bool bcm6858_wfo_fpm_hw_ready(struct bcm6856_rnr_dev *rnr)
{
	u32 ctl, stat2;

	if (!rnr || !rnr->fpm || !g_wfo_eng.fpm_pool || !g_wfo_eng.fpm_phys)
		return false;
	ctl = readl_relaxed(rnr->fpm + FPM_CTL);
	if (!(ctl & FPM_CTL_POOL1_EN))
		return false;
	stat2 = readl_relaxed(rnr->fpm + FPM_POOL1_STAT2);
	return (stat2 & FPM_STAT2_TOK_AVAIL_MASK) != 0U;
}

static inline void bcm6858_wfo_fpm_free(struct bcm6856_rnr_dev *rnr,
					u32 fpm_idx, u32 len)
{
	u32 tok;

	if (!rnr || !rnr->fpm)
		return;
	if (!len || len > BCM6858_WFO_FPM_BUF_SIZE)
		len = BCM6858_WFO_FPM_BUF_SIZE;
	tok = BIT(31) |
	      ((fpm_idx & BCM6858_WFO_FPM_IDX_MASK) << 12) |
	      (len & 0xfffU);
	writel_relaxed(tok, rnr->fpm + BCM6858_WFO_FPM_ALLOC_POOL2);
	wmb();
}

static inline int bcm6858_wfo_fpm_alloc(struct bcm6856_rnr_dev *rnr,
					u32 *fpm_idx_out, void **va_out,
					dma_addr_t *pa_out)
{
	u32 raw_tok, fpm_idx;
	size_t fpm_off;

	if (!rnr || !rnr->fpm || !g_wfo_eng.fpm_pool || !g_wfo_eng.fpm_phys)
		return -ENODEV;

	raw_tok = readl_relaxed(rnr->fpm + BCM6858_WFO_FPM_ALLOC_POOL2);
	if (!(raw_tok & BIT(31)))
		return -ENOMEM;

	fpm_idx = (raw_tok >> 12) & BCM6858_WFO_FPM_IDX_MASK;
	fpm_off = (size_t)fpm_idx * BCM6858_WFO_FPM_CHUNK_SIZE;
	if (fpm_off + BCM6858_WFO_FPM_BUF_SIZE > g_wfo_eng.fpm_size) {
		bcm6858_wfo_fpm_free(rnr, fpm_idx, BCM6858_WFO_FPM_BUF_SIZE);
		return -ERANGE;
	}

	*fpm_idx_out = fpm_idx;
	*va_out = (u8 *)g_wfo_eng.fpm_pool + fpm_off;
	*pa_out = (dma_addr_t)(g_wfo_eng.fpm_phys + fpm_off);
	return 0;
}

static bool bcm6858_wfo_ensure_fpm_pool(struct bcm6856_rnr_dev *rnr)
{
	phys_addr_t phys;
	size_t size = SZ_64M;
	struct device_node *np;
	struct reserved_mem *rmem;

	if (!rnr || !rnr->fpm || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return false;

	if (g_wfo_eng.fpm_pool) {
		g_wfo_eng.fpm_pool_ok = bcm6858_wfo_fpm_hw_ready(rnr);
		return g_wfo_eng.fpm_pool_ok;
	}

	phys = bcm6856_xrdp_get_fpm_phys();
	if (!phys || upper_32_bits(phys))
		return false;

	np = of_find_node_by_path("/reserved-memory/fpm");
	if (np) {
		rmem = of_reserved_mem_lookup(np);
		if (rmem && rmem->base == phys && rmem->size >= SZ_32M)
			size = (size_t)rmem->size;
		of_node_put(np);
	}

	g_wfo_eng.fpm_pool = memremap(phys, size, MEMREMAP_WC);
	if (!g_wfo_eng.fpm_pool)
		return false;

	g_wfo_eng.fpm_phys = phys;
	g_wfo_eng.fpm_size = size;
	g_wfo_eng.fpm_pool_ok = bcm6858_wfo_fpm_hw_ready(rnr);
	return g_wfo_eng.fpm_pool_ok;
}

static bool bcm6858_wfo_core_sram_live(struct bcm6856_rnr_dev *rnr, u32 core,
				       u32 radio_id)
{
	u8 want_role = radio_id ? BCM6858_ROLE_WFO_2G : BCM6858_ROLE_WFO_5G;

	if (!rnr || !rnr->rnr_workers || core >= rnr->soc->num_cores)
		return false;
	if (!rnr->cores[core].present || !rnr->cores[core].fw_loaded)
		return false;
	if (rnr->cores[core].role != want_role)
		return false;
	return bcm6856_xrdp_rnr_is_powered(core);
}

static void bcm6858_wfo_sync_ipc_cfg_locked(struct bcm6856_rnr_dev *rnr)
{
	u8 *cfg;
	u32 r0_pa, r1_pa, en_mask = 0;

	if (!rnr || !rnr->ipc_ddr_va || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return;

	cfg = (u8 *)rnr->ipc_ddr_va + BCM6858_IPC_WFO_CFG_OFF;
	r0_pa = (READ_ONCE(g_wfo_eng.radio[0].enabled) &&
		 g_wfo_eng.radio[0].fp_txinj_pa) ?
		(u32)g_wfo_eng.radio[0].fp_txinj_pa : 0U;
	r1_pa = (READ_ONCE(g_wfo_eng.radio[1].enabled) &&
		 g_wfo_eng.radio[1].fp_txinj_pa) ?
		(u32)g_wfo_eng.radio[1].fp_txinj_pa : 0U;
	if (r0_pa)
		en_mask |= BIT(0);
	if (r1_pa)
		en_mask |= BIT(1);

	put_unaligned_be32(g_wfo_eng.fpm_pool_ok ? (u32)g_wfo_eng.fpm_phys : 0U,
			   cfg + 0x00U);
	put_unaligned_be32(r0_pa, cfg + 0x04U);
	put_unaligned_be32(r1_pa, cfg + 0x08U);
	put_unaligned_be32(0U, cfg + 0x0cU);
	/* cfg + 0x10 is maintained by bcm6858_xrdp (pon_def_flow<<8 | tcont) */
	put_unaligned_be32(en_mask, cfg + 0x14U);
	dma_wmb();
}

static void bcm6858_wfo_sync_smac_mirror(struct bcm6856_rnr_dev *rnr,
					 u8 smac_idx, const u8 *mac)
{
	u8 *dst;

	if (!rnr || !rnr->ipc_ddr_va || !mac || smac_idx >= 8U ||
	    rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return;
	dst = (u8 *)rnr->ipc_ddr_va + BCM6858_IPC_WFO_CFG_OFF + 0x40U +
	      (u32)smac_idx * 8U;
	memcpy(dst, mac, ETH_ALEN);
	dst[6] = 0;
	dst[7] = 0;
	dma_wmb();
}

static int bcm6858_wfo_lookup_egress_sta(u32 radio_id, const u8 *dmac,
					 u8 *fr_slot_out, u8 *ifidx_out)
{
	struct bcm6858_wfo_radio_state *rs;
	unsigned long flags;
	u32 f;

	if (radio_id >= BCM6858_WFO_MAX_RADIOS || !dmac ||
	    !fr_slot_out || !ifidx_out)
		return -EINVAL;

	rs = &g_wfo_eng.radio[radio_id];
	spin_lock_irqsave(&rs->lock, flags);
	if (!rs->enabled) {
		spin_unlock_irqrestore(&rs->lock, flags);
		return -ENODEV;
	}
	for (f = 0; f < BCM6858_WFO_MAX_FLOWRINGS; f++) {
		const struct bcm6858_wfo_flowring_desc *d = &rs->flowrings[f];
		int slot = rs->fr_sram_slot[f];

		if (!d->active || !d->is_unicast || !rs->offloaded[f])
			continue;
		if (slot < 0 || slot >= (int)WFO_SRAM_FR_MAX || d->ifidx >= 16U)
			continue;
		if (ether_addr_equal(d->da, dmac)) {
			*fr_slot_out = (u8)slot;
			*ifidx_out = d->ifidx;
			spin_unlock_irqrestore(&rs->lock, flags);
			return 0;
		}
	}
	spin_unlock_irqrestore(&rs->lock, flags);
	return -ENOENT;
}

static void bcm6858_wfo_write_fr_sram_locked(struct bcm6856_rnr_dev *rnr,
					     struct bcm6858_wfo_radio_state *rs,
					     u16 flowid, int slot)
{
	const struct bcm6858_wfo_flowring_desc *d = &rs->flowrings[flowid];
	u32 base = WFO_SRAM_FR_TBL + (u32)slot * WFO_SRAM_FR_STRIDE;
	u32 flags;

	if (!bcm6858_wfo_core_sram_live(rnr, rs->core, rs->radio_id))
		return;

	flags = 1U | ((u32)d->ifidx << 8) | ((u32)d->prio << 16);
	rnr_wmb_write(rnr, rs->core, base + 20U, 0U);
	wmb();
	rnr_wmb_write(rnr, rs->core, base + 0U, (u32)d->buf_pa);
	rnr_wmb_write(rnr, rs->core, base + 4U, (u32)d->w_idx_pa);
	rnr_wmb_write(rnr, rs->core, base + 8U, (u32)d->nitems);
	rnr_wmb_write(rnr, rs->core, base + 12U, d->idma_dbi);
	rnr_wmb_write(rnr, rs->core, base + 16U, 0U);
	rnr_wmb_write(rnr, rs->core, base + 24U, (u32)d->flowid);
	rnr_wmb_write(rnr, rs->core, base + 28U, 0U);
	wmb();
	rnr_wmb_write(rnr, rs->core, base + 20U, flags);
	wmb();
}

static void bcm6858_wfo_clear_fr_sram_locked(struct bcm6856_rnr_dev *rnr,
					     struct bcm6858_wfo_radio_state *rs,
					     int slot)
{
	u32 base = WFO_SRAM_FR_TBL + (u32)slot * WFO_SRAM_FR_STRIDE;

	if (slot < 0 || slot >= (int)WFO_SRAM_FR_MAX)
		return;
	if (!bcm6858_wfo_core_sram_live(rnr, rs->core, rs->radio_id))
		return;
	rnr_wmb_write(rnr, rs->core, base + 20U, 0U);
	wmb();
}

static void bcm6858_wfo_try_offload_fr_locked(struct bcm6856_rnr_dev *rnr,
					      struct bcm6858_wfo_radio_state *rs,
					      u16 flowid)
{
	const struct bcm6858_wfo_flowring_desc *d = &rs->flowrings[flowid];
	int slot;

	if (!rs->enabled || !d->active || !d->is_unicast)
		return;
	if (!d->buf_pa || !d->w_idx_pa ||
	    upper_32_bits(d->buf_pa) || upper_32_bits(d->w_idx_pa))
		return;
	if (!d->nitems || (d->nitems & (d->nitems - 1U)) != 0U ||
	    d->item_size != 32U)
		return;

	slot = rs->fr_sram_slot[flowid];
	if (slot < 0) {
		u32 s;

		for (s = 0; s < WFO_SRAM_FR_MAX; s++) {
			if (!rs->sram_slot_used[s]) {
				slot = (int)s;
				rs->sram_slot_used[s] = true;
				rs->fr_sram_slot[flowid] = (s8)slot;
				break;
			}
		}
	}
	if (slot < 0)
		return;

	bcm6858_wfo_write_fr_sram_locked(rnr, rs, flowid, slot);
	WRITE_ONCE(rs->offloaded[flowid], true);
}

static void bcm6858_wfo_deliver_fpm_rx_item(struct bcm6856_rnr_dev *rnr,
					    struct bcm6858_wfo_radio_state *rs,
					    u32 pktid, u16 data_len,
					    u8 data_off, u8 ifid)
{
	u32 fpm_idx = pktid & BCM6858_WFO_FPM_IDX_MASK;
	size_t fpm_off = (size_t)fpm_idx * BCM6858_WFO_FPM_CHUNK_SIZE;

	if (!g_wfo_eng.fpm_pool ||
	    fpm_off + BCM6858_WFO_FPM_BUF_SIZE > g_wfo_eng.fpm_size) {
		bcm6858_wfo_fpm_free(rnr, fpm_idx, BCM6858_WFO_FPM_BUF_SIZE);
		return;
	}

	if (data_len >= ETH_HLEN &&
	    (u32)data_off + (u32)data_len <= BCM6858_WFO_FPM_BUF_SIZE) {
		const u8 *src = (const u8 *)g_wfo_eng.fpm_pool + fpm_off + data_off;

		dma_rmb();
		if (!bcm6858_wfo_rx_deliver_fpm(rs->radio_id, ifid, src, data_len))
			rs->rx_slow++;
	}

	bcm6858_wfo_fpm_free(rnr, fpm_idx, BCM6858_WFO_FPM_BUF_SIZE);
}

/*
 * Process-context slowpath RX drainer: NEVER acquires rnr->lock (avoids
 * cancel_delayed_work_sync deadlock) and calls bcm6858_wfo_rx_deliver_fpm()
 * strictly outside any spinlock or RCU read-side critical section.
 */
static void bcm6858_wfo_rx_work_fn(struct work_struct *work)
{
	struct bcm6858_wfo_radio_state *rs =
		container_of(to_delayed_work(work),
			     struct bcm6858_wfo_radio_state, rx_work);
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	unsigned long flags;
	u32 budget = 32U;
	bool did_work = false;

	if (!rnr)
		return;

	/* 1. Drain deferred host CPU-fallback FPM RxCompletions */
	while (budget) {
		struct bcm6858_wfo_host_rxcpl_item item;
		bool have = false;

		spin_lock_irqsave(&rs->lock, flags);
		if (rs->host_rxq_head != rs->host_rxq_tail) {
			item = rs->host_rxq[rs->host_rxq_head];
			rs->host_rxq_head = (rs->host_rxq_head + 1U) &
					    (BCM6858_WFO_HOST_RXQ_SLOTS - 1U);
			have = true;
		}
		spin_unlock_irqrestore(&rs->lock, flags);

		if (!have)
			break;
		bcm6858_wfo_deliver_fpm_rx_item(rnr, rs, item.pktid,
						item.data_len, item.data_off,
						item.ifid);
		did_work = true;
		budget--;
	}

	/* 2. Drain Runner -> Host coherent DDR RX Slowpath ring */
	while (budget && rs->rxslow_va) {
		struct bcm6858_wfo_rxslow_slot *slot;
		u32 valid, pktid, meta, sflags;
		u16 data_len;
		u8 data_off, ifid;

		slot = &rs->rxslow_va[rs->rxslow_cons];
		valid = le32_to_cpu(READ_ONCE(slot->valid));
		if (!valid)
			break;

		dma_rmb();
		pktid = le32_to_cpu(slot->pktid);
		meta = le32_to_cpu(slot->meta);
		sflags = le32_to_cpu(slot->flags);

		ifid = (u8)(meta & 0x1fU);
		data_off = (u8)((meta >> 8) & 0xffU);
		data_len = (u16)((meta >> 16) & 0xffffU);

		if ((sflags & 1U) && data_len >= ETH_HLEN &&
		    data_len <= sizeof(slot->inline_data)) {
			if (!bcm6858_wfo_rx_deliver_fpm(rs->radio_id, ifid,
							slot->inline_data,
							data_len))
				rs->rx_slow++;
			if (pktid & BCM6858_WFO_PKTID_FPM_BIT)
				bcm6858_wfo_fpm_free(rnr,
						     pktid & BCM6858_WFO_FPM_IDX_MASK,
						     BCM6858_WFO_FPM_BUF_SIZE);
		} else if (pktid & BCM6858_WFO_PKTID_FPM_BIT) {
			bcm6858_wfo_deliver_fpm_rx_item(rnr, rs, pktid,
							data_len, data_off,
							ifid);
		}

		dma_wmb();
		WRITE_ONCE(slot->valid, 0);
		dma_wmb();
		rs->rxslow_cons = (rs->rxslow_cons + 1U) &
				  (BCM6858_WFO_RXSLOW_SLOTS - 1U);
		did_work = true;
		budget--;
	}

	if (READ_ONCE(rs->enabled))
		schedule_delayed_work(&rs->rx_work,
				      did_work ? 0 : msecs_to_jiffies(5));
}

/* -------------------------------------------------------------------------
 * bcm6858_wfo_engine_ops Callbacks (invoked by brcmfmac via bcm685xx_xrdp_core)
 * ------------------------------------------------------------------------- */

static void
bcm6858_wfo_eng_on_flowring_create(u32 radio_id,
				   const struct bcm6858_wfo_flowring_desc *desc)
{
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	struct bcm6858_wfo_radio_state *rs;
	unsigned long flags;

	if (!rnr || radio_id >= BCM6858_WFO_MAX_RADIOS || !desc ||
	    desc->flowid >= BCM6858_WFO_MAX_FLOWRINGS)
		return;

	rs = &g_wfo_eng.radio[radio_id];
	spin_lock_irqsave(&rs->lock, flags);
	rs->flowrings[desc->flowid] = *desc;
	bcm6858_wfo_try_offload_fr_locked(rnr, rs, desc->flowid);
	spin_unlock_irqrestore(&rs->lock, flags);
}

static void bcm6858_wfo_eng_on_flowring_delete(u32 radio_id, u16 flowid)
{
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	struct bcm6858_wfo_radio_state *rs;
	unsigned long flags;
	int slot;

	if (!rnr || radio_id >= BCM6858_WFO_MAX_RADIOS ||
	    flowid >= BCM6858_WFO_MAX_FLOWRINGS)
		return;

	rs = &g_wfo_eng.radio[radio_id];
	spin_lock_irqsave(&rs->lock, flags);
	WRITE_ONCE(rs->offloaded[flowid], false);
	rs->flowrings[flowid].active = false;
	slot = rs->fr_sram_slot[flowid];
	if (slot >= 0 && slot < (int)WFO_SRAM_FR_MAX) {
		bcm6858_wfo_clear_fr_sram_locked(rnr, rs, slot);
		rs->sram_slot_used[slot] = false;
		rs->fr_sram_slot[flowid] = -1;
	}
	spin_unlock_irqrestore(&rs->lock, flags);
}

static bool bcm6858_wfo_eng_is_flowring_offloaded(u32 radio_id, u16 flowid)
{
	struct bcm6858_wfo_radio_state *rs;

	if (radio_id >= BCM6858_WFO_MAX_RADIOS ||
	    flowid >= BCM6858_WFO_MAX_FLOWRINGS)
		return false;

	rs = &g_wfo_eng.radio[radio_id];
	return READ_ONCE(rs->enabled) && READ_ONCE(rs->offloaded[flowid]);
}

static int bcm6858_wfo_eng_tx_inject_skb(u32 radio_id, u16 flowid,
					 struct sk_buff *skb)
{
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	struct bcm6858_wfo_radio_state *rs;
	struct bcm6858_wfo_txinj_slot *slot;
	unsigned long flags;
	u32 fpm_idx = 0, pay_len, fr_meta;
	void *fpm_va = NULL;
	dma_addr_t fpm_pa = 0;
	int fr_slot, ret;

	if (!rnr || !skb || radio_id >= BCM6858_WFO_MAX_RADIOS ||
	    flowid >= BCM6858_WFO_MAX_FLOWRINGS)
		return -ENODEV;

	if (skb->len < ETH_HLEN ||
	    skb->len > (BCM6858_WFO_FPM_BUF_SIZE - BCM6858_WFO_FPM_HEADROOM))
		return -EMSGSIZE;

	rs = &g_wfo_eng.radio[radio_id];
	if (!READ_ONCE(rs->enabled) || !READ_ONCE(rs->offloaded[flowid]) ||
	    !g_wfo_eng.fpm_pool_ok)
		return -ENODEV;

	pay_len = skb->len - ETH_HLEN;

	spin_lock_irqsave(&rs->lock, flags);
	fr_slot = rs->fr_sram_slot[flowid];
	if (!rs->enabled || !rs->offloaded[flowid] || !rs->txinj_va ||
	    fr_slot < 0 || fr_slot >= (int)WFO_SRAM_FR_MAX) {
		spin_unlock_irqrestore(&rs->lock, flags);
		return -ENODEV;
	}

	slot = &rs->txinj_va[rs->txinj_prod];
	if (le32_to_cpu(READ_ONCE(slot->valid)) != 0U) {
		rs->tx_drops++;
		spin_unlock_irqrestore(&rs->lock, flags);
		return -EAGAIN;
	}

	ret = bcm6858_wfo_fpm_alloc(rnr, &fpm_idx, &fpm_va, &fpm_pa);
	if (ret || upper_32_bits(fpm_pa)) {
		if (!ret)
			bcm6858_wfo_fpm_free(rnr, fpm_idx,
					     BCM6858_WFO_FPM_BUF_SIZE);
		rs->tx_drops++;
		spin_unlock_irqrestore(&rs->lock, flags);
		return -EAGAIN;
	}

	/* Copy L3+ payload into FPM DDR behind 32B headroom (22B DHDHDR built by Runner) */
	if (skb_copy_bits(skb, ETH_HLEN, (u8 *)fpm_va + BCM6858_WFO_FPM_HEADROOM,
			  pay_len) ||
	    skb_copy_bits(skb, 0, slot->eth_hdr, ETH_HLEN)) {
		bcm6858_wfo_fpm_free(rnr, fpm_idx, BCM6858_WFO_FPM_BUF_SIZE);
		rs->tx_drops++;
		spin_unlock_irqrestore(&rs->lock, flags);
		return -EFAULT;
	}
	wmb();

	fr_meta = ((u32)fr_slot & 0xffU) |
		  (((u32)rs->flowrings[flowid].ifidx & 0x1fU) << 8) |
		  (((u32)(skb->priority & 0x07U)) << 16) |
		  ((u32)BCM6858_WFO_TX_FLAGS_802_3 << 24);

	slot->pktid = cpu_to_le32(BCM6858_WFO_PKTID_FPM_BIT | fpm_idx);
	slot->fpm_pa = cpu_to_le32((u32)fpm_pa);
	slot->fr_meta = cpu_to_le32(fr_meta);
	slot->pay_len = cpu_to_le32(pay_len);
	slot->rsvd0 = 0;
	dma_wmb();
	WRITE_ONCE(slot->valid, cpu_to_le32(1U));
	dma_wmb();

	rs->txinj_prod = (rs->txinj_prod + 1U) & (BCM6858_WFO_TXINJ_SLOTS - 1U);
	rs->tx_pkts++;
	rs->fr_tx_pkts[flowid]++;

	/* Wake Runner Core 8 / Core 9 Thread 0 */
	writel(0U, rnr_core_regs(rnr, rs->core) + RNR_CPU_WAKEUP);
	wmb();
	spin_unlock_irqrestore(&rs->lock, flags);

	dev_consume_skb_any(skb);
	return 0;
}

static bool bcm6858_wfo_eng_handle_fpm_txcpl(u32 radio_id, u32 pktid,
					     u16 flowid)
{
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	struct bcm6858_wfo_radio_state *rs;
	unsigned long flags;

	if (!rnr || radio_id >= BCM6858_WFO_MAX_RADIOS ||
	    !(pktid & BCM6858_WFO_PKTID_FPM_BIT))
		return false;

	bcm6858_wfo_fpm_free(rnr, pktid & BCM6858_WFO_FPM_IDX_MASK,
			     BCM6858_WFO_FPM_BUF_SIZE);

	rs = &g_wfo_eng.radio[radio_id];
	spin_lock_irqsave(&rs->lock, flags);
	rs->host_txcpl++;
	spin_unlock_irqrestore(&rs->lock, flags);
	return true;
}

static bool bcm6858_wfo_eng_handle_fpm_rxcpl(u32 radio_id, u32 pktid,
					     u16 data_len, u8 data_off,
					     u8 ifid, u8 rx_flags)
{
	struct bcm6856_rnr_dev *rnr = g_wfo_eng.rnr;
	struct bcm6858_wfo_radio_state *rs;
	unsigned long flags;
	u32 next_tail;
	bool queued = false;

	if (!rnr || radio_id >= BCM6858_WFO_MAX_RADIOS ||
	    !(pktid & BCM6858_WFO_PKTID_FPM_BIT))
		return false;

	rs = &g_wfo_eng.radio[radio_id];
	if (!data_len) {
		bcm6858_wfo_fpm_free(rnr, pktid & BCM6858_WFO_FPM_IDX_MASK,
				     BCM6858_WFO_FPM_BUF_SIZE);
		spin_lock_irqsave(&rs->lock, flags);
		rs->host_rxcpl++;
		spin_unlock_irqrestore(&rs->lock, flags);
		return true;
	}

	/* Defer delivery to workqueue (never sleep inside RCU read lock!) */
	spin_lock_irqsave(&rs->lock, flags);
	rs->host_rxcpl++;
	next_tail = (rs->host_rxq_tail + 1U) & (BCM6858_WFO_HOST_RXQ_SLOTS - 1U);
	if (next_tail != rs->host_rxq_head) {
		struct bcm6858_wfo_host_rxcpl_item *it =
			&rs->host_rxq[rs->host_rxq_tail];

		it->pktid = pktid;
		it->data_len = data_len;
		it->data_off = data_off;
		it->ifid = ifid;
		it->flags = rx_flags;
		rs->host_rxq_tail = next_tail;
		queued = true;
	}
	spin_unlock_irqrestore(&rs->lock, flags);

	if (queued)
		mod_delayed_work(system_wq, &rs->rx_work, 0);
	else
		bcm6858_wfo_fpm_free(rnr, pktid & BCM6858_WFO_FPM_IDX_MASK,
				     BCM6858_WFO_FPM_BUF_SIZE);
	return true;
}

static int bcm6858_wfo_eng_setup_tc(u32 radio_id, struct net_device *ndev,
				    enum tc_setup_type type, void *type_data)
{
	if (!ndev || radio_id >= BCM6858_WFO_MAX_RADIOS)
		return -EOPNOTSUPP;
	return bcm6856_rnr_setup_tc(ndev, (u8)(8U + radio_id), type, type_data);
}

static const struct bcm6858_wfo_engine_ops bcm6858_wfo_eng_ops = {
	.owner			= THIS_MODULE,
	.on_flowring_create	= bcm6858_wfo_eng_on_flowring_create,
	.on_flowring_delete	= bcm6858_wfo_eng_on_flowring_delete,
	.is_flowring_offloaded	= bcm6858_wfo_eng_is_flowring_offloaded,
	.tx_inject_skb		= bcm6858_wfo_eng_tx_inject_skb,
	.handle_fpm_txcpl	= bcm6858_wfo_eng_handle_fpm_txcpl,
	.handle_fpm_rxcpl	= bcm6858_wfo_eng_handle_fpm_rxcpl,
	.setup_tc		= bcm6858_wfo_eng_setup_tc,
};

/* -------------------------------------------------------------------------
 * Per-Radio Enable / Disable & Coherent Ring Lifecycle (under rnr->lock)
 * ------------------------------------------------------------------------- */

static int bcm6858_wfo_alloc_radio_rings(struct bcm6856_rnr_dev *rnr,
					 struct bcm6858_wfo_radio_state *rs)
{
	size_t txinj_sz = BCM6858_WFO_TXINJ_SLOTS * sizeof(*rs->txinj_va);
	size_t rxslow_sz = BCM6858_WFO_RXSLOW_SLOTS * sizeof(*rs->rxslow_va);

	if (!rs->txinj_va) {
		rs->txinj_va = dma_alloc_coherent(rnr->dev, txinj_sz,
						  &rs->txinj_pa, GFP_KERNEL);
		if (!rs->txinj_va)
			return -ENOMEM;
		if (upper_32_bits(rs->txinj_pa)) {
			dma_free_coherent(rnr->dev, txinj_sz,
					  rs->txinj_va, rs->txinj_pa);
			rs->txinj_va = NULL;
			rs->txinj_pa = 0;
			return -ERANGE;
		}
	}
	if (!rs->fp_txinj_va) {
		rs->fp_txinj_va = dma_alloc_coherent(rnr->dev, txinj_sz,
						     &rs->fp_txinj_pa,
						     GFP_KERNEL);
		if (!rs->fp_txinj_va)
			return -ENOMEM;
		if (upper_32_bits(rs->fp_txinj_pa)) {
			dma_free_coherent(rnr->dev, txinj_sz,
					  rs->fp_txinj_va, rs->fp_txinj_pa);
			rs->fp_txinj_va = NULL;
			rs->fp_txinj_pa = 0;
			return -ERANGE;
		}
	}
	if (!rs->rxslow_va) {
		rs->rxslow_va = dma_alloc_coherent(rnr->dev, rxslow_sz,
						   &rs->rxslow_pa, GFP_KERNEL);
		if (!rs->rxslow_va)
			return -ENOMEM;
		if (upper_32_bits(rs->rxslow_pa)) {
			dma_free_coherent(rnr->dev, rxslow_sz,
					  rs->rxslow_va, rs->rxslow_pa);
			rs->rxslow_va = NULL;
			rs->rxslow_pa = 0;
			return -ERANGE;
		}
	}
	return 0;
}

static void bcm6858_wfo_drain_radio_fpm_tokens(struct bcm6856_rnr_dev *rnr,
					       struct bcm6858_wfo_radio_state *rs)
{
	unsigned long flags;
	u32 i;

	if (rs->txinj_va) {
		for (i = 0; i < BCM6858_WFO_TXINJ_SLOTS; i++) {
			struct bcm6858_wfo_txinj_slot *s = &rs->txinj_va[i];

			if (le32_to_cpu(READ_ONCE(s->valid))) {
				u32 pktid = le32_to_cpu(s->pktid);

				if (pktid & BCM6858_WFO_PKTID_FPM_BIT)
					bcm6858_wfo_fpm_free(rnr,
							     pktid & BCM6858_WFO_FPM_IDX_MASK,
							     BCM6858_WFO_FPM_BUF_SIZE);
				WRITE_ONCE(s->valid, 0);
			}
		}
		dma_wmb();
	}

	if (rs->fp_txinj_va) {
		for (i = 0; i < BCM6858_WFO_TXINJ_SLOTS; i++) {
			struct bcm6858_wfo_txinj_slot *s = &rs->fp_txinj_va[i];

			if (le32_to_cpu(READ_ONCE(s->valid))) {
				u32 pktid = le32_to_cpu(s->pktid);

				if (pktid & BCM6858_WFO_PKTID_FPM_BIT)
					bcm6858_wfo_fpm_free(rnr,
							     pktid & BCM6858_WFO_FPM_IDX_MASK,
							     BCM6858_WFO_FPM_BUF_SIZE);
				WRITE_ONCE(s->valid, 0);
			}
		}
		dma_wmb();
	}

	if (rs->rxslow_va) {
		for (i = 0; i < BCM6858_WFO_RXSLOW_SLOTS; i++) {
			struct bcm6858_wfo_rxslow_slot *s = &rs->rxslow_va[i];

			if (le32_to_cpu(READ_ONCE(s->valid))) {
				u32 pktid = le32_to_cpu(s->pktid);

				if (pktid & BCM6858_WFO_PKTID_FPM_BIT)
					bcm6858_wfo_fpm_free(rnr,
							     pktid & BCM6858_WFO_FPM_IDX_MASK,
							     BCM6858_WFO_FPM_BUF_SIZE);
				WRITE_ONCE(s->valid, 0);
			}
		}
		dma_wmb();
	}

	spin_lock_irqsave(&rs->lock, flags);
	while (rs->host_rxq_head != rs->host_rxq_tail) {
		u32 pktid = rs->host_rxq[rs->host_rxq_head].pktid;

		rs->host_rxq_head = (rs->host_rxq_head + 1U) &
				    (BCM6858_WFO_HOST_RXQ_SLOTS - 1U);
		if (pktid & BCM6858_WFO_PKTID_FPM_BIT)
			bcm6858_wfo_fpm_free(rnr,
					     pktid & BCM6858_WFO_FPM_IDX_MASK,
					     BCM6858_WFO_FPM_BUF_SIZE);
	}
	spin_unlock_irqrestore(&rs->lock, flags);
}

static void bcm6858_wfo_wait_core_idle(struct bcm6856_rnr_dev *rnr, u32 core)
{
	void __iomem *regs;
	int tries;

	if (!rnr->rnr_regs || !bcm6856_xrdp_rnr_is_powered(core))
		return;
	regs = rnr_core_regs(rnr, core);
	if (!(readl(regs + RNR_GLOBAL_CTRL) & RNR_GLOBAL_CTRL_EN))
		return;
	for (tries = 0; tries < 200; tries++) {
		if (readl(regs + RNR_PROFILING_STS) & RNR_PROF_IDLE_NO_TASK)
			break;
		udelay(10);
	}
}

static int bcm6858_wfo_disable_one_locked(struct bcm6856_rnr_dev *rnr,
					  u32 radio_id)
{
	struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[radio_id];
	unsigned long flags;
	u32 core = rs->core;
	u32 i;
	int ret = 0;

	/* 1. Stop new TX injections immediately & withdraw Core 3 FP target */
	spin_lock_irqsave(&rs->lock, flags);
	WRITE_ONCE(rs->enabled, false);
	for (i = 0; i < BCM6858_WFO_MAX_FLOWRINGS; i++) {
		WRITE_ONCE(rs->offloaded[i], false);
		rs->fr_sram_slot[i] = -1;
	}
	memset(rs->sram_slot_used, 0, sizeof(rs->sram_slot_used));
	spin_unlock_irqrestore(&rs->lock, flags);
	bcm6858_wfo_sync_ipc_cfg_locked(rnr);

	/* 2. Quiesce Runner Core 8/9 (park 2 us timer cleanly) before restoring CPU MSI */
	if (bcm6858_wfo_core_sram_live(rnr, core, radio_id)) {
		rnr_wmb_write(rnr, core, RNR_WMB_QUIESCE, 1U);
		rnr_wmb_write(rnr, core, WFO_SRAM_ACTIVE, 0U);
		wmb();
		udelay(20);
		bcm6858_wfo_wait_core_idle(rnr, core);
		rnr_wmb_write(rnr, core, WFO_SRAM_FP_TXINJ_PA, 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_QUIESCE, 0U);

		/* Snapshot Runner counters so telemetry remains monotonic */
		rs->saved_rnr_rx_pkts += rnr_wmb_read(rnr, core, RNR_WMB_STAT(1));
		rs->saved_rnr_txcpl += rnr_wmb_read(rnr, core, RNR_WMB_STAT(2));
		rs->saved_rnr_rxcpl += rnr_wmb_read(rnr, core, RNR_WMB_STAT(3));
		rs->saved_rnr_rx_refill += rnr_wmb_read(rnr, core, RNR_WMB_STAT(4));
		rs->saved_rnr_us_natc += rnr_wmb_read(rnr, core, RNR_WMB_STAT(8));
		rs->saved_rnr_fp_tx += rnr_wmb_read(rnr, core, RNR_WMB_STAT(9));
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(0), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(1), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(2), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(3), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(4), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(8), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(9), 0U);
		for (i = 0; i < WFO_SRAM_FR_MAX; i++)
			rnr_wmb_write(rnr, core,
				      WFO_SRAM_FR_TBL + i * WFO_SRAM_FR_STRIDE + 20U,
				      0U);
		wmb();
	}

	/* 3. Restore Ring 3 & Ring 4 back to CPU MSI */
	if (rs->d2h_redir) {
		ret = bcm6858_wfo_set_datapath(radio_id, false,
					       0ULL, 0U, 0ULL, 0U);
		if (ret == -ENODEV)
			ret = 0;
		rs->d2h_redir = false;
	}

	/* 4. Drain workqueue & release any pending unconsumed FPM tokens */
	cancel_delayed_work_sync(&rs->rx_work);
	bcm6858_wfo_drain_radio_fpm_tokens(rnr, rs);
	return ret;
}

static int bcm6858_wfo_enable_one_locked(struct bcm6856_rnr_dev *rnr,
					 u32 radio_id)
{
	struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[radio_id];
	struct bcm6858_wfo_radio_ops info = {};
	u32 core = rs->core;
	u8 target_role = radio_id ? BCM6858_ROLE_WFO_2G : BCM6858_ROLE_WFO_5G;
	u32 wakeup_pa;
	u16 rp1 = 0, wp1 = 0, rp3 = 0, wp3 = 0, rp4 = 0, wp4 = 0;
	unsigned long flags;
	u32 i;
	int ret;

	if (!rnr->rnr_workers || !rnr->rnr_regs || !rnr->cores[core].present)
		return -ENODEV;

	ret = bcm6858_wfo_get_radio_info(radio_id, &info);
	if (ret)
		return ret;
	if (!info.bca_ipc || !info.idma_active || !info.hwa_rx ||
	    !info.bar0_phys || upper_32_bits(info.bar0_phys))
		return -EOPNOTSUPP;
	if (!info.common_rings[3].buf_pa || !info.common_rings[3].w_idx_pa ||
	    !info.common_rings[3].r_idx_pa || !info.common_rings[3].nitems ||
	    !info.common_rings[4].buf_pa || !info.common_rings[4].w_idx_pa ||
	    !info.common_rings[4].r_idx_pa || !info.common_rings[4].nitems)
		return -EINVAL;
	if (upper_32_bits(info.common_rings[1].buf_pa) ||
	    upper_32_bits(info.common_rings[3].buf_pa) ||
	    upper_32_bits(info.common_rings[3].w_idx_pa) ||
	    upper_32_bits(info.common_rings[3].r_idx_pa) ||
	    upper_32_bits(info.common_rings[4].buf_pa) ||
	    upper_32_bits(info.common_rings[4].w_idx_pa) ||
	    upper_32_bits(info.common_rings[4].r_idx_pa))
		return -ERANGE;

	if (!bcm6858_wfo_ensure_fpm_pool(rnr)) {
		dev_err(rnr->dev,
			"WFO radio%u: hardware FPM DDR pool unavailable\n",
			radio_id);
		return -ENODEV;
	}

	ret = bcm6858_wfo_alloc_radio_rings(rnr, rs);
	if (ret)
		return ret;

	/* Ensure Core 8 / Core 9 is loaded & running its WFO role */
	if (!bcm6858_wfo_core_sram_live(rnr, core, radio_id)) {
		ret = bcm6856_worker_set_role_locked(rnr, core, target_role);
		if (ret)
			return ret;
	}

	/* Quiesce WFO active flag & 2 us timer while programming SRAM tables */
	rnr_wmb_write(rnr, core, RNR_WMB_QUIESCE, 1U);
	rnr_wmb_write(rnr, core, WFO_SRAM_ACTIVE, 0U);
	wmb();
	udelay(20);
	bcm6858_wfo_wait_core_idle(rnr, core);

	/* If re-enabling, preserve accumulated Runner counters cleanly */
	if (rs->enabled) {
		rs->saved_rnr_rx_pkts += rnr_wmb_read(rnr, core, RNR_WMB_STAT(1));
		rs->saved_rnr_txcpl += rnr_wmb_read(rnr, core, RNR_WMB_STAT(2));
		rs->saved_rnr_rxcpl += rnr_wmb_read(rnr, core, RNR_WMB_STAT(3));
		rs->saved_rnr_rx_refill += rnr_wmb_read(rnr, core, RNR_WMB_STAT(4));
		rs->saved_rnr_us_natc += rnr_wmb_read(rnr, core, RNR_WMB_STAT(8));
		rs->saved_rnr_fp_tx += rnr_wmb_read(rnr, core, RNR_WMB_STAT(9));
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(0), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(1), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(2), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(3), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(4), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(8), 0U);
		rnr_wmb_write(rnr, core, RNR_WMB_STAT(9), 0U);
		bcm6858_wfo_drain_radio_fpm_tokens(rnr, rs);
	}

	memset(rs->txinj_va, 0,
	       BCM6858_WFO_TXINJ_SLOTS * sizeof(*rs->txinj_va));
	memset(rs->fp_txinj_va, 0,
	       BCM6858_WFO_TXINJ_SLOTS * sizeof(*rs->fp_txinj_va));
	memset(rs->rxslow_va, 0,
	       BCM6858_WFO_RXSLOW_SLOTS * sizeof(*rs->rxslow_va));
	dma_wmb();
	rs->txinj_prod = 0U;
	rs->rxslow_cons = 0U;

	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 1U, &rp1, &wp1);
	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 3U, &rp3, &wp3);
	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 4U, &rp4, &wp4);

	/* Program Core 8 / Core 9 WFO SRAM configuration block (BE32) */
	rnr_wmb_write(rnr, core, WFO_SRAM_BAR0_PA, (u32)info.bar0_phys);
	rnr_wmb_write(rnr, core, WFO_SRAM_MB2_OFF, info.h2d_mb2_off);
	rnr_wmb_write(rnr, core, WFO_SRAM_DB1_2_OFF, info.h2d_db1_2_off);
	rnr_wmb_write(rnr, core, WFO_SRAM_FPM_BASE_PA, (u32)g_wfo_eng.fpm_phys);
	rnr_wmb_write(rnr, core, WFO_SRAM_DMA_IDX_SZ,
		      info.dma_idx_sz ? (u32)info.dma_idx_sz : 2U);
	rnr_wmb_write(rnr, core, WFO_SRAM_TXINJ_PA, (u32)rs->txinj_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_TXINJ_CONS, 0U);
	rnr_wmb_write(rnr, core, WFO_SRAM_FP_TXINJ_PA, (u32)rs->fp_txinj_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_FP_TXINJ_CONS, 0U);
	rnr_wmb_write(rnr, core, WFO_SRAM_RADIO_ID, radio_id);
	rnr_wmb_write(rnr, core, WFO_SRAM_IPC_DDR_PA, (u32)rnr->ipc_ddr_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_US_PROD, 0U);
	rnr_wmb_write(rnr, core, WFO_SRAM_US_DRYRUN, 0U);
	rnr_wmb_write(rnr, core, WFO_SRAM_RXSLOW_PA, (u32)rs->rxslow_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_RXSLOW_PROD, 0U);

	rnr_wmb_write(rnr, core, WFO_SRAM_R1_BUF_PA,
		      (u32)info.common_rings[1].buf_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R1_DEPTH,
		      (u32)info.common_rings[1].nitems);
	rnr_wmb_write(rnr, core, WFO_SRAM_R1_WPTR, (u32)wp1);
	rnr_wmb_write(rnr, core, WFO_SRAM_R1_REFILL_REQ, 0U);

	rnr_wmb_write(rnr, core, WFO_SRAM_R3_BUF_PA,
		      (u32)info.common_rings[3].buf_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R3_WIDX_PA,
		      (u32)info.common_rings[3].w_idx_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R3_RIDX_PA,
		      (u32)info.common_rings[3].r_idx_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R3_DEPTH,
		      (u32)info.common_rings[3].nitems);
	rnr_wmb_write(rnr, core, WFO_SRAM_R3_RPTR, (u32)rp3);

	rnr_wmb_write(rnr, core, WFO_SRAM_R4_BUF_PA,
		      (u32)info.common_rings[4].buf_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R4_WIDX_PA,
		      (u32)info.common_rings[4].w_idx_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R4_RIDX_PA,
		      (u32)info.common_rings[4].r_idx_pa);
	rnr_wmb_write(rnr, core, WFO_SRAM_R4_DEPTH,
		      (u32)info.common_rings[4].nitems);
	rnr_wmb_write(rnr, core, WFO_SRAM_R4_RPTR, (u32)rp4);

	for (i = 0; i < WFO_SRAM_FR_MAX; i++)
		rnr_wmb_write(rnr, core,
			      WFO_SRAM_FR_TBL + i * WFO_SRAM_FR_STRIDE + 20U,
			      0U);
	wmb();

	/* Redirect D2H TX_COMPLETE (Ring 3) & RX_COMPLETE (Ring 4) to Core 8/9;
	 * D2H CONTROL_COMPLETE (Ring 2) stays permanently on CPU MSI! */
	wakeup_pa = (u32)(rnr->soc->rnr_regs_base +
			  (phys_addr_t)(core >> 2) * rnr->soc->rnr_regs_quad_stride +
			  (phys_addr_t)(core & 3U) * BCM6856_RNR_REGS_STRIDE +
			  RNR_CPU_WAKEUP);

	ret = bcm6858_wfo_set_datapath(radio_id, true,
				       (u64)wakeup_pa, 0U,
				       (u64)wakeup_pa, 0U);
	if (ret) {
		dev_err(rnr->dev,
			"WFO radio%u: set_wfo_datapath enable failed: %d\n",
			radio_id, ret);
		return ret;
	}

	/* Sync existing flowrings from brcmfmac and populate Runner SRAM WFO_FR_TBL */
	spin_lock_irqsave(&rs->lock, flags);
	memset(rs->sram_slot_used, 0, sizeof(rs->sram_slot_used));
	for (i = 0; i < BCM6858_WFO_MAX_FLOWRINGS; i++) {
		WRITE_ONCE(rs->offloaded[i], false);
		rs->fr_sram_slot[i] = -1;
	}
	WRITE_ONCE(rs->enabled, true);
	rs->d2h_redir = true;
	spin_unlock_irqrestore(&rs->lock, flags);

	for (i = 0; i < BCM6858_WFO_MAX_FLOWRINGS; i++) {
		struct bcm6858_wfo_flowring_desc desc = {};

		if (!bcm6858_wfo_get_flowring_info(radio_id, (u16)i, &desc)) {
			spin_lock_irqsave(&rs->lock, flags);
			rs->flowrings[i] = desc;
			bcm6858_wfo_try_offload_fr_locked(rnr, rs, (u16)i);
			spin_unlock_irqrestore(&rs->lock, flags);
		}
	}

	/* Re-snapshot ring pointers after datapath redirect, then activate Runner */
	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 1U, &rp1, &wp1);
	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 3U, &rp3, &wp3);
	(void)bcm6858_wfo_read_ring_ptrs(radio_id, 4U, &rp4, &wp4);
	rnr_wmb_write(rnr, core, WFO_SRAM_R1_WPTR, (u32)wp1);
	rnr_wmb_write(rnr, core, WFO_SRAM_R3_RPTR, (u32)rp3);
	rnr_wmb_write(rnr, core, WFO_SRAM_R4_RPTR, (u32)rp4);
	wmb();

	/* Activate Runner Core 8 / Core 9 WFO datapath and arm slowpath drainer */
	bcm6858_wfo_sync_ipc_cfg_locked(rnr);
	rnr_wmb_write(rnr, core, RNR_WMB_QUIESCE, 0U);
	rnr_wmb_write(rnr, core, WFO_SRAM_ACTIVE, 1U);
	wmb();
	writel(0U, rnr_core_regs(rnr, core) + RNR_CPU_WAKEUP);
	wmb();
	schedule_delayed_work(&rs->rx_work, msecs_to_jiffies(5));

	dev_info(rnr->dev,
		 "WFO radio%u enabled on Core %u (bar0=0x%08x fpm=0x%08x wakeup=0x%08x, ctl_on_cpu=1)\n",
		 radio_id, core, (u32)info.bar0_phys,
		 (u32)g_wfo_eng.fpm_phys, wakeup_pa);
	return 0;
}

static int __maybe_unused
bcm6858_wfo_set_enable_locked(struct bcm6856_rnr_dev *rnr,
			      int radio_sel /* -1=both, 0, 1 */, bool enable)
{
	u32 start_r, end_r, r;
	int first_err = 0, ok_cnt = 0;

	if (!rnr || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return -EOPNOTSUPP;
	if (radio_sel < -1 || radio_sel >= (int)BCM6858_WFO_MAX_RADIOS)
		return -EINVAL;

	if (radio_sel < 0) {
		start_r = 0U;
		end_r = BCM6858_WFO_MAX_RADIOS - 1U;
	} else {
		start_r = (u32)radio_sel;
		end_r = (u32)radio_sel;
	}

	for (r = start_r; r <= end_r; r++) {
		int err = enable ?
			  bcm6858_wfo_enable_one_locked(rnr, r) :
			  bcm6858_wfo_disable_one_locked(rnr, r);
		if (!err)
			ok_cnt++;
		else if (!first_err)
			first_err = err;
	}

	if (radio_sel < 0 && enable)
		return ok_cnt > 0 ? 0 : (first_err ? first_err : -ENODEV);
	return first_err;
}

/*
 * Zero-RF live silicon self-test for the Core 8 upstream NATC -> RFC 1624 NAT
 * rewrite -> FPM PD bridge. Safe while radio0/radio1 are disabled (0 RF TX):
 *   1. Allocates a real 2048B FPM Pool 2 buffer and stages a 64B IPv4+UDP frame
 *   2. Installs a temporary IPv4 NATC Table 0 rule (src_port=8 -> eth3=4 + SNAT)
 *   3. Triggers Core 8 wfo_us_natc_try in dry-run mode (WFO_US_DRYRUN=2)
 *   4. Verifies DMAC/SMAC/TTL/SNAT/port/IP+UDP checksums in FPM DDR + 16B FPM PD
 *   5. Restores NATC, SMAC mirror, Core 8 state, and frees FPM token cleanly.
 */
static int __maybe_unused
bcm6858_wfo_bridge_test_locked(struct bcm6856_rnr_dev *rnr)
{
	static const u8 init_dmac[ETH_ALEN] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	static const u8 init_smac[ETH_ALEN] = { 0x02, 0x66, 0x77, 0x88, 0x99, 0xaa };
	static const u8 test_dmac[ETH_ALEN] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
	static const u8 test_smac[ETH_ALEN] = { 0x02, 0x68, 0x58, 0x00, 0x00, 0x07 };
	struct bcm6858_wfo_bridge_test_result tr = {};
	struct bcm6856_natc_key key = {};
	struct bcm6856_natc_result res = {};
	u8 pkt_buf[64] = {}, out_pkt[64] = {}, saved_smac[8] = {};
	struct ethhdr *eth;
	struct iphdr *iph, *out_ip;
	struct udphdr *udph, *out_udp;
	u32 fpm_idx = 0, hash_idx = 0, ddr_idx = 0;
	u32 old_fpm_base = 0, old_radio_id = 0, old_ipc_pa = 0;
	u32 old_meta = 0, old_pktid = 0, seq_before, seq_after;
	void *fpm_va = NULL;
	dma_addr_t fpm_pa = 0;
	bool was_loaded = false, was_active = false, natc_added = false;
	u8 prev_role;
	ktime_t t0 = ktime_get();
	int ret, tries;

	if (!rnr || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return -EOPNOTSUPP;
	if (!rnr->natc || !rnr->rnr_workers || !rnr->rnr_regs ||
	    !rnr->cores[8].present || !rnr->ipc_ddr_va || !rnr->ipc_ddr_pa)
		return -ENODEV;

	if (!rnr->tables_ready) {
		ret = bcm6856_natc_init_table0(rnr);
		if (ret)
			return ret;
	}
	if (!bcm6858_wfo_ensure_fpm_pool(rnr))
		return -ENODEV;

	ret = bcm6858_wfo_fpm_alloc(rnr, &fpm_idx, &fpm_va, &fpm_pa);
	if (ret)
		return ret;

	/* Build valid 64B Ethernet(14) + IPv4(20) + UDP(8) + 22B payload */
	eth = (struct ethhdr *)pkt_buf;
	memcpy(eth->h_dest, init_dmac, ETH_ALEN);
	memcpy(eth->h_source, init_smac, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);

	iph = (struct iphdr *)(pkt_buf + ETH_HLEN);
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = 0;
	iph->tot_len = htons(50);
	iph->id = htons(0x1234);
	iph->frag_off = 0;
	iph->ttl = 64;
	iph->protocol = IPPROTO_UDP;
	iph->saddr = htonl(0x0a44080aU);	/* 10.68.8.10 */
	iph->daddr = htonl(0xc6336414U);	/* 198.51.100.20 */
	iph->check = ip_fast_csum((unsigned char *)iph, iph->ihl);

	udph = (struct udphdr *)(pkt_buf + ETH_HLEN + 20);
	udph->source = htons(12345);
	udph->dest = htons(443);
	udph->len = htons(30);
	udph->check = 0;
	memset(pkt_buf + ETH_HLEN + 28, 0x5a, 22);
	udph->check = csum_tcpudp_magic(iph->saddr, iph->daddr, 30,
					IPPROTO_UDP, csum_partial(udph, 30, 0));
	if (!udph->check)
		udph->check = CSUM_MANGLED_0;

	/* Stage packet at FPM buffer + 32B headroom (data_off = 32) */
	memcpy((u8 *)fpm_va + 32U, pkt_buf, sizeof(pkt_buf));
	wmb();
	(void)readl_relaxed((u8 *)fpm_va + 32U);

	/* Mirror test SMAC into slot 7 (save & restore previous 8B) */
	memcpy(saved_smac,
	       (u8 *)rnr->ipc_ddr_va + BCM6858_IPC_WFO_CFG_OFF + 0x40U + 7U * 8U,
	       8U);
	bcm6858_wfo_sync_smac_mirror(rnr, 7U, test_smac);

	/* Install temporary IPv4 NATC Table 0 rule (src_port=8 -> eth3=4) */
	key.key_len = NATC_KEY_LEN_16B;
	key.data[0] = 0x80;
	key.data[1] = IPPROTO_UDP;
	put_unaligned_be16((u16)(8U << 12), &key.data[2]);
	memcpy(&key.data[4], &iph->saddr, 4);
	memcpy(&key.data[8], &iph->daddr, 4);
	memcpy(&key.data[12], &udph->source, 2);
	memcpy(&key.data[14], &udph->dest, 2);

	res.data[8] = BCM6856_RES_VALID | BCM6856_RES_TTL_DEC |
		      BCM6856_RES_MANGLE_DMAC | BCM6856_RES_MANGLE_SMAC;
	res.data[9] = 4U;	/* eth3 10G LAN */
	res.data[10] = BCM6856_NAT_SNAT_IP | BCM6856_NAT_SNAT_PORT |
		       BCM6856_NAT_TTL_DEC;
	put_unaligned_be32(0xcb007108U, &res.data[12]);	/* 203.0.113.8 */
	memcpy(&res.data[16], &iph->daddr, 4);
	put_unaligned_be16(54321U, &res.data[20]);
	memcpy(&res.data[22], &udph->dest, 2);
	memcpy(&res.data[24], test_dmac, ETH_ALEN);
	res.data[30] = 7U;	/* smac_idx = 7 */

	ret = bcm6856_natc_add(rnr, 0, &key, &res, &hash_idx, &ddr_idx);
	if (ret)
		goto out_restore_smac;
	natc_added = true;

	/* Ensure Core 8 has WFO 5G firmware loaded & cleanly parked */
	prev_role = rnr->cores[8].role;
	was_loaded = bcm6858_wfo_core_sram_live(rnr, 8U, 0U);
	if (!was_loaded) {
		ret = bcm6856_worker_set_role_locked(rnr, 8U, BCM6858_ROLE_WFO_5G);
		if (ret)
			goto out_del_natc;
	}
	was_active = (rnr_wmb_read(rnr, 8U, WFO_SRAM_ACTIVE) != 0U);
	rnr_wmb_write(rnr, 8U, RNR_WMB_QUIESCE, 1U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_ACTIVE, 0U);
	wmb();
	udelay(20);
	bcm6858_wfo_wait_core_idle(rnr, 8U);
	rnr_wmb_write(rnr, 8U, RNR_WMB_QUIESCE, 0U);

	old_fpm_base = rnr_wmb_read(rnr, 8U, WFO_SRAM_FPM_BASE_PA);
	old_radio_id = rnr_wmb_read(rnr, 8U, WFO_SRAM_RADIO_ID);
	old_ipc_pa = rnr_wmb_read(rnr, 8U, WFO_SRAM_IPC_DDR_PA);
	old_meta = rnr_wmb_read(rnr, 8U, WFO_SRAM_CUR_RX_META);
	old_pktid = rnr_wmb_read(rnr, 8U, WFO_SRAM_CUR_RX_PKTID);

	rnr_wmb_write(rnr, 8U, WFO_SRAM_FPM_BASE_PA, (u32)g_wfo_eng.fpm_phys);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_RADIO_ID, 0U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_IPC_DDR_PA, (u32)rnr->ipc_ddr_pa);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_CUR_RX_PKTID,
		      BCM6858_WFO_PKTID_FPM_BIT | fpm_idx);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_CUR_RX_META, (64U << 16) | (32U << 8));
	rnr_wmb_write(rnr, 8U, WFO_SRAM_DMA_US_PD + 0U, 0U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_DMA_US_PD + 4U, 0U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_DMA_US_PD + 8U, 0U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_DMA_US_PD + 12U, 0U);
	seq_before = rnr_wmb_read(rnr, 8U, RNR_WMB_DONE_SEQ);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_US_DRYRUN, 2U);
	wmb();

	/* Wake Core 8 Thread 0 to execute real wfo_us_natc_try */
	writel(0U, rnr_core_regs(rnr, 8U) + RNR_CPU_WAKEUP);
	wmb();

	seq_after = seq_before;
	for (tries = 0; tries < 500; tries++) {
		seq_after = rnr_wmb_read(rnr, 8U, RNR_WMB_DONE_SEQ);
		if (seq_after != seq_before)
			break;
		udelay(10);
	}

	tr.valid = true;
	tr.fpm_idx = fpm_idx;
	tr.dryrun_sts = rnr_wmb_read(rnr, 8U, WFO_SRAM_US_DRYRUN);
	tr.pd_w2 = rnr_wmb_read(rnr, 8U, WFO_SRAM_DMA_US_PD + 0U);
	tr.pd_w3 = rnr_wmb_read(rnr, 8U, WFO_SRAM_DMA_US_PD + 4U);
	tr.pd_w0 = rnr_wmb_read(rnr, 8U, WFO_SRAM_DMA_US_PD + 8U);
	tr.pd_w1 = rnr_wmb_read(rnr, 8U, WFO_SRAM_DMA_US_PD + 12U);

	rmb();
	memcpy(out_pkt, (u8 *)fpm_va + 32U, sizeof(out_pkt));
	out_ip = (struct iphdr *)(out_pkt + ETH_HLEN);
	out_udp = (struct udphdr *)(out_pkt + ETH_HLEN + 20);

	tr.dmac_ok = (memcmp(out_pkt, test_dmac, ETH_ALEN) == 0) ? 1 : 0;
	tr.smac_ok = (memcmp(out_pkt + ETH_ALEN, test_smac, ETH_ALEN) == 0) ? 1 : 0;
	tr.nat_ok = (out_ip->ttl == 63 &&
		     out_ip->saddr == htonl(0xcb007108U) &&
		     out_ip->daddr == htonl(0xc6336414U) &&
		     out_udp->source == htons(54321U) &&
		     out_udp->dest == htons(443U)) ? 1 : 0;
	tr.csum_ok = (ip_fast_csum((unsigned char *)out_ip, out_ip->ihl) == 0 &&
		      csum_tcpudp_magic(out_ip->saddr, out_ip->daddr, 30,
					IPPROTO_UDP,
					csum_partial(out_udp, 30, 0)) == 0) ? 1 : 0;
	tr.pd_ok = (tr.pd_w0 == 4U &&
		    tr.pd_w1 == (BIT(31) | 64U) &&
		    tr.pd_w2 == BIT(31) &&
		    tr.pd_w3 == ((32U << 18) | fpm_idx)) ? 1 : 0;
	tr.pass = (seq_after != seq_before && tr.dryrun_sts == 3U &&
		   tr.dmac_ok && tr.smac_ok && tr.nat_ok &&
		   tr.csum_ok && tr.pd_ok);
	tr.elapsed_us = (u32)ktime_us_delta(ktime_get(), t0);
	tr.timestamp_ms = ktime_to_ms(ktime_get_boottime());
	rnr->wfo_bridge_test = tr;

	/* Restore Core 8 SRAM & state */
	rnr_wmb_write(rnr, 8U, WFO_SRAM_US_DRYRUN, 0U);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_FPM_BASE_PA, old_fpm_base);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_RADIO_ID, old_radio_id);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_IPC_DDR_PA, old_ipc_pa);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_CUR_RX_META, old_meta);
	rnr_wmb_write(rnr, 8U, WFO_SRAM_CUR_RX_PKTID, old_pktid);
	wmb();
	if (was_active) {
		rnr_wmb_write(rnr, 8U, WFO_SRAM_ACTIVE, 1U);
		wmb();
		writel(0U, rnr_core_regs(rnr, 8U) + RNR_CPU_WAKEUP);
		wmb();
	} else if (!was_loaded && prev_role != BCM6858_ROLE_WFO_5G) {
		(void)bcm6856_worker_set_role_locked(rnr, 8U, prev_role);
	}

	dev_info(rnr->dev,
		 "WFO Zero-RF NATC bridge test %s (dryrun=%u dmac=%u smac=%u nat=%u csum=%u pd=%u fpm=%u us=%u)\n",
		 tr.pass ? "PASS" : "FAIL", tr.dryrun_sts, tr.dmac_ok,
		 tr.smac_ok, tr.nat_ok, tr.csum_ok, tr.pd_ok, tr.fpm_idx,
		 tr.elapsed_us);
	ret = tr.pass ? 0 : -EIO;

out_del_natc:
	if (natc_added)
		bcm6856_natc_del(rnr, 0, &key, ddr_idx);
out_restore_smac:
	memcpy((u8 *)rnr->ipc_ddr_va + BCM6858_IPC_WFO_CFG_OFF + 0x40U + 7U * 8U,
	       saved_smac, 8U);
	dma_wmb();
	bcm6858_wfo_fpm_free(rnr, fpm_idx, BCM6858_WFO_FPM_BUF_SIZE);
	return ret;
}

/* Optional convenience parser for core_ctrl_store:
 *   "wfo enable" | "wfo disable" | "wfo enable <0|1>" | "wfo disable <0|1>"
 * Returns -ENOENT if command does not start with "wfo ". */
static int __maybe_unused
bcm6858_wfo_handle_ctrl_cmd(struct bcm6856_rnr_dev *rnr, const char *p)
{
	char sub[16];
	u32 radio = 0;
	int n, sel = -1, ret;
	bool en;

	if (strncmp(p, "wfo ", 4) != 0)
		return -ENOENT;

	n = sscanf(p + 4, "%15s %u", sub, &radio);
	if (n < 1)
		return -EINVAL;
	if (!strcmp(sub, "enable") || !strcmp(sub, "on") || !strcmp(sub, "1"))
		en = true;
	else if (!strcmp(sub, "disable") || !strcmp(sub, "off") || !strcmp(sub, "0"))
		en = false;
	else
		return -EINVAL;

	if (n >= 2) {
		if (radio >= BCM6858_WFO_MAX_RADIOS)
			return -EINVAL;
		sel = (int)radio;
	}

	mutex_lock(&rnr->lock);
	ret = bcm6858_wfo_set_enable_locked(rnr, sel, en);
	mutex_unlock(&rnr->lock);
	return ret;
}

/* -------------------------------------------------------------------------
 * Locked Sysfs Telemetry Emitter (called from wfo_status_show)
 * ------------------------------------------------------------------------- */
static ssize_t __maybe_unused
bcm6858_wfo_emit_engine_status(struct bcm6856_rnr_dev *rnr, char *buf,
			       ssize_t len)
{
	u32 r, f, radios_active = 0, flowrings_total = 0;
	u64 total_tx = 0, total_rx = 0, total_tx_freed = 0, total_rx_refill = 0;
	u32 per_r_fr[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_tx[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_drops[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_rx[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_rxslow[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_txcpl[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_rxcpl[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_refill[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_fp_tx[BCM6858_WFO_MAX_RADIOS] = {};
	u64 per_r_us_natc[BCM6858_WFO_MAX_RADIOS] = {};
	u32 per_r_ops[BCM6858_WFO_MAX_RADIOS] = {};
	u32 per_r_faults[BCM6858_WFO_MAX_RADIOS] = {};
	u32 c3_ds_pkts = 0, c1_us_pkts = 0;
	struct bcm6858_wfo_bridge_test_result bt;
	bool per_r_active[BCM6858_WFO_MAX_RADIOS] = {};
	bool per_r_redir[BCM6858_WFO_MAX_RADIOS] = {};
	bool fpm_ok;
	u32 emitted_fr = 0;

	if (!rnr || len >= PAGE_SIZE - 160)
		return len;

	fpm_ok = g_wfo_eng.fpm_pool ?
		 bcm6858_wfo_fpm_hw_ready(rnr) :
		 (rnr->fpm && bcm6856_xrdp_get_fpm_phys() != 0 &&
		  (readl_relaxed(rnr->fpm + FPM_CTL) & FPM_CTL_POOL1_EN) != 0U);

	if (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(3U) &&
	    rnr->cores[3].role == BCM6856_ROLE_RX_DMA && rnr->cores[3].fw_loaded)
		c3_ds_pkts = rnr_wmb_read(rnr, 3U, C3_SRAM_WFO_DS_PKTS);
	if (rnr->rnr_workers && bcm6856_xrdp_rnr_is_powered(1U) &&
	    rnr->cores[1].role == BCM6856_ROLE_TX_QOS && rnr->cores[1].fw_loaded)
		c1_us_pkts = rnr_wmb_read(rnr, 1U, C1_SRAM_WFO_US_PKTS);

	for (r = 0; r < BCM6858_WFO_MAX_RADIOS; r++) {
		struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[r];
		unsigned long flags;
		u32 rnr_rx = 0, rnr_txcpl = 0, rnr_rxcpl = 0, rnr_refill = 0;
		u32 rnr_us_natc = 0, rnr_fp_tx = 0;

		if (bcm6858_wfo_core_sram_live(rnr, rs->core, r)) {
			rnr_rx = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(1));
			rnr_txcpl = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(2));
			rnr_rxcpl = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(3));
			rnr_refill = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(4));
			rnr_us_natc = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(8));
			rnr_fp_tx = rnr_wmb_read(rnr, rs->core, RNR_WMB_STAT(9));
			per_r_ops[r] = rnr_wmb_read(rnr, rs->core, RNR_WMB_OPS);
			per_r_faults[r] = rnr_wmb_read(rnr, rs->core, RNR_WMB_FAULTS);
		}

		spin_lock_irqsave(&rs->lock, flags);
		per_r_active[r] = rs->enabled;
		per_r_redir[r] = rs->d2h_redir;
		per_r_tx[r] = rs->tx_pkts;
		per_r_drops[r] = rs->tx_drops;
		per_r_rxslow[r] = rs->rx_slow;
		per_r_rx[r] = rs->saved_rnr_rx_pkts + rnr_rx + rs->host_rxcpl;
		per_r_txcpl[r] = rs->saved_rnr_txcpl + rnr_txcpl + rs->host_txcpl;
		per_r_rxcpl[r] = rs->saved_rnr_rxcpl + rnr_rxcpl + rs->host_rxcpl;
		per_r_refill[r] = rs->saved_rnr_rx_refill + rnr_refill + rs->host_rx_refill;
		per_r_fp_tx[r] = rs->saved_rnr_fp_tx + rnr_fp_tx;
		per_r_us_natc[r] = rs->saved_rnr_us_natc + rnr_us_natc;
		for (f = 0; f < BCM6858_WFO_MAX_FLOWRINGS; f++) {
			if (rs->flowrings[f].active)
				per_r_fr[r]++;
		}
		spin_unlock_irqrestore(&rs->lock, flags);

		if (per_r_active[r])
			radios_active++;
		flowrings_total += per_r_fr[r];
		total_tx += per_r_tx[r];
		total_rx += per_r_rx[r];
		total_tx_freed += per_r_txcpl[r];
		total_rx_refill += per_r_refill[r];
	}

	len += sysfs_emit_at(buf, len,
			     "wfo_engine enabled=%u radios_active=%u fpm_pool_ok=%u "
			     "flowrings_total=%u tx_offload_pkts=%llu rx_offload_pkts=%llu "
			     "fpm_tx_freed=%llu fpm_rx_refill=%llu\n",
			     radios_active ? 1U : 0U, radios_active,
			     fpm_ok ? 1U : 0U, flowrings_total,
			     total_tx, total_rx, total_tx_freed, total_rx_refill);

	for (r = 0; r < BCM6858_WFO_MAX_RADIOS && len < PAGE_SIZE - 160; r++) {
		len += sysfs_emit_at(buf, len,
				     "  wfo_r%u core=%u active=%u d2h_redir=%u ctl_on_cpu=1 "
				     "flowrings=%u tx_pkts=%llu tx_drops=%llu rx_pkts=%llu "
				     "rx_slow=%llu txcpl=%llu rxcpl=%llu rx_refill=%llu "
				     "rnr_ops=%u rnr_faults=%u\n",
				     r, 8U + r,
				     per_r_active[r] ? 1U : 0U,
				     per_r_redir[r] ? 1U : 0U,
				     per_r_fr[r], per_r_tx[r], per_r_drops[r],
				     per_r_rx[r], per_r_rxslow[r],
				     per_r_txcpl[r], per_r_rxcpl[r],
				     per_r_refill[r], per_r_ops[r],
				     per_r_faults[r]);
	}

	for (r = 0; r < BCM6858_WFO_MAX_RADIOS && emitted_fr < 8U && len < PAGE_SIZE - 160; r++) {
		struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[r];

		for (f = 0; f < BCM6858_WFO_MAX_FLOWRINGS && emitted_fr < 8U &&
		     len < PAGE_SIZE - 160; f++) {
			struct bcm6858_wfo_flowring_desc snap;
			bool off;
			u64 tx;
			unsigned long flags;

			spin_lock_irqsave(&rs->lock, flags);
			if (!rs->flowrings[f].active) {
				spin_unlock_irqrestore(&rs->lock, flags);
				continue;
			}
			snap = rs->flowrings[f];
			off = rs->offloaded[f];
			tx = rs->fr_tx_pkts[f];
			spin_unlock_irqrestore(&rs->lock, flags);

			len += sysfs_emit_at(buf, len,
					     "  fr r=%u id=%u ring=%u if=%u prio=%u uc=%u off=%u da=%pM tx=%llu\n",
					     r, snap.flowid, snap.ring_id,
					     snap.ifidx, snap.prio,
					     snap.is_unicast ? 1U : 0U,
					     off ? 1U : 0U, snap.da, tx);
			emitted_fr++;
		}
	}

	len += sysfs_emit_at(buf, len,
			     "wfo_bridge ds_c3_pkts=%u us_c1_pkts=%u r0_fp_tx=%llu r0_us_natc=%llu "
			     "r1_fp_tx=%llu r1_us_natc=%llu\n",
			     c3_ds_pkts, c1_us_pkts,
			     per_r_fp_tx[0], per_r_us_natc[0],
			     per_r_fp_tx[1], per_r_us_natc[1]);

	mutex_lock(&rnr->lock);
	bt = rnr->wfo_bridge_test;
	mutex_unlock(&rnr->lock);
	if (bt.valid) {
		len += sysfs_emit_at(buf, len,
				     "wfo_bridge_test valid=1 pass=%u dryrun_sts=%u fpm_idx=%u "
				     "dmac_ok=%u smac_ok=%u nat_ok=%u csum_ok=%u pd_ok=%u "
				     "pd=0x%08x/0x%08x/0x%08x/0x%08x us=%u\n",
				     bt.pass ? 1U : 0U, bt.dryrun_sts, bt.fpm_idx,
				     bt.dmac_ok, bt.smac_ok, bt.nat_ok,
				     bt.csum_ok, bt.pd_ok,
				     bt.pd_w0, bt.pd_w1, bt.pd_w2, bt.pd_w3,
				     bt.elapsed_us);
	} else {
		len += sysfs_emit_at(buf, len, "wfo_bridge_test valid=0\n");
	}

	return len;
}

/* -------------------------------------------------------------------------
 * Engine Init / Exit (called from bcm6856_rnr_probe / bcm6856_rnr_remove)
 * ------------------------------------------------------------------------- */
static int __maybe_unused bcm6858_wfo_engine_init(struct bcm6856_rnr_dev *rnr)
{
	u32 r, i;
	int ret;

	static_assert(sizeof(struct bcm6858_wfo_txinj_slot) == 64);
	static_assert(sizeof(struct bcm6858_wfo_rxslow_slot) == 2048);

	memset(&g_wfo_eng, 0, sizeof(g_wfo_eng));
	g_wfo_eng.rnr = rnr;

	for (r = 0; r < BCM6858_WFO_MAX_RADIOS; r++) {
		struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[r];

		spin_lock_init(&rs->lock);
		rs->radio_id = r;
		rs->core = 8U + r;
		INIT_DELAYED_WORK(&rs->rx_work, bcm6858_wfo_rx_work_fn);
		for (i = 0; i < BCM6858_WFO_MAX_FLOWRINGS; i++)
			rs->fr_sram_slot[i] = -1;
	}

	if (!rnr || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return 0;

	(void)bcm6858_wfo_ensure_fpm_pool(rnr);
	bcm6858_wfo_sync_ipc_cfg_locked(rnr);

	ret = bcm6858_wfo_register_engine(&bcm6858_wfo_eng_ops);
	if (ret) {
		dev_warn(rnr->dev, "WFO engine register failed: %d\n", ret);
		return ret;
	}
	g_wfo_eng.registered = true;
	return 0;
}

static void __maybe_unused bcm6858_wfo_engine_exit(struct bcm6856_rnr_dev *rnr)
{
	u32 r;

	if (!rnr || rnr->soc->soc_id != BCM685XX_RNR_SOC_6858)
		return;

	mutex_lock(&rnr->lock);
	(void)bcm6858_wfo_set_enable_locked(rnr, -1, false);
	mutex_unlock(&rnr->lock);

	if (g_wfo_eng.registered) {
		bcm6858_wfo_unregister_engine(&bcm6858_wfo_eng_ops);
		g_wfo_eng.registered = false;
	}

	for (r = 0; r < BCM6858_WFO_MAX_RADIOS; r++) {
		struct bcm6858_wfo_radio_state *rs = &g_wfo_eng.radio[r];

		cancel_delayed_work_sync(&rs->rx_work);
		bcm6858_wfo_drain_radio_fpm_tokens(rnr, rs);
		if (rs->txinj_va) {
			dma_free_coherent(rnr->dev,
					  BCM6858_WFO_TXINJ_SLOTS * sizeof(*rs->txinj_va),
					  rs->txinj_va, rs->txinj_pa);
			rs->txinj_va = NULL;
			rs->txinj_pa = 0;
		}
		if (rs->fp_txinj_va) {
			dma_free_coherent(rnr->dev,
					  BCM6858_WFO_TXINJ_SLOTS * sizeof(*rs->fp_txinj_va),
					  rs->fp_txinj_va, rs->fp_txinj_pa);
			rs->fp_txinj_va = NULL;
			rs->fp_txinj_pa = 0;
		}
		if (rs->rxslow_va) {
			dma_free_coherent(rnr->dev,
					  BCM6858_WFO_RXSLOW_SLOTS * sizeof(*rs->rxslow_va),
					  rs->rxslow_va, rs->rxslow_pa);
			rs->rxslow_va = NULL;
			rs->rxslow_pa = 0;
		}
	}

	if (g_wfo_eng.fpm_pool) {
		memunmap(g_wfo_eng.fpm_pool);
		g_wfo_eng.fpm_pool = NULL;
	}
	g_wfo_eng.fpm_pool_ok = false;
	g_wfo_eng.rnr = NULL;
}

#endif /* _BCM6858_WFO_ENGINE_H_ */
