// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Broadcom BCM68560_B1 (Tianyi TEWA-1108V) Pure-Source XG-PON1 & GPON
 * Hardware MAC Subdriver.
 *
 * Hardware Windows:
 *   - XG-PON1 (NGPON): 0x82db4000..0x82dc1fff (GIC SPI 105 TX0, 106 TX1, 107 RX)
 *   - GPON TX:         0x82db0000..0x82db0fff (GIC SPI 98)
 *   - GPON RX:         0x82db1000..0x82db1fff (GIC SPI 99)
 *
 * Non-negotiable Silicon & Field Safety Invariants:
 *   - Every MMIO access is strictly gated by (mac_clocked && serdes_pll_lock &&
 *     mac_regs_safe) to prevent unclocked UBUS hangs / external aborts.
 *   - Hard-IRQ handler NEVER takes pon->lock (R-MAC-02: zero AB-BA deadlock);
 *     it masks/W1C-clears HW status and dispatches to mac_irq_work.
 *   - OMCC T-CONT (NGPON T-CONT 39 / GPON T-CONT 0) & flow 0 are protected from
 *     all clear/dealloc paths (R-MAC-05).
 *   - O4->O5 Ranging_Time waits 250..400 us (>=2 DS frames) and queues ACK(OK)
 *     BEFORE carrier-UP / OMCI notification (R-MAC-06).
 *   - Multicast GEM updates NEVER flap pon0 carrier (R-NETDEV-01).
 *   - Upstream AES-disabled OLTs skip US key-switch wait on Key_Control confirm.
 *   - GPON TEN.TXEN updates enforce the mandatory RDYIND (0x82db019c) handshake;
 *     GPON GEM disable while synced enforces the SF_CNTR 1-frame drain quirk;
 *     GPON UPLM arming enforces the 5x TPVLD.UPLVD readback retry quirk.
 *   - Dark-fiber hardware loopback strictly forces laser OFF via
 *     PON_LASER_INH_LOOPBACK.
 */

#include <crypto/aes.h>
#include <linux/bcm6856_xrdp_offload.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "bcm6856_pon.h"

/* =========================================================================
 * 1. NGPON (0x82db4000) Register Offsets & Bitfields
 * ========================================================================= */

/* NGPON_RX_GEN (+0x0000) */
#define NGPON_RX_RCVRSTAT		0x0000U
#define NGPON_RX_RCVRSTAT_FRAME_SYNC	BIT(0)
#define NGPON_RX_RCVRSTAT_XGEM_SYNC	BIT(1)
#define NGPON_RX_RCVRSTAT_PONID_CONS	BIT(2)
#define NGPON_RX_RCVRSTAT_FWI		BIT(3)

#define NGPON_RX_RCVRCFG		0x0004U
#define NGPON_RX_RCVRCFG_RX_EN		BIT(0)
#define NGPON_RX_RCVRCFG_DESC_DIS	BIT(1)
#define NGPON_RX_RCVRCFG_MODE_MASK	GENMASK(3, 2)
#define NGPON_RX_RCVRCFG_MODE_XGPON	(0U << 2)
#define NGPON_RX_RCVRCFG_MODE_XGSPON	(1U << 2)
#define NGPON_RX_RCVRCFG_LPBK_EN	BIT(4)
#define NGPON_RX_RCVRCFG_TMF_EN		BIT(5)
#define NGPON_RX_RCVRCFG_DATA_INV	BIT(8)

#define NGPON_RX_SYNC_CFG		0x0008U
#define NGPON_RX_SYNC_CFG_DEFAULT	0x00000232U /* M2=2, M1=3, PONID=2 */
#define NGPON_RX_SYNC_STAT		0x000cU
#define NGPON_RX_PSYNC_MS		0x0010U
#define NGPON_RX_PSYNC_LS		0x0014U
#define NGPON_RX_PSYNC_MS_VAL		0xc5e51840U
#define NGPON_RX_PSYNC_LS_VAL		0xfd59bb49U
#define NGPON_RX_FRAME_LEN		0x0018U
#define NGPON_RX_FRAME_LEN_10G		0x000097e0U /* 38,880 32-bit words */
#define NGPON_RX_RANDOM_SEED		0x001cU
#define NGPON_RX_PONID_MS		0x0020U
#define NGPON_RX_PONID_LS		0x0024U
#define NGPON_RX_SFC_MS			0x0028U
#define NGPON_RX_SFC_LS			0x002cU

/* NGPON_RX_INT (+0x0080) — GIC SPI 107 */
#define NGPON_RX_INT_ISR		0x0080U
#define NGPON_RX_INT_ISM		0x0084U
#define NGPON_RX_INT_IER		0x0088U
#define NGPON_RX_INT_ITR		0x008cU
#define NGPON_RX_IRQ_TM_FIFO_OVF	BIT(0)
#define NGPON_RX_IRQ_BW_FIFO_OVF	BIT(1)
#define NGPON_RX_IRQ_AES_FAIL		BIT(2)
#define NGPON_RX_IRQ_FWI_CHNG		BIT(3)
#define NGPON_RX_IRQ_LOF_CHNG		BIT(4)
#define NGPON_RX_IRQ_LCDG_CHNG		BIT(5)
#define NGPON_RX_IRQ_LB_FIFO_OVF	BIT(6)
#define NGPON_RX_IRQ_PONID_INCONSIST	BIT(11)
#define NGPON_RX_IRQ_FEC_FATAL		BIT(13)
#define NGPON_RX_IRQ_OVF_MASK		(NGPON_RX_IRQ_TM_FIFO_OVF | \
					 NGPON_RX_IRQ_BW_FIFO_OVF | \
					 NGPON_RX_IRQ_LB_FIFO_OVF)
#define NGPON_RX_IRQ_SAFE_MASK		(NGPON_RX_IRQ_FWI_CHNG | \
					 NGPON_RX_IRQ_LOF_CHNG | \
					 NGPON_RX_IRQ_LCDG_CHNG | \
					 NGPON_RX_IRQ_PONID_INCONSIST)

/* NGPON_RX_PLOAM (+0x0090) & NGPON_RX_PLP2 (+0x00a8) */
#define NGPON_RX_PLOAM_TRFC(i)		(0x0090U + 4U * (i))
#define NGPON_RX_PLOAM_BCST		0x0098U
#define NGPON_RX_PLOAM_GENCFG		0x009cU
#define NGPON_RX_PLP2_BCST(i)		(0x00a8U + 4U * (i))
#define NGPON_RX_PLOAM_FILT_EN		BIT(10)
#define NGPON_RX_PLOAM_GLOBAL_EN	BIT(0)

/* NGPON_RX_TOD (+0x00a0) */
#define NGPON_RX_TOD_CONG_THR		0x00b0U

/* NGPON_RX_BWMAP (+0x0100) */
#define NGPON_RX_TRFC_ALLOCID(i)	(0x0100U + 4U * (i))
#define NGPON_RX_RNGNG_ALLOCID(i)	(0x01a0U + 4U * (i))
#define NGPON_RX_TRFC_ALLOCID_EN1	0x01b0U
#define NGPON_RX_TRFC_ALLOCID_EN2	0x01b4U
#define NGPON_RX_RNGNG_ALLOCID_EN	0x01b8U
#define NGPON_RX_TRFC_TCNT_ASSOC(k)	(0x01c0U + 4U * (k))
#define NGPON_RX_RNGNG_TCNT_ASSOC	0x01e8U
#define NGPON_RX_BWCNT_ASSOC		0x01ecU

/* NGPON_RX_ASSIGN (+0x0200) */
#define NGPON_RX_FLOW(f)		(0x0200U + 4U * (f))
#define NGPON_RX_FLOW_PORTID_MASK	0x0000ffffU
#define NGPON_RX_FLOW_PRIO_SHIFT	16
#define NGPON_RX_FLOW_ENC_SHIFT		18
#define NGPON_RX_FLOW_CRC_EN		BIT(20)
#define NGPON_RX_FLOW_EN		BIT(24)
#define NGPON_RX_LAST_FLOW		0x0600U

/* NGPON_RX_ENC (+0x0700) */
#define NGPON_RX_ENC_KEY_VALID		0x0700U
#define NGPON_RX_ENC_PLOAM_LOAD		0x0704U
#define NGPON_RX_ENC_KEY1_ONU1(w)	(0x0710U + 4U * (w))
#define NGPON_RX_ENC_KEY2_ONU1(w)	(0x0720U + 4U * (w))
#define NGPON_RX_ENC_PLOAMIK_ONU1(w)	(0x0750U + 4U * (w))
#define NGPON_RX_ENC_PLOAMIK_ONU2(w)	(0x0760U + 4U * (w))
#define NGPON_RX_ENC_PLOAMIK_BCST(w)	(0x0770U + 4U * (w))
#define NGPON_RX_ENC_CMACK2_ONU1(w)	(0x0780U + 4U * (w))
#define NGPON_RX_ENC_CMACK2_ONU2(w)	(0x0790U + 4U * (w))
#define NGPON_RX_ENC_CMACK2_BCST(w)	(0x07a0U + 4U * (w))
#define NGPON_RX_ENC_KEY1_MCST(w)	(0x07b0U + 4U * (w))
#define NGPON_RX_ENC_KEY2_MCST(w)	(0x07c0U + 4U * (w))

/* NGPON_RX_PROPRIETARY (+0x0f00) */
#define NGPON_RX_PROP_SYNC_CFG		0x0f00U
#define NGPON_RX_PROP_SYNC_CFG_INIT	0x00000202U
#define NGPON_RX_PROP_DBG_GENSTAT	0x0f10U
#define NGPON_RX_PROP_PM_BIP_ERR	0x0f18U
#define NGPON_RX_PROP_IDLE_PORTID	0x0f28U

/* NGPON_RX_PM (+0x1000) */
#define NGPON_RX_PM_SYNC_LOF		0x1000U
#define NGPON_RX_PM_BWMAP_HEC_ERR	0x1004U
#define NGPON_RX_PM_HLEND_HEC_ERR	0x100cU
#define NGPON_RX_PM_DEL_LCDG		0x1010U
#define NGPON_RX_PM_PONID_HEC_ERR	0x1014U
#define NGPON_RX_PM_DEL_PASS_PKT	0x101cU
#define NGPON_RX_PM_XHP_PASS_PKT	0x1028U
#define NGPON_RX_PM_XGEM_OVERRUN	0x1058U
#define NGPON_RX_PM_FEC_BIT_ERR		0x1060U
#define NGPON_RX_PM_FEC_SYM_ERR		0x1064U
#define NGPON_RX_PM_FEC_CW_ERR		0x1068U
#define NGPON_RX_PM_FEC_UC_CW		0x106cU
#define NGPON_RX_PM_XHP_XGEM_FLOW(f)	(0x1400U + 4U * (f))
#define NGPON_RX_PM_XHP_BYTES_FLOW(f)	(0x1800U + 4U * (f))

/* NGPON_TX_CFG (relative to pon->ngpon_tx: +0x4000 on 6856, +0x8000 on 6858) */
#define NGPON_TX_ONU_TX_EN		0x0000U
#define NGPON_TX_ONU_TX_EN_EN		BIT(0)
#define NGPON_TX_ONU_TX_EN_STD_XGS	BIT(1)
#define NGPON_TX_ONU_TX_EN_SPD_10G	BIT(2)

#define NGPON_TX_FUNC_EN		0x0004U
#define NGPON_TX_FUNC_EN_SCR		BIT(0)
#define NGPON_TX_FUNC_EN_BIP		BIT(1)
#define NGPON_TX_FUNC_EN_FEC		BIT(2)
#define NGPON_TX_FUNC_EN_ENC		BIT(6)
#define NGPON_TX_FUNC_EN_S_LSB		BIT(8) /* Mandatory bit 8 (0x100) */
#define NGPON_TX_FUNC_EN_ACTIVE		(NGPON_TX_FUNC_EN_SCR | \
					 NGPON_TX_FUNC_EN_BIP | \
					 NGPON_TX_FUNC_EN_FEC | \
					 NGPON_TX_FUNC_EN_ENC | \
					 NGPON_TX_FUNC_EN_S_LSB)

#define NGPON_TX_DAT_POL		0x000cU
#define NGPON_TX_RNG_DLY		0x0010U
#define NGPON_TX_DV_CFG			0x0018U
#define NGPON_TX_TCONT_ONU_MAP(t)	(0x004cU + 4U * (t))
#define NGPON_TX_TCONT_FLUSH		0x00fcU
#define NGPON_TX_ONU_PLM_MAP(i)		(0x0100U + 4U * (i))
#define NGPON_TX_FIFO_GRP_CFG(g)	(0x010cU + 4U * (g))
#define NGPON_TX_FIFO_Q_CFG(q)		(0x011cU + 4U * (q))
#define NGPON_TX_PD_Q_CFG(q)		(0x013cU + 4U * (q))
#define NGPON_TX_PD_GRP_CFG(g)		(0x015cU + 4U * (g))
#define NGPON_TX_DBR_CFG		0x016cU
#define NGPON_TX_XGEM_PYLD_MIN		0x0210U
#define NGPON_TX_TCONT_CNT_MAP		0x0214U
#define NGPON_TX_PLM_CFG(i)		(0x0218U + 4U * (i))
#define NGPON_TX_PLM_CFG_PRSSTNT	BIT(0)
#define NGPON_TX_PLM_CFG_VALID		BIT(1)
#define NGPON_TX_PLM_CFG_SW_EN		BIT(2)
#define NGPON_TX_PLM_CFG_USE_DEF	BIT(3)

#define NGPON_TX_ROGUE_CTRL		0x0340U
#define NGPON_TX_ROGUE_LEVEL_CLR	BIT(0) /* 0=active, 1=clear/disabled */
#define NGPON_TX_ROGUE_DIFF_CLR		BIT(1) /* 0=active, 1=clear/disabled */
#define NGPON_TX_ROGUE_DV_SEL		BIT(2)
#define NGPON_TX_ROGUE_LEVEL_TIME	0x0344U
#define NGPON_TX_ROGUE_DIFF_TIME	0x0348U
#define NGPON_TX_LPB_Q_NUM		0x0354U
#define NGPON_TX_XGEM_HDR_OPT		0x035cU
#define NGPON_TX_PLM_0_STAT		0x0360U
#define NGPON_TX_LINE_RATE		0x0370U
#define NGPON_TX_START_OFFSET		0x0374U
#define NGPON_TX_FRAME_LEN_M1		0x0378U
#define NGPON_TX_IDLE_XGEM_LEN		0x037cU
#define NGPON_TX_AF_ERR_FILT		0x0380U
#define NGPON_TX_DYING_GASP		0x0384U
#define NGPON_TX_FLUSH_VALID_0		0x0390U
#define NGPON_TX_FLUSH_VALID_1		0x0394U
#define NGPON_TX_AUX_RESET_CFG		0x0398U /* BCM68560 only; absent on BCM68580 */

/* NGPON_TX_PROFILE (TX + 0x0600, stride 0x18, p = 0..3) */
#define NGPON_TX_PROF_CTRL(p)		(0x0600U + 0x18U * (p))
#define NGPON_TX_PROF_PREAMBLE0(p)	(0x0604U + 0x18U * (p))
#define NGPON_TX_PROF_PREAMBLE1(p)	(0x0608U + 0x18U * (p))
#define NGPON_TX_PROF_DELIM0(p)		(0x060cU + 0x18U * (p))
#define NGPON_TX_PROF_DELIM1(p)		(0x0610U + 0x18U * (p))
#define NGPON_TX_PROF_FEC_TYPE(p)	(0x0614U + 0x18U * (p))
#define NGPON_TX_PROF_EN		BIT(31)
#define NGPON_TX_PROF_FEC_IND		BIT(15)

/* NGPON_TX_PLOAM (TX + 0x0800) */
#define NGPON_TX_PLM_BUF0(w)		(0x0800U + 4U * (w))
#define NGPON_TX_PLM_BUF1(w)		(0x0830U + 4U * (w))
#define NGPON_TX_PLM_BUF2(w)		(0x0858U + 4U * (w))

/* NGPON_TX_ENC (TX + 0x1000) */
#define NGPON_TX_ENC_KEY_CFG_ONU1	0x1000U
#define NGPON_TX_ENC_KEY_CFG_ONU2	0x1004U
#define NGPON_TX_ENC_KEY1_ONU1(w)	(0x1008U + 4U * (w))
#define NGPON_TX_ENC_KEY2_ONU1(w)	(0x1018U + 4U * (w))
#define NGPON_TX_ENC_PLOAM_LOAD		0x1048U
#define NGPON_TX_ENC_PLOAMIK_ONU1(w)	(0x104cU + 4U * (w))
#define NGPON_TX_ENC_PLOAMIK_DFLT(w)	(0x106cU + 4U * (w))
#define NGPON_TX_ENC_CMACK2_ONU1(w)	(0x107cU + 4U * (w))
#define NGPON_TX_ENC_CMACK2_DFLT(w)	(0x109cU + 4U * (w))

/* NGPON_TX_STATUS (TX + 0x200c) & NGPON_TX_PERF_MON (TX + 0x4000) */
#define NGPON_TX_FLSH_DONE		0x200cU
#define NGPON_TX_Q_AVAIL(q)		(0x2010U + 4U * (q))
#define NGPON_TX_PM_ILGL_ACCS		0x4000U
#define NGPON_TX_PM_PCKT_CNT(g)		(0x4028U + 4U * (g))
#define NGPON_TX_PM_XGEM_FRM(g)		(0x4038U + 4U * (g))

/* NGPON_TX_INT (TX + 0x5000) — GIC SPI 105/106 (6856) or SPI 88/87 (6858) */
#define NGPON_TX_INT_ISR0		0x5000U
#define NGPON_TX_INT_ISM0		0x5004U
#define NGPON_TX_INT_IER0		0x5008U
#define NGPON_TX_INT_ISR1		0x5010U
#define NGPON_TX_INT_ISM1		0x5014U
#define NGPON_TX_INT_IER1		0x5018U
#define NGPON_TX_IRQ1_PLM0		BIT(0)
#define NGPON_TX_IRQ1_PLM1		BIT(1)
#define NGPON_TX_IRQ1_PLM2		BIT(2)
#define NGPON_TX_IRQ1_ERR_MASK		(BIT(8) | BIT(9) | BIT(10) | BIT(11))
#define NGPON_TX_IRQ1_ROG_DIF		BIT(12)
#define NGPON_TX_IRQ1_ROG_LEN		BIT(13)
#define NGPON_TX_IRQ1_SAFE_MASK		(NGPON_TX_IRQ1_PLM0 | \
					 NGPON_TX_IRQ1_ROG_DIF | \
					 NGPON_TX_IRQ1_ROG_LEN)

/* =========================================================================
 * 2. GPON TX (0x82db0000) & GPON RX (0x82db1000) Register Offsets
 * ========================================================================= */

/* GPON TX (pon->gpon_tx = 0x82db0000) */
#define GPON_TX_TDLY			0x0000U
#define GPON_TX_TEN			0x0004U
#define GPON_TX_TEN_TXEN		BIT(0)
#define GPON_TX_TEN_SCREN		BIT(1)
#define GPON_TX_TEN_BIPEN		BIT(2)
#define GPON_TX_TEN_FECEN		BIT(3)
#define GPON_TX_TEN_LOOPBEN		BIT(4)
#define GPON_TX_TEN_RNGEN		BIT(8)
#define GPON_TX_POL			0x0008U
#define GPON_TX_NPREP			0x0010U
#define GPON_TX_TPVLD			0x0014U
#define GPON_TX_TPVLD_UPLVD		BIT(4)
#define GPON_TX_TDBVLD			0x0018U
#define GPON_TX_TDBCONF			0x001cU
#define GPON_TX_TDBCONF_DBR_GEN_EN	BIT(8)
#define GPON_TX_TDBCONF_DBFLUSH		BIT(11)
#define GPON_TX_TPCLR			0x0020U

/* GPON TX IRQ (GIC SPI 98) */
#define GPON_TX_ISR0			0x0024U
#define GPON_TX_ISR1			0x0028U
#define GPON_TX_ISR2			0x002cU
#define GPON_TX_IER0			0x0030U
#define GPON_TX_IER1			0x0034U
#define GPON_TX_IER2			0x0038U
#define GPON_TX_IRQ0_NPLM		BIT(2)
#define GPON_TX_IRQ0_UPLM		BIT(3)
#define GPON_TX_IRQ0_RPLM		BIT(5)
#define GPON_TX_IRQ0_SAFE_MASK		(GPON_TX_IRQ0_NPLM | \
					 GPON_TX_IRQ0_UPLM | \
					 GPON_TX_IRQ0_RPLM)
#define GPON_TX_IRQ2_OVR		BIT(22)
#define GPON_TX_IRQ2_ROG_LVL		BIT(23)
#define GPON_TX_IRQ2_ROG_DIF		BIT(24)
#define GPON_TX_IRQ2_SAFE_MASK		(GPON_TX_IRQ2_ROG_LVL | \
					 GPON_TX_IRQ2_ROG_DIF)

#define GPON_TX_ONUID			0x0050U
#define GPON_TX_IND			0x0054U
#define GPON_TX_PROD(b)			(0x0060U + 4U * (b))
#define GPON_TX_PRODS			0x00a0U
#define GPON_TX_PRRB			0x00b0U
#define GPON_TX_DELC			0x00c0U
#define GPON_TX_QFORCNTR		0x0100U
#define GPON_TX_FLUSH			0x0194U
#define GPON_TX_FLSHDN			0x0198U
#define GPON_TX_RDYIND			0x019cU
#define GPON_TX_RDYIND_SET		BIT(0)
#define GPON_TX_RDYIND_RDY		BIT(8)
#define GPON_TX_DVSLP			0x01a0U
#define GPON_TX_DVSTP			0x01a4U
#define GPON_TX_DVHLD			0x01a8U
#define GPON_TX_ROGUE_EN		0x01c0U
#define GPON_TX_ROGUE_LEVEL_TIME	0x01c4U
#define GPON_TX_ROGUE_DIFF_TIME		0x01c8U

/* GPON TX PLOAM 13-byte buffers (NPLM0..3 descending!) */
#define GPON_TX_RPLM(b)			(0x0200U + 4U * (b))
#define GPON_TX_IPLM(b)			(0x0240U + 4U * (b))
#define GPON_TX_UPLM(b)			(0x0280U + 4U * (b))
#define GPON_TX_NPLM(slot, b)		(0x0380U - 0x40U * (slot) + 4U * (b))

/* GPON TX FIFO config & PM counters */
#define GPON_TX_PDP(q)			(0x0500U + 4U * (q))
#define GPON_TX_PDPGRP(g)		(0x0520U + 4U * (g))
#define GPON_TX_TQP(q)			(0x0530U + 4U * (q))
#define GPON_TX_TDQPGRP(g)		(0x0550U + 4U * (g))
#define GPON_TX_LBP			0x0570U
#define GPON_TX_PM_TPC(g)		(0x0a24U + 4U * (g))
#define GPON_TX_PM_TGC(g)		(0x0a34U + 4U * (g))

/* GPON RX (pon->gpon_rx = 0x82db1000) */
#define GPON_RX_RCVR_STATUS		0x0000U
#define GPON_RX_STS_LOF			BIT(0) /* 1=LOF, 0=SYNC */
#define GPON_RX_STS_FEC			BIT(1)
#define GPON_RX_STS_LCDG		BIT(2)

#define GPON_RX_RCVR_CONFIG		0x0004U
#define GPON_RX_CFG_DES_DIS		BIT(0)
#define GPON_RX_CFG_FEC_DIS		BIT(1)
#define GPON_RX_CFG_RX_DISABLE		BIT(2) /* 1=disabled, 0=enabled */
#define GPON_RX_CFG_LPBK_EN		BIT(3)

#define GPON_RX_LOF_PARAMS		0x0008U
#define GPON_RX_LOF_PARAMS_DEF		0x00000014U /* DELTA=4, ALPHA=1 */
#define GPON_RX_RANDOMSD		0x000cU

/* GPON RX IRQ (GIC SPI 99) */
#define GPON_RX_GRXISR			0x0010U
#define GPON_RX_GRXIER			0x0014U
#define GPON_RX_GRXITR			0x0018U
#define GPON_RX_IRQ_AES			BIT(2)
#define GPON_RX_IRQ_LOFCHNG		BIT(4)
#define GPON_RX_IRQ_LCDGCHNG		BIT(5)
#define GPON_RX_IRQ_FECCHNG		BIT(6)
#define GPON_RX_IRQ_FWI			BIT(8)
#define GPON_RX_IRQ_SAFE_MASK		(GPON_RX_IRQ_AES | \
					 GPON_RX_IRQ_LOFCHNG | \
					 GPON_RX_IRQ_LCDGCHNG | \
					 GPON_RX_IRQ_FECCHNG | \
					 GPON_RX_IRQ_FWI)

#define GPON_RX_PLOAM_ONUID(i)		(0x0020U + 4U * (i))
#define GPON_RX_PLOAM_DISABLE		BIT(8) /* 0=enabled, 1=disabled */
#define GPON_RX_PLOAM_PARAMS		0x0028U
#define GPON_RX_PLOAM_IDLE_FILTER	BIT(1)

#define GPON_RX_RANG_ALC_ID		0x0030U
#define GPON_RX_ALC_ID_CFG(i)		(0x0034U + 4U * (i))
#define GPON_RX_RANG_ALC_EN		0x00d4U
#define GPON_RX_ALC_ID_EN(g)		(0x00d8U + 4U * (g))
#define GPON_RX_ALC_TCNT_ASSOC(k)	(0x00f0U + 4U * (k))
#define GPON_RX_CONG_THRESH		0x0130U

#define GPON_RX_PORT_FULLCFG(f)		(0x0200U + 4U * (f))
#define GPON_RX_PORT_CFG(f)		(0x0280U + 4U * ((f) - 32U))
#define GPON_RX_PORT_ENC		BIT(12)
#define GPON_RX_PORT_PRIO_SHIFT		14
#define GPON_RX_PORT_DISABLE(g)		(0x0600U + 4U * (g))
#define GPON_RX_PORT_MASK		0x0620U
#define GPON_RX_PORT_LASTIND		0x0624U

#define GPON_RX_ENC_SF_CNTR		0x0700U
#define GPON_RX_ENC_KEY(w)		(0x0704U + 4U * (w))
#define GPON_RX_ENC_SWITCH_TIME		0x0714U
#define GPON_RX_ENC_SWITCH_ARM		BIT(30)

#define GPON_RX_PM_BWMAPERR		0x0a00U
#define GPON_RX_PM_PLOAMERR		0x0a04U
#define GPON_RX_PM_PLENDERR		0x0a08U
#define GPON_RX_PM_BIP			0x0a10U
#define GPON_RX_PM_GEMFRAG		0x0a14U
#define GPON_RX_PM_ETHPACK		0x0a18U
#define GPON_RX_PM_SYMERROR		0x0a20U
#define GPON_RX_PM_ETHBYTECNT		0x0a34U
#define GPON_RX_PM_FECUCCW		0x0a38U
#define GPON_RX_PM_FECCCW		0x0a3cU

/* =========================================================================
 * 3. Protocol Constants & Pending IRQ Flags
 * ========================================================================= */

/* Pending IRQ flags stored atomically in pon->mac_irq_pending */
#define MAC_IRQ_NGPON_RX_SYNC		BIT(0)
#define MAC_IRQ_NGPON_RX_ERR		BIT(1)
#define MAC_IRQ_NGPON_TX_PLM		BIT(2)
#define MAC_IRQ_NGPON_ROGUE		BIT(3)
#define MAC_IRQ_GPON_RX_SYNC		BIT(4)
#define MAC_IRQ_GPON_TX_PLM		BIT(5)
#define MAC_IRQ_GPON_ROGUE		BIT(6)
#define MAC_IRQ_PLOAM_RX		BIT(7)

/* ITU-T G.987.3 (XG-PON1) PLOAMd / PLOAMu Message Type IDs */
#define XGPON_PLOAMD_BURST_PROFILE	0x01U
#define XGPON_PLOAMD_ASSIGN_ONUID	0x03U
#define XGPON_PLOAMD_RANGING_TIME	0x04U
#define XGPON_PLOAMD_DEACTIVATE		0x05U
#define XGPON_PLOAMD_DISABLE_SN		0x06U
#define XGPON_PLOAMD_REQ_REG		0x09U
#define XGPON_PLOAMD_ASSIGN_ALLOC	0x0aU
#define XGPON_PLOAMD_KEY_CONTROL	0x0dU
#define XGPON_PLOAMD_SLEEP_ALLOW	0x12U
#define XGPON_PLOAMD_SYS_PROFILE	0x17U /* Combo-OLT broadcast: ignore */
#define XGPON_PLOAMD_CHAN_PROFILE	0x18U /* Combo-OLT broadcast: ignore */

#define XGPON_PLOAMU_SN_ONU		0x01U
#define XGPON_PLOAMU_REGISTRATION	0x02U
#define XGPON_PLOAMU_KEY_REPORT		0x05U
#define XGPON_PLOAMU_ACK		0x09U

/* ITU-T G.987.3 Table 11-16 Acknowledge completion codes */
#define XGPON_ACK_OK			0x00U
#define XGPON_ACK_NO_MSG		0x01U
#define XGPON_ACK_BUSY			0x02U
#define XGPON_ACK_UNKNOWN_MSG		0x03U
#define XGPON_ACK_PARAM_ERR		0x04U
#define XGPON_ACK_PROC_ERR		0x05U

/* ITU-T G.984.3 (GPON) PLOAMd / PLOAMu Message Type IDs */
#define GPON_PLOAMD_US_OVERHEAD		0x01U
#define GPON_PLOAMD_ASSIGN_ONUID	0x03U
#define GPON_PLOAMD_RANGING_TIME	0x04U
#define GPON_PLOAMD_DEACTIVATE		0x05U
#define GPON_PLOAMD_DISABLE_SN		0x06U
#define GPON_PLOAMD_ENC_PORTID		0x08U
#define GPON_PLOAMD_REQ_PASSWORD	0x09U
#define GPON_PLOAMD_ASSIGN_ALLOC	0x0aU
#define GPON_PLOAMD_NO_MESSAGE		0x0bU
#define GPON_PLOAMD_POPUP		0x0cU
#define GPON_PLOAMD_REQ_KEY		0x0dU
#define GPON_PLOAMD_CFG_PORTID		0x0eU
#define GPON_PLOAMD_KEY_SWITCH_TIME	0x13U
#define GPON_PLOAMD_EXT_BURST_LEN	0x14U
#define GPON_PLOAMD_PON_ID		0x15U

#define GPON_PLOAMU_SN_ONU		0x01U
#define GPON_PLOAMU_PASSWORD		0x02U
#define GPON_PLOAMU_NO_MESSAGE		0x04U
#define GPON_PLOAMU_ENC_KEY		0x05U
#define GPON_PLOAMU_ACK			0x09U

/* ITU-T G.987.3 / G.9807.1 / G.984.3 EqD timing constants (T_resp = 35 us) */
#define XGPON_US_FRAME_BITS		311040U  /* 2.48832 Gbps * 125 us */
#define XGPON_MIN_RESP_BITS		87091U   /* (35 * 2488320) / 1000 */
#define XGSPON_US_FRAME_BITS		1244160U /* 9.95328 Gbps * 125 us */
#define XGSPON_MIN_RESP_BITS		348364U  /* (35 * 9953280) / 1000 */
#define GPON_US_FRAME_BITS		155520U  /* 1.24416 Gbps * 125 us */
#define GPON_MIN_RESP_BITS		43545U   /* (35 * 1244160) / 1000 */

/* Default XG-PON1 PLOAM Integrity Key (0x55 * 16) */
static const u8 xgpon_default_ploam_ik[16] = {
	0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
	0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
};

/* ITU-T G.987.3 §15.2 / Table 15-1 key derivation labels */
static const u8 xgpon_label_sk[8] = {
	0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x4b, /* "SessionK" */
};

static const u8 xgpon_label_ploam_ik[16] = {
	0x50, 0x4c, 0x4f, 0x41, 0x4d, 0x49, 0x6e, 0x74, /* "PLOAMIntegrtyKey" */
	0x65, 0x67, 0x72, 0x74, 0x79, 0x4b, 0x65, 0x79,
};

static const u8 xgpon_label_omci_ik[16] = {
	0x4f, 0x4d, 0x43, 0x49, 0x49, 0x6e, 0x74, 0x65, /* "OMCIIntegrityKey" */
	0x67, 0x72, 0x69, 0x74, 0x79, 0x4b, 0x65, 0x79,
};

static const u8 xgpon_label_kek[16] = {
	0x4b, 0x65, 0x79, 0x45, 0x6e, 0x63, 0x72, 0x79, /* "KeyEncryptionKey" */
	0x70, 0x74, 0x69, 0x6f, 0x6e, 0x4b, 0x65, 0x79,
};

/* ITU-T G.987.3 §15.5.5 Key_Name ASCII suffix "3141592653589793" (16 bytes) */
static const u8 xgpon_key_name_suffix[16] = {
	'3', '1', '4', '1', '5', '9', '2', '6',
	'5', '3', '5', '8', '9', '7', '9', '3',
};

/* Pending session AES key material (protected by pon->lock, zeroed on stop) */
static u8 g_xgpon_data_key[2][16];
static bool g_xgpon_data_key_valid[2];
static bool g_xgpon_data_key_confirmed[2];
static u8 g_ngpon_pending_us_key[16];
static u8 g_ngpon_pending_us_key_idx;
static bool g_ngpon_pending_us_key_valid;
static u8 g_gpon_pending_key[16];
static bool g_gpon_pending_key_valid;

/* =========================================================================
 * 4. Clock / Reset Safety Gates (ZERO Unclocked UBUS Access)
 * ========================================================================= */

static inline bool ngpon_clk_ready(const struct bcm6856_pon_dev *pon)
{
	return pon && pon->ngpon && pon->ngpon_tx &&
	       READ_ONCE(pon->serdes.mac_clocked) &&
	       READ_ONCE(pon->serdes.serdes_pll_lock);
}

static inline bool ngpon_regs_safe(const struct bcm6856_pon_dev *pon)
{
	return ngpon_clk_ready(pon) && READ_ONCE(pon->mac.mac_regs_safe) &&
	       pon_mode_is_ngpon(READ_ONCE(pon->mac.hw_mode));
}

static inline bool gpon_clk_ready(const struct bcm6856_pon_dev *pon)
{
	return pon && pon->gpon_tx && pon->gpon_rx &&
	       READ_ONCE(pon->serdes.mac_clocked) &&
	       READ_ONCE(pon->serdes.serdes_pll_lock);
}

static inline bool gpon_regs_safe(const struct bcm6856_pon_dev *pon)
{
	return gpon_clk_ready(pon) && READ_ONCE(pon->mac.mac_regs_safe) &&
	       READ_ONCE(pon->mac.hw_mode) == BCM6856_PON_MODE_GPON;
}

/* =========================================================================
 * 5. Pure-C RFC 4493 AES-128 CMAC / K2 & GPON CRC-8 Helpers
 * ========================================================================= */

static void cmac_gf128_dbl(u8 out[16], const u8 in[16])
{
	u8 carry = 0;
	int i;

	for (i = 15; i >= 0; i--) {
		u8 next_carry = (in[i] & 0x80U) ? 1U : 0U;

		out[i] = (u8)((in[i] << 1) | carry);
		carry = next_carry;
	}
	if (carry)
		out[15] ^= 0x87U;
}

/*
 * RFC 4493 subkey K2 = dbl(dbl(AES_ECB_Enc(key, 0^128))).
 * Used by BCM68560 NGPON HW AES-CMAC-128 MIC engine over 40-byte PLOAM bodies.
 */
static int ngpon_compute_cmac_k2(const u8 key[16], u8 k2[16])
{
	struct crypto_aes_ctx ctx;
	u8 zero[16] = { 0 };
	u8 l[16], k1[16];
	int ret;

	ret = aes_expandkey(&ctx, key, AES_KEYSIZE_128);
	if (ret)
		return ret;

	aes_encrypt(&ctx, l, zero);
	cmac_gf128_dbl(k1, l);
	cmac_gf128_dbl(k2, k1);

	memzero_explicit(&ctx, sizeof(ctx));
	memzero_explicit(l, sizeof(l));
	memzero_explicit(k1, sizeof(k1));
	return 0;
}

/* Pure-C RFC 4493 AES-CMAC-128 for 16-byte or 24-byte Key_Name computation */
static int ngpon_aes_cmac128(const u8 key[16], const u8 *msg, size_t len,
			     u8 mac_out[16])
{
	struct crypto_aes_ctx ctx;
	u8 zero[16] = { 0 };
	u8 l[16], k1[16], k2[16], block[16], x[16] = { 0 };
	size_t n_blocks, i, j, rem;
	bool complete;
	int ret;

	ret = aes_expandkey(&ctx, key, AES_KEYSIZE_128);
	if (ret)
		return ret;

	aes_encrypt(&ctx, l, zero);
	cmac_gf128_dbl(k1, l);
	cmac_gf128_dbl(k2, k1);

	n_blocks = (len + 15U) / 16U;
	if (n_blocks == 0) {
		n_blocks = 1;
		complete = false;
	} else {
		complete = (len % 16U == 0);
	}

	for (i = 0; i + 1 < n_blocks; i++) {
		for (j = 0; j < 16; j++)
			block[j] = x[j] ^ msg[i * 16U + j];
		aes_encrypt(&ctx, x, block);
	}

	memset(block, 0, sizeof(block));
	rem = len - (n_blocks - 1U) * 16U;
	if (rem)
		memcpy(block, msg + (n_blocks - 1U) * 16U, rem);
	if (complete) {
		for (j = 0; j < 16; j++)
			block[j] ^= k1[j];
	} else {
		block[rem] = 0x80U;
		for (j = 0; j < 16; j++)
			block[j] ^= k2[j];
	}

	for (j = 0; j < 16; j++)
		block[j] ^= x[j];
	aes_encrypt(&ctx, mac_out, block);

	memzero_explicit(&ctx, sizeof(ctx));
	memzero_explicit(l, sizeof(l));
	memzero_explicit(k1, sizeof(k1));
	memzero_explicit(k2, sizeof(k2));
	memzero_explicit(block, sizeof(block));
	memzero_explicit(x, sizeof(x));
	return 0;
}

/* ITU-T G.984.3 GPON PLOAM CRC-8 (poly 0x07, init 0x00, MSB-first) */
static u8 gpon_ploam_crc8(const u8 *data, size_t len)
{
	u8 crc = 0;
	size_t i;
	int bit;

	for (i = 0; i < len; i++) {
		crc ^= data[i];
		for (bit = 0; bit < 8; bit++) {
			if (crc & 0x80U)
				crc = (u8)((crc << 1) ^ 0x07U);
			else
				crc = (u8)(crc << 1);
		}
	}
	return crc;
}

static bool pon_own_sn_valid(struct bcm6856_pon_dev *pon, u8 own_sn[8])
{
	if (bcm6856_pon_serial_to_8b(pon->serial_number, own_sn))
		return false;
	return memchr_inv(own_sn, 0, 8) != NULL;
}

/* =========================================================================
 * 6. Hardware Low-Level Helpers (NGPON & GPON)
 * ========================================================================= */

static void ngpon_load_rx_ploam_ik_hw(struct bcm6856_pon_dev *pon,
				      const u8 ik[16], const u8 k2[16],
				      bool is_default)
{
	u32 w;

	if (!ngpon_regs_safe(pon))
		return;

	for (w = 0; w < 4U; w++) {
		u32 ik_w = get_unaligned_be32(ik + w * 4U);
		u32 k2_w = get_unaligned_be32(k2 + w * 4U);

		if (is_default) {
			writel(ik_w, pon->ngpon + NGPON_RX_ENC_PLOAMIK_BCST(w));
			writel(k2_w, pon->ngpon + NGPON_RX_ENC_CMACK2_BCST(w));
			/* TRFC[1] (ONU2 slot) filters XGS-PON 0x3FE broadcast PLOAMs */
			writel(ik_w, pon->ngpon + NGPON_RX_ENC_PLOAMIK_ONU2(w));
			writel(k2_w, pon->ngpon + NGPON_RX_ENC_CMACK2_ONU2(w));
		} else {
			writel(ik_w, pon->ngpon + NGPON_RX_ENC_PLOAMIK_ONU1(w));
			writel(k2_w, pon->ngpon + NGPON_RX_ENC_CMACK2_ONU1(w));
		}
	}

	writel(is_default ? (BIT(2) | BIT(1)) : BIT(0),
	       pon->ngpon + NGPON_RX_ENC_PLOAM_LOAD);
}

static void ngpon_load_tx_ploam_ik_hw(struct bcm6856_pon_dev *pon,
				      const u8 ik[16], const u8 k2[16],
				      bool is_default)
{
	u32 w;

	if (!ngpon_regs_safe(pon))
		return;

	for (w = 0; w < 4U; w++) {
		u32 ik_w = get_unaligned_be32(ik + w * 4U);
		u32 k2_w = get_unaligned_be32(k2 + w * 4U);

		if (is_default) {
			writel(ik_w, pon->ngpon_tx + NGPON_TX_ENC_PLOAMIK_DFLT(w));
			writel(k2_w, pon->ngpon_tx + NGPON_TX_ENC_CMACK2_DFLT(w));
		} else {
			writel(ik_w, pon->ngpon_tx + NGPON_TX_ENC_PLOAMIK_ONU1(w));
			writel(k2_w, pon->ngpon_tx + NGPON_TX_ENC_CMACK2_ONU1(w));
		}
	}

	writel(is_default ? BIT(2) : BIT(0),
	       pon->ngpon_tx + NGPON_TX_ENC_PLOAM_LOAD);
}

static void ngpon_load_ploam_ik_hw(struct bcm6856_pon_dev *pon,
				   const u8 ik[16], const u8 k2[16],
				   bool is_default)
{
	ngpon_load_rx_ploam_ik_hw(pon, ik, k2, is_default);
	ngpon_load_tx_ploam_ik_hw(pon, ik, k2, is_default);
}

static void ngpon_set_tx_enable(struct bcm6856_pon_dev *pon, bool enable)
{
	bool is_xgs = (READ_ONCE(pon->mac.hw_mode) == BCM6856_PON_MODE_XGSPON);
	u32 val;

	if (!ngpon_regs_safe(pon))
		return;

	val = readl(pon->ngpon_tx + NGPON_TX_ONU_TX_EN);
	val &= ~(NGPON_TX_ONU_TX_EN_STD_XGS | NGPON_TX_ONU_TX_EN_SPD_10G);
	if (is_xgs)
		val |= NGPON_TX_ONU_TX_EN_STD_XGS | NGPON_TX_ONU_TX_EN_SPD_10G;
	if (enable) {
		/* Ensure mandatory TX_CFG.FUNC_EN bit 8 (0x100) is set */
		u32 f = readl(pon->ngpon_tx + NGPON_TX_FUNC_EN);

		writel(f | NGPON_TX_FUNC_EN_ACTIVE,
		       pon->ngpon_tx + NGPON_TX_FUNC_EN);
		val |= NGPON_TX_ONU_TX_EN_EN;
	} else {
		val &= ~NGPON_TX_ONU_TX_EN_EN;
	}
	writel(val, pon->ngpon_tx + NGPON_TX_ONU_TX_EN);
}

static void ngpon_flush_tcont_hw(struct bcm6856_pon_dev *pon, u8 tcont)
{
	u32 done = 0;
	u32 reg, bit;

	if (!ngpon_regs_safe(pon) || tcont >= BCM6856_MAX_TCONTS)
		return;

	if (tcont < 32U) {
		reg = NGPON_TX_FLUSH_VALID_0;
		bit = BIT(tcont);
	} else {
		reg = NGPON_TX_FLUSH_VALID_1;
		bit = BIT(tcont - 32U);
	}

	writel(readl(pon->ngpon_tx + reg) | bit, pon->ngpon_tx + reg);
	writel(((u32)tcont & 0x3fU) | BIT(8) | BIT(9),
	       pon->ngpon_tx + NGPON_TX_TCONT_FLUSH);
	/* Trim poll to 1 ms max (R-MAC: inactive T-CONTs may not self-clear) */
	readl_poll_timeout_atomic(pon->ngpon_tx + NGPON_TX_FLSH_DONE, done,
				  (done & BIT(0)), 10, 1000);
	writel(0U, pon->ngpon_tx + NGPON_TX_TCONT_FLUSH);
	writel(readl(pon->ngpon_tx + reg) & ~bit, pon->ngpon_tx + reg);
}

static inline bool ngpon_use_default_pik(const struct bcm6856_pon_dev *pon)
{
	return !pon->mac.ploam_ik_valid || pon->active_pik_index == 0U;
}

static void ngpon_tx_ploam_buf1_prstnt(struct bcm6856_pon_dev *pon,
				       const u8 body[40], bool use_def)
{
	u32 w, cfg;

	if (!ngpon_regs_safe(pon))
		return;

	writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
	for (w = 0; w < 10U; w++)
		writel(get_unaligned_be32(body + w * 4U),
		       pon->ngpon_tx + NGPON_TX_PLM_BUF1(w));

	cfg = NGPON_TX_PLM_CFG_PRSSTNT | NGPON_TX_PLM_CFG_VALID |
	      NGPON_TX_PLM_CFG_SW_EN;
	if (use_def || ngpon_use_default_pik(pon))
		cfg |= NGPON_TX_PLM_CFG_USE_DEF;
	writel(cfg, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
}

static void ngpon_tx_ploam_buf2(struct bcm6856_pon_dev *pon,
				const u8 body[40], bool use_def)
{
	u32 w, cfg;

	if (!ngpon_regs_safe(pon))
		return;

	writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
	for (w = 0; w < 10U; w++)
		writel(get_unaligned_be32(body + w * 4U),
		       pon->ngpon_tx + NGPON_TX_PLM_BUF2(w));

	cfg = NGPON_TX_PLM_CFG_PRSSTNT | NGPON_TX_PLM_CFG_VALID |
	      NGPON_TX_PLM_CFG_SW_EN;
	if (use_def || ngpon_use_default_pik(pon))
		cfg |= NGPON_TX_PLM_CFG_USE_DEF;
	writel(cfg, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
}

/* ITU-T G.987.3 idle/fallback PLOAMu in Buf 2: Acknowledge(seq=0, NO_MSG=0x01) */
static void ngpon_arm_idle_buf2(struct bcm6856_pon_dev *pon, bool use_def)
{
	u8 idle_msg[40] = { 0 };

	if (pon->onu_id > 0x3fcU)
		return;

	put_unaligned_be16(pon->onu_id, idle_msg);
	idle_msg[2] = XGPON_PLOAMU_ACK;
	idle_msg[3] = 0U;
	idle_msg[4] = XGPON_ACK_NO_MSG;
	ngpon_tx_ploam_buf2(pon, idle_msg, use_def);
}

static int ngpon_tx_ploam(struct bcm6856_pon_dev *pon, const u8 body[40],
			  bool use_def, unsigned int repeat)
{
	u32 stat, w, cfg;
	unsigned int r;

	if (!ngpon_regs_safe(pon))
		return -ENODEV;

	if (repeat == 0)
		repeat = 1;
	if (repeat > 3)
		repeat = 3;

	cfg = NGPON_TX_PLM_CFG_VALID | NGPON_TX_PLM_CFG_SW_EN;
	if (use_def || ngpon_use_default_pik(pon))
		cfg |= NGPON_TX_PLM_CFG_USE_DEF;

	for (r = 0; r < repeat; r++) {
		int tries;

		for (tries = 0; tries < 20; tries++) {
			stat = readl(pon->ngpon_tx + NGPON_TX_PLM_0_STAT);
			if ((stat & 0x7U) <= 3U)
				break;
			udelay(20);
		}
		if ((readl(pon->ngpon_tx + NGPON_TX_PLM_0_STAT) & 0x7U) > 3U) {
			/* Fallback to single-shot urgent Buf 1 only when idle & not O4 Reg */
			if (pon->mac.ngpon_o4_reg_armed)
				return -EBUSY;
			for (tries = 0; tries < 20; tries++) {
				if (!(readl(pon->ngpon_tx + NGPON_TX_PLM_CFG(1)) &
				      NGPON_TX_PLM_CFG_VALID))
					break;
				udelay(20);
			}
			if (readl(pon->ngpon_tx + NGPON_TX_PLM_CFG(1)) &
			    NGPON_TX_PLM_CFG_VALID)
				return -EBUSY;
			for (w = 0; w < 10U; w++)
				writel(get_unaligned_be32(body + w * 4U),
				       pon->ngpon_tx + NGPON_TX_PLM_BUF1(w));
			writel(cfg, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
		} else {
			for (w = 0; w < 10U; w++)
				writel(get_unaligned_be32(body + w * 4U),
				       pon->ngpon_tx + NGPON_TX_PLM_BUF0(w));
			writel(cfg, pon->ngpon_tx + NGPON_TX_PLM_CFG(0));
		}
		pon->tx_ploam++;
	}

	return 0;
}

static void ngpon_tx_ack(struct bcm6856_pon_dev *pon, u8 seq, u8 code)
{
	u8 msg[40] = { 0 };

	if (pon->onu_id > 0x3fcU)
		return;

	put_unaligned_be16(pon->onu_id, msg);
	msg[2] = XGPON_PLOAMU_ACK;
	msg[3] = seq;
	msg[4] = code;
	ngpon_tx_ploam(pon, msg, ngpon_use_default_pik(pon), 1);
}

/*
 * Wait up to 3 ms for NGPON TX sync/pipeline readiness after EqD change
 * (prevents premature O4->O5 ACK misalignment and ~482 ms OLT kick).
 */
static void ngpon_wait_tx_sync_ready(struct bcm6856_pon_dev *pon)
{
	u32 tries;

	if (!ngpon_regs_safe(pon))
		return;

	for (tries = 0; tries < 60U; tries++) {
		u32 rsts = readl(pon->ngpon + NGPON_RX_RCVRSTAT);
		u32 plm0 = readl(pon->ngpon_tx + NGPON_TX_PLM_0_STAT);
		u32 qavail = readl(pon->ngpon_tx +
				   NGPON_TX_Q_AVAIL(BCM6856_OMCI_NGPON_TCONT));

		if ((rsts & NGPON_RX_RCVRSTAT_FRAME_SYNC) &&
		    (plm0 & 0x7U) <= 3U && (qavail & 0x7fffU) > 0U)
			break;
		udelay(50);
	}
}

/*
 * Wait up to 3 ms for GPON TX RDYIND sync after EqD (TDLY) update.
 */
static void gpon_wait_tx_sync_ready(struct bcm6856_pon_dev *pon)
{
	u32 rdy = 0;

	if (!gpon_regs_safe(pon))
		return;

	writel(GPON_TX_RDYIND_SET, pon->gpon_tx + GPON_TX_RDYIND);
	readl_poll_timeout_atomic(pon->gpon_tx + GPON_TX_RDYIND, rdy,
				  (rdy & GPON_TX_RDYIND_RDY), 25, 3000);
	writel(0U, pon->gpon_tx + GPON_TX_RDYIND);
}

/*
 * Program NGPON Equalization Delay (`TX_RNG_DLY`).
 * Per ITU-T G.987.3 / G.9807.1 §C.11.2.6.4, Ranging_Time & SN_ONU random delay
 * carry EqD in 2.5G bit-time units (311,040 bits/125 us); for XGS-PON 10G US,
 * multiply by 4 (eqd_2p5g_bits << 2) before adding XGSPON_MIN_RESP_BITS!
 */
static void ngpon_program_eqd(struct bcm6856_pon_dev *pon, u32 eqd_2p5g_bits)
{
	bool is_xgs = (READ_ONCE(pon->mac.hw_mode) == BCM6856_PON_MODE_XGSPON);
	u32 frame_bits = is_xgs ? XGSPON_US_FRAME_BITS : XGPON_US_FRAME_BITS;
	u32 min_resp = is_xgs ? XGSPON_MIN_RESP_BITS : XGPON_MIN_RESP_BITS;
	u64 eqd_us_bits = is_xgs ? ((u64)eqd_2p5g_bits << 2) : (u64)eqd_2p5g_bits;
	u64 total = eqd_us_bits + min_resp;
	u64 max_total = (u64)frame_bits * 16ULL - 1ULL;
	u32 fdly, rem, wdly, bdly, reg;

	if (!ngpon_regs_safe(pon))
		return;

	if (total > max_total)
		total = max_total;

	fdly = (u32)(total / frame_bits);
	rem = (u32)(total % frame_bits);
	wdly = rem >> 5;
	bdly = rem & 0x1fU;

	reg = (wdly & 0x3ffffU) | ((fdly & 0xfU) << 18) | ((bdly & 0x1fU) << 22);
	writel(reg, pon->ngpon_tx + NGPON_TX_RNG_DLY);
	pon->mac.eqd_tq = eqd_2p5g_bits;
}

/*
 * ITU-T G.987.3 §15.2 / G.9807.1 §C.15 Registration_ID key derivation:
 *   MSK      = AES-CMAC-128(0x55*16, Registration_ID[36])
 *   SK       = AES-CMAC-128(MSK, SN[8] || PON-TAG[8] || "SessionK")
 *   PLOAM_IK = AES-CMAC-128(SK,  "PLOAMIntegrtyKey")
 *   OMCI_IK  = AES-CMAC-128(SK,  "OMCIIntegrityKey")
 *   KEK      = AES-CMAC-128(SK,  "KeyEncryptionKey")
 *
 * Always derives and caches (PLOAM_IK + CMAC K2, OMCI_IK, KEK) in pon->mac.
 * When activate_ploam_ik is false (Burst_Profile in O2/O3 or pre-O4), leaves
 * HW RX/TX PLOAM keys unchanged so O3 stays on Default_PLOAM_IK (0x55*16).
 * When activate_ploam_ik is true (O5 / Request_Registration), immediately arms
 * both RX and TX ONU1 HW PLOAM_IK while preserving 0x55*16 in BCST/DFLT.
 */
static int ngpon_derive_reg_keys_locked(struct bcm6856_pon_dev *pon,
					bool activate_ploam_ik)
{
	u8 own_sn[8], msk[16] = { 0 }, sk_in[24] = { 0 }, sk[16] = { 0 };
	u8 ploam_ik[16] = { 0 }, ploam_k2[16] = { 0 };
	u8 omci_ik[16] = { 0 }, kek[16] = { 0 };
	int ret;

	if (!pon_own_sn_valid(pon, own_sn))
		return -EINVAL;

	ret = ngpon_aes_cmac128(xgpon_default_ploam_ik,
				pon->registration_id_raw, 36U, msk);
	if (ret)
		goto out_zero;

	memcpy(sk_in, own_sn, 8);
	memcpy(sk_in + 8, pon->pon_tag, 8);
	memcpy(sk_in + 16, xgpon_label_sk, 8);

	ret = ngpon_aes_cmac128(msk, sk_in, sizeof(sk_in), sk);
	if (ret)
		goto out_zero;

	ret = ngpon_aes_cmac128(sk, xgpon_label_ploam_ik,
				sizeof(xgpon_label_ploam_ik), ploam_ik);
	if (ret)
		goto out_zero;

	ret = ngpon_compute_cmac_k2(ploam_ik, ploam_k2);
	if (ret)
		goto out_zero;

	ret = ngpon_aes_cmac128(sk, xgpon_label_omci_ik,
				sizeof(xgpon_label_omci_ik), omci_ik);
	if (ret)
		goto out_zero;

	ret = ngpon_aes_cmac128(sk, xgpon_label_kek,
				sizeof(xgpon_label_kek), kek);
	if (ret)
		goto out_zero;

	memcpy(pon->mac.kek, kek, sizeof(kek));
	pon->mac.kek_valid = true;
	memcpy(pon->mac.omci_ik, omci_ik, sizeof(omci_ik));
	pon->mac.omci_ik_valid = true;
	memcpy(pon->mac.ploam_ik, ploam_ik, sizeof(ploam_ik));
	memcpy(pon->mac.ploam_k2, ploam_k2, sizeof(ploam_k2));
	pon->mac.reg_keys_derived = true;
	pon->mac.key_epoch++;

	if (activate_ploam_ik) {
		ret = bcm6856_pon_ngpon_set_ploam_ik(pon, ploam_ik);
		if (!ret) {
			bcm6856_pon_log_event(
				pon, "crypto", pon->state, pon->state,
				"G.987.3 RegID keys derived & PLOAM_IK armed (epoch=%u)",
				pon->mac.key_epoch);
		}
	} else {
		bcm6856_pon_log_event(
			pon, "crypto", pon->state, pon->state,
			"G.987.3 session keys derived from RegID (epoch=%u)",
			pon->mac.key_epoch);
	}

out_zero:
	memzero_explicit(msk, sizeof(msk));
	memzero_explicit(sk_in, sizeof(sk_in));
	memzero_explicit(sk, sizeof(sk));
	memzero_explicit(ploam_ik, sizeof(ploam_ik));
	memzero_explicit(ploam_k2, sizeof(ploam_k2));
	memzero_explicit(omci_ik, sizeof(omci_ik));
	memzero_explicit(kek, sizeof(kek));
	return ret;
}

/*
 * Mandatory GPON TEN update + RDYIND (0x82db019c) handshake:
 * SET=1 -> poll RDY==1 -> SET=0 whenever changing TEN.TXEN!
 */
static void gpon_write_ten_handshake(struct bcm6856_pon_dev *pon, u32 ten_val)
{
	u32 rdy = 0;

	if (!gpon_regs_safe(pon))
		return;

	writel(ten_val, pon->gpon_tx + GPON_TX_TEN);
	writel(GPON_TX_RDYIND_SET, pon->gpon_tx + GPON_TX_RDYIND);
	readl_poll_timeout_atomic(pon->gpon_tx + GPON_TX_RDYIND, rdy,
				  (rdy & GPON_TX_RDYIND_RDY), 1, 10000);
	writel(0U, pon->gpon_tx + GPON_TX_RDYIND);
}

static void gpon_set_tx_enable(struct bcm6856_pon_dev *pon, bool enable,
			       bool rng_en)
{
	u32 ten;

	if (!gpon_regs_safe(pon))
		return;

	ten = readl(pon->gpon_tx + GPON_TX_TEN);
	ten |= GPON_TX_TEN_SCREN | GPON_TX_TEN_BIPEN;
	if (enable)
		ten |= GPON_TX_TEN_TXEN;
	else
		ten &= ~GPON_TX_TEN_TXEN;

	if (rng_en)
		ten |= GPON_TX_TEN_RNGEN;
	else
		ten &= ~GPON_TX_TEN_RNGEN;

	gpon_write_ten_handshake(pon, ten);
}

static void gpon_flush_tcont_hw(struct bcm6856_pon_dev *pon, u8 tcont)
{
	u32 done = 0;

	if (!gpon_regs_safe(pon) || tcont >= BCM6856_MAX_TCONTS)
		return;

	writel(((u32)tcont & 0x3fU) | BIT(8) | BIT(9),
	       pon->gpon_tx + GPON_TX_FLUSH);
	readl_poll_timeout_atomic(pon->gpon_tx + GPON_TX_FLSHDN, done,
				  (done & BIT(0)), 10, 1000);
	writel(0U, pon->gpon_tx + GPON_TX_FLUSH);
}

static void gpon_write_ploam_bytes(struct bcm6856_pon_dev *pon,
				   u32 base_off, const u8 frame13[13])
{
	u32 b;

	for (b = 0; b < 13U; b++)
		writel((u32)frame13[b], pon->gpon_tx + base_off + 4U * b);
}

static void gpon_tx_ploam_urgent(struct bcm6856_pon_dev *pon,
				 const u8 msg12[12])
{
	u8 frame[13];
	int retry;

	if (!gpon_regs_safe(pon))
		return;

	memcpy(frame, msg12, 12);
	frame[12] = gpon_ploam_crc8(frame, 12);
	gpon_write_ploam_bytes(pon, GPON_TX_UPLM(0), frame);

	/*
	 * Verified BCM68560 silicon quirk: retry writing TPVLD.UPLVD up to 5x
	 * if neither TPVLD.UPLVD nor TXISR0.UPLMIRQ latches on first write.
	 */
	for (retry = 0; retry < 5; retry++) {
		u32 tpvld = readl(pon->gpon_tx + GPON_TX_TPVLD);

		writel(tpvld | GPON_TX_TPVLD_UPLVD,
		       pon->gpon_tx + GPON_TX_TPVLD);
		if ((readl(pon->gpon_tx + GPON_TX_TPVLD) & GPON_TX_TPVLD_UPLVD) ||
		    (readl(pon->gpon_tx + GPON_TX_ISR0) & GPON_TX_IRQ0_UPLM))
			break;
		udelay(2);
	}
	pon->tx_ploam++;
}

static void gpon_tx_ploam_normal(struct bcm6856_pon_dev *pon,
				 const u8 msg12[12], u8 repeat)
{
	u8 frame[13];
	u32 tpvld, nprep, slot;

	if (!gpon_regs_safe(pon))
		return;

	if (repeat < 1U)
		repeat = 1U;
	if (repeat > 4U)
		repeat = 4U;

	memcpy(frame, msg12, 12);
	frame[12] = gpon_ploam_crc8(frame, 12);

	tpvld = readl(pon->gpon_tx + GPON_TX_TPVLD);
	for (slot = 0; slot < 4U; slot++) {
		if (!(tpvld & BIT(slot)))
			break;
	}
	if (slot >= 4U) {
		gpon_tx_ploam_urgent(pon, msg12);
		return;
	}

	gpon_write_ploam_bytes(pon, GPON_TX_NPLM(slot, 0), frame);
	nprep = readl(pon->gpon_tx + GPON_TX_NPREP);
	nprep &= ~(0x3U << (slot * 2U));
	nprep |= (((u32)(repeat - 1U) & 0x3U) << (slot * 2U));
	writel(nprep, pon->gpon_tx + GPON_TX_NPREP);
	writel(tpvld | BIT(slot), pon->gpon_tx + GPON_TX_TPVLD);
	pon->tx_ploam += repeat;
}

static void gpon_tx_ack(struct bcm6856_pon_dev *pon, const u8 *rx_msg,
			u32 rx_len)
{
	u8 msg[12] = { 0 };

	if (pon->onu_id > 253U)
		return;

	msg[0] = (u8)pon->onu_id;
	msg[1] = GPON_PLOAMU_ACK;
	msg[2] = (rx_len >= 2U) ? rx_msg[1] : 0U;
	if (rx_len > 2U)
		memcpy(msg + 3, rx_msg + 2, min_t(u32, rx_len - 2U, 9U));
	gpon_tx_ploam_urgent(pon, msg);
}

static void gpon_program_eqd(struct bcm6856_pon_dev *pon, u32 eqd_bits)
{
	u64 total = (u64)eqd_bits + GPON_MIN_RESP_BITS;
	u32 fdly, rem, bdly, sdly, reg;

	if (!gpon_regs_safe(pon))
		return;

	fdly = (u32)(total / GPON_US_FRAME_BITS);
	rem = (u32)(total % GPON_US_FRAME_BITS);
	bdly = rem >> 3;
	sdly = rem & 0x7U;

	reg = (bdly & 0x7fffU) | ((fdly & 0x7U) << 16) | ((sdly & 0x7U) << 19);
	writel(reg, pon->gpon_tx + GPON_TX_TDLY);
	pon->mac.eqd_tq = eqd_bits;
}

/*
 * Program GPON TX PLOu preamble & delimiter (DELC, PRRB, PROD[0..15], PRODS)
 * matching Broadcom gponstack.ko gpon_tx_set_pon_overhead_and_length():
 *   - Type-1 preamble bytes = 0xFF, Type-2 preamble bytes = 0x00, packed LE32
 *     into PROD[0..15] with PRCL = (t1_bytes + t2_bytes) & 0x1F.
 *   - Type-3 preamble byte (PRRB = t3_pat) repeated (t3_bytes - 1) times in
 *     PRODS.PRL[11:5], with the final preamble byte packed into DELC[7:0]
 *     ahead of delim[0..2] in DELC[31:8].
 */
static void gpon_program_burst_overhead_locked(struct bcm6856_pon_dev *pon,
					       bool ranged)
{
	u32 guard_bits = pon->mac.gpon_oh_guard_bits;
	u32 t1_bits = pon->mac.gpon_oh_t1_bits;
	u32 t2_bits = pon->mac.gpon_oh_t2_bits;
	u8 t3_pat = pon->mac.gpon_oh_t3_pat;
	const u8 *delim = pon->mac.gpon_oh_delim;
	u32 guard_bytes = guard_bits >> 3;
	u32 t1_bytes = t1_bits >> 3;
	u32 t2_bytes = t2_bits >> 3;
	u32 t3_bytes, t3_repeat, delc, prods, i, w;
	u8 last_pre_byte;
	u8 prod[64];

	if (!pon->mac.gpon_oh_valid)
		return;

	if (pon->mac.gpon_ext_burst_valid) {
		t3_bytes = ranged ? pon->mac.gpon_ext_pre_ranged :
				    pon->mac.gpon_ext_pre_unranged;
	} else {
		u32 used_bits = guard_bits + t1_bits + t2_bits + 24U;

		t3_bytes = (96U > used_bits) ? ((96U - used_bits) >> 3) : 0U;
	}

	t3_repeat = (t3_bytes > 0U) ? (t3_bytes - 1U) : 0U;
	last_pre_byte = (t3_bytes > 0U) ? t3_pat :
			((t2_bytes > 0U) ? 0x00U : 0xffU);

	pon->mac.last_burst_overhead =
		(u16)(guard_bytes + t1_bytes + t2_bytes + t3_bytes + 3U);

	if (!gpon_regs_safe(pon))
		return;

	delc = ((u32)delim[2] << 24) | ((u32)delim[1] << 16) |
	       ((u32)delim[0] << 8) | (u32)last_pre_byte;
	writel(delc, pon->gpon_tx + GPON_TX_DELC);
	writel((u32)t3_pat, pon->gpon_tx + GPON_TX_PRRB);

	memset(prod, 0, sizeof(prod));
	for (i = 0; i < min_t(u32, t1_bytes, (u32)sizeof(prod)); i++)
		prod[i] = 0xffU;
	/* Bytes t1_bytes..t1_bytes+t2_bytes-1 remain 0x00 */
	for (w = 0; w < 16U; w++)
		writel(get_unaligned_le32(prod + w * 4U),
		       pon->gpon_tx + GPON_TX_PROD(w));

	prods = ((t1_bytes + t2_bytes) & 0x1fU) | ((t3_repeat & 0x7fU) << 5);
	writel(prods, pon->gpon_tx + GPON_TX_PRODS);
}

/*
 * Build & program GPON Serial_Number_ONU (0x01) in RPLM:
 *   - Random_Delay is a 12-bit count in units of 32 bytes (256 bits):
 *       sn_frame[10] = delay_32b[11:4]
 *       sn_frame[11] = (delay_32b[3:0] << 4) | 0x04 (G=1 GEM supported)
 */
static void gpon_arm_rplm_sn_locked(struct bcm6856_pon_dev *pon,
				    u8 onu_id, const u8 own_sn[8],
				    u32 rand_bits)
{
	u8 sn_frame[13] = { 0 };
	u32 delay_32b = (rand_bits >> 8) & 0xfffU;

	sn_frame[0] = onu_id;
	sn_frame[1] = GPON_PLOAMU_SN_ONU;
	memcpy(sn_frame + 2, own_sn, 8);
	sn_frame[10] = (u8)((delay_32b >> 4) & 0xffU);
	sn_frame[11] = (u8)(((delay_32b & 0x0fU) << 4) | 0x04U);
	sn_frame[12] = gpon_ploam_crc8(sn_frame, 12);

	gpon_write_ploam_bytes(pon, GPON_TX_RPLM(0), sn_frame);
}

/* =========================================================================
 * 7. Initialization & Shutdown (XG-PON1 and GPON)
 * ========================================================================= */

static int ngpon_hw_init(struct bcm6856_pon_dev *pon,
			 enum bcm6856_pon_mode mode)
{
	bool is_xgs = (mode == BCM6856_PON_MODE_XGSPON);
	u32 rx_mode_bits = is_xgs ? NGPON_RX_RCVRCFG_MODE_XGSPON :
				    NGPON_RX_RCVRCFG_MODE_XGPON;
	u8 dflt_k2[16];
	u32 i, q, g;
	int ret;

	if (!ngpon_clk_ready(pon)) {
		dev_warn(pon->dev, "ngpon_init: SerDes PLL/MAC clocks not ready\n");
		return -EAGAIN;
	}

	WRITE_ONCE(pon->mac.hw_mode, mode);
	WRITE_ONCE(pon->mac.mac_regs_safe, true);
	smp_wmb();

	/* 1. Quiesce TX/RX and mask+clear all IRQs */
	writel(0U, pon->ngpon_tx + NGPON_TX_ONU_TX_EN);
	writel(0U, pon->ngpon + NGPON_RX_RCVRCFG);
	writel(0U, pon->ngpon + NGPON_RX_INT_IER);
	writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER0);
	writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER1);
	writel(0xffffffffU, pon->ngpon + NGPON_RX_INT_ISR);
	writel(0xffffffffU, pon->ngpon_tx + NGPON_TX_INT_ISR0);
	writel(0xffffffffU, pon->ngpon_tx + NGPON_TX_INT_ISR1);

	/* 2. RX framing & PSync configuration (XG-PON1 10G/2.5G or XGS-PON 10G/10G) */
	writel(rx_mode_bits, pon->ngpon + NGPON_RX_RCVRCFG);
	writel(NGPON_RX_SYNC_CFG_DEFAULT, pon->ngpon + NGPON_RX_SYNC_CFG);
	writel(NGPON_RX_PROP_SYNC_CFG_INIT, pon->ngpon + NGPON_RX_PROP_SYNC_CFG);
	writel(NGPON_RX_PSYNC_MS_VAL, pon->ngpon + NGPON_RX_PSYNC_MS);
	writel(NGPON_RX_PSYNC_LS_VAL, pon->ngpon + NGPON_RX_PSYNC_LS);
	writel(NGPON_RX_FRAME_LEN_10G, pon->ngpon + NGPON_RX_FRAME_LEN);
	writel(0x0000ffffU, pon->ngpon + NGPON_RX_PROP_IDLE_PORTID);
	writel(0x0000003fU, pon->ngpon + NGPON_RX_TOD_CONG_THR);

	/* 3. Clear Alloc-IDs, XGEM flows, burst profiles, PLOAMs, AES keys */
	writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
	writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
	writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
	/* P0-6: Route ranging SN grants via T-CONT 38 (TCONT_ONU_MAP[38]=2) */
	writel((38U << 0) | (38U << 8) | (38U << 16) | (38U << 24),
	       pon->ngpon + NGPON_RX_RNGNG_TCNT_ASSOC);

	for (i = 0; i < 256U; i++)
		writel(0x0000ffffU, pon->ngpon + NGPON_RX_FLOW(i));
	writel(0x0000da62U, pon->ngpon + NGPON_RX_LAST_FLOW);

	for (i = 0; i < 4U; i++)
		writel(0U, pon->ngpon_tx + NGPON_TX_PROF_CTRL(i));
	for (i = 0; i < 3U; i++)
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(i));

	writel(0U, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
	writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
	writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU2);
	writel(0U, pon->ngpon_tx + NGPON_TX_FLUSH_VALID_0);
	writel(0U, pon->ngpon_tx + NGPON_TX_FLUSH_VALID_1);
	if (!pon->soc || pon->soc->has_aux_reset_cfg)
		writel(0U, pon->ngpon_tx + NGPON_TX_AUX_RESET_CFG);

	/*
	 * 4. TX framing, DV/LBE polarity, TX FIFOs/PDs & HW DBRu:
	 * Keep MAC internal DV active-HIGH (dv_pol=0, matching tx_sd_polarity=1
	 * for the hardware rogue-ONU comparator). WAN_TOP_MISC_3.laser_invert
	 * performs the single output inversion when lbe_active_low == true
	 * (matches OEM ngponstack _config_transceiver_dv / bcm_pondrv).
	 */
	writel(0U, pon->ngpon_tx + NGPON_TX_DV_CFG);
	writel(0U, pon->ngpon_tx + NGPON_TX_DAT_POL);

	for (q = 0; q < 8U; q++) {
		writel(((40U & 0x7ffU) << 16) | ((40U * q) & 0x7ffU),
		       pon->ngpon_tx + NGPON_TX_PD_Q_CFG(q));
		writel(((640U & 0x7fffU) << 16) | ((640U * q) & 0x7fffU),
		       pon->ngpon_tx + NGPON_TX_FIFO_Q_CFG(q));
	}
	for (g = 0; g < 4U; g++) {
		writel((320U + 40U * g) & 0x7ffU,
		       pon->ngpon_tx + NGPON_TX_PD_GRP_CFG(g));
		writel(((640U & 0x7fffU) << 16) |
		       ((5120U + 640U * g) & 0x7fffU),
		       pon->ngpon_tx + NGPON_TX_FIFO_GRP_CFG(g));
	}

	for (i = 0; i < 40U; i++)
		writel((i == 38U) ? 2U : 0U,
		       pon->ngpon_tx + NGPON_TX_TCONT_ONU_MAP(i));
	for (i = 40U; i < 44U; i++)
		writel(2U, pon->ngpon_tx + NGPON_TX_TCONT_ONU_MAP(i));

	writel(4U, pon->ngpon_tx + NGPON_TX_XGEM_PYLD_MIN);
	writel(2U, pon->ngpon_tx + NGPON_TX_IDLE_XGEM_LEN);
	writel(0U, pon->ngpon_tx + NGPON_TX_XGEM_HDR_OPT);
	writel(is_xgs ? 1U : 0U, pon->ngpon_tx + NGPON_TX_LINE_RATE); /* 1=10G US, 0=2.5G US */
	writel(511U, pon->ngpon_tx + NGPON_TX_START_OFFSET);
	writel(is_xgs ? 38879U : 9719U, pon->ngpon_tx + NGPON_TX_FRAME_LEN_M1);
	writel(0x000001efU, pon->ngpon_tx + NGPON_TX_AF_ERR_FILT);
	writel((0U << 0) | (1U << 8) | (2U << 16) | (39U << 24),
	       pon->ngpon_tx + NGPON_TX_TCONT_CNT_MAP);

	/* HW automatic DBRu (DBR_SRC=0), pulse DBR_FLUSH */
	writel(BIT(1), pon->ngpon_tx + NGPON_TX_DBR_CFG);
	writel(0U, pon->ngpon_tx + NGPON_TX_DBR_CFG);

	/* Prepare TX FUNC_EN (bit 8 = 0x100 mandatory) while TX remains muted */
	writel(NGPON_TX_FUNC_EN_ACTIVE, pon->ngpon_tx + NGPON_TX_FUNC_EN);

	/* Arm HW Rogue-ONU detector (level + diff monitors active when CLR=0) */
	writel(0x00010000U, pon->ngpon_tx + NGPON_TX_ROGUE_LEVEL_TIME);
	writel(0x00000100U, pon->ngpon_tx + NGPON_TX_ROGUE_DIFF_TIME);
	writel(0U, pon->ngpon_tx + NGPON_TX_ROGUE_CTRL);

	/* 5. Load default PLOAMIK (0x55*16) & RFC4493 CMAC K2 into BOTH BCST/DFLT and ONU1 */
	ret = ngpon_compute_cmac_k2(xgpon_default_ploam_ik, dflt_k2);
	if (!ret) {
		ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik, dflt_k2,
				       true);
		ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik, dflt_k2,
				       false);
		memzero_explicit(dflt_k2, sizeof(dflt_k2));
	}

	/* 6. Enable broadcast PLOAM filters: 0x3FF (XG-PON1) & 0x3FE (XGS/Combo in TRFC[1]) */
	writel(0U, pon->ngpon + NGPON_RX_PLOAM_TRFC(0));
	writel(NGPON_RX_PLOAM_FILT_EN | 0x3feU,
	       pon->ngpon + NGPON_RX_PLOAM_TRFC(1));
	writel(NGPON_RX_PLOAM_FILT_EN | 0x3ffU,
	       pon->ngpon + NGPON_RX_PLOAM_BCST);
	writel(NGPON_RX_PLOAM_FILT_EN | 0x3feU,
	       pon->ngpon + NGPON_RX_PLP2_BCST(0));
	writel(0U, pon->ngpon + NGPON_RX_PLP2_BCST(1));
	writel(NGPON_RX_PLOAM_GLOBAL_EN, pon->ngpon + NGPON_RX_PLOAM_GENCFG);

	/* 7. Pre-configure default OMCC flow 0 (PRIO=3, ENC_RING=3) & T-CONT 39 */
	writel((0x0000ffffU) | (3U << NGPON_RX_FLOW_PRIO_SHIFT) |
	       (3U << NGPON_RX_FLOW_ENC_SHIFT),
	       pon->ngpon + NGPON_RX_FLOW(BCM6856_OMCI_DEFAULT_FLOW));

	pon->mac.omci_wan_flow = BCM6856_OMCI_DEFAULT_FLOW;
	pon->mac.omci_tcont_q = BCM6856_OMCI_NGPON_TCONT;
	pon->mac.def_wan_flow = 0U;
	pon->mac.def_tcont_q = 0U;
	pon->mac.ploam_ik_valid = false;
	pon->mac.kek_valid = false;
	pon->mac.omci_ik_valid = false;
	pon->mac.reg_keys_derived = false;
	pon->mac.ngpon_o4_reg_armed = false;
	memzero_explicit(pon->mac.kek, sizeof(pon->mac.kek));
	memzero_explicit(pon->mac.omci_ik, sizeof(pon->mac.omci_ik));
	pon->active_pik_index = 0;
	pon->mac.burst_profile_valid_mask = 0;
	pon->mac.saw_2p5g_profile = false;
	pon->mac.saw_10g_profile = false;
	pon->mac.profile_mismatch_cnt = 0;
	pon->mac.us_aes_enabled = false;
	pon->mac.ds_fec_active = true;
	pon->mac.us_fec_active = false;
	pon->mac.loopback_active = false;
	pon->mac.rx_frame_sync = false;
	pon->mac.sync_retries = 0;
	pon->onu_id = 0xffffU;
	pon->o6_popup_deadline = 0;
	memzero_explicit(g_xgpon_data_key, sizeof(g_xgpon_data_key));
	g_xgpon_data_key_valid[0] = false;
	g_xgpon_data_key_valid[1] = false;
	g_xgpon_data_key_confirmed[0] = false;
	g_xgpon_data_key_confirmed[1] = false;
	memzero_explicit(g_ngpon_pending_us_key, sizeof(g_ngpon_pending_us_key));
	g_ngpon_pending_us_key_idx = 0U;
	g_ngpon_pending_us_key_valid = false;

	/* 8. Configure XRDP BBH_RX_WAN / BBH_TX_WAN for XG-PON1 */
	ret = bcm6856_xrdp_pon_configure(BCM6856_XRDP_PON_XGPON, true);
	if (ret)
		dev_warn(pon->dev, "ngpon_init: xrdp_pon_configure err %d\n",
			 ret);

	/* 9. Unmask safe operational IRQs (overruns stay masked!) & enable RX */
	writel(NGPON_RX_IRQ_SAFE_MASK, pon->ngpon + NGPON_RX_INT_IER);
	writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER0);
	writel(NGPON_TX_IRQ1_SAFE_MASK, pon->ngpon_tx + NGPON_TX_INT_IER1);

	/* Passive RX only; TX stays strictly muted until Burst_Profile / O3! */
	writel(rx_mode_bits | NGPON_RX_RCVRCFG_RX_EN,
	       pon->ngpon + NGPON_RX_RCVRCFG);

	pon->mac.hw_active = true;
	bcm6856_pon_set_state_locked(pon, PON_STATE_O1,
				     is_xgs ? "xgspon_init" : "ngpon_init");
	return 0;
}

static int gpon_hw_init(struct bcm6856_pon_dev *pon)
{
	u32 i, q, g;
	int ret;

	if (!gpon_clk_ready(pon)) {
		dev_warn(pon->dev, "gpon_init: SerDes PLL/MAC clocks not ready\n");
		return -EAGAIN;
	}

	WRITE_ONCE(pon->mac.hw_mode, BCM6856_PON_MODE_GPON);
	WRITE_ONCE(pon->mac.mac_regs_safe, true);
	smp_wmb();

	/* 1. Quiesce RX/TX and mask+clear all IRQs */
	writel(0U, pon->gpon_rx + GPON_RX_GRXIER);
	writel(0U, pon->gpon_tx + GPON_TX_IER0);
	writel(0U, pon->gpon_tx + GPON_TX_IER1);
	writel(0U, pon->gpon_tx + GPON_TX_IER2);
	writel(0x000001ffU, pon->gpon_rx + GPON_RX_GRXISR);
	writel(0xffffffffU, pon->gpon_tx + GPON_TX_ISR0);
	writel(0xffffffffU, pon->gpon_tx + GPON_TX_ISR1);
	writel(0x01ffffffU, pon->gpon_tx + GPON_TX_ISR2);

	writel(GPON_RX_CFG_RX_DISABLE, pon->gpon_rx + GPON_RX_RCVR_CONFIG);
	writel(GPON_RX_LOF_PARAMS_DEF, pon->gpon_rx + GPON_RX_LOF_PARAMS);
	gpon_write_ten_handshake(pon, GPON_TX_TEN_SCREN | GPON_TX_TEN_BIPEN);

	/* 2. Clear GEM Port-IDs (active-low DISABLE=1), Alloc-IDs, ONU-IDs */
	for (i = 0; i < 8U; i++)
		writel(0xffffffffU, pon->gpon_rx + GPON_RX_PORT_DISABLE(i));
	writel(0x00000fffU, pon->gpon_rx + GPON_RX_PORT_MASK);
	writel(31U, pon->gpon_rx + GPON_RX_PORT_LASTIND);

	writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
	for (i = 0; i < 5U; i++)
		writel(0U, pon->gpon_rx + GPON_RX_ALC_ID_EN(i));

	writel(GPON_RX_PLOAM_DISABLE, pon->gpon_rx + GPON_RX_PLOAM_ONUID(0));
	writel(0x000000ffU, pon->gpon_rx + GPON_RX_PLOAM_ONUID(1));
	writel(GPON_RX_PLOAM_IDLE_FILTER, pon->gpon_rx + GPON_RX_PLOAM_PARAMS);
	writel(0x000000ffU, pon->gpon_tx + GPON_TX_ONUID);

	/* 3. TX FIFOs, PDs, HW DBRu, DV/LBE, congestion threshold & PLOAM clr */
	for (q = 0; q < 8U; q++) {
		writel(((16U & 0x1ffU) << 9) | ((16U * q) & 0x1ffU),
		       pon->gpon_tx + GPON_TX_PDP(q));
		writel(((240U & 0x1fffU) << 13) | ((240U * q) & 0x1fffU),
		       pon->gpon_tx + GPON_TX_TQP(q));
	}
	for (g = 0; g < 4U; g++) {
		writel((128U + 16U * g) & 0x1ffU,
		       pon->gpon_tx + GPON_TX_PDPGRP(g));
		writel(((90U & 0x1fffU) << 13) |
		       ((1920U + 90U * g) & 0x1fffU),
		       pon->gpon_tx + GPON_TX_TDQPGRP(g));
	}

	writel(0xffffffffU, pon->gpon_tx + GPON_TX_TDBVLD);
	writel(0xffU | GPON_TX_TDBCONF_DBR_GEN_EN | GPON_TX_TDBCONF_DBFLUSH,
	       pon->gpon_tx + GPON_TX_TDBCONF);
	writel(0xffU | GPON_TX_TDBCONF_DBR_GEN_EN,
	       pon->gpon_tx + GPON_TX_TDBCONF);

	writel(0U, pon->gpon_tx + GPON_TX_NPREP);
	writel(1U, pon->gpon_tx + GPON_TX_TPCLR);
	writel(0U, pon->gpon_tx + GPON_TX_TPCLR);
	writel(0x0000023fU, pon->gpon_rx + GPON_RX_CONG_THRESH);

	/*
	 * Keep GPON TX MAC DV active-HIGH (dvpol=0, matching tx_sd_polarity=1);
	 * WAN_TOP_MISC_3.laser_invert performs the single output inversion when
	 * lbe_active_low == true (prevents double-inversion!).
	 */
	writel(0U, pon->gpon_tx + GPON_TX_DVSLP);
	writel(0x00000fffU, pon->gpon_tx + GPON_TX_DVSTP);
	writel(0x0000fff0U, pon->gpon_tx + GPON_TX_DVHLD);
	writel((0U << 0) | (1U << 8) | (2U << 16) | (3U << 24),
	       pon->gpon_tx + GPON_TX_QFORCNTR);

	/* Arm HW Rogue-ONU detector */
	writel(0x00010000U, pon->gpon_tx + GPON_TX_ROGUE_LEVEL_TIME);
	writel(0x00000100U, pon->gpon_tx + GPON_TX_ROGUE_DIFF_TIME);
	writel(0U, pon->gpon_tx + GPON_TX_ROGUE_EN);

	pon->mac.omci_wan_flow = BCM6856_OMCI_DEFAULT_FLOW;
	pon->mac.omci_tcont_q = BCM6856_OMCI_GPON_TCONT;
	pon->mac.def_wan_flow = 0U;
	pon->mac.def_tcont_q = 1U;
	pon->mac.us_aes_enabled = false;
	pon->mac.ds_fec_active = false;
	pon->mac.us_fec_active = false;
	pon->mac.loopback_active = false;
	pon->mac.rx_frame_sync = false;
	pon->mac.sync_retries = 0;
	pon->mac.gpon_oh_valid = false;
	pon->mac.gpon_oh_guard_bits = 0;
	pon->mac.gpon_oh_t1_bits = 0;
	pon->mac.gpon_oh_t2_bits = 0;
	pon->mac.gpon_oh_t3_pat = 0;
	memset(pon->mac.gpon_oh_delim, 0, sizeof(pon->mac.gpon_oh_delim));
	pon->mac.gpon_ext_burst_valid = false;
	pon->mac.gpon_ext_pre_unranged = 0;
	pon->mac.gpon_ext_pre_ranged = 0;
	pon->onu_id = 0xffffU;
	pon->o6_popup_deadline = 0;
	memzero_explicit(g_gpon_pending_key, sizeof(g_gpon_pending_key));
	g_gpon_pending_key_valid = false;

	/* 4. Configure XRDP BBH_RX_WAN / BBH_TX_WAN for GPON */
	ret = bcm6856_xrdp_pon_configure(BCM6856_XRDP_PON_GPON, true);
	if (ret)
		dev_warn(pon->dev, "gpon_init: xrdp_pon_configure err %d\n",
			 ret);

	/* 5. Unmask safe operational IRQs & enable passive RX (RX_DISABLE=0) */
	writel(GPON_RX_IRQ_SAFE_MASK, pon->gpon_rx + GPON_RX_GRXIER);
	writel(GPON_TX_IRQ0_SAFE_MASK, pon->gpon_tx + GPON_TX_IER0);
	writel(GPON_TX_IRQ2_SAFE_MASK, pon->gpon_tx + GPON_TX_IER2);

	writel(0U, pon->gpon_rx + GPON_RX_RCVR_CONFIG);

	pon->mac.hw_active = true;
	bcm6856_pon_set_state_locked(pon, PON_STATE_O1, "gpon_init");
	return 0;
}

int bcm6856_pon_ngpon_init(struct bcm6856_pon_dev *pon,
			   enum bcm6856_pon_mode mode)
{
	if (!pon)
		return -EINVAL;

	if (mode == BCM6856_PON_MODE_XGSPON) {
		if (!pon->soc || !pon->soc->supports_xgspon)
			return -EOPNOTSUPP;
		return ngpon_hw_init(pon, BCM6856_PON_MODE_XGSPON);
	}

	if (mode == BCM6856_PON_MODE_XGPON)
		return ngpon_hw_init(pon, BCM6856_PON_MODE_XGPON);

	if (mode == BCM6856_PON_MODE_GPON)
		return gpon_hw_init(pon);

	return -EINVAL;
}

void bcm6856_pon_ngpon_stop(struct bcm6856_pon_dev *pon)
{
	u32 i;

	if (!pon)
		return;

	if (ngpon_regs_safe(pon)) {
		ngpon_set_tx_enable(pon, false);
		writel(0U, pon->ngpon + NGPON_RX_INT_IER);
		writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER0);
		writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER1);
		writel(0xffffffffU, pon->ngpon + NGPON_RX_INT_ISR);
		writel(0xffffffffU, pon->ngpon_tx + NGPON_TX_INT_ISR0);
		writel(0xffffffffU, pon->ngpon_tx + NGPON_TX_INT_ISR1);
		writel(0U, pon->ngpon + NGPON_RX_RCVRCFG);
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
		writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
		writel(0U, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
		writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (pon->tconts[i].active ||
			    i == BCM6856_OMCI_NGPON_TCONT) {
				ngpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
			}
		}
	} else if (gpon_regs_safe(pon)) {
		gpon_set_tx_enable(pon, false, false);
		writel(0U, pon->gpon_rx + GPON_RX_GRXIER);
		writel(0U, pon->gpon_tx + GPON_TX_IER0);
		writel(0U, pon->gpon_tx + GPON_TX_IER1);
		writel(0U, pon->gpon_tx + GPON_TX_IER2);
		writel(0x000001ffU, pon->gpon_rx + GPON_RX_GRXISR);
		writel(0xffffffffU, pon->gpon_tx + GPON_TX_ISR0);
		writel(0xffffffffU, pon->gpon_tx + GPON_TX_ISR1);
		writel(0x01ffffffU, pon->gpon_tx + GPON_TX_ISR2);
		writel(GPON_RX_CFG_RX_DISABLE,
		       pon->gpon_rx + GPON_RX_RCVR_CONFIG);
		writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
		for (i = 0; i < 5U; i++)
			writel(0U, pon->gpon_rx + GPON_RX_ALC_ID_EN(i));
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (pon->tconts[i].active ||
			    i == BCM6856_OMCI_GPON_TCONT) {
				gpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
			}
		}
	}

	WRITE_ONCE(pon->mac.mac_regs_safe, false);
	pon->mac.hw_active = false;
	pon->mac.rx_frame_sync = false;
	pon->mac.loopback_active = false;
	pon->mac.ploam_ik_valid = false;
	pon->mac.kek_valid = false;
	pon->mac.omci_ik_valid = false;
	pon->mac.reg_keys_derived = false;
	pon->mac.ngpon_o4_reg_armed = false;
	pon->mac.gpon_oh_valid = false;
	pon->mac.gpon_ext_burst_valid = false;
	pon->mac.saw_2p5g_profile = false;
	pon->mac.saw_10g_profile = false;
	pon->mac.profile_mismatch_cnt = 0;
	pon->active_pik_index = 0;
	pon->tdma_ready = false;
	smp_wmb();

	if (pon->irq_ngpon_rx > 0)
		synchronize_irq(pon->irq_ngpon_rx);
	if (pon->irq_ngpon_tx0 > 0)
		synchronize_irq(pon->irq_ngpon_tx0);
	if (pon->irq_ngpon_tx1 > 0)
		synchronize_irq(pon->irq_ngpon_tx1);
	if (pon->irq_gpon_rx > 0)
		synchronize_irq(pon->irq_gpon_rx);
	if (pon->irq_gpon_tx > 0)
		synchronize_irq(pon->irq_gpon_tx);

	atomic_set(&pon->mac_irq_pending, 0);

	memzero_explicit(pon->mac.ploam_ik, sizeof(pon->mac.ploam_ik));
	memzero_explicit(pon->mac.ploam_k2, sizeof(pon->mac.ploam_k2));
	memzero_explicit(pon->mac.kek, sizeof(pon->mac.kek));
	memzero_explicit(pon->mac.omci_ik, sizeof(pon->mac.omci_ik));
	memzero_explicit(g_xgpon_data_key, sizeof(g_xgpon_data_key));
	memzero_explicit(g_ngpon_pending_us_key, sizeof(g_ngpon_pending_us_key));
	memzero_explicit(g_gpon_pending_key, sizeof(g_gpon_pending_key));
	g_xgpon_data_key_valid[0] = false;
	g_xgpon_data_key_valid[1] = false;
	g_xgpon_data_key_confirmed[0] = false;
	g_xgpon_data_key_confirmed[1] = false;
	g_ngpon_pending_us_key_idx = 0U;
	g_ngpon_pending_us_key_valid = false;
	g_gpon_pending_key_valid = false;

	bcm6856_xrdp_pon_configure(BCM6856_XRDP_PON_NONE, false);
}

/* =========================================================================
 * 8. T-CONT, XGEM/GEM Flow, AES Key & PLOAMIK Programming
 * ========================================================================= */

int bcm6856_pon_ngpon_set_tcont(struct bcm6856_pon_dev *pon, u32 idx,
				u16 alloc_id, bool enable)
{
	u32 reg, shift, assoc;

	if (!pon || idx >= BCM6856_MAX_TCONTS)
		return -EINVAL;

	if (pon_mode_is_ngpon(pon->mac.hw_mode)) {
		/* R-MAC-05: Protect OMCC T-CONT 39 from data clear loops */
		if (idx == BCM6856_OMCI_NGPON_TCONT && !enable)
			return -EBUSY;

		if (!ngpon_regs_safe(pon))
			return -ENODEV;

		if (enable) {
			writel((u32)alloc_id & 0x3fffU,
			       pon->ngpon + NGPON_RX_TRFC_ALLOCID(idx));
			shift = (idx & 3U) * 8U;
			assoc = readl(pon->ngpon +
				      NGPON_RX_TRFC_TCNT_ASSOC(idx >> 2));
			assoc &= ~(0x3fU << shift);
			assoc |= (idx & 0x3fU) << shift;
			writel(assoc, pon->ngpon +
				      NGPON_RX_TRFC_TCNT_ASSOC(idx >> 2));
			writel(0U, pon->ngpon_tx + NGPON_TX_TCONT_ONU_MAP(idx));

			if (idx < 32U) {
				reg = readl(pon->ngpon +
					    NGPON_RX_TRFC_ALLOCID_EN1);
				writel(reg | BIT(idx),
				       pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
			} else {
				reg = readl(pon->ngpon +
					    NGPON_RX_TRFC_ALLOCID_EN2);
				writel(reg | BIT(idx - 32U),
				       pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
			}
		} else {
			if (idx < 32U) {
				reg = readl(pon->ngpon +
					    NGPON_RX_TRFC_ALLOCID_EN1);
				writel(reg & ~BIT(idx),
				       pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
			} else {
				reg = readl(pon->ngpon +
					    NGPON_RX_TRFC_ALLOCID_EN2);
				writel(reg & ~BIT(idx - 32U),
				       pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
			}
			ngpon_flush_tcont_hw(pon, (u8)idx);
			bcm6856_xrdp_pon_flush_tcont((u8)idx);
		}
		return 0;
	}

	if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON) {
		/* R-MAC-05: Protect GPON OMCI T-CONT 0 from data clear loops */
		if (idx == BCM6856_OMCI_GPON_TCONT && !enable)
			return -EBUSY;

		if (!gpon_regs_safe(pon))
			return -ENODEV;

		if (enable) {
			writel((u32)alloc_id & 0xfffU,
			       pon->gpon_rx + GPON_RX_ALC_ID_CFG(idx));
			shift = (idx & 3U) * 8U;
			assoc = readl(pon->gpon_rx +
				      GPON_RX_ALC_TCNT_ASSOC(idx >> 2));
			assoc &= ~(0x3fU << shift);
			assoc |= (idx & 0x3fU) << shift;
			writel(assoc, pon->gpon_rx +
				      GPON_RX_ALC_TCNT_ASSOC(idx >> 2));
			reg = readl(pon->gpon_rx + GPON_RX_ALC_ID_EN(idx >> 3));
			writel(reg | BIT(idx & 7U),
			       pon->gpon_rx + GPON_RX_ALC_ID_EN(idx >> 3));
		} else {
			reg = readl(pon->gpon_rx + GPON_RX_ALC_ID_EN(idx >> 3));
			writel(reg & ~BIT(idx & 7U),
			       pon->gpon_rx + GPON_RX_ALC_ID_EN(idx >> 3));
			gpon_flush_tcont_hw(pon, (u8)idx);
			bcm6856_xrdp_pon_flush_tcont((u8)idx);
		}
		return 0;
	}

	return -ENODEV;
}

int bcm6856_pon_ngpon_set_gem(struct bcm6856_pon_dev *pon, u8 flow_id,
			      u16 gem_id, u8 tcont_q, bool is_omci,
			      bool enc, bool mcast, bool enable)
{
	if (!pon || tcont_q >= BCM6856_MAX_TCONTS)
		return -EINVAL;

	/*
	 * R-NETDEV-01: Programming or toggling unicast/multicast GEM flows
	 * NEVER flaps pon0 carrier or stops TX queues.
	 */
	if (pon_mode_is_ngpon(pon->mac.hw_mode)) {
		u32 val, enc_ring, prio;

		if (!ngpon_regs_safe(pon))
			return -ENODEV;

		if (flow_id == BCM6856_OMCI_DEFAULT_FLOW && !is_omci && !enable)
			return -EBUSY;

		/* Disable slot cleanly before modifying Port-ID / Enc-Ring */
		writel(0x0000ffffU, pon->ngpon + NGPON_RX_FLOW(flow_id));

		if (enable) {
			enc_ring = !enc ? 3U : (mcast ? 2U : 0U);
			prio = is_omci ? 3U : 0U;
			val = ((u32)gem_id & NGPON_RX_FLOW_PORTID_MASK) |
			      (prio << NGPON_RX_FLOW_PRIO_SHIFT) |
			      (enc_ring << NGPON_RX_FLOW_ENC_SHIFT) |
			      NGPON_RX_FLOW_EN;
			writel(val, pon->ngpon + NGPON_RX_FLOW(flow_id));
		}

		return bcm6856_xrdp_pon_cfg_flow(flow_id, gem_id, tcont_q,
						 is_omci,
						 (flow_id < BCM6856_MAX_GEMS &&
						  pon->gems[flow_id].active &&
						  pon->gems[flow_id].gem_id == gem_id) ?
						 (pon->gems[flow_id].us_encrypted &&
						  pon->mac.us_aes_enabled) :
						 (enc && pon->mac.us_aes_enabled),
						 enable);
	}

	if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON) {
		u32 dis_reg, dis_bit, dis_val, cfg;
		bool was_enabled, synced;

		if (!gpon_regs_safe(pon))
			return -ENODEV;

		if (flow_id == BCM6856_OMCI_DEFAULT_FLOW && !is_omci && !enable)
			return -EBUSY;

		dis_reg = GPON_RX_PORT_DISABLE(flow_id >> 5);
		dis_bit = BIT(flow_id & 31U);
		dis_val = readl(pon->gpon_rx + dis_reg);
		was_enabled = !(dis_val & dis_bit);
		synced = !(readl(pon->gpon_rx + GPON_RX_RCVR_STATUS) &
			   GPON_RX_STS_LOF);

		/*
		 * Verified GPON pipeline drain quirk: when disabling an active
		 * GEM while synced (LOF==0), spin until SF_CNTR advances by >=1
		 * (~125 us) so in-flight GEM fragments drain cleanly.
		 */
		if (was_enabled) {
			writel(dis_val | dis_bit, pon->gpon_rx + dis_reg);
			if (synced) {
				u32 sf0 = readl(pon->gpon_rx +
						GPON_RX_ENC_SF_CNTR) &
					  0x3fffffffU;
				u32 sf1 = sf0;
				int tries;

				for (tries = 0; tries < 50; tries++) {
					udelay(5);
					sf1 = readl(pon->gpon_rx +
						    GPON_RX_ENC_SF_CNTR) &
					      0x3fffffffU;
					if (sf1 != sf0)
						break;
				}
			}
		}

		if (enable) {
			cfg = (u32)gem_id & 0xfffU;
			if (enc)
				cfg |= GPON_RX_PORT_ENC;
			if (flow_id < 32U) {
				if (is_omci)
					cfg |= 3U << GPON_RX_PORT_PRIO_SHIFT;
				writel(cfg, pon->gpon_rx +
					    GPON_RX_PORT_FULLCFG(flow_id));
			} else {
				writel(cfg, pon->gpon_rx +
					    GPON_RX_PORT_CFG(flow_id));
			}

			if (readl(pon->gpon_rx + GPON_RX_PORT_LASTIND) < flow_id)
				writel(flow_id,
				       pon->gpon_rx + GPON_RX_PORT_LASTIND);

			dis_val = readl(pon->gpon_rx + dis_reg);
			writel(dis_val & ~dis_bit, pon->gpon_rx + dis_reg);
		}

		return bcm6856_xrdp_pon_cfg_flow(flow_id, gem_id, tcont_q,
						 is_omci, false, enable);
	}

	return -ENODEV;
}

int bcm6856_pon_ngpon_set_aes_key(struct bcm6856_pon_dev *pon, bool upstream,
				  u8 key_idx, const u8 key[16])
{
	u32 w, val;

	if (!pon)
		return -EINVAL;

	if (pon_mode_is_ngpon(pon->mac.hw_mode)) {
		bool use_k2;

		if (!ngpon_regs_safe(pon))
			return -ENODEV;

		/* Normalize key index (1/2 = unicast ONU1, 3/4 = DS MCST 1/2) */
		if (!upstream && (key_idx == 3U || key_idx == 4U)) {
			use_k2 = (key_idx == 4U);
			if (!key) {
				val = readl(pon->ngpon + NGPON_RX_ENC_KEY_VALID);
				val &= ~(use_k2 ? BIT(5) : BIT(4));
				writel(val, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
				for (w = 0; w < 4U; w++)
					writel(0U, pon->ngpon +
					       (use_k2 ? NGPON_RX_ENC_KEY2_MCST(w) :
							 NGPON_RX_ENC_KEY1_MCST(w)));
				return 0;
			}
			for (w = 0; w < 4U; w++) {
				u32 kw = get_unaligned_be32(key + w * 4U);

				writel(kw, pon->ngpon +
				       (use_k2 ? NGPON_RX_ENC_KEY2_MCST(w) :
						 NGPON_RX_ENC_KEY1_MCST(w)));
			}
			val = readl(pon->ngpon + NGPON_RX_ENC_KEY_VALID);
			val |= use_k2 ? BIT(5) : BIT(4);
			writel(val, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
			return 0;
		}

		use_k2 = (key_idx == 2U);

		if (!upstream) {
			if (!key) {
				val = readl(pon->ngpon + NGPON_RX_ENC_KEY_VALID);
				val &= ~(use_k2 ? BIT(1) : BIT(0));
				writel(val, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
				for (w = 0; w < 4U; w++)
					writel(0U, pon->ngpon +
					       (use_k2 ? NGPON_RX_ENC_KEY2_ONU1(w) :
							 NGPON_RX_ENC_KEY1_ONU1(w)));
				return 0;
			}
			for (w = 0; w < 4U; w++) {
				u32 kw = get_unaligned_be32(key + w * 4U);

				writel(kw, pon->ngpon +
				       (use_k2 ? NGPON_RX_ENC_KEY2_ONU1(w) :
						 NGPON_RX_ENC_KEY1_ONU1(w)));
			}
			val = readl(pon->ngpon + NGPON_RX_ENC_KEY_VALID);
			val |= use_k2 ? BIT(1) : BIT(0);
			writel(val, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
			pon->mac.ds_key_idx = use_k2 ? 2U : 1U;
		} else {
			if (!key) {
				val = readl(pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
				val &= ~(use_k2 ? BIT(1) : BIT(0));
				writel(val, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
				for (w = 0; w < 4U; w++)
					writel(0U, pon->ngpon_tx +
					       (use_k2 ? NGPON_TX_ENC_KEY2_ONU1(w) :
							 NGPON_TX_ENC_KEY1_ONU1(w)));
				return 0;
			}
			for (w = 0; w < 4U; w++) {
				u32 kw = get_unaligned_be32(key + w * 4U);

				writel(kw, pon->ngpon_tx +
				       (use_k2 ? NGPON_TX_ENC_KEY2_ONU1(w) :
						 NGPON_TX_ENC_KEY1_ONU1(w)));
			}
			val = readl(pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
			val &= ~(BIT(0) | BIT(1) | BIT(2));
			val |= use_k2 ? (BIT(1) | BIT(2)) : BIT(0);
			writel(val, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
			pon->mac.us_key_idx = use_k2 ? 2U : 1U;
		}
		return 0;
	}

	if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON) {
		u32 sf;

		if (!gpon_regs_safe(pon))
			return -ENODEV;
		if (upstream || !key)
			return 0;

		for (w = 0; w < 4U; w++)
			writel(get_unaligned_be32(key + w * 4U),
			       pon->gpon_rx + GPON_RX_ENC_KEY(w));
		sf = readl(pon->gpon_rx + GPON_RX_ENC_SF_CNTR) & 0x3fffffffU;
		writel(GPON_RX_ENC_SWITCH_ARM | ((sf + 16U) & 0x3fffffffU),
		       pon->gpon_rx + GPON_RX_ENC_SWITCH_TIME);
		pon->mac.ds_key_idx = key_idx;
		return 0;
	}

	return -ENODEV;
}

int bcm6856_pon_ngpon_set_us_aes(struct bcm6856_pon_dev *pon, bool enable)
{
	if (!pon)
		return -EINVAL;

	pon->mac.us_aes_enabled = enable;

	if (!ngpon_regs_safe(pon))
		return 0;

	if (enable) {
		u8 pref = (pon->mac.us_key_idx == 2U || pon->mac.ds_key_idx == 2U) ? 2U : 1U;
		u8 other = (pref == 2U) ? 1U : 2U;

		/* Load only a confirmed session key into TX ENC (never premature New key) */
		if (g_xgpon_data_key_valid[pref - 1U] &&
		    g_xgpon_data_key_confirmed[pref - 1U])
			(void)bcm6856_pon_ngpon_set_aes_key(pon, true, pref,
							    g_xgpon_data_key[pref - 1U]);
		else if (g_xgpon_data_key_valid[other - 1U] &&
			 g_xgpon_data_key_confirmed[other - 1U])
			(void)bcm6856_pon_ngpon_set_aes_key(pon, true, other,
							    g_xgpon_data_key[other - 1U]);
	} else {
		writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
	}

	return 0;
}

int bcm6856_pon_ngpon_set_omcc_enc(struct bcm6856_pon_dev *pon, bool enable)
{
	if (!pon)
		return -EINVAL;

	pon->omcc_encrypted = enable;

	if (!ngpon_regs_safe(pon) || pon->onu_id > 0x3fcU)
		return 0;

	if (enable && !pon->mac.us_aes_enabled &&
	    ((g_xgpon_data_key_valid[0] && g_xgpon_data_key_confirmed[0]) ||
	     (g_xgpon_data_key_valid[1] && g_xgpon_data_key_confirmed[1])))
		(void)bcm6856_pon_ngpon_set_us_aes(pon, true);

	/*
	 * BCM68560/68580 NGPON HW: ENC_RING=0 selects ONU1 unicast AES key ring
	 * while still passing plaintext XGEM headers (Key_Index==00); ENC_RING=3
	 * disables decryption completely.
	 */
	writel((u32)pon->onu_id |
	       (3U << NGPON_RX_FLOW_PRIO_SHIFT) |
	       ((enable ? 0U : 3U) << NGPON_RX_FLOW_ENC_SHIFT) |
	       NGPON_RX_FLOW_EN,
	       pon->ngpon + NGPON_RX_FLOW(BCM6856_OMCI_DEFAULT_FLOW));

	return bcm6856_xrdp_pon_cfg_flow(BCM6856_OMCI_DEFAULT_FLOW,
					 pon->onu_id,
					 BCM6856_OMCI_NGPON_TCONT,
					 true,
					 enable && pon->mac.us_aes_enabled,
					 true);
}

int bcm6856_pon_ngpon_set_ploam_ik(struct bcm6856_pon_dev *pon,
				   const u8 ik[16])
{
	u8 k2[16];
	bool is_default;
	int ret;

	if (!pon || !ik)
		return -EINVAL;

	ret = ngpon_compute_cmac_k2(ik, k2);
	if (ret)
		return ret;

	is_default = (memcmp(ik, xgpon_default_ploam_ik, 16) == 0);
	memcpy(pon->mac.ploam_ik, ik, 16);
	memcpy(pon->mac.ploam_k2, k2, 16);
	pon->mac.ploam_ik_valid = true;
	/* CUR_PIK_INDEX: 0 = default 0x55*16 key, 1 = active session ONU1 PIK */
	pon->active_pik_index = is_default ? 0U : 1U;

	if (ngpon_regs_safe(pon)) {
		ngpon_load_ploam_ik_hw(pon, ik, k2, is_default);

		/*
		 * Re-arm persistent Buf 2 (Acknowledge NO_MSG) with updated PIK
		 * only in O5 (never clobber O4 Buf 1 Registration sequence).
		 */
		if (pon->onu_id <= 0x3fcU && pon->state == PON_STATE_O5 &&
		    !pon->mac.ngpon_o4_reg_armed)
			ngpon_arm_idle_buf2(pon, is_default);
	}

	memzero_explicit(k2, sizeof(k2));
	return 0;
}

/* =========================================================================
 * 9. Clean-Room PLOAM State Machine (XG-PON1 G.987.3 & GPON G.984.3)
 * ========================================================================= */

static void ngpon_deactivate_locked(struct bcm6856_pon_dev *pon,
				    u16 reason_code, const char *why)
{
	u32 i;

	pon->ploam_deactivate_reason = reason_code;
	ngpon_set_tx_enable(pon, false);

	if (ngpon_regs_safe(pon)) {
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
		writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
		writel((38U << 0) | (38U << 8) | (38U << 16) | (38U << 24),
		       pon->ngpon + NGPON_RX_RNGNG_TCNT_ASSOC);
		writel(2U, pon->ngpon_tx + NGPON_TX_TCONT_ONU_MAP(38));
		writel(0U, pon->ngpon + NGPON_RX_PLOAM_TRFC(0));
		writel(NGPON_RX_PLOAM_FILT_EN | 0x3feU,
		       pon->ngpon + NGPON_RX_PLOAM_TRFC(1));
		writel(0U, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
		writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
		/* Clear data flows 1..255; reset OMCC flow 0 cleanly */
		for (i = 0; i < 256U; i++)
			writel(0x0000ffffU, pon->ngpon + NGPON_RX_FLOW(i));
		/* Clear data T-CONTs across 0..MAX-1 skipping OMCC, then flush OMCC */
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (i == pon->mac.omci_tcont_q)
				continue;
			if (pon->tconts[i].active) {
				ngpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
				pon->tconts[i].active = false;
			}
		}
		ngpon_flush_tcont_hw(pon, pon->mac.omci_tcont_q);
		bcm6856_xrdp_pon_flush_tcont(pon->mac.omci_tcont_q);

		{
			u8 dflt_k2[16];

			if (!ngpon_compute_cmac_k2(xgpon_default_ploam_ik, dflt_k2)) {
				ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik,
						       dflt_k2, true);
				ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik,
						       dflt_k2, false);
				memzero_explicit(dflt_k2, sizeof(dflt_k2));
			}
		}
	}

	memzero_explicit(pon->mac.ploam_ik, sizeof(pon->mac.ploam_ik));
	memzero_explicit(pon->mac.ploam_k2, sizeof(pon->mac.ploam_k2));
	memzero_explicit(pon->mac.kek, sizeof(pon->mac.kek));
	memzero_explicit(pon->mac.omci_ik, sizeof(pon->mac.omci_ik));
	memzero_explicit(g_xgpon_data_key, sizeof(g_xgpon_data_key));
	memzero_explicit(g_ngpon_pending_us_key, sizeof(g_ngpon_pending_us_key));
	g_xgpon_data_key_valid[0] = false;
	g_xgpon_data_key_valid[1] = false;
	g_xgpon_data_key_confirmed[0] = false;
	g_xgpon_data_key_confirmed[1] = false;
	g_ngpon_pending_us_key_idx = 0U;
	g_ngpon_pending_us_key_valid = false;
	pon->mac.ploam_ik_valid = false;
	pon->mac.kek_valid = false;
	pon->mac.omci_ik_valid = false;
	pon->mac.reg_keys_derived = false;
	pon->mac.ngpon_o4_reg_armed = false;
	pon->mac.us_aes_enabled = false;
	pon->mac.def_wan_flow = 0U;
	pon->active_pik_index = 0;
	pon->link_up = false;
	pon->tdma_ready = false;
	pon->service_ready = false;
	pon->omcc_encrypted = false;
	pon->onu_id = 0xffffU;
	pon->o6_popup_deadline = 0;

	bcm6856_pon_apply_carrier_locked(pon, false, 0);
	bcm6856_pon_sync_laser_gate_locked(pon);
	bcm6856_pon_set_state_locked(pon,
				     (pon->lof || pon->bob.los) ?
				     PON_STATE_O1 : PON_STATE_O2,
				     why);
}

static void ngpon_handle_burst_profile(struct bcm6856_pon_dev *pon,
				       const u8 *msg, u16 dst_onu,
				       bool is_mine, u8 seq)
{
	bool is_xgs = (READ_ONCE(pon->mac.hw_mode) == BCM6856_PON_MODE_XGSPON);
	u8 idx = msg[4] & 0x03U;
	/*
	 * ITU-T G.9807.1 Table C.11.4:
	 *   - Octet 5 (msg[4]): VVVV 0FPP -> BIT(2) (F) = 1 for 10G US, 0 for 2.5G US
	 *   - Broadcast ONU-ID 0x03FE targets XGS-PON (10G US) even on pre-Amd1 OLTs
	 *   - Octet 6 (msg[5]): BIT(0) = US FEC indicator
	 */
	bool us_10g = !!(msg[4] & BIT(2)) || (dst_onu == 0x3feU);
	bool fec_ind = !!(msg[5] & BIT(0));
	u8 delim_len = msg[6] & 0x0fU;
	u8 pre_len = msg[15] & 0x0fU;
	u8 pre_rep = msg[16];
	u32 pre_total, ctrl;
	bool pon_tag_changed = false;

	if (us_10g)
		pon->mac.saw_10g_profile = true;
	else
		pon->mac.saw_2p5g_profile = true;

	/* Latch real 8-byte PON-Tag (bytes 25..32) whenever non-zero */
	if (memchr_inv(msg + 25, 0, 8)) {
		if (memcmp(pon->pon_tag, msg + 25, 8) != 0) {
			memcpy(pon->pon_tag, msg + 25, 8);
			pon_tag_changed = true;
		}
	}

	/*
	 * Coexistence ODN upstream-rate matching (XG-PON1 2.5G US vs XGS-PON 10G US):
	 *   - Never program a 10G profile in XG-PON1 mode or a 2.5G profile in XGS-PON mode!
	 *   - If XGS-PON sees any 2.5G profile on a Combo PON, immediately disarm
	 *     fallback SN Alloc-ID 0x3ff (BIT(0)) so 10G TX never hits a 2.5G window.
	 *   - In AUTO mode while stuck in O2 with zero matched profiles, auto-switch
	 *     between XGSPON and XGPON after 3 mismatched Burst_Profiles (solves shared
	 *     9.95328 Gbps DS PSync ambiguity!).
	 */
	if (us_10g != is_xgs) {
		if (is_xgs && !us_10g && ngpon_regs_safe(pon)) {
			u32 rng_en = readl(pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);

			if (rng_en & BIT(0))
				writel(rng_en & ~BIT(0),
				       pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
		}
		if (pon->mode == BCM6856_PON_MODE_AUTO &&
		    pon->state == PON_STATE_O2 &&
		    pon->mac.burst_profile_valid_mask == 0) {
			pon->mac.profile_mismatch_cnt++;
			if (pon->mac.profile_mismatch_cnt >= 3U) {
				enum bcm6856_pon_mode alt =
					is_xgs ? BCM6856_PON_MODE_XGPON :
						 BCM6856_PON_MODE_XGSPON;

				pon->mac.profile_mismatch_cnt = 0;
				if (bcm6856_pon_mode_supported_by_bob(pon, alt)) {
					bcm6856_pon_request_auto_mode_switch_locked(
						pon, alt,
						is_xgs ? "auto_2p5g_profile_fallback" :
							 "auto_10g_profile_promote");
					return;
				}
			}
		}
		if (is_mine && (pon->state == PON_STATE_O4 ||
				pon->state == PON_STATE_O5))
			ngpon_tx_ack(pon, seq, XGPON_ACK_PARAM_ERR);
		return;
	}

	pon->mac.profile_mismatch_cnt = 0;

	/*
	 * P0-3: Derive session keys (MSK->SK->PLOAM_IK, OMCI_IK, KEK) as soon
	 * as Burst_Profile latches/updates PON-Tag, without prematurely
	 * switching RX/TX PLOAM keys during O2/O3 (keep default 0x55*16 in O3).
	 */
	if (pon_tag_changed || !pon->mac.reg_keys_derived) {
		if (pon->state == PON_STATE_O5 && pon->mac.ploam_ik_valid) {
			(void)ngpon_derive_reg_keys_locked(pon, true);
		} else {
			(void)ngpon_derive_reg_keys_locked(pon, false);
			if (pon->state == PON_STATE_O4 &&
			    pon->mac.reg_keys_derived && ngpon_regs_safe(pon))
				ngpon_load_rx_ploam_ik_hw(pon, pon->mac.ploam_ik,
							  pon->mac.ploam_k2,
							  false);
		}
	}

	if (ngpon_regs_safe(pon)) {
		u8 delim_buf[8] = { 0 };

		/*
		 * P0-4: Match stock ngponstack.ko short delimiter placement:
		 *   delim_len <= 4: bytes into delim_buf[4..4+len-1] (pad [len..3]
		 *     from preamble if len < 4; standard len==4 -> [0..3]=0, [4..7]=msg[7..10])
		 *   5 <= delim_len <= 7: delim_buf[0..len-1], pad [len..7] from preamble
		 *   delim_len >= 8: delim_buf[0..7] = msg[7..14]
		 */
		if (delim_len <= 4U) {
			if (delim_len)
				memcpy(delim_buf + 4U, msg + 7, delim_len);
			if (delim_len < 4U)
				memcpy(delim_buf + delim_len, msg + 17,
				       4U - delim_len);
		} else if (delim_len < 8U) {
			memcpy(delim_buf, msg + 7, delim_len);
			memcpy(delim_buf + delim_len, msg + 17,
			       8U - delim_len);
		} else {
			memcpy(delim_buf, msg + 7, 8U);
		}

		writel(0U, pon->ngpon_tx + NGPON_TX_PROF_CTRL(idx));
		writel(get_unaligned_be32(msg + 17),
		       pon->ngpon_tx + NGPON_TX_PROF_PREAMBLE0(idx));
		writel(get_unaligned_be32(msg + 21),
		       pon->ngpon_tx + NGPON_TX_PROF_PREAMBLE1(idx));
		writel(get_unaligned_be32(delim_buf),
		       pon->ngpon_tx + NGPON_TX_PROF_DELIM0(idx));
		writel(get_unaligned_be32(delim_buf + 4),
		       pon->ngpon_tx + NGPON_TX_PROF_DELIM1(idx));
		/* 0 = XG-PON1 2.5G US RS(248,232), 1 = XGS-PON 10G US RS(248,216) */
		writel(is_xgs ? 1U : 0U,
		       pon->ngpon_tx + NGPON_TX_PROF_FEC_TYPE(idx));

		pre_total = (u32)pre_len * (u32)(pre_rep ? pre_rep : 1U);
		if (pre_total > 0x7ffU)
			pre_total = 0x7ffU;

		ctrl = ((u32)delim_len & 0xfU) |
		       (((u32)pre_len & 0xfU) << 4) |
		       (fec_ind ? NGPON_TX_PROF_FEC_IND : 0U) |
		       ((pre_total & 0x7ffU) << 16) |
		       NGPON_TX_PROF_EN;
		writel(ctrl, pon->ngpon_tx + NGPON_TX_PROF_CTRL(idx));
	}

	pon->mac.burst_profile_valid_mask |= BIT(idx);
	pon->mac.us_fec_active = fec_ind;
	pon->mac.last_burst_overhead = (u16)(pre_len + delim_len);

	/* Arm Serial_Number_ONU in Buf 2 and enter O3 on first valid profile */
	if (pon->state == PON_STATE_O2 && !pon->o7_emergency_stop &&
	    !pon->bob.los && ngpon_regs_safe(pon)) {
		u8 own_sn[8];

		if (pon_own_sn_valid(pon, own_sn)) {
			u8 sn_msg[40] = { 0 };
			u32 rnd = readl(pon->ngpon + NGPON_RX_RANDOM_SEED);
			u32 rand_delay = (rnd % 48U) * 16U;
			u32 rng_en = 0U;

			put_unaligned_be16(0x03ffU, sn_msg);
			sn_msg[2] = XGPON_PLOAMU_SN_ONU;
			sn_msg[3] = 0;
			memcpy(sn_msg + 4, own_sn, 8);
			put_unaligned_be32(rand_delay, sn_msg + 12);
			/* P0-7: XGS-PON 10G US capability bit in Serial_Number_ONU */
			if (is_xgs)
				sn_msg[36] = 0x02U;

			ngpon_program_eqd(pon, rand_delay);
			ngpon_tx_ploam_buf2(pon, sn_msg, true);
			writel((38U << 0) | (38U << 8) | (38U << 16) | (38U << 24),
			       pon->ngpon + NGPON_RX_RNGNG_TCNT_ASSOC);
			writel(2U, pon->ngpon_tx + NGPON_TX_TCONT_ONU_MAP(38));
			writel((2U << 24) | (2U << 16) | 0x3ffU,
			       pon->ngpon_tx + NGPON_TX_ONU_PLM_MAP(2));

			if (is_xgs) {
				/*
				 * P0-7: XGS-PON SN Grant Alloc-IDs:
				 *   Slot 1 (BIT(1)) = 0x3FE (10G US SN)
				 *   Slot 2 (BIT(2)) = 0x3FD (Dual-Rate SN)
				 *   Slot 0 (BIT(0)) = 0x3FF pure-XGS fallback only
				 */
				writel(0x3feU,
				       pon->ngpon + NGPON_RX_RNGNG_ALLOCID(1));
				writel(0x3fdU,
				       pon->ngpon + NGPON_RX_RNGNG_ALLOCID(2));
				rng_en = BIT(1) | BIT(2);
				if (!pon->mac.saw_2p5g_profile &&
				    dst_onu == 0x3ffU) {
					writel(0x3ffU,
					       pon->ngpon +
					       NGPON_RX_RNGNG_ALLOCID(0));
					rng_en |= BIT(0);
				}
			} else {
				writel(0x3ffU,
				       pon->ngpon + NGPON_RX_RNGNG_ALLOCID(0));
				rng_en = BIT(0);
			}
			writel(rng_en, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
			ngpon_set_tx_enable(pon, true);

			pon->tdma_ready = true;
			bcm6856_pon_sync_laser_gate_locked(pon);
			bcm6856_pon_set_state_locked(pon, PON_STATE_O3,
						     is_xgs ? "xgs_burst_profile_arm_sn" :
							      "burst_profile_arm_sn");
		}
	} else if (is_mine && (pon->state == PON_STATE_O4 ||
			       pon->state == PON_STATE_O5)) {
		/* Unicast Profile (0x01) in O4/O5 MUST reply Acknowledge(OK) */
		ngpon_tx_ack(pon, seq, XGPON_ACK_OK);
	}
}

static void ngpon_handle_assign_onuid(struct bcm6856_pon_dev *pon,
				      const u8 *msg)
{
	u8 own_sn[8];
	u8 reg_msg[40] = { 0 };
	u16 assigned_onu = get_unaligned_be16(msg + 4) & 0x3ffU;
	u32 assoc;

	if (pon->o7_emergency_stop || assigned_onu > 0x3fcU)
		return;

	/* NEVER accept Assign_ONU-ID on blank or mismatched serial number */
	if (!pon_own_sn_valid(pon, own_sn) || memcmp(own_sn, msg + 6, 8) != 0)
		return;

	pon->onu_id = assigned_onu;
	pon->mac.omci_wan_flow = BCM6856_OMCI_DEFAULT_FLOW;
	pon->mac.omci_tcont_q = BCM6856_OMCI_NGPON_TCONT;

	/* P0-3: Ensure session keys derived before arming RX ONU1 PLOAM_IK */
	if (!pon->mac.reg_keys_derived)
		(void)ngpon_derive_reg_keys_locked(pon, false);

	if (ngpon_regs_safe(pon)) {
		/*
		 * P0-3: Arm derived PLOAM_IK on RX ONU1 immediately so O4
		 * unicast Ranging_Time passes HW RX AES-CMAC MIC; keep TX
		 * Registration (0x02) on default 0x55*16 until O4->O5.
		 */
		if (pon->mac.reg_keys_derived)
			ngpon_load_rx_ploam_ik_hw(pon, pon->mac.ploam_ik,
						  pon->mac.ploam_k2, false);

		/* P0-3: Clear stale O3 rand_delay before O4 ranging */
		ngpon_program_eqd(pon, 0U);

		/* Unicast PLOAM filter */
		writel(NGPON_RX_PLOAM_FILT_EN | assigned_onu,
		       pon->ngpon + NGPON_RX_PLOAM_TRFC(0));

		/*
		 * P0-3: Arm persistent Registration (0x02) in Buf 1 with
		 * use_def=true, disable Buf 2, and map ONU_PLM_MAP[0] to
		 * (assigned_onu, plm_num=1, flbk=2) for O4 Ranging Grants.
		 */
		put_unaligned_be16(assigned_onu, reg_msg);
		reg_msg[2] = XGPON_PLOAMU_REGISTRATION;
		reg_msg[3] = 0U;
		memcpy(reg_msg + 4, pon->registration_id_raw, 36);
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
		ngpon_tx_ploam_buf1_prstnt(pon, reg_msg, true);
		writel((2U << 24) | (1U << 16) | assigned_onu,
		       pon->ngpon_tx + NGPON_TX_ONU_PLM_MAP(0));
		pon->mac.ngpon_o4_reg_armed = true;

		/*
		 * P0-6: Disable ALL RNGNG_ALLOCID slots; route assigned_onu
		 * exclusively through TRFC_ALLOCID[39] -> T-CONT 39 -> ONU_PLM_MAP[0].
		 */
		writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);

		/* Bind default OMCC T-CONT 39 (TRFC_ALLOCID[39] = onu_id) */
		writel(assigned_onu,
		       pon->ngpon +
		       NGPON_RX_TRFC_ALLOCID(BCM6856_OMCI_NGPON_TCONT));
		assoc = readl(pon->ngpon + NGPON_RX_TRFC_TCNT_ASSOC(9));
		assoc &= ~(0x3fU << 24);
		assoc |= (BCM6856_OMCI_NGPON_TCONT & 0x3fU) << 24;
		writel(assoc, pon->ngpon + NGPON_RX_TRFC_TCNT_ASSOC(9));
		writel(0U, pon->ngpon_tx +
			   NGPON_TX_TCONT_ONU_MAP(BCM6856_OMCI_NGPON_TCONT));
		writel(readl(pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2) | BIT(7),
		       pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);

		/* Bind OMCC FLOW[0] (PORTID=onu_id, PRIO=3, ENC_RING=3) */
		writel((u32)assigned_onu |
		       (3U << NGPON_RX_FLOW_PRIO_SHIFT) |
		       (3U << NGPON_RX_FLOW_ENC_SHIFT) |
		       NGPON_RX_FLOW_EN,
		       pon->ngpon + NGPON_RX_FLOW(BCM6856_OMCI_DEFAULT_FLOW));
	}

	bcm6856_xrdp_pon_cfg_flow(BCM6856_OMCI_DEFAULT_FLOW, assigned_onu,
				  BCM6856_OMCI_NGPON_TCONT, true, false, true);

	bcm6856_pon_log_event(pon, "ploam", pon->state, PON_STATE_O4,
			      "xgpon assign_onu_id=%u", assigned_onu);
	bcm6856_pon_set_state_locked(pon, PON_STATE_O4, "assign_onu_id");
}

static void ngpon_handle_ranging_time(struct bcm6856_pon_dev *pon,
				      const u8 *msg, u8 seq,
				      bool is_mine, bool is_bcast)
{
	u8 opts = msg[4];
	/* P0-1: BIT(0)==1 is Absolute EqD; BIT(0)==0 is Relative (BIT(1): 0=add, 1=sub) */
	bool is_abs = !!(opts & BIT(0));
	u32 val = get_unaligned_be32(msg + 5);
	u32 new_eqd;

	if (pon->state == PON_STATE_O4 || pon->state == PON_STATE_O6) {
		if (!is_mine || !is_abs)
			return;
	} else if (pon->state == PON_STATE_O5) {
		if (!is_mine && !(is_bcast && !is_abs))
			return;
	} else {
		return;
	}

	if (is_abs) {
		new_eqd = val;
	} else {
		if (opts & BIT(1))
			new_eqd = (pon->mac.eqd_tq > val) ?
				  (pon->mac.eqd_tq - val) : 0U;
		else
			new_eqd = pon->mac.eqd_tq + val;
	}

	ngpon_program_eqd(pon, new_eqd);

	/* Broadcast 0x3FF relative EqD drift in O5: apply silently, never ACK */
	if (!is_mine)
		return;

	/*
	 * P0-3 (O4 -> O5): Before queuing Acknowledge(OK):
	 *   1. Ensure session keys derived & arm derived PLOAM_IK on TX ONU1.
	 *   2. Arm Buf 2 with Acknowledge(seq=0, NO_MSG=0x01) (use_def=false),
	 *      map ONU_PLM_MAP[0] = (onu_id, plm_num=0, flbk=2), disable Buf 1.
	 */
	if (pon->state != PON_STATE_O5 || pon->mac.ngpon_o4_reg_armed) {
		if (!pon->mac.reg_keys_derived)
			(void)ngpon_derive_reg_keys_locked(pon, false);
		if (pon->mac.reg_keys_derived) {
			bool is_def = (memcmp(pon->mac.ploam_ik,
					      xgpon_default_ploam_ik, 16) == 0);

			ngpon_load_rx_ploam_ik_hw(pon, pon->mac.ploam_ik,
						  pon->mac.ploam_k2, false);
			ngpon_load_tx_ploam_ik_hw(pon, pon->mac.ploam_ik,
						  pon->mac.ploam_k2, false);
			pon->mac.ploam_ik_valid = true;
			pon->active_pik_index = is_def ? 0U : 1U;
		}
		if (ngpon_regs_safe(pon)) {
			ngpon_arm_idle_buf2(pon, false);
			writel((2U << 24) | (0U << 16) | pon->onu_id,
			       pon->ngpon_tx + NGPON_TX_ONU_PLM_MAP(0));
			writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
			writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
		}
		pon->mac.ngpon_o4_reg_armed = false;
	}

	/*
	 * R-MAC-06 (482 ms OLT kick fix):
	 * 1. Wait >= 2 downstream 125 us frames (250..400 us) for HW EqD settle.
	 * 2. Poll NGPON HW RX sync + TX PLOAM/FIFO readiness up to 3 ms.
	 * 3. Queue Acknowledge(OK) via Buf 0 (derived PLOAM_IK) BEFORE O5 & carrier-UP!
	 */
	usleep_range(250, 400);
	ngpon_wait_tx_sync_ready(pon);
	ngpon_tx_ack(pon, seq, XGPON_ACK_OK);

	if (pon->state != PON_STATE_O5) {
		pon->link_up = true;
		pon->o6_popup_deadline = 0;
		bcm6856_pon_set_state_locked(pon, PON_STATE_O5,
					     "ranging_time_o5");
		bcm6856_pon_apply_carrier_locked(pon, true, 10000U);
	}
}

static void ngpon_handle_assign_alloc(struct bcm6856_pon_dev *pon,
				      const u8 *msg, u8 seq)
{
	u16 alloc_id = get_unaligned_be16(msg + 4) & 0x3fffU;
	u8 alloc_type = msg[6];
	u32 i;
	int slot = -1;

	/* Default OMCC Alloc-ID == onu_id is protected on OMCC T-CONT */
	if (alloc_id == pon->onu_id) {
		bcm6856_pon_resolve_pending_gems_locked(pon, alloc_id);
		ngpon_tx_ack(pon, seq, XGPON_ACK_OK);
		return;
	}

	/* P1-3: Alloc-IDs <= 0x3FF (other than onu_id) are invalid -> NACK PARAM_ERR */
	if (alloc_id <= 0x3ffU) {
		ngpon_tx_ack(pon, seq, XGPON_ACK_PARAM_ERR);
		return;
	}

	/* P1-3: Only alloc_type == 0xFF is deallocate (NOT 0x00) */
	if (alloc_type == 0xffU) {
		/* Deallocate: search slots 0..MAX-1 skipping OMCC & ranging T-CONT 38 */
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (i == pon->mac.omci_tcont_q || i == 38U)
				continue;
			if (pon->tconts[i].active &&
			    pon->tconts[i].alloc_id == alloc_id) {
				bcm6856_pon_ngpon_set_tcont(pon, i, 0, false);
				pon->tconts[i].active = false;
				pon->tconts[i].alloc_id = 0;
				break;
			}
		}
		ngpon_tx_ack(pon, seq, XGPON_ACK_OK);
		return;
	}

	/* Allocate: find existing or free slot skipping OMCC & ranging T-CONT 38 */
	for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
		if (i == pon->mac.omci_tcont_q || i == 38U)
			continue;
		if (pon->tconts[i].active &&
		    pon->tconts[i].alloc_id == alloc_id) {
			slot = (int)i;
			break;
		}
		if (!pon->tconts[i].active && slot < 0)
			slot = (int)i;
	}

	if (slot < 0) {
		ngpon_tx_ack(pon, seq, XGPON_ACK_PROC_ERR);
		return;
	}

	if (bcm6856_pon_ngpon_set_tcont(pon, (u32)slot, alloc_id, true)) {
		ngpon_tx_ack(pon, seq, XGPON_ACK_PROC_ERR);
		return;
	}

	pon->tconts[slot].active = true;
	pon->tconts[slot].alloc_id = alloc_id;
	pon->tconts[slot].queue_id = (u8)slot;
	bcm6856_pon_resolve_pending_gems_locked(pon, alloc_id);
	ngpon_tx_ack(pon, seq, XGPON_ACK_OK);
}

static void ngpon_handle_key_control(struct bcm6856_pon_dev *pon,
				     const u8 *msg, u8 seq)
{
	/*
	 * ITU-T G.987.3 Table 11-11 (Key_Control 0x0D):
	 *   msg[4] = reserved
	 *   msg[5] = Control Flag (bit 0: 0=Generate new key, 1=Confirm existing)
	 *   msg[6] = Key index (bits [1:0]: 1 or 2)
	 *   msg[7] = Key length (16)
	 * ITU-T G.987.3 Table 11-15 (Key_Report 0x05):
	 *   report[4] = Report Type (0=New key, 1=Existing key)
	 *   report[5] = Key index
	 *   report[6] = Fragment number (0)
	 *   report[7] = Reserved (0)
	 *   report[8..23] = Key_Fragment (AES-ECB(KEK, key) or Key_Name)
	 */
	u8 ctrl_flag = msg[5] & 1U;
	u8 key_idx = msg[6] & 3U;
	u8 report[40] = { 0 };
	u8 slot = (key_idx == 2U) ? 1U : 0U;

	if (key_idx < 1U || key_idx > 2U) {
		ngpon_tx_ack(pon, seq, XGPON_ACK_PARAM_ERR);
		return;
	}

	put_unaligned_be16(pon->onu_id, report);
	report[2] = XGPON_PLOAMU_KEY_REPORT;
	report[3] = seq;
	report[4] = ctrl_flag;
	report[5] = key_idx;
	report[6] = 0U;
	report[7] = 0U;

	if (ctrl_flag == 0U) {
		struct crypto_aes_ctx aes_ctx;
		u8 enc_key[16];

		/* Ensure KEK is derived from Registration_ID if ME 332 hasn't run yet */
		if (!pon->mac.kek_valid)
			(void)ngpon_derive_reg_keys_locked(pon, false);

		/*
		 * P0-8: Generate new AES-128 key and install ONLY RX key
		 * (keeping old RX key valid until Confirm); retain pending key
		 * for Confirm without prematurely switching TX_ENC_KEY_CFG_ONU1!
		 */
		get_random_bytes(g_xgpon_data_key[slot], 16);
		g_xgpon_data_key_valid[slot] = true;
		g_xgpon_data_key_confirmed[slot] = false;
		memcpy(g_ngpon_pending_us_key, g_xgpon_data_key[slot], 16);
		g_ngpon_pending_us_key_idx = key_idx;
		g_ngpon_pending_us_key_valid = true;

		bcm6856_pon_ngpon_set_aes_key(pon, false, key_idx,
					      g_xgpon_data_key[slot]);

		/*
		 * Enable ONU1 key ring (ENC_RING=0) on OMCC RX FLOW[0] once a
		 * unicast data key is installed so encrypted DS OMCC decrypts
		 * transparently while plaintext OMCC (Key_Index=00) still passes.
		 */
		if (ngpon_regs_safe(pon) && pon->onu_id <= 0x3fcU)
			writel((u32)pon->onu_id |
			       (3U << NGPON_RX_FLOW_PRIO_SHIFT) |
			       (0U << NGPON_RX_FLOW_ENC_SHIFT) |
			       NGPON_RX_FLOW_EN,
			       pon->ngpon + NGPON_RX_FLOW(BCM6856_OMCI_DEFAULT_FLOW));

		if (!aes_expandkey(&aes_ctx, pon->mac.kek, AES_KEYSIZE_128)) {
			aes_encrypt(&aes_ctx, enc_key, g_xgpon_data_key[slot]);
			memzero_explicit(&aes_ctx, sizeof(aes_ctx));
			memcpy(report + 8, enc_key, 16);
			memzero_explicit(enc_key, sizeof(enc_key));
		} else {
			memcpy(report + 8, g_xgpon_data_key[slot], 16);
		}
		/* P0-8 / P1-5: Send Key_Report(New) once (repeat=1) */
		ngpon_tx_ploam(pon, report, ngpon_use_default_pik(pon), 1);
	} else {
		/*
		 * P0-8: On Key_Control(Confirm=1):
		 *   1. Write retained TX key to PYLD_ENC_KEY1/2_ONU1 and switch
		 *      TX_ENC_KEY_CFG_ONU1 (clearing the old key valid bit).
		 *   2. Invalidate the old RX key valid bit in NGPON_RX_ENC_KEY_VALID.
		 *   3. Zero pending US key buffer and old key slot.
		 *   4. Compute Key_Name = AES-CMAC(KEK, key || "3141592653589793")
		 *      and send Key_Report(Confirm) once (repeat=1).
		 * Note: DS-only OLTs keep XRDP TX descriptor enc=0 so writing TX
		 * key registers never stalls or forces upstream encryption.
		 */
		u8 key_name[16] = { 0 };
		u8 other_slot = 1U - slot;
		const u8 *confirm_key = NULL;

		if (!pon->mac.kek_valid)
			(void)ngpon_derive_reg_keys_locked(pon, false);

		if (g_ngpon_pending_us_key_valid &&
		    g_ngpon_pending_us_key_idx == key_idx) {
			confirm_key = g_ngpon_pending_us_key;
		} else if (g_xgpon_data_key_valid[slot]) {
			confirm_key = g_xgpon_data_key[slot];
		}

		if (confirm_key) {
			bcm6856_pon_ngpon_set_aes_key(pon, true, key_idx,
						      confirm_key);
			if (ngpon_regs_safe(pon)) {
				u32 rkv = readl(pon->ngpon +
						NGPON_RX_ENC_KEY_VALID);

				rkv &= ~(key_idx == 2U ? BIT(0) : BIT(1));
				rkv |= (key_idx == 2U ? BIT(1) : BIT(0));
				writel(rkv, pon->ngpon +
					    NGPON_RX_ENC_KEY_VALID);
			}
			memzero_explicit(g_xgpon_data_key[other_slot],
					 sizeof(g_xgpon_data_key[other_slot]));
			g_xgpon_data_key_valid[other_slot] = false;
			g_xgpon_data_key_confirmed[other_slot] = false;
			g_xgpon_data_key_confirmed[slot] = true;
		} else {
			pon->mac.us_key_idx = key_idx;
		}

		memzero_explicit(g_ngpon_pending_us_key,
				 sizeof(g_ngpon_pending_us_key));
		g_ngpon_pending_us_key_idx = 0U;
		g_ngpon_pending_us_key_valid = false;

		if (g_xgpon_data_key_valid[slot]) {
			u8 km_in[32];

			memcpy(km_in, g_xgpon_data_key[slot], 16);
			memcpy(km_in + 16, xgpon_key_name_suffix, 16);
			ngpon_aes_cmac128(pon->mac.kek, km_in,
					  sizeof(km_in), key_name);
			memzero_explicit(km_in, sizeof(km_in));
		}
		memcpy(report + 8, key_name, 16);
		memzero_explicit(key_name, sizeof(key_name));
		ngpon_tx_ploam(pon, report, ngpon_use_default_pik(pon), 1);
	}
}

/*
 * O7 Emergency Stop HW enforcement: keep passive RX & broadcast PLOAM RX active
 * so OLT Disable_SN(0x00 / 0xF0) can still be received, while disabling TX,
 * clearing all Alloc-IDs/GEMs/session keys, and keeping laser inhibited.
 */
void bcm6856_pon_ngpon_enter_o7_locked(struct bcm6856_pon_dev *pon)
{
	u32 i;

	if (!pon)
		return;

	if (ngpon_regs_safe(pon)) {
		u8 dflt_k2[16];

		ngpon_set_tx_enable(pon, false);
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN1);
		writel(0U, pon->ngpon + NGPON_RX_TRFC_ALLOCID_EN2);
		writel(0U, pon->ngpon + NGPON_RX_RNGNG_ALLOCID_EN);
		writel(0U, pon->ngpon + NGPON_RX_PLOAM_TRFC(0));
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(0));
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
		writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
		writel(0U, pon->ngpon + NGPON_RX_ENC_KEY_VALID);
		writel(0U, pon->ngpon_tx + NGPON_TX_ENC_KEY_CFG_ONU1);
		for (i = 0; i < 256U; i++)
			writel(0x0000ffffU, pon->ngpon + NGPON_RX_FLOW(i));
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (pon->tconts[i].active ||
			    i == pon->mac.omci_tcont_q) {
				ngpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
				pon->tconts[i].active = false;
			}
		}
		if (!ngpon_compute_cmac_k2(xgpon_default_ploam_ik, dflt_k2)) {
			ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik,
					       dflt_k2, true);
			ngpon_load_ploam_ik_hw(pon, xgpon_default_ploam_ik,
					       dflt_k2, false);
			memzero_explicit(dflt_k2, sizeof(dflt_k2));
		}
		/* Keep broadcast PLOAM filters (0x3FF + 0x3FE) & passive RX strictly active */
		writel(NGPON_RX_PLOAM_FILT_EN | 0x3feU,
		       pon->ngpon + NGPON_RX_PLOAM_TRFC(1));
		writel(NGPON_RX_PLOAM_FILT_EN | 0x3ffU,
		       pon->ngpon + NGPON_RX_PLOAM_BCST);
		writel(NGPON_RX_PLOAM_FILT_EN | 0x3feU,
		       pon->ngpon + NGPON_RX_PLP2_BCST(0));
		writel(NGPON_RX_PLOAM_GLOBAL_EN,
		       pon->ngpon + NGPON_RX_PLOAM_GENCFG);
		writel(((READ_ONCE(pon->mac.hw_mode) == BCM6856_PON_MODE_XGSPON) ?
			NGPON_RX_RCVRCFG_MODE_XGSPON : NGPON_RX_RCVRCFG_MODE_XGPON) |
		       NGPON_RX_RCVRCFG_RX_EN,
		       pon->ngpon + NGPON_RX_RCVRCFG);
	} else if (gpon_regs_safe(pon)) {
		gpon_set_tx_enable(pon, false, false);
		writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
		for (i = 0; i < 5U; i++)
			writel(0U, pon->gpon_rx + GPON_RX_ALC_ID_EN(i));
		for (i = 0; i < 8U; i++)
			writel(0xffffffffU,
			       pon->gpon_rx + GPON_RX_PORT_DISABLE(i));
		writel(GPON_RX_PLOAM_DISABLE,
		       pon->gpon_rx + GPON_RX_PLOAM_ONUID(0));
		writel(0x000000ffU, pon->gpon_rx + GPON_RX_PLOAM_ONUID(1));
		writel(0x000000ffU, pon->gpon_tx + GPON_TX_ONUID);
		writel(1U, pon->gpon_tx + GPON_TX_TPCLR);
		writel(0U, pon->gpon_tx + GPON_TX_TPCLR);
		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (pon->tconts[i].active ||
			    i == pon->mac.omci_tcont_q) {
				gpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
				pon->tconts[i].active = false;
			}
		}
		/* Keep passive RX active (RX_DISABLE=0) to receive Disable_SN allow */
		writel(0U, pon->gpon_rx + GPON_RX_RCVR_CONFIG);
	}

	for (i = 1U; i < BCM6856_MAX_GEMS; i++)
		pon->gems[i].active = false;
	pon->mac.def_wan_flow = 0U;
	memzero_explicit(pon->mac.ploam_ik, sizeof(pon->mac.ploam_ik));
	memzero_explicit(pon->mac.ploam_k2, sizeof(pon->mac.ploam_k2));
	memzero_explicit(pon->mac.kek, sizeof(pon->mac.kek));
	memzero_explicit(pon->mac.omci_ik, sizeof(pon->mac.omci_ik));
	memzero_explicit(g_xgpon_data_key, sizeof(g_xgpon_data_key));
	memzero_explicit(g_ngpon_pending_us_key, sizeof(g_ngpon_pending_us_key));
	memzero_explicit(g_gpon_pending_key, sizeof(g_gpon_pending_key));
	pon->mac.ploam_ik_valid = false;
	pon->mac.kek_valid = false;
	pon->mac.omci_ik_valid = false;
	pon->mac.reg_keys_derived = false;
	pon->mac.ngpon_o4_reg_armed = false;
	pon->mac.gpon_oh_valid = false;
	pon->mac.gpon_ext_burst_valid = false;
	pon->mac.us_aes_enabled = false;
	g_xgpon_data_key_valid[0] = false;
	g_xgpon_data_key_valid[1] = false;
	g_xgpon_data_key_confirmed[0] = false;
	g_xgpon_data_key_confirmed[1] = false;
	g_ngpon_pending_us_key_idx = 0U;
	g_ngpon_pending_us_key_valid = false;
	g_gpon_pending_key_valid = false;
	pon->active_pik_index = 0;
}

static void ngpon_rx_ploam_xgpon(struct bcm6856_pon_dev *pon,
				 const u8 *msg, u32 len)
{
	u16 dst_onu;
	u8 msg_id, seq;
	bool is_bcast, is_mine;

	if (len < 40U)
		return;

	dst_onu = get_unaligned_be16(msg) & 0x3ffU;
	msg_id = msg[2];
	seq = msg[3];
	is_bcast = (dst_onu == 0x3ffU || dst_onu == 0x3feU);
	is_mine = (pon->onu_id <= 0x3fcU && dst_onu == pon->onu_id);

	if (!is_bcast && !is_mine)
		return;

	/* Combo-OLT coexistence broadcast messages: ignore silently */
	if (is_bcast && (msg_id == XGPON_PLOAMD_SYS_PROFILE ||
			 msg_id == XGPON_PLOAMD_CHAN_PROFILE))
		return;

	pon->rx_ploam++;

	switch (msg_id) {
	case XGPON_PLOAMD_BURST_PROFILE:
		ngpon_handle_burst_profile(pon, msg, dst_onu, is_mine, seq);
		break;

	case XGPON_PLOAMD_ASSIGN_ONUID:
		if (is_bcast)
			ngpon_handle_assign_onuid(pon, msg);
		break;

	case XGPON_PLOAMD_RANGING_TIME:
		if (is_mine || is_bcast)
			ngpon_handle_ranging_time(pon, msg, seq,
						  is_mine, is_bcast);
		break;

	case XGPON_PLOAMD_DEACTIVATE: {
		u16 reason_code = get_unaligned_be16(msg + 4);

		bcm6856_pon_log_event(pon, "ploam", pon->state, PON_STATE_O2,
				      "xgpon deactivate reason_code=0x%04x",
				      reason_code);
		ngpon_deactivate_locked(pon, reason_code, "deactivate_onu_id");
		break;
	}

	case XGPON_PLOAMD_DISABLE_SN:
		if (!is_bcast)
			break;
		bcm6856_pon_handle_disable_sn(pon, msg[4], msg + 5);
		if (pon->o7_emergency_stop) {
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_O7_STOP;
			bcm6856_pon_ngpon_enter_o7_locked(pon);
			bcm6856_pon_apply_carrier_locked(pon, false, 0);
		} else if (msg[4] == BCM6856_PLOAM_DIS_SN_QUIET_O23) {
			if (ngpon_regs_safe(pon)) {
				writel(0U, pon->ngpon +
					   NGPON_RX_RNGNG_ALLOCID_EN);
				writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(1));
				writel(0U, pon->ngpon_tx + NGPON_TX_PLM_CFG(2));
				ngpon_set_tx_enable(pon, false);
			}
			pon->mac.ngpon_o4_reg_armed = false;
			pon->tdma_ready = false;
		} else {
			pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_O7_STOP;
		}
		bcm6856_pon_sync_laser_gate_locked(pon);
		break;

	case XGPON_PLOAMD_REQ_REG:
		if (is_mine) {
			u8 reg_msg[40] = { 0 };

			/*
			 * P0-3 / P1-5: Ensure session keys derived and RX/TX
			 * ONU1 PLOAM_IK loaded, then send Registration(0x02)
			 * ONCE (repeat=1, use_def=true) via Buf 0.
			 */
			if (!pon->mac.reg_keys_derived) {
				(void)ngpon_derive_reg_keys_locked(pon, true);
			} else if (!pon->mac.ploam_ik_valid) {
				bool is_def = (memcmp(pon->mac.ploam_ik,
						      xgpon_default_ploam_ik,
						      16) == 0);

				ngpon_load_ploam_ik_hw(pon, pon->mac.ploam_ik,
						       pon->mac.ploam_k2,
						       false);
				pon->mac.ploam_ik_valid = true;
				pon->active_pik_index = is_def ? 0U : 1U;
			}

			put_unaligned_be16(pon->onu_id, reg_msg);
			reg_msg[2] = XGPON_PLOAMU_REGISTRATION;
			reg_msg[3] = seq;
			memcpy(reg_msg + 4, pon->registration_id_raw, 36);
			ngpon_tx_ploam(pon, reg_msg, true, 1);
		}
		break;

	case XGPON_PLOAMD_ASSIGN_ALLOC:
		if (is_mine)
			ngpon_handle_assign_alloc(pon, msg, seq);
		break;

	case XGPON_PLOAMD_KEY_CONTROL:
		if (is_mine)
			ngpon_handle_key_control(pon, msg, seq);
		break;

	case XGPON_PLOAMD_SLEEP_ALLOW:
		if (is_mine)
			ngpon_tx_ack(pon, seq,
				     (msg[4] & BIT(0)) ? XGPON_ACK_PROC_ERR :
							 XGPON_ACK_OK);
		break;

	default:
		if (is_mine && pon->state == PON_STATE_O5)
			ngpon_tx_ack(pon, seq, XGPON_ACK_UNKNOWN_MSG);
		break;
	}
}

static void gpon_deactivate_locked(struct bcm6856_pon_dev *pon, const char *why)
{
	u32 i;

	gpon_set_tx_enable(pon, false, false);

	if (gpon_regs_safe(pon)) {
		writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
		for (i = 0; i < 5U; i++)
			writel(0U, pon->gpon_rx + GPON_RX_ALC_ID_EN(i));
		for (i = 0; i < 8U; i++)
			writel(0xffffffffU,
			       pon->gpon_rx + GPON_RX_PORT_DISABLE(i));
		writel(GPON_RX_PLOAM_DISABLE,
		       pon->gpon_rx + GPON_RX_PLOAM_ONUID(0));
		writel(0x000000ffU, pon->gpon_tx + GPON_TX_ONUID);
		writel(1U, pon->gpon_tx + GPON_TX_TPCLR);
		writel(0U, pon->gpon_tx + GPON_TX_TPCLR);

		for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
			if (i == pon->mac.omci_tcont_q)
				continue;
			if (pon->tconts[i].active) {
				gpon_flush_tcont_hw(pon, (u8)i);
				bcm6856_xrdp_pon_flush_tcont((u8)i);
				pon->tconts[i].active = false;
			}
		}
		gpon_flush_tcont_hw(pon, pon->mac.omci_tcont_q);
		bcm6856_xrdp_pon_flush_tcont(pon->mac.omci_tcont_q);
	}

	memzero_explicit(g_gpon_pending_key, sizeof(g_gpon_pending_key));
	g_gpon_pending_key_valid = false;
	pon->mac.gpon_oh_valid = false;
	pon->mac.gpon_ext_burst_valid = false;
	pon->mac.def_wan_flow = 0U;
	pon->link_up = false;
	pon->tdma_ready = false;
	pon->service_ready = false;
	pon->omcc_encrypted = false;
	pon->onu_id = 0xffffU;
	pon->o6_popup_deadline = 0;

	bcm6856_pon_apply_carrier_locked(pon, false, 0);
	bcm6856_pon_sync_laser_gate_locked(pon);
	bcm6856_pon_set_state_locked(pon,
				     (pon->lof || pon->bob.los) ?
				     PON_STATE_O1 : PON_STATE_O2,
				     why);
}

static void ngpon_rx_ploam_gpon(struct bcm6856_pon_dev *pon,
				const u8 *msg, u32 len)
{
	u8 dst_onu, msg_id;
	bool is_bcast, is_mine;

	if (len < 12U)
		return;

	dst_onu = msg[0];
	msg_id = msg[1];
	is_bcast = (dst_onu == 0xffU);
	is_mine = (pon->onu_id <= 253U && dst_onu == (u8)pon->onu_id);

	if (!is_bcast && !is_mine)
		return;
	if (msg_id == GPON_PLOAMD_NO_MESSAGE)
		return;

	pon->rx_ploam++;

	switch (msg_id) {
	case GPON_PLOAMD_US_OVERHEAD: {
		u8 flags = msg[9];
		u16 pre_eqd = (flags & BIT(5)) ?
			      get_unaligned_be16(msg + 10) : 0U;
		u8 own_sn[8];

		/* P0-9: Latch Upstream_Overhead fields & program DELC/PRRB/PROD/PRODS */
		pon->mac.gpon_oh_guard_bits = msg[2];
		pon->mac.gpon_oh_t1_bits = msg[3];
		pon->mac.gpon_oh_t2_bits = msg[4];
		pon->mac.gpon_oh_t3_pat = msg[5];
		pon->mac.gpon_oh_delim[0] = msg[6];
		pon->mac.gpon_oh_delim[1] = msg[7];
		pon->mac.gpon_oh_delim[2] = msg[8];
		pon->mac.gpon_oh_valid = true;
		gpon_program_burst_overhead_locked(pon,
						   pon->state == PON_STATE_O5);

		pon->mac.pre_assigned_delay = (u32)pre_eqd << 8;

		if (pon->state == PON_STATE_O2 && !pon->o7_emergency_stop &&
		    !pon->bob.los && gpon_regs_safe(pon) &&
		    pon_own_sn_valid(pon, own_sn)) {
			u32 rnd = readl(pon->gpon_rx + GPON_RX_RANDOMSD);
			u32 rand_bits = (rnd % 59719U) & 0xff00U;

			/* P0-10: Program TDLY & RPLM with 12-bit 32B Random_Delay & G=1 */
			gpon_program_eqd(pon, pon->mac.pre_assigned_delay +
					      rand_bits);
			gpon_arm_rplm_sn_locked(pon, 0xffU, own_sn, rand_bits);
			writel(0x000000feU, pon->gpon_rx + GPON_RX_RANG_ALC_ID);
			writel(1U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
			gpon_set_tx_enable(pon, true, true);

			pon->tdma_ready = true;
			bcm6856_pon_sync_laser_gate_locked(pon);
			bcm6856_pon_set_state_locked(pon, PON_STATE_O3,
						     "gpon_us_overhead_arm_sn");
		}
		break;
	}

	case GPON_PLOAMD_ASSIGN_ONUID: {
		u8 own_sn[8];
		u8 assigned = msg[2];
		u8 idle_frame[13] = { 0 };

		if (!is_bcast || pon->o7_emergency_stop || assigned > 253U)
			break;
		if (!pon_own_sn_valid(pon, own_sn) ||
		    memcmp(own_sn, msg + 3, 8) != 0)
			break;

		pon->onu_id = assigned;
		pon->mac.omci_wan_flow = BCM6856_OMCI_DEFAULT_FLOW;
		pon->mac.omci_tcont_q = BCM6856_OMCI_GPON_TCONT;

		if (gpon_regs_safe(pon)) {
			writel(assigned, pon->gpon_rx + GPON_RX_PLOAM_ONUID(0));
			writel(assigned, pon->gpon_tx + GPON_TX_ONUID);

			/* Pre-populate Idle/No_Message buffer for O5 */
			idle_frame[0] = assigned;
			idle_frame[1] = GPON_PLOAMU_NO_MESSAGE;
			idle_frame[12] = gpon_ploam_crc8(idle_frame, 12);
			gpon_write_ploam_bytes(pon, GPON_TX_IPLM(0),
					       idle_frame);

			/*
			 * P0-11 (O3 -> O4):
			 *   1. Update RPLM with assigned_onu and rand_delay = 0 (G=1).
			 *   2. Reset TDLY to pre_assigned_delay (remove stale O3 rand_delay).
			 *   3. Program RANG_ALC_ID = assigned (enabled) and KEEP TEN.RNGEN = 1!
			 *   4. Do NOT arm ALC_ID_CFG[0] until O5 Ranging_Time!
			 */
			gpon_arm_rplm_sn_locked(pon, assigned, own_sn, 0U);
			gpon_program_eqd(pon, pon->mac.pre_assigned_delay);
			writel(readl(pon->gpon_rx + GPON_RX_ALC_ID_EN(0)) &
			       ~BIT(0),
			       pon->gpon_rx + GPON_RX_ALC_ID_EN(0));
			writel(assigned, pon->gpon_rx + GPON_RX_RANG_ALC_ID);
			writel(1U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
			gpon_set_tx_enable(pon, true, true);
		}

		bcm6856_pon_log_event(pon, "ploam", pon->state, PON_STATE_O4,
				      "gpon assign_onu_id=%u", assigned);
		bcm6856_pon_set_state_locked(pon, PON_STATE_O4,
					     "gpon_assign_onu_id");
		break;
	}

	case GPON_PLOAMD_RANGING_TIME: {
		u32 eqd;

		if (!is_mine)
			break;
		if (pon->state != PON_STATE_O4 && pon->state != PON_STATE_O5 &&
		    pon->state != PON_STATE_O6)
			break;

		eqd = get_unaligned_be32(msg + 3);
		gpon_program_eqd(pon, eqd);

		/*
		 * P0-11 (O4 -> O5): Exit ranging mode (TEN.RNGEN=0, disable
		 * RANG_ALC_ID, arm ALC_ID_CFG[0] = pon->onu_id) and switch to
		 * ranged Type-3 preamble length before queuing ACK(UPLM)!
		 */
		if (pon->state != PON_STATE_O5 && gpon_regs_safe(pon)) {
			u32 assoc;

			if (pon->mac.gpon_ext_burst_valid &&
			    pon->mac.gpon_oh_valid)
				gpon_program_burst_overhead_locked(pon, true);

			writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
			writel(pon->onu_id,
			       pon->gpon_rx + GPON_RX_ALC_ID_CFG(0));
			assoc = readl(pon->gpon_rx + GPON_RX_ALC_TCNT_ASSOC(0));
			assoc &= ~0x3fU;
			writel(assoc, pon->gpon_rx + GPON_RX_ALC_TCNT_ASSOC(0));
			writel(readl(pon->gpon_rx + GPON_RX_ALC_ID_EN(0)) |
			       BIT(0),
			       pon->gpon_rx + GPON_RX_ALC_ID_EN(0));
			gpon_set_tx_enable(pon, true, false);
		}

		/* R-MAC-06: 250..400 us settle + RDYIND sync + ACK BEFORE O5 */
		usleep_range(250, 400);
		gpon_wait_tx_sync_ready(pon);
		gpon_tx_ack(pon, msg, len);

		if (pon->state != PON_STATE_O5) {
			pon->link_up = true;
			pon->o6_popup_deadline = 0;
			bcm6856_pon_set_state_locked(pon, PON_STATE_O5,
						     "gpon_ranging_o5");
			bcm6856_pon_apply_carrier_locked(pon, true, 2500U);
		}
		break;
	}

	case GPON_PLOAMD_DEACTIVATE:
		bcm6856_pon_log_event(pon, "ploam", pon->state, PON_STATE_O2,
				      "gpon deactivate_onu_id");
		gpon_deactivate_locked(pon, "gpon_deactivate");
		break;

	case GPON_PLOAMD_DISABLE_SN:
		if (!is_bcast)
			break;
		bcm6856_pon_handle_disable_sn(pon, msg[2], msg + 3);
		if (pon->o7_emergency_stop) {
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_O7_STOP;
			bcm6856_pon_ngpon_enter_o7_locked(pon);
			bcm6856_pon_apply_carrier_locked(pon, false, 0);
		} else if (msg[2] == BCM6856_PLOAM_DIS_SN_QUIET_O23) {
			if (gpon_regs_safe(pon)) {
				u8 zero_plm[13] = { 0 };

				writel(0U, pon->gpon_rx + GPON_RX_RANG_ALC_EN);
				gpon_write_ploam_bytes(pon, GPON_TX_RPLM(0),
						       zero_plm);
				writel(1U, pon->gpon_tx + GPON_TX_TPCLR);
				writel(0U, pon->gpon_tx + GPON_TX_TPCLR);
				gpon_set_tx_enable(pon, false, false);
			}
			pon->tdma_ready = false;
		} else {
			pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_O7_STOP;
		}
		bcm6856_pon_sync_laser_gate_locked(pon);
		break;

	case GPON_PLOAMD_ENC_PORTID: {
		bool enc = !!(msg[2] & BIT(0));
		u16 port_id = (u16)((((u32)msg[3] << 4) |
				     ((u32)msg[4] >> 4)) & 0xfffU);
		u32 f;

		if (!is_mine || !gpon_regs_safe(pon))
			break;

		for (f = 0; f < BCM6856_MAX_GEMS; f++) {
			u32 reg = (f < 32U) ? GPON_RX_PORT_FULLCFG(f) :
					      GPON_RX_PORT_CFG(f);
			u32 cfg = readl(pon->gpon_rx + reg);

			if ((cfg & 0xfffU) == port_id) {
				if (enc)
					cfg |= GPON_RX_PORT_ENC;
				else
					cfg &= ~GPON_RX_PORT_ENC;
				writel(cfg, pon->gpon_rx + reg);
			}
		}
		gpon_tx_ack(pon, msg, len);
		break;
	}

	case GPON_PLOAMD_REQ_PASSWORD:
		if (is_mine) {
			u8 pwd_msg[12] = { 0 };

			pwd_msg[0] = (u8)pon->onu_id;
			pwd_msg[1] = GPON_PLOAMU_PASSWORD;
			memcpy(pwd_msg + 2, pon->ploam_password_raw, 10);
			gpon_tx_ploam_normal(pon, pwd_msg, 3);
		}
		break;

	case GPON_PLOAMD_ASSIGN_ALLOC: {
		u16 alloc_id = (u16)((((u32)msg[2] << 4) |
				      ((u32)msg[3] >> 4)) & 0xfffU);
		u8 alloc_type = msg[4];
		u32 i;
		int slot = -1;

		if (!is_mine)
			break;
		if (alloc_id == pon->onu_id) {
			bcm6856_pon_resolve_pending_gems_locked(pon, alloc_id);
			gpon_tx_ack(pon, msg, len);
			break;
		}

		/* P1-3: Only alloc_type == 0xFF is deallocate (NOT 0x00) */
		if (alloc_type == 0xffU) {
			/* Search slots 0..MAX-1 skipping OMCC */
			for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
				if (i == pon->mac.omci_tcont_q)
					continue;
				if (pon->tconts[i].active &&
				    pon->tconts[i].alloc_id == alloc_id) {
					bcm6856_pon_ngpon_set_tcont(pon, i, 0,
								    false);
					pon->tconts[i].active = false;
					pon->tconts[i].alloc_id = 0;
					break;
				}
			}
		} else {
			for (i = 0; i < BCM6856_MAX_TCONTS; i++) {
				if (i == pon->mac.omci_tcont_q)
					continue;
				if (pon->tconts[i].active &&
				    pon->tconts[i].alloc_id == alloc_id) {
					slot = (int)i;
					break;
				}
				if (!pon->tconts[i].active && slot < 0)
					slot = (int)i;
			}
			if (slot >= 0 &&
			    !bcm6856_pon_ngpon_set_tcont(pon, (u32)slot,
							 alloc_id, true)) {
				pon->tconts[slot].active = true;
				pon->tconts[slot].alloc_id = alloc_id;
				pon->tconts[slot].queue_id = (u8)slot;
				bcm6856_pon_resolve_pending_gems_locked(
					pon, alloc_id);
			}
		}
		gpon_tx_ack(pon, msg, len);
		break;
	}

	case GPON_PLOAMD_CFG_PORTID: {
		bool activate = !!(msg[2] & BIT(0));
		u16 port_id = (u16)((((u32)msg[3] << 4) |
				     ((u32)msg[4] >> 4)) & 0xfffU);

		if (!is_mine)
			break;

		bcm6856_pon_ngpon_set_gem(pon, BCM6856_OMCI_DEFAULT_FLOW,
					  port_id, BCM6856_OMCI_GPON_TCONT,
					  true, false, false, activate);
		gpon_tx_ack(pon, msg, len);
		break;
	}

	case GPON_PLOAMD_REQ_KEY:
		if (is_mine) {
			u8 kmsg[12];
			u8 idx = ++pon->mac.ploam_tx_seq;

			get_random_bytes(g_gpon_pending_key, 16);
			g_gpon_pending_key_valid = true;

			kmsg[0] = (u8)pon->onu_id;
			kmsg[1] = GPON_PLOAMU_ENC_KEY;
			kmsg[2] = idx;
			kmsg[3] = 0U;
			memcpy(kmsg + 4, g_gpon_pending_key, 8);
			gpon_tx_ploam_normal(pon, kmsg, 3);

			kmsg[3] = 1U;
			memcpy(kmsg + 4, g_gpon_pending_key + 8, 8);
			gpon_tx_ploam_normal(pon, kmsg, 3);
		}
		break;

	case GPON_PLOAMD_KEY_SWITCH_TIME:
		if (is_mine && g_gpon_pending_key_valid && gpon_regs_safe(pon)) {
			u32 sw_time = get_unaligned_be32(msg + 2) & 0x3fffffffU;
			u32 sf = readl(pon->gpon_rx + GPON_RX_ENC_SF_CNTR) &
				 0x3fffffffU;
			u32 delta = (sw_time - sf) & 0x3fffffffU;
			u32 w;

			if (delta >= 3U && delta <= 479999U) {
				for (w = 0; w < 4U; w++)
					writel(get_unaligned_be32(
						g_gpon_pending_key + w * 4U),
					       pon->gpon_rx +
					       GPON_RX_ENC_KEY(w));
				writel(GPON_RX_ENC_SWITCH_ARM | sw_time,
				       pon->gpon_rx + GPON_RX_ENC_SWITCH_TIME);
			}
			gpon_tx_ack(pon, msg, len);
		}
		break;

	case GPON_PLOAMD_POPUP:
		if (pon->state == PON_STATE_O6) {
			pon->o6_popup_deadline = 0;
			if (is_mine) {
				pon->link_up = true;
				bcm6856_pon_set_state_locked(pon, PON_STATE_O5,
							     "gpon_popup_o5");
				bcm6856_pon_apply_carrier_locked(pon, true,
								 2500U);
			} else {
				u8 own_sn[8];

				if (gpon_regs_safe(pon) && pon->onu_id <= 253U &&
				    pon_own_sn_valid(pon, own_sn)) {
					if (pon->mac.gpon_ext_burst_valid &&
					    pon->mac.gpon_oh_valid)
						gpon_program_burst_overhead_locked(pon, false);
					gpon_arm_rplm_sn_locked(pon,
								(u8)pon->onu_id,
								own_sn, 0U);
					writel(readl(pon->gpon_rx +
						     GPON_RX_ALC_ID_EN(0)) &
					       ~BIT(0),
					       pon->gpon_rx +
					       GPON_RX_ALC_ID_EN(0));
					writel(pon->onu_id,
					       pon->gpon_rx +
					       GPON_RX_RANG_ALC_ID);
					writel(1U,
					       pon->gpon_rx +
					       GPON_RX_RANG_ALC_EN);
					gpon_set_tx_enable(pon, true, true);
				}
				bcm6856_pon_set_state_locked(pon, PON_STATE_O4,
							     "gpon_popup_o4");
			}
		}
		break;

	case GPON_PLOAMD_EXT_BURST_LEN:
		/* P0-12: Latch Extended_Burst_Length (0x14) & apply if OH valid */
		pon->mac.gpon_ext_pre_unranged = msg[2];
		pon->mac.gpon_ext_pre_ranged = msg[3];
		pon->mac.gpon_ext_burst_valid = true;
		if (pon->mac.gpon_oh_valid)
			gpon_program_burst_overhead_locked(
				pon, pon->state == PON_STATE_O5);
		break;

	case GPON_PLOAMD_PON_ID:
		if (memchr_inv(msg + 3, 0, 7)) {
			memcpy(pon->pon_tag, msg + 3, 7);
			pon->pon_tag[7] = 0;
		}
		break;

	default:
		break;
	}
}

void bcm6856_pon_ngpon_rx_ploam(struct bcm6856_pon_dev *pon,
				const u8 *data, u32 len)
{
	if (!pon || !data || !len)
		return;

	if (pon_mode_is_ngpon(pon->mac.hw_mode))
		ngpon_rx_ploam_xgpon(pon, data, len);
	else if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON)
		ngpon_rx_ploam_gpon(pon, data, len);
}

/* =========================================================================
 * 10. Hardware Counters, Periodic Sync Poll & Loopback
 * ========================================================================= */

void bcm6856_pon_ngpon_read_counters(struct bcm6856_pon_dev *pon)
{
	u32 i;

	if (!pon)
		return;

	if (ngpon_regs_safe(pon)) {
		u32 genstat = readl(pon->ngpon + NGPON_RX_PROP_DBG_GENSTAT);

		pon->mac.ds_fec_active = ((genstat & 0x3U) != 3U);
		pon->mac.bip_errors +=
			readl(pon->ngpon + NGPON_RX_PROP_PM_BIP_ERR);
		pon->mac.fec_corr_bytes +=
			readl(pon->ngpon + NGPON_RX_PM_FEC_SYM_ERR);
		pon->mac.fec_corr_cw +=
			readl(pon->ngpon + NGPON_RX_PM_FEC_CW_ERR);
		pon->mac.fec_uncorr_cw +=
			readl(pon->ngpon + NGPON_RX_PM_FEC_UC_CW);
		pon->mac.hec_errors +=
			(readl(pon->ngpon + NGPON_RX_PM_BWMAP_HEC_ERR) & 0xffffU) +
			(readl(pon->ngpon + NGPON_RX_PM_HLEND_HEC_ERR) & 0xffffU) +
			(readl(pon->ngpon + NGPON_RX_PM_PONID_HEC_ERR) & 0xffffU);
		pon->mac.xgem_rx_frames +=
			readl(pon->ngpon + NGPON_RX_PM_DEL_PASS_PKT);
		for (i = 0; i < 8U; i++)
			pon->mac.xgem_rx_bytes +=
				readl(pon->ngpon +
				      NGPON_RX_PM_XHP_BYTES_FLOW(i));
		for (i = 0; i < 4U; i++)
			pon->mac.xgem_tx_frames +=
				readl(pon->ngpon_tx + NGPON_TX_PM_XGEM_FRM(i));
		pon->mac.superframe_cnt =
			readl(pon->ngpon + NGPON_RX_SFC_LS);
	} else if (gpon_regs_safe(pon)) {
		u32 rsts = readl(pon->gpon_rx + GPON_RX_RCVR_STATUS);

		pon->mac.ds_fec_active = !!(rsts & GPON_RX_STS_FEC);
		pon->mac.bip_errors +=
			readl(pon->gpon_rx + GPON_RX_PM_BIP);
		pon->mac.fec_corr_bytes +=
			readl(pon->gpon_rx + GPON_RX_PM_SYMERROR);
		pon->mac.fec_corr_cw +=
			readl(pon->gpon_rx + GPON_RX_PM_FECCCW);
		pon->mac.fec_uncorr_cw +=
			readl(pon->gpon_rx + GPON_RX_PM_FECUCCW) & 0xffffU;
		pon->mac.hec_errors +=
			readl(pon->gpon_rx + GPON_RX_PM_BWMAPERR) +
			readl(pon->gpon_rx + GPON_RX_PM_PLENDERR);
		pon->mac.xgem_rx_frames +=
			readl(pon->gpon_rx + GPON_RX_PM_GEMFRAG);
		pon->mac.xgem_rx_bytes +=
			readl(pon->gpon_rx + GPON_RX_PM_ETHBYTECNT);
		for (i = 0; i < 4U; i++)
			pon->mac.xgem_tx_frames +=
				readl(pon->gpon_tx + GPON_TX_PM_TGC(i));
		pon->mac.superframe_cnt =
			readl(pon->gpon_rx + GPON_RX_ENC_SF_CNTR) & 0x3fffffffU;
	}

	bcm6856_xrdp_pon_get_stats(&pon->mac.bbh_rx_in, &pon->mac.bbh_rx_err,
				   &pon->mac.bbh_tx_pkt, &pon->mac.bbh_tx_drop);
}

static void ngpon_refresh_sync_locked(struct bcm6856_pon_dev *pon)
{
	bool synced = false;
	bool lcdg = false;

	if (ngpon_regs_safe(pon)) {
		u32 st = readl(pon->ngpon + NGPON_RX_RCVRSTAT);

		synced = !!(st & NGPON_RX_RCVRSTAT_FRAME_SYNC);
		lcdg = synced && !(st & NGPON_RX_RCVRSTAT_XGEM_SYNC);
	} else if (gpon_regs_safe(pon)) {
		u32 st = readl(pon->gpon_rx + GPON_RX_RCVR_STATUS);

		synced = !(st & GPON_RX_STS_LOF);
		lcdg = !!(st & GPON_RX_STS_LCDG);
	} else {
		return;
	}

	if (pon->bob.los)
		synced = false;

	pon->mac.rx_frame_sync = synced;
	pon->lof = !synced;
	pon->lcdg = lcdg;

	/* Reset sync_retries continuously while LOS or synced (zero stale reset) */
	if (pon->bob.los || synced)
		pon->mac.sync_retries = 0;
	else
		pon->mac.sync_retries++;

	if (pon->o7_emergency_stop)
		return;

	if (synced && pon->state == PON_STATE_O1) {
		bcm6856_pon_set_state_locked(pon, PON_STATE_O2, "rx_frame_sync");
	} else if (pon->state == PON_STATE_O6 &&
		   pon->o6_popup_deadline &&
		   time_after_eq(jiffies, pon->o6_popup_deadline)) {
		if (pon_mode_is_ngpon(pon->mac.hw_mode))
			ngpon_deactivate_locked(pon, 0x0006U, "o6_to2_expired");
		else
			gpon_deactivate_locked(pon, "o6_to2_expired");
	} else if (synced && pon->state == PON_STATE_O6 &&
		   pon_mode_is_ngpon(pon->mac.hw_mode)) {
		/* P1-2: XG-PON1/XGS-PON O6 -> O5 immediate LODS recovery before TO2 */
		pon->o6_popup_deadline = 0;
		pon->link_up = true;
		bcm6856_pon_log_event(pon, "ploam", PON_STATE_O6, PON_STATE_O5,
				      "LODS_RECOVER");
		bcm6856_pon_set_state_locked(pon, PON_STATE_O5, "lods_recover");
		bcm6856_pon_apply_carrier_locked(pon, true, 10000U);
	} else if (!synced && pon->state == PON_STATE_O5) {
		/*
		 * R-MAC-04: Enter O6 POPUP on LOS/LOF without deleting business
		 * mappings or silently resetting MAC in O5!
		 */
		pon->o6_popup_deadline =
			jiffies + msecs_to_jiffies(BCM6856_O6_POPUP_TO2_MS);
		pon->link_up = false;
		bcm6856_pon_apply_carrier_locked(pon, false, 0);
		bcm6856_pon_set_state_locked(pon, PON_STATE_O6,
					     "o5_lof_enter_o6");
	} else if (!synced &&
		   (pon->state == PON_STATE_O2 || pon->state == PON_STATE_O3 ||
		    pon->state == PON_STATE_O4)) {
		if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON) {
			pon->mac.gpon_oh_valid = false;
			pon->mac.gpon_ext_burst_valid = false;
		}
		bcm6856_pon_set_state_locked(pon, PON_STATE_O1, "rx_lof");
	}
}

void bcm6856_pon_ngpon_poll(struct bcm6856_pon_dev *pon)
{
	if (!pon)
		return;

	if (!ngpon_regs_safe(pon) && !gpon_regs_safe(pon))
		return;

	ngpon_refresh_sync_locked(pon);
	bcm6856_pon_ngpon_read_counters(pon);
}

int bcm6856_pon_ngpon_set_loopback(struct bcm6856_pon_dev *pon,
				   bool enable, u8 tcont_q)
{
	if (!pon || tcont_q >= BCM6856_MAX_TCONTS)
		return -EINVAL;

	/* Strict eye safety: force optical laser OFF whenever loopback enabled */
	if (enable) {
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_LOOPBACK;
		bcm6856_pon_bob_force_laser_off(pon);
		bcm6856_pon_sync_laser_gate_locked(pon);
	}

	if (pon->mac.hw_mode == BCM6856_PON_MODE_GPON) {
		u32 ten, rcfg;

		if (!gpon_regs_safe(pon))
			return -ENODEV;

		writel((u32)tcont_q & 0x3fU, pon->gpon_tx + GPON_TX_LBP);

		ten = readl(pon->gpon_tx + GPON_TX_TEN);
		if (enable)
			ten |= GPON_TX_TEN_LOOPBEN | GPON_TX_TEN_TXEN |
			       GPON_TX_TEN_SCREN;
		else
			ten &= ~(GPON_TX_TEN_LOOPBEN | GPON_TX_TEN_TXEN);
		gpon_write_ten_handshake(pon, ten);

		rcfg = readl(pon->gpon_rx + GPON_RX_RCVR_CONFIG);
		if (enable)
			rcfg |= GPON_RX_CFG_RX_DISABLE | GPON_RX_CFG_LPBK_EN;
		else
			rcfg &= ~(GPON_RX_CFG_RX_DISABLE | GPON_RX_CFG_LPBK_EN);
		writel(rcfg, pon->gpon_rx + GPON_RX_RCVR_CONFIG);

		pon->mac.loopback_active = enable;
		pon->mac.last_hw_lpbk_pass = enable;
		snprintf(pon->mac.last_hw_lpbk_detail,
			 sizeof(pon->mac.last_hw_lpbk_detail),
			 "gpon_hw_lpbk=%d tcont=%u laser_inhibited=1",
			 enable ? 1 : 0, tcont_q);
	} else if (pon_mode_is_ngpon(pon->mac.hw_mode)) {
		u32 rcfg;

		if (!ngpon_regs_safe(pon))
			return -ENODEV;

		writel((u32)tcont_q & 0x3fU, pon->ngpon_tx + NGPON_TX_LPB_Q_NUM);
		rcfg = readl(pon->ngpon + NGPON_RX_RCVRCFG);
		if (enable)
			rcfg |= NGPON_RX_RCVRCFG_LPBK_EN |
				NGPON_RX_RCVRCFG_RX_EN;
		else
			rcfg &= ~NGPON_RX_RCVRCFG_LPBK_EN;
		writel(rcfg, pon->ngpon + NGPON_RX_RCVRCFG);
		ngpon_set_tx_enable(pon, enable);
		bcm6856_pon_serdes_set_dig_lpbk(pon, enable);

		pon->mac.loopback_active = enable;
		pon->mac.last_hw_lpbk_pass = enable;
		snprintf(pon->mac.last_hw_lpbk_detail,
			 sizeof(pon->mac.last_hw_lpbk_detail),
			 "ngpon_hw_lpbk=%d tcont=%u laser_inhibited=1",
			 enable ? 1 : 0, tcont_q);
	} else {
		return -ENODEV;
	}

	if (!enable) {
		pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_LOOPBACK;
		bcm6856_pon_sync_laser_gate_locked(pon);
	}

	return 0;
}

/* =========================================================================
 * 11. Hard-IRQ Handler & Deferred Workqueue (R-MAC-02: Zero AB-BA Deadlock)
 * ========================================================================= */

irqreturn_t bcm6856_pon_ngpon_irq_handler(int irq, void *dev_id)
{
	struct bcm6856_pon_dev *pon = dev_id;
	u32 pending = 0;

	/* Hard-IRQ safe: NEVER acquire pon->lock or pon->serdes_lock! */
	if (!pon || READ_ONCE(pon->stopping))
		return IRQ_NONE;

	if (irq == pon->irq_ngpon_rx) {
		u32 ism;

		if (!ngpon_regs_safe(pon))
			return IRQ_NONE;

		ism = readl(pon->ngpon + NGPON_RX_INT_ISM);
		if (!ism)
			return IRQ_NONE;

		writel(ism, pon->ngpon + NGPON_RX_INT_ISR);
		pon->mac.irq_ngpon_rx_cnt++;

		/* Mask overrun bits immediately if any overrun ever fires */
		if (ism & NGPON_RX_IRQ_OVF_MASK) {
			u32 ier = readl(pon->ngpon + NGPON_RX_INT_IER);

			writel(ier & ~NGPON_RX_IRQ_OVF_MASK,
			       pon->ngpon + NGPON_RX_INT_IER);
		}
		if (ism & NGPON_RX_IRQ_SAFE_MASK)
			pending |= MAC_IRQ_NGPON_RX_SYNC;
		if (ism & (NGPON_RX_IRQ_AES_FAIL | NGPON_RX_IRQ_FEC_FATAL))
			pending |= MAC_IRQ_NGPON_RX_ERR;
	} else if (irq == pon->irq_ngpon_tx0) {
		u32 ism;

		if (!ngpon_regs_safe(pon))
			return IRQ_NONE;

		ism = readl(pon->ngpon_tx + NGPON_TX_INT_ISM0);
		if (!ism)
			return IRQ_NONE;

		writel(ism, pon->ngpon_tx + NGPON_TX_INT_ISR0);
		writel(0U, pon->ngpon_tx + NGPON_TX_INT_IER0);
		pon->mac.irq_ngpon_tx_cnt++;
	} else if (irq == pon->irq_ngpon_tx1) {
		u32 ism;

		if (!ngpon_regs_safe(pon))
			return IRQ_NONE;

		ism = readl(pon->ngpon_tx + NGPON_TX_INT_ISM1);
		if (!ism)
			return IRQ_NONE;

		writel(ism, pon->ngpon_tx + NGPON_TX_INT_ISR1);
		pon->mac.irq_ngpon_tx_cnt++;

		if (ism & (NGPON_TX_IRQ1_ROG_DIF | NGPON_TX_IRQ1_ROG_LEN)) {
			/* Immediate hardware LBE + TX mute & rogue IRQ mask in hard-IRQ */
			u32 txen = readl(pon->ngpon_tx + NGPON_TX_ONU_TX_EN);
			u32 ier1 = readl(pon->ngpon_tx + NGPON_TX_INT_IER1);

			if (pon->wan_top)
				writel(pon->lbe_active_low ?
				       (WAN_FORCE_LBE_EN | WAN_FORCE_LBE_VAL) :
				       WAN_FORCE_LBE_EN,
				       pon->wan_top + WAN_TOP_FORCE_LBE_CTRL);
			writel(txen & ~NGPON_TX_ONU_TX_EN_EN,
			       pon->ngpon_tx + NGPON_TX_ONU_TX_EN);
			writel(ier1 & ~(NGPON_TX_IRQ1_ROG_DIF |
					NGPON_TX_IRQ1_ROG_LEN),
			       pon->ngpon_tx + NGPON_TX_INT_IER1);
			pending |= MAC_IRQ_NGPON_ROGUE;
		}
		if (ism & (NGPON_TX_IRQ1_PLM0 | NGPON_TX_IRQ1_PLM1 |
			   NGPON_TX_IRQ1_PLM2))
			pending |= MAC_IRQ_NGPON_TX_PLM;
		if (ism & NGPON_TX_IRQ1_ERR_MASK) {
			u32 ier1 = readl(pon->ngpon_tx + NGPON_TX_INT_IER1);

			writel(ier1 & ~NGPON_TX_IRQ1_ERR_MASK,
			       pon->ngpon_tx + NGPON_TX_INT_IER1);
		}
	} else if (irq == pon->irq_gpon_rx) {
		u32 isr;

		if (!gpon_regs_safe(pon))
			return IRQ_NONE;

		isr = readl(pon->gpon_rx + GPON_RX_GRXISR) &
		      readl(pon->gpon_rx + GPON_RX_GRXIER);
		if (!isr)
			return IRQ_NONE;

		writel(isr, pon->gpon_rx + GPON_RX_GRXISR);
		pon->mac.irq_gpon_rx_cnt++;
		pending |= MAC_IRQ_GPON_RX_SYNC;
	} else if (irq == pon->irq_gpon_tx) {
		u32 isr0, isr1, isr2;

		if (!gpon_regs_safe(pon))
			return IRQ_NONE;

		isr0 = readl(pon->gpon_tx + GPON_TX_ISR0) &
		       readl(pon->gpon_tx + GPON_TX_IER0);
		isr1 = readl(pon->gpon_tx + GPON_TX_ISR1) &
		       readl(pon->gpon_tx + GPON_TX_IER1);
		isr2 = readl(pon->gpon_tx + GPON_TX_ISR2) &
		       readl(pon->gpon_tx + GPON_TX_IER2);
		if (!isr0 && !isr1 && !isr2)
			return IRQ_NONE;

		if (isr0)
			writel(isr0, pon->gpon_tx + GPON_TX_ISR0);
		if (isr1)
			writel(isr1, pon->gpon_tx + GPON_TX_ISR1);
		if (isr2)
			writel(isr2, pon->gpon_tx + GPON_TX_ISR2);
		pon->mac.irq_gpon_tx_cnt++;

		if (isr2 & (GPON_TX_IRQ2_ROG_LVL | GPON_TX_IRQ2_ROG_DIF)) {
			u32 ier2 = readl(pon->gpon_tx + GPON_TX_IER2);

			if (pon->wan_top)
				writel(pon->lbe_active_low ?
				       (WAN_FORCE_LBE_EN | WAN_FORCE_LBE_VAL) :
				       WAN_FORCE_LBE_EN,
				       pon->wan_top + WAN_TOP_FORCE_LBE_CTRL);
			writel(ier2 & ~(GPON_TX_IRQ2_ROG_LVL |
					GPON_TX_IRQ2_ROG_DIF),
			       pon->gpon_tx + GPON_TX_IER2);
			pending |= MAC_IRQ_GPON_ROGUE;
		}
		if (isr0 & GPON_TX_IRQ0_SAFE_MASK)
			pending |= MAC_IRQ_GPON_TX_PLM;
	} else {
		return IRQ_NONE;
	}

	if (pending) {
		atomic_or((int)pending, &pon->mac_irq_pending);
		schedule_work(&pon->mac_irq_work);
	}

	return IRQ_HANDLED;
}

/* Called under pon->lock from pon->mac_irq_work */
void bcm6856_pon_ngpon_irq_work(struct bcm6856_pon_dev *pon)
{
	u32 pending;
	int budget = 16;

	if (!pon || pon->stopping)
		return;

	pending = (u32)atomic_xchg(&pon->mac_irq_pending, 0);

	/* 1. Highest priority: Hardware Rogue-ONU emergency laser shutdown */
	if (pending & (MAC_IRQ_NGPON_ROGUE | MAC_IRQ_GPON_ROGUE)) {
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_FAULT_ROGUE;
		pon->bob.rogue_onu = true;
		pon->bob.rogue_latched = true;
		pon->safety_trips++;
		strscpy(pon->laser_interlock_reason, "hw_rogue_onu_irq",
			sizeof(pon->laser_interlock_reason));

		bcm6856_pon_bob_force_laser_off(pon);
		bcm6856_pon_sync_laser_gate_locked(pon);
		if (ngpon_regs_safe(pon))
			ngpon_set_tx_enable(pon, false);
		else if (gpon_regs_safe(pon))
			gpon_set_tx_enable(pon, false, false);

		bcm6856_pon_apply_carrier_locked(pon, false, 0);
		bcm6856_pon_log_event(pon, "safety", pon->state, pon->state,
				      "ROG_DIF/ROG_LEN HW trip — laser forced OFF");
	}

	/* 2. Drain asynchronous PLOAM RX FIFO fed by XRDP NAPI softirq */
	while (budget-- > 0) {
		u8 msg[48];
		u16 mlen = 0;
		unsigned long flags;
		bool got = false;

		spin_lock_irqsave(&pon->ploam_rx_lock, flags);
		if (pon->ploam_rx_count > 0) {
			u8 tail = pon->ploam_rx_tail;

			mlen = min_t(u16, pon->ploam_rx_lens[tail],
				     (u16)sizeof(msg));
			memcpy(msg, pon->ploam_rx_fifo[tail], mlen);
			pon->ploam_rx_tail = (u8)((tail + 1U) & 0x0fU);
			pon->ploam_rx_count--;
			got = true;
		}
		spin_unlock_irqrestore(&pon->ploam_rx_lock, flags);

		if (!got)
			break;

		bcm6856_pon_ngpon_rx_ploam(pon, msg, mlen);
	}

	/* 3. Refresh RX frame sync / LOF / LCDG status if signaled */
	if (pending & (MAC_IRQ_NGPON_RX_SYNC | MAC_IRQ_GPON_RX_SYNC))
		ngpon_refresh_sync_locked(pon);

	if (pending & MAC_IRQ_NGPON_RX_ERR)
		bcm6856_pon_log_event(pon, "mac", pon->state, pon->state,
				      "ngpon rx aes_fail/fec_fatal irq");
}
