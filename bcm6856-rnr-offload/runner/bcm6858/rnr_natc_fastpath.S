// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Clean-room BCM68580 B0 (Sony NSD-G3000T / 4-Quad 16-Core) Runner Core 0 Phase D Dual-Stack NATC
 * Fastpath, Zero-Copy 802.1Q VLAN / PPPoE Encap-Decap & mihomo Fake-IP
 * Proxy-Aware Microprogram.
 *
 * 100% pure source using exclusively silicon-proven GEN4 (v41) ISA opcodes:
 *   - 8B-aligned PSRAM Sync DMA Read/Write (0xd2 / 0xd6, sop=0, 112B block0)
 *   - Zero-copy BBH_TX SOP shifting for 802.1Q VLAN (+4/-4B) & PPPoE (+8/-8B)
 *   - Hardware NATC Table 0 (16B IPv4) & Table 1 (32B IPv6) Lookup (0x48)
 *   - Wire-speed Fake-IP (198.18.0.0/15) & DNS (:53) proxy fast-escalation
 *   - Optional wire-speed Fake-IP QUIC (UDP/443) hardware dropper
 *   - 64-slot FPM DDR Host TX Ring (Thr 1) + UBUS_SLV GIC_SPI 128 RX IRQ
 * ZERO proprietary binary blobs, ZERO placeholder NOPs.
 *
 * Core 0 Data SRAM Map (offsets relative to RNR_MEM 0x82200000):
 *   0x0050..0x005f : Host TX BBH PD (legacy fallback)
 *   0x0060..0x007f : Global regs r1..r7 init area ([0x0064] = 1)
 *   0x0080..0x00bf : ENCAP_TBL (16 slots x 4 B BE: (vlan_id<<16)|pppoe_sid)
 *   0x00dc..0x00df : Host TX egress dest word (legacy fallback)
 *   0x0100..0x0103 : RX_IRQ_ITR_VAL (BE32 = 1)
 *   0x0108..0x010b : RX_IRQ_ENABLE  (BE32: 1 = assert GIC_SPI 128 on host RX)
 *   0x010c..0x010f : TX_RING_MODE   (BE32: 1 = 64-slot Host TX ring @ 0x0c00)
 *   0x0110..0x0113 : TX_RING_CONS   (BE32: Thr 1 consumer offset telemetry)
 *   0x0114..0x0117 : FP_POLICY_FLAGS (BE32: bit0=fakeip_bypass, bit1=drop_quic, bit2=ipv6_fp)
 *   0x0118..0x011b : FP_STAT_V6_HITS (BE32: IPv6 NATC tbl1 HW-forwarded pkts)
 *   0x011c..0x011f : FP_STAT_V6_MISS (BE32: IPv6 NATC tbl1 misses)
 *   0x0120..0x0123 : FP_STAT_FAKEIP  (BE32: Fake-IP/DNS proxy bypasses)
 *   0x0124..0x0127 : FP_STAT_QUIC_DROP (BE32: Fake-IP UDP/443 QUIC HW drops)
 *   0x0128..0x012b : FP_STAT_VLAN    (BE32: 802.1Q VLAN HW-forwarded pkts)
 *   0x012c..0x012f : FP_STAT_PPPOE   (BE32: PPPoE HW-forwarded pkts)
 *   0x0130..0x013f : Fastpath per-packet L2 scratch (L3PTR, INEXT, INFLG, INTCI)
 *   0x0140..0x014f : Thread 0 DSPTCHR Ingress PD (r16[15:0])
 *   0x0180..0x0187 : Reserved (unused on BCM68580; LAN TX_SEQ at 0x1b00)
 *   0x0188..0x018f : Linux Host TX byte counters [port 0..6]
 *   0x0190..0x0197 : Runner Fastpath TX byte counters [port 0..6]
 *   0x0198..0x019b : FP_INIT_DONE
 *   0x019c..0x019f : FP_ENABLE
 *   0x01a0..0x01a3 : FP_STAT_HITS   (BE32: IPv4 packets HW-forwarded by Runner)
 *   0x01a4..0x01a7 : FP_STAT_MISS   (BE32: IPv4 TCP/UDP NATC misses)
 *   0x01a8..0x01ab : FP_STAT_NONIP  (BE32: non-IP/frag/TCP-ctrl/runt slowpath)
 *   0x01ac..0x01af : FP_STAT_TXFULL (BE32: BBH_TX backpressure HW tail-drop)
 *   0x01b0..0x01b7 : FP_FREE_HEAD[0..6]
 *   0x01b8..0x01bf : FP_FREE_TAIL[0..6] + FP_DRAIN_RR (@ 0x01bf)
 *   0x01c0..0x023f : Trap save/restore frame (128 B)
 *   0x0240..0x027f : PORT_SMAC_TBL (8 slots x 8 B BE MACs, slot 6 = pon0)
 *   0x0280..0x028f : FP_SMAC_TMP   (8 B SMAC staging scratch during L2 shift)
 *   0x02c8..0x02ef : FP_NATC_IN    (40 B: 4 B hdr + 16/32 B BE key, 8B-aligned)
 *   0x02f0..0x030f : FP_NATC_OUT   (32 B: 4 B ctrl + 24 B res[8..31], 8B-aligned)
 *   0x0310..0x0313 : FP_STAT_FREED (BE32: SBPM chains freed after BBH_TX done)
 *   0x0320..0x03ff : FP_FREE_RING  (7 ports x 8 slots x 4 B: (tcont<<24)|(done_seq<<16)|bn0)
 *   0x0400..0x07ff : RX_FLOW_TABLE (512 x 2 B: 0..255 WAN, 256..261 LAN)
 *   0x0800..0x0bff : Host RX Ring  (64 x 16 B BE, r17)
 *   0x0c00..0x0fff : Host TX Ring  (64 x 16 B BE, Thr 1 r18)
 *   0x1000..0x106f : FP_BLK0_BUF   (112 B, 8B-aligned SBPM block 0 bytes 0..111;
 *                                   ingress Eth starts at FP_ETH_IN = 0x1012)
 *   0x1a00..0x1a2f : WAN_TX_SEQ_CTR (40B+8B pad: BBH_TX_WAN HW seq [0..39])
 *   0x1a30..0x1a3f : WAN_WKUP_SCRATCH (0x1a30) + WAN_ABS_SCRATCH (0x1a38)
 *   0x1a40..0x1a4f : PON_TX_CFG (16B PON TX config block)
 *   0x1a50..0x1a6f : PON_ENCAP_MAP (16 x 2B {tcont_q, wan_flow})
 *   0x1a80..0x1adf : WAN_HOST_TX_CNT (0x1a80) + WAN_FP_TX_CNT (0x1ab0)
 *   0x1b00..0x1b3f : LAN_TX_SEQ_CTR (8 ports x 8B qword-aligned BBH_TX[bbh] seq)
 *   0x1b40..0x1b4f : LAN_WKUP/ABS_SCRATCH (BBH_TX RNRCFG_1 0x0368/0x0369)
 *
 * Entry Points (100% identical RNR_CNTXT[0]/[1] compatibility):
 *   0x000 (byte 0x0000): vec_boot      -> boot_init
 *   0x003 (byte 0x000c): vec_trap      -> trap_handler
 *   0x055 (byte 0x0154): rx_entry      -> Thread 0 RX fastpath + slowpath
 *   0x0c2 (byte 0x0308): tx_entry      -> Thread 1 Host TX -> BBH_TX
 */

/* Core 0 Data SRAM map */
.equ SBPM_NULL,             0x3fff
.equ GLOBALS_BASE,          0x0060
.equ ENCAP_TBL_OFF,         0x0080
.equ RX_IRQ_ITR_VAL_OFF,    0x0100
.equ FP_DISPATCH_MASK_OFF,  0x0104	/* bit1=C1, bit3=C3 rx0, bit4..6=C4..6, bit7=C7 rx1, bit10=C10 fp10g, bit11=C11 rx2, bit15=C15 rx3 */
.equ RX_IRQ_ENABLE_OFF,     0x0108
.equ TX_RING_MODE_OFF,      0x010c
.equ TX_RING_CONS_OFF,      0x0110
.equ FP_POLICY_FLAGS_OFF,   0x0114
.equ FP_STAT_V6_HITS_OFF,   0x0118
.equ FP_STAT_V6_MISS_OFF,   0x011c
.equ FP_STAT_FAKEIP_OFF,    0x0120
.equ FP_STAT_QUIC_DROP_OFF, 0x0124
.equ FP_STAT_VLAN_OFF,      0x0128
.equ FP_STAT_PPPOE_OFF,     0x012c
.equ FP_SCRATCH_L3PTR,      0x0130
.equ FP_SCRATCH_INEXT,      0x0134
.equ FP_SCRATCH_INFLG,      0x0138
.equ FP_SCRATCH_INTCI,      0x013c
.equ TX_SEQ_CTR_OFF,        0x1b00	/* 8B-strided BBH_TX[bbh] HW seq: +port*8 */
.equ HOST_TX_CNT_OFF,       0x0188
.equ FP_TX_CNT_OFF,         0x0190
.equ FP_INIT_DONE_OFF,      0x0198
.equ FP_ENABLE_OFF,         0x019c
.equ FP_STAT_HITS_OFF,      0x01a0
.equ FP_STAT_MISS_OFF,      0x01a4
.equ FP_STAT_NONIP_OFF,     0x01a8
.equ FP_STAT_TXFULL_OFF,    0x01ac
.equ FP_FREE_HEAD_OFF,      0x01b0
.equ FP_FREE_TAIL_OFF,      0x01b8
.equ FP_DRAIN_RR_OFF,       0x01bf
.equ TRAP_SAVE_OFF,         0x01c0
.equ PORT_SMAC_TBL,         0x0240
.equ FP_SMAC_TMP,           0x0280
.equ FP_NATC_IN,            0x02c0
.equ FP_NATC_OUT,           0x02f0
.equ FP_STAT_FREED_OFF,     0x0310
.equ FP_FREE_RING_OFF,      0x0320
.equ RX_RING_BYTES,         0x0400
.equ RX_RING_ENTRY_SIZE,    0x0010
.equ HOST_TX_RING_BASE,     0x0c00
.equ HOST_TX_RING_MASK,     0x03f0
.equ FP_BLK0_BUF,           0x1000
.equ FP_ETH_IN,             0x1012	/* FP_BLK0_BUF + 18 (ingress sop=18) */
.equ TAP_WAKE_ZERO,         0x1080	/* BE32 = 0 for peer CFG_CPU_WAKEUP */
.equ TAP_C3_TAIL,           0x1084	/* Core 3 RX DMA ingress ring producer (0..63) */
.equ TAP_C4_TAIL,           0x1088	/* Core 4 HASH L2 FDB ring producer (0..63) */
.equ TAP_C5_TAIL,           0x108c	/* Core 5 DoS Shield ring producer (0..31) */
.equ TAP_C6_TAIL,           0x1090	/* Core 6 M2U/Tunnel ring producer (0..31) */
.equ TAP_INNER_ET,          0x1094	/* BE32 inner EtherType for Core 5/6 tap */
.equ TAP_C3_RD_BUF,         0x1098	/* 8B-aligned 4B sync readback of Core 3 slot+4 */
.equ TAP_DESC_BUF,          0x10a0	/* 64B 8B-aligned inter-core DMA staging buf */
.equ FP_TXQ_HEAD_OFF,       0x1110	/* 6B per-port Core 1 mirrored consumer idx (0..255) */
.equ FP_TXQ_TAIL_OFF,       0x1118	/* 6B per-port Core 0 producer idx (0..255) */
.equ FP_TXQ_DESC_BUF,       0x1120	/* 16B 8B-aligned dedicated async PD buffer -> Core 1 */
.equ FP_C3_DESC_BUF,        0x1130	/* 16B 8B-aligned dedicated async PD buffer -> Core 3 */
.equ TAP_C7_TAIL,           0x1140	/* Core 7 RX RSS Q1 ingress ring producer (0..127) */
.equ RX_IRQ1_ITR_VAL_OFF,   0x1148	/* 8B-aligned BE32 = 2 -> UBUS_SLV_ITR BIT(1) */
.equ FP_C7_DESC_BUF,        0x1150	/* 16B 8B-aligned dedicated async PD buffer -> Core 7 */
.equ FP_TCAM_KEY,           0x1180	/* 32B 64B-aligned 256-bit HW TCAM search key */
.equ FP_TCAM_RES,           0x11c0	/* 32B 64B-aligned HW TCAM result (16B ctx + 4B hit/idx) */
.equ FP_TCAM_VERDICT_W2,    0x11e0	/* BE32: per-pkt RX W2 TCAM QoS/slot metadata */
.equ FP_TCAM_DIRECT_FLAG,   0x11e4	/* BE32: 1=TCAM DIRECT_FASTPATH bypasses proxy guard */
.equ FP_STAT_TCAM_HITS,     0x11e8	/* BE32: Core 0 hardware TCAM hits */
.equ FP_STAT_TCAM_DROP,     0x11ec	/* BE32: Core 0 TCAM wire-speed HW drops */
.equ FP_STAT_TCAM_BYPASS,   0x11f0	/* BE32: Core 0 TCAM proxy/host escalations */
.equ FP_STAT_TCAM_DIRECT,   0x11f4	/* BE32: Core 0 TCAM forced direct fastpath */
.equ FP_STAT_TCAM_QOS,      0x11f8	/* BE32: Core 0 TCAM QoS classifications */
.equ FP_TCAM_DSCP_DIRTY,    0x11fc	/* BE32: 1=IPv4 DSCP remarked in FP_BLK0_BUF */
.equ FP_TCAM_RULE_HITS,     0x1200	/* 512 x BE32 per-slot hardware hit counters (0x1200..0x19ff) */
.equ WAN_TX_SEQ_CTR_OFF,    0x1a00	/* 40B (+8B pad): BBH_TX_WAN HW completion seq [0..39] */
.equ WAN_WKUP_SCRATCH_OFF,  0x1a30	/* 8B: BBH_TX_WAN RNRCFG_1 tcontaddr (0x0346) */
.equ WAN_ABS_SCRATCH_OFF,   0x1a38	/* 8B: BBH_TX_WAN RNRCFG_1 skbaddr (0x0347) */
.equ PON_TX_CFG_OFF,        0x1a40	/* 16B: [0]=flow,[1]=tcont,[2]=omci,[3]=mode,[4]=oam_q,[5]=omci_q,[7]=flags */
.equ PON_ENCAP_MAP_OFF,     0x1a50	/* 16 x 2B: {tcont_q(u8), wan_flow(u8)} indexed by encap_idx */
.equ WAN_HOST_TX_CNT_OFF,   0x1a80	/* 40B (+8B pad): per-T-CONT host TX seq */
.equ WAN_FP_TX_CNT_OFF,     0x1ab0	/* 40B (+8B pad): per-T-CONT fastpath TX seq */
.equ FP_SCRATCH_TCONT,      0x1ae0	/* 4B: resolved egress tcont_q (0..39) for port 6 */
.equ FP_SCRATCH_WFLOW,      0x1ae4	/* 4B: resolved egress wan_flow (0..255) for port 6 */
.equ FP_SCRATCH_L3LEN,      0x1ae8	/* 4B: validated IPv4 tot_len or IPv6 (40+payload_len) */
/* Phase 3: 4-Quad Symmetric RX RSS (Q2/Q3) + Core 10 10G Dual-Thread Tap */
.equ TAP_C11_TAIL,          0x1b60	/* Core 3 Q2 ingress ring producer (0..63 -> Core 11) */
.equ TAP_C15_TAIL,          0x1b64	/* Core 3 Q3 ingress ring producer (0..63 -> Core 15) */
.equ TAP_C10_TAIL,          0x1b68	/* Core 10 10G dual-thread tap ring producer (0..63) */
.equ RX_IRQ2_ITR_VAL_OFF,   0x1b70	/* 8B-aligned BE32 = 4 -> UBUS_SLV_ITR BIT(2) (GIC_SPI 130) */
.equ RX_IRQ3_ITR_VAL_OFF,   0x1b78	/* 8B-aligned BE32 = 8 -> UBUS_SLV_ITR BIT(3) (GIC_SPI 131) */
.equ FP_C11_DESC_BUF,       0x1b80	/* 16B 8B-aligned dedicated async PD buffer -> Core 3 Q2 */
.equ FP_C15_DESC_BUF,       0x1b90	/* 16B 8B-aligned dedicated async PD buffer -> Core 3 Q3 */
.equ FP_C10_DESC_BUF,       0x1ba0	/* 16B 8B-aligned dedicated async tap buffer -> Core 10 */
.equ FP_IPC_DDR_PA,         0x1bc0	/* BE32: 48 KiB Coherent DDR IPC Arena PA */
.equ FP_C1_DB_SEQ,          0x1bc8	/* 8B-aligned BE32: Core 0 -> Core 1 FP TX enqueue seq */
.equ TAP_WFO_DS_TAIL,       0x1bd0	/* Core 0 -> Core 3 WFO DS ring producer (0..63) */
.equ FP_STAT_WFO_DS,        0x1bd4	/* BE32: Core 0 NATC -> WFO downstream fastpath pkts */
.equ FP_WFO_SLOT_RD,        0x1bd8	/* 8B-aligned 4B sync readback of WFO_DS slot+12 */
.equ FP_WFO_DESC_BUF,       0x1be0	/* 16B 8B-aligned PD -> Core 3 WFO_DS (+0xa800) */

/* Protocol constants */
.equ ETH_P_IP,              0x0800
.equ ETH_P_IPV6,            0x86dd
.equ ETH_P_8021Q,           0x8100
.equ ETH_P_PPP_SES,         0x8864
.equ PPPOE_VER_TYPE_CODE,   0x1100
.equ PPP_IP,                0x0021
.equ PPP_IPV6,              0x0057
.equ IP_V4_IHL5,            0x45
.equ IPPROTO_TCP,           6
.equ IPPROTO_UDP,           17
.equ MAX_FP_PKT_LEN,        1536
.equ MTU_STD_L3,            1500
.equ MTU_PPPOE_L3,          1492
.equ MIN_FP_PKT_LEN,        54
.equ MIN_FP_V6_UDP_LEN,     62
.equ MIN_FP_V6_TCP_LEN,     74
.equ FAKEIP_SHIFT1_PREFIX,  0x6309	/* (0xc612 >> 1): 198.18.0.0/15 */
.equ PORT_DNS,              53
.equ PORT_HTTPS_QUIC,       443

/* -------------------------------------------------------------------------
 * Vector Table (words 0x000..0x005)
 * ------------------------------------------------------------------------- */
.org 0x000
vec_boot:
	jmp	boot_init
	.nop	2

.org 0x003
vec_trap:
	jmp	trap_handler
	.nop	2

/* -------------------------------------------------------------------------
 * Boot Global Init (word 0x006)
 * ------------------------------------------------------------------------- */
.org 0x006
boot_init:
	ld.w	r1, [GLOBALS_BASE + 0x04]
	ld.d	r2, [GLOBALS_BASE + 0x08]
	ctx_sleep 0, 0
	.nop	2

/* -------------------------------------------------------------------------
 * Helper Subroutine: sbpm_free_bn (word 0x00b)
 * ------------------------------------------------------------------------- */
sbpm_free_bn:
	ext	r13, r19, 14, 0, 0
	movi	r12, SBPM_NULL
	cmp	r13, r12
	beq.0	sbpm_free_ret
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	ret.yield
	movi	r8, BB_ID_SBPM			/* delay slot 1 */
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06 /* delay slot 2 */
sbpm_free_ret:
	ret
	.nop	2

/* -------------------------------------------------------------------------
 * Idle Park Handler for Threads 2..15 (word 0x017, byte 0x005c)
 * Safely absorbs BBH_TX Thread-15 empty wakeups without touching globals r0..r7.
 * ------------------------------------------------------------------------- */
.org 0x017
vec_idle:
	ctx_sleep vec_idle, 7
	.nop	2

/* -------------------------------------------------------------------------
 * Trap / Debug Save-Restore Handler (word 0x01a)
 * ------------------------------------------------------------------------- */
.org 0x01a
trap_handler:
	st.w	r0,  [TRAP_SAVE_OFF + 0x00]
	st.w	r1,  [TRAP_SAVE_OFF + 0x04]
	st.d	r2,  [TRAP_SAVE_OFF + 0x08]
	st.d	r4,  [TRAP_SAVE_OFF + 0x10]
	st.d	r6,  [TRAP_SAVE_OFF + 0x18]
	st.d	r8,  [TRAP_SAVE_OFF + 0x20]
	st.d	r10, [TRAP_SAVE_OFF + 0x28]
	st.d	r12, [TRAP_SAVE_OFF + 0x30]
	st.d	r14, [TRAP_SAVE_OFF + 0x38]
	st.d	r16, [TRAP_SAVE_OFF + 0x40]
	st.d	r18, [TRAP_SAVE_OFF + 0x48]
	st.d	r20, [TRAP_SAVE_OFF + 0x50]
	st.d	r22, [TRAP_SAVE_OFF + 0x58]
	st.d	r24, [TRAP_SAVE_OFF + 0x60]
	st.d	r26, [TRAP_SAVE_OFF + 0x68]
	st.d	r28, [TRAP_SAVE_OFF + 0x70]
	st.d	r30, [TRAP_SAVE_OFF + 0x78]
	rd_sr	0x800082
	io_cfg	r0, 0x0000
	ld.w	r0,  [TRAP_SAVE_OFF + 0x00]
	ld.w	r1,  [TRAP_SAVE_OFF + 0x04]
	ld.d	r2,  [TRAP_SAVE_OFF + 0x08]
	ld.d	r4,  [TRAP_SAVE_OFF + 0x10]
	ld.d	r6,  [TRAP_SAVE_OFF + 0x18]
	ld.d	r8,  [TRAP_SAVE_OFF + 0x20]
	ld.d	r10, [TRAP_SAVE_OFF + 0x28]
	ld.d	r12, [TRAP_SAVE_OFF + 0x30]
	ld.d	r14, [TRAP_SAVE_OFF + 0x38]
	ld.d	r16, [TRAP_SAVE_OFF + 0x40]
	ld.d	r18, [TRAP_SAVE_OFF + 0x48]
	ld.d	r20, [TRAP_SAVE_OFF + 0x50]
	ld.d	r22, [TRAP_SAVE_OFF + 0x58]
	ld.d	r24, [TRAP_SAVE_OFF + 0x60]
	ld.d	r26, [TRAP_SAVE_OFF + 0x68]
	ld.d	r28, [TRAP_SAVE_OFF + 0x70]
	ld.d	r30, [TRAP_SAVE_OFF + 0x78]
	trap_ret
	.nop	2

/* -------------------------------------------------------------------------
 * Thread 0 — RX Entry & Host Slowpath Bridge (word 0x055, byte 0x0154)
 * ------------------------------------------------------------------------- */
.org 0x055
rx_entry:
	movi	r4, 1
	ld.d	r18, [r16 + 8]			/* W2 (r18), W3 (r19 = first_bn) */
	ld.d	r14, [r16]			/* W0 (r14), W1 (r15 = len|bn_num|reorder) */
	ext	r8, r18, 9, 18, 0		/* rx_flow_id (9b) */
	bset.2	r18, 31, rx_drop_err		/* error bit -> drop & free SBPM */
	ext	r24, r15, 10, 22, 0		/* delay 1: reorder_id (10b) */
	shli	r20, r8, 1			/* delay 2: rx_flow_id * 2 */

	/* Lookup rx_flow_table high byte at [0x0400 + rx_flow_id*2] */
	addi	r14, r20, 0x0400
	ld.w	r8, [FP_ENABLE_OFF]		/* AGU delay 1 */
	nop					/* AGU delay 2 */
	ld.b	r20, [r14]			/* byte[7:3] = src_port (0..6), bit1 = exception */
	nop					/* SRAM load-use delay */

	/* WAN PLOAM (W1[21]==1) or RX_FLOW exception (OMCI, bit1==1):
	 * fast bypass straight to host Q0 (skip TCAM/NATC/L2 parsing!) */
	bset.0	r15, 21, rx_wan_bypass
	bset.0	r20, 1,  rx_wan_bypass

	/* Check runtime fastpath enable flag (0 = bypass NATC/TCAM, preserve Core 3 RX) */
	cbz.0	r8, rx_fp_disabled
	jmp.0	rx_fp_start

/* Slowpath: push untouched packet descriptor to ARM64 RX ring 0x82200800 */
rx_slowpath:
	movi	r22, 0
	movi	r23, 0
	movi	r8, 0
	movi	r13, 0
	ins	r22, r4, 1, 0, 31		/* W2[31]    = valid */
	ins	r22, r20, 5, 3, 25		/* W2[29:25] = src_port (0..6) */
	ld.w	r12, [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	or	r22, r22, r12			/* stamp optional TCAM QoS/slot bits [23:0] */
	bset.0	r18, 26, rx_slow_lan		/* LAN (W2[26]==1) -> W3 = 0 */
	ins	r23, r4,  1, 0,  31		/* W3[31]    = 1 (is_wan_meta) */
	ins	r23, r15, 1, 21, 27		/* W3[27]    = W1[21] (ploam) */
	ins	r23, r18, 8, 18, 18		/* W3[25:18] = wan_flow (0..255) */
	ins	r23, r20, 1, 1,  0		/* W3[0]     = exception (OMCI) */
rx_slow_lan:
	ins	r8, r19, 18, 0, 14		/* W0[31:14] = first_bn */
	ins	r13, r15, 14, 0, 2		/* W1[15:2]  = packet_len */

rx_wait_slot:
	ld.w	r21, [r17 + 4]
	nop
	cbnz.0	r21, rx_ring_full, f20=1

	st.d	r22, [r17 + 8]
	st.w	r8,  [r17 + 0]
	st.w	r13, [r17 + 4]

	movi	r8, RX_RING_BYTES
	addi	r17, r17, RX_RING_ENTRY_SIZE
	andn	r17, r17, r8

	/* Assert UBUS_SLV_ITR (0x82d2a08c) bit 0 -> GIC_SPI 128 */
	ld.w	r8, [RX_IRQ_ENABLE_OFF]
	nop
	cbz.0	r8, rx_dsptchr_done
	movi	r8, RX_IRQ_ITR_VAL_OFF
	movi.hi.z r12, 0x82d2
	movi.lo	r12, 0xa08c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	nop
	nop

rx_dsptchr_done:
	movi	r10, BB_ID_DISPATCHER_REORDER
	ins	r10, r9, 8, 0, 6
	bb_msg	r0, r10, r0, b14=0, b13=0, cmd=0x09
	movi	r14, 0
	ins	r14, r11, 9, 0, 7
	ins	r18, r4, 1, 0, 31
	ins	r15, r20, 7, 3, 14
	ins	r10, r24, 10, 0, 6
	ctx_sleep rx_entry, 7
	bb_msg	r18, r10, r14, b14=1, b13=0, cmd=0x08
	nop

rx_ring_full:
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep rx_wait_slot, 6
	nop
	nop

rx_drop_err:
	addi	r14, r20, 0x0400
	nop
	nop
	ld.b	r20, [r14]
	nop
	call	sbpm_free_bn
	movi	r8, BB_ID_DISPATCHER_REORDER
	nop
	jmp.0	rx_dsptchr_done

/* -------------------------------------------------------------------------
 * Thread 1 — Host TX Handler (word 0x0c2, byte 0x0308 — exact compatibility)
 * ------------------------------------------------------------------------- */
.org 0x0c2
tx_entry:
	ld.w	r10, [TX_RING_MODE_OFF]
	nop
	cbnz.0	r10, tx_ring_drain
	ld.d	r14, [r8]
	ld.d	r12, [r8 + 8]
	ld.w	r10, [r9]
	nop					/* 1-cycle SRAM load-use delay for r10 */
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	ctx_sleep tx_entry, 7
	st.w	r0, [r8 + 4]
	nop

/* -------------------------------------------------------------------------
 * Thread 0 — Phase D Dual-Stack + Zero-Copy VLAN/PPPoE + Fake-IP Fastpath
 * Preserves: r4, r9, r11, r15, r16, r17, r18, r19, r20, r24 across all paths
 * ------------------------------------------------------------------------- */
.org 0x0d0
rx_wan_bypass:
	/* Ensure src_port = 6 (pon0) in r20[7:3] for PLOAM/OMCI even if RX_FLOW was 0 */
	movi	r12, 6
	ins	r20, r12, 5, 0, 3		/* r20[7:3] = 6, preserve r20[1] (exception) */
rx_fp_disabled:
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	nop
	bclr.0	r10, 3, rx_slowpath		/* Core 3 inactive -> legacy host RX ring */
	movi	r30, 0				/* force Q0 (CPU 0) for strict PLOAM/OMCI order */
	jmp.0	fp_rss_chosen

rx_fp_start:
	/* One-time Thread 0 NATC BBus IO_CFG & FP_FREE_RING init */
	ld.w	r8, [FP_INIT_DONE_OFF]
	nop
	cbnz.0	r8, fp_io_ready
	movi	r8, 0x0100
	movi.hi	r8, 0x0001			/* r8 = 0x00010100 */
	io_cfg	r8, 0x2402
	io_cfg	r8, 0x2602
	st.w	r0, [FP_FREE_HEAD_OFF + 0]
	st.w	r0, [FP_FREE_HEAD_OFF + 4]
	st.w	r0, [FP_FREE_TAIL_OFF + 0]
	st.w	r0, [FP_FREE_TAIL_OFF + 4]
	st.w	r0, [FP_STAT_FREED_OFF]
	st.w	r0, [TAP_WAKE_ZERO]
	st.w	r0, [TAP_C3_TAIL]
	st.w	r0, [TAP_C4_TAIL]
	st.w	r0, [TAP_C5_TAIL]
	st.w	r0, [TAP_C6_TAIL]
	st.w	r0, [TAP_C7_TAIL]
	st.w	r0, [TAP_C11_TAIL]
	st.w	r0, [TAP_C15_TAIL]
	st.w	r0, [TAP_C10_TAIL]
	st.w	r0, [FP_SCRATCH_TCONT]
	st.w	r0, [FP_SCRATCH_WFLOW]
	movi	r8, 2
	st.w	r8, [RX_IRQ1_ITR_VAL_OFF]
	movi	r8, 4
	st.w	r8, [RX_IRQ2_ITR_VAL_OFF]
	movi	r8, 8
	st.w	r8, [RX_IRQ3_ITR_VAL_OFF]
	st.w	r4, [FP_INIT_DONE_OFF]

fp_io_ready:
	/* Require 14 <= packet_len <= 1536 (allow ARP/short frames for C4/C5 taps) */
	ext	r22, r15, 14, 0, 0		/* r22 = packet_len (14b) */
	cmpi	r22, 14
	blo.0	fp_nonip_slow_nodma
	movi	r8, MAX_FP_PKT_LEN
	cmp	r8, r22
	blo.0	fp_nonip_slow_nodma

	/* 8B-aligned Sync PSRAM DMA Read: bytes 0..111 from first_bn (sop=0)
	 * -> FP_BLK0_BUF (0x1000). Covers sop(18)+Eth(14)+VLAN(4)+PPPoE(8)+IPv6(40)+TCP(20)=104B! */
	movi	r8, FP_BLK0_BUF
	ext	r25, r19, 14, 0, 0		/* r25 = bn0_first (sop = 0) */
	dma_rd.imm r8, r25, mode=2, len=112, flags=0x07
	nop
	nop

	/* Default L3 scratch before L2 walk (safe even for short non-IP frames) */
	movi	r31, FP_ETH_IN + 14
	st.w	r31, [FP_SCRATCH_L3PTR]
	st.w	r0,  [FP_SCRATCH_INEXT]
	ld.h	r8,  [FP_ETH_IN + 12]
	nop
	st.w	r8,  [TAP_INNER_ET]

	/* Zero-CPU Inter-Core Tap -> Core 4 (HASH L2 FDB Learning & Anti-Spoof) */
	ld.w	r12, [FP_DISPATCH_MASK_OFF]
	nop
	bclr.0	r12, 4, fp_skip_c4_tap
	call	fp_tap_c4_fdb
	nop
	nop
fp_skip_c4_tap:

	/* Require >= 54 bytes for L3/L4 NATC fastpath (short ARP/ICMP -> slowpath+taps) */
	cmpi	r22, MIN_FP_PKT_LEN
	blo.0	fp_short_slow

	/* Walk ingress L2 headers: optional 802.1Q VLAN (4B) + optional PPPoE (8B) */
	st.w	r0,  [FP_SCRATCH_INTCI]		/* 0 when untagged (for NATC key & egress) */
	movi	r21, FP_ETH_IN + 12		/* r21 = EtherType cursor (0x101e) */
	movi	r26, 0				/* r26 = in_ext (0, 4, 8, 12) */
	movi	r27, 0				/* r27 = in_flags (bit0=vlan, bit1=pppoe) */
	ld.h	r8, [FP_ETH_IN + 12]
	nop

	/* Check 802.1Q VLAN (0x8100) */
	movi	r12, ETH_P_8021Q
	cmp	r8, r12
	bne.0	fp_chk_pppoe
	ld.h	r13, [FP_ETH_IN + 14]		/* original 16-bit VLAN TCI */
	ld.h	r8,  [FP_ETH_IN + 16]		/* inner EtherType */
	st.w	r13, [FP_SCRATCH_INTCI]
	addi	r21, r21, 4
	addi	r26, r26, 4
	ori	r27, r27, 1			/* in_flags.bit0 = in_vlan */

fp_chk_pppoe:
	/* Check PPPoE Session (0x8864) using exact 0x30 [rB] (r21 is 0x101e/0x1022, non-8B aligned!) */
	movi	r12, ETH_P_PPP_SES
	cmp	r8, r12
	bne.0	fp_l2_done
	addi	r13, r21, 2			/* ver_type_code ptr */
	addi	r14, r21, 8			/* PPP protocol ptr */
	nop
	ld.h	r13, [r13]			/* ver_type_code (must be 0x1100) */
	ld.h	r14, [r14]			/* PPP protocol (0x0021 v4 / 0x0057 v6) */
	movi	r12, PPPOE_VER_TYPE_CODE
	cmp	r13, r12
	bne.0	fp_short_slow
	addi	r21, r21, 8
	addi	r26, r26, 8
	ori	r27, r27, 2			/* in_flags.bit1 = in_pppoe */
	movi	r12, PPP_IP
	cmp	r14, r12
	bne.0	fp_pppoe_chk_v6
	movi	r8, ETH_P_IP
	jmp.0	fp_l2_done
fp_pppoe_chk_v6:
	movi	r12, PPP_IPV6
	cmp	r14, r12
	bne.0	fp_short_slow
	movi	r8, ETH_P_IPV6

fp_l2_done:
	/* r31 = l3_ptr = r21 + 2 (0x1020, 0x1024, 0x1028, or 0x102c — 4B aligned!) */
	addi	r31, r21, 2
	st.w	r31, [FP_SCRATCH_L3PTR]
	st.w	r26, [FP_SCRATCH_INEXT]
	st.w	r8,  [TAP_INNER_ET]
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	st.w	r0,  [FP_TCAM_DIRECT_FLAG]

	/* Hardware 512x256b TCAM Classifier (0x82e00000): 3-cycle bypass when bit3==0 */
	ld.w	r12, [FP_POLICY_FLAGS_OFF]
	nop
	bclr.0	r12, 3, fp_tcam_done
	call	fp_tcam_classify
	nop
	nop
	cmpi	r12, 1
	beq.0	fp_drop_sbpm_done
	cmpi	r12, 2
	beq.0	fp_slow_drain
	ld.w	r8,  [TAP_INNER_ET]
	nop
fp_tcam_done:

	/* Verify packet length covers in_ext + minimum L3/L4 header */
	addi	r13, r26, MIN_FP_PKT_LEN
	cmp	r22, r13
	blo.0	fp_nonip_slow

	/* Dispatch IPv4 (0x0800) or IPv6 (0x86dd) */
	movi	r12, ETH_P_IP
	cmp	r8, r12
	beq.0	fp_ipv4_parse
	movi	r12, ETH_P_IPV6
	cmp	r8, r12
	beq.0	fp_ipv6_parse
	jmp.0	fp_nonip_slow

/* =========================================================================
 * IPv4 Fastpath + Fake-IP (198.18.0.0/15) / DNS (:53) / QUIC (UDP/443) Guard
 * r31 = l3_ptr (4B aligned: 0x1020/0x1024/0x1028/0x102c), r27 = in_flags, r22 = pkt_len
 * NOTE: On GEN4 Runner, 0x32/0x36 [rB + imm] masks rB[2:0] to 0! All L3/L4
 * accesses through r31 MUST use exact unindexed 0x30/0x34 [rTmp] so 802.1Q
 * VLAN (0x1024) and VLAN+PPPoE (0x102c) packets hit exact byte addresses!
 * ========================================================================= */
fp_ipv4_parse:
	st.w	r27, [FP_SCRATCH_INFLG]		/* bit2 = 0 (IPv4) */
	ld.w	r14, [FP_SCRATCH_INEXT]		/* in_ext (0, 4, 8, 12) */
	addi	r10, r31, 2			/* ip_tot_len ptr */
	addi	r21, r31, 6			/* flags_frag ptr */
	addi	r26, r31, 8			/* [ttl, proto] ptr */
	ld.b	r8,  [r31]			/* ver_ihl */
	ld.h	r10, [r10]			/* ip_tot_len */
	ld.h	r12, [r21]			/* IPv4 flags_frag */
	ld.h	r23, [r26]			/* r23 = (ttl << 8) | proto */
	cmpi	r8, IP_V4_IHL5
	bne.0	fp_nonip_slow

	/* Validate 20 <= ip_tot_len <= min(pkt_len - 14 - in_ext, 65533) */
	cmpi	r10, 20
	blo.0	fp_nonip_slow
	subi	r8,  r22, 14
	sub	r8,  r8,  r14			/* max_l3 = pkt_len - 14 - in_ext */
	cmp	r8,  r10
	blo.0	fp_nonip_slow
	movi	r8,  65533
	cmp	r8,  r10
	blo.0	fp_nonip_slow
	st.w	r10, [FP_SCRATCH_L3LEN]

	/* Reject IPv4 fragments */
	movi	r13, 0x3fff
	and	r12, r12, r13
	cbnz.0	r12, fp_nonip_slow

	/* Require TTL >= 2 and TCP(6) or UDP(17) */
	ext	r8, r23, 8, 8, 0		/* ttl */
	ext	r28, r23, 8, 0, 0		/* r28 = ip_proto */
	cmpi	r8, 2
	blo.0	fp_nonip_slow

	cmpi	r28, IPPROTO_TCP
	beq.0	fp_v4_check_tcp
	cmpi	r28, IPPROTO_UDP
	bne.0	fp_nonip_slow
	cmpi	r10, 28				/* IPv4(20) + UDP(8) */
	blo.0	fp_nonip_slow
	jmp.0	fp_v4_proxy_guard

fp_v4_check_tcp:
	/* Require full IPv4(20)+TCP(20) in ip_tot_len; send FIN/SYN/RST to conntrack */
	cmpi	r10, 40
	blo.0	fp_nonip_slow
	addi	r21, r31, 33			/* IP(20) + TCP flags(+13) */
	nop					/* AGU delay 1 */
	nop					/* AGU delay 2 */
	ld.b	r8, [r21]
	nop
	andi	r8, r8, 0x07
	cbnz.0	r8, fp_nonip_slow

fp_v4_proxy_guard:
	/* Phase B Proxy Guard: read FP_POLICY_FLAGS + IPv4 upper halves & ports */
	addi	r21, r31, 12			/* saddr_hi ptr */
	addi	r29, r31, 16			/* daddr_hi ptr */
	addi	r30, r31, 20			/* sport ptr */
	ld.h	r8,  [r21]			/* saddr_hi */
	addi	r21, r31, 22			/* dport ptr */
	ld.h	r13, [r29]			/* daddr_hi */
	ld.h	r10, [r30]			/* sport */
	ld.w	r26, [FP_POLICY_FLAGS_OFF]
	ld.h	r12, [r21]			/* dport */

	/* TCAM DIRECT_FASTPATH verdict exempts packet from Fake-IP/DNS/QUIC guard */
	ld.w	r27, [FP_TCAM_DIRECT_FLAG]
	st.w	r0,  [FP_TCAM_DIRECT_FLAG]
	cbnz.0	r27, fp_v4_build_key

	/* Check Fake-IP 198.18.0.0/15: (addr_hi >> 1) == 0x6309 */
	movi	r14, FAKEIP_SHIFT1_PREFIX
	ext	r27, r13, 15, 1, 0		/* daddr_hi[15:1] */
	cmp	r27, r14
	beq.0	fp_v4_hit_fakeip
	ext	r27, r8, 15, 1, 0		/* saddr_hi[15:1] */
	cmp	r27, r14
	beq.0	fp_v4_hit_fakeip

	/* Check DNS port 53 (if FAKEIP_BYPASS policy bit0 == 1) */
	bclr.0	r26, 0, fp_v4_build_key
	cmpi	r10, PORT_DNS
	beq.0	fp_fakeip_slow
	cmpi	r12, PORT_DNS
	beq.0	fp_fakeip_slow
	jmp.0	fp_v4_build_key

fp_v4_hit_fakeip:
	/* Optional wire-speed Fake-IP QUIC (UDP/443) drop when policy bit1 == 1 */
	bclr.0	r26, 1, fp_v4_fakeip_chk_bypass
	cmpi	r28, IPPROTO_UDP
	bne.0	fp_v4_fakeip_chk_bypass
	movi	r14, PORT_HTTPS_QUIC
	cmp	r12, r14
	beq.0	fp_quic_hw_drop

fp_v4_fakeip_chk_bypass:
	bclr.0	r26, 0, fp_v4_build_key
	jmp.0	fp_fakeip_slow

fp_v4_build_key:
	/* Stage 20-byte NATC Table 0 request at FP_NATC_IN (0x02c0):
	 *   key[0]=0x80, key[1]=proto, key[2..3]=((src_port & 0xf)<<12)|(in_vlan_id & 0xfff) */
	ld.w	r14, [FP_SCRATCH_INTCI]
	addi	r21, r31, 14			/* saddr_lo ptr */
	addi	r29, r31, 18			/* daddr_lo ptr */
	st.w	r22, [FP_NATC_IN + 0]
	movi.hi.z r27, 0x8000
	ins	r27, r28, 8, 0, 16
	ins	r27, r20, 4, 3, 12		/* [15:12] = src_port & 0xf */
	ins	r27, r14, 12, 0, 0		/* [11:0]  = in_vlan_id & 0xfff (0 if untagged) */
	st.w	r27, [FP_NATC_IN + 4]

	st.h	r8,  [FP_NATC_IN + 8]		/* saddr_hi */
	ld.h	r26, [r21]			/* saddr_lo */
	st.h	r13, [FP_NATC_IN + 12]		/* daddr_hi */
	ld.h	r14, [r29]			/* daddr_lo */
	st.h	r26, [FP_NATC_IN + 10]
	st.h	r14, [FP_NATC_IN + 14]
	st.h	r10, [FP_NATC_IN + 16]		/* sport */
	st.h	r12, [FP_NATC_IN + 18]		/* dport */

	/* Hardware NATC Table 0 Lookup (16B key, sync auto-sleep) */
	movi	r14, FP_NATC_IN
	movi	r13, FP_NATC_OUT
	natc_lkp.sync r14, r13
	nop
	nop

	/* Inspect natc_control (+0) and res_flags/egress_port/nat_flags (+4) */
	ld.w	r8,  [FP_NATC_OUT + 0]
	ld.w	r12, [FP_NATC_OUT + 4]
	bset.0	r8, 30, fp_v4_hit_ok
	jmp.0	fp_miss_slow
fp_v4_hit_ok:
	ext	r21, r12, 8, 24, 0		/* r21 = res_flags */
	ext	r29, r12, 8, 16, 0		/* r29 = egress_port (0..5) */
	bset.0	r21, 0, fp_v4_valid_ok		/* VALID == 0 -> slowpath */
	jmp.0	fp_miss_slow
fp_v4_valid_ok:
	ext	r30, r12, 8, 8, 0		/* r30 = nat_flags */
	cmpi	r29, 7
	blo.0	fp_v4_port_ok
	/* BCM68580 NATC -> Wi-Fi 6 WFO downstream egress (ports 8=5G, 9=2.4G) */
	bclr.0	r21, 7, fp_v4_wfo_miss		/* res_flags.bit7 = BCM6856_RES_WFO_EGRESS */
	cmpi	r29, 8
	blo.0	fp_v4_wfo_miss
	cmpi	r29, 10
	bhs.0	fp_v4_wfo_miss
	ld.w	r8,  [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, fp_v4_wfo_miss
	bset.0	r8,  3, fp_v4_port_ok		/* requires Core 3 SBPM->FPM linearizer */
fp_v4_wfo_miss:
	jmp.0	fp_miss_slow
fp_v4_port_ok:

	/* Egress L3 MTU check: bounce oversized packets to slowpath for frag/PMTU */
	ld.w	r14, [FP_SCRATCH_L3LEN]
	movi	r8,  MTU_STD_L3
	bclr.0	r21, 3, fp_v4_mtu_chk		/* res_flags.bit3 = PPPOE_PUSH */
	movi	r8,  MTU_PPPOE_L3
fp_v4_mtu_chk:
	cmp	r8,  r14
	blo.0	fp_nonip_slow

	/* WFO egress (port 8/9) bypasses BBH_TX pacing and goes straight to L3/L2 rewrite */
	cmpi	r29, 8
	bhs.0	fp_tx_ready

	cmpi	r29, 6
	bne.0	fp_v4_chk_c1
	call	fp_resolve_pon_egress
	nop
	nop
	cbz.0	r8,  fp_txfull_drop

fp_v4_chk_c1:
	/* Check Core 1 2-Core Parallel Burst Pacer (FP_DISPATCH_MASK bit 1 + DDR IPC PA) */
	ld.w	r8,  [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, fp_v4_legacy_wait
	bclr.0	r8,  1, fp_v4_legacy_wait

	/* Zero-HOL non-blocking check against Core 1 64-slot DDR burst ring (cap 56) */
	movi	r12, FP_TXQ_TAIL_OFF
	movi	r13, FP_TXQ_HEAD_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	sub	r8,  r12, r13
	andi	r8,  r8,  0xff
	cmpi	r8,  50
	blo.0	fp_tx_ready

	/* Cached head approaching limit: refresh 8B FP_C1_HEAD from DDR +0x8fc0 */
	ld.w	r12, [FP_IPC_DDR_PA]
	movi	r13, 0x8fc0
	add	r12, r12, r13
	movi	r13, 0
	movi	r8,  FP_TXQ_HEAD_OFF
	dma_rd.imm r8, r12, mode=1, len=8, flags=0x07
	nop
	nop
	movi	r12, FP_TXQ_TAIL_OFF
	movi	r13, FP_TXQ_HEAD_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	sub	r8,  r12, r13
	andi	r8,  r8,  0xff
	cmpi	r8,  56
	bhs.0	fp_txfull_drop
	jmp.0	fp_tx_ready

fp_v4_legacy_wait:
	/* Fallback when Core 1 tx_qos_engine is offline: direct BBH_TX pacing */
	movi	r22, 512
fp_tx_wait:
	call	fp_drain_port
	nop
	nop
	cmpi	r26, 6
	bhs.0	fp_tx_yield

	cmpi	r29, 6
	beq.0	fp_v4_wait_wan
	movi	r12, HOST_TX_CNT_OFF
	movi	r13, FP_TX_CNT_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	jmp.0	fp_v4_wait_chk
fp_v4_wait_wan:
	ld.w	r8,  [FP_SCRATCH_TCONT]
	movi	r12, WAN_HOST_TX_CNT_OFF
	movi	r13, WAN_FP_TX_CNT_OFF
	movi	r27, WAN_TX_SEQ_CTR_OFF
	add	r12, r12, r8
	add	r13, r13, r8
	add	r27, r27, r8
	nop
	nop
	ld.b	r27, [r27]
fp_v4_wait_chk:
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	add	r12, r12, r13
	sub	r12, r12, r27
	andi	r12, r12, 0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r12, 7, fp_tx_ready
	cmpi	r12, 5
	blo.0	fp_tx_ready
fp_tx_yield:
	cbz.0	r22, fp_txfull_drop
	subi	r22, r22, 1
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep fp_tx_wait, 6
	nop
	nop

fp_tx_ready:
	/* r31 = l3_ptr (still preserved!), reload res_flags into r22 (free now),
	 * use r21 = 0xffff, r26 = ip_delta, r27 = l4_delta */
	ld.b	r22, [FP_NATC_OUT + 4]		/* r22 = res_flags */
	movi	r26, 0				/* ip_delta */
	movi	r27, 0				/* l4_delta */
	movi	r21, 0xffff

	/* 1. IPv4 TTL decrement / set (res_flags.bit4) */
	bclr.0	r22, 4, fp_skip_ttl
	addi	r10, r31, 8			/* [ttl, proto] ptr */
	bset.0	r30, 5, fp_ttl_set
	subi	r12, r23, 0x0100
	jmp.0	fp_ttl_apply
fp_ttl_set:
	ld.b	r8,  [FP_NATC_OUT + 7]
	mov	r12, r28
	ins	r12, r8, 8, 0, 8
fp_ttl_apply:
	xor	r8,  r23, r21			/* AGU delay 1 */
	add	r26, r26, r8			/* AGU delay 2 */
	st.h	r12, [r10]			/* [r31 + 8] */
	add	r26, r26, r12

fp_skip_ttl:
	/* 2. IPv4 SNAT (nat_flags.bit0) */
	bclr.0	r30, 0, fp_skip_snat_ip
	addi	r10, r31, 12			/* saddr_hi ptr */
	addi	r23, r31, 14			/* saddr_lo ptr */
	ld.h	r13, [FP_NATC_OUT + 8]
	ld.h	r14, [FP_NATC_OUT + 10]
	ld.h	r8,  [r10]
	ld.h	r12, [r23]
	st.h	r13, [r10]
	st.h	r14, [r23]
	xor	r8,  r8,  r21
	xor	r12, r12, r21
	add	r8,  r8,  r12
	add	r8,  r8,  r13
	add	r8,  r8,  r14
	add	r26, r26, r8
	add	r27, r27, r8

fp_skip_snat_ip:
	/* 3. IPv4 DNAT (nat_flags.bit1) */
	bclr.0	r30, 1, fp_skip_dnat_ip
	addi	r10, r31, 16			/* daddr_hi ptr */
	addi	r23, r31, 18			/* daddr_lo ptr */
	ld.h	r13, [FP_NATC_OUT + 12]
	ld.h	r14, [FP_NATC_OUT + 14]
	ld.h	r8,  [r10]
	ld.h	r12, [r23]
	st.h	r13, [r10]
	st.h	r14, [r23]
	xor	r8,  r8,  r21
	xor	r12, r12, r21
	add	r8,  r8,  r12
	add	r8,  r8,  r13
	add	r8,  r8,  r14
	add	r26, r26, r8
	add	r27, r27, r8

fp_skip_dnat_ip:
	/* 4. L4 Source Port NAT (nat_flags.bit2) */
	bclr.0	r30, 2, fp_skip_snat_port
	addi	r10, r31, 20			/* sport ptr */
	ld.h	r13, [FP_NATC_OUT + 16]
	nop
	ld.h	r8,  [r10]
	st.h	r13, [r10]
	xor	r8,  r8,  r21
	add	r27, r27, r8
	add	r27, r27, r13

fp_skip_snat_port:
	/* 5. L4 Destination Port NAT (nat_flags.bit3) */
	bclr.0	r30, 3, fp_skip_dnat_port
	addi	r10, r31, 22			/* dport ptr */
	ld.h	r13, [FP_NATC_OUT + 18]
	nop
	ld.h	r8,  [r10]
	st.h	r13, [r10]
	xor	r8,  r8,  r21
	add	r27, r27, r8
	add	r27, r27, r13

fp_skip_dnat_port:
	/* 6. Incremental IPv4 Header Checksum ([r31 + 10]) */
	cbz.0	r26, fp_skip_ip_csum
	addi	r10, r31, 10
	nop
	nop
	ld.h	r8,  [r10]
	nop
	xor	r8,  r8,  r21
	add	r8,  r8,  r26
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	xor	r8,  r8,  r21
	st.h	r8,  [r10]

fp_skip_ip_csum:
	/* 7. Incremental L4 Checksum (TCP [r31 + 36] / UDP [r31 + 26]) */
	cbz.0	r27, fp_v4_l2_go
	cmpi	r28, IPPROTO_UDP
	beq.0	fp_udp_csum

	addi	r10, r31, 36
	nop
	nop
	ld.h	r8,  [r10]
	nop
	xor	r8,  r8,  r21
	add	r8,  r8,  r27
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	xor	r8,  r8,  r21
	st.h	r8,  [r10]
	jmp.0	fp_v4_l2_go

fp_udp_csum:
	addi	r10, r31, 26
	nop
	nop
	ld.h	r8,  [r10]
	nop
	cbz.0	r8,  fp_v4_l2_go
	xor	r8,  r8,  r21
	add	r8,  r8,  r27
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	xor	r8,  r8,  r21
	cbnz.0	r8,  fp_udp_store
	mov	r8,  r21
fp_udp_store:
	st.h	r8,  [r10]

fp_v4_l2_go:
	movi	r28, FP_STAT_HITS_OFF
	jmp.0	fp_build_egress_l2

/* =========================================================================
 * IPv6 NATC Table 1 (32-Byte Key) Zero-CPU Hardware Fastpath
 * r31 = l3_ptr (4B aligned), r27 = in_flags, r26 = in_ext, r22 = pkt_len
 * ========================================================================= */
fp_ipv6_parse:
	ori	r27, r27, 4			/* in_flags.bit2 = is_ipv6 */
	st.w	r27, [FP_SCRATCH_INFLG]
	ld.w	r14, [FP_POLICY_FLAGS_OFF]
	addi	r13, r26, MIN_FP_V6_UDP_LEN
	cmp	r22, r13
	blo.0	fp_nonip_slow
	bset.0	r14, 2, fp_v6_en_ok		/* IPV6_FP policy bit2 */
	jmp.0	fp_nonip_slow
fp_v6_en_ok:

	/* Verify IPv6 version == 6, payload_len bounds, hop_limit >= 2, nexthdr in {TCP, UDP} */
	addi	r21, r31, 4			/* payload_len ptr */
	addi	r29, r31, 6			/* [nexthdr, hop_limit] ptr */
	ld.b	r8,  [r31]
	ld.h	r10, [r21]			/* payload_len */
	ld.h	r23, [r29]			/* r23 = (nexthdr << 8) | hop_limit */
	ext	r8,  r8, 4, 4, 0
	cmpi	r8,  6
	bne.0	fp_nonip_slow

	/* Validate payload_len <= 65493 and 40 + payload_len <= pkt_len - 14 - in_ext */
	movi	r8,  65493
	cmp	r8,  r10
	blo.0	fp_nonip_slow
	addi	r12, r10, 40			/* l3_len = 40 + payload_len */
	subi	r8,  r22, 14
	sub	r8,  r8,  r26			/* max_l3 = pkt_len - 14 - in_ext */
	cmp	r8,  r12
	blo.0	fp_nonip_slow
	st.w	r12, [FP_SCRATCH_L3LEN]

	ext	r28, r23, 8, 8, 0		/* r28 = nexthdr */
	ext	r8,  r23, 8, 0, 0		/* hop_limit */
	cmpi	r8,  2
	blo.0	fp_nonip_slow

	cmpi	r28, IPPROTO_TCP
	beq.0	fp_v6_check_tcp
	cmpi	r28, IPPROTO_UDP
	bne.0	fp_nonip_slow
	cmpi	r10, 8				/* UDP(8) */
	blo.0	fp_nonip_slow
	jmp.0	fp_v6_dns_guard

fp_v6_check_tcp:
	cmpi	r10, 20				/* TCP(20) */
	blo.0	fp_nonip_slow
	addi	r13, r26, MIN_FP_V6_TCP_LEN
	addi	r21, r31, 53			/* IPv6(40) + TCP flags(+13) */
	cmp	r22, r13
	blo.0	fp_nonip_slow
	ld.b	r8,  [r21]
	nop
	andi	r8,  r8, 0x07
	cbnz.0	r8,  fp_nonip_slow

fp_v6_dns_guard:
	addi	r21, r31, 40			/* sport ptr */
	addi	r29, r31, 42			/* dport ptr */
	addi	r26, r31, 8			/* saddr6[0..3] ptr */
	addi	r27, r31, 24			/* daddr6[0..3] ptr */
	ld.w	r8,  [FP_TCAM_DIRECT_FLAG]
	st.w	r0,  [FP_TCAM_DIRECT_FLAG]
	ld.h	r10, [r21]			/* sport */
	ld.h	r12, [r29]			/* dport */
	ld.w	r26, [r26]			/* saddr6[0..3] */
	ld.w	r27, [r27]			/* daddr6[0..3] */
	cbnz.0	r8,  fp_v6_build_key

	/* Check IPv6 Fake-IP fc00::/18: (w0 >> 14) == 0x3f000 */
	movi.hi.z r21, 0x0003
	movi.lo   r21, 0xf000
	ext	r8,  r27, 18, 14, 0		/* daddr6 top 18 bits */
	cmp	r8,  r21
	beq.0	fp_v6_hit_fakeip
	ext	r8,  r26, 18, 14, 0		/* saddr6 top 18 bits */
	cmp	r8,  r21
	beq.0	fp_v6_hit_fakeip

	bclr.0	r14, 0, fp_v6_build_key
	cmpi	r10, PORT_DNS
	beq.0	fp_fakeip_slow
	cmpi	r12, PORT_DNS
	beq.0	fp_fakeip_slow
	jmp.0	fp_v6_build_key

fp_v6_hit_fakeip:
	/* Optional wire-speed IPv6 Fake-IP QUIC (UDP/443) drop when policy bit1 == 1 */
	bclr.0	r14, 1, fp_v6_fakeip_chk_bypass
	cmpi	r28, IPPROTO_UDP
	bne.0	fp_v6_fakeip_chk_bypass
	movi	r21, PORT_HTTPS_QUIC
	cmp	r12, r21
	beq.0	fp_quic_hw_drop

fp_v6_fakeip_chk_bypass:
	bclr.0	r14, 0, fp_v6_build_key
	jmp.0	fp_fakeip_slow

fp_v6_build_key:
	/* Header [FP_NATC_IN + 0] = (tbl_idx=1 << 27) | pkt_len */
	addi	r21, r31, 8			/* s0 ptr */
	addi	r29, r31, 12			/* s1 ptr */
	movi.hi.z r8, 0x0800
	or	r8, r8, r22
	st.w	r8, [FP_NATC_IN + 0]

	/* Key W0 (+4): 0x80000000 | ((src_port & 0xf) << 24) | (nexthdr << 16) | sport */
	movi.hi.z r8, 0x8000
	ins	r8, r20, 4, 3, 24		/* key[0][3:0] = src_port & 0xf */
	ins	r8, r28, 8, 0, 16
	ins	r8, r10, 16, 0, 0
	st.w	r8, [FP_NATC_IN + 4]

	/* Load saddr6[0..15] from [r31+8..+23] using GEN4-safe 0x30 [rB] */
	ld.w	r26, [r21]			/* s0 (+8) */
	addi	r21, r21, 8			/* s2 ptr (+16) */
	ld.w	r27, [r29]			/* s1 (+12) */
	addi	r29, r29, 8			/* s3 ptr (+20) */
	rori	r8,  r27, 13
	ld.w	r13, [r21]			/* s2 (+16) */
	addi	r21, r21, 8			/* d0 ptr (+24) */
	ld.w	r14, [r29]			/* s3 (+20) */
	addi	r29, r29, 8			/* d1 ptr (+28) */
	xor	r8,  r26, r8			/* s_pfx = s0 ^ ror32(s1, 13) */
	st.w	r8,  [FP_NATC_IN + 12]		/* key[8..11] */
	st.w	r13, [FP_NATC_IN + 16]		/* key[12..15] */
	st.w	r14, [FP_NATC_IN + 20]		/* key[16..19] */

	/* Load daddr6[0..15] from [r31+24..+39] using GEN4-safe 0x30 [rB] */
	ld.w	r26, [r21]			/* d0 (+24) */
	addi	r21, r21, 8			/* d2 ptr (+32) */
	ld.w	r30, [r29]			/* d1 (+28) */
	addi	r29, r29, 8			/* d3 ptr (+36) */
	rori	r8,  r30, 13
	ld.w	r13, [r21]			/* d2 (+32) */
	xor	r8,  r26, r8			/* d_pfx = d0 ^ ror32(d1, 13) */
	ld.w	r14, [r29]			/* d3 (+36) */
	st.w	r8,  [FP_NATC_IN + 24]		/* key[20..23] */
	st.w	r13, [FP_NATC_IN + 28]		/* key[24..27] */
	st.w	r14, [FP_NATC_IN + 32]		/* key[28..31] */

	/* Key W1 (+8): (dport << 16) | (x_chk ^ ingress_tag); tmp = s1 ^ ror32(d1, 7) */
	ld.w	r14, [FP_SCRATCH_INTCI]
	rori	r8,  r30, 7
	xor	r8,  r27, r8
	ext	r13, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	xor	r8,  r8,  r13			/* x_chk (16b) */
	ext	r14, r14, 12, 0,  0		/* in_vlan_id & 0xfff (0 if untagged) */
	ins	r14, r20, 4,  3,  12		/* ingress_tag = ((src_port & 0xf)<<12)|vid */
	xor	r8,  r8,  r14			/* fold ingress_tag into x_chk */
	ins	r8,  r12, 16, 0, 16		/* (dport << 16) | x_chk */
	st.w	r8,  [FP_NATC_IN + 8]		/* key[4..7] */

	/* Hardware NATC Table 1 Lookup (32B key: lo5=0x14, sync auto-sleep) */
	movi	r14, FP_NATC_IN
	movi	r13, FP_NATC_OUT
	natc_lkp32.sync r14, r13
	nop
	nop

	ld.w	r8,  [FP_NATC_OUT + 0]
	ld.w	r12, [FP_NATC_OUT + 4]
	bclr.0	r8, 30, fp_v6_miss_slow
	ext	r21, r12, 8, 24, 0		/* res_flags */
	ext	r29, r12, 8, 16, 0		/* egress_port */
	bclr.0	r21, 0, fp_v6_miss_slow
	cmpi	r29, 7
	blo.0	fp_v6_port_ok
	bclr.0	r21, 7, fp_v6_wfo_miss		/* res_flags.bit7 = BCM6856_RES_WFO_EGRESS */
	cmpi	r29, 8
	blo.0	fp_v6_wfo_miss
	cmpi	r29, 10
	bhs.0	fp_v6_wfo_miss
	ld.w	r8,  [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, fp_v6_wfo_miss
	bset.0	r8,  3, fp_v6_port_ok
fp_v6_wfo_miss:
	jmp.0	fp_v6_miss_slow
fp_v6_port_ok:

	/* Egress L3 MTU check: bounce oversized IPv6 packets to slowpath for ICMPv6 PTB */
	ld.w	r14, [FP_SCRATCH_L3LEN]
	movi	r8,  MTU_STD_L3
	bclr.0	r21, 3, fp_v6_mtu_chk		/* res_flags.bit3 = PPPOE_PUSH */
	movi	r8,  MTU_PPPOE_L3
fp_v6_mtu_chk:
	cmp	r8,  r14
	blo.0	fp_nonip_slow

	cmpi	r29, 8
	bhs.0	fp_v6_tx_ready

	cmpi	r29, 6
	bne.0	fp_v6_chk_c1
	call	fp_resolve_pon_egress
	nop
	nop
	cbz.0	r8,  fp_txfull_drop

fp_v6_chk_c1:
	/* Check Core 1 2-Core Parallel Burst Pacer (FP_DISPATCH_MASK bit 1 + DDR IPC PA) */
	ld.w	r8,  [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, fp_v6_legacy_wait
	bclr.0	r8,  1, fp_v6_legacy_wait

	/* Zero-HOL non-blocking check against Core 1 64-slot DDR burst ring (cap 56) */
	movi	r12, FP_TXQ_TAIL_OFF
	movi	r13, FP_TXQ_HEAD_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	sub	r8,  r12, r13
	andi	r8,  r8,  0xff
	cmpi	r8,  50
	blo.0	fp_v6_tx_ready

	/* Cached head approaching limit: refresh 8B FP_C1_HEAD from DDR +0x8fc0 */
	ld.w	r12, [FP_IPC_DDR_PA]
	movi	r13, 0x8fc0
	add	r12, r12, r13
	movi	r13, 0
	movi	r8,  FP_TXQ_HEAD_OFF
	dma_rd.imm r8, r12, mode=1, len=8, flags=0x07
	nop
	nop
	movi	r12, FP_TXQ_TAIL_OFF
	movi	r13, FP_TXQ_HEAD_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	sub	r8,  r12, r13
	andi	r8,  r8,  0xff
	cmpi	r8,  56
	bhs.0	fp_txfull_drop
	jmp.0	fp_v6_tx_ready

fp_v6_legacy_wait:
	/* Fallback when Core 1 tx_qos_engine is offline: direct BBH_TX pacing */
	movi	r22, 512
fp_v6_tx_wait:
	call	fp_drain_port
	nop
	nop
	cmpi	r26, 6
	bhs.0	fp_v6_tx_yield

	cmpi	r29, 6
	beq.0	fp_v6_wait_wan
	movi	r12, HOST_TX_CNT_OFF
	movi	r13, FP_TX_CNT_OFF
	add	r12, r12, r29
	add	r13, r13, r29
	jmp.0	fp_v6_wait_chk
fp_v6_wait_wan:
	ld.w	r8,  [FP_SCRATCH_TCONT]
	movi	r12, WAN_HOST_TX_CNT_OFF
	movi	r13, WAN_FP_TX_CNT_OFF
	movi	r27, WAN_TX_SEQ_CTR_OFF
	add	r12, r12, r8
	add	r13, r13, r8
	add	r27, r27, r8
	nop
	nop
	ld.b	r27, [r27]
fp_v6_wait_chk:
	nop
	nop
	ld.b	r12, [r12]
	ld.b	r13, [r13]
	nop
	add	r12, r12, r13
	sub	r12, r12, r27
	andi	r12, r12, 0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r12, 7, fp_v6_tx_ready
	cmpi	r12, 5
	blo.0	fp_v6_tx_ready
fp_v6_tx_yield:
	cbz.0	r22, fp_txfull_drop
	subi	r22, r22, 1
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep fp_v6_tx_wait, 6
	nop
	nop

fp_v6_tx_ready:
	/* Decrement IPv6 hop_limit at [r31 + 7] (zero checksum needed!) */
	ld.b	r22, [FP_NATC_OUT + 4]		/* res_flags */
	addi	r10, r31, 6			/* [nexthdr, hop_limit] ptr */
	bclr.0	r22, 4, fp_v6_l2_go
	subi	r23, r23, 1
	nop
	st.h	r23, [r10]

fp_v6_l2_go:
	movi	r28, FP_STAT_V6_HITS_OFF

/* =========================================================================
 * Shared Zero-Copy Egress L2 Builder (DMAC/SMAC + 802.1Q VLAN + PPPoE)
 * Inputs:
 *   r22 = res_flags (bit1=VLAN_PUSH, bit2=VLAN_POP, bit3=PPPOE_PUSH,
 *                    bit5=MANGLE_DMAC, bit6=MANGLE_SMAC)
 *   r25 = bn0_first (sop = 0)
 *   r28 = hit counter offset (FP_STAT_HITS_OFF or FP_STAT_V6_HITS_OFF)
 *   r29 = egress_port (0..5)
 *   r31 = l3_ptr (0x1020 + in_ext)
 * ========================================================================= */
fp_build_egress_l2:
	ld.w	r14, [FP_SCRATCH_INFLG]		/* bit0=in_vlan, bit1=in_pppoe, bit2=is_ipv6 */
	ld.w	r26, [FP_SCRATCH_INEXT]		/* in_ext (0, 4, 8, 12) */

	/* 1. Determine out_has_vlan (r21) and out_has_pppoe (r23) */
	movi	r21, 0
	bset.0	r22, 1, fp_l2_set_ovlan		/* VLAN_PUSH -> out_has_vlan = 1 */
	bclr.0	r14, 0, fp_l2_chk_opppoe	/* !in_vlan -> out_has_vlan = 0 */
	bset.0	r22, 2, fp_l2_chk_opppoe	/* VLAN_POP -> out_has_vlan = 0 */
fp_l2_set_ovlan:
	movi	r21, 1

fp_l2_chk_opppoe:
	ext	r23, r22, 1, 3, 0		/* r23 = res_flags.bit3 (PPPOE_PUSH) */

	/* 2. Compute out_ext (r10), new_eth_ptr (r12), new_sop (r30), new_pkt_len (r27) */
	shli	r10, r21, 2
	shli	r8,  r23, 3
	add	r10, r10, r8			/* out_ext = ovlan*4 + opppoe*8 */
	subi	r12, r31, 14
	sub	r12, r12, r10			/* new_eth_ptr = l3_ptr - 14 - out_ext */
	movi	r8,  FP_BLK0_BUF
	sub	r30, r12, r8			/* r30 = new_sop (6..30, even) */
	ext	r27, r15, 14, 0, 0		/* old pkt_len */
	add	r27, r27, r10
	sub	r27, r27, r26			/* r27 = new_pkt_len */

	/* 3. Stage SMAC into FP_SMAC_TMP BEFORE writing new DMAC (pop safety!) */
	bset.0	r22, 6, fp_l2_mangle_smac
	ld.h	r8,  [FP_ETH_IN + 6]
	ld.h	r10, [FP_ETH_IN + 8]
	ld.h	r13, [FP_ETH_IN + 10]
	st.h	r8,  [FP_SMAC_TMP + 0]
	st.h	r10, [FP_SMAC_TMP + 2]
	st.h	r13, [FP_SMAC_TMP + 4]
	jmp.0	fp_l2_stage_dmac

fp_l2_mangle_smac:
	ld.b	r8,  [FP_NATC_OUT + 26]
	movi	r13, PORT_SMAC_TBL
	ins	r13, r8, 3, 0, 3
	nop
	nop
	ld.h	r8,  [r13 + 0]
	ld.h	r10, [r13 + 2]
	ld.h	r26, [r13 + 4]
	st.h	r8,  [FP_SMAC_TMP + 0]
	st.h	r10, [FP_SMAC_TMP + 2]
	st.h	r26, [FP_SMAC_TMP + 4]

fp_l2_stage_dmac:
	bset.0	r22, 5, fp_l2_mangle_dmac
	ld.h	r8,  [FP_ETH_IN + 0]
	ld.h	r10, [FP_ETH_IN + 2]
	ld.h	r13, [FP_ETH_IN + 4]
	jmp.0	fp_l2_write_macs

fp_l2_mangle_dmac:
	ld.h	r8,  [FP_NATC_OUT + 20]
	ld.h	r10, [FP_NATC_OUT + 22]
	ld.h	r13, [FP_NATC_OUT + 24]

fp_l2_write_macs:
	/* Write DMAC (6B) + SMAC (6B) at exact 2B-aligned r12 using 0x34 [rB].
	 * CRITICAL: NEVER use 0x36 [r12 + imm] here because r12 is 0x1012/0x100e/
	 * 0x100a/0x1006/0x1016 (non-8B aligned) and GEN4 0x36 masks rB[2:0] to 0! */
	addi	r26, r12, 2			/* ptr + 2 */
	nop
	st.h	r8,  [r12]			/* DMAC[0..1] @ +0 */
	addi	r12, r12, 4			/* ptr + 4 */
	st.h	r10, [r26]			/* DMAC[2..3] @ +2 */
	addi	r26, r26, 4			/* ptr + 6 */
	ld.h	r8,  [FP_SMAC_TMP + 0]
	st.h	r13, [r12]			/* DMAC[4..5] @ +4 */
	addi	r12, r12, 4			/* ptr + 8 */
	ld.h	r10, [FP_SMAC_TMP + 2]
	st.h	r8,  [r26]			/* SMAC[0..1] @ +6 */
	addi	r26, r26, 4			/* ptr + 10 */
	ld.h	r13, [FP_SMAC_TMP + 4]
	st.h	r10, [r12]			/* SMAC[2..3] @ +8 */
	addi	r12, r12, 4			/* ptr + 12 = EtherType write cursor */
	nop
	st.h	r13, [r26]			/* SMAC[4..5] @ +10 */

	/* 4. Load ENCAP_TBL[encap_idx] -> r26 = (vid << 16) | sid */
	ld.b	r8,  [FP_NATC_OUT + 27]		/* res.data[31] = encap_idx (0..15) */
	movi	r13, ENCAP_TBL_OFF
	ins	r13, r8, 4, 0, 2		/* ENCAP_TBL + (encap_idx & 0xf) * 4 */
	nop
	nop
	ld.w	r26, [r13]			/* r26 = (vid << 16) | sid */
	nop

	/* 5. Write optional 802.1Q VLAN tag (4B) using exact 0x34 [r12] */
	cbz.0	r21, fp_l2_chk_write_pppoe
	bset.0	r22, 1, fp_l2_use_push_vid
	ld.w	r10, [FP_SCRATCH_INTCI]
	jmp.0	fp_l2_emit_vlan
fp_l2_use_push_vid:
	ext	r10, r26, 16, 16, 0		/* vid */
fp_l2_emit_vlan:
	movi	r8,  ETH_P_8021Q
	st.h	r8,  [r12]
	addi	r12, r12, 2
	nop
	nop
	st.h	r10, [r12]
	addi	r12, r12, 2
	nop
	nop

fp_l2_chk_write_pppoe:
	/* 6. Write optional PPPoE Session header (8B) or plain EtherType (2B) */
	cbz.0	r23, fp_l2_emit_ethertype
	/* Compute RFC 2516 PPPoE length = IP_len + 2 from [r31] (l3_ptr) via exact 0x30 [rB] */
	bset.0	r14, 2, fp_l2_pppoe_v6
	addi	r8,  r31, 2			/* IPv4 tot_len ptr */
	movi	r13, PPP_IP
	nop
	ld.h	r10, [r8]			/* IPv4 tot_len */
	nop
	addi	r10, r10, 2			/* ppp_len = tot_len + 2 */
	jmp.0	fp_l2_emit_pppoe
fp_l2_pppoe_v6:
	addi	r8,  r31, 4			/* IPv6 payload_len ptr */
	movi	r13, PPP_IPV6
	nop
	ld.h	r10, [r8]			/* IPv6 payload_len */
	nop
	addi	r10, r10, 42			/* ppp_len = 40 + payload_len + 2 */
fp_l2_emit_pppoe:
	movi	r8,  ETH_P_PPP_SES
	st.h	r8,  [r12]
	addi	r12, r12, 2
	movi	r8,  PPPOE_VER_TYPE_CODE
	nop
	st.h	r8,  [r12]
	addi	r12, r12, 2
	ext	r8,  r26, 16, 0, 0		/* pppoe_sid */
	nop
	st.h	r8,  [r12]
	addi	r12, r12, 2
	nop
	nop
	st.h	r10, [r12]			/* ppp_len */
	addi	r12, r12, 2
	nop
	nop
	st.h	r13, [r12]			/* 0x0021 or 0x0057 */
	jmp.0	fp_l2_stats

fp_l2_emit_ethertype:
	movi	r8,  ETH_P_IP
	bclr.0	r14, 2, fp_l2_store_et
	movi	r8,  ETH_P_IPV6
fp_l2_store_et:
	st.h	r8,  [r12]

fp_l2_stats:
	/* 7. Increment VLAN / PPPoE hardware counters when applicable */
	ext	r8,  r14, 1, 0, 0		/* in_vlan */
	or	r8,  r8,  r21			/* in_vlan | out_has_vlan */
	cbz.0	r8,  fp_l2_stat_pppoe
	ld.w	r10, [FP_STAT_VLAN_OFF]
	nop
	addi	r10, r10, 1
	st.w	r10, [FP_STAT_VLAN_OFF]
fp_l2_stat_pppoe:
	ext	r8,  r14, 1, 1, 0		/* in_pppoe */
	or	r8,  r8,  r23			/* in_pppoe | out_has_pppoe */
	cbz.0	r8,  fp_l2_dma_wb
	ld.w	r10, [FP_STAT_PPPOE_OFF]
	nop
	addi	r10, r10, 1
	st.w	r10, [FP_STAT_PPPOE_OFF]

fp_l2_dma_wb:
	/* 8. Single 8B-aligned PSRAM Writeback (sop=0, len=88 IPv4 / 56 IPv6) */
	movi	r8,  FP_BLK0_BUF
	bset.0	r14, 2, fp_l2_wb_v6
	.nop	2				/* silicon hazard: separate .0 branch from sync dma_wr */
	dma_wr.imm r8, r25, mode=2, len=88, flags=0x17
	nop
	nop
	jmp.0	fp_l2_set_sop
	.nop	2
fp_l2_wb_v6:
	dma_wr.imm r8, r25, mode=2, len=56, flags=0x17
	nop
	nop

fp_l2_set_sop:
	/* Encode new_sop (r30) into r25[25:18] for BBH_TX PD */
	ins	r25, r30, 8, 0, 18

/* Shared BBH_TX forward & accounting:
 * r25 = (new_sop << 18) | bn0_first, r27 = new_pkt_len, r28 = hit_stat_off, r29 = port */
fp_tx_emit:
	/* Clear per-packet TCAM state before fastpath exit so no stale verdict leaks */
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	cmpi	r29, 8
	bhs.0	fp_tx_emit_wfo
	ld.w	r8,  [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, fp_tx_emit_direct
	bclr.0	r8,  1, fp_tx_emit_direct

	/* 2-Core Parallel Pipeline: async 16B PD -> Coherent DDR IPC Arena +0x7000
	 * (7 ports x 64 slots x 16B) + async 4B seq doorbell at +0x8fc8.
	 * Uses Win0 DDR (BIU port 2) with ZERO peer-Runner UBUS4 SRAM accesses! */
	ext	r22, r15, 21, 0, 0		/* nblk[20:14] | old_pkt_len */
	ins	r22, r27, 14, 0, 0		/* overwrite pkt_len with new_pkt_len */
	ori	r22, r22, 0x80000000		/* W1 (non-zero owner, written LAST @ +12) */
	ext	r12, r18, 18, 0, 0
	ori	r12, r12, 0x40000000		/* W2 (always bit30=1 @ +0) */
	ori	r13, r25, 0x40000000		/* W3 (always bit30=1 @ +4) */
	movi	r14, 0				/* W0_meta = 0 for LAN */
	cmpi	r29, 6
	bne.0	fp_c1_pd_lan
	ld.w	r14, [FP_SCRATCH_TCONT]		/* W0_meta = tcont_q (0..39) */
	ld.w	r8,  [FP_SCRATCH_WFLOW]		/* wan_flow (0..255) */
	nop
	ins	r12, r8,  8,  0, 18		/* W2[25:18] = wan_flow, W2[26]=0 (WAN) */
fp_c1_pd_lan:
	st.w	r12, [FP_TXQ_DESC_BUF + 0]
	st.w	r13, [FP_TXQ_DESC_BUF + 4]
	st.w	r14, [FP_TXQ_DESC_BUF + 8]
	st.w	r22, [FP_TXQ_DESC_BUF + 12]

	movi	r21, FP_TXQ_TAIL_OFF
	add	r21, r21, r29
	ld.w	r8,  [r28]			/* IPv4 or IPv6 hit counter */
	nop
	ld.b	r10, [r21]			/* tail (0..255) */
	addi	r8,  r8,  1
	st.w	r8,  [r28]			/* commit hit counter */
	ld.w	r12, [FP_IPC_DDR_PA]
	movi	r14, 0x7000
	add	r12, r12, r14			/* ipc_ddr_pa + 0x7000 */
	shli	r14, r29, 10			/* port << 10 (64 slots x 16B = 1024B/port) */
	add	r12, r12, r14
	andi	r14, r10, 63
	shli	r14, r14, 4			/* (tail & 63) << 4 */
	add	r12, r12, r14
	movi	r13, 0
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r21]			/* commit FP_TXQ_TAIL[port]++ */
	movi	r8,  FP_TXQ_DESC_BUF
	dma_wr.imm r8, r12, mode=1, len=16, flags=0x00

	/* Publish monotonic 32-bit FP TX enqueue seq to DDR +0x8fc8 */
	ld.w	r10, [FP_C1_DB_SEQ]
	ld.w	r12, [FP_IPC_DDR_PA]
	movi	r14, 0x8fc8
	addi	r10, r10, 1
	st.w	r10, [FP_C1_DB_SEQ]
	add	r12, r12, r14
	movi	r13, 0
	movi	r8,  FP_C1_DB_SEQ
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	fp_tx_c10_tap

/* Downstream NATC -> Wi-Fi 6 WFO Cross-Core Bridge (Core 0 -> Core 3 -> Core 8/9):
 *   Pushes rewritten SBPM PD into Coherent DDR IPC +0xa800 (64 x 16B) after
 *   sync-verifying slot+12 == 0 (100% leak-proof backpressure). Core 3 (sole
 *   SBPM_NEXT owner) allocates FPM Pool 2, linearizes SBPM -> FPM DDR + 32,
 *   frees SBPM in HW, and posts 64B LE32 TXINJ slot to Core 8/9! */
fp_tx_emit_wfo:
	ld.w	r10, [TAP_WFO_DS_TAIL]
	ld.w	r12, [FP_IPC_DDR_PA]
	movi	r14, 0xa800
	andi	r10, r10, 63
	shli	r13, r10, 4
	add	r12, r12, r14
	add	r12, r12, r13			/* r12 = slot_pa */
	addi	r21, r12, 12			/* slot_pa + 12 (owner word W1) */
	movi	r22, 0
	movi	r8,  FP_WFO_SLOT_RD
	dma_rd.imm r8, r21, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [FP_WFO_SLOT_RD]
	nop
	cbnz.0	r8,  fp_txfull_drop		/* ring full -> HW SBPM free, 0 leaks */

	/* Pack 16B WFO_DS descriptor into FP_WFO_DESC_BUF (Beat 1 W1 LAST):
	 *   +0: W2 = BIT31 | (radio_id<<28) | (ifidx<<20) | (fr_slot<<16) | last_bn
	 *   +4: W3 = BIT30 | (new_sop<<18) | first_bn
	 *   +8: W0 = (nblk<<16)
	 *  +12: W1 = BIT31 | (new_pkt_len & 0x3fff) */
	ld.b	r14, [FP_NATC_OUT + 27]		/* res.data[31]: [7:4]=ifidx, [3:0]=fr_slot */
	subi	r21, r29, 8			/* radio_id: 0 or 1 */
	ext	r22, r18, 14, 0, 0		/* last_bn (14b) */
	ori	r22, r22, 0x80000000		/* Beat 0 non-zero guard */
	ins	r22, r21, 1,  0, 28		/* radio_id -> [28] */
	ext	r8,  r14, 4,  4, 0		/* ifidx (0..15) */
	ins	r22, r8,  4,  0, 20		/* ifidx -> [23:20] */
	ext	r8,  r14, 4,  0, 0		/* fr_slot (0..15) */
	ins	r22, r8,  4,  0, 16		/* fr_slot -> [19:16] */
	ori	r21, r25, 0x40000000		/* W3 = BIT30 | (new_sop<<18) | first_bn */
	ext	r14, r15, 7,  14, 0		/* nblk (7b) */
	shli	r14, r14, 16			/* W0 = nblk << 16 */
	ext	r8,  r27, 14, 0, 0		/* new_pkt_len (14b) */
	ori	r8,  r8,  0x80000000		/* W1 = BIT31 | new_pkt_len */
	st.w	r22, [FP_WFO_DESC_BUF + 0]
	st.w	r21, [FP_WFO_DESC_BUF + 4]
	st.w	r14, [FP_WFO_DESC_BUF + 8]
	st.w	r8,  [FP_WFO_DESC_BUF + 12]

	addi	r10, r10, 1
	andi	r10, r10, 63
	st.w	r10, [TAP_WFO_DS_TAIL]
	movi	r13, 0
	movi	r8,  FP_WFO_DESC_BUF
	dma_wr.imm r8, r12, mode=1, len=16, flags=0x00

	ld.w	r8,  [r28]
	ld.w	r9,  [FP_STAT_WFO_DS]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [r28]
	st.w	r9,  [FP_STAT_WFO_DS]
	jmp.0	fp_tx_c10_tap

fp_tx_emit_direct:
	mov	r22, r15
	movi	r14, 0
	ext	r15, r22, 21, 0, 0		/* nblk[20:14] | old_pkt_len */
	ins	r15, r27, 14, 0, 0		/* overwrite pkt_len with new_pkt_len */
	ori	r15, r15, 0x80000000
	ext	r12, r18, 18, 0, 0
	ori	r12, r12, 0x40000000
	ori	r13, r25, 0x40000000
	cmpi	r29, 6
	beq.0	fp_tx_direct_wan
	/* BCM68580 EMAC -> BB_ID_TX_BBH_n (EMAC0<->BBH4, EMAC4<->BBH0) */
	mov	r10, r29
	cbnz.0	r29, fp_emac_chk4
	movi	r10, 4
	jmp.0	fp_emac_bbid
fp_emac_chk4:
	cmpi	r29, 4
	bne.0	fp_emac_bbid
	movi	r10, 0
fp_emac_bbid:
	shli	r10, r10, 1
	addi	r10, r10, BB_ID_TX_BBH_0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	mov	r15, r22

	movi	r14, FP_TX_CNT_OFF
	add	r14, r14, r29
	ld.w	r12, [r28]			/* IPv4 or IPv6 hit counter (AGU delay 1) */
	ld.w	r13, [FP_STAT_FREED_OFF]	/* HW auto-free count (AGU delay 2) */
	ld.b	r8,  [r14]
	addi	r12, r12, 1
	addi	r13, r13, 1
	addi	r8,  r8,  1
	st.w	r12, [r28]
	st.w	r13, [FP_STAT_FREED_OFF]
	st.b	r8,  [r14]
	jmp.0	fp_tx_c10_tap

fp_tx_direct_wan:
	ld.w	r21, [FP_SCRATCH_TCONT]		/* tcont_q (0..39) */
	ld.w	r8,  [FP_SCRATCH_WFLOW]		/* wan_flow (0..255) */
	ld.b	r23, [PON_TX_CFG_OFF + 3]	/* pon_mode: 3=EPON1G, 4=EPON10G (preserve r9/r11!) */
	ins	r12, r8,  8,  0, 18		/* W2[25:18] = wan_flow, W2[26]=0 (WAN) */
	movi	r10, 0x2e			/* BB_ID_TX_PON_ETH_PD */
	ins	r10, r21, 6,  0, 6		/* 0x2e | (tcont_q << 6) */
	movi	r14, 0
	cmpi	r23, 3
	blo.0	fp_tx_direct_wan_pd
	ori	r8,  r10, 1			/* 0x2f | (tcont_q << 6) = BB_ID_TX_PON_ETH_STAT */
	mov	r26, r15			/* save full PD W1 (preserve r9/r11!) */
	ext	r15, r15, 14, 0, 0
	cmpi	r23, 4
	beq.0	fp_tx_direct_wan_ghost
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x01
fp_tx_direct_wan_ghost:
	addi	r15, r15, 24			/* +4 FCS +20 EPON overhead = exact EPN L1S bytes */
	ori	r15, r15, 0x80000000		/* Ghost Report valid bit 31 */
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x04
	mov	r15, r26			/* restore full PD W1 */
fp_tx_direct_wan_pd:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	mov	r15, r22

	movi	r14, WAN_FP_TX_CNT_OFF
	add	r14, r14, r21
	ld.w	r12, [r28]			/* hit counter (AGU delay 1) */
	ld.w	r13, [FP_STAT_FREED_OFF]	/* HW auto-free count (AGU delay 2) */
	ld.b	r8,  [r14]			/* wan_fp_cnt */
	addi	r12, r12, 1
	addi	r13, r13, 1
	addi	r8,  r8,  1
	andi	r8,  r8,  0xff
	st.w	r12, [r28]
	st.w	r13, [FP_STAT_FREED_OFF]
	st.b	r8,  [r14]
	ld.b	r12, [FP_TX_CNT_OFF + 6]
	nop
	addi	r12, r12, 1
	st.b	r12, [FP_TX_CNT_OFF + 6]

fp_tx_c10_tap:
	/* Optional non-blocking Core 10 10G fastpath hit tap (eth3/pon0 when BIT(10) set) */
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	nop
	bclr.0	r10, 10, fp_tx_c10_skip
	movi	r14, 1				/* is_fp_hit = 1 */
	call	fp_tap_c10_10g
	nop
	nop
fp_tx_c10_skip:
	jmp.0	rx_dsptchr_done

/* -------------------------------------------------------------------------
 * Helper Subroutine: fp_drain_port (ports 0..5 LAN, port 6 PON WAN)
 * BCM68580 BBH_TX (BBH_TX_SBPMCFG=0x0c02) hardware auto-frees every transmitted
 * SBPM chain on completion -> just return current LAN hw_seq (r27) and r26 = 0!
 * ------------------------------------------------------------------------- */
fp_drain_port:
	shli	r12, r29, 3			/* 8B stride per EMAC (0x1b00 + port*8) */
	movi	r8,  TX_SEQ_CTR_OFF
	add	r8,  r8,  r12
	nop
	nop
	ld.b	r27, [r8]
	movi	r26, 0
	ret
	.nop	2
	.nop	2

/* Slowpath & drop diagnostic counters */
fp_miss_slow:
	ld.w	r8,  [FP_STAT_MISS_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_MISS_OFF]
	jmp.0	fp_slow_drain

fp_v6_miss_slow:
	ld.w	r8,  [FP_STAT_V6_MISS_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_V6_MISS_OFF]
	jmp.0	fp_slow_drain

fp_fakeip_slow:
	ld.w	r8,  [FP_STAT_FAKEIP_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_FAKEIP_OFF]
	jmp.0	fp_slow_drain

fp_nonip_slow_nodma:
	st.w	r0,  [TAP_INNER_ET]
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	ld.w	r8,  [FP_STAT_NONIP_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_NONIP_OFF]
	jmp.0	fp_slow_drain_notap

fp_short_slow:
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]

fp_nonip_slow:
	ld.w	r8,  [FP_STAT_NONIP_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_NONIP_OFF]
	jmp.0	fp_slow_drain

fp_quic_hw_drop:
	ld.w	r8,  [FP_STAT_QUIC_DROP_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_QUIC_DROP_OFF]
	jmp.0	fp_drop_sbpm_done

fp_txfull_drop:
	ld.w	r8,  [FP_STAT_TXFULL_OFF]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [FP_STAT_TXFULL_OFF]

fp_drop_sbpm_done:
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	ext	r13, r19, 14, 0, 0
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8,  6,  0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8,  r12, b14=0, b13=1, cmd=0x06
	jmp.0	rx_dsptchr_done

fp_slow_drain:
	/* If TCAM QOS_CLASSIFY remarked IPv4 DSCP, write modified L3 header to PSRAM */
	ld.w	r10, [FP_TCAM_DSCP_DIRTY]
	nop
	cbz.0	r10, fp_slow_dscp_clean
	st.w	r0,  [FP_TCAM_DSCP_DIRTY]
	ext	r25, r19, 14, 0, 0
	movi	r8,  FP_BLK0_BUF
	dma_wr.imm r8, r25, mode=2, len=56, flags=0x17
	nop
	nop

fp_slow_dscp_clean:
	/* Zero-CPU Inter-Core Taps -> Core 5 (14-Check DoS Shield) & Core 6 (M2U/Tunnel) */
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	nop
	andi	r12, r10, 0x60			/* bits 5 | 6 */
	cbz.0	r12, fp_slow_drain_notap
	call	fp_tap_c5_c6
	nop
	nop

fp_slow_drain_notap:
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	nop
	bset.0	r10, 1, fp_slow_skip_drain
	ld.b	r29, [FP_DRAIN_RR_OFF]
	nop
	call	fp_drain_port
	nop
	nop
	addi	r29, r29, 1
	cmpi	r29, 7
	blo.0	fp_rr_store
	movi	r29, 0
fp_rr_store:
	st.b	r29, [FP_DRAIN_RR_OFF]
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	nop

fp_slow_skip_drain:
	/* Optional non-blocking Core 10 10G slowpath tap (eth3/pon0 when BIT(10) set) */
	bclr.0	r10, 10, fp_slow_skip_c10
	movi	r14, 0				/* is_fp_hit = 0 (slowpath) */
	call	fp_tap_c10_10g
	nop
	nop
fp_slow_skip_c10:
	/* Hardware 4-Quad Symmetric RSS Host RX Handoff -> Core 3 (Q0..Q3 -> Cores 3/7/11/15) */
	bset.0	r10, 3, fp_c3_rx_handoff
	jmp.0	rx_slowpath

/* -------------------------------------------------------------------------
 * Inter-Core Hardware Subroutines (0% ARM CPU, Direct VPB dma_wr mode=1)
 * Preserves: r4, r9, r11, r15, r16, r17, r18, r19, r20, r22, r24, r25
 * ------------------------------------------------------------------------- */
fp_tap_c4_fdb:
	/* Pack 16B L2 event into TAP_DESC_BUF:
	 *   +0: (1<<31) | (src_port<<24) | (vid<<12) | (pkt_len & 0xfff)
	 *   +4..+9 : DMAC[0..5], +10..+15: SMAC[0..5] */
	ld.h	r12, [FP_ETH_IN + 12]
	movi	r13, 1				/* default VID = 1 */
	movi	r14, ETH_P_8021Q
	cmp	r12, r14
	bne.0	c4_vid_ok
	ld.h	r13, [FP_ETH_IN + 14]
	nop
	movi	r14, 0x0fff
	and	r13, r13, r14
c4_vid_ok:
	movi.hi.z r12, 0x8000
	ins	r12, r20, 5, 3, 24		/* src_port */
	ins	r12, r13, 12, 0, 12		/* vid */
	ins	r12, r22, 12, 0, 0		/* pkt_len */
	st.w	r12, [TAP_DESC_BUF + 0]

	ld.h	r12, [FP_ETH_IN + 0]
	ld.h	r13, [FP_ETH_IN + 2]
	ld.h	r14, [FP_ETH_IN + 4]
	st.h	r12, [TAP_DESC_BUF + 4]
	st.h	r13, [TAP_DESC_BUF + 6]
	st.h	r14, [TAP_DESC_BUF + 8]
	ld.h	r12, [FP_ETH_IN + 6]
	ld.h	r13, [FP_ETH_IN + 8]
	ld.h	r14, [FP_ETH_IN + 10]
	st.h	r12, [TAP_DESC_BUF + 10]
	st.h	r13, [TAP_DESC_BUF + 12]
	st.h	r14, [TAP_DESC_BUF + 14]

	/* Compute Core 4 DDR IPC slot: ipc_ddr_pa + 0xa400 + (tail << 4) */
	ld.w	r12, [FP_IPC_DDR_PA]
	ld.w	r10, [TAP_C4_TAIL]
	cbz.0	r12, fp_c4_ret
	movi	r14, 0xa400
	add	r12, r12, r14
	shli	r14, r10, 4
	add	r12, r12, r14
	movi	r13, 0
	addi	r10, r10, 1
	andi	r10, r10, 63
	st.w	r10, [TAP_C4_TAIL]
	movi	r10, TAP_DESC_BUF
	dma_wr.imm r10, r12, mode=1, len=16, flags=0x00
fp_c4_ret:
	ret
	.nop	2

fp_tap_c5_c6:
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, c56_done
	/* Stage 64B header snapshot in TAP_DESC_BUF:
	 *   +0: (1<<31) | (src_port<<24) | (pkt_len & 0xfff)
	 *   +4: (in_ext<<16) | inner_et
	 *   +8..+63: 56B raw L3+L4 header from [l3_ptr + 0..55] */
	ld.w	r21, [FP_SCRATCH_L3PTR]
	ld.w	r26, [FP_SCRATCH_INEXT]
	ld.w	r27, [TAP_INNER_ET]
	ext	r22, r15, 14, 0, 0		/* pkt_len */
	movi.hi.z r12, 0x8000
	ins	r12, r20, 5, 3, 24
	ins	r12, r22, 12, 0, 0
	st.w	r12, [TAP_DESC_BUF + 0]
	ins	r27, r26, 16, 0, 16
	st.w	r27, [TAP_DESC_BUF + 4]

	/* Copy 56B (14 x 4B words) from [r21] -> [TAP_DESC_BUF + 8..63].
	 * MUST use 0x30/0x34 [rB] (NOT 0x32/0x36 [rB+0]) because GEN4 0x32/0x36
	 * masks rB[2:0] to 8B boundaries and would drop every odd 4B word! */
	movi	r28, TAP_DESC_BUF + 8
	movi	r29, 14
	nop
c56_copy_loop:
	ld.w	r12, [r21]
	addi	r21, r21, 4
	nop
	st.w	r12, [r28]
	addi	r28, r28, 4
	subi	r29, r29, 1
	cbnz.0	r29, c56_copy_loop

	/* Dispatch to Core 5 (dos_shield) via DDR IPC +0x9000 if bit 5 set */
	bclr.0	r10, 5, c56_chk_c6
	ld.w	r12, [FP_IPC_DDR_PA]
	ld.w	r14, [TAP_C5_TAIL]
	movi	r28, 0x9000
	add	r12, r12, r28
	shli	r28, r14, 6			/* tail * 64 */
	add	r12, r12, r28
	movi	r13, 0
	addi	r14, r14, 1
	andi	r14, r14, 31
	st.w	r14, [TAP_C5_TAIL]
	movi	r14, TAP_DESC_BUF
	dma_wr.imm r14, r12, mode=1, len=64, flags=0x00

c56_chk_c6:
	/* Dispatch to Core 6 (m2u_tunnel) if bit 6 set AND multicast/IGMP/VXLAN/GRE/6in4 */
	bclr.0	r10, 6, c56_done
	ld.b	r12, [FP_ETH_IN + 0]		/* DMAC[0] */
	ld.h	r13, [FP_ETH_IN + 0]		/* DMAC[0..1] */
	andi	r14, r12, 1
	cbz.0	r14, c56_chk_tunnel		/* unicast -> check VXLAN/GRE/6in4 */
	movi	r14, 0xffff
	cmp	r13, r14
	bne.0	c56_send_c6			/* non-broadcast multicast! */
	ld.w	r13, [FP_ETH_IN + 2]
	movi.hi.z r14, 0xffff
	movi.lo   r14, 0xffff
	cmp	r13, r14
	bne.0	c56_send_c6			/* non-broadcast multicast! */
	jmp.0	c56_done			/* pure broadcast ff:ff:ff:ff:ff:ff */

c56_chk_tunnel:
	ext	r12, r27, 16, 0, 0		/* inner_et */
	movi	r14, ETH_P_IP
	cmp	r12, r14
	bne.0	c56_done
	ld.b	r12, [TAP_DESC_BUF + 17]	/* IPv4 proto (+8 + 9) */
	nop
	cmpi	r12, 2				/* IGMP */
	beq.0	c56_send_c6
	cmpi	r12, 47				/* GRE */
	beq.0	c56_send_c6
	cmpi	r12, 41				/* IPv6-in-IPv4 / MAP-T */
	beq.0	c56_send_c6
	cmpi	r12, IPPROTO_UDP
	bne.0	c56_done
	ld.h	r13, [TAP_DESC_BUF + 30]	/* UDP dport (+8 + 20 + 2) */
	movi	r14, 4789			/* VXLAN */
	cmp	r13, r14
	bne.0	c56_done

c56_send_c6:
	ld.w	r12, [FP_IPC_DDR_PA]
	ld.w	r14, [TAP_C6_TAIL]
	movi	r28, 0x9800
	add	r12, r12, r28
	shli	r28, r14, 6			/* tail * 64 */
	add	r12, r12, r28
	movi	r13, 0
	addi	r14, r14, 1
	andi	r14, r14, 31
	st.w	r14, [TAP_C6_TAIL]
	movi	r14, TAP_DESC_BUF
	dma_wr.imm r14, r12, mode=1, len=64, flags=0x00

c56_done:
	ret
	.nop	2

/* Hand off slowpath Host RX PD to Core 3 (Quad 0, SOLE owner of SBPM_NEXT!)
 * across 4 dedicated 64x16B Coherent DDR IPC ingress rings (ZERO peer-SRAM stalls!):
 *   Q0 (Core 3  -> CPU0): ipc_ddr_pa + 0x0000  (always active when BIT(3) set)
 *   Q1 (Core 7  -> CPU1): ipc_ddr_pa + 0x0400  (active when BIT(7) set)
 *   Q2 (Core 11 -> CPU2): ipc_ddr_pa + 0x0800  (active when BIT(11) set)
 *   Q3 (Core 15 -> CPU3): ipc_ddr_pa + 0x0c00  (active when BIT(15) set)
 * 2-bit symmetric flow hash: h = fold2(sip ^ dip ^ sport ^ dport ^ smac ^ dmac). */
fp_c3_rx_handoff:
	movi	r30, 0				/* default Q0 (Core 3 / CPU 0) */
	movi	r12, 0x8880			/* BIT(7) | BIT(11) | BIT(15) */
	and	r12, r10, r12
	cbz.0	r12, fp_rss_chosen		/* no RSS peer active -> Q0 */

fp_rss_hash:
	ld.w	r8,  [TAP_INNER_ET]
	ld.w	r21, [FP_SCRATCH_L3PTR]		/* 4B-aligned: 0x1020/0x1024/0x1028/0x102c */
	cbz.0	r8,  fp_rss_chosen		/* nodma / invalid -> Q0 */

	/* Compute symmetric MAC hash: r28 = (dmac0^smac0) | ((dmac1^smac1)<<16) ^ (dmac2^smac2) */
	ld.h	r26, [FP_ETH_IN + 0]
	ld.h	r27, [FP_ETH_IN + 6]
	ld.h	r12, [FP_ETH_IN + 2]
	ld.h	r13, [FP_ETH_IN + 8]
	xor	r28, r26, r27
	xor	r12, r12, r13
	ld.h	r26, [FP_ETH_IN + 4]
	ld.h	r27, [FP_ETH_IN + 10]
	shli	r12, r12, 16
	or	r28, r28, r12
	xor	r26, r26, r27
	xor	r28, r28, r26

	movi	r12, ETH_P_IP
	cmp	r8,  r12
	beq.0	fp_rss_v4
	movi	r12, ETH_P_IPV6
	cmp	r8,  r12
	beq.0	fp_rss_v6
	jmp.0	fp_rss_chosen			/* Non-IP / ARP -> Q0 */

fp_rss_v4:
	/* MUST use exact 0x30 [rB] (NOT 0x32 [rB+imm] which masks rB[2:0]!) */
	addi	r14, r21, 9			/* IPv4 proto ptr */
	addi	r12, r21, 12			/* saddr4 ptr (4B aligned) */
	addi	r13, r21, 16			/* daddr4 ptr (4B aligned) */
	ld.b	r26, [r21]			/* ver_ihl */
	ld.b	r14, [r14]			/* ip_proto */
	ld.w	r8,  [r12]			/* saddr4 */
	ld.w	r27, [r13]			/* daddr4 */
	movi	r13, 0				/* load-use delay for r27 + init port_xor */
	movi	r25, 0				/* init port_sum */
	xor	r8,  r8,  r27			/* symmetric saddr ^ daddr */
	cmpi	r14, IPPROTO_TCP
	beq.0	fp_rss_v4_l4
	cmpi	r14, IPPROTO_UDP
	bne.0	fp_rss_mix
fp_rss_v4_l4:
	andi	r26, r26, 0x0f			/* ihl in 32b words */
	cmpi	r26, 5
	blo.0	fp_rss_mix
	cmpi	r26, 12
	bhs.0	fp_rss_mix
	shli	r26, r26, 2			/* ihl bytes (20..44) */
	add	r12, r21, r26			/* l4_ptr (4B aligned, inside FP_BLK0_BUF) */
	nop					/* AGU delay 1 */
	nop					/* AGU delay 2 */
	ld.w	r27, [r12]			/* (sport << 16) | dport */
	nop
	ext	r13, r27, 16, 16, 0		/* sport */
	ext	r27, r27, 16, 0,  0		/* dport */
	add	r25, r13, r27			/* symmetric sport + dport */
	xor	r13, r13, r27			/* symmetric sport ^ dport */
	jmp.0	fp_rss_mix

fp_rss_v6:
	addi	r14, r21, 6			/* IPv6 nexthdr ptr */
	addi	r12, r21, 20			/* saddr6[12..15] */
	addi	r13, r21, 36			/* daddr6[12..15] */
	nop
	ld.b	r14, [r14]			/* nexthdr */
	ld.w	r8,  [r12]			/* saddr6 low32 */
	ld.w	r27, [r13]			/* daddr6 low32 */
	movi	r13, 0				/* load-use delay for r27 + init port_xor */
	movi	r25, 0				/* init port_sum */
	xor	r8,  r8,  r27			/* symmetric saddr ^ daddr */
	cmpi	r14, IPPROTO_TCP
	beq.0	fp_rss_v6_l4
	cmpi	r14, IPPROTO_UDP
	bne.0	fp_rss_mix
fp_rss_v6_l4:
	addi	r12, r21, 40			/* l4_ptr (4B aligned) */
	nop
	nop
	ld.w	r27, [r12]			/* (sport << 16) | dport */
	nop
	ext	r13, r27, 16, 16, 0		/* sport */
	ext	r27, r27, 16, 0,  0		/* dport */
	add	r25, r13, r27			/* symmetric sport + dport */
	xor	r13, r13, r27			/* symmetric sport ^ dport */

fp_rss_mix:
	/* Symmetric non-linear avalanche -> 2-bit queue select (0..3) */
	xor	r8,  r8,  r28			/* fold symmetric smac ^ dmac */
	shli	r25, r25, 16
	add	r27, r13, r25			/* (port_sum << 16) + port_xor */
	xor	r8,  r8,  r27
	shli	r14, r14, 8
	xor	r8,  r8,  r14
	rori	r27, r8,  13
	xor	r8,  r8,  r27
	add	r8,  r8,  r13			/* carry propagation breaks XOR linearity */
	rori	r27, r8,  7
	xor	r8,  r8,  r27
	lsri	r27, r8,  16
	xor	r8,  r8,  r27
	lsri	r27, r8,  8
	xor	r8,  r8,  r27
	lsri	r27, r8,  4
	xor	r8,  r8,  r27
	lsri	r27, r8,  2
	xor	r8,  r8,  r27
	andi	r30, r8,  3			/* 0..3 -> Q0(C3), Q1(C7), Q2(C11), Q3(C15) */

	/* Graceful 2-way fallback when only Q0+Q1 (BIT(7)) is active */
	movi	r12, 0x8800			/* BIT(11) | BIT(15) */
	and	r12, r10, r12
	cbnz.0	r12, fp_rss_chosen
	andi	r30, r30, 1

fp_rss_chosen:
	movi	r29, 96				/* bounded backpressure yields (never hang Core 0!) */
fp_c3_retry:
	ld.w	r10, [FP_DISPATCH_MASK_OFF]
	ld.w	r12, [FP_IPC_DDR_PA]
	nop
	cbz.0	r12, rx_slowpath
	bset.0	r10, 3, fp_c3_check_q
	jmp.0	rx_slowpath

fp_c3_check_q:
	/* Select Core 3 DDR IPC ingress ring Q0..Q3 (fold cleanly to Q0 if target Quad bit off) */
	cbz.0	r30, fp_c3_sel_q0
	cmpi	r30, 1
	beq.0	fp_c3_chk_q1
	cmpi	r30, 2
	beq.0	fp_c3_chk_q2
	bset.0	r10, 15, fp_c3_sel_q3
	movi	r30, 0
	jmp.0	fp_c3_sel_q0

fp_c3_chk_q1:
	bset.0	r10, 7, fp_c3_sel_q1
	movi	r30, 0
	jmp.0	fp_c3_sel_q0

fp_c3_chk_q2:
	bset.0	r10, 11, fp_c3_sel_q2
	movi	r30, 0

fp_c3_sel_q0:
	movi	r21, TAP_C3_TAIL
	movi	r27, FP_C3_DESC_BUF
	jmp.0	fp_c3_q_send

fp_c3_sel_q1:
	movi	r21, TAP_C7_TAIL
	movi	r27, FP_C7_DESC_BUF
	addi	r12, r12, 0x0400
	jmp.0	fp_c3_q_send

fp_c3_sel_q2:
	movi	r21, TAP_C11_TAIL
	movi	r27, FP_C11_DESC_BUF
	addi	r12, r12, 0x0800
	jmp.0	fp_c3_q_send

fp_c3_sel_q3:
	movi	r21, TAP_C15_TAIL
	movi	r27, FP_C15_DESC_BUF
	addi	r12, r12, 0x0c00

fp_c3_q_send:
	nop					/* 2-cycle AGU delay on r21 from fp_c3_sel_q0 */
	ld.w	r26, [r21]
	nop
	shli	r14, r26, 4			/* tail * 16 (64 slots = 1,024B) */
	add	r12, r12, r14
	mov	r28, r12			/* save slot base phys addr */
	addi	r12, r12, 12			/* slot + 12 (owner/len word) */
	movi	r13, 0
	movi	r8,  TAP_C3_RD_BUF
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8, [TAP_C3_RD_BUF]
	nop
	cbnz.0	r8, fp_c3_q_wait

	/* Stage 16B RX PD into dedicated 16B-aligned [r27] buffer */
	movi	r8,  0
	movi	r14, 0
	movi	r22, 0
	movi	r23, 0
	ins	r8,  r19, 18, 0, 14		/* W0[31:14] = first_bn */
	ins	r14, r15, 14, 0, 2		/* W1[15:2]  = pkt_len (written LAST @ +12!) */
	ins	r22, r4,  1,  0, 31		/* W2[31]    = valid */
	ins	r22, r20, 5,  3, 25		/* W2[29:25] = src_port (0..6) */
	ld.w	r13, [FP_TCAM_VERDICT_W2]
	st.w	r0,  [FP_TCAM_VERDICT_W2]
	or	r22, r22, r13
	bset.0	r18, 26, fp_c3_q_lan
	ins	r23, r4,  1, 0,  31		/* W3[31]    = 1 (is_wan_meta) */
	ins	r23, r15, 1, 21, 27		/* W3[27]    = W1[21] (ploam) */
	ins	r23, r18, 8, 18, 18		/* W3[25:18] = wan_flow */
	ins	r23, r20, 1, 1,  0		/* W3[0]     = exception (OMCI) */
fp_c3_q_lan:
	st.w	r8,  [r27 + 0]
	st.w	r22, [r27 + 4]
	st.w	r23, [r27 + 8]
	st.w	r14, [r27 + 12]

	mov	r12, r28
	movi	r13, 0
	addi	r26, r26, 1
	andi	r26, r26, 63
	st.w	r26, [r21]
	mov	r8,  r27
	dma_wr.imm r8, r12, mode=1, len=16, flags=0x00
	jmp.0	rx_dsptchr_done

fp_c3_q_wait:
	cbz.0	r30, fp_c3_wait
	cmpi	r30, 1
	beq.0	fp_c7_wait
	cmpi	r30, 2
	beq.0	fp_c11_wait

fp_c15_wait:
	movi	r8,  RX_IRQ3_ITR_VAL_OFF
	jmp.0	fp_rx_wait_common

fp_c11_wait:
	movi	r8,  RX_IRQ2_ITR_VAL_OFF
	jmp.0	fp_rx_wait_common

fp_c7_wait:
	movi	r8,  RX_IRQ1_ITR_VAL_OFF
	jmp.0	fp_rx_wait_common

fp_c3_wait:
	movi	r8,  RX_IRQ_ITR_VAL_OFF

fp_rx_wait_common:
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	cbz.0	r29, fp_drop_sbpm_done		/* bounded tail-drop: ZERO leak, ZERO Core 0 hang */
	subi	r29, r29, 1
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep fp_c3_retry, 6
	nop
	nop

/* -------------------------------------------------------------------------
 * Non-Blocking Async Core 10 (fp_10g_dual) 10G Telemetry Tap (eth3 + pon0)
 * Core 10 (Quad 2 Core 2): DDR IPC ring ipc_ddr_pa + 0xa000 (64x16B)
 * Inputs  : r14 = is_fp_hit (1=NATC hit, 0=slowpath), r15[13:0] = pkt_len,
 *           r20[7:3] = src_port (4=eth3, 6=pon0)
 * Clobbers: r8, r12, r13, r14, r26, r27 (preserves r10 & all RX live regs)
 * ------------------------------------------------------------------------- */
fp_tap_c10_10g:
	ld.w	r12, [FP_IPC_DDR_PA]
	ext	r8,  r20, 5, 3, 0		/* src_port (0..6) */
	cbz.0	r12, fp_c10_ret
	cmpi	r8,  4				/* eth3 (LPORT 4 / BBH 0) */
	beq.0	fp_c10_port_ok
	cmpi	r8,  6				/* pon0 (WAN BBH 8) */
	bne.0	fp_c10_ret
fp_c10_port_ok:
	ext	r26, r15, 14, 0, 0		/* pkt_len (14b) */
	ld.w	r12, [TAP_INNER_ET]
	movi	r27, 0
	ins	r27, r8,  5,  0, 24		/* W0[28:24] = src_port */
	ins	r27, r12, 16, 0, 0		/* W0[15:0]  = inner_et */
	st.w	r27, [FP_C10_DESC_BUF + 0]
	st.w	r26, [FP_C10_DESC_BUF + 4]	/* W1 = pkt_len */
	st.w	r0,  [FP_C10_DESC_BUF + 8]	/* W2 = 0 */
	movi.hi.z r27, 0x8000			/* W3[31] = 1 (valid owner, written LAST!) */
	ins	r27, r14, 1,  0, 30		/* W3[30] = is_fp_hit */
	ins	r27, r8,  5,  0, 24		/* W3[28:24] = src_port */
	ins	r27, r26, 14, 0, 0		/* W3[13:0]  = pkt_len */
	st.w	r27, [FP_C10_DESC_BUF + 12]

	/* Async 16B DMA write -> Core 10 DDR IPC ring ipc_ddr_pa + 0xa000 + (tail << 4) */
	ld.w	r12, [FP_IPC_DDR_PA]
	ld.w	r26, [TAP_C10_TAIL]
	movi	r27, 0xa000
	add	r12, r12, r27
	shli	r27, r26, 4
	add	r12, r12, r27
	movi	r13, 0
	addi	r26, r26, 1
	andi	r26, r26, 63
	st.w	r26, [TAP_C10_TAIL]
	movi	r8,  FP_C10_DESC_BUF
	dma_wr.imm r8, r12, mode=1, len=16, flags=0x00
fp_c10_ret:
	ret
	.nop	2

/* -------------------------------------------------------------------------
 * Thread 1 — 64-Slot BBH-Paced Host TX Ring Drainer (0x0c00..0x0fff, 16 B/slot)
 * Paces BBH_TX_LAN PD FIFO (in_flight < 6 per port) directly in Runner SRAM so
 * ARM64 can enqueue all 64 slots (96 KiB) non-blocking with xmit_more batching.
 * ------------------------------------------------------------------------- */
tx_ring_drain:
	cbnz.0	r18, tx_ring_loop
	movi	r18, HOST_TX_RING_BASE
	nop
	nop

tx_ring_loop:
	ld.w	r15, [r18 + 0]
	nop
	cbz.0	r15, tx_ring_sleep
	ld.w	r10, [r18 + 4]			/* egress: 0x20|(port<<6) or 0x2e|(tcont_q<<6) */
	nop
	ext	r20, r10, 6, 0, 0		/* bb_id (BB_ID_TX_BBH_n LAN / 0x2e WAN PON) */
	cmpi	r20, BB_ID_TX_PON_ETH_PD
	beq.0	tx_ring_wan_start
	/* BCM68580 per-port BBH_TX_n: bb_id -> bbh_id -> EMAC (EMAC0<->BBH4 swap) */
	mov	r10, r20			/* queue 0 of per-port BBH_TX_n */
	subi	r19, r20, BB_ID_TX_BBH_0
	lsri	r19, r19, 1
	cbnz.0	r19, tx_ring_emac_chk4
	movi	r19, 4				/* BBH0 -> EMAC4 (10G BCM84891L) */
	jmp.0	tx_ring_emac_ok
tx_ring_emac_chk4:
	cmpi	r19, 4
	bne.0	tx_ring_emac_ok
	movi	r19, 0				/* BBH4 -> EMAC0 (1G QEGPHY) */
tx_ring_emac_ok:
	movi	r24, 0x8000			/* bounded wait if link drops (~650 us) */

tx_ring_pace:
	movi	r20, TX_SEQ_CTR_OFF
	shli	r14, r19, 3			/* 8B stride per EMAC (0x1b00 + port*8) */
	movi	r21, HOST_TX_CNT_OFF
	movi	r22, FP_TX_CNT_OFF
	add	r20, r20, r14
	add	r21, r21, r19
	add	r22, r22, r19
	nop					/* AGU 2-cyc delay */
	nop
	ld.b	r20, [r20]			/* hw_seq */
	ld.b	r23, [r21]			/* host_cnt (r21 keeps ptr) */
	ld.b	r22, [r22]			/* fp_cnt */
	nop
	add	r14, r23, r22
	sub	r14, r14, r20
	andi	r14, r14, 0xff			/* in_flight = (host+fp-hw)&0xff */
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r14, 7, tx_ring_resync
	cmpi	r14, 6
	blo.0	tx_ring_send

	/* BBH_TX PD FIFO has 6 in-flight: yield cooperatively to Thr 0 RX */
	cbz.0	r24, tx_ring_sleep		/* link-down guard -> wakeable mode 7 */
	subi	r24, r24, 1
	call	tx_pace_yield			/* 2 delay slots -> PC_RET = jmp */
	nop
	nop
	jmp.0	tx_ring_pace

tx_ring_wan_start:
	ext	r19, r10, 6, 6, 0		/* r19 = tcont_q (0..39) */
	movi	r24, 0x8000

tx_ring_wan_pace:
	movi	r20, WAN_TX_SEQ_CTR_OFF
	movi	r21, WAN_HOST_TX_CNT_OFF
	movi	r22, WAN_FP_TX_CNT_OFF
	add	r20, r20, r19
	add	r21, r21, r19
	add	r22, r22, r19
	nop
	nop
	ld.b	r20, [r20]			/* wan hw_seq */
	ld.b	r23, [r21]			/* wan host_cnt (r21 keeps ptr) */
	ld.b	r22, [r22]			/* wan fp_cnt */
	nop
	add	r14, r23, r22
	sub	r14, r14, r20
	andi	r14, r14, 0xff
	nop
	bset.0	r14, 7, tx_ring_resync
	cmpi	r14, 6
	blo.0	tx_ring_send

	cbz.0	r24, tx_ring_sleep
	subi	r24, r24, 1
	call	tx_pace_yield
	nop
	nop
	jmp.0	tx_ring_wan_pace

tx_ring_resync:
	sub	r23, r20, r22
	andi	r23, r23, 0xff

tx_ring_send:
	addi	r23, r23, 1
	andi	r23, r23, 0xff
	st.b	r23, [r21]			/* commit HOST_TX_CNT[p] or WAN_HOST_TX_CNT[q]++ */
	ld.d	r12, [r18 + 8]			/* W2 (r12), W3 (r13) */
	movi	r14, 0				/* W0 = 0 (r14:r15 = W0:W1) */
	ext	r20, r10, 6, 0, 0
	cmpi	r20, BB_ID_TX_PON_ETH_PD
	bne.0	tx_ring_send_pd
	ld.b	r22, [PON_TX_CFG_OFF + 3]
	nop
	cmpi	r22, 3
	blo.0	tx_ring_send_pd
	ori	r20, r10, 1			/* 0x2f | (tcont_q << 6) = BB_ID_TX_PON_ETH_STAT */
	mov	r24, r15			/* save full PD W1 */
	ext	r15, r15, 14, 0, 0
	cmpi	r22, 4
	beq.0	tx_ring_send_epon_ghost
	bb_msg	r0,  r20, r14, b14=0, b13=1, cmd=0x01
tx_ring_send_epon_ghost:
	addi	r15, r15, 24			/* +4 FCS +20 EPON overhead = exact EPN L1S bytes */
	ori	r15, r15, 0x80000000		/* Ghost Report valid bit 31 */
	bb_msg	r0,  r20, r14, b14=0, b13=1, cmd=0x04
	mov	r15, r24			/* restore full PD W1 */
tx_ring_send_pd:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	st.w	r0,  [r18 + 0]			/* release slot to ARM64 */
	addi	r18, r18, 16
	movi	r14, HOST_TX_RING_MASK
	and	r18, r18, r14
	movi	r14, HOST_TX_RING_BASE
	or	r18, r18, r14
	st.w	r18, [TX_RING_CONS_OFF]
	nop
	jmp.0	tx_ring_loop

tx_pace_yield:
	ret.yield
	.nop	2

tx_ring_sleep:
	ctx_sleep tx_entry, 7
	.nop	2

/* -------------------------------------------------------------------------
 * Hardware 512x256-bit TCAM (0x82e00000) Ingress Classifier Subroutine
 * Inputs:
 *   r8  = inner_et, r20[7:3] = src_port, r22 = pkt_len, r26 = in_ext,
 *   r27 = in_flags (bit0=vlan, bit1=pppoe), r31 = l3_ptr (4B-aligned)
 * Preserves: r4, r9, r11, r15, r16, r17, r18, r19, r20, r22, r24, r25, r26, r27, r31
 * Returns: r12 = 0 (continue), 1 (HW_DROP), 2 (PROXY_BYPASS -> slowpath)
 *
 * 32-Byte 256-bit Key at FP_TCAM_KEY (0x1180, 64B-aligned):
 *   +0: src_port(1)  +1: ip_proto(1)  +2: dscp(1)     +3: flags(1)
 *   +4: vlan_id(2)   +6: ethertype(2) +8: saddr4(4)   +12: daddr4(4)
 *   +16: sport(2)    +18: dport(2)    +20: smac(6)    +26: dmac(6)
 * ------------------------------------------------------------------------- */
fp_tcam_classify:
	st.w	r0, [FP_TCAM_VERDICT_W2]
	st.w	r0, [FP_TCAM_DIRECT_FLAG]
	st.w	r0, [FP_TCAM_DSCP_DIRTY]

	/* Zero key bytes 0..19 (5 x BE32 words) */
	st.w	r0, [FP_TCAM_KEY + 0]
	st.w	r0, [FP_TCAM_KEY + 4]
	st.w	r0, [FP_TCAM_KEY + 8]
	st.w	r0, [FP_TCAM_KEY + 12]
	st.w	r0, [FP_TCAM_KEY + 16]

	/* +0 src_port, +4 vlan_id, +6 ethertype */
	ext	r12, r20, 5, 3, 0
	st.b	r12, [FP_TCAM_KEY + 0]
	st.h	r8,  [FP_TCAM_KEY + 6]
	bclr.0	r27, 0, tcam_no_vlan
	ld.w	r13, [FP_SCRATCH_INTCI]
	movi	r14, 0x0fff
	and	r13, r13, r14
	st.h	r13, [FP_TCAM_KEY + 4]
tcam_no_vlan:

	/* +20..+25 SMAC, +26..+31 DMAC (from FP_ETH_IN = 0x1012) */
	ld.h	r12, [FP_ETH_IN + 6]
	ld.h	r13, [FP_ETH_IN + 8]
	ld.h	r14, [FP_ETH_IN + 10]
	st.h	r12, [FP_TCAM_KEY + 20]
	st.h	r13, [FP_TCAM_KEY + 22]
	st.h	r14, [FP_TCAM_KEY + 24]
	ld.h	r12, [FP_ETH_IN + 0]
	ld.h	r13, [FP_ETH_IN + 2]
	ld.h	r14, [FP_ETH_IN + 4]
	st.h	r12, [FP_TCAM_KEY + 26]
	st.h	r13, [FP_TCAM_KEY + 28]
	st.h	r14, [FP_TCAM_KEY + 30]

	/* Parse L3/L4 into key using 100% GEN4-safe 0x30 [rB] loads (VLAN-safe!) */
	mov	r14, r27			/* r14 = flags byte */
	movi	r12, ETH_P_IP
	cmp	r8,  r12
	beq.0	tcam_parse_v4
	movi	r12, ETH_P_IPV6
	cmp	r8,  r12
	beq.0	tcam_parse_v6
	jmp.0	tcam_store_flags

tcam_parse_v4:
	addi	r12, r26, 34			/* 14 + in_ext + 20B IPv4 hdr */
	cmp	r22, r12
	blo.0	tcam_store_flags
	ld.b	r12, [r31]			/* ver_ihl */
	addi	r13, r31, 1			/* tos ptr */
	addi	r21, r31, 9			/* proto ptr */
	ext	r10, r12, 4, 4, 0		/* version */
	cmpi	r10, 4
	bne.0	tcam_store_flags
	andi	r10, r12, 0x0f			/* ihl (words) */
	cmpi	r10, 5
	blo.0	tcam_store_flags
	cmpi	r10, 12
	bhs.0	tcam_store_flags
	ori	r14, r14, 8			/* flags.bit3 = is_ipv4 */
	addi	r28, r31, 12			/* saddr4 ptr */
	addi	r29, r31, 16			/* daddr4 ptr */
	ld.b	r13, [r13]			/* tos */
	ld.b	r21, [r21]			/* ip_proto */
	ld.w	r28, [r28]			/* saddr4 */
	ld.w	r29, [r29]			/* daddr4 */
	ext	r13, r13, 6, 2, 0		/* dscp = tos >> 2 */
	st.b	r21, [FP_TCAM_KEY + 1]
	st.b	r13, [FP_TCAM_KEY + 2]
	st.w	r28, [FP_TCAM_KEY + 8]
	st.w	r29, [FP_TCAM_KEY + 12]

	cmpi	r21, IPPROTO_TCP
	beq.0	tcam_v4_l4
	cmpi	r21, IPPROTO_UDP
	bne.0	tcam_store_flags
tcam_v4_l4:
	shli	r10, r10, 2			/* ihl bytes */
	addi	r12, r26, 18			/* 14 + in_ext + 4B ports */
	add	r12, r12, r10
	cmp	r22, r12
	blo.0	tcam_store_flags
	add	r28, r31, r10			/* l4_ptr (4B aligned) */
	nop
	nop
	ld.w	r29, [r28]			/* (sport << 16) | dport */
	nop
	st.w	r29, [FP_TCAM_KEY + 16]
	ori	r14, r14, 16			/* flags.bit4 = is_l4_valid */
	jmp.0	tcam_store_flags

tcam_parse_v6:
	addi	r12, r26, 54			/* 14 + in_ext + 40B IPv6 hdr */
	cmp	r22, r12
	blo.0	tcam_store_flags
	ld.h	r12, [r31]			/* ver:4 | tc:8 | fl_hi:4 */
	addi	r21, r31, 6			/* nexthdr ptr */
	nop
	ext	r13, r12, 6, 6, 0		/* dscp = tc[7:2] */
	ld.b	r21, [r21]			/* nexthdr */
	ori	r14, r14, 4			/* flags.bit2 = is_ipv6 */
	st.b	r21, [FP_TCAM_KEY + 1]
	st.b	r13, [FP_TCAM_KEY + 2]
	cmpi	r21, IPPROTO_TCP
	beq.0	tcam_v6_l4
	cmpi	r21, IPPROTO_UDP
	bne.0	tcam_store_flags
tcam_v6_l4:
	addi	r12, r26, 58			/* 14 + in_ext + 40 + 4B ports */
	cmp	r22, r12
	blo.0	tcam_store_flags
	addi	r28, r31, 40			/* l4_ptr */
	nop
	nop
	ld.w	r29, [r28]			/* (sport << 16) | dport */
	nop
	st.w	r29, [FP_TCAM_KEY + 16]
	ori	r14, r14, 16			/* flags.bit4 = is_l4_valid */

tcam_store_flags:
	st.b	r14, [FP_TCAM_KEY + 3]

	/* Execute Real 1-Cycle Hardware 256-Bit TCAM Lookup (0x44, BB_ID_TCAM_0) */
	movi	r21, FP_TCAM_KEY
	movi	r13, FP_TCAM_RES
	movi	r28, 32
	tcam_lkp.sync r21, r13, r28
	nop
	nop

	/* Inspect hardware result: [RES+16] bit31=HIT, bits[30:21]=slot(0..511) */
	ld.w	r10, [FP_TCAM_RES + 16]
	ld.w	r13, [FP_TCAM_RES + 0]		/* ctx[0]: action[31:24]|q[23:16]|rmk[15:8] */
	movi	r12, 0				/* default return: 0 (continue) */
	bclr.0	r10, 31, tcam_ret		/* hardware MISS -> return 0 */

	/* Hardware HIT: increment global TCAM hit counter & per-slot counter (1024-entry TCAM) */
	ld.w	r14, [FP_STAT_TCAM_HITS]
	ext	r29, r10, 10, 21, 0		/* r29 = matched slot (0..1023 on BCM68580) */
	addi	r14, r14, 1
	st.w	r14, [FP_STAT_TCAM_HITS]

	movi	r14, 512
	cmp	r29, r14
	bhs.0	tcam_slot_cnt_skip
	movi	r21, FP_TCAM_RULE_HITS
	shli	r14, r29, 2
	add	r21, r21, r14
	nop
	nop
	ld.w	r14, [r21]
	nop
	addi	r14, r14, 1
	st.w	r14, [r21]
tcam_slot_cnt_skip:

	/* Dispatch TCAM verdict action = ctx[0][31:24] */
	ext	r28, r13, 8, 24, 0		/* action: 1=DROP, 2=BYPASS, 3=DIRECT, 4=QOS */
	cmpi	r28, 1
	beq.0	tcam_act_drop
	cmpi	r28, 2
	beq.0	tcam_act_bypass
	cmpi	r28, 3
	beq.0	tcam_act_direct
	cmpi	r28, 4
	beq.0	tcam_act_qos
	jmp.0	tcam_ret

tcam_act_drop:
	ld.w	r14, [FP_STAT_TCAM_DROP]
	nop
	addi	r14, r14, 1
	st.w	r14, [FP_STAT_TCAM_DROP]
	movi	r12, 1				/* return 1 -> HW_DROP */
	jmp.0	tcam_ret

tcam_act_bypass:
	ld.w	r14, [FP_STAT_TCAM_BYPASS]
	ext	r30, r13, 3, 16, 0		/* optional qos_q (0..7) */
	addi	r14, r14, 1
	st.w	r14, [FP_STAT_TCAM_BYPASS]
	bclr.0	r13, 19, tcam_bypass_no_qos	/* stamp QoS W2 only when ctx[0] bit19 (qos_valid) is set */
	movi	r14, 2				/* action=2 */
	ins	r14, r29, 9, 0, 9		/* slot[17:9] */
	ins	r14, r30, 3, 0, 20		/* qos_q[22:20] */
	ins	r14, r4,  1, 0, 23		/* tcam_hit bit23 */
	st.w	r14, [FP_TCAM_VERDICT_W2]
tcam_bypass_no_qos:
	movi	r12, 2				/* return 2 -> PROXY_BYPASS */
	jmp.0	tcam_ret

tcam_act_direct:
	ld.w	r14, [FP_STAT_TCAM_DIRECT]
	nop
	addi	r14, r14, 1
	st.w	r14, [FP_STAT_TCAM_DIRECT]
	st.w	r4,  [FP_TCAM_DIRECT_FLAG]	/* exempt from Fake-IP/DNS/QUIC guard */
	movi	r12, 0
	jmp.0	tcam_ret

tcam_act_qos:
	ld.w	r14, [FP_STAT_TCAM_QOS]
	ext	r30, r13, 3, 16, 0		/* qos_q (0..7) */
	addi	r14, r14, 1
	st.w	r14, [FP_STAT_TCAM_QOS]
	movi	r14, 4				/* action=4 */
	ins	r14, r29, 9, 0, 9		/* slot[17:9] */
	ins	r14, r30, 3, 0, 20		/* qos_q[22:20] */
	ins	r14, r4,  1, 0, 23		/* tcam_hit bit23 -> Core 1 8Q QoS */
	st.w	r14, [FP_TCAM_VERDICT_W2]

	/* Optional wire-speed IPv4 DSCP remarking (ctx[0] bit15=en, bits[13:8]=dscp) */
	bclr.0	r13, 15, tcam_qos_done
	ld.w	r10, [TAP_INNER_ET]
	movi	r21, ETH_P_IP
	cmp	r10, r21
	bne.0	tcam_qos_done
	ld.b	r10, [r31]
	nop
	cmpi	r10, IP_V4_IHL5
	bne.0	tcam_qos_done
	ld.h	r14, [r31]			/* old_h0 = (0x45 << 8) | old_tos */
	ext	r10, r13, 6, 8, 0		/* new_dscp (0..63) */
	mov	r23, r14
	ins	r23, r10, 6, 0, 2		/* preserve ver_ihl[15:8] & ECN[1:0] */
	cmp	r14, r23
	beq.0	tcam_qos_done
	st.h	r23, [r31]
	addi	r21, r31, 10			/* IPv4 hdr csum ptr */
	movi	r29, 0xffff
	nop
	ld.h	r28, [r21]			/* old_csum */
	nop
	xor	r28, r28, r29
	xor	r14, r14, r29
	add	r28, r28, r14
	add	r28, r28, r23
	ext	r10, r28, 16, 16, 0
	ext	r28, r28, 16, 0,  0
	add	r28, r28, r10
	ext	r10, r28, 16, 16, 0
	ext	r28, r28, 16, 0,  0
	add	r28, r28, r10
	xor	r28, r28, r29
	st.h	r28, [r21]
	st.w	r4,  [FP_TCAM_DSCP_DIRTY]

tcam_qos_done:
	movi	r12, 0

tcam_ret:
	ret
	.nop	2

/* -------------------------------------------------------------------------
 * PON WAN Egress Helper: resolve (tcont_q, wan_flow) for egress_port == 6.
 * Clobbers ONLY r8, r12, r13, r14. Returns r8 = 1 if pon_tx_en else 0.
 * ------------------------------------------------------------------------- */
fp_resolve_pon_egress:
	ld.b	r8,  [PON_TX_CFG_OFF + 7]	/* flags: bit0 = pon_tx_en */
	nop
	andi	r8,  r8, 1
	cbz.0	r8,  fp_pon_res_ret
	ld.b	r12, [FP_NATC_OUT + 27]		/* encap_idx (0..15) */
	movi	r13, PON_ENCAP_MAP_OFF
	andi	r12, r12, 0x0f
	shli	r12, r12, 1
	add	r13, r13, r12			/* &PON_ENCAP_MAP[encap_idx] */
	addi	r14, r13, 1			/* &PON_ENCAP_MAP[encap_idx].wan_flow */
	nop
	ld.b	r12, [r13]			/* mapped tcont_q (0..39, >=40 = default) */
	nop
	cmpi	r12, 40
	bhs.0	fp_pon_use_def
	ld.b	r14, [r14]			/* mapped wan_flow */
	nop
	jmp.0	fp_pon_res_store
fp_pon_use_def:
	ld.b	r14, [PON_TX_CFG_OFF + 0]	/* def_wan_flow */
	ld.b	r12, [PON_TX_CFG_OFF + 1]	/* def_tcont_q */
	nop
	cmpi	r12, 40
	blo.0	fp_pon_res_store
	movi	r12, 0
fp_pon_res_store:
	st.w	r12, [FP_SCRATCH_TCONT]
	st.w	r14, [FP_SCRATCH_WFLOW]
	movi	r8,  1
fp_pon_res_ret:
	ret
	.nop	2
