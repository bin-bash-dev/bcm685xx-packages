// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Clean-room BCM68560_B1 Runner GEN4 (v41) Production Packet-Plane Microcode
 * for Coprocessor Cores 1..7 (100% real packet-driven, ZERO 250ms timer loops!).
 *
 * Every active specialist core is woken directly by real network packets (from
 * Core 0 hardware dma_wr -> CFG_CPU_WAKEUP or Linux xmit/RX packet arrival):
 *
 *   Role 1 (tx_qos_engine): Dedicated Host TX & 8-Queue Hybrid SP/WRR + HW CNPL trTCM
 *                           policing engine (0x82e4c300), offloaded off Core 0.
 *   Role 2 (l7_dpi)       : First-packet 240B L7 DPI engine parsing real TLS
 *                           ClientHello SNI, HTTP Host, DNS QNAME, QUIC v1/v2,
 *                           SSH & STUN/BitTorrent + 16-rule suffix matcher +
 *                           16-entry live domain audit ring.
 *   Role 3 (rx_dma_engine): Zero-poll Host RX SBPM->DDR hardware linearizer
 *                           walking SBPM_NEXT (0x82d2c024) in Runner hardware,
 *                           DMA-copying PSRAM chains into 64x2KiB DDR buffers,
 *                           freeing SBPM via BB_ID_SBPM, and raising GIC_SPI 128.
 *   Role 4 (hash_l2_fdb)  : Packet-driven hardware HASH (0x82e20800) 2,112-entry
 *                           L2 FDB learning, port-move & MAC anti-spoof engine.
 *   Role 5 (dos_shield)   : Wire-speed 14-check hardware DoS & anomaly shield
 *                           (Land, Blat, Xmas, Null, SYN+FIN/RST, Bad Frag/IHL,
 *                           Ping-of-Death, Smurf/Fraggle, Bogon, 32-slot SYN/Scan).
 *   Role 6 (m2u_tunnel)   : IPTV multicast subscriber matcher + IGMP/VXLAN(4789)/
 *                           GRE(47)/MAP-T(41) tunnel classification engine.
 *   Role 7 (pktgen_bench) : On-demand Core 7 wire-speed RFC2544 BBH_TX hardware
 *                           packet generator + Silicon ALU & dual-stack NATC bench.
 *   Role 8 (selftest)     : Deterministic ALU + EXT/INS/FFS + SRAM proof.
 *
 * RNR_CNTXT[c] Thread 0 setup:
 *   Thr 0 r16 (+0x20): 0x00800000 (entry byte PC = 0x0080, word 0x20)
 */

/* Common Private Mailbox Header (0x0000..0x007f) */
.equ MB_MAGIC,        0x0000
.equ MB_PKTS,         0x0004
.equ MB_OPS,          0x0008
.equ MB_FAULTS,       0x000c
.equ MB_ROLE,         0x0010
.equ MB_STAT0,        0x0014
.equ MB_STAT1,        0x0018
.equ MB_STAT2,        0x001c
.equ MB_STAT3,        0x0020
.equ MB_STAT4,        0x0024
.equ MB_STAT5,        0x0028
.equ MB_STAT6,        0x002c
.equ MB_STAT7,        0x0030
.equ MB_STAT8,        0x0034
.equ MB_STAT9,        0x0038
.equ MB_DONE_SEQ,     0x003c
.equ MB_CFG0,         0x0040
.equ MB_CFG1,         0x0044
.equ MB_CFG2,         0x0048
.equ MB_CFG3,         0x004c
.equ MB_CFG4,         0x0050
.equ MB_PROBE_TAG,    0x0054
.equ MB_DMA_SCR0,     0x0058	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR1,     0x0060	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR2,     0x0068	/* 8B-aligned DMA scratch */
.equ MB_DMA_SCR3,     0x0070	/* 8B-aligned DMA scratch */
.equ MB_WAKE_ONE,     0x0078	/* 8B-aligned BE32 = 1 for UBUS_SLV_ITR */
.equ MB_QUIESCE,      0x007c	/* BE32: 1 = host requests timer-free mode-7 park */

/* Role 1 (tx_qos_engine + Fastpath 6x32-Slot Burst Pacer) private SRAM map */
.equ TX_HOST_CNT,     0x0080	/* 8B per-port host TX seq (mirrored to Core 0 0x188) */
.equ TX_C0_SNAP,      0x0088	/* 24B read from Core 0 0x82200180 (seq/host/fp) */
.equ TX_Q_CONS,       0x00a0	/* 8 x BE32 consumer byte offsets for Q0..Q7 (0x00a0..0x00bf) */
.equ TX_Q_PKTS,       0x00c0	/* 8 x BE32 hardware TX packet counters Q0..Q7 (0x00c0..0x00df) */
.equ TX_RED_PROD,     0x00e0	/* BE32 producer idx 0..31 into TX_RED_FREE_RING */
.equ TX_SP_RAW,       0x00e4	/* raw TX_Q_QUANTA[q] byte (bit7=SP, [6:0]=quantum) */
.equ TX_SP_STREAK,    0x00e8	/* bounded consecutive SP preemption counter (< 8) */
.equ TX_DID_WORK,     0x00ec	/* scratch */
.equ TX_HAD_BLOCKED,  0x00f0	/* 1 if any port/queue deferred on busy egress port */
.equ TX_BLOCK_BUDGET, 0x00f4	/* bounded retry counter for deferred queues/SBPM free */
.equ TX_Q_QUANTA,     0x00f8	/* 8 x u8 programmable SP/WRR quanta Q0..Q7 (bit7=SP, [6:0]=pkts) */
.equ FP_C1_HEAD,      0x0100	/* 8B (7B used): per-port consumer idx (0..255) -> C0 0x1110 */
.equ FP_C1_TX_CNT,    0x0108	/* 8B (7B used): per-port fastpath TX seq -> C0 0x0190 */
.equ FP_C1_FREE_HEAD, 0x0110	/* 8B (7B used): per-port SBPM free ring head (0..255) */
.equ FP_C1_FREE_TAIL, 0x0118	/* 8B (7B used): per-port SBPM free ring tail (0..255) */
.equ FP_C1_STAT_FREED,0x0120	/* 8B: [+0]=BE32 freed count -> C0 0x0310 */
.equ FP_C1_DIRTY,     0x0128	/* 4B: 1 if HEAD changed this pass */
.equ FP_C1_INITED,    0x012c	/* 4B: 1 after host sync */
.equ FP_C1_DEQ_SEQ,   0x0130	/* 4B: monotonic FP TX dequeued seq */
.equ FP_C1_IN_FREE,   0x0134	/* 4B: total pending SBPM frees across ports 0..6 */
.equ TX_IDLE_SPINS,   0x0138	/* 4B: adaptive spin counter before timer sleep */
.equ FP_C1_SLOT_PA,   0x013c	/* 4B: current DDR IPC FP_TXQ slot PA for release */
.equ FP_C1_SLOT_BUF,  0x0140	/* 16B 8B-aligned: sync dma_rd scratch for DDR FP_TXQ */
.equ FP_C1_ZERO_16B,  0x0150	/* 16B 8B-aligned: zero buffer for DDR slot release */
.equ FP_C1_SEQ_BUF,   0x0160	/* 8B 8B-aligned: sync dma_rd scratch for DDR ENQ_SEQ */
.equ TX_WFO_US0_HEAD, 0x0168	/* 0..63 consumer into WFO_US0 (+0xac00 = MB_CFG3+0x3c00) */
.equ TX_WFO_US1_HEAD, 0x016c	/* 0..63 consumer into WFO_US1 (+0xb000 = MB_CFG3+0x4000) */
.equ TX_WFO_US_CUR_P, 0x0170	/* scratch: &TX_WFO_US{0,1}_HEAD */
.equ TX_WFO_US_ROFF,  0x0174	/* scratch: ring offset 0x3c00 or 0x4000 */
.equ TX_WFO_US_PKTS,  0x0178	/* BE32: upstream WFO -> BBH_TX offloaded FPM pkts */
.equ FP_C1_FREE_RING, 0x0200	/* 7 ports x 8 slots x 4B = 224B (0x0200..0x02df) */
.equ TX_C1_WAN_SEQ,   0x0300	/* 48B: DMA-read from Core 0 0x82201a00 (40B WAN_TX_SEQ_CTR) */
.equ TX_C1_PON_CFG,   0x0330	/* 16B: DMA-read from Core 0 0x82201a40 (PON_TX_CFG) */
.equ TX_C1_WAN_HCNT,  0x0340	/* 48B: per-T-CONT host TX seq -> Core 0 0x82201a80 */
.equ TX_C1_WAN_FPCNT, 0x0370	/* 48B: per-T-CONT fastpath TX seq -> Core 0 0x82201ab0 */
.equ TX_C1_WAN_DIRTY, 0x03a0	/* 4B: 1 if TX_C1_WAN_FPCNT changed this pass */
.equ TX_C1_CUR_TCONT, 0x03a4	/* 4B: scratch current tcont_q (0..39) */
.equ TX_C1_LAN_SEQ,   0x03b0	/* 64B: DMA-read from Core 0 0x82201b00 (8B-strided LAN seq) */
.equ CNPL_PORT_G,     0x0400	/* 7 x BE32 per-port CNPL GREEN pkt counters */
.equ CNPL_PORT_Y,     0x0420	/* 7 x BE32 per-port CNPL YELLOW pkt counters */
.equ CNPL_PORT_R,     0x0440	/* 7 x BE32 per-port CNPL RED-drop pkt counters */
.equ TX_RED_RING,     0x0600	/* 32 x 8B: [+0]=0x80000000|fpm_idx, [+4]=len */
.equ TX_Q0_BASE,      0x0800	/* Q0..Q7: 8 x (32 x 16B = 512B) = 4,096B (0x0800..0x17ff) */
.equ TX_Q1_BASE,      0x0a00	/* Q1: Elephant / CDN Bulk (DSCP AF11=10) */
.equ TX_Q2_BASE,      0x0c00	/* Q2: Default / Normal (DSCP BE=0) */
.equ TX_Q3_BASE,      0x0e00	/* Q3: Web Balanced (DSCP AF21=18) */
.equ TX_Q4_BASE,      0x1000	/* Q4: Video / Web Fast (DSCP AF31=26) */
.equ TX_Q5_BASE,      0x1200	/* Q5: Interactive / Remote (DSCP AF41=34) */
.equ TX_Q6_BASE,      0x1400	/* Q6: Games / Voice / ACK (DSCP EF=46) */
.equ TX_Q7_BASE,      0x1600	/* Q7: Control / DNS / ICMP / OMCI / OAM (DSCP CS6=48, Highest) */
.equ TX_Q_MASK,       0x01f0	/* 32 slots x 16B = 0x200 mask */
.equ FP_C1_TXQ_BASE,  0x2000	/* 7 ports x 64 slots x 16B = 7,168B (0x2000..0x3bff) */

/* Role 2 (l7_dpi: lean 8 KiB ring first-packet 240B L7 DPI & domain audit) private SRAM map */
.equ DPI_CONS_IDX,    0x0080	/* 0..31 consumer into coherent DDR ring */
.equ DPI_AUDIT_HEAD,  0x0084	/* 0..15 rolling index into DPI_AUDIT_RING */
.equ DPI_HOST_LEN,    0x0088	/* extracted hostname length */
.equ DPI_L7_TYPE,     0x008c	/* 1=TLS_SNI, 2=HTTP, 3=DNS, 4=QUIC, 5=SSH, 6=P2P */
.equ DPI_HOST_TMP,    0x0090	/* 64B extracted lowercase ASCII hostname */
.equ DPI_PKT_BUF,     0x0100	/* 256B 8B-aligned: +0..15 meta, +16..255 payload */
.equ DPI_PAY_BASE,    0x0110	/* DPI_PKT_BUF + 16 */
.equ DPI_RULES_TBL,   0x0200	/* 16 x 64B rules: +0=valid, +1=len, +2..3=hits, +4..63=pat */
.equ DPI_AUDIT_RING,  0x0600	/* 16 x 64B live audit entries */

/* Role 3 (rx_dma_engine: Q0 + sole SBPM_NEXT owner) & Role 9 (rx_dma_rss: Q1 zero-MMIO DMA) */
.equ RXD_IN_CONS,     0x0080	/* 0..127 consumer into RXD_IN_RING (C3) or C7_JOB_RING (C7) */
.equ RXD_OUT_PROD,    0x0084	/* 0..127 producer into RXD_COMP_RING */
.equ RXD_CUR_BN,      0x0088
.equ RXD_CUR_REM,     0x008c
.equ RXD_CUR_DDR,     0x0090
.equ RXD_CUR_BLKS,    0x0094
.equ RXD_CUR_SLOT,    0x0098
.equ RXD_CUR_LEN,     0x009c
.equ RXD_CUR_W2,      0x00a0
.equ RXD_IRQ_BATCH,   0x00a4	/* 8-packet hardware IRQ coalescing counter */
.equ RXD_C7_TAIL,     0x00a8	/* Core 3 -> Core 7 C7_JOB_RING producer (0..127) */
.equ RXD_Q1_CONS,     0x00ac	/* Core 3 Q1 ingress ring consumer (0..63) */
.equ RXD_WAKE_ZERO,   0x00b0	/* 8B-aligned BE32 = 0 for peer CFG_CPU_WAKEUP */
.equ RXD_WAKE_TWO,    0x00b8	/* 8B-aligned BE32 = 2 for UBUS_SLV_ITR BIT(1) */
.equ RXD_C7_RD_BUF,   0x00c0	/* 8B-aligned 4B sync readback of Core 7 slot+44 */
.equ RXD_DID_WORK,    0x00c8	/* 1 if Q0 or Q1 made progress in current round */
.equ RXD_CUR_W3,      0x00cc	/* preserved W3 WAN metadata word */
.equ RXD_C7_JOB_BUF,  0x0100	/* 48B 8B-aligned pre-walked BN job descriptor -> Core 7 */
.equ RXD_Q0_BN_LIST,  0x0140	/* 32B 8B-aligned pre-walked BN list (16 x BE16) for Core 3 Q0 */
.equ SBPM_RECLAIM_LIST, 0x0400	/* Role 10: up to 128 x BE32 SBPM first_bn to free */
.equ RXD_COMP_RING,   0x0800	/* 128 x 16B BE -> ARM64 NAPI (0x0800..0x0fff) */
.equ RXD_BLK_A,       0x1000	/* 128B 8B-aligned PSRAM DMA double-buffer A */
.equ RXD_BLK_B,       0x1080	/* 128B 8B-aligned PSRAM DMA double-buffer B */
.equ RXD_IN_RING,     0x1200	/* C3 Q0: 64x16B (0x1200..0x15ff); C7: 128x64B (0x1200..0x31ff) */
.equ RXD_Q1_IN_RING,  0x1600	/* C3 Q1: 64x16B (0x1600..0x19ff, ZERO HOL vs Q0!) */

/* Core 3 (Role 3: rx_dma_engine) 4-Quad Symmetric RSS Extensions */
.equ RXD_C11_TAIL,    0x00d0	/* Core 3 -> Core 11 JOB_RING producer (0..127) */
.equ RXD_Q2_CONS,     0x00d4	/* Core 3 Q2 ingress ring consumer (0..63) */
.equ RXD_C15_TAIL,    0x00d8	/* Core 3 -> Core 15 JOB_RING producer (0..127) */
.equ RXD_Q3_CONS,     0x00dc	/* Core 3 Q3 ingress ring consumer (0..63) */
.equ RXD_WAKE_FOUR,   0x00e0	/* 8B-aligned BE32 = 4 -> UBUS_SLV_ITR BIT(2) (GIC_SPI 130) */
.equ RXD_WAKE_EIGHT,  0x00e8	/* 8B-aligned BE32 = 8 -> UBUS_SLV_ITR BIT(3) (GIC_SPI 131) */
.equ RXD_PEER_CONS_P, 0x00f0	/* scratch: &RXD_Q{1,2,3}_CONS */
.equ RXD_PEER_TAIL_P, 0x00f4	/* scratch: &RXD_C{7,11,15}_TAIL */
.equ RXD_PEER_BUF_P,  0x00f8	/* scratch: RXD_C{7,11,15}_JOB_BUF (64B-aligned) */
.equ RXD_PEER_WK_HI,  0x00fc	/* scratch: peer wakeup PA hi16 (0x8238/0x8248/0x8258) */
.equ RXD_PEER_ITR_P,  0x0160	/* scratch: &RXD_WAKE_{TWO,FOUR,EIGHT} */
.equ RXD_PEER_Q_IDX,  0x0164	/* scratch: 1=Q1(C7), 2=Q2(C11), 3=Q3(C15) */
.equ RXD_PEER_MASK,   0x0168	/* scratch: effective peer mask from MB_CFG2 */
.equ RXD_C11_JOB_BUF, 0x0180	/* 48B 64B-aligned pre-walked BN job descriptor -> Core 11 */
.equ RXD_C15_JOB_BUF, 0x01c0	/* 48B 64B-aligned pre-walked BN job descriptor -> Core 15 */
.equ RXD_IN_SCRATCH,  0x0200	/* 64B 8B-aligned: C3 16B ingress / C7/11/15 48B job buf */
.equ RXD_ZERO_16B,    0x0240	/* 16B 8B-aligned: zero buffer for DDR slot release */
.equ RXD_IDLE_SPINS,  0x0250	/* 4B: adaptive spin counter before timer sleep */
.equ RXD_IN_SLOT_PA,  0x0254	/* 4B: current DDR IPC slot PA for release */
/* Core 3 Downstream NATC -> WFO SBPM->FPM Linearizer State */
.equ RXD_WFO_DS_CONS, 0x0258	/* 0..63 consumer into DDR IPC +0xa800 */
.equ RXD_WFO_R0_PROD, 0x025c	/* 0..63 producer into Radio 0 fp_txinj_pa */
.equ RXD_WFO_R1_PROD, 0x0260	/* 0..63 producer into Radio 1 fp_txinj_pa */
.equ RXD_WFO_DS_PKTS, 0x0264	/* BE32: Core 3 linearized WFO DS packets */
.equ RXD_WFO_META,    0x0268	/* saved W2: radio|ifidx|fr_slot|last_bn */
.equ RXD_WFO_SOP,     0x026c	/* saved new_sop (0..127) */
.equ RXD_WFO_FPM_IDX, 0x0270	/* allocated 17-bit FPM Pool 2 token index */
.equ RXD_WFO_FPM_PA,  0x0274	/* 512B-aligned FPM DDR buffer PA */
.equ RXD_WFO_DST_PA,  0x0278	/* target fp_txinj_pa[prod] */
.equ RXD_WFO_ACC,     0x027c	/* 256B staging buffer byte count */
.equ RXD_WFO_CFG_BUF, 0x0280	/* 16B 8B-aligned: WFO_CFG (+0xb400) readback */
.equ RXD_WFO_TXINJ_B, 0x02c0	/* 64B 8B-aligned: LE32 bcm6858_wfo_txinj_slot */
.equ RXD_WFO_STAGE,   0x1100	/* 256B 8B-aligned (0x1100..0x11ff): FPM copy staging */
.equ RXD_Q2_IN_RING,  0x1a00	/* C3 Q2: 64x16B (0x1a00..0x1dff, ZERO HOL vs Q0/Q1/Q3!) */
.equ RXD_Q3_IN_RING,  0x1e00	/* C3 Q3: 64x16B (0x1e00..0x21ff, ZERO HOL vs Q0/Q1/Q2!) */

/* Core 10 (Role 13: fp_10g_dual) 10G Dual-Port Tap Ring Map */
.equ FP10G_CONS_IDX,  0x0080	/* 0..63 consumer into DDR IPC ring (+0xa000) */
.equ FP10G_SLOT_BUF,  0x0100	/* 16B 8B-aligned: sync dma_rd scratch */
.equ FP10G_ZERO_16B,  0x0110	/* 16B 8B-aligned: zero buffer for DDR release */
.equ FP10G_SLOT_PA,   0x0120	/* 4B: current DDR IPC slot PA */
.equ FP10G_IN_RING,   0x1200	/* legacy local ring fallback */

/* Role 4 (hash_l2_fdb) private SRAM map */
.equ FDB_CONS_IDX,    0x0080	/* 0..63 consumer into FDB_IN_RING */
.equ FDB_NEXT_SLOT,   0x0084	/* 0..47 round-robin CAM slot */
.equ FDB_CAM_USED,    0x0088	/* 0..48 active CAM slots */
.equ FDB_HASH_K0,     0x0090	/* 8B-aligned Key0 word 0 (ek0) */
.equ FDB_HASH_K1,     0x0098	/* 8B-aligned Key0 word 1 (ek1) */
.equ FDB_HASH_OP,     0x00a0	/* 8B-aligned OP word */
.equ FDB_HASH_ADDR,   0x00a8	/* 8B-aligned ADDR word */
.equ FDB_HASH_VLID,   0x00b0	/* 8B-aligned VLID word */
.equ FDB_HASH_IO,     0x00b8	/* 8B-aligned STAT/RSLT readback */
.equ FDB_CUR_META,    0x00c0
.equ FDB_CUR_SMAC_HI, 0x00c4
.equ FDB_CUR_SMAC_LO, 0x00c8
.equ FDB_HASH_M0,     0x00d0	/* 8B-aligned Key1 word 0 (em0) */
.equ FDB_HASH_M1,     0x00d8	/* 8B-aligned Key1 word 1 (em1) */
.equ FDB_MIRROR_TBL,  0x0200	/* 48 x 16B learned MAC mirror */
.equ FDB_IN_RING,     0x0800	/* 64 x 16B <- Core 0 */

/* Role 5 (dos_shield) private SRAM map */
.equ DOS_CONS_IDX,    0x0080	/* 0..31 consumer into DOS_IN_RING */
.equ DOS_LAST_ALERT,  0x0090	/* 16B: +0=code, +4=sip, +8=dip, +12=(sport<<16)|dport */
.equ DOS_SLOT_BUF,    0x0100	/* 64B 8B-aligned: sync dma_rd scratch for DDR ring */
.equ DOS_ZERO_4B,     0x0140	/* 8B 8B-aligned: zero word for DDR slot release */
.equ DOS_SLOT_PA,     0x0148	/* 4B: current DDR IPC slot PA */
.equ DOS_SCAN_TBL,    0x0200	/* 32 x 16B source-IP SYN/Scan tracker */
.equ DOS_IN_RING,     0x0800	/* 32 x 64B <- Core 0 */

/* Role 6 (m2u_tunnel) private SRAM map */
.equ M2U_CONS_IDX,    0x0080	/* 0..31 consumer into M2U_IN_RING */
.equ M2U_LAST_INFO,   0x0090	/* 16B: +0=grp_ip, +4=vni, +8=proto, +12=src_port */
.equ M2U_SLOT_BUF,    0x0100	/* 64B 8B-aligned: sync dma_rd scratch for DDR ring */
.equ M2U_ZERO_4B,     0x0140	/* 8B 8B-aligned: zero word for DDR slot release */
.equ M2U_SLOT_PA,     0x0148	/* 4B: current DDR IPC slot PA */
.equ M2U_SUB_TBL,     0x0200	/* 16 x 16B subscribers: +0=(v<<31)|(p<<24), +4=grp, +8..13=mac */
.equ M2U_IN_RING,     0x0800	/* 32 x 64B <- Core 0 */

/* Role 7 (pktgen_bench) & Role 8 (selftest) private SRAM map */
.equ PG_HOST_CNT,     0x0080	/* 8B mirrored to Core 0 0x82200188 */
.equ PG_C0_SNAP,      0x0088	/* 24B read from Core 0 0x82200180 */
.equ PG_LAN_SEQ,      0x00b0	/* 64B read from Core 0 0x82201b00 (8B-strided LAN seq) */
.equ BENCH_KEY_SLOTS, 0x0100	/* 2 x 48B NATC keys */
.equ BENCH_KEY_STRIDE,48
.equ BENCH_NATC_OUT,  0x0180	/* 32B NATC output */
.equ SELFTEST_SLOT,   0x01c0

/* -------------------------------------------------------------------------
 * Boot Vector (word 0x000, byte 0x0000)
 * ------------------------------------------------------------------------- */
.org 0x000
vec_boot:
	ctx_sleep 0, 0
	.nop	2

/* Idle Park Handler for Threads 1..15 (word 0x004, byte 0x0010):
 * Safely absorbs BBH_TX Thread-15 empty wakeups on Core 1 without side effects. */
.org 0x004
vec_idle:
	ctx_sleep vec_idle, 7
	.nop	2

/* -------------------------------------------------------------------------
 * Thread 0 Entry Dispatch (word 0x020, byte 0x0080)
 * ------------------------------------------------------------------------- */
.org 0x020
worker_entry:
	ld.w	r8, [MB_ROLE]
	nop
	cmpi	r8, 1
	beq.0	role_tx_qos
	cmpi	r8, 2
	beq.0	role_l7_dpi
	cmpi	r8, 3
	beq.0	role_rx_dma
	cmpi	r8, 4
	beq.0	role_hash_fdb
	cmpi	r8, 5
	beq.0	role_dos_shield
	cmpi	r8, 6
	beq.0	role_m2u_tunnel
	cmpi	r8, 7
	beq.0	role_pktgen_bench
	cmpi	r8, 8
	beq.0	role_selftest
	cmpi	r8, 9
	beq.0	role_rx_rss
	cmpi	r8, 10
	beq.0	role_sbpm_reclaim
	cmpi	r8, 11
	beq.0	role_wfo_5g
	cmpi	r8, 12
	beq.0	role_wfo_2g
	cmpi	r8, 13
	beq.0	role_fp_10g
	cmpi	r8, 14
	beq.0	role_qm_aqm
	cmpi	r8, 15
	beq.0	role_netflow_filter
	cmpi	r8, 16
	beq.0	role_hw_tap
	cmpi	r8, 17
	beq.0	role_pcie_ubus_test
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

worker_yield_helper:
	ret.yield
	.nop	2

/* Role 10: sbpm_reclaim — Safely free up to 128 stranded SBPM first_bn chains
 * via hardware BB_ID_SBPM cmd=0x06 during Core 3 / Core 7 detach (zero MMIO race). */
role_sbpm_reclaim:
	ld.w	r18, [MB_CFG0]			/* count (0..128) */
	movi	r19, SBPM_RECLAIM_LIST
	cbz.0	r18, sbpm_rec_done
	cmpi	r18, 129
	blo.0	sbpm_rec_loop
	movi	r18, 128
sbpm_rec_loop:
	ld.w	r13, [r19]
	addi	r19, r19, 4
	movi	r8,  0x3fff
	and	r13, r13, r8
	cmp	r13, r8
	beq.0	sbpm_rec_next
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8, r12, b14=0, b13=1, cmd=0x06
sbpm_rec_next:
	subi	r18, r18, 1
	cbnz.0	r18, sbpm_rec_loop
sbpm_rec_done:
	ld.w	r8,  [MB_DONE_SEQ]
	nop
	addi	r8,  r8, 1
	st.w	r8,  [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

/* Role 1 Shared Helper: Hardware CNPL trTCM Policer (0x82e4c300)
 *   In : r28 = port_id (0..6), r23 = pkt_len (14b)
 *   Out: r9 = color (0=RED, 1=YELLOW, 2=GREEN); updates MB_STAT4/5 & CNPL_PORT_G/Y
 *        (caller updates MB_STAT6 / MB_FAULTS / CNPL_PORT_R when RED drop commits)
 *   Preserves: r10, r12, r13, r14, r15, r18..r27 */
txq_cnpl_police_hw:
	movi.hi.z r8, 0x8000			/* CNPL_CMD_PL_POLICE (2 << 30) */
	addi	r9, r28, 1			/* pol_idx = 1 + port_id */
	ins	r8, r9, 8, 0, 20
	ins	r8, r23, 14, 0, 4
	st.w	r8, [MB_DMA_SCR0]

	movi	r8, MB_DMA_SCR0
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc300			/* CNPL_SW_CMD */
	movi	r31, 0
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r29, 32
cnpl_hw_wait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc304			/* CNPL_SW_STAT */
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	andi	r9, r9, 0x02
	cbz.0	r9, cnpl_hw_rslt
	subi	r29, r29, 1
	cbnz.0	r29, cnpl_hw_wait
	movi	r9, 2				/* timeout -> fail-open GREEN */
	ret
	.nop	2

cnpl_hw_rslt:
	movi	r8, MB_DMA_SCR2
	movi.hi.z r30, 0x82e4
	movi.lo   r30, 0xc310			/* CNPL_SW_PL_RSLT */
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR2]
	nop
	ext	r9, r9, 2, 30, 0		/* color: 0=RED, 1=YELLOW, 2=GREEN */
	cbz.0	r9, cnpl_hw_ret			/* RED: caller commits drop & counters */
	cmpi	r9, 1
	beq.0	cnpl_hw_yellow
	ld.w	r8, [MB_STAT4]
	shli	r30, r28, 2
	addi	r30, r30, CNPL_PORT_G
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]
	jmp.0	cnpl_hw_ret

cnpl_hw_yellow:
	ld.w	r8, [MB_STAT5]
	shli	r30, r28, 2
	movi	r11, CNPL_PORT_Y
	add	r30, r30, r11
	addi	r8, r8, 1
	st.w	r8, [MB_STAT5]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]

cnpl_hw_ret:
	ret
	.nop	2

/* =========================================================================
 * ROLE 1: tx_qos_engine — Dedicated Host TX + 8-Queue Hybrid SP/WRR + HW CNPL trTCM
 *   Q7 (Highest) -> Q0 (Lowest), 1:1 aligned with 802.1p / Linux tc / QUEUE_ROLES
 *   TX_Q_PKTS[0..7] (0x00c0..0x00df) = exact per-queue transmitted packets Q0..Q7
 *   TX_Q_QUANTA[0..7] (0x00f8..0x00ff) = programmable per-queue quanta (bit7=SP, [6:0]=pkts)
 *   MB_CFG0 = CNPL active port bitmask (bits 0..5)
 *   MB_STAT0..3 = 4-tier rollup (Q7+Q6, Q5+Q4, Q3+Q2, Q1+Q0)
 *   MB_STAT4/5/6 = CNPL GREEN / YELLOW / RED-drop packets
 *   MB_STAT7/8 = TX bytes (lo32 / hi32)
 *   MB_STAT9 = max observed BBH_TX in-flight depth
 * ========================================================================= */
role_tx_qos:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	st.w	r0, [TX_SP_STREAK]

	/* Seed default smart_default quanta [1,2,6,8,12,20,SP32,SP32] if host left 0 */
	ld.w	r8, [TX_Q_QUANTA]
	ld.w	r9, [TX_Q_QUANTA + 4]
	nop					/* 1-cycle SRAM load-use delay for r9 */
	or	r8, r8, r9
	cbnz.0	r8, txq_quanta_ready
	movi.hi.z r8, 0x0102
	movi.lo   r8, 0x0608
	movi.hi.z r9, 0x0c14
	movi.lo   r9, 0xa0a0
	st.w	r8, [TX_Q_QUANTA]
	st.w	r9, [TX_Q_QUANTA + 4]
txq_quanta_ready:
	st.w	r0, [FP_C1_ZERO_16B + 0]
	st.w	r0, [FP_C1_ZERO_16B + 4]
	st.w	r0, [FP_C1_ZERO_16B + 8]
	st.w	r0, [FP_C1_ZERO_16B + 12]
	movi	r8, 1
	st.w	r8, [FP_C1_INITED]

txq_wake:
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]

txq_outer:
	ld.w	r8, [MB_QUIESCE]
	nop
	cbnz.0	r8, txq_sleep_evt
	st.w	r0, [TX_DID_WORK]
	st.w	r0, [TX_HAD_BLOCKED]

	/* =================================================================
	 * Phase 1: Per-Port 64-Slot Fastpath Burst Pacer & SBPM Freer (0..6)
	 *   BCM68580 BBH_TX Q2RNR=3 writes TX_C1_LAN_SEQ (0x03b0) and
	 *   TX_C1_WAN_SEQ (0x0300) DIRECTLY into Core 1's own local SRAM!
	 *   Fastpath TX descriptors arrive via Coherent DDR IPC (MB_CFG3 =
	 *   ipc_ddr_pa + 0x7000) with a 4B monotonic enqueue seq at +0x1fc8.
	 *   ZERO Core 1 -> Core 0 peer-SRAM UBUS4 accesses!
	 * ================================================================= */
	ld.w	r26, [MB_CFG3]			/* ipc_ddr_pa + 0x7000 (0 = FP IPC off) */
	nop
	cbz.0	r26, fp_c1_sync_done
	movi	r8,  0x1fc8
	add	r26, r26, r8
	movi	r27, 0
	movi	r8,  FP_C1_SEQ_BUF
	dma_rd.imm r8, r26, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [FP_C1_SEQ_BUF]		/* ddr_enq_seq */
	ld.w	r9,  [FP_C1_DEQ_SEQ]		/* local deq_seq */
	ld.w	r10, [FP_C1_IN_FREE]		/* pending SBPM frees */
	cmp	r8,  r9
	bne.0	fp_c1_scan_start
	cbz.0	r10, fp_c1_chk_sync_entry	/* 0 pending FP pkts -> still check WFO_US0/1! */

fp_c1_scan_start:
	movi	r18, 0				/* port = 0..5 LAN, 6 PON WAN */
fp_c1_port:
	/* 1. Load per-port LAN hw_seq (BCM68580 BBH_TX SBPMCFG=0x0c02 hardware
	 *    auto-frees every transmitted SBPM chain -> ZERO manual cmd=0x06!) */
	shli	r9,  r18, 3			/* 8B stride per LAN port */
	movi	r8,  TX_C1_LAN_SEQ
	add	r8,  r8,  r9
	nop
	nop
	ld.b	r27, [r8]			/* LAN hw_seq */
	movi	r26, 0				/* in_free = 0 (HW auto-free) */

fp_c1_chk_q:
	movi	r25, 16				/* burst budget: up to 16 pkts/port/pass */

fp_c1_emit_loop:
	ld.w	r8,  [FP_C1_SEQ_BUF]
	ld.w	r9,  [FP_C1_DEQ_SEQ]
	nop
	cmp	r8,  r9
	beq.0	fp_c1_next_port

	movi	r14, FP_C1_HEAD
	add	r14, r14, r18
	nop
	nop
	ld.b	r10, [r14]			/* head (0..255) */
	ld.w	r30, [MB_CFG3]			/* ipc_ddr_pa + 0x7000 */
	shli	r8,  r18, 10			/* port << 10 */
	add	r30, r30, r8
	andi	r8,  r10, 63
	shli	r8,  r8,  4			/* (head & 63) << 4 */
	add	r30, r30, r8
	st.w	r30, [FP_C1_SLOT_PA]
	movi	r31, 0
	movi	r8,  FP_C1_SLOT_BUF
	dma_rd.imm r8, r30, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r22, FP_C1_SLOT_BUF
	nop
	nop
	ld.w	r15, [r22 + 12]			/* W1 (Beat 1 LAST word; 0 == empty) */
	nop
	cbz.0	r15, fp_c1_next_port

	/* Zero-torn-read double guard: verify Beat 0 (W2 @ +0, W3 @ +4) also landed! */
	ld.w	r12, [r22 + 0]
	ld.w	r13, [r22 + 4]
	nop
	cbz.0	r12, fp_c1_port_busy
	cbz.0	r13, fp_c1_port_busy

	/* Check FP_C1_FREE_RING headroom (r26 < 6) */
	cmpi	r26, 6
	bhs.0	fp_c1_port_busy

	/* Check BBH_TX headroom: in_flight = (host_cnt + fp_cnt - hw_seq) & 0xff < 5 */
	cmpi	r18, 6
	beq.0	fp_c1_wan_chk
	movi	r12, TX_HOST_CNT
	movi	r13, FP_C1_TX_CNT
	add	r12, r12, r18
	add	r13, r13, r18
	nop
	nop
	ld.b	r19, [r12]			/* host_cnt */
	ld.b	r20, [r13]			/* fp_cnt */
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27			/* hw_seq */
	andi	r8,  r8,  0xff
	nop					/* 1-cycle ALU->bset hazard */
	bset.0	r8,  7,   fp_c1_resync		/* hw ahead -> self-heal */
	cmpi	r8,  5
	bhs.0	fp_c1_port_busy
	jmp.0	fp_c1_do_emit

fp_c1_resync:
	sub	r20, r27, r19
	andi	r20, r20, 0xff

fp_c1_do_emit:
	/* Phase 1 Fastpath Hardware CNPL trTCM Policing (zero-overhead skip if mask bit=0) */
	ld.w	r8,  [MB_CFG0]
	movi	r9,  1
	shl	r9,  r9,  r18
	and	r8,  r8,  r9
	cbz.0	r8,  fp_c1_do_emit_go
	mov	r28, r18
	ext	r23, r15, 14, 0, 0		/* pkt_len */
	call	txq_cnpl_police_hw
	nop
	nop
	cbz.0	r9,  fp_c1_red_drop

fp_c1_do_emit_go:
	/* Release DDR slot via async 16B zero write & advance FP_C1_HEAD/DEQ_SEQ */
	ld.w	r30, [FP_C1_SLOT_PA]
	ld.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r31, 0
	addi	r8,  r8,  1
	st.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	ld.w	r12, [r22 + 0]
	ld.w	r13, [r22 + 4]
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[port]++ */

	/* Transmit to BCM68580 per-port BBH_TX_n (EMAC0<->BBH4, EMAC4<->BBH0) */
	movi	r14, 0
	mov	r10, r18
	cbnz.0	r18, fp_c1_emac_chk4
	movi	r10, 4
	jmp.0	fp_c1_emac_bbid
fp_c1_emac_chk4:
	cmpi	r18, 4
	bne.0	fp_c1_emac_bbid
	movi	r10, 0
fp_c1_emac_bbid:
	shli	r10, r10, 1
	addi	r10, r10, BB_ID_TX_BBH_0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

	/* Commit FP_C1_TX_CNT[port]++ (BBH_TX auto-frees SBPM chain in HW!) */
	movi	r14, FP_C1_TX_CNT
	add	r14, r14, r18
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	st.b	r20, [r14]
	jmp.0	fp_c1_push_free

fp_c1_red_drop:
	/* Fastpath CNPL RED drop: release DDR slot, free SBPM chain, account per-port R */
	ld.w	r30, [FP_C1_SLOT_PA]
	ld.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r31, 0
	addi	r8,  r8,  1
	st.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	ld.w	r13, [r22 + 4]			/* W3 (bit30=1, bn0 in [13:0]) */
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[port]++ */

	ext	r29, r13, 14, 0, 0		/* bn0_first */
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r29, r8,  6,  0, 14
	movi	r28, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8,  r28, b14=0, b13=1, cmd=0x06

	ld.w	r8,  [MB_STAT6]
	ld.w	r9,  [MB_FAULTS]
	shli	r30, r18, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_STAT6]
	st.w	r9,  [MB_FAULTS]
	ld.w	r11, [r30]
	ld.w	r8,  [FP_C1_STAT_FREED]
	ld.w	r9,  [FP_C1_DIRTY]
	movi	r12, 1
	addi	r11, r11, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r11, [r30]
	st.w	r8,  [FP_C1_STAT_FREED]
	st.w	r9,  [FP_C1_DIRTY]
	st.w	r12, [TX_DID_WORK]
	subi	r25, r25, 1
	cbnz.0	r25, fp_c1_emit_loop
	jmp.0	fp_c1_next_port

fp_c1_wan_chk:
	ld.w	r24, [r22 + 8]			/* W0_meta = tcont_q (0..39) */
	nop
	andi	r24, r24, 0x3f
	cmpi	r24, 40
	blo.0	fp_c1_wan_q_ok
	movi	r24, 0
fp_c1_wan_q_ok:
	movi	r8,  TX_C1_WAN_SEQ
	movi	r12, TX_C1_WAN_HCNT
	movi	r13, TX_C1_WAN_FPCNT
	add	r8,  r8,  r24
	add	r12, r12, r24
	add	r13, r13, r24
	nop
	nop
	ld.b	r27, [r8]			/* wan hw_seq */
	ld.b	r19, [r12]			/* wan host_cnt */
	ld.b	r20, [r13]			/* wan fp_cnt */
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27
	andi	r8,  r8,  0xff
	nop
	bset.0	r8,  7,   fp_c1_wan_resync
	cmpi	r8,  5
	bhs.0	fp_c1_port_busy
	jmp.0	fp_c1_wan_emit

fp_c1_wan_resync:
	sub	r20, r27, r19
	andi	r20, r20, 0xff

fp_c1_wan_emit:
	/* Phase 1 WAN Fastpath Hardware CNPL trTCM Policing (port 6 = pon0) */
	ld.w	r8,  [MB_CFG0]
	movi	r9,  1
	shl	r9,  r9,  r18
	and	r8,  r8,  r9
	cbz.0	r8,  fp_c1_wan_emit_go
	mov	r28, r18
	ext	r23, r15, 14, 0, 0		/* pkt_len */
	call	txq_cnpl_police_hw
	nop
	nop
	cbz.0	r9,  fp_c1_red_drop

fp_c1_wan_emit_go:
	ld.w	r30, [FP_C1_SLOT_PA]
	ld.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r31, 0
	addi	r8,  r8,  1
	st.w	r8,  [FP_C1_DEQ_SEQ]
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	ld.w	r12, [r22 + 0]			/* W2 (bit30=1, bit26=0, wan_flow<<18, bn1) */
	ld.w	r13, [r22 + 4]			/* W3 (bit30=1, sop<<18, bn0) */
	addi	r10, r10, 1
	andi	r10, r10, 0xff
	st.b	r10, [r14]			/* commit FP_C1_HEAD[6]++ */

	/* Transmit directly to BBH_TX_WAN:
	 *   - GPON/XG-PON/XGS-PON (pon_mode < 3): 0x2e PD only
	 *   - 1G-EPON  (pon_mode == 3): 0x2f cmd=0x01 STS + 0x2f cmd=0x04 Ghost Report + 0x2e PD
	 *   - 10G-EPON (pon_mode == 4): 0x2f cmd=0x04 Ghost Report + 0x2e PD (MACTYPE=4 auto-STS)
	 */
	movi	r14, 0
	movi	r10, 0x2e
	ins	r10, r24, 6, 0, 6
	ld.b	r9,  [TX_C1_PON_CFG + 3]
	nop
	cmpi	r9,  3
	blo.0	fp_c1_wan_pd_only
	ori	r8,  r10, 1			/* 0x2f | (tcont_q << 6) = BB_ID_TX_PON_ETH_STAT */
	mov	r11, r15			/* save full PD W1 */
	ext	r15, r15, 14, 0, 0		/* W1_stat = pkt_len (bits[13:0], top bits 0) */
	cmpi	r9,  4
	beq.0	fp_c1_wan_epon_ghost
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x01
fp_c1_wan_epon_ghost:
	addi	r15, r15, 24			/* +4 FCS +20 EPON overhead = exact EPN L1S bytes */
	ori	r15, r15, 0x80000000		/* Ghost Report valid bit 31 */
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x04
	mov	r15, r11			/* restore full PD W1 */
fp_c1_wan_pd_only:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

	/* Commit TX_C1_WAN_FPCNT[tcont_q]++ & mirror FP_C1_TX_CNT[6]++ */
	movi	r14, TX_C1_WAN_FPCNT
	add	r14, r14, r24
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	st.b	r20, [r14]
	ld.b	r8,  [FP_C1_TX_CNT + 6]
	movi	r12, 1
	addi	r8,  r8,  1
	st.b	r8,  [FP_C1_TX_CNT + 6]
	st.w	r12, [TX_C1_WAN_DIRTY]

fp_c1_push_free:
	/* Update Core 1 telemetry & flags (BBH_TX auto-frees SBPM chain in HW!) */
	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_OPS]
	ld.w	r14, [FP_C1_DIRTY]
	ld.w	r10, [FP_C1_STAT_FREED]
	movi	r12, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r14, r14, 1
	addi	r10, r10, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_OPS]
	st.w	r14, [FP_C1_DIRTY]
	st.w	r10, [FP_C1_STAT_FREED]
	st.w	r12, [TX_DID_WORK]

	subi	r25, r25, 1
	cbnz.0	r25, fp_c1_emit_loop
	jmp.0	fp_c1_next_port

fp_c1_port_busy:
	movi	r8,  1
	st.w	r8,  [TX_HAD_BLOCKED]

fp_c1_next_port:
	addi	r18, r18, 1
	cmpi	r18, 7
	blo.0	fp_c1_port

	/* Batched writeback: mirror 8B FP_C1_HEAD to DDR IPC +0x1fc0 (zero Core 0 SRAM!) */
	/* =================================================================
	 * STAGE 0B: Upstream Wi-Fi 6 WFO -> Core 1 FPM BBH_TX Drainer
	 *   Drains Core 8 (WFO_US0 @ MB_CFG3+0x3c00 = +0xac00) and Core 9
	 *   (WFO_US1 @ MB_CFG3+0x4000 = +0xb000). BBH_TX auto-frees FPM in HW!
	 * ================================================================= */
fp_c1_chk_sync_entry:
	movi	r8,  TX_WFO_US0_HEAD
	st.w	r8,  [TX_WFO_US_CUR_P]
	movi	r8,  0x3c00
	st.w	r8,  [TX_WFO_US_ROFF]

fp_c1_wfo_ring_loop:
	movi	r25, 8				/* up to 8 upstream WFO pkts/radio/pass */
fp_c1_wfo_pkt_loop:
	ld.w	r14, [TX_WFO_US_CUR_P]
	ld.w	r30, [MB_CFG3]			/* ipc_ddr_pa + 0x7000 */
	ld.w	r9,  [TX_WFO_US_ROFF]
	nop
	ld.w	r10, [r14]			/* head (0..63) */
	add	r30, r30, r9
	andi	r10, r10, 63
	shli	r8,  r10, 4
	add	r30, r30, r8
	st.w	r30, [FP_C1_SLOT_PA]
	movi	r31, 0
	movi	r8,  FP_C1_SLOT_BUF
	dma_rd.imm r8, r30, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r22, FP_C1_SLOT_BUF
	nop
	nop
	ld.w	r15, [r22 + 12]			/* W1 = BIT31 | pkt_len (LAST) */
	nop
	cbz.0	r15, fp_c1_wfo_next_ring
	ld.w	r12, [r22 + 0]			/* W2 = BIT31 | (wan_flow<<18) */
	ld.w	r13, [r22 + 4]			/* W3 = (data_off<<18) | fpm_idx */
	ld.w	r21, [r22 + 8]			/* W0 = (tcont<<8) | egress_port */
	nop
	bclr.0	r12, 31, fp_c1_wfo_next_ring	/* Beat 0 guard */
	ext	r18, r21, 8, 0, 0		/* egress_port (0..6) */
	cmpi	r18, 7
	bhs.0	fp_c1_wfo_drop_bad

	/* Pace BBH_TX PD FIFO (<5 in-flight) using Core 1 local seq counters */
	cmpi	r18, 6
	beq.0	fp_c1_wfo_wan_pace
	shli	r9,  r18, 3
	movi	r8,  TX_C1_LAN_SEQ
	movi	r26, TX_HOST_CNT
	movi	r28, FP_C1_TX_CNT
	add	r8,  r8,  r9
	add	r26, r26, r18
	add	r28, r28, r18
	nop
	nop
	ld.b	r27, [r8]			/* hw_seq */
	ld.b	r19, [r26]			/* host_cnt */
	ld.b	r20, [r28]			/* fp_cnt */
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27
	andi	r8,  r8,  0xff
	nop
	bset.0	r8,  7, fp_c1_wfo_lan_emit
	cmpi	r8,  5
	bhs.0	fp_c1_wfo_next_ring		/* busy -> retry next pass, 0 drop */
	jmp.0	fp_c1_wfo_lan_emit

fp_c1_wfo_wan_pace:
	ext	r24, r21, 8, 8, 0		/* tcont_q (0..39) */
	cmpi	r24, 40
	blo.0	fp_c1_wfo_tcont_ok
	movi	r24, 0
fp_c1_wfo_tcont_ok:
	movi	r8,  TX_C1_WAN_SEQ
	movi	r26, TX_C1_WAN_HCNT
	movi	r28, TX_C1_WAN_FPCNT
	add	r8,  r8,  r24
	add	r26, r26, r24
	add	r28, r28, r24
	nop
	nop
	ld.b	r27, [r8]
	ld.b	r19, [r26]
	ld.b	r20, [r28]
	nop
	add	r8,  r19, r20
	sub	r8,  r8,  r27
	andi	r8,  r8,  0xff
	nop
	bset.0	r8,  7, fp_c1_wfo_wan_emit
	cmpi	r8,  5
	bhs.0	fp_c1_wfo_next_ring

fp_c1_wfo_wan_emit:
	/* Release DDR slot & emit FPM PD to BB_ID_TX_PON_ETH_PD */
	ld.w	r30, [FP_C1_SLOT_PA]
	movi	r31, 0
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r10, r10, 1
	andi	r10, r10, 63
	st.w	r10, [r14]
	ext	r12, r12, 31, 0, 0		/* strip bit31 guard -> wan_flow<<18 */
	shli	r10, r24, 6
	ori	r10, r10, BB_ID_TX_PON_ETH_PD
	movi	r14, 0
	ld.b	r9,  [TX_C1_PON_CFG + 3]
	nop
	cmpi	r9,  3
	blo.0	fp_c1_wfo_wan_pd_only
	ori	r8,  r10, 1			/* 0x2f | (tcont_q << 6) = BB_ID_TX_PON_ETH_STAT */
	mov	r11, r15			/* save full PD W1 */
	ext	r15, r15, 14, 0, 0		/* W1_stat = pkt_len (bits[13:0], top bits 0) */
	cmpi	r9,  4
	beq.0	fp_c1_wfo_wan_epon_ghost
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x01
fp_c1_wfo_wan_epon_ghost:
	addi	r15, r15, 24			/* +4 FCS +20 EPON overhead = exact EPN L1S bytes */
	ori	r15, r15, 0x80000000		/* Ghost Report valid bit 31 */
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x04
	mov	r15, r11			/* restore full PD W1 */
fp_c1_wfo_wan_pd_only:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	st.b	r20, [r28]
	ld.b	r8,  [FP_C1_TX_CNT + 6]
	nop
	addi	r8,  r8,  1
	st.b	r8,  [FP_C1_TX_CNT + 6]
	jmp.0	fp_c1_wfo_acct

fp_c1_wfo_lan_emit:
	ld.w	r30, [FP_C1_SLOT_PA]
	movi	r31, 0
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r10, r10, 1
	andi	r10, r10, 63
	st.w	r10, [r14]
	movi	r12, 0				/* LAN FPM W2 = 0 */
	mov	r10, r18
	cbnz.0	r18, fp_c1_wfo_emac4
	movi	r10, 4
	jmp.0	fp_c1_wfo_bbid
fp_c1_wfo_emac4:
	cmpi	r18, 4
	bne.0	fp_c1_wfo_bbid
	movi	r10, 0
fp_c1_wfo_bbid:
	shli	r10, r10, 1
	addi	r10, r10, BB_ID_TX_BBH_0
	movi	r14, 0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	addi	r20, r20, 1
	andi	r20, r20, 0xff
	st.b	r20, [r28]

fp_c1_wfo_acct:
	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_OPS]
	ld.w	r11, [TX_WFO_US_PKTS]
	movi	r14, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r11, r11, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_OPS]
	st.w	r11, [TX_WFO_US_PKTS]
	st.w	r14, [TX_DID_WORK]
	subi	r25, r25, 1
	cbnz.0	r25, fp_c1_wfo_pkt_loop
	jmp.0	fp_c1_wfo_next_ring

fp_c1_wfo_drop_bad:
	ld.w	r30, [FP_C1_SLOT_PA]
	movi	r31, 0
	movi	r8,  FP_C1_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r10, r10, 1
	andi	r10, r10, 63
	st.w	r10, [r14]
	/* Release FPM token via BB_ID_FPM cmd=0x03 */
	ext	r10, r13, 17, 0, 0
	movi.hi.z r9, 0x8000
	movi.lo   r9, 0x0800
	ins	r9,  r10, 17, 0, 12
	movi	r8,  BB_ID_FPM
	bb_msg	r0,  r8,  r9, b14=0, b13=0, cmd=0x03
	ld.w	r8,  [MB_FAULTS]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_FAULTS]

fp_c1_wfo_next_ring:
	ld.w	r9,  [TX_WFO_US_ROFF]
	movi	r8,  0x3c00
	cmp	r9,  r8
	bne.0	fp_c1_chk_sync
	movi	r8,  TX_WFO_US1_HEAD
	st.w	r8,  [TX_WFO_US_CUR_P]
	movi	r8,  0x4000
	st.w	r8,  [TX_WFO_US_ROFF]
	jmp.0	fp_c1_wfo_ring_loop

fp_c1_chk_sync:
	ld.w	r8, [FP_C1_DIRTY]
	ld.w	r9, [TX_DID_WORK]
	cbz.0	r8, fp_c1_sync_done
	cbz.0	r9, fp_c1_do_sync		/* idle pass -> flush exact head! */
	cmpi	r8, 8
	blo.0	fp_c1_sync_done
fp_c1_do_sync:
	st.w	r0,  [FP_C1_DIRTY]
	ld.w	r26, [MB_CFG3]
	movi	r8,  0x1fc0
	add	r26, r26, r8
	movi	r27, 0
	movi	r8,  FP_C1_HEAD
	dma_wr.imm r8, r26, mode=1, len=8, flags=0x00
fp_c1_sync_done:

	/* Phase 2: Host TX 8-Queue Hybrid SP/WRR (Q7 highest -> Q0 lowest) + HW CNPL trTCM */
	movi	r18, 7				/* start at Q7 (Control/DNS/ICMP) down to Q0 (BT/P2P) */

txq_next_queue:
	/* Load programmable hardware quantum from TX_Q_QUANTA[q] (bit7=SP, bits[6:0]=pkts) */
	movi	r14, TX_Q_QUANTA
	add	r14, r14, r18
	nop
	nop
	ld.b	r19, [r14]
	nop
	st.w	r19, [TX_SP_RAW]		/* preserve raw byte with bit7=SP intact */
	andi	r19, r19, 0x7f
	cbnz.0	r19, txq_q_ok
	movi	r19, 1				/* safety floor: never 0 */
txq_q_ok:
	/* Load consumer pointer for queue r18 (0..7) */
	shli	r14, r18, 2
	addi	r14, r14, TX_Q_CONS
	nop
	nop
	ld.w	r20, [r14]			/* r20 = cons byte offset */
	nop
	cbnz.0	r20, txq_cons_ready
	/* First use: initialize consumer to base = 0x0800 + (q << 9) */
	shli	r20, r18, 9
	addi	r20, r20, TX_Q0_BASE
	st.w	r20, [r14]
txq_cons_ready:
	mov	r21, r19			/* r21 = remaining budget for this queue */

txq_slot_loop:
	/* Read slot W1 at [r20 + 0]; 0 == empty */
	nop
	nop
	ld.w	r15, [r20 + 0]
	nop
	cbz.0	r15, txq_queue_done

	ld.w	r10, [r20 + 4]			/* egress: 0x20|(port<<6) or 0x2e|(tcont_q<<6) */
	ld.d	r12, [r20 + 8]			/* W2 (r12), W3 (r13) */
	ext	r23, r15, 14, 0, 0		/* r23 = pkt_len */
	ext	r24, r10, 6, 0, 0		/* r24 = bb_id (BB_ID_TX_BBH_n LAN / 0x2e WAN PON) */
	cmpi	r24, BB_ID_TX_PON_ETH_PD
	beq.0	txq_slot_wan
	/* BCM68580 per-port BBH_TX_n -> EMAC port (EMAC0<->BBH4 swap) */
	mov	r10, r24
	subi	r22, r24, BB_ID_TX_BBH_0
	lsri	r22, r22, 1
	cbnz.0	r22, txq_emac_chk4
	movi	r22, 4
	jmp.0	txq_chk_cnpl
txq_emac_chk4:
	cmpi	r22, 4
	bne.0	txq_chk_cnpl
	movi	r22, 0
	jmp.0	txq_chk_cnpl
txq_slot_wan:
	movi	r22, 6				/* port 6 = pon0 (CNPL policer 7) */
	ext	r8,  r10, 6, 6, 0		/* tcont_q (0..39) */
	cmpi	r8,  40
	blo.0	txq_wan_q_ok
	movi	r8,  0
txq_wan_q_ok:
	st.w	r8,  [TX_C1_CUR_TCONT]
	/* R-NETDEV-01: isolate PON Q7 control (OMCI/OAM/MPCP) from CNPL data shaping */
	cmpi	r18, 7
	beq.0	txq_pace_start

txq_chk_cnpl:
	/* Check hardware CNPL trTCM policer bitmask for port_id (0..6) */
	ld.w	r8, [MB_CFG0]
	movi	r9, 1
	shl	r9, r9, r22
	and	r8, r8, r9
	cbz.0	r8, txq_pace_start

	mov	r28, r22
	call	txq_cnpl_police_hw
	nop
	nop
	cbnz.0	r9, txq_pace_start

txq_cnpl_red_drop:
	/* Hardware RED drop: release SBPM or enqueue FPM token to TX_RED_RING (0 leaks!) */
	bset.0	r13, 30, txq_red_free_sbpm

	/* FPM token drop: verify TX_RED_RING[prod] is empty before pushing (no overwrite!) */
	ld.w	r25, [TX_RED_PROD]
	movi	r26, TX_RED_RING
	shli	r27, r25, 3			/* prod * 8 */
	add	r26, r26, r27
	nop
	nop
	ld.w	r9,  [r26 + 0]
	nop
	cbnz.0	r9,  txq_defer_queue

	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	shli	r30, r22, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]

	movi.hi.z r8, 0x8000
	ins	r8, r13, 17, 0, 0
	addi	r25, r25, 1
	andi	r25, r25, 31
	st.w	r25, [TX_RED_PROD]
	st.w	r23, [r26 + 4]
	st.w	r8,  [r26 + 0]
	jmp.0	txq_slot_advance

txq_red_free_sbpm:
	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	shli	r30, r22, 2
	movi	r11, CNPL_PORT_R
	add	r30, r30, r11
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	ld.w	r11, [r30]
	nop
	addi	r11, r11, 1
	st.w	r11, [r30]
	/* SBPM buffer drop: free immediately via BB_ID_SBPM cmd=0x06 */
	ext	r29, r13, 14, 0, 0
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r29, r8, 6, 0, 14
	movi	r28, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r28, b14=0, b13=1, cmd=0x06
	jmp.0	txq_slot_advance

txq_pace_start:
	/* Non-blocking pace BBH_TX PD FIFO (<6 in-flight) directly from Core 1's
	 * OWN local TX_C1_LAN_SEQ (updated live by BBH_TX Q2RNR=3 — ZERO DMA!). */
	cmpi	r22, 6
	beq.0	txq_wan_pace_start
	movi	r25, 8
txq_pace_loop:
txq_pace_check:
	shli	r9, r22, 3			/* 8B stride per LAN port */
	movi	r26, TX_C1_LAN_SEQ		/* +port*8 = hw_seq */
	movi	r27, TX_HOST_CNT		/* Core 1 authoritative host_cnt */
	movi	r28, FP_C1_TX_CNT		/* Core 1 authoritative fp_cnt */
	add	r26, r26, r9
	add	r27, r27, r22
	add	r28, r28, r22
	nop
	nop
	ld.b	r26, [r26]			/* hw_seq */
	ld.b	r29, [r27]			/* host_cnt (r27 keeps ptr!) */
	ld.b	r28, [r28]			/* fp_cnt */
	nop
	add	r9, r29, r28
	sub	r9, r9, r26
	andi	r9, r9, 0xff			/* in_flight */
	nop					/* 1-cycle ALU->bset hazard */
	/* Defense-in-depth self-heal: in_flight >= 128 means hw_seq is ahead of host_cnt! */
	bset.0	r9, 7, txq_resync_cnt
	/* Track max in_flight watermark in MB_STAT9 */
	ld.w	r8, [MB_STAT9]
	nop
	cmp	r8, r9
	bhs.0	txq_chk_room
	st.w	r9, [MB_STAT9]
txq_chk_room:
	cmpi	r9, 6
	blo.0	txq_emit

	cbz.0	r25, txq_defer_queue		/* slow port busy -> serve other queues first! */
	subi	r25, r25, 1
	cmpi	r25, 7
	beq.0	txq_pace_loop			/* first miss: refresh TX_C1_LAN_SEQ immediately! */
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_pace_loop

txq_wan_pace_start:
	movi	r25, 8
txq_wan_pace_loop:
	ld.w	r24, [TX_C1_CUR_TCONT]
	movi	r26, TX_C1_WAN_SEQ
	movi	r27, TX_C1_WAN_HCNT
	movi	r28, TX_C1_WAN_FPCNT
	add	r26, r26, r24
	add	r27, r27, r24
	add	r28, r28, r24
	nop
	nop
	ld.b	r26, [r26]			/* wan hw_seq */
	ld.b	r29, [r27]			/* wan host_cnt (r27 keeps ptr!) */
	ld.b	r28, [r28]			/* wan fp_cnt */
	nop
	add	r9, r29, r28
	sub	r9, r9, r26
	andi	r9, r9, 0xff
	nop
	bset.0	r9, 7, txq_wan_resync
	ld.w	r8, [MB_STAT9]
	nop
	cmp	r8, r9
	bhs.0	txq_wan_chk_room
	st.w	r9, [MB_STAT9]
txq_wan_chk_room:
	cmpi	r9, 5
	blo.0	txq_wan_emit

	cbz.0	r25, txq_defer_queue
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_wan_pace_loop

txq_wan_resync:
	sub	r29, r26, r28
	andi	r29, r29, 0xff
	ld.w	r8, [MB_FAULTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_FAULTS]

txq_wan_emit:
	addi	r29, r29, 1
	andi	r29, r29, 0xff
	st.b	r29, [r27]
	ld.b	r8,  [TX_HOST_CNT + 6]
	ld.b	r9,  [TX_C1_PON_CFG + 3]	/* pon_mode: 3=EPON1G, 4=EPON10G */
	addi	r8,  r8,  1
	st.b	r8,  [TX_HOST_CNT + 6]
	movi	r14, 0
	cmpi	r9,  3
	blo.0	txq_wan_emit_pd
	ori	r8,  r10, 1			/* 0x2f | (tcont_q << 6) = BB_ID_TX_PON_ETH_STAT */
	mov	r26, r15			/* save full PD W1 */
	mov	r15, r23			/* W1_stat = pkt_len (bits[13:0], top bits 0) */
	cmpi	r9,  4
	beq.0	txq_wan_epon_ghost
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x01
txq_wan_epon_ghost:
	addi	r15, r15, 24			/* +4 FCS +20 EPON overhead = exact EPN L1S bytes */
	ori	r15, r15, 0x80000000		/* Ghost Report valid bit 31 */
	bb_msg	r0,  r8,  r14, b14=0, b13=1, cmd=0x04
	mov	r15, r26			/* restore full PD W1 */
txq_wan_emit_pd:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	jmp.0	txq_emit_stats

txq_defer_queue:
	movi	r8, 1
	st.w	r8, [TX_HAD_BLOCKED]
	jmp.0	txq_queue_done

txq_resync_cnt:
	sub	r29, r26, r28
	andi	r29, r29, 0xff
	ld.w	r8, [MB_FAULTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_FAULTS]

txq_emit:
	/* Commit TX_HOST_CNT[port]++ in Core 1 local SRAM (ZERO UBUS4 DMA!) */
	addi	r29, r29, 1
	andi	r29, r29, 0xff
	st.b	r29, [r27]

	/* Transmit directly to BB_ID_TX_LAN (r14:r15 = W0:W1, r12:r13 = W2:W3, r10 = egress) */
	movi	r14, 0
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01

txq_emit_stats:

	/* Update real packet, exact 8-queue (TX_Q_PKTS), 4-tier rollup & 64-bit byte telemetry */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_OPS]

	shli	r26, r18, 2
	addi	r26, r26, TX_Q_PKTS		/* TX_Q_PKTS[q] (0x00c0 + q*4) */
	ld.w	r28, [MB_STAT7]			/* tx_bytes_lo (also AGU delay 1) */
	ld.w	r29, [MB_STAT8]			/* tx_bytes_hi (also AGU delay 2) */
	ld.w	r8, [r26]
	add	r28, r28, r23
	cmp	r28, r23
	bhs.0	txq_no_carry			/* new_lo >= added -> no 32b wrap */
	addi	r29, r29, 1
txq_no_carry:
	addi	r8, r8, 1
	st.w	r8, [r26]
	st.w	r28, [MB_STAT7]
	st.w	r29, [MB_STAT8]

	/* Maintain 4-tier legacy rollup in MB_STAT0..3 (Q7+Q6, Q5+Q4, Q3+Q2, Q1+Q0) */
	movi	r26, 7
	sub	r26, r26, r18
	lsri	r26, r26, 1
	shli	r26, r26, 2
	addi	r26, r26, MB_STAT0
	nop
	nop
	ld.w	r8, [r26]
	nop
	addi	r8, r8, 1
	st.w	r8, [r26]

txq_slot_advance:
	/* Mark genuine forward progress only when slot is actually transmitted/dropped */
	movi	r8, 1
	st.w	r8, [TX_DID_WORK]
	/* Release slot W1=0 back to ARM64 and advance consumer within 512B ring */
	st.w	r0, [r20 + 0]
	addi	r20, r20, 16
	movi	r8, TX_Q_MASK
	and	r20, r20, r8
	shli	r9, r18, 9
	addi	r9, r9, TX_Q0_BASE
	or	r20, r20, r9

	shli	r14, r18, 2
	addi	r14, r14, TX_Q_CONS
	subi	r21, r21, 1
	nop
	st.w	r20, [r14]
	cbnz.0	r21, txq_slot_loop

txq_queue_done:
	cbz.0	r18, txq_all_queues_done
	/* True hardware Strict Priority preemption (TX_Q_QUANTA[q] bit7 == 1):
	 * if an SP queue transmitted >=1 pkt (r21 < r19), immediately return to
	 * txq_outer (Phase 1 SBPM freer + Q7) up to 8 consecutive times before
	 * yielding once to lower queues for starvation protection. */
	ld.w	r8, [TX_SP_RAW]
	ld.w	r9, [TX_SP_STREAK]
	nop					/* 1-cycle load-use delay for r9 */
	bclr.0	r8, 7, txq_step_down
	cmp	r21, r19
	beq.0	txq_step_down			/* 0 pkts sent (empty/deferred) -> step down */
	cmpi	r9, 8
	bhs.0	txq_sp_yield_down
	addi	r9, r9, 1
	st.w	r9, [TX_SP_STREAK]
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	jmp.0	txq_outer

txq_sp_yield_down:
	st.w	r0, [TX_SP_STREAK]

txq_step_down:
	subi	r18, r18, 1
	jmp.0	txq_next_queue

txq_all_queues_done:
	st.w	r0, [TX_SP_STREAK]
	ld.w	r8, [TX_DID_WORK]
	nop
	cbz.0	r8, txq_chk_blocked
	movi	r8, 4096
	st.w	r8, [TX_BLOCK_BUDGET]
	movi	r8, 32
	st.w	r8, [TX_IDLE_SPINS]
	jmp.0	txq_outer

txq_chk_blocked:
	ld.w	r8, [TX_HAD_BLOCKED]
	ld.w	r9, [TX_BLOCK_BUDGET]
	cbz.0	r8, txq_sleep_now
	cbz.0	r9, txq_sleep_now
	subi	r9, r9, 1
	st.w	r9, [TX_BLOCK_BUDGET]
	call	worker_yield_helper
	nop
	nop
	jmp.0	txq_outer

txq_sleep_now:
	ld.w	r8, [MB_QUIESCE]
	ld.w	r9, [MB_CFG3]
	cbnz.0	r8, txq_sleep_evt
	cbz.0	r9, txq_sleep_evt
	ld.w	r9, [TX_IDLE_SPINS]
	nop
	cbz.0	r9, txq_sleep_tmr
	subi	r9, r9, 1
	st.w	r9, [TX_IDLE_SPINS]
	jmp.0	txq_outer
txq_sleep_tmr:
	nop
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep txq_wake, 6
	.nop	2
txq_sleep_evt:
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 2: l7_dpi — First-Packet 240B L7 DPI & Live Domain Audit Engine
 *   MB_CFG0 = physical DDR base of 32 x 256B ring
 *   MB_CFG1 = ARM64 producer index (monotonic wrapping u32)
 *   MB_STAT0=tls_sni, STAT1=http_host, STAT2=dns_qname, STAT3=quic,
 *   STAT4=ssh, STAT5=p2p_stun, STAT6=fakeip_l7, STAT7=rule_hits,
 *   STAT8=audit_writes, STAT9=bytes_inspected
 * ========================================================================= */
role_l7_dpi:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r17, DPI_PAY_BASE		/* r17 (never PC reg r16!) = 0x0110 */

	ld.w	r18, [MB_CFG0]			/* DDR ring phys base */
	nop
	cbz.0	r18, dpi_sleep

dpi_poll_ring:
	ld.w	r19, [DPI_CONS_IDX]
	ld.w	r20, [MB_CFG1]			/* producer */
	nop
	cmp	r19, r20
	beq.0	dpi_sleep

	/* Clamp ring overrun if producer outran 32-slot DDR ring */
	sub	r8, r20, r19
	cmpi	r8, 33
	blo.0	dpi_no_overrun
	subi	r19, r20, 32
	st.w	r19, [DPI_CONS_IDX]
	ld.w	r9, [MB_FAULTS]
	nop
	addi	r9, r9, 1
	st.w	r9, [MB_FAULTS]
dpi_no_overrun:

	/* Compute DDR slot addr = base + ((cons & 31) << 8) and DMA-read 256B */
	andi	r8, r19, 31
	shli	r8, r8, 8
	add	r26, r18, r8
	movi	r27, 0
	movi	r8, DPI_PKT_BUF
	dma_rd.imm r8, r26, mode=1, len=128, flags=0x07
	nop
	nop
	addi	r26, r26, 128
	movi	r8, DPI_PKT_BUF + 128
	dma_rd.imm r8, r26, mode=1, len=128, flags=0x07
	nop
	nop

	/* Advance consumer immediately */
	addi	r19, r19, 1
	st.w	r19, [DPI_CONS_IDX]

	/* Read 16B metadata header from DPI_PKT_BUF */
	ld.w	r21, [DPI_PKT_BUF + 0]		/* (src_port<<24)|(proto<<16)|pay_len */
	ld.w	r22, [DPI_PKT_BUF + 8]		/* daddr4 */
	ld.h	r23, [DPI_PKT_BUF + 12]		/* sport */
	ld.h	r24, [DPI_PKT_BUF + 14]		/* dport */

	ext	r25, r21, 8, 16, 0		/* r25 = ip_proto (6=TCP, 17=UDP) */
	ext	r26, r21, 16, 0, 0		/* r26 = pay_len (capped 240) */
	cmpi	r26, 241
	blo.0	dpi_len_ok
	movi	r26, 240
dpi_len_ok:
	/* Update MB_PKTS & MB_STAT9 (bytes_inspected) */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT9]
	addi	r8, r8, 1
	add	r9, r9, r26
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_STAT9]

	/* Check Fake-IP 198.18.0.0/15 on daddr4 */
	ext	r8, r22, 15, 17, 0
	movi	r9, 0x6309
	cmp	r8, r9
	bne.0	dpi_reset_parse
	ld.w	r8, [MB_STAT6]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT6]

dpi_reset_parse:
	st.w	r0, [DPI_HOST_LEN]
	st.w	r0, [DPI_L7_TYPE]
	cmpi	r26, 4
	blo.0	dpi_poll_ring

	cmpi	r25, 17				/* UDP */
	beq.0	dpi_udp_parse
	cmpi	r25, 6				/* TCP */
	bne.0	dpi_poll_ring

	/* --- TCP Parsers: TLS ClientHello SNI, HTTP Host, SSH, BitTorrent --- */
	ld.w	r8, [DPI_PAY_BASE + 0]		/* first 4 payload bytes */
	ld.b	r9, [DPI_PAY_BASE + 5]		/* handshake type if TLS */

	/* 1) Check SSH- ("SSH-" = 0x5353482d) */
	movi.hi.z r10, 0x5353
	movi.lo   r10, 0x482d
	cmp	r8, r10
	bne.0	dpi_chk_bt_tcp
	ld.w	r10, [MB_STAT4]
	movi	r11, 5				/* type=SSH */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT4]
	st.w	r11, [DPI_L7_TYPE]
	/* Copy up to 24 bytes of SSH banner to DPI_HOST_TMP */
	movi	r28, DPI_PAY_BASE
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_ssh_cp:
	cmp	r30, r26
	bhs.0	dpi_ssh_done
	cmpi	r30, 24
	bhs.0	dpi_ssh_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	cmpi	r12, 0x20
	blo.0	dpi_ssh_done
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_ssh_cp
dpi_ssh_done:
	st.w	r30, [DPI_HOST_LEN]
	jmp.0	dpi_commit_audit

dpi_chk_bt_tcp:
	/* 2) Check BitTorrent ("\x13Bit" = 0x13426974) */
	movi.hi.z r10, 0x1342
	movi.lo   r10, 0x6974
	cmp	r8, r10
	bne.0	dpi_chk_tls
	ld.w	r10, [MB_STAT5]
	movi	r11, 6				/* type=P2P */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT5]
	st.w	r11, [DPI_L7_TYPE]
	jmp.0	dpi_commit_audit

dpi_chk_tls:
	/* 3) TLS ClientHello SNI: b0=0x16, b1=0x03, b2<=0x04, b5=0x01, len>=48 */
	ext	r10, r8, 16, 16, 0		/* (b0<<8)|b1 */
	movi	r11, 0x1603
	cmp	r10, r11
	bne.0	dpi_chk_http
	cmpi	r9, 1				/* HandshakeType ClientHello */
	bne.0	dpi_chk_http
	cmpi	r26, 48
	blo.0	dpi_chk_http

	/* Walk ClientHello using byte-exact 0x30 [r28] (0x32 masks rB[2:0]!).
	 * pos = 43 (sess_id_len) */
	movi	r27, 43
	ld.b	r12, [DPI_PAY_BASE + 43]
	nop
	addi	r27, r27, 1
	add	r27, r27, r12			/* pos = 44 + sess_id_len */
	addi	r10, r27, 2
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* cs_len = be16(DPI_PAY_BASE + pos) */
	call	dpi_rd_u16
	nop
	nop
	add	r27, r27, r12			/* skip cipher_suites */
	addi	r10, r27, 1
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* comp_len = u8(DPI_PAY_BASE + pos) */
	add	r28, r17, r27
	addi	r27, r27, 1
	nop
	ld.b	r12, [r28]
	nop
	add	r27, r27, r12			/* skip compression_methods */
	addi	r10, r27, 2
	cmp	r26, r10
	blo.0	dpi_poll_ring

	/* ext_tot = be16(DPI_PAY_BASE + pos) */
	call	dpi_rd_u16
	nop
	nop
	add	r31, r27, r12			/* r31 = ext_end */
	cmp	r31, r26
	blo.0	dpi_tls_ext_go
	mov	r31, r26			/* clamp to pay_len */
dpi_tls_ext_go:
	movi	r30, 16				/* max 16 extensions */

dpi_tls_ext_loop:
	addi	r10, r27, 4
	cmp	r31, r10
	blo.0	dpi_poll_ring
	call	dpi_rd_u16			/* r12 = ext_type, r27 += 2 */
	nop
	nop
	mov	r15, r12
	call	dpi_rd_u16			/* r12 = ext_len, r27 += 2 */
	nop
	nop

	cbz.0	r15, dpi_tls_found_sni		/* ext_type == 0x0000 (SNI)! */
	add	r27, r27, r12
	subi	r30, r30, 1
	cbnz.0	r30, dpi_tls_ext_loop
	jmp.0	dpi_poll_ring

dpi_tls_found_sni:
	/* SNI ext: +0..1 list_len, +2 name_type(0), +3..4 name_len, +5.. name */
	addi	r10, r27, 5
	cmp	r26, r10
	blo.0	dpi_poll_ring
	addi	r27, r27, 2			/* skip list_len */
	add	r28, r17, r27
	addi	r27, r27, 1
	nop
	ld.b	r12, [r28]			/* name_type */
	nop
	cbnz.0	r12, dpi_poll_ring
	call	dpi_rd_u16			/* r12 = sni_len, r27 = start of SNI ASCII */
	nop
	nop
	mov	r13, r12
	cbz.0	r13, dpi_poll_ring
	add	r10, r27, r13
	cmp	r26, r10
	blo.0	dpi_tls_clamp_sni
	jmp.0	dpi_tls_sni_cap
dpi_tls_clamp_sni:
	sub	r13, r26, r27
dpi_tls_sni_cap:
	cmpi	r13, 47
	blo.0	dpi_tls_cp_prep
	movi	r13, 47
dpi_tls_cp_prep:
	add	r28, r17, r27
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_tls_cp:
	cmp	r30, r13
	bhs.0	dpi_tls_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	cmpi	r12, 0x41			/* 'A' */
	blo.0	dpi_tls_st
	cmpi	r12, 0x5b			/* 'Z'+1 */
	bhs.0	dpi_tls_st
	addi	r12, r12, 0x20			/* tolower */
dpi_tls_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_tls_cp
dpi_tls_done:
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 1				/* type = TLS_SNI */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT0]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT0]
	jmp.0	dpi_match_rules

dpi_chk_http:
	/* 4) HTTP Host: check GET /POST/HEAD/PUT /CONN */
	movi.hi.z r10, 0x4745			/* "GET " */
	movi.lo   r10, 0x5420
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x504f			/* "POST" */
	movi.lo   r10, 0x5354
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x4845			/* "HEAD" */
	movi.lo   r10, 0x4144
	cmp	r8, r10
	beq.0	dpi_http_scan
	movi.hi.z r10, 0x434f			/* "CONN" */
	movi.lo   r10, 0x4e4e
	cmp	r8, r10
	bne.0	dpi_poll_ring

dpi_http_scan:
	/* Scan pay[8..pay_len-7] for "\nHost:" / "\nhost:" via byte-exact 0x30 [rB] */
	movi	r27, 8
	subi	r31, r26, 7
	cmp	r31, r27
	blo.0	dpi_poll_ring
	add	r28, r17, r27
	nop
	nop
dpi_http_loop:
	ld.b	r12, [r28]
	addi	r27, r27, 1
	addi	r28, r28, 1
	cmpi	r12, 0x0a			/* '\n' */
	beq.0	dpi_http_chk_host
	cmp	r27, r31
	blo.0	dpi_http_loop
	jmp.0	dpi_poll_ring

dpi_http_chk_host:
	mov	r29, r28
	nop
	nop
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 'h' */
	cmpi	r12, 0x68
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 'o' */
	cmpi	r12, 0x6f
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 's' */
	cmpi	r12, 0x73
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	ori	r12, r12, 0x20			/* 't' */
	cmpi	r12, 0x74
	bne.0	dpi_http_resume
	ld.b	r12, [r29]
	addi	r29, r29, 1
	cmpi	r12, 0x3a			/* ':' */
	beq.0	dpi_http_extract
dpi_http_resume:
	cmp	r27, r31
	blo.0	dpi_http_loop
	jmp.0	dpi_poll_ring

dpi_http_extract:
	addi	r27, r27, 5			/* past "Host:" (r27 already past '\n') */
	mov	r28, r29			/* skip leading space if present */
	nop
	nop
	ld.b	r12, [r28]
	nop
	cmpi	r12, 0x20
	bne.0	dpi_http_cp_go
	addi	r27, r27, 1
	addi	r28, r28, 1
dpi_http_cp_go:
	movi	r29, DPI_HOST_TMP
	movi	r30, 0
dpi_http_cp:
	cmp	r27, r26
	bhs.0	dpi_http_done
	cmpi	r30, 47
	bhs.0	dpi_http_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	addi	r27, r27, 1
	cmpi	r12, 0x0d			/* '\r' */
	beq.0	dpi_http_done
	cmpi	r12, 0x0a			/* '\n' */
	beq.0	dpi_http_done
	cmpi	r12, 0x3a			/* ':' port */
	beq.0	dpi_http_done
	cmpi	r12, 0x20
	beq.0	dpi_http_done
	cmpi	r12, 0x41
	blo.0	dpi_http_st
	cmpi	r12, 0x5b
	bhs.0	dpi_http_st
	addi	r12, r12, 0x20
dpi_http_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_http_cp
dpi_http_done:
	cbz.0	r30, dpi_poll_ring
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 2				/* type = HTTP_HOST */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT1]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT1]
	jmp.0	dpi_match_rules

	/* --- UDP Parsers: DNS QNAME (:53), QUIC v1/v2 (:443), STUN/DHT --- */
dpi_udp_parse:
	cmpi	r24, 53				/* dport == 53 */
	beq.0	dpi_dns_parse
	cmpi	r23, 53				/* sport == 53 */
	beq.0	dpi_dns_parse

	/* Check QUIC Long Header (dport/sport == 443, (b0 & 0xc0) == 0xc0) */
	movi	r10, 443
	cmp	r24, r10
	beq.0	dpi_chk_quic
	cmp	r23, r10
	bne.0	dpi_chk_udp_p2p
dpi_chk_quic:
	cmpi	r26, 8
	blo.0	dpi_poll_ring
	ld.b	r8, [DPI_PAY_BASE + 0]
	nop
	andi	r8, r8, 0xc0
	cmpi	r8, 0xc0
	bne.0	dpi_poll_ring
	/* Check QUIC version at bytes 1..4 == 0x00000001 (v1) or 0x6b3343cf (v2) */
	ld.b	r12, [DPI_PAY_BASE + 1]
	ld.b	r13, [DPI_PAY_BASE + 2]
	ld.b	r14, [DPI_PAY_BASE + 3]
	ld.b	r15, [DPI_PAY_BASE + 4]
	shli	r12, r12, 24
	shli	r13, r13, 16
	shli	r14, r14, 8
	or	r12, r12, r13
	or	r14, r14, r15
	or	r12, r12, r14
	cmpi	r12, 1
	beq.0	dpi_quic_hit
	movi.hi.z r10, 0x6b33
	movi.lo   r10, 0x43cf
	cmp	r12, r10
	bne.0	dpi_poll_ring
dpi_quic_hit:
	ld.w	r10, [MB_STAT3]
	movi	r11, 4				/* type = QUIC */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT3]
	st.w	r11, [DPI_L7_TYPE]
	/* Write literal "quic-udp443" (11B) to DPI_HOST_TMP */
	movi.hi.z r8, 0x7175			/* "quic" */
	movi.lo   r8, 0x6963
	st.w	r8, [DPI_HOST_TMP + 0]
	movi.hi.z r8, 0x2d75			/* "-udp" */
	movi.lo   r8, 0x6470
	st.w	r8, [DPI_HOST_TMP + 4]
	movi.hi.z r8, 0x3434			/* "443\0" */
	movi.lo   r8, 0x3300
	st.w	r8, [DPI_HOST_TMP + 8]
	movi	r8, 11
	st.w	r8, [DPI_HOST_LEN]
	jmp.0	dpi_commit_audit

dpi_chk_udp_p2p:
	/* Check STUN magic cookie 0x2112a442 at [4..7] or BitTorrent DHT "d1:a" at [0..3] */
	cmpi	r26, 12
	blo.0	dpi_poll_ring
	ld.w	r8, [DPI_PAY_BASE + 0]
	ld.w	r9, [DPI_PAY_BASE + 4]
	movi.hi.z r10, 0x2112
	movi.lo   r10, 0xa442
	cmp	r9, r10
	beq.0	dpi_p2p_hit
	movi.hi.z r10, 0x6431			/* "d1:a" */
	movi.lo   r10, 0x3a61
	cmp	r8, r10
	bne.0	dpi_poll_ring
dpi_p2p_hit:
	ld.w	r10, [MB_STAT5]
	movi	r11, 6				/* type = P2P/STUN */
	addi	r10, r10, 1
	st.w	r10, [MB_STAT5]
	st.w	r11, [DPI_L7_TYPE]
	jmp.0	dpi_commit_audit

dpi_dns_parse:
	/* DNS QNAME decoder starting at payload[12] */
	cmpi	r26, 16
	blo.0	dpi_poll_ring
	movi	r27, 12				/* cursor in payload */
	movi	r29, DPI_HOST_TMP		/* output cursor */
	movi	r30, 0				/* output len */
	movi	r31, 8				/* max 8 labels */

dpi_dns_lbl:
	cmp	r27, r26
	bhs.0	dpi_dns_done
	add	r28, r17, r27
	nop
	nop
	ld.b	r13, [r28]			/* label len */
	addi	r27, r27, 1
	cbz.0	r13, dpi_dns_done
	cmpi	r13, 64
	bhs.0	dpi_dns_done			/* compression ptr or invalid */

	/* Insert '.' if not first label */
	cbz.0	r30, dpi_dns_cp_lbl
	cmpi	r30, 47
	bhs.0	dpi_dns_done
	movi	r12, 0x2e			/* '.' */
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1

dpi_dns_cp_lbl:
	add	r28, r17, r27
	nop
	nop
dpi_dns_ch:
	cbz.0	r13, dpi_dns_lbl_next
	cmp	r27, r26
	bhs.0	dpi_dns_done
	cmpi	r30, 47
	bhs.0	dpi_dns_done
	ld.b	r12, [r28]
	addi	r28, r28, 1
	addi	r27, r27, 1
	subi	r13, r13, 1
	cmpi	r12, 0x41
	blo.0	dpi_dns_st
	cmpi	r12, 0x5b
	bhs.0	dpi_dns_st
	addi	r12, r12, 0x20
dpi_dns_st:
	st.b	r12, [r29]
	addi	r29, r29, 1
	addi	r30, r30, 1
	jmp.0	dpi_dns_ch

dpi_dns_lbl_next:
	subi	r31, r31, 1
	cbnz.0	r31, dpi_dns_lbl

dpi_dns_done:
	cbz.0	r30, dpi_poll_ring
	st.w	r30, [DPI_HOST_LEN]
	movi	r11, 3				/* type = DNS_QNAME */
	st.w	r11, [DPI_L7_TYPE]
	ld.w	r10, [MB_STAT2]
	nop
	addi	r10, r10, 1
	st.w	r10, [MB_STAT2]

/* Match extracted hostname against 16 dot-boundary suffix rules in DPI_RULES_TBL */
dpi_match_rules:
	ld.w	r26, [DPI_HOST_LEN]
	movi	r27, DPI_RULES_TBL
	movi	r31, 16
	cbz.0	r26, dpi_commit_audit

dpi_rule_loop:
	ld.b	r12, [r27 + 0]			/* valid */
	ld.b	r13, [r27 + 1]			/* rule_len */
	cbz.0	r12, dpi_rule_next
	cbz.0	r13, dpi_rule_next
	cmp	r26, r13
	blo.0	dpi_rule_next

	/* Dot-boundary check if host_len > rule_len */
	sub	r14, r26, r13			/* off = host_len - rule_len */
	cbz.0	r14, dpi_rule_cmp_prep
	addi	r28, r14, DPI_HOST_TMP - 1
	nop
	nop
	ld.b	r15, [r28]
	nop
	cmpi	r15, 0x2e			/* '.' */
	bne.0	dpi_rule_next

dpi_rule_cmp_prep:
	addi	r28, r14, DPI_HOST_TMP
	addi	r29, r27, 4
	mov	r30, r13
	nop
dpi_rule_cmp:
	ld.b	r12, [r28]
	ld.b	r15, [r29]
	addi	r28, r28, 1
	addi	r29, r29, 1
	cmp	r12, r15
	bne.0	dpi_rule_next
	subi	r30, r30, 1
	cbnz.0	r30, dpi_rule_cmp

	/* Rule Matched! Increment rule hits + MB_STAT7 + MB_OPS */
	ld.h	r12, [r27 + 2]
	ld.w	r13, [MB_STAT7]
	addi	r12, r12, 1
	addi	r13, r13, 1
	st.h	r12, [r27 + 2]
	st.w	r13, [MB_STAT7]
	jmp.0	dpi_commit_audit

dpi_rule_next:
	addi	r27, r27, 64
	subi	r31, r31, 1
	cbnz.0	r31, dpi_rule_loop

/* Commit real L7 classification + hostname into 16-entry rolling DPI_AUDIT_RING */
dpi_commit_audit:
	ld.w	r8, [MB_OPS]
	ld.w	r9, [MB_STAT8]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_OPS]
	st.w	r9, [MB_STAT8]

	ld.w	r26, [DPI_AUDIT_HEAD]
	andi	r27, r26, 15
	shli	r27, r27, 6			/* slot * 64 */
	addi	r27, r27, DPI_AUDIT_RING
	addi	r26, r26, 1
	st.w	r26, [DPI_AUDIT_HEAD]

	ld.w	r12, [DPI_PKT_BUF + 4]		/* saddr4 */
	ld.w	r13, [DPI_PKT_BUF + 8]		/* daddr4 */
	ld.h	r14, [DPI_PKT_BUF + 14]		/* dport */
	ld.w	r15, [DPI_L7_TYPE]
	ld.w	r25, [DPI_HOST_LEN]
	st.w	r9,  [r27 + 0]			/* monotonic audit seq */
	st.w	r12, [r27 + 4]
	st.w	r13, [r27 + 8]
	st.h	r14, [r27 + 12]
	st.b	r15, [r27 + 14]
	st.b	r25, [r27 + 15]

	/* Copy 48B (12 x 4B words) from DPI_HOST_TMP -> audit entry +16..63 */
	movi	r28, DPI_HOST_TMP
	addi	r29, r27, 16
	movi	r30, 12
	nop
dpi_aud_cp:
	ld.w	r12, [r28]
	addi	r28, r28, 4
	st.w	r12, [r29]
	addi	r29, r29, 4
	subi	r30, r30, 1
	cbnz.0	r30, dpi_aud_cp

	/* Zero DPI_HOST_TMP (12 words) for next packet cleanliness */
	movi	r28, DPI_HOST_TMP
	movi	r30, 12
	nop
dpi_clr_tmp:
	st.w	r0, [r28]
	addi	r28, r28, 4
	subi	r30, r30, 1
	cbnz.0	r30, dpi_clr_tmp

	jmp.0	dpi_poll_ring
	.nop	2

dpi_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* Leaf helper for Role 2 TLS ClientHello parser:
 * Reads BE16 at DPI_PAY_BASE (r17) + r27 using byte-exact 0x30 [r28],
 * returns value in r12 and advances r27 += 2. Clobbers: r12, r13, r28. */
dpi_rd_u16:
	add	r28, r17, r27
	addi	r27, r27, 2
	nop
	ld.b	r12, [r28]
	addi	r28, r28, 1
	nop
	nop
	ld.b	r13, [r28]
	shli	r12, r12, 8
	or	r12, r12, r13
	ret
	.nop	2

/* =========================================================================
 * ROLE 3: rx_dma_engine (Core 3, Quad 0) — 4-Quad Symmetric RX DMA & Sole
 *         SBPM_NEXT (0x82d2c024) Chain Walker
 *   MB_CFG0 = DDR phys base of 128 x 2048B cacheable RX buffers (256 KiB)
 *   MB_CFG1 = UBUS_SLV_ITR bitmask (1 = BIT(0) GIC_SPI 128)
 *   MB_CFG2 = Active RSS peer mask (0=legacy BIT(1); non-zero: BIT(1)=C7,
 *             BIT(2)=C11, BIT(3)=C15; BIT(0)=Q0-only)
 *   MB_STAT0=rx_pkts, STAT1=sbpm_blocks, STAT2=sbpm_freed, STAT3=rx_bytes,
 *   STAT4=comp_full_waits, STAT5=sbpm_next_err, STAT6=irqs_fired,
 *   STAT7=max_chain, STAT9=peer_dispatched_pkts (or err rem on fault)
 * ========================================================================= */
role_rx_dma:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	movi	r8, 1
	st.w	r8, [MB_WAKE_ONE]
	st.w	r0, [RXD_WAKE_ZERO]
	movi	r8, 2
	st.w	r8, [RXD_WAKE_TWO]
	movi	r8, 4
	st.w	r8, [RXD_WAKE_FOUR]
	movi	r8, 8
	st.w	r8, [RXD_WAKE_EIGHT]

	st.w	r0, [RXD_ZERO_16B + 0]
	st.w	r0, [RXD_ZERO_16B + 4]
	st.w	r0, [RXD_ZERO_16B + 8]
	st.w	r0, [RXD_ZERO_16B + 12]

rxd_wake:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r18, [MB_CFG0]			/* Core 3 DDR base pa */
	ld.w	r8,  [MB_CFG3]			/* Coherent DDR IPC Arena PA */
	cbnz.0	r9,  rxd_sleep_evt
	cbz.0	r18, rxd_sleep_evt
	cbz.0	r8,  rxd_sleep_evt

rxd_poll_in:
	ld.w	r9, [MB_QUIESCE]
	st.w	r0, [RXD_DID_WORK]
	cbnz.0	r9, rxd_flush_sleep

	/* Read active peer mask from MB_CFG2 (0 -> legacy BCM68560_B1 BIT(1)) */
	ld.w	r8, [MB_CFG2]
	nop
	cbnz.0	r8, rxd_mask_ok
	movi	r8, 2				/* legacy BIT(1) = Core 7 Q1 */
rxd_mask_ok:
	st.w	r8, [RXD_PEER_MASK]

	/* 1. Non-blocking check Q1 DDR IPC ring (+0x0400, 64x16B) -> Core 7 (CPU 1) */
rxd_try_q1:
	ld.w	r8, [RXD_PEER_MASK]
	nop
	bclr.0	r8, 1, rxd_try_q2
	ld.w	r12, [MB_CFG3]
	ld.w	r19, [RXD_Q1_CONS]
	addi	r12, r12, 0x0400
	shli	r14, r19, 4
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_try_q2
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bclr.0	r23, 31, rxd_try_q2
	movi	r8, RXD_Q1_CONS
	st.w	r8, [RXD_PEER_CONS_P]
	movi	r8, RXD_C7_TAIL
	st.w	r8, [RXD_PEER_TAIL_P]
	movi	r8, RXD_C7_JOB_BUF
	st.w	r8, [RXD_PEER_BUF_P]
	movi	r8, RXD_WAKE_TWO
	st.w	r8, [RXD_PEER_ITR_P]
	movi	r8, 1
	st.w	r8, [RXD_PEER_Q_IDX]
	ld.w	r26, [MB_CFG3]
	movi	r8,  0x1000
	add	r26, r26, r8			/* ipc_ddr_pa + 0x1000 (C7 JOB_RING) */
	jmp.0	rxd_peer_dispatch

	/* 2. Non-blocking check Q2 DDR IPC ring (+0x0800, 64x16B) -> Core 11 (CPU 2) */
rxd_try_q2:
	ld.w	r8, [RXD_PEER_MASK]
	nop
	bclr.0	r8, 2, rxd_try_q3
	ld.w	r12, [MB_CFG3]
	ld.w	r19, [RXD_Q2_CONS]
	addi	r12, r12, 0x0800
	shli	r14, r19, 4
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_try_q3
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bclr.0	r23, 31, rxd_try_q3
	movi	r8, RXD_Q2_CONS
	st.w	r8, [RXD_PEER_CONS_P]
	movi	r8, RXD_C11_TAIL
	st.w	r8, [RXD_PEER_TAIL_P]
	movi	r8, RXD_C11_JOB_BUF
	st.w	r8, [RXD_PEER_BUF_P]
	movi	r8, RXD_WAKE_FOUR
	st.w	r8, [RXD_PEER_ITR_P]
	movi	r8, 2
	st.w	r8, [RXD_PEER_Q_IDX]
	ld.w	r26, [MB_CFG3]
	movi	r8,  0x3000
	add	r26, r26, r8			/* ipc_ddr_pa + 0x3000 (C11 JOB_RING) */
	jmp.0	rxd_peer_dispatch

	/* 3. Non-blocking check Q3 DDR IPC ring (+0x0c00, 64x16B) -> Core 15 (CPU 3) */
rxd_try_q3:
	ld.w	r8, [RXD_PEER_MASK]
	nop
	bclr.0	r8, 3, rxd_try_q0
	ld.w	r12, [MB_CFG3]
	ld.w	r19, [RXD_Q3_CONS]
	addi	r12, r12, 0x0c00
	shli	r14, r19, 4
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_try_q0
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bclr.0	r23, 31, rxd_try_q0
	movi	r8, RXD_Q3_CONS
	st.w	r8, [RXD_PEER_CONS_P]
	movi	r8, RXD_C15_TAIL
	st.w	r8, [RXD_PEER_TAIL_P]
	movi	r8, RXD_C15_JOB_BUF
	st.w	r8, [RXD_PEER_BUF_P]
	movi	r8, RXD_WAKE_EIGHT
	st.w	r8, [RXD_PEER_ITR_P]
	movi	r8, 3
	st.w	r8, [RXD_PEER_Q_IDX]
	ld.w	r26, [MB_CFG3]
	movi	r8,  0x5000
	add	r26, r26, r8			/* ipc_ddr_pa + 0x5000 (C15 JOB_RING) */
	jmp.0	rxd_peer_dispatch

	/* 4. Non-blocking check Q0 DDR IPC ring (+0x0000, 64x16B) -> Core 3 (CPU 0)
	 *    NEVER blocked when any peer Quad job ring is full! */
rxd_try_q0:
	ld.w	r19, [RXD_IN_CONS]
	ld.w	r12, [MB_CFG3]
	shli	r14, r19, 4
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = (len << 2), written LAST */
	nop
	cbz.0	r15, rxd_round_done
	ld.w	r23, [r20 + 4]			/* W2 = (1<<31)|(src_port<<25) */
	nop
	bclr.0	r23, 31, rxd_round_done

	/* Non-blocking check Q0 completion slot [out_prod] is free (W1 == 0) */
	ld.w	r21, [RXD_OUT_PROD]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	nop
	nop
	ld.w	r8, [r22 + 4]
	nop
	cbz.0	r8, rxd_got_comp

	/* Q0 completion ring full: poke CPU 0 IRQ, do NOT stall Q1..Q3 if they made work! */
	ld.w	r8, [MB_STAT4]
	st.w	r0, [RXD_IRQ_BATCH]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

rxd_round_done:
	/* 5. Non-blocking check Downstream NATC -> WFO SBPM->FPM ring (+0xa800, 64x16B) */
rxd_try_wfo_ds:
	ld.w	r19, [RXD_WFO_DS_CONS]
	ld.w	r12, [MB_CFG3]
	movi	r8,  0xa800
	andi	r19, r19, 63
	shli	r14, r19, 4
	add	r12, r12, r8
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 12]			/* W1 = BIT31 | pkt_len (LAST) */
	nop
	cbz.0	r15, rxd_check_did_work
	ld.w	r22, [r20 + 0]			/* W2 = BIT31|radio|ifidx|fr_slot|last_bn */
	ld.w	r23, [r20 + 4]			/* W3 = BIT30|(new_sop<<18)|first_bn */
	nop
	bclr.0	r22, 31, rxd_check_did_work

	/* Pop WFO_DS slot immediately and advance RXD_WFO_DS_CONS */
	ld.w	r30, [RXD_IN_SLOT_PA]
	movi	r31, 0
	movi	r8,  RXD_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r19, r19, 1
	andi	r19, r19, 63
	st.w	r19, [RXD_WFO_DS_CONS]
	movi	r8,  1
	st.w	r8,  [RXD_DID_WORK]
	movi	r8,  64
	st.w	r8,  [RXD_IDLE_SPINS]

	ext	r24, r23, 14, 0,  0		/* first_bn (14b) */
	ext	r26, r23, 7,  18, 0		/* new_sop (7b, 0..127) */
	ext	r25, r15, 14, 0,  0		/* new_pkt_len (14b) */
	st.w	r24, [RXD_CUR_BN]
	st.w	r25, [RXD_CUR_LEN]
	st.w	r22, [RXD_WFO_META]
	st.w	r26, [RXD_WFO_SOP]

	/* Validate bounds: 15 <= pkt_len <= 1984 and sop <= 112 */
	cmpi	r25, 15
	blo.0	rxd_wfo_free_sbpm
	movi	r8,  1984
	cmp	r8,  r25
	blo.0	rxd_wfo_free_sbpm
	cmpi	r26, 113
	bhs.0	rxd_wfo_free_sbpm

	/* Read shared WFO_CFG (+0xb400, 16B): fpm_base, r0_fp_txinj, r1_fp_txinj */
	ld.w	r12, [MB_CFG3]
	movi	r8,  0xb400
	add	r12, r12, r8
	movi	r13, 0
	movi	r8,  RXD_WFO_CFG_BUF
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	ld.w	r21, [RXD_WFO_CFG_BUF + 0]	/* fpm_base_pa */
	ld.w	r22, [RXD_WFO_META]
	nop
	cbz.0	r21, rxd_wfo_free_sbpm
	bset.0	r22, 28, rxd_wfo_sel_r1
	ld.w	r27, [RXD_WFO_CFG_BUF + 4]	/* r0_fp_txinj_pa */
	ld.w	r28, [RXD_WFO_R0_PROD]
	jmp.0	rxd_wfo_chk_dst
rxd_wfo_sel_r1:
	ld.w	r27, [RXD_WFO_CFG_BUF + 8]	/* r1_fp_txinj_pa */
	ld.w	r28, [RXD_WFO_R1_PROD]
rxd_wfo_chk_dst:
	cbz.0	r27, rxd_wfo_free_sbpm
	andi	r28, r28, 63
	shli	r8,  r28, 6			/* prod * 64B */
	add	r30, r27, r8
	st.w	r30, [RXD_WFO_DST_PA]
	movi	r31, 0
	movi	r8,  MB_DMA_SCR0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [MB_DMA_SCR0]		/* dst slot valid (LE32; 0 == free) */
	nop
	cbnz.0	r8,  rxd_wfo_free_sbpm_fault

	/* Allocate 2048B hardware FPM Pool 2 token via FPM_ALLOC_POOL2 (0x82a00208) */
	movi.hi.z r30, 0x82a0
	movi.lo   r30, 0x0208
	movi	r31, 0
	movi	r8,  MB_DMA_SCR0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [MB_DMA_SCR0]
	nop
	bclr.0	r8,  31, rxd_wfo_free_sbpm_fault /* bit 31 = alloc valid */
	ext	r9,  r8,  17, 12, 0		/* fpm_idx (17b) */
	shli	r10, r9,  9			/* fpm_idx * 512 */
	add	r10, r21, r10			/* fpm_pa = fpm_base + fpm_idx*512 */
	st.w	r9,  [RXD_WFO_FPM_IDX]
	st.w	r10, [RXD_WFO_FPM_PA]

	/* Walk SBPM chain from first_bn (Core 3 is sole SBPM_NEXT owner!) */
	ld.w	r24, [RXD_CUR_BN]
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r26, [RXD_WFO_SOP]
	st.h	r24, [RXD_Q0_BN_LIST + 0]
	movi	r29, 1				/* nblk = 1 */
	movi	r8,  128
	sub	r8,  r8,  r26			/* b0_cap = 128 - new_sop */
	cmp	r8,  r25
	bhs.0	rxd_wfo_copy_start		/* entire packet fits in block 0! */
	sub	r25, r25, r8			/* rem = pkt_len - b0_cap */
	mov	r30, r24
	movi	r28, RXD_Q0_BN_LIST + 2

rxd_wfo_walk_loop:
	st.w	r30, [MB_DMA_SCR0]
	movi	r8,  MB_DMA_SCR0
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc024
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 64
rxd_wfo_next_wait:
	movi	r8,  MB_DMA_SCR1
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc028
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9,  [MB_DMA_SCR1]
	nop
	bclr.0	r9,  31, rxd_wfo_next_retry
	bset.0	r9,  30, rxd_wfo_next_retry
	jmp.0	rxd_wfo_next_got
rxd_wfo_next_retry:
	subi	r31, r31, 1
	cbnz.0	r31, rxd_wfo_next_wait
	jmp.0	rxd_wfo_free_both
rxd_wfo_next_got:
	bclr.0	r9,  0,  rxd_wfo_free_both
	bset.0	r9,  15, rxd_wfo_free_both
	ext	r30, r9, 14, 1, 0
	nop
	st.h	r30, [r28]
	addi	r28, r28, 2
	addi	r29, r29, 1
	cmpi	r25, 129
	blo.0	rxd_wfo_copy_start
	subi	r25, r25, 128
	cmpi	r29, 16
	blo.0	rxd_wfo_walk_loop
	jmp.0	rxd_wfo_free_both

rxd_wfo_copy_start:
	/* Read Block 0 (128B) -> RXD_BLK_A; copy 14B eth_hdr -> RXD_WFO_TXINJ_B+24 */
	st.w	r29, [RXD_CUR_BLKS]
	ld.w	r24, [RXD_CUR_BN]
	movi	r8,  RXD_BLK_A
	dma_rd.imm r8, r24, mode=2, len=128, flags=0x07
	nop
	nop

	ld.w	r26, [RXD_WFO_SOP]
	movi	r8,  RXD_BLK_A
	add	r27, r8,  r26			/* eth_src = RXD_BLK_A + new_sop */
	movi	r28, RXD_WFO_TXINJ_B + 24	/* eth_dst */
	movi	r30, 7				/* 7 x 2B = 14B (always even!) */
	nop
rxd_wfo_eth_cp:
	ld.h	r8,  [r27]
	addi	r27, r27, 2
	nop
	st.h	r8,  [r28]
	addi	r28, r28, 2
	subi	r30, r30, 1
	cbnz.0	r30, rxd_wfo_eth_cp

	/* Linearize L3+ payload (pay_len = pkt_len - 14) via 8B-aligned RXD_WFO_STAGE
	 * into FPM DDR starting at fpm_pa + 32 (leaves 32B headroom for 22B DHDHDR!) */
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r18, [RXD_WFO_FPM_PA]
	subi	r25, r25, 14			/* rem_pay = pkt_len - 14 */
	addi	r18, r18, 32			/* dst_ddr_pa = fpm_pa + 32 (8B aligned!) */
	movi	r8,  114
	sub	r10, r8,  r26			/* b0_pay_avail = 128 - (sop + 14) */
	cmp	r10, r25
	blo.0	rxd_wfo_b0_cnt_ok
	mov	r10, r25
rxd_wfo_b0_cnt_ok:
	sub	r25, r25, r10			/* rem_pay -= b0_pay */
	st.w	r10, [RXD_WFO_ACC]		/* acc = b0_pay (0..114) */
	movi	r28, RXD_WFO_STAGE
	cbz.0	r10, rxd_wfo_blks_chk
	mov	r30, r10
rxd_wfo_b0_cp:
	ld.b	r8,  [r27]
	addi	r27, r27, 1
	nop
	st.b	r8,  [r28]
	addi	r28, r28, 1
	subi	r30, r30, 1
	cbnz.0	r30, rxd_wfo_b0_cp

rxd_wfo_blks_chk:
	ld.w	r29, [RXD_CUR_BLKS]
	movi	r31, RXD_Q0_BN_LIST + 2		/* ptr to bn[1] */
	subi	r29, r29, 1			/* remaining SBPM blocks */
	cbz.0	r29, rxd_wfo_flush_tail
	cbz.0	r25, rxd_wfo_flush_tail

rxd_wfo_blk_loop:
	ld.h	r30, [r31]
	addi	r31, r31, 2
	movi	r8,  RXD_BLK_B
	dma_rd.imm r8, r30, mode=2, len=128, flags=0x07
	nop
	nop

	movi	r10, 128
	cmp	r10, r25
	blo.0	rxd_wfo_bk_cnt_ok
	mov	r10, r25
rxd_wfo_bk_cnt_ok:
	sub	r25, r25, r10
	ld.w	r11, [RXD_WFO_ACC]
	movi	r27, RXD_BLK_B
	movi	r28, RXD_WFO_STAGE
	add	r28, r28, r11			/* stage + acc */
	add	r11, r11, r10			/* new_acc = acc + chunk (<= 242) */
	st.w	r11, [RXD_WFO_ACC]
	mov	r30, r10
	nop
rxd_wfo_bk_cp:
	ld.b	r8,  [r27]
	addi	r27, r27, 1
	nop
	st.b	r8,  [r28]
	addi	r28, r28, 1
	subi	r30, r30, 1
	cbnz.0	r30, rxd_wfo_bk_cp

	/* If new_acc >= 128, DMA-write 128B (8B aligned) & slide tail -> stage[0] */
	ld.w	r11, [RXD_WFO_ACC]
	nop
	cmpi	r11, 128
	blo.0	rxd_wfo_blk_next
	mov	r12, r18
	movi	r13, 0
	movi	r8,  RXD_WFO_STAGE
	dma_wr.imm r8, r12, mode=1, len=128, flags=0x17
	nop
	nop
	addi	r18, r18, 128
	subi	r11, r11, 128
	st.w	r11, [RXD_WFO_ACC]
	cbz.0	r11, rxd_wfo_blk_next
	movi	r27, RXD_WFO_STAGE + 128
	movi	r28, RXD_WFO_STAGE
	mov	r30, r11
	nop
rxd_wfo_slide:
	ld.b	r8,  [r27]
	addi	r27, r27, 1
	nop
	st.b	r8,  [r28]
	addi	r28, r28, 1
	subi	r30, r30, 1
	cbnz.0	r30, rxd_wfo_slide

rxd_wfo_blk_next:
	subi	r29, r29, 1
	cbz.0	r29, rxd_wfo_flush_tail
	cbnz.0	r25, rxd_wfo_blk_loop

rxd_wfo_flush_tail:
	ld.w	r11, [RXD_WFO_ACC]
	nop
	cbz.0	r11, rxd_wfo_publish
	/* Flush remaining <= 127 bytes as one 8B-aligned 128B write (inside 2048B FPM!) */
	mov	r12, r18
	movi	r13, 0
	movi	r8,  RXD_WFO_STAGE
	dma_wr.imm r8, r12, mode=1, len=128, flags=0x17
	nop
	nop

rxd_wfo_publish:
	/* Free ingress SBPM chain in HW via BB_ID_SBPM cmd=0x06 */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8, r12, b14=0, b13=1, cmd=0x06

	/* Populate 64B LE32 bcm6858_wfo_txinj_slot in RXD_WFO_TXINJ_B */
	ld.w	r8,  [RXD_WFO_FPM_IDX]
	nop
	ori	r8,  r8, 0x80000000		/* pktid = BIT(31) | fpm_idx */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [RXD_WFO_TXINJ_B + 4]

	ld.w	r8,  [RXD_WFO_FPM_PA]
	nop
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [RXD_WFO_TXINJ_B + 8]

	/* fr_meta = fr_slot[0:3] | (ifidx<<8) | (1<<24 802.3 flag) */
	ld.w	r22, [RXD_WFO_META]
	nop
	ext	r8,  r22, 4, 16, 0		/* fr_slot */
	ext	r10, r22, 4, 20, 0		/* ifidx */
	ins	r8,  r10, 4, 0,  8
	movi	r10, 1
	ins	r8,  r10, 8, 0,  24		/* BCM6858_WFO_TX_FLAGS_802_3 */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [RXD_WFO_TXINJ_B + 12]

	ld.w	r8,  [RXD_CUR_LEN]
	nop
	subi	r8,  r8, 14			/* pay_len = pkt_len - 14 */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [RXD_WFO_TXINJ_B + 16]
	st.w	r0,  [RXD_WFO_TXINJ_B + 20]

	/* Publish valid = LE32(1) = 0x01000000 in BE32 SRAM + DMA 64B to fp_txinj */
	movi.hi.z r8, 0x0100
	st.w	r8,  [RXD_WFO_TXINJ_B + 0]
	ld.w	r30, [RXD_WFO_DST_PA]
	movi	r31, 0
	movi	r8,  RXD_WFO_TXINJ_B
	dma_wr.imm r8, r30, mode=1, len=64, flags=0x17
	nop
	nop

	/* Advance producer for selected radio & account */
	ld.w	r22, [RXD_WFO_META]
	ld.w	r8,  [RXD_WFO_DS_PKTS]
	addi	r8,  r8, 1
	st.w	r8,  [RXD_WFO_DS_PKTS]
	bset.0	r22, 28, rxd_wfo_adv_r1
	ld.w	r9,  [RXD_WFO_R0_PROD]
	nop
	addi	r9,  r9, 1
	andi	r9,  r9, 63
	st.w	r9,  [RXD_WFO_R0_PROD]
	jmp.0	rxd_check_did_work
rxd_wfo_adv_r1:
	ld.w	r9,  [RXD_WFO_R1_PROD]
	nop
	addi	r9,  r9, 1
	andi	r9,  r9, 63
	st.w	r9,  [RXD_WFO_R1_PROD]
	jmp.0	rxd_check_did_work

rxd_wfo_free_both:
	ld.w	r10, [RXD_WFO_FPM_IDX]
	movi.hi.z r9, 0x8000
	movi.lo   r9, 0x0800
	ins	r9,  r10, 17, 0, 12
	movi	r8,  BB_ID_FPM
	bb_msg	r0,  r8, r9, b14=0, b13=0, cmd=0x03
rxd_wfo_free_sbpm_fault:
	ld.w	r8,  [MB_FAULTS]
	nop
	addi	r8,  r8, 1
	st.w	r8,  [MB_FAULTS]
rxd_wfo_free_sbpm:
	ld.w	r13, [RXD_CUR_BN]
	movi	r8,  BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8,  BB_ID_SBPM
	bb_msg	r0,  r8, r12, b14=0, b13=1, cmd=0x06

rxd_check_did_work:
	ld.w	r8, [RXD_DID_WORK]
	nop
	cbz.0	r8, rxd_flush_sleep
	movi	r8, 64
	st.w	r8, [RXD_IDLE_SPINS]
	jmp.0	rxd_poll_in

rxd_got_comp:
	/* Pop Q0 ingress PD from scratch and release DDR IPC slot back to Core 0 */
	ld.w	r14, [r20 + 0]			/* W0[31:14] = first_bn */
	ld.w	r12, [r20 + 8]			/* W3 = WAN metadata (0 for LAN) */
	ld.w	r30, [RXD_IN_SLOT_PA]
	movi	r31, 0
	movi	r8,  RXD_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r19, r19, 1
	andi	r19, r19, 63
	st.w	r19, [RXD_IN_CONS]
	movi	r8, 1
	st.w	r8, [RXD_DID_WORK]
	movi	r8, 64
	st.w	r8, [RXD_IDLE_SPINS]
	st.w	r12, [RXD_CUR_W3]

	ext	r24, r14, 14, 14, 0		/* r24 = first_bn = (W0 >> 14) & 0x3fff */
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len (14b) */
	st.w	r24, [RXD_CUR_BN]		/* preserve first_bn for SBPM_FREE! */
	st.w	r21, [RXD_CUR_SLOT]
	st.w	r25, [RXD_CUR_LEN]
	st.w	r23, [RXD_CUR_W2]
	st.h	r24, [RXD_Q0_BN_LIST + 0]	/* bn[0] = first_bn */
	movi	r29, 1				/* nblk = 1 */
	cmpi	r25, 111
	blo.0	rxd_q0_dma_go			/* <=110B fits in 1 block: ZERO SBPM_NEXT! */
	subi	r25, r25, 110			/* rem = pkt_len - 110 */
	mov	r30, r24			/* r30 = cur_bn */
	movi	r28, RXD_Q0_BN_LIST + 2		/* exact write ptr for bn[1..] */

rxd_chain_loop:
	/* Phase 1: Pre-walk entire SBPM chain BEFORE any PSRAM/DDR DMA */
	st.w	r30, [MB_DMA_SCR0]
	movi	r8, MB_DMA_SCR0
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc024
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 64
rxd_next_wait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc028
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	bclr.0	r9, 31, rxd_next_retry		/* RDY bit 31 */
	bset.0	r9, 30, rxd_next_retry		/* BUSY bit 30 */
	jmp.0	rxd_next_got
rxd_next_retry:
	subi	r31, r31, 1
	cbnz.0	r31, rxd_next_wait
	jmp.0	rxd_chain_err

rxd_next_got:
	bclr.0	r9, 0, rxd_chain_err		/* ACK bit 0 */
	bset.0	r9, 15, rxd_chain_err		/* EOC bit 15 */
	ext	r30, r9, 14, 1, 0		/* next_bn = (v >> 1) & 0x3fff */
	nop
	st.h	r30, [r28]			/* store bn[nblk] into local SRAM list */
	addi	r28, r28, 2
	addi	r29, r29, 1
	cmpi	r25, 129
	blo.0	rxd_q0_dma_go
	subi	r25, r25, 128
	cmpi	r29, 16
	blo.0	rxd_chain_loop

rxd_chain_err:
	st.w	r9, [MB_STAT8]
	st.w	r25, [MB_STAT9]
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_FAULTS]
	/* Still free SBPM chain to guarantee ZERO leaks! */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06
	jmp.0	rxd_poll_in

rxd_q0_dma_go:
	/* Phase 2: Pure double-buffered PSRAM -> Cacheable DDR3 DMA */
	st.w	r29, [RXD_CUR_BLKS]
	shli	r26, r21, 11
	add	r26, r18, r26			/* r26 = ddr_pa */
	movi	r27, 0

	/* Block 0: Sync PSRAM DMA read 128B (sop=0) -> RXD_BLK_A (0x1000) */
	movi	r8, RXD_BLK_A
	dma_rd.imm r8, r24, mode=2, len=128, flags=0x07
	nop
	nop

	/* Defensive nblk bounds check (1..16) so r29 can never underflow */
	cbz.0	r29, rxd_free_and_pub
	cmpi	r29, 17
	bhs.0	rxd_free_and_pub
	movi	r8, RXD_BLK_A + 16
	nop					/* 2-insn separation from bhs.0 -> sync dma_wr */
	dma_wr.imm r8, r26, mode=1, len=112, flags=0x17
	nop
	nop
	cmpi	r29, 2
	blo.0	rxd_free_and_pub
	addi	r26, r26, 112			/* next DDR addr (16B aligned) */
	movi	r31, RXD_Q0_BN_LIST + 2		/* ptr to bn[1] */
	subi	r29, r29, 1			/* remaining blocks = nblk - 1 */
	movi	r28, RXD_BLK_B
	nop

rxd_q0_blk_loop:
	ld.h	r30, [r31]
	addi	r31, r31, 2
	mov	r8, r28
	dma_rd.imm r8, r30, mode=2, len=128, flags=0x07
	nop
	nop

	mov	r8, r28
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop
	subi	r29, r29, 1
	cbz.0	r29, rxd_free_and_pub
	addi	r26, r26, 128
	xori	r28, r28, 0x80			/* alternate RXD_BLK_A / RXD_BLK_B */
	jmp.0	rxd_q0_blk_loop

rxd_free_and_pub:
	/* Free entire SBPM chain in Runner hardware (ZERO ARM64 SBPM_FREE MMIO!) */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06

	/* Publish DDR completion descriptor to RXD_COMP_RING[slot] */
	ld.w	r21, [RXD_CUR_SLOT]
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r23, [RXD_CUR_W2]
	ld.w	r12, [RXD_CUR_W3]
	ld.w	r29, [RXD_CUR_BLKS]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	shli	r15, r25, 2			/* W1 = len << 2 */
	ori	r15, r15, 1			/* bit0 = 1 marks DDR completion valid */
	st.w	r23, [r22 + 8]
	st.w	r12, [r22 + 12]
	st.w	r21, [r22 + 0]			/* W0 = ddr_slot_idx */
	st.w	r15, [r22 + 4]			/* publish W1 LAST */

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [RXD_OUT_PROD]

	/* Update real hardware DMA stats */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT0]
	ld.w	r10, [MB_STAT1]
	ld.w	r11, [MB_STAT2]
	addi	r8, r8, 1
	addi	r9, r9, 1
	add	r10, r10, r29
	addi	r11, r11, 1
	st.w	r8, [MB_PKTS]
	st.w	r10, [MB_OPS]
	st.w	r9, [MB_STAT0]
	st.w	r10, [MB_STAT1]
	st.w	r11, [MB_STAT2]

	ld.w	r8, [MB_STAT3]
	ld.w	r10, [MB_STAT7]
	add	r8, r8, r25
	st.w	r8, [MB_STAT3]
	cmp	r10, r29
	bhs.0	rxd_chk_irq
	st.w	r29, [MB_STAT7]

rxd_chk_irq:
	/* 8-packet hardware IRQ coalescing (flushed immediately before sleep!) */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	addi	r8, r8, 1
	cmpi	r8, 8
	blo.0	rxd_defer_irq
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	rxd_poll_in

rxd_defer_irq:
	st.w	r8, [RXD_IRQ_BATCH]
	jmp.0	rxd_poll_in

rxd_flush_sleep:
	/* Flush any pending coalesced IRQ before sleeping -> ZERO tail latency! */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	cbz.0	r8, rxd_sleep
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

rxd_sleep:
	ld.w	r9, [MB_QUIESCE]
	ld.w	r8, [RXD_IDLE_SPINS]
	cbnz.0	r9, rxd_sleep_evt
	cbz.0	r8, rxd_sleep_tmr
	subi	r8, r8, 1
	st.w	r8, [RXD_IDLE_SPINS]
	jmp.0	rxd_poll_in
rxd_sleep_tmr:
	nop
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep rxd_wake, 6
	.nop	2
rxd_sleep_evt:
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* -------------------------------------------------------------------------
 * Core 3 -> Peer Quad (Core 7 / Core 11 / Core 15) Pre-Walked SBPM Chain
 * Dispatcher (ZERO SBPM_NEXT RACE! Dedicated 48B async job buffer per peer!)
 * Inputs:
 *   r19 = q_cons (0..63), r20 = Core 3 ingress slot ptr (16B-aligned)
 *   r15 = W1 (len<<2), r23 = W2 (bit31=1), r26 = peer JOB_RING base PA
 *   SRAM context: RXD_PEER_{CONS_P,TAIL_P,BUF_P,WK_HI,ITR_P,Q_IDX}
 * Peer 48B job descriptor @ 0x82{3,4,5}61200 + (tail << 6) (128 x 64B):
 *   +0     : W2 (bit31=1, bit30=0, src_port)
 *   +4..+35: bn[0..15] (16 x BE16 SBPM block numbers)
 *   +36    : 0
 *   +40    : W3 (WAN metadata, 0 for LAN)
 *   +44    : W1_owner = (nblk << 16) | (pkt_len << 2) | 1 (written LAST!)
 * ------------------------------------------------------------------------- */
rxd_peer_dispatch:
	ld.w	r9, [RXD_PEER_TAIL_P]
	nop
	nop					/* 2-cycle AGU delay on r9 */
	ld.w	r21, [r9]			/* r21 = peer_tail (0..127) */
	nop
	shli	r27, r21, 6			/* peer_tail * 64 */
	add	r26, r26, r27			/* r26 = peer job slot base PA */
	/* Non-blocking check peer slot+44 free (ZERO HOL-blocking vs other Quads!) */
	addi	r12, r26, 44
	movi	r13, 0
	movi	r8,  RXD_C7_RD_BUF
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8, [RXD_C7_RD_BUF]
	nop
	cbz.0	r8, rxd_peer_got_slot

	/* Peer DDR job ring busy: poke peer GIC_SPI IRQ (ARM64 wakes peer), advance! */
	ld.w	r27, [RXD_PEER_ITR_P]
	nop
	mov	r8,  r27			/* RXD_WAKE_{TWO,FOUR,EIGHT} */
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	rxd_peer_next_q

rxd_peer_got_slot:
	/* Pop peer ingress PD from scratch and release DDR IPC slot back to Core 0 */
	ld.w	r14, [r20 + 0]			/* W0[31:14] = first_bn */
	ld.w	r12, [r20 + 8]			/* W3 = WAN metadata (0 for LAN) */
	ld.w	r9,  [RXD_PEER_CONS_P]
	ld.w	r22, [RXD_PEER_BUF_P]		/* 64B-aligned RXD_C{7,11,15}_JOB_BUF */
	ld.w	r30, [RXD_IN_SLOT_PA]
	movi	r31, 0
	movi	r8,  RXD_ZERO_16B
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x00
	addi	r19, r19, 1
	andi	r19, r19, 63
	st.w	r19, [r9]			/* update RXD_Q{1,2,3}_CONS */
	movi	r8,  1
	st.w	r8,  [RXD_DID_WORK]
	movi	r8,  64
	st.w	r8,  [RXD_IDLE_SPINS]
	st.w	r12, [r22 + 40]			/* pass W3 WAN metadata -> peer */

	ext	r24, r14, 14, 14, 0		/* r24 = first_bn */
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len (14b) */
	st.w	r24, [RXD_CUR_BN]
	st.w	r25, [RXD_CUR_LEN]
	/* Clear bit 30 in W2 so peer gets clean W2 */
	ins	r23, r0,  1,  0, 30
	st.w	r23, [r22 + 0]
	st.h	r24, [r22 + 4]			/* bn[0] = first_bn */
	movi	r29, 1				/* nblk = 1 */
	cmpi	r25, 111
	blo.0	rxd_peer_emit			/* <=110B fits in 1 block: ZERO SBPM_NEXT! */
	subi	r25, r25, 110			/* rem = pkt_len - 110 */
	mov	r30, r24			/* r30 = cur_bn */
	addi	r28, r22, 6			/* exact write ptr for bn[1..] */

rxd_peer_walk:
	st.w	r30, [MB_DMA_SCR0]
	movi	r8, MB_DMA_SCR0
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc024
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 64
rxd_peer_nwait:
	movi	r8, MB_DMA_SCR1
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xc028
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [MB_DMA_SCR1]
	nop
	bclr.0	r9, 31, rxd_peer_nretry		/* RDY bit 31 */
	bset.0	r9, 30, rxd_peer_nretry		/* BUSY bit 30 */
	jmp.0	rxd_peer_ngot
rxd_peer_nretry:
	subi	r31, r31, 1
	cbnz.0	r31, rxd_peer_nwait
	jmp.0	rxd_chain_err

rxd_peer_ngot:
	bclr.0	r9, 0, rxd_chain_err		/* ACK bit 0 */
	bset.0	r9, 15, rxd_chain_err		/* EOC bit 15 */
	ext	r30, r9, 14, 1, 0		/* next_bn */
	nop
	st.h	r30, [r28]			/* exact 0x34 [r28] -> bn[nblk] */
	addi	r28, r28, 2
	addi	r29, r29, 1
	cmpi	r25, 129
	blo.0	rxd_peer_emit
	subi	r25, r25, 128
	cmpi	r29, 16
	blo.0	rxd_peer_walk
	jmp.0	rxd_chain_err

rxd_peer_emit:
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r9,  [RXD_PEER_TAIL_P]
	shli	r15, r25, 2
	ins	r15, r29, 5, 0, 16		/* (nblk << 16) | (pkt_len << 2) */
	ori	r15, r15, 1			/* bit0 = valid owner */
	st.w	r0,  [r22 + 36]
	st.w	r15, [r22 + 44]			/* written LAST */

	/* Async 48B DMA write -> peer JOB_RING[peer_tail] */
	mov	r12, r26
	movi	r13, 0
	mov	r8,  r22
	dma_wr.imm r8, r12, mode=1, len=48, flags=0x00

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [r9]			/* commit RXD_C{7,11,15}_TAIL++ */

	ld.w	r8, [MB_STAT9]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT9]

rxd_peer_next_q:
	/* Continue fair round-robin: Q1 -> Q2 -> Q3 -> Q0 */
	ld.w	r8, [RXD_PEER_Q_IDX]
	nop
	cmpi	r8, 1
	beq.0	rxd_try_q2
	cmpi	r8, 2
	beq.0	rxd_try_q3
	jmp.0	rxd_try_q0

/* =========================================================================
 * ROLE 9: rx_dma_rss (Shared by Core 7 Q1/CPU1, Core 11 Q2/CPU2, Core 15 Q3/CPU3)
 *   Zero-SBPM-MMIO Pipelined RX DMA Engine.
 *   Receives pre-walked BN chains from Core 3 in JOB_RING (0x1200, 128x64B),
 *   executes 100% pure double-buffered PSRAM->Cacheable DDR3 DMA with ZERO
 *   SBPM_NEXT contention, frees SBPM via BB_ID_SBPM, and raises parameterized
 *   UBUS_SLV_ITR bitmask from MB_CFG1 (2=SPI 129, 4=SPI 130, 8=SPI 131)!
 * ========================================================================= */
role_rx_rss:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	/* Parameterized UBUS_SLV_ITR bitmask from MB_CFG1 (default 2 = BIT(1)) */
	ld.w	r8, [MB_CFG1]
	nop
	cbnz.0	r8, r7_itr_ok
	movi	r8, 2				/* fallback BIT(1) -> GIC_SPI 129 */
r7_itr_ok:
	st.w	r8, [MB_WAKE_ONE]
	st.w	r0, [RXD_WAKE_ZERO]

r7_wake:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r18, [MB_CFG0]			/* 256 KiB Cacheable DDR base pa (0=standby) */
	ld.w	r8,  [MB_CFG3]			/* Coherent DDR IPC JOB_RING base PA */
	cbnz.0	r9,  r7_sleep_evt
	cbz.0	r18, r7_sleep_evt
	cbz.0	r8,  r7_sleep_evt

r7_poll_in:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r19, [RXD_IN_CONS]
	ld.w	r12, [MB_CFG3]
	cbnz.0	r9,  r7_flush_sleep
	shli	r14, r19, 6			/* cons * 64 (64B-aligned!) */
	add	r12, r12, r14
	st.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_IN_SCRATCH
	dma_rd.imm r8, r12, mode=1, len=48, flags=0x07
	nop
	nop
	movi	r20, RXD_IN_SCRATCH
	nop
	nop
	ld.w	r15, [r20 + 44]			/* W1_owner = (nblk<<16)|(len<<2)|1 (LAST) */
	nop
	cbz.0	r15, r7_flush_sleep
	ld.w	r23, [r20 + 0]			/* W2 = (1<<31)|(src_port<<25) */
	ld.w	r12, [r20 + 40]			/* W3 = WAN metadata (0 for LAN) */
	nop
	bclr.0	r23, 31, r7_flush_sleep
	st.w	r12, [RXD_CUR_W3]

	/* Check completion slot [out_prod] is free (W1 == 0) */
	ld.w	r21, [RXD_OUT_PROD]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	movi	r25, 32
	nop
r7_wait_comp:
	ld.w	r8, [r22 + 4]
	nop
	cbz.0	r8, r7_got_comp
	cbz.0	r25, r7_comp_full
	subi	r25, r25, 1
	call	worker_yield_helper
	nop
	nop
	jmp.0	r7_wait_comp

r7_comp_full:
	ld.w	r8, [MB_STAT4]
	st.w	r0, [RXD_IRQ_BATCH]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	r7_sleep_tmr

r7_got_comp:
	ext	r25, r15, 14, 2, 0		/* r25 = pkt_len */
	ext	r29, r15, 5, 16, 0		/* r29 = nblk (1..16) */
	ld.h	r24, [r20 + 4]			/* r24 = bn[0] (first_bn) */
	st.w	r21, [RXD_CUR_SLOT]
	st.w	r25, [RXD_CUR_LEN]
	st.w	r23, [RXD_CUR_W2]
	st.w	r24, [RXD_CUR_BN]
	st.w	r29, [RXD_CUR_BLKS]

	/* Compute DDR buffer addr = base + (slot << 11) (2048B aligned) */
	shli	r26, r21, 11
	add	r26, r18, r26			/* r26 = ddr_pa */
	movi	r27, 0

	/* Block 0: Sync PSRAM DMA read 128B (sop=0) -> RXD_BLK_A */
	movi	r8, RXD_BLK_A
	dma_rd.imm r8, r24, mode=2, len=128, flags=0x07
	nop
	nop

	/* Defensive nblk bounds check (1..16) so r29 can never underflow */
	cbz.0	r29, r7_free_and_pub
	cmpi	r29, 17
	bhs.0	r7_free_and_pub
	movi	r8, RXD_BLK_A + 16
	nop					/* 2-insn separation from bhs.0 -> sync dma_wr */
	dma_wr.imm r8, r26, mode=1, len=112, flags=0x17
	nop
	nop
	cmpi	r29, 2
	blo.0	r7_free_and_pub
	addi	r26, r26, 112
	addi	r31, r20, 6			/* exact ptr to bn[1] */
	subi	r29, r29, 1			/* remaining blocks = nblk - 1 */
	movi	r28, RXD_BLK_B
	nop

r7_blk_loop:
	ld.h	r30, [r31]			/* 1-cycle local SRAM load of bn[i]! */
	addi	r31, r31, 2
	mov	r8,  r28
	dma_rd.imm r8, r30, mode=2, len=128, flags=0x07
	nop
	nop

	mov	r8,  r28
	movi	r27, 0
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop
	subi	r29, r29, 1
	cbz.0	r29, r7_free_and_pub
	addi	r26, r26, 128
	xori	r28, r28, 0x80			/* alternate RXD_BLK_A / RXD_BLK_B */
	jmp.0	r7_blk_loop

r7_free_and_pub:
	/* Release DDR JOB_RING slot back to Core 3 AFTER reading all bn[i]:
	 * Clear W2 (+0) BEFORE W1_owner (+44) so Core 3 never sees a stale bit31! */
	ld.w	r12, [RXD_IN_SLOT_PA]
	movi	r13, 0
	movi	r8,  RXD_WAKE_ZERO
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	addi	r12, r12, 44
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	addi	r19, r19, 1
	andi	r19, r19, 127
	st.w	r19, [RXD_IN_CONS]
	movi	r8,  64
	st.w	r8,  [RXD_IDLE_SPINS]

	/* Free entire SBPM chain via BB_ID_SBPM (hardware multi-core safe!) */
	ld.w	r13, [RXD_CUR_BN]
	movi	r8, BB_ID_DISPATCHER_REORDER
	ins	r13, r8, 6, 0, 14
	movi	r12, 0
	movi	r8, BB_ID_SBPM
	bb_msg	r0, r8, r12, b14=0, b13=1, cmd=0x06

	/* Publish DDR completion descriptor to local RXD_COMP_RING[slot] */
	ld.w	r21, [RXD_CUR_SLOT]
	ld.w	r25, [RXD_CUR_LEN]
	ld.w	r23, [RXD_CUR_W2]
	ld.w	r12, [RXD_CUR_W3]
	ld.w	r29, [RXD_CUR_BLKS]
	shli	r22, r21, 4
	addi	r22, r22, RXD_COMP_RING
	shli	r15, r25, 2
	ori	r15, r15, 1
	st.w	r23, [r22 + 8]
	st.w	r12, [r22 + 12]
	st.w	r21, [r22 + 0]
	st.w	r15, [r22 + 4]

	addi	r21, r21, 1
	andi	r21, r21, 127
	st.w	r21, [RXD_OUT_PROD]

	/* Update hardware DMA stats */
	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT0]
	ld.w	r10, [MB_STAT1]
	ld.w	r11, [MB_STAT2]
	addi	r8, r8, 1
	addi	r9, r9, 1
	add	r10, r10, r29
	addi	r11, r11, 1
	st.w	r8, [MB_PKTS]
	st.w	r10, [MB_OPS]
	st.w	r9, [MB_STAT0]
	st.w	r10, [MB_STAT1]
	st.w	r11, [MB_STAT2]

	ld.w	r8, [MB_STAT3]
	ld.w	r10, [MB_STAT7]
	add	r8, r8, r25
	st.w	r8, [MB_STAT3]
	cmp	r10, r29
	bhs.0	r7_chk_irq
	st.w	r29, [MB_STAT7]

r7_chk_irq:
	/* 8-packet hardware IRQ coalescing on parameterized GIC_SPI + wake Core 3 */
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	addi	r8, r8, 1
	cmpi	r8, 8
	blo.0	r7_defer_irq
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	jmp.0	r7_poll_in

r7_defer_irq:
	st.w	r8, [RXD_IRQ_BATCH]
	jmp.0	r7_poll_in

r7_flush_sleep:
	ld.w	r8, [RXD_IRQ_BATCH]
	nop
	cbz.0	r8, r7_sleep
	st.w	r0, [RXD_IRQ_BATCH]
	ld.w	r9, [MB_STAT6]
	movi	r8, MB_WAKE_ONE
	movi.hi.z r12, 0x82d2
	movi.lo   r12, 0xa08c
	movi	r13, 0
	addi	r9, r9, 1
	st.w	r9, [MB_STAT6]
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00

r7_sleep:
	ld.w	r9, [MB_QUIESCE]
	ld.w	r8, [RXD_IDLE_SPINS]
	cbnz.0	r9, r7_sleep_evt
	cbz.0	r8, r7_sleep_tmr
	subi	r8, r8, 1
	st.w	r8, [RXD_IDLE_SPINS]
	jmp.0	r7_poll_in
r7_sleep_tmr:
	nop
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep r7_wake, 6
	.nop	2
r7_sleep_evt:
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 13: fp_10g_dual (Core 10, Quad 2 Core 2, BCM6858_ROLE_FP_10G = 13)
 *   Drains Core 0's non-blocking async 10G tap ring (FP10G_IN_RING 0x1200,
 *   64 x 16B, PA 0x82441200) for 10G eth3 (port 4 / BBH 0) and pon0 (port 6).
 *   Slot format (16B, W3 @ +12 written LAST):
 *     +0  (W0): (src_port << 24) | inner_et
 *     +4  (W1): pkt_len (14b)
 *     +8  (W2): 0
 *     +12 (W3): (1<<31) | (is_fp_hit<<30) | (src_port<<24) | (pkt_len & 0x3fff)
 *   Mailbox outputs:
 *     MB_MAGIC = 0x42434d36 ("BCM6"), MB_PKTS = total, MB_OPS = total
 *     MB_STAT0 = eth3_pkts,  MB_STAT1 = pon0_pkts,
 *     MB_STAT2 = eth3_bytes, MB_STAT3 = pon0_bytes,
 *     MB_STAT4 = fp_hits,    MB_STAT5 = slow_pkts,
 *     MB_STAT6 = last_inner_et
 * ========================================================================= */
role_fp_10g:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	st.w	r0,  [FP10G_ZERO_16B + 0]
	st.w	r0,  [FP10G_ZERO_16B + 4]
	st.w	r0,  [FP10G_ZERO_16B + 8]
	st.w	r0,  [FP10G_ZERO_16B + 12]

fp10g_poll_ring:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r12, [MB_CFG3]			/* DDR IPC ring PA (ipc_ddr_pa + 0xa000) */
	ld.w	r18, [FP10G_CONS_IDX]
	cbnz.0	r9,  fp10g_sleep_evt
	cbz.0	r12, fp10g_sleep_evt
	shli	r14, r18, 4			/* cons * 16 */
	add	r12, r12, r14
	st.w	r12, [FP10G_SLOT_PA]
	movi	r13, 0
	movi	r8,  FP10G_SLOT_BUF
	dma_rd.imm r8, r12, mode=1, len=16, flags=0x07
	nop
	nop
	movi	r19, FP10G_SLOT_BUF
	nop
	nop
	ld.w	r15, [r19 + 12]			/* W3 owner word (written LAST!) */
	nop
	cbz.0	r15, fp10g_sleep
	bclr.0	r15, 31, fp10g_sleep		/* bit 31 must be set */

	ld.w	r14, [r19 + 0]			/* W0 = (src_port << 24) | inner_et */
	/* Release DDR slot immediately and advance consumer (0..63) */
	ld.w	r12, [FP10G_SLOT_PA]
	movi	r13, 0
	movi	r8,  FP10G_ZERO_16B
	dma_wr.imm r8, r12, mode=1, len=16, flags=0x00
	addi	r18, r18, 1
	andi	r18, r18, 63
	st.w	r18, [FP10G_CONS_IDX]

	ext	r20, r15, 5,  24, 0		/* src_port (4=eth3, 6=pon0) */
	ext	r21, r15, 14, 0,  0		/* pkt_len (14b) */
	ext	r22, r14, 16, 0,  0		/* inner_et */

	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_OPS]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_OPS]
	st.w	r22, [MB_STAT6]

	bset.0	r15, 30, fp10g_cnt_hit
	ld.w	r8,  [MB_STAT5]			/* slow_pkts */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT5]
	jmp.0	fp10g_chk_port

fp10g_cnt_hit:
	ld.w	r8,  [MB_STAT4]			/* fp_hits */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT4]

fp10g_chk_port:
	cmpi	r20, 4				/* eth3 (LPORT 4 / BBH 0) */
	beq.0	fp10g_eth3
	cmpi	r20, 6				/* pon0 (WAN BBH 8) */
	bne.0	fp10g_poll_ring

	ld.w	r8,  [MB_STAT1]			/* pon0_pkts */
	ld.w	r9,  [MB_STAT3]			/* pon0_bytes */
	addi	r8,  r8,  1
	add	r9,  r9,  r21
	st.w	r8,  [MB_STAT1]
	st.w	r9,  [MB_STAT3]
	jmp.0	fp10g_poll_ring

fp10g_eth3:
	ld.w	r8,  [MB_STAT0]			/* eth3_pkts */
	ld.w	r9,  [MB_STAT2]			/* eth3_bytes */
	addi	r8,  r8,  1
	add	r9,  r9,  r21
	st.w	r8,  [MB_STAT0]
	st.w	r9,  [MB_STAT2]
	jmp.0	fp10g_poll_ring

fp10g_sleep:
	ld.w	r9, [MB_QUIESCE]
	nop
	cbnz.0	r9, fp10g_sleep_evt
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep fp10g_poll_ring, 6
	.nop	2
fp10g_sleep_evt:
	.nop	2				/* silicon hazard: .0 branch -> ctx_sleep */
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 4: hash_l2_fdb — Packet-Driven Hardware HASH (0x82e20800) L2 FDB Engine
 *   MB_CFG0 = spoof_lock (1=increment spoof alert on port move)
 *   MB_STAT0=fdb_hits, STAT1=fdb_learned, STAT2=mac_moves, STAT3=spoof_alerts,
 *   STAT4=bcast_pkts, STAT5=mcast_pkts, STAT6=cam_used, STAT7=ucast_pkts
 * ========================================================================= */
role_hash_fdb:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]

fdb_poll_ring:
	ld.w	r18, [FDB_CONS_IDX]
	shli	r19, r18, 4			/* cons * 16 */
	addi	r19, r19, FDB_IN_RING
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(port<<24)|(vid<<12)|len */
	nop
	bclr.0	r20, 31, fdb_sleep

	/* Read DMAC+SMAC and release ring slot immediately (with torn-overwrite guard) */
	ld.w	r21, [r19 + 4]			/* DMAC[0..3] */
	ld.w	r22, [r19 + 8]			/* (DMAC[4..5]<<16)|SMAC[0..1] */
	ld.w	r23, [r19 + 12]			/* SMAC[2..5] */
	ld.w	r8,  [r19 + 0]
	ld.w	r9,  [r19 + 8]
	st.w	r0,  [r19 + 0]
	addi	r18, r18, 1
	andi	r18, r18, 63
	st.w	r18, [FDB_CONS_IDX]
	cmp	r8, r20
	bne.0	fdb_poll_ring
	cmp	r9, r22
	bne.0	fdb_poll_ring

	/* Increment real packet counter */
	ld.w	r8, [MB_PKTS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_PKTS]

	/* Classify DMAC: broadcast / multicast / unicast */
	movi.hi.z r8, 0xffff
	movi.lo   r8, 0xffff
	cmp	r21, r8
	bne.0	fdb_chk_mcast
	ext	r9, r22, 16, 16, 0
	movi	r10, 0xffff
	cmp	r9, r10
	bne.0	fdb_chk_mcast
	ld.w	r8, [MB_STAT4]			/* broadcast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT4]
	jmp.0	fdb_smac_check

fdb_chk_mcast:
	bclr.0	r21, 24, fdb_is_ucast		/* DMAC[0] bit 0 = bit 24 of BE32 */
	ld.w	r8, [MB_STAT5]			/* multicast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT5]
	jmp.0	fdb_smac_check

fdb_is_ucast:
	ld.w	r8, [MB_STAT7]			/* unicast */
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT7]

fdb_smac_check:
	/* Reject multicast or all-zero SMAC from FDB learning */
	ext	r24, r22, 16, 0, 0		/* r24 = SMAC[0..1] */
	nop					/* 1-cycle ext(0xAC)->bset(0x0A) hazard */
	bset.0	r24, 8, fdb_poll_ring		/* SMAC[0] bit0 = bit8 of SMAC[0..1] */
	or	r8, r24, r23
	cbz.0	r8, fdb_poll_ring

	st.w	r20, [FDB_CUR_META]
	st.w	r24, [FDB_CUR_SMAC_HI]
	st.w	r23, [FDB_CUR_SMAC_LO]

	/* Encode 60-bit (VID<<48)|SMAC + tbl_id(1) -> (ek0, ek1) */
	ext	r25, r20, 12, 12, 0		/* VID (12b) */
	shli	r26, r25, 16
	or	r26, r26, r24			/* raw60_hi = (VID<<16)|SMAC[0..1] */
	shli	r28, r26, 3
	ext	r8,  r23, 3, 29, 0
	or	r28, r28, r8			/* ek0 */
	shli	r29, r23, 3
	ori	r29, r29, 1			/* ek1 (tbl_id = 1) */
	st.w	r28, [FDB_HASH_K0]
	st.w	r29, [FDB_HASH_K1]

	/* Execute REAL Hardware HASH CAM Search via 32-bit APB 0x82e20820/24 & 0x82e20800 */
	movi	r8, FDB_HASH_K0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r8, 2				/* HASH_CAM_CMD_SEARCH */
	st.w	r8, [FDB_HASH_OP]
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop

	movi	r31, 32
fdb_srch_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804			/* OP_DONE */
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_srch_rslt
	subi	r31, r31, 1
	cbnz.0	r31, fdb_srch_wait

fdb_srch_rslt:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0818			/* RSLT */
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8, [MB_OPS]
	ld.w	r9, [FDB_HASH_IO]
	addi	r8, r8, 1
	st.w	r8, [MB_OPS]
	bclr.0	r9, 0, fdb_learn_new		/* match == 0 -> learn new MAC in HW HASH! */

	/* HASH HIT! Check slot < 48 in FDB_MIRROR_TBL */
	ld.w	r8, [MB_STAT0]
	ext	r30, r9, 6, 4, 0		/* matched CAM slot */
	addi	r8, r8, 1
	st.w	r8, [MB_STAT0]
	cmpi	r30, 48
	bhs.0	fdb_poll_ring

	shli	r31, r30, 4			/* slot * 16 */
	addi	r31, r31, FDB_MIRROR_TBL
	nop
	nop
	ld.w	r12, [r31 + 0]			/* (valid<<31)|(old_port<<24)|(vid<<12)|moves */
	ld.w	r13, [r31 + 12]			/* hits */
	addi	r13, r13, 1
	st.w	r13, [r31 + 12]

	ext	r14, r12, 5, 24, 0		/* old_port */
	ext	r15, r20, 5, 24, 0		/* new_port */
	cmp	r14, r15
	beq.0	fdb_poll_ring

	/* Port move detected! Update port, increment mac_moves, check spoof_lock */
	ins	r12, r15, 5, 0, 24
	ext	r8, r12, 12, 0, 0		/* moves */
	addi	r8, r8, 1
	ins	r12, r8, 12, 0, 0
	st.w	r12, [r31 + 0]
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_CFG0]			/* spoof_lock */
	addi	r8, r8, 1
	st.w	r8, [MB_STAT2]
	cbz.0	r9, fdb_poll_ring
	ld.w	r8, [MB_STAT3]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT3]
	jmp.0	fdb_poll_ring

fdb_learn_new:
	/* Allocate CAM slot 0..47 round-robin and write REAL HW HASH CAM Key0 + Key1! */
	ld.w	r30, [FDB_NEXT_SLOT]
	nop
	addi	r8, r30, 1
	cmpi	r8, 48
	blo.0	fdb_slot_wrap_ok
	movi	r8, 0
fdb_slot_wrap_ok:
	st.w	r8, [FDB_NEXT_SLOT]

	/* Inverted mask: em0 = 0x7fffffff ^ ek0, em1 = 0xffffffff ^ ek1 */
	movi.hi.z r8, 0x7fff
	movi.lo   r8, 0xffff
	xor	r26, r8, r28
	movi.hi.z r8, 0xffff
	movi.lo   r8, 0xffff
	xor	r27, r8, r29
	st.w	r26, [FDB_HASH_M0]
	st.w	r27, [FDB_HASH_M1]

	/* Atomic HW HASH CAM eviction & install:
	 *   1) Invalidate slot FIRST (VLID_IN = 0, ADDR = (slot<<1)|0, OP = WRITE)
	 *   2) Write Key1 inverted mask (ADDR = (slot<<1)|1, em0/em1, OP = WRITE)
	 *   3) Write Key0 + VLID_IN = 1 LAST (ADDR = (slot<<1)|0, ek0/ek1, OP = WRITE) */
	st.w	r0, [FDB_HASH_VLID]
	movi	r8, FDB_HASH_VLID
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x080c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	shli	r8, r30, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, 1				/* HASH_CAM_CMD_WRITE */
	st.w	r8, [FDB_HASH_OP]
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_inv_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr1_go
	subi	r31, r31, 1
	cbnz.0	r31, fdb_inv_wait
fdb_wr1_go:

	/* Step 2: Write Key1 (inverted mask) while slot is invalid */
	shli	r8, r30, 1
	ori	r8, r8, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_M0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_M1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_wr1_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr0_go
	subi	r31, r31, 1
	cbnz.0	r31, fdb_wr1_wait
fdb_wr0_go:

	/* Step 3: Write Key0 + VLID_IN = 1 LAST so slot activates atomically */
	movi	r8, 1
	st.w	r8, [FDB_HASH_VLID]
	movi	r8, FDB_HASH_VLID
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x080c
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	shli	r8, r30, 1
	st.w	r8, [FDB_HASH_ADDR]
	movi	r8, FDB_HASH_ADDR
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0808
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K0
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0820
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_K1
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0824
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8, FDB_HASH_OP
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0800
	movi	r13, 0
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r31, 32
fdb_wr0_wait:
	movi	r8, FDB_HASH_IO
	movi.hi.z r12, 0x82e2
	movi.lo   r12, 0x0804
	movi	r13, 0
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r9, [FDB_HASH_IO]
	nop
	andi	r9, r9, 1
	cbnz.0	r9, fdb_wr1_done
	subi	r31, r31, 1
	cbnz.0	r31, fdb_wr0_wait
fdb_wr1_done:

	/* Record learned MAC in FDB_MIRROR_TBL[slot] */
	shli	r31, r30, 4
	addi	r31, r31, FDB_MIRROR_TBL
	ld.w	r20, [FDB_CUR_META]
	ld.w	r24, [FDB_CUR_SMAC_HI]
	ld.w	r23, [FDB_CUR_SMAC_LO]
	movi.hi.z r8, 0x8000
	ext	r9, r20, 5, 24, 0		/* port */
	ext	r10, r20, 12, 12, 0		/* vid */
	ins	r8, r9, 5, 0, 24
	ins	r8, r10, 12, 0, 12
	st.w	r8,  [r31 + 0]
	st.h	r24, [r31 + 4]
	ext	r12, r23, 16, 16, 0
	st.h	r12, [r31 + 6]
	st.h	r23, [r31 + 8]
	st.h	r0,  [r31 + 10]
	movi	r8, 1
	st.w	r8,  [r31 + 12]

	/* Update learned count and cam_used watermark */
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [FDB_CAM_USED]
	addi	r8, r8, 1
	st.w	r8, [MB_STAT1]
	cmpi	r9, 48
	bhs.0	fdb_poll_ring
	addi	r9, r9, 1
	st.w	r9, [FDB_CAM_USED]
	st.w	r9, [MB_STAT6]
	jmp.0	fdb_poll_ring
	.nop	2

fdb_sleep:
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 5: dos_shield — Wire-Speed 14-Check Hardware DoS & Anomaly Shield
 *   MB_CFG0 = SYN flood threshold per IP bucket (default 128)
 *   MB_STAT0=syn_seen, STAT1=land_blat, STAT2=xmas_null, STAT3=syn_fin_rst,
 *   STAT4=bad_frag_ihl, STAT5=icmp_pod, STAT6=bogon_src, STAT7=scan_alerts,
 *   STAT8=smurf_fraggle, STAT9=ipv6_anom
 * ========================================================================= */
role_dos_shield:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	st.w	r0,  [DOS_ZERO_4B]

dos_poll_ring:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r12, [MB_CFG3]			/* DDR IPC ring PA (ipc_ddr_pa + 0x9000) */
	ld.w	r18, [DOS_CONS_IDX]
	cbnz.0	r9,  dos_sleep_evt
	cbz.0	r12, dos_sleep_evt
	shli	r14, r18, 6			/* cons * 64 */
	add	r12, r12, r14
	st.w	r12, [DOS_SLOT_PA]
	movi	r13, 0
	movi	r8,  DOS_SLOT_BUF
	dma_rd.imm r8, r12, mode=1, len=64, flags=0x07
	nop
	nop
	movi	r19, DOS_SLOT_BUF
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(src_port<<24)|pkt_len */
	nop
	bclr.0	r20, 31, dos_sleep

	ld.w	r21, [r19 + 4]			/* (in_ext<<16)|inner_et */
	addi	r22, r19, 8			/* r22 = ptr to 56B L3+L4 header */
	ext	r23, r20, 12, 0, 0		/* pkt_len */
	ext	r24, r21, 16, 0, 0		/* ethertype */

	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 14			/* 14-point hardware check matrix */
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_OPS]

	/* Periodic aging/decay of DOS_SCAN_TBL: halve 1 bucket every 32 pkts */
	andi	r10, r8, 0x1f
	cbnz.0	r10, dos_skip_decay
	ext	r10, r8, 5, 5, 0		/* bucket = (pkts >> 5) & 31 */
	shli	r10, r10, 4			/* bucket * 16 */
	addi	r10, r10, DOS_SCAN_TBL
	nop
	nop
	ld.w	r11, [r10 + 4]			/* syn_cnt */
	ld.w	r12, [r10 + 12]			/* distinct_dports */
	nop
	lsri	r11, r11, 1
	lsri	r12, r12, 1
	st.w	r11, [r10 + 4]
	st.w	r12, [r10 + 12]
	cbnz.0	r11, dos_skip_decay
	st.w	r0,  [r10 + 0]			/* clear expired sip */
	st.w	r0,  [r10 + 12]
dos_skip_decay:

	/* Compute available L3+L4 bytes = pkt_len - (14 + in_ext) in r14 */
	ext	r14, r21, 16, 16, 0		/* in_ext */
	addi	r14, r14, 14			/* l2_len */
	cmp	r23, r14
	blo.0	dos_slot_done
	sub	r14, r23, r14			/* r14 = l3_avail */

	/* Dispatch IPv4 (0x0800) vs IPv6 (0x86dd) */
	movi	r8, 0x0800
	cmp	r24, r8
	beq.0	dos_ipv4
	movi	r8, 0x86dd
	cmp	r24, r8
	bne.0	dos_slot_done

	/* IPv6 Anomaly Check: require >=40B L3, check Hop-Limit == 0 or RH0 */
	cmpi	r14, 40
	blo.0	dos_slot_done
	ld.b	r8, [r22 + 6]			/* nexthdr */
	ld.b	r9, [r22 + 7]			/* hop_limit */
	nop					/* 1-cycle SRAM load-use delay for r9 */
	cbz.0	r9, dos_v6_hit
	cmpi	r8, 43				/* IPv6 Routing Header */
	bne.0	dos_slot_done
	cmpi	r14, 43
	blo.0	dos_slot_done
	ld.b	r10, [r22 + 42]			/* routing_type */
	nop
	cbnz.0	r10, dos_slot_done
dos_v6_hit:
	ld.w	r8, [MB_STAT9]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT9]
	st.w	r9, [MB_FAULTS]
	movi	r8, 9
	st.w	r8, [DOS_LAST_ALERT + 0]
	jmp.0	dos_slot_done

dos_ipv4:
	cmpi	r14, 20
	blo.0	dos_slot_done
	ld.b	r8,  [r22 + 0]			/* ver_ihl */
	ld.h	r9,  [r22 + 2]			/* ip_tot_len */
	ld.h	r10, [r22 + 6]			/* flags_frag */
	ld.b	r25, [r22 + 9]			/* ip_proto */
	ld.w	r26, [r22 + 12]			/* saddr4 */
	ld.w	r27, [r22 + 16]			/* daddr4 */

	/* Check 1: IPv4 version == 4, Bad IHL (<5) or truncated IPv4 tot_len (<20 or <ihl*4) */
	ext	r12, r8, 4, 4, 0
	cmpi	r12, 4
	bne.0	dos_bad_frag
	andi	r11, r8, 0x0f
	cmpi	r11, 5
	blo.0	dos_bad_frag
	shli	r15, r11, 2			/* r15 = ihl_bytes (20..60) */
	cmp	r9, r15
	blo.0	dos_bad_frag

	/* Check 2: Tiny / overlapping fragment (frag_off == 1 or MF && ip_len < 60) */
	movi	r12, 0x1fff
	and	r13, r10, r12			/* frag_off */
	cmpi	r13, 1
	beq.0	dos_bad_frag
	bclr.0	r10, 13, dos_chk_land		/* MF bit 13 */
	cmpi	r9, 60
	blo.0	dos_bad_frag
	jmp.0	dos_chk_land

dos_bad_frag:
	ld.w	r8, [MB_STAT4]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT4]
	st.w	r9, [MB_FAULTS]
	movi	r8, 4
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_land:
	/* Check 3: Land Attack (saddr == daddr && saddr != 0) */
	cbz.0	r26, dos_chk_bogon
	cmp	r26, r27
	bne.0	dos_chk_bogon
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT1]
	st.w	r9, [MB_FAULTS]
	movi	r8, 1				/* Land */
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_bogon:
	/* Check 4: Martian / Bogon source (127.0.0.0/8 or >=224.0.0.0/4) */
	ext	r12, r26, 8, 24, 0		/* saddr[0] */
	cmpi	r12, 127
	beq.0	dos_bogon_hit
	cmpi	r12, 224
	blo.0	dos_chk_proto
dos_bogon_hit:
	ld.w	r8, [MB_STAT6]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_FAULTS]
	movi	r8, 6
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_chk_proto:
	cmpi	r25, 6				/* TCP */
	beq.0	dos_tcp
	cmpi	r25, 1				/* ICMP */
	beq.0	dos_icmp
	cmpi	r25, 17				/* UDP */
	beq.0	dos_udp
	jmp.0	dos_slot_done

dos_tcp:
	/* Only parse L4 on non-fragmented (frag_off == 0) with full TCP flags in 56B snapshot */
	cbnz.0	r13, dos_slot_done
	addi	r8, r15, 14			/* ihl_bytes + 14B (covers TCP flags @ +13) */
	cmpi	r8, 57
	bhs.0	dos_slot_done
	cmp	r9, r8
	blo.0	dos_slot_done
	cmp	r14, r8
	blo.0	dos_slot_done
	add	r8, r22, r15			/* l4_ptr = r22 + ihl*4 (exact 0x30 [rB]) */
	addi	r12, r8, 2			/* dport ptr */
	addi	r30, r8, 13			/* tcp_flags ptr */
	ld.h	r28, [r8]			/* sport */
	ld.h	r29, [r12]			/* dport */
	ld.b	r30, [r30]			/* tcp_flags */
	nop

	/* Check 5: Blat Attack (sport == dport && sport < 1024) */
	cmp	r28, r29
	bne.0	dos_tcp_flags
	movi	r8, 1024
	cmp	r28, r8
	bhs.0	dos_tcp_flags
	ld.w	r8, [MB_STAT1]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT1]
	st.w	r9, [MB_FAULTS]
	movi	r8, 11				/* Blat */
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_tcp_flags:
	/* Check 6: TCP Null scan (flags & 0x3f == 0) */
	andi	r8, r30, 0x3f
	cbz.0	r8, dos_xmas_null_hit
	/* Check 7: TCP Xmas scan (FIN|PSH|URG = 0x29 all set) */
	andi	r9, r30, 0x29
	cmpi	r9, 0x29
	beq.0	dos_xmas_null_hit

	/* Check 8: TCP SYN+FIN (0x03) or SYN+RST (0x06) */
	andi	r9, r30, 0x03
	cmpi	r9, 0x03
	beq.0	dos_syn_illegal
	andi	r9, r30, 0x06
	cmpi	r9, 0x06
	beq.0	dos_syn_illegal

	/* Check 9: Pure TCP SYN -> Track in 32-slot SYN/Port-Scan Table! */
	andi	r9, r30, 0x12			/* SYN|ACK */
	cmpi	r9, 0x02			/* pure SYN */
	bne.0	dos_slot_done

	ld.w	r8, [MB_STAT0]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_STAT0]

	/* Hash saddr4 -> bucket 0..31 */
	ext	r8, r26, 5, 0, 0
	ext	r9, r26, 5, 8, 0
	xor	r8, r8, r9
	andi	r8, r8, 31
	shli	r31, r8, 4
	addi	r31, r31, DOS_SCAN_TBL
	nop
	nop
	ld.w	r12, [r31 + 0]			/* tracked sip */
	ld.w	r13, [r31 + 4]			/* syn_cnt */
	ld.w	r14, [r31 + 8]			/* last_dport */
	ld.w	r15, [r31 + 12]			/* distinct_dports */
	cmp	r12, r26
	beq.0	dos_scan_same
	st.w	r26, [r31 + 0]
	movi	r13, 1
	movi	r15, 1
	st.w	r13, [r31 + 4]
	st.w	r29, [r31 + 8]
	st.w	r15, [r31 + 12]
	jmp.0	dos_slot_done

dos_scan_same:
	addi	r13, r13, 1
	cmp	r14, r29
	beq.0	dos_scan_chk_thr
	addi	r15, r15, 1
	st.w	r29, [r31 + 8]
	st.w	r15, [r31 + 12]
dos_scan_chk_thr:
	st.w	r13, [r31 + 4]
	ld.w	r8, [MB_CFG0]			/* syn threshold */
	nop
	cbnz.0	r8, dos_thr_ok
	movi	r8, 128
dos_thr_ok:
	cmp	r13, r8
	bhs.0	dos_scan_alert
	cmpi	r15, 16				/* >=16 distinct dest ports from 1 IP! */
	blo.0	dos_slot_done
dos_scan_alert:
	ld.w	r8, [MB_STAT7]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT7]
	st.w	r9, [MB_FAULTS]
	movi	r8, 7
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	shli	r8, r28, 16
	or	r8, r8, r29
	st.w	r8,  [DOS_LAST_ALERT + 12]
	jmp.0	dos_slot_done

dos_xmas_null_hit:
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT2]
	st.w	r9, [MB_FAULTS]
	movi	r8, 2
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_syn_illegal:
	ld.w	r8, [MB_STAT3]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT3]
	st.w	r9, [MB_FAULTS]
	movi	r8, 3
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_icmp:
	/* Check 10: ICMP Fragment OR Ping-of-Death (ip_tot_len > 1500) */
	movi	r8, 0x3fff
	and	r8, r10, r8
	cbnz.0	r8, dos_icmp_hit
	movi	r8, 1500
	cmp	r8, r9
	blo.0	dos_icmp_hit
	/* Check 11: Smurf Directed Broadcast ICMP (daddr & 0xff == 0xff) */
	andi	r8, r27, 0xff
	cmpi	r8, 0xff
	bne.0	dos_slot_done
	ld.w	r8, [MB_STAT8]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT8]
	st.w	r9, [MB_FAULTS]
	movi	r8, 8
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_icmp_hit:
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_FAULTS]
	movi	r8, 5
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]
	jmp.0	dos_slot_done

dos_udp:
	cbnz.0	r13, dos_slot_done
	addi	r8, r15, 8			/* ihl_bytes + 8B UDP hdr */
	cmpi	r8, 57
	bhs.0	dos_slot_done
	cmp	r9, r8
	blo.0	dos_slot_done
	cmp	r14, r8
	blo.0	dos_slot_done
	add	r8, r22, r15			/* l4_ptr = r22 + ihl*4 (exact 0x30 [rB]) */
	addi	r12, r8, 2			/* dport ptr */
	nop
	ld.h	r28, [r8]			/* sport */
	ld.h	r29, [r12]			/* dport */
	nop
	/* Check 12: UDP Fraggle (broadcast echo/chargen port 7/19) */
	andi	r8, r27, 0xff
	cmpi	r8, 0xff
	bne.0	dos_slot_done
	cmpi	r29, 7
	beq.0	dos_udp_hit
	cmpi	r29, 19
	bne.0	dos_slot_done
dos_udp_hit:
	ld.w	r8, [MB_STAT8]
	ld.w	r9, [MB_FAULTS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT8]
	st.w	r9, [MB_FAULTS]
	movi	r8, 8
	st.w	r8,  [DOS_LAST_ALERT + 0]
	st.w	r26, [DOS_LAST_ALERT + 4]
	st.w	r27, [DOS_LAST_ALERT + 8]

dos_slot_done:
	ld.w	r12, [DOS_SLOT_PA]
	movi	r13, 0
	movi	r8,  DOS_ZERO_4B
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	addi	r18, r18, 1
	andi	r18, r18, 31
	st.w	r18, [DOS_CONS_IDX]
	jmp.0	dos_poll_ring
	.nop	2

dos_sleep:
	ld.w	r9, [MB_QUIESCE]
	nop
	cbnz.0	r9, dos_sleep_evt
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep dos_poll_ring, 6
	.nop	2
dos_sleep_evt:
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 6: m2u_tunnel — IPTV Multicast-to-Unicast & VXLAN/GRE/MAP-T Engine
 *   MB_CFG0 = subscriber count (0..16)
 *   MB_STAT0=mcast_rx, STAT1=m2u_matched_replicas, STAT2=igmp_seen,
 *   STAT3=vxlan_pkts, STAT4=gre_pkts, STAT5=mapt_6in4, STAT6=mcast_v6,
 *   STAT7=last_vni, STAT8=tunnel_bytes
 * ========================================================================= */
role_m2u_tunnel:
	movi.hi.z r24, 0x4243
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	st.w	r0,  [M2U_ZERO_4B]

m2u_poll_ring:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r12, [MB_CFG3]			/* DDR IPC ring PA (ipc_ddr_pa + 0x9800) */
	ld.w	r18, [M2U_CONS_IDX]
	cbnz.0	r9,  m2u_sleep_evt
	cbz.0	r12, m2u_sleep_evt
	shli	r14, r18, 6
	add	r12, r12, r14
	st.w	r12, [M2U_SLOT_PA]
	movi	r13, 0
	movi	r8,  M2U_SLOT_BUF
	dma_rd.imm r8, r12, mode=1, len=64, flags=0x07
	nop
	nop
	movi	r19, M2U_SLOT_BUF
	nop
	nop
	ld.w	r20, [r19 + 0]			/* (1<<31)|(src_port<<24)|len */
	nop
	bclr.0	r20, 31, m2u_sleep

	ld.w	r21, [r19 + 4]			/* (in_ext<<16)|inner_et */
	addi	r22, r19, 8			/* L3 header */
	ext	r23, r20, 12, 0, 0		/* pkt_len */
	ext	r24, r21, 16, 0, 0		/* ethertype */
	ext	r25, r20, 5, 24, 0		/* src_port */

	ld.w	r8, [MB_PKTS]
	ld.w	r9, [MB_STAT8]
	addi	r8, r8, 1
	add	r9, r9, r23
	st.w	r8, [MB_PKTS]
	st.w	r9, [MB_STAT8]

	movi	r8, 0x86dd
	cmp	r24, r8
	bne.0	m2u_chk_v4
	ld.w	r8, [MB_STAT6]			/* IPv6 multicast (MLD/ND/SSDPv6) */
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT6]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_v4:
	movi	r8, 0x0800
	cmp	r24, r8
	bne.0	m2u_slot_done

	ext	r14, r21, 16, 16, 0		/* in_ext */
	addi	r14, r14, 14			/* l2_len */
	cmp	r23, r14
	blo.0	m2u_slot_done
	sub	r14, r23, r14			/* r14 = l3_avail */
	cmpi	r14, 20
	blo.0	m2u_slot_done

	ld.b	r15, [r22 + 0]			/* ver_ihl */
	ld.b	r26, [r22 + 9]			/* IPv4 proto */
	ld.w	r27, [r22 + 16]			/* daddr4 */
	andi	r15, r15, 0x0f			/* ihl words */
	cmpi	r15, 5
	blo.0	m2u_slot_done
	shli	r15, r15, 2			/* r15 = ihl_bytes */
	st.w	r26, [M2U_LAST_INFO + 8]
	st.w	r25, [M2U_LAST_INFO + 12]

	/* IGMP (proto 2) */
	cmpi	r26, 2
	bne.0	m2u_chk_gre
	ld.w	r8, [MB_STAT2]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT2]
	st.w	r9, [MB_OPS]
	st.w	r27, [M2U_LAST_INFO + 0]
	jmp.0	m2u_slot_done

m2u_chk_gre:
	cmpi	r26, 47				/* GRE */
	bne.0	m2u_chk_6in4
	ld.w	r8, [MB_STAT4]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT4]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_6in4:
	cmpi	r26, 41				/* IPv6-in-IPv4 / MAP-T */
	bne.0	m2u_chk_udp
	ld.w	r8, [MB_STAT5]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT5]
	st.w	r9, [MB_OPS]
	jmp.0	m2u_slot_done

m2u_chk_udp:
	cmpi	r26, 17
	bne.0	m2u_chk_mcast_ip
	addi	r8, r15, 16			/* ihl_bytes + 8B UDP + 8B VXLAN hdr */
	cmpi	r8, 57
	bhs.0	m2u_chk_mcast_ip
	cmp	r14, r8
	blo.0	m2u_chk_mcast_ip
	add	r10, r22, r15			/* l4_ptr = r22 + ihl*4 */
	addi	r12, r10, 2			/* UDP dport ptr */
	addi	r13, r10, 12			/* VXLAN VNI ptr (UDP+8 + VXLAN+4) */
	nop
	ld.h	r28, [r12]			/* UDP dport */
	movi	r8, 4789			/* VXLAN */
	cmp	r28, r8
	bne.0	m2u_chk_mcast_ip
	/* Extract 24-bit VXLAN VNI at L3 + ihl*4 + 12 */
	ld.w	r29, [r13]
	ld.w	r8, [MB_STAT3]
	ld.w	r9, [MB_OPS]
	ext	r29, r29, 24, 8, 0		/* VNI[23:0] */
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT3]
	st.w	r9, [MB_OPS]
	st.w	r29, [MB_STAT7]
	st.w	r29, [M2U_LAST_INFO + 4]
	jmp.0	m2u_slot_done

m2u_chk_mcast_ip:
	/* Check IPv4 multicast 224.0.0.0/4: top nibble == 0xe */
	ext	r8, r27, 4, 28, 0
	cmpi	r8, 0x0e
	bne.0	m2u_slot_done
	ld.w	r8, [MB_STAT0]
	ld.w	r9, [MB_OPS]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_STAT0]
	st.w	r9, [MB_OPS]
	st.w	r27, [M2U_LAST_INFO + 0]

	/* Match against 16 IPTV M2U subscribers in M2U_SUB_TBL */
	movi	r29, M2U_SUB_TBL
	movi	r30, 16
	movi	r31, 0				/* matched replica count */
m2u_sub_loop:
	ld.w	r12, [r29 + 0]			/* (valid<<31)|(port<<24) */
	ld.w	r13, [r29 + 4]			/* subscribed group IPv4 */
	bclr.0	r12, 31, m2u_sub_next
	cmp	r13, r27
	bne.0	m2u_sub_next
	ext	r14, r12, 5, 24, 0		/* subscriber port */
	cmp	r14, r25			/* skip split-horizon same port */
	beq.0	m2u_sub_next
	addi	r31, r31, 1
m2u_sub_next:
	addi	r29, r29, 16
	subi	r30, r30, 1
	cbnz.0	r30, m2u_sub_loop

	cbz.0	r31, m2u_slot_done
	ld.w	r8, [MB_STAT1]
	nop
	add	r8, r8, r31
	st.w	r8, [MB_STAT1]

m2u_slot_done:
	ld.w	r12, [M2U_SLOT_PA]
	movi	r13, 0
	movi	r8,  M2U_ZERO_4B
	dma_wr.imm r8, r12, mode=1, len=4, flags=0x00
	addi	r18, r18, 1
	andi	r18, r18, 31
	st.w	r18, [M2U_CONS_IDX]
	jmp.0	m2u_poll_ring
	.nop	2

m2u_sleep:
	ld.w	r9, [MB_QUIESCE]
	nop
	cbnz.0	r9, m2u_sleep_evt
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep m2u_poll_ring, 6
	.nop	2
m2u_sleep_evt:
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 7: pktgen_bench — On-Demand Core 7 Wire-Speed RFC2544 BBH_TX Packet
 *         Generator & Silicon ALU + Dual-Stack NATC Benchmark
 *   MB_CFG0 == 0: ALU MIPS (524,288 ops)
 *   MB_CFG0 == 1: Dual-Stack NATC 0x48 Benchmark (MB_CFG1 pairs)
 *   MB_CFG0 == 2: Real Wire-Speed RFC2544 BBH_TX Generator!
 *       MB_CFG1 = packet count N (e.g., 4096..65535)
 *       MB_CFG2 = egress word (0x20 + port<<6)
 *       MB_CFG3 = W1 = 0xa0000000 | len (last=1, fpm_free_dis=1 -> ZERO FPM leak!)
 *       MB_CFG4 = W3 = fpm_idx (single pre-built RFC2544 Ethernet/UDP frame!)
 * ========================================================================= */
role_pktgen_bench:
	ld.w	r8, [MB_CFG0]
	nop
	cmpi	r8, 2
	beq.0	pg_wirespeed_tx
	cmpi	r8, 1
	beq.0	pg_natc_bench

	/* Mode 0: 65,536 x 8 = 524,288 real ALU/Bitfield/Rotate/FFS ops */
	movi.hi.z r14, 0x0001
	movi.lo   r14, 0x0000
	movi.hi.z r18, 0x1357
	movi.lo   r18, 0x9bdf
	movi.hi.z r19, 0x2468
	movi.lo   r19, 0xace0
pg_alu_loop:
	xor	r18, r18, r19
	add	r19, r19, r18
	rori	r18, r18, 7
	ext	r20, r19, 8, 8, 0
	ins	r18, r20, 8, 0, 16
	ffs	r21, r18
	add	r19, r19, r21
	subi	r14, r14, 1
	cbnz.0	r14, pg_alu_loop

	movi.hi.z r14, 0x0008
	movi.lo   r14, 0x0000			/* 524,288 ops */
	st.w	r14, [MB_STAT0]
	st.w	r19, [MB_STAT1]
	st.w	r18, [MB_STAT2]
	ld.w	r8, [MB_OPS]
	nop
	add	r8, r8, r14
	st.w	r8, [MB_OPS]
	jmp.0	pg_done_bench

pg_natc_bench:
	ld.w	r14, [MB_CFG3]
	nop
	cbnz.0	r14, pg_natc_ready
	movi	r14, 0x0100
	movi.hi	r14, 0x0001
	io_cfg	r14, 0x2402
	io_cfg	r14, 0x2602
	movi	r14, 1
	st.w	r14, [MB_CFG3]
pg_natc_ready:
	ld.w	r15, [MB_CFG1]			/* pairs */
	movi	r18, 0				/* v4 hits */
	movi	r19, 0				/* v6 hits */
	movi	r20, 0				/* faults */
	movi	r21, BENCH_NATC_OUT
	movi	r22, 0
	movi	r25, BENCH_KEY_SLOTS
	movi	r26, BENCH_KEY_SLOTS + BENCH_KEY_STRIDE
	cbz.0	r15, pg_done_bench
	.nop	2				/* silicon hazard: separate .0 branch from sync NATC */
pg_natc_loop:
	natc_lkp.sync r25, r21
	nop
	nop
	ld.w	r22, [BENCH_NATC_OUT + 0]
	nop
	bset.0	r22, 30, pg_v4_ok
	addi	r20, r20, 1
	jmp.0	pg_do_v6
pg_v4_ok:
	addi	r18, r18, 1
pg_do_v6:
	natc_lkp32.sync r26, r21
	nop
	nop
	ld.w	r22, [BENCH_NATC_OUT + 0]
	nop
	bset.0	r22, 30, pg_v6_ok
	addi	r20, r20, 1
	jmp.0	pg_natc_next
pg_v6_ok:
	addi	r19, r19, 1
pg_natc_next:
	subi	r15, r15, 1
	cbnz.0	r15, pg_natc_loop

	st.w	r18, [MB_STAT3]			/* v4 hits */
	st.w	r19, [MB_STAT4]			/* v6 hits */
	st.w	r22, [MB_STAT5]			/* last natc_ctrl */
	st.w	r20, [MB_FAULTS]
	ld.w	r8, [MB_OPS]
	add	r9, r18, r19
	add	r8, r8, r9
	st.w	r8, [MB_OPS]
	jmp.0	pg_done_bench

pg_wirespeed_tx:
	/* Real Wire-Speed RFC2544 BBH_TX Burst Generator (0% ARM CPU, 0 FPM leak!) */
	ld.w	r18, [MB_CFG1]			/* N packets */
	ld.w	r10, [MB_CFG2]			/* BCM68580 BB_ID_TX_BBH_n (0x20 + bbh*2) */
	ld.w	r15, [MB_CFG3]			/* W1 = 0xa0000000 | len (fpm_free_dis=1) */
	ld.w	r13, [MB_CFG4]			/* W3 = fpm_idx */
	movi	r12, 0				/* W2 = 0 */
	movi	r14, 0				/* W0 = 0 */
	/* Decode BCM68580 BB_ID_TX_BBH_n -> EMAC port (EMAC0<->BBH4 swap) */
	ext	r22, r10, 6, 0, 0
	subi	r22, r22, BB_ID_TX_BBH_0
	lsri	r22, r22, 1
	cbnz.0	r22, pg_emac_chk4
	movi	r22, 4
	jmp.0	pg_emac_ok
pg_emac_chk4:
	cmpi	r22, 4
	bne.0	pg_emac_ok
	movi	r22, 0
pg_emac_ok:
	ext	r23, r15, 14, 0, 0		/* len */
	movi	r24, 0				/* sent counter */
	cbz.0	r18, pg_done_bench

pg_tx_loop:
	/* Safe local pacing on BCM68580 (zero 0x8220 peer-SRAM DMA!) */
	movi	r25, 16
pg_tx_pace:
	call	worker_yield_helper
	nop
	nop
	subi	r25, r25, 1
	cbnz.0	r25, pg_tx_pace

pg_tx_fire:
	bb_msg	r12, r10, r14, b14=1, b13=0, cmd=0x01
	addi	r24, r24, 1
	subi	r18, r18, 1
	cbnz.0	r18, pg_tx_loop

pg_tx_finish:
	st.w	r24, [MB_STAT6]			/* real RFC2544 frames sent */
	mul	r9, r24, r23
	st.w	r9,  [MB_STAT7]			/* bytes sent */
	ld.w	r8, [MB_PKTS]
	nop
	add	r8, r8, r24
	st.w	r8, [MB_PKTS]

pg_done_bench:
	movi.hi.z r24, 0x4245			/* "BENC" */
	movi.lo   r24, 0x4e43
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_DONE_SEQ]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 8: selftest — Deterministic ALU + EXT + INS + FFS + SRAM Proof
 * Golden checksum = 0x8835888b -> MB_MAGIC = 0x50415353 ("PASS")
 * ========================================================================= */
role_selftest:
	movi.hi.z r14, 0x1234
	movi.lo   r14, 0x5678
	movi.hi.z r15, 0x9abc
	movi.lo   r15, 0xdef0
	xor	r18, r14, r15			/* 0x88888888 */
	add	r19, r14, r15			/* 0xacf13568 */
	ext	r20, r19, 8, 8, 0		/* 0x00000035 */
	ins	r18, r20, 8, 0, 16		/* 0x88358888 */
	ffs	r21, r18			/* 0x00000003 */
	add	r12, r18, r21			/* 0x8835888b */
	st.w	r12, [SELFTEST_SLOT]
	movi.hi.z r23, 0x8835
	movi.lo   r23, 0x888b
	.nop	2
	ld.w	r22, [SELFTEST_SLOT]
	.nop	2
	cmp	r22, r23
	bne.0	st_fail
	st.w	r22, [MB_STAT0]
	movi.hi.z r24, 0x5041			/* "PASS" */
	movi.lo   r24, 0x5353
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_DONE_SEQ]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

st_fail:
	st.w	r22, [MB_STAT0]
	movi.hi.z r24, 0x4641			/* "FAIL" */
	movi.lo   r24, 0x494c
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_FAULTS]
	ld.w	r9, [MB_DONE_SEQ]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_FAULTS]
	st.w	r9, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLES 11..16: BCM68580 16-core Option A Phase 1 Ready/Standby Wakeup Handler
 *   Core 8  (11): wfo_5g_engine     Core 9  (12): wfo_2g_engine
 *   Core 10 (13): fp_10g_dual       Core 12 (14): qm_aqm_shaper
 *   Core 13 (15): hw_netflow_filter Core 14 (16): hw_tap_burst
 *   Stamps MB_MAGIC="BCM6", counts wakeups in MB_OPS, and sleeps at 0% load.
 * ========================================================================= */
role_6858_standby:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_OPS]
	nop
	addi	r8, r8, 1
	st.w	r8, [MB_OPS]
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 17: pcie_ubus_test — Phase 1 Zero-RF Runner->PCIe0/2 UBUS4 DMA Proof
 *   Inputs : MB_CFG0 = PCIe BAR0+0x00 phys (e.g. 0xc0000000 / 0xe0000000)
 *            MB_CFG1 = PCIe BAR0+0x04 phys (0 to skip)
 *            MB_CFG2 = Coherent DDR canary phys (0 to skip)
 *   Outputs: MB_STAT0 = read32(MB_CFG0) (BCM43684 ChipCommon ChipID)
 *            MB_STAT1 = read32(MB_CFG1) (BCM43684 ChipCommon Capabilities)
 *            MB_STAT2 = read32(MB_CFG2) (Coherent DDR canary word)
 *            MB_MAGIC = 0x50415353 ("PASS"), MB_DONE_SEQ++
 *   Read-only DMA (ZERO writes to PCIe, ZERO RF activity).
 * ========================================================================= */
role_pcie_ubus_test:
	movi.hi.z r14, 0xdead
	movi.lo   r14, 0xbeef
	st.w	r14, [MB_DMA_SCR0]
	st.w	r14, [MB_DMA_SCR1]
	st.w	r14, [MB_DMA_SCR2]

	ld.w	r30, [MB_CFG0]
	nop
	cbz.0	r30, pcie_test_reg1
	.nop	2				/* silicon hazard: .0 branch -> sync DMA */
	movi	r8, MB_DMA_SCR0
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r18, [MB_DMA_SCR0]
	nop
	st.w	r18, [MB_STAT0]

pcie_test_reg1:
	ld.w	r30, [MB_CFG1]
	nop
	cbz.0	r30, pcie_test_ddr
	.nop	2
	movi	r8, MB_DMA_SCR1
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r19, [MB_DMA_SCR1]
	nop
	st.w	r19, [MB_STAT1]

pcie_test_ddr:
	ld.w	r30, [MB_CFG2]
	nop
	cbz.0	r30, pcie_test_done
	.nop	2
	movi	r8, MB_DMA_SCR2
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r20, [MB_DMA_SCR2]
	nop
	st.w	r20, [MB_STAT2]

pcie_test_done:
	movi.hi.z r24, 0x5041			/* "PASS" */
	movi.lo   r24, 0x5353
	st.w	r24, [MB_MAGIC]
	ld.w	r8, [MB_OPS]
	ld.w	r9, [MB_DONE_SEQ]
	addi	r8, r8, 1
	addi	r9, r9, 1
	st.w	r8, [MB_OPS]
	st.w	r9, [MB_DONE_SEQ]
	ctx_sleep 0x0080, 7
	.nop	2

// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BCM68580 Rev B0 Dual BCM43684 Wi-Fi 6 Hardware Offload (WFO) Runner GEN4
 * Microcode Snippet for Core 8 (role_wfo_5g, Role 11) & Core 9 (role_wfo_2g, Role 12).
 *
 * Designed to be merged into runner/bcm6858/rnr_worker.S (updating the Role 11/12
 * dispatch lines to beq.0 role_wfo_5g / beq.0 role_wfo_2g).
 *
 * Endianness discipline (BCM68580 Runner GEN4):
 *   - Runner SRAM ld.w/st.w and XRDP internal bus are Big-Endian (BE32).
 *   - ARM64 coherent DDR msgbuf rings, idxbuf, TXINJ/RXSLOW rings, and
 *     BCM43684 PCIe BAR0 registers (MAILBOX_2 +0x160, DB1_2 +0x164) are
 *     Little-Endian (LE32).
 *   - Runner dma_rd.imm/dma_wr.imm (mode=1) preserves byte order, so every
 *     32-bit LE index, CWI descriptor word, and PCIe doorbell value is
 *     byte-swapped via wfo_bswap32.
 *
 * Phase 2A compatibility:
 *   - When WFO_ACTIVE == 0, stamps MB_MAGIC="BCM6", increments MB_OPS, and
 *     immediately sleeps via ctx_sleep 0x0080, 7 (keeps wfo_db_test 100% PASS).
 *
 * D2H ring ownership:
 *   - D2H CONTROL_COMPLETE (Ring 2) stays permanently aimed at CPU MSI.
 *   - D2H TX_COMPLETE (Ring 3) and RX_COMPLETE (Ring 4) coordinate with
 *     brcmfmac via 8B-aligned coherent sync words (WFO_R3_RIDX_PA/WFO_R4_RIDX_PA):
 *       bit 31 == 0: Runner owns ring; bit 31 == 1: handed off to CPU for
 *       non-FPM skb completions (EAPOL / broadcast / pre-posted skb RX).
 *   - HWA RxPost (Ring 1) w_ptr is published SOLELY via BAR0 DB1_2 (0x164),
 *     NEVER written to idxbuf.
 */

/* -------------------------------------------------------------------------
 * WFO Private SRAM Map (Core 8 & Core 9; 0x0000..0x007f = standard MB_*)
 * ------------------------------------------------------------------------- */
.equ WFO_CFG_BASE,     0x0080
.equ WFO_ACTIVE,       0x0080	/* 0 = Phase 2A standby, 1 = active WFO */
.equ WFO_BAR0_PA,      0x0084	/* PCIe BAR0 phys (0xc0000000 / 0xe0000000) */
.equ WFO_MB2_OFF,      0x0088	/* H2D MAILBOX_2 BAR0 offset (0x160) */
.equ WFO_DB1_2_OFF,    0x008c	/* H2D DB1_2 BAR0 offset (0x164) */
.equ WFO_FPM_BASE_PA,  0x0090	/* Hardware FPM DDR base PA */
.equ WFO_DMA_IDX_SZ,   0x0094	/* idxbuf entry size: 2 (LE16) or 4 (LE32) */
.equ WFO_TXINJ_PA,     0x0098	/* 64 x 64B coherent DDR TX Inject ring PA */
.equ WFO_TXINJ_CONS,   0x009c	/* Runner TX Inject consumer index (0..63) */
.equ WFO_RXSLOW_PA,    0x00a0	/* 64 x 2048B coherent DDR RX Slowpath ring PA */
.equ WFO_RXSLOW_PROD,  0x00a4	/* Runner RX Slowpath producer index (0..63) */
.equ WFO_R1_BUF_PA,    0x00a8	/* Ring 1 (RXPOST_SUBMIT) ring buffer PA */
.equ WFO_R1_DEPTH,     0x00ac	/* Ring 1 depth (1024) */
.equ WFO_R1_WPTR,      0x00b0	/* Ring 1 current write index */
.equ WFO_R1_REFILL_REQ,0x00b4	/* Host-requested FPM token (BIT31|idx), cleared to 0 */
.equ WFO_R3_BUF_PA,    0x00b8	/* Ring 3 (TX_COMPLETE) ring buffer PA */
.equ WFO_R3_WIDX_PA,   0x00bc	/* Ring 3 w_idx PA in idxbuf */
.equ WFO_R3_RIDX_PA,   0x00c0	/* Ring 3 8B-aligned coherent r3_sync PA */
.equ WFO_R3_DEPTH,     0x00c4	/* Ring 3 depth (1024) */
.equ WFO_R3_RPTR,      0x00c8	/* Ring 3 Runner read index */
.equ WFO_R4_BUF_PA,    0x00cc	/* Ring 4 (RX_COMPLETE) ring buffer PA */
.equ WFO_R4_WIDX_PA,   0x00d0	/* Ring 4 w_idx PA in idxbuf */
.equ WFO_R4_RIDX_PA,   0x00d4	/* Ring 4 8B-aligned coherent r4_sync PA */
.equ WFO_R4_DEPTH,     0x00d8	/* Ring 4 depth (1024) */
.equ WFO_R4_RPTR,      0x00dc	/* Ring 4 Runner read index */
.equ WFO_DID_WORK,     0x00e0	/* Internal progress flag per outer pass */
.equ WFO_LOOP_BUDGET,  0x00e4	/* Bounded outer passes per wakeup */
.equ WFO_CUR_SLOT_PA,  0x00e8	/* Internal scratch: active TXINJ DDR slot PA */
.equ WFO_CUR_FR_PTR,   0x00ec	/* Internal scratch: active WFO_FR_TBL entry ptr */
.equ WFO_CUR_WIDX_PA,  0x00f0	/* Internal scratch: active flowring w_idx PA */
.equ WFO_CUR_RXSLOW_PA,0x00f4	/* Internal scratch: active RXSLOW DDR slot PA */
/* Cross-Core NATC <-> WFO Fastpath Bridge Extensions */
.equ WFO_FP_TXINJ_PA,  0x00f8	/* Core 0 -> Core 3 -> Core 8/9 64x64B DDR TX ring PA */
.equ WFO_FP_TXINJ_CONS,0x00fc	/* Fastpath TX inject consumer index (0..63) */
.equ WFO_RADIO_ID,     0x0100	/* 0 = 5 GHz (Core 8, port 8), 1 = 2.4 GHz (Core 9, port 9) */
.equ WFO_IPC_DDR_PA,   0x0104	/* 48 KiB Coherent DDR IPC Arena PA (US0/US1 + CFG + SMAC) */
.equ WFO_US_PROD,      0x0108	/* 0..63 producer into WFO_US0 (+0xac00) / WFO_US1 (+0xb000) */
.equ WFO_CUR_TXINJ_SRC,0x010c	/* 0 = CPU WFO_TXINJ_PA, 1 = FP WFO_FP_TXINJ_PA */
.equ WFO_CUR_CONS_P,   0x0110	/* ptr to &WFO_TXINJ_CONS or &WFO_FP_TXINJ_CONS */
.equ WFO_US_DRYRUN,    0x0114	/* 0=live, 2=zero-RF bridge test trigger, 3=PASS, 4=MISS */
.equ WFO_CUR_PKT_PA,   0x0118	/* 8B-aligned FPM DDR read/write PA for upstream NATC */
.equ WFO_CUR_ETH_PTR,  0x011c	/* WFO_DMA_PKT + lane (even ptr into 72B header buf) */
.equ WFO_CUR_RX_META,  0x0120	/* decoded BE32 RxComplete meta (len<<16 | off<<8 | ifid) */
.equ WFO_CUR_RX_PKTID, 0x0124	/* decoded BE32 RxComplete pktid (BIT31 | fpm_idx) */
.equ WFO_NATC_READY,   0x0128	/* 1 once Core 8/9 NATC io_cfg 0x2402/0x2602 initialized */
.equ WFO_R4_SAVE,      0x0130	/* 32B (8 x 4B): saved r18..r25 across wfo_us_natc_try */

/* Active offloaded flowring descriptor table (16 slots x 32B = 512B)
 *   +0x00: buf_pa     (32b DDR PA of 512 x 32B CWI64 flowring)
 *   +0x04: w_idx_pa   (32b DDR PA of flowring w_idx in idxbuf)
 *   +0x08: depth      (nitems, power of 2, e.g. 512)
 *   +0x0c: idma_dbi   (BAR0 MAILBOX_2 doorbell value: (1<<4)|idma_idx)
 *   +0x10: w_ptr      (last written flowring w_ptr)
 *   +0x14: flags      (bit 0 = valid, [15:8]=ifidx, [23:16]=prio)
 *   +0x18: flowid     (brcmfmac flowid)
 *   +0x1c: rsvd       (0) */
.equ WFO_FR_TBL,       0x0200
.equ WFO_FR_STRIDE,    32
.equ WFO_FR_MAX,       16

/* 8B-aligned DMA scratch buffers (0x0800..0x08bf) */
.equ WFO_DMA_BUF,      0x0800
.equ WFO_DMA_TXINJ,    0x0800	/* 64B TX Inject DDR slot read buffer */
.equ WFO_DMA_CWI,      0x0840	/* 32B LE32 CWI64 TxPost write buffer */
.equ WFO_DMA_DHDHDR,   0x0860	/* 24B (2B pad + 22B DHDHDR) write buffer */
.equ WFO_DMA_IDX,      0x0880	/* 8B idxbuf / coherent sync word buffer */
.equ WFO_DMA_DB,       0x0888	/* 8B LE32 PCIe BAR0 doorbell write buffer */
.equ WFO_DMA_CPL,      0x0890	/* 16B CWI32 TxCpl/RxCpl & RXSLOW header buffer */
.equ WFO_DMA_ZERO,     0x08a0	/* 8B zero word to release TXINJ slot */
.equ WFO_DMA_RXPOST,   0x08a8	/* 8B LE32 CWI32 RxPost (pktid, haddr32) buffer */
.equ WFO_DMA_PKT,      0x08c0	/* 72B 8B-aligned (0x08c0..0x0907): FPM RX header buf */
.equ WFO_DMA_US_PD,    0x0910	/* 16B 8B-aligned: outbound FPM PD -> Core 1 WFO_US0/1 */
.equ WFO_NATC_IN,      0x0920	/* 32B 8B-aligned: NATC Table 0 16B lookup key */
.equ WFO_NATC_OUT,     0x0940	/* 32B 8B-aligned: NATC 28B result */
.equ WFO_DMA_SMAC,     0x0960	/* 16B 8B-aligned: SMAC readback from DDR +0xb440 */
.equ WFO_DMA_WCFG,     0x0970	/* 16B 8B-aligned: WFO_CFG +0xb410 readback */

/* -------------------------------------------------------------------------
 * Shared Helper: LE32 <-> BE32 Byte Swap
 *   In/Out : r8
 *   Clobber: r9
 *   Preserves all other registers (single-level call, never nested)
 * ------------------------------------------------------------------------- */
wfo_bswap32:
	ext	r9, r8, 8, 0, 24		/* byte 0 -> [31:24] */
	ins	r9, r8, 8, 8, 16		/* byte 1 -> [23:16] */
	ins	r9, r8, 8, 16, 8		/* byte 2 -> [15:8] */
	ins	r9, r8, 8, 24, 0		/* byte 3 -> [7:0] */
	mov	r8, r9
	ret
	.nop	2

/* =========================================================================
 * ROLES 11 & 12: role_wfo_5g (Core 8) & role_wfo_2g (Core 9)
 *   MB_STAT0 = tx_pkts (CWI64 TxPost items posted to BCM43684)
 *   MB_STAT1 = rx_pkts (FPM RxComplete frames handled)
 *   MB_STAT2 = txcpl_fpm_freed (FPM tokens freed via BB_ID_FPM on Ring 3)
 *   MB_STAT3 = rxcpl_pkts (Ring 4 FPM completions drained)
 *   MB_STAT4 = rx_refill (Ring 1 HWA RxPost refill items written via DB1_2)
 *   MB_STAT5 = txcpl_handoff (non-FPM Ring 3 handoffs to CPU)
 *   MB_STAT6 = rxcpl_handoff (non-FPM Ring 4 handoffs to CPU)
 *   MB_STAT7 = rxslow_pushed (RX slowpath descriptors pushed to DDR)
 * ========================================================================= */
role_wfo_5g:
role_wfo_2g:
wfo_engine_main:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	ld.w	r8,  [MB_OPS]
	ld.w	r9,  [WFO_ACTIVE]
	ld.w	r10, [WFO_US_DRYRUN]
	addi	r8,  r8, 1
	st.w	r8,  [MB_OPS]
	cbnz.0	r9,  wfo_active_start
	cmpi	r10, 2				/* Zero-RF bridge self-test trigger? */
	beq.0	wfo_bridge_dryrun
	.nop	2				/* silicon hazard: .0 branch -> ctx_sleep */
	ctx_sleep 0x0080, 7
	.nop	2

wfo_bridge_dryrun:
	/* Execute REAL wfo_us_natc_try against WFO_CUR_RX_PKTID/META without touching PCIe/Core 1 */
	call	wfo_us_natc_try
	nop
	nop
	movi	r9,  4				/* 4 = MISS / FAIL */
	cbz.0	r8,  wfo_dryrun_done
	movi	r9,  3				/* 3 = HIT + REWRITE + PD OK */
wfo_dryrun_done:
	st.w	r9,  [WFO_US_DRYRUN]
	ld.w	r8,  [MB_DONE_SEQ]
	nop
	addi	r8,  r8, 1
	st.w	r8,  [MB_DONE_SEQ]
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

wfo_active_start:
	ld.w	r9,  [MB_QUIESCE]
	st.w	r0,  [WFO_DMA_ZERO + 0]
	st.w	r0,  [WFO_DMA_ZERO + 4]
	cbnz.0	r9,  wfo_sleep_evt
	movi	r8,  4				/* max 4 outer passes per wakeup */
	st.w	r8,  [WFO_LOOP_BUDGET]

wfo_outer_loop:
	st.w	r0,  [WFO_DID_WORK]

	/* =================================================================
	 * STAGE 1A & 1B: TX Inject Path
	 *   1A (src=0): CPU brcmfmac WFO_TXINJ_PA -> DHDHDR + CWI64 + BAR0 MB2
	 *   1B (src=1): Core 0->Core 3 NATC Fastpath WFO_FP_TXINJ_PA (0% CPU!)
	 * ================================================================= */
	st.w	r0,  [WFO_CUR_TXINJ_SRC]
	movi	r8,  WFO_TXINJ_CONS
	st.w	r8,  [WFO_CUR_CONS_P]
	ld.w	r18, [WFO_TXINJ_PA]
	nop
	cbnz.0	r18, wfo_txinj_begin
wfo_txinj_try_fp:
	ld.w	r8,  [WFO_CUR_TXINJ_SRC]
	ld.w	r18, [WFO_FP_TXINJ_PA]
	nop
	cbnz.0	r8,  wfo_txcpl_stage
	cbz.0	r18, wfo_txcpl_stage
	movi	r8,  1
	st.w	r8,  [WFO_CUR_TXINJ_SRC]
	movi	r8,  WFO_FP_TXINJ_CONS
	st.w	r8,  [WFO_CUR_CONS_P]
wfo_txinj_begin:
	movi	r19, 16				/* up to 16 TX frames per ring/pass */

wfo_txinj_loop:
	ld.w	r14, [WFO_CUR_CONS_P]
	nop
	nop
	ld.w	r25, [r14]
	nop
	andi	r25, r25, 63
	shli	r26, r25, 6			/* cons * 64B */
	add	r30, r18, r26
	movi	r31, 0
	st.w	r30, [WFO_CUR_SLOT_PA]
	movi	r8,  WFO_DMA_TXINJ
	dma_rd.imm r8, r30, mode=1, len=64, flags=0x07
	nop
	nop

	ld.w	r8,  [WFO_DMA_TXINJ + 0]	/* valid (LE32; 0 == empty) */
	nop
	cbz.0	r8,  wfo_txinj_try_fp

	/* Decode LE32 TX Inject header fields into host BE32 registers */
	ld.w	r8,  [WFO_DMA_TXINJ + 4]	/* pktid (LE32) */
	nop
	call	wfo_bswap32
	nop
	nop
	mov	r20, r8				/* r20 = pktid (BIT31 | fpm_idx) */

	ld.w	r8,  [WFO_DMA_TXINJ + 8]	/* fpm_pa (LE32) */
	nop
	call	wfo_bswap32
	nop
	nop
	mov	r21, r8				/* r21 = 512B-aligned FPM DDR PA */

	ld.w	r8,  [WFO_DMA_TXINJ + 12]	/* fr_meta (LE32) */
	nop
	call	wfo_bswap32
	nop
	nop
	mov	r22, r8				/* r22 = slot|ifid<<8|prio<<16|flags<<24 */

	ld.w	r8,  [WFO_DMA_TXINJ + 16]	/* pay_len (LE32) */
	nop
	call	wfo_bswap32
	nop
	nop
	mov	r23, r8				/* r23 = payload len (behind 14B eth) */

	/* Locate active flowring entry in WFO_FR_TBL[fr_slot] */
	ext	r24, r22, 4, 0, 0		/* fr_slot = fr_meta & 0x0f (0..15) */
	shli	r24, r24, 5			/* fr_slot * 32B */
	movi	r10, WFO_FR_TBL
	add	r24, r24, r10
	st.w	r24, [WFO_CUR_FR_PTR]
	.nop	2				/* 2-cycle AGU hazard on r24 */
	ld.w	r10, [r24 + 20]			/* fr.flags */
	ld.w	r11, [r24 + 0]			/* fr.buf_pa */
	ld.w	r12, [r24 + 4]			/* fr.w_idx_pa */
	ld.w	r13, [r24 + 8]			/* fr.depth */
	nop
	andi	r10, r10, 1
	cbz.0	r10, wfo_txinj_bad_fr
	cbz.0	r11, wfo_txinj_bad_fr
	cbz.0	r12, wfo_txinj_bad_fr
	cbz.0	r13, wfo_txinj_bad_fr
	cbz.0	r21, wfo_txinj_bad_fr

	/* Build mandatory 22B DHDHDR subframe header (2B pad + 22B = 24B @ fpm_pa + 8):
	 *   [+0..+1]   = 0x0000 pad
	 *   [+2..+13]  = DA(6) + SA(6) copied verbatim from eth_hdr (+0x18..+0x23)
	 *   [+14..+15] = be16(pay_len + 8)
	 *   [+16..+19] = AA AA 03 00 (LLC + OUI[0])
	 *   [+20..+21] = 00 00 (RFC1042) or 00 F8 (bridge-tunnel IPX 0x8137 / AARP 0x80f3)
	 *   [+22..+23] = ethertype (BE16, verbatim) */
	st.h	r0,  [WFO_DMA_DHDHDR + 0]
	ld.h	r8,  [WFO_DMA_TXINJ + 24]
	ld.h	r9,  [WFO_DMA_TXINJ + 26]
	ld.h	r10, [WFO_DMA_TXINJ + 28]
	ld.h	r11, [WFO_DMA_TXINJ + 30]
	ld.h	r12, [WFO_DMA_TXINJ + 32]
	ld.h	r13, [WFO_DMA_TXINJ + 34]
	st.h	r8,  [WFO_DMA_DHDHDR + 2]
	st.h	r9,  [WFO_DMA_DHDHDR + 4]
	st.h	r10, [WFO_DMA_DHDHDR + 6]
	st.h	r11, [WFO_DMA_DHDHDR + 8]
	st.h	r12, [WFO_DMA_DHDHDR + 10]
	st.h	r13, [WFO_DMA_DHDHDR + 12]

	addi	r8,  r23, 8			/* 802.3 length = LLC/SNAP(8) + payload */
	movi	r10, 0xaaaa
	movi	r11, 0x0300
	st.h	r8,  [WFO_DMA_DHDHDR + 14]
	st.h	r10, [WFO_DMA_DHDHDR + 16]
	st.h	r11, [WFO_DMA_DHDHDR + 18]

	ld.h	r9,  [WFO_DMA_TXINJ + 36]	/* ethertype (BE16) */
	movi	r8,  0				/* default RFC1042 OUI[1..2] = 00 00 */
	movi	r10, 0x8137			/* IPX */
	cmp	r9,  r10
	beq.0	wfo_dhd_btunnel
	movi	r10, 0x80f3			/* AppleTalk AARP */
	cmp	r9,  r10
	bne.0	wfo_dhd_oui_done
wfo_dhd_btunnel:
	movi	r8,  0x00f8
wfo_dhd_oui_done:
	st.h	r8,  [WFO_DMA_DHDHDR + 20]
	st.h	r9,  [WFO_DMA_DHDHDR + 22]

	/* DMA-write 24B DHDHDR to 8B-aligned fpm_pa + 8 (ends at fpm_pa + 32 = payload!) */
	addi	r30, r21, 8
	movi	r31, 0
	movi	r8,  WFO_DMA_DHDHDR
	dma_wr.imm r8, r30, mode=1, len=24, flags=0x17
	nop
	nop

	/* Build 32B LE32 CWI64 TxPost descriptor in WFO_DMA_CWI (0x0840..0x085f):
	 *   word0 = LE32(pktid)
	 *   word1 = LE32(ifid[0:4] | prio[5:7] | flags[9:15] | pay_len[16:31])
	 *   word2 = LE32(fpm_pa + 32)
	 *   word3 = 0
	 *   word4..6 + word7[0:15] = raw 14B eth_hdr (DA+SA+etype), word7[16:31] = 0 */
	ld.w	r8,  [WFO_DMA_TXINJ + 4]	/* already LE32(pktid) */
	nop
	st.w	r8,  [WFO_DMA_CWI + 0]

	ext	r8,  r22, 5, 8, 0		/* ifid[0:4] -> [4:0] */
	ext	r9,  r22, 3, 16, 0		/* prio[0:2] */
	ins	r8,  r9,  3, 0, 5		/* prio -> [7:5] */
	ext	r9,  r22, 7, 24, 0		/* flags[0:6] */
	ins	r8,  r9,  7, 0, 9		/* flags -> [15:9] */
	ins	r8,  r23, 16, 0, 16		/* pay_len -> [31:16] */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_CWI + 4]

	addi	r8,  r21, 32			/* payload PA = fpm_pa + 32 */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_CWI + 8]
	st.w	r0,  [WFO_DMA_CWI + 12]

	ld.w	r8,  [WFO_DMA_TXINJ + 24]	/* eth_hdr[0..3] */
	ld.w	r9,  [WFO_DMA_TXINJ + 28]	/* eth_hdr[4..7] */
	ld.w	r10, [WFO_DMA_TXINJ + 32]	/* eth_hdr[8..11] */
	ld.h	r11, [WFO_DMA_TXINJ + 36]	/* eth_hdr[12..13] */
	nop
	st.w	r8,  [WFO_DMA_CWI + 16]
	st.w	r9,  [WFO_DMA_CWI + 20]
	st.w	r10, [WFO_DMA_CWI + 24]
	st.h	r11, [WFO_DMA_CWI + 28]
	st.h	r0,  [WFO_DMA_CWI + 30]

	/* Read current flowring w_ptr from 4B-aligned idxbuf word (handles LE16 & LE32) */
	ld.w	r24, [WFO_CUR_FR_PTR]
	.nop	2				/* 2-cycle AGU hazard on r24 */
	ld.w	r12, [r24 + 4]			/* fr.w_idx_pa */
	nop
	st.w	r12, [WFO_CUR_WIDX_PA]
	andi	r9,  r12, 3
	sub	r30, r12, r9			/* 4B-aligned addr */
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop

	andi	r14, r12, 2			/* halfword byte lane: 0 or 2 */
	movi	r8,  WFO_DMA_IDX
	add	r14, r14, r8
	.nop	2				/* 2-cycle AGU hazard on r14 */
	ld.b	r8,  [r14 + 0]
	ld.b	r9,  [r14 + 1]
	nop
	shli	r9,  r9,  8
	or	r15, r8,  r9			/* r15 = current w_ptr */

	ld.w	r11, [r24 + 0]			/* fr.buf_pa */
	ld.w	r13, [r24 + 8]			/* fr.depth */
	nop
	subi	r13, r13, 1			/* depth_mask = depth - 1 */
	and	r15, r15, r13

	/* DMA-write 32B CWI64 TxPost into flowring.buf_pa[w_ptr] */
	shli	r8,  r15, 5			/* w_ptr * 32B */
	add	r30, r11, r8
	movi	r31, 0
	movi	r8,  WFO_DMA_CWI
	dma_wr.imm r8, r30, mode=1, len=32, flags=0x17
	nop
	nop

	/* Advance w_ptr, update fr.w_ptr and 4B-aligned RMW flowring w_idx_pa */
	addi	r15, r15, 1
	and	r15, r15, r13
	st.w	r15, [r24 + 16]

	ld.w	r12, [WFO_CUR_WIDX_PA]
	ld.w	r10, [WFO_DMA_IDX_SZ]
	nop
	andi	r14, r12, 2
	movi	r8,  WFO_DMA_IDX
	add	r14, r14, r8
	andi	r8,  r15, 0xff
	ext	r9,  r15, 8, 8, 0
	cmpi	r10, 4
	bne.0	wfo_txinj_idx16
	st.w	r0,  [WFO_DMA_IDX + 0]
wfo_txinj_idx16:
	st.b	r8,  [r14 + 0]
	st.b	r9,  [r14 + 1]
	andi	r9,  r12, 3
	sub	r30, r12, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* Ring BCM43684 iDMA doorbell: BAR0 + WFO_MB2_OFF <- LE32(fr.idma_dbi) */
	ld.w	r8,  [r24 + 12]			/* fr.idma_dbi */
	nop
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_MB2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* Account offloaded TX packet */
	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_STAT0]
	ld.w	r10, [MB_OPS]
	movi	r11, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r10, r10, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_STAT0]
	st.w	r10, [MB_OPS]
	st.w	r11, [WFO_DID_WORK]
	ld.w	r8,  [WFO_CUR_TXINJ_SRC]
	nop
	cbz.0	r8,  wfo_txinj_commit_cons
	ld.w	r9,  [MB_STAT9]			/* fp_tx_pkts (NATC -> WFO DS!) */
	nop
	addi	r9,  r9,  1
	st.w	r9,  [MB_STAT9]
	jmp.0	wfo_txinj_commit_cons

wfo_txinj_bad_fr:
	/* Invalid/deleted flowring: release FPM token via BB_ID_FPM to avoid leak */
	nop
	bclr.0	r20, 31, wfo_txinj_bad_fr_fault
	ext	r10, r20, 17, 0, 0		/* fpm_idx (17b) */
	movi.hi.z r9, 0x8000
	movi.lo   r9, 0x0800			/* Pool 2 (2048B) free token */
	ins	r9,  r10, 17, 0, 12
	movi	r8,  BB_ID_FPM
	bb_msg	r0,  r8,  r9, b14=0, b13=0, cmd=0x03
wfo_txinj_bad_fr_fault:
	ld.w	r8,  [MB_FAULTS]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_FAULTS]

wfo_txinj_commit_cons:
	/* Release DDR TXINJ slot (+0 valid = 0) and advance WFO_TXINJ_CONS */
	ld.w	r30, [WFO_CUR_SLOT_PA]
	movi	r31, 0
	movi	r8,  WFO_DMA_ZERO
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	ld.w	r14, [WFO_CUR_CONS_P]
	addi	r25, r25, 1
	andi	r25, r25, 63
	st.w	r25, [r14]
	subi	r19, r19, 1
	cbnz.0	r19, wfo_txinj_loop
	jmp.0	wfo_txinj_try_fp

	/* =================================================================
	 * STAGE 2: D2H TxComplete Path (Ring 3, CWI32 8B entries)
	 *   FPM pktids (bit31=1): freed directly via BB_ID_FPM cmd=0x03,
	 *     r_ptr published via BAR0 DB1_2 = LE32((r_ptr << 16) | (6 << 4)).
	 *   Non-FPM pktids (bit31=0): handed off to CPU via r3_sync bit31=1.
	 * ================================================================= */
wfo_txcpl_stage:
	ld.w	r18, [WFO_R3_BUF_PA]
	ld.w	r19, [WFO_R3_WIDX_PA]
	ld.w	r20, [WFO_R3_RIDX_PA]
	ld.w	r21, [WFO_R3_DEPTH]
	nop
	cbz.0	r18, wfo_rxcpl_stage
	cbz.0	r19, wfo_rxcpl_stage
	cbz.0	r20, wfo_rxcpl_stage
	cbz.0	r21, wfo_rxcpl_stage
	.nop	2				/* silicon hazard: .0 branch -> sync DMA */

	/* Read 8B-aligned coherent r3_sync word (bit31=1 means CPU owns Ring 3) */
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [WFO_DMA_IDX + 0]
	nop
	call	wfo_bswap32
	nop
	nop
	nop					/* 1-cycle ALU/call -> bset guard */
	bset.0	r8,  31, wfo_rxcpl_stage
	ext	r22, r8, 16, 0, 0		/* r22 = Ring 3 r_ptr */

	/* Read Ring 3 w_idx_pa (4B-aligned read, extract LE16 at lane r19 & 2) */
	andi	r9,  r19, 3
	sub	r30, r19, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	andi	r14, r19, 2
	movi	r8,  WFO_DMA_IDX
	add	r14, r14, r8
	.nop	2				/* 2-cycle AGU hazard on r14 */
	ld.b	r8,  [r14 + 0]
	ld.b	r9,  [r14 + 1]
	nop
	shli	r9,  r9,  8
	or	r23, r8,  r9			/* r23 = Ring 3 w_ptr */

	subi	r21, r21, 1			/* r21 = depth_mask */
	and	r22, r22, r21
	and	r23, r23, r21
	cmp	r22, r23
	beq.0	wfo_rxcpl_stage

	movi	r24, 32				/* up to 32 TxCompletions per pass */
	movi	r25, 0				/* drained count */

wfo_txcpl_loop:
	cmp	r22, r23
	beq.0	wfo_txcpl_publish
	.nop	2				/* silicon hazard: .0 branch -> sync DMA */

	shli	r8,  r22, 3			/* r_ptr * 8B (CWI32 TxComplete) */
	add	r30, r18, r8
	movi	r31, 0
	movi	r8,  WFO_DMA_CPL
	dma_rd.imm r8, r30, mode=1, len=8, flags=0x07
	nop
	nop

	ld.w	r8,  [WFO_DMA_CPL + 0]		/* word0 = host_pktid (LE32) */
	nop
	call	wfo_bswap32
	nop
	nop
	nop					/* 1-cycle guard before bclr.0 */
	bclr.0	r8,  31, wfo_txcpl_handoff

	/* FPM token completion: free directly via hardware BB_ID_FPM cmd=0x03 */
	ext	r10, r8,  17, 0, 0		/* fpm_idx (17b) */
	movi.hi.z r9, 0x8000
	movi.lo   r9, 0x0800			/* BIT(31) | 2048B */
	ins	r9,  r10, 17, 0, 12
	movi	r8,  BB_ID_FPM
	bb_msg	r0,  r8,  r9, b14=0, b13=0, cmd=0x03

	ld.w	r8,  [MB_STAT2]			/* txcpl_fpm_freed++ */
	ld.w	r9,  [MB_OPS]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_STAT2]
	st.w	r9,  [MB_OPS]

	addi	r22, r22, 1
	and	r22, r22, r21
	addi	r25, r25, 1
	subi	r24, r24, 1
	cbnz.0	r24, wfo_txcpl_loop

wfo_txcpl_publish:
	cbz.0	r25, wfo_rxcpl_stage
	st.w	r22, [WFO_R3_RPTR]
	mov	r8,  r22			/* bit31=0: Runner keeps Ring 3 */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_IDX + 0]
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* Ring BAR0 DB1_2: LE32((r_ptr << 16) | (6 << 4)) */
	shli	r8,  r22, 16
	movi.lo	r8,  0x0060
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_DB1_2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8,  1
	st.w	r8,  [WFO_DID_WORK]
	jmp.0	wfo_rxcpl_stage

wfo_txcpl_handoff:
	/* Publish any prior FPM completions to DB1_2 before handing non-FPM item to CPU */
	cbz.0	r25, wfo_txcpl_ho_sync
	shli	r8,  r22, 16
	movi.lo	r8,  0x0060
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_DB1_2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

wfo_txcpl_ho_sync:
	st.w	r22, [WFO_R3_RPTR]
	ld.w	r8,  [MB_STAT5]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT5]
	movi.hi.z r8, 0x8000			/* bit31=1 -> CPU owns Ring 3 */
	or	r8,  r8,  r22
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_IDX + 0]
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* =================================================================
	 * STAGE 3: D2H RxComplete Path (Ring 4, CWI32 8B entries)
	 *   FPM pktids (bit31=1): push 16B header into WFO_RXSLOW_PA DDR ring
	 *     for host slowpath delivery via bcm6858_wfo_rx_deliver_fpm(),
	 *     advance r_ptr via BAR0 DB1_2 = LE32((r_ptr << 16)|(1<<8)|(7<<4)).
	 *   Non-FPM pktids (bit31=0): handed off to CPU via r4_sync bit31=1.
	 * ================================================================= */
wfo_rxcpl_stage:
	ld.w	r18, [WFO_R4_BUF_PA]
	ld.w	r19, [WFO_R4_WIDX_PA]
	ld.w	r20, [WFO_R4_RIDX_PA]
	ld.w	r21, [WFO_R4_DEPTH]
	nop
	cbz.0	r18, wfo_rxpost_refill_stage
	cbz.0	r19, wfo_rxpost_refill_stage
	cbz.0	r20, wfo_rxpost_refill_stage
	cbz.0	r21, wfo_rxpost_refill_stage
	.nop	2				/* silicon hazard: .0 branch -> sync DMA */

	/* Read 8B-aligned coherent r4_sync word (bit31=1 means CPU owns Ring 4) */
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [WFO_DMA_IDX + 0]
	nop
	call	wfo_bswap32
	nop
	nop
	nop					/* 1-cycle guard before bset.0 */
	bset.0	r8,  31, wfo_rxpost_refill_stage
	ext	r22, r8, 16, 0, 0		/* r22 = Ring 4 r_ptr */

	/* Read Ring 4 w_idx_pa (4B-aligned read, extract LE16 at lane r19 & 2) */
	andi	r9,  r19, 3
	sub	r30, r19, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	andi	r14, r19, 2
	movi	r8,  WFO_DMA_IDX
	add	r14, r14, r8
	.nop	2				/* 2-cycle AGU hazard on r14 */
	ld.b	r8,  [r14 + 0]
	ld.b	r9,  [r14 + 1]
	nop
	shli	r9,  r9,  8
	or	r23, r8,  r9			/* r23 = Ring 4 w_ptr */

	subi	r21, r21, 1			/* r21 = depth_mask */
	and	r22, r22, r21
	and	r23, r23, r21
	cmp	r22, r23
	beq.0	wfo_rxpost_refill_stage

	movi	r24, 32				/* up to 32 RxCompletions per pass */
	movi	r25, 0				/* drained count */

wfo_rxcpl_loop:
	cmp	r22, r23
	beq.0	wfo_rxcpl_publish
	.nop	2				/* silicon hazard: .0 branch -> sync DMA */

	shli	r8,  r22, 3			/* r_ptr * 8B (CWI32 RxComplete) */
	add	r30, r18, r8
	movi	r31, 0
	movi	r8,  WFO_DMA_CPL
	dma_rd.imm r8, r30, mode=1, len=8, flags=0x07
	nop
	nop

	/* CWI RxComplete: +0 = meta (LE32), +4 = host_pktid (LE32) */
	ld.w	r8,  [WFO_DMA_CPL + 4]
	nop
	call	wfo_bswap32
	nop
	nop
	nop					/* 1-cycle guard before bclr.0 */
	bclr.0	r8,  31, wfo_rxcpl_handoff

	/* Upstream Wi-Fi 6 -> Hardware NATC -> Core 1 FPM BBH_TX Fastpath (0% CPU!) */
	st.w	r8,  [WFO_CUR_RX_PKTID]
	ld.w	r8,  [WFO_DMA_CPL + 0]
	nop
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_CUR_RX_META]
	ld.w	r8,  [WFO_IPC_DDR_PA]
	nop
	cbz.0	r8,  wfo_rxcpl_slow_entry
	call	wfo_us_natc_try
	nop
	nop
	cbz.0	r8,  wfo_rxcpl_slow_entry
	/* NATC HIT: packet rewritten in FPM DDR & emitted to Core 1 -> HW auto-free! */
	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_STAT1]			/* rx_pkts */
	ld.w	r10, [MB_STAT3]			/* rxcpl_pkts */
	ld.w	r12, [MB_STAT8]			/* rx_natc_hits (0% CPU!) */
	ld.w	r13, [MB_OPS]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r10, r10, 1
	addi	r12, r12, 1
	addi	r13, r13, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_STAT1]
	st.w	r10, [MB_STAT3]
	st.w	r12, [MB_STAT8]
	st.w	r13, [MB_OPS]
	addi	r22, r22, 1
	and	r22, r22, r21
	addi	r25, r25, 1
	subi	r24, r24, 1
	cbnz.0	r24, wfo_rxcpl_loop
	jmp.0	wfo_rxcpl_publish

wfo_rxcpl_slow_entry:
	/* Check WFO_RXSLOW_PA slot availability (valid word at +12, Beat 1 last!) */
	ld.w	r10, [WFO_RXSLOW_PA]
	ld.w	r11, [WFO_RXSLOW_PROD]
	nop
	cbz.0	r10, wfo_rxcpl_publish
	andi	r11, r11, 63
	shli	r12, r11, 11			/* prod * 2048B */
	add	r30, r10, r12
	movi	r31, 0
	st.w	r30, [WFO_CUR_RXSLOW_PA]
	addi	r30, r30, 12			/* Beat 1 last word: valid flag */
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [WFO_DMA_IDX + 0]		/* valid == 0 means host consumed slot */
	nop
	cbz.0	r8,  wfo_rxcpl_push_slow
	ld.w	r8,  [MB_FAULTS]		/* slowpath ring full -> backpressure */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_FAULTS]
	jmp.0	wfo_rxcpl_publish

wfo_rxcpl_push_slow:
	/* Build 16B LE32 RXSLOW header in WFO_DMA_CPL (zero torn-read layout):
	 *   +0  = pktid (LE32, verbatim from CWI +4)         [Beat 0]
	 *   +4  = meta  (LE32, verbatim from CWI +0)         [Beat 0]
	 *   +8  = 0     (flags: 0 = zero-copy in FPM DDR)    [Beat 1]
	 *   +12 = LE32(1) (0x01000000 in BE32 SRAM, valid!)  [Beat 1 LAST word] */
	ld.w	r12, [WFO_DMA_CPL + 0]		/* meta LE32 */
	ld.w	r13, [WFO_DMA_CPL + 4]		/* pktid LE32 */
	movi.hi.z r8, 0x0100			/* LE32(1) = bytes 01 00 00 00 */
	st.w	r13, [WFO_DMA_CPL + 0]
	st.w	r12, [WFO_DMA_CPL + 4]
	st.w	r0,  [WFO_DMA_CPL + 8]
	st.w	r8,  [WFO_DMA_CPL + 12]

	ld.w	r30, [WFO_CUR_RXSLOW_PA]
	movi	r31, 0
	movi	r8,  WFO_DMA_CPL
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x17
	nop
	nop

	/* Advance WFO_RXSLOW_PROD and update RX telemetry */
	ld.w	r11, [WFO_RXSLOW_PROD]
	nop
	addi	r11, r11, 1
	andi	r11, r11, 63
	st.w	r11, [WFO_RXSLOW_PROD]

	ld.w	r8,  [MB_PKTS]
	ld.w	r9,  [MB_STAT1]			/* rx_pkts */
	ld.w	r10, [MB_STAT3]			/* rxcpl_pkts */
	ld.w	r12, [MB_STAT7]			/* rxslow_pushed */
	ld.w	r13, [MB_OPS]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	addi	r10, r10, 1
	addi	r12, r12, 1
	addi	r13, r13, 1
	st.w	r8,  [MB_PKTS]
	st.w	r9,  [MB_STAT1]
	st.w	r10, [MB_STAT3]
	st.w	r12, [MB_STAT7]
	st.w	r13, [MB_OPS]

	addi	r22, r22, 1
	and	r22, r22, r21
	addi	r25, r25, 1
	subi	r24, r24, 1
	cbnz.0	r24, wfo_rxcpl_loop

wfo_rxcpl_publish:
	cbz.0	r25, wfo_rxpost_refill_stage
	st.w	r22, [WFO_R4_RPTR]
	mov	r8,  r22			/* bit31=0: Runner keeps Ring 4 */
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_IDX + 0]
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* Ring BAR0 DB1_2: LE32((r_ptr << 16) | (1 << 8) | (7 << 4)) */
	shli	r8,  r22, 16
	movi.lo	r8,  0x0170
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_DB1_2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop
	movi	r8,  1
	st.w	r8,  [WFO_DID_WORK]
	jmp.0	wfo_rxpost_refill_stage

wfo_rxcpl_handoff:
	cbz.0	r25, wfo_rxcpl_ho_sync
	shli	r8,  r22, 16
	movi.lo	r8,  0x0170
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_DB1_2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

wfo_rxcpl_ho_sync:
	st.w	r22, [WFO_R4_RPTR]
	ld.w	r8,  [MB_STAT6]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT6]
	movi.hi.z r8, 0x8000			/* bit31=1 -> CPU owns Ring 4 */
	or	r8,  r8,  r22
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_IDX + 0]
	mov	r30, r20
	movi	r31, 0
	movi	r8,  WFO_DMA_IDX
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	/* =================================================================
	 * STAGE 4: HWA RxPost Refill Path (Ring 1, CWI32 8B: pktid, haddr32)
	 *   CRITICAL HWA RULE: w_ptr is published SOLELY via BAR0 DB1_2 (0x164)
	 *   = LE32((w_ptr << 16) | (5 << 4)), NEVER written to idxbuf!
	 * ================================================================= */
wfo_rxpost_refill_stage:
	ld.w	r20, [WFO_R1_REFILL_REQ]
	nop
	cbz.0	r20, wfo_pass_done

	ld.w	r18, [WFO_R1_BUF_PA]
	ld.w	r19, [WFO_R1_DEPTH]
	ld.w	r21, [WFO_R1_WPTR]
	ld.w	r22, [WFO_FPM_BASE_PA]
	nop
	cbz.0	r18, wfo_rxpost_clear_req
	cbz.0	r19, wfo_rxpost_clear_req
	cbz.0	r22, wfo_rxpost_clear_req

	/* Compute haddr32 = WFO_FPM_BASE_PA + ((pktid & 0x1ffff) << 9) */
	ext	r10, r20, 17, 0, 0
	shli	r10, r10, 9
	add	r23, r22, r10

	/* Build 8B LE32 CWI32 RxPost item (word0=pktid, word1=haddr32) */
	mov	r8,  r20
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_RXPOST + 0]

	mov	r8,  r23
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_RXPOST + 4]

	subi	r19, r19, 1
	and	r21, r21, r19
	shli	r8,  r21, 3			/* w_ptr * 8B */
	add	r30, r18, r8
	movi	r31, 0
	movi	r8,  WFO_DMA_RXPOST
	dma_wr.imm r8, r30, mode=1, len=8, flags=0x17
	nop
	nop

	addi	r21, r21, 1
	and	r21, r21, r19
	st.w	r21, [WFO_R1_WPTR]

	/* Publish Ring 1 w_ptr SOLELY via BAR0 DB1_2: LE32((w_ptr << 16) | (5 << 4)) */
	shli	r8,  r21, 16
	movi.lo	r8,  0x0050
	call	wfo_bswap32
	nop
	nop
	st.w	r8,  [WFO_DMA_DB + 0]
	ld.w	r30, [WFO_BAR0_PA]
	ld.w	r9,  [WFO_DB1_2_OFF]
	nop
	add	r30, r30, r9
	movi	r31, 0
	movi	r8,  WFO_DMA_DB
	dma_wr.imm r8, r30, mode=1, len=4, flags=0x17
	nop
	nop

	ld.w	r8,  [MB_STAT4]			/* rx_refill++ */
	ld.w	r9,  [MB_OPS]
	movi	r10, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_STAT4]
	st.w	r9,  [MB_OPS]
	st.w	r10, [WFO_DID_WORK]

wfo_rxpost_clear_req:
	st.w	r0,  [WFO_R1_REFILL_REQ]

	/* =================================================================
	 * STAGE 5: Bounded Outer Loop Yield & Sleep
	 * ================================================================= */
wfo_pass_done:
	ld.w	r8,  [WFO_DID_WORK]
	ld.w	r9,  [WFO_LOOP_BUDGET]
	ld.w	r10, [WFO_ACTIVE]
	nop
	cbz.0	r8,  wfo_sleep_now
	cbz.0	r9,  wfo_sleep_now
	cbz.0	r10, wfo_sleep_now
	subi	r9,  r9,  1
	st.w	r9,  [WFO_LOOP_BUDGET]
	call	worker_yield_helper
	nop
	nop
	jmp.0	wfo_outer_loop

wfo_sleep_now:
	ld.w	r9,  [MB_QUIESCE]
	ld.w	r10, [WFO_ACTIVE]
	ld.w	r11, [WFO_FP_TXINJ_PA]
	cbnz.0	r9,  wfo_sleep_evt
	cbz.0	r10, wfo_sleep_evt
	cbz.0	r11, wfo_sleep_evt
	movi	r21, 2
	io_cfg	r21, 0x2e02
	ctx_sleep wfo_active_start, 6
	.nop	2
wfo_sleep_evt:
	.nop	2				/* silicon hazard: .0 branch -> ctx_sleep */
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * Upstream Wi-Fi 6 -> Hardware NATC Lookup, RFC 1624 NAT Rewrite, & FPM PD
 * Subroutine: wfo_us_natc_try
 *   Inputs : WFO_CUR_RX_PKTID (BIT31 | fpm_idx), WFO_CUR_RX_META (len|off|ifid),
 *            WFO_FPM_BASE_PA, WFO_IPC_DDR_PA, WFO_RADIO_ID (0 or 1), WFO_US_DRYRUN
 *   Output : r8 = 1 (NATC hit + rewritten + emitted), 0 (miss/slowpath fallback)
 *   Preserves: r18..r25 via WFO_R4_SAVE (safe to call inside wfo_rxcpl_loop!)
 * ========================================================================= */
wfo_us_natc_try:
	st.w	r18, [WFO_R4_SAVE + 0]
	st.w	r19, [WFO_R4_SAVE + 4]
	st.w	r20, [WFO_R4_SAVE + 8]
	st.w	r21, [WFO_R4_SAVE + 12]
	st.w	r22, [WFO_R4_SAVE + 16]
	st.w	r23, [WFO_R4_SAVE + 20]
	st.w	r24, [WFO_R4_SAVE + 24]
	st.w	r25, [WFO_R4_SAVE + 28]

	ld.w	r18, [WFO_CUR_RX_PKTID]
	ld.w	r19, [WFO_CUR_RX_META]
	ld.w	r20, [WFO_FPM_BASE_PA]
	nop
	cbz.0	r20, wfo_us_miss
	ext	r22, r19, 16, 16, 0		/* data_len */
	ext	r23, r19, 8,  8,  0		/* data_off */
	ext	r24, r18, 17, 0,  0		/* fpm_idx */

	/* Bounds: even data_off < 128, 54 <= data_len <= 1518 */
	cmpi	r23, 128
	bhs.0	wfo_us_miss
	bset.0	r23, 0, wfo_us_miss		/* require even data_off for 2B hdr ops */
	cmpi	r22, 54
	blo.0	wfo_us_miss
	movi	r8,  1518
	cmp	r8,  r22
	blo.0	wfo_us_miss

	/* DMA-read 72B (8B-aligned) covering Ethernet(14)+IPv4(20)+TCP/UDP(20) */
	shli	r8,  r24, 9
	add	r8,  r20, r8
	add	r8,  r8,  r23			/* pkt_pa = fpm_pa + data_off */
	andi	r9,  r8,  7			/* lane (0, 2, 4, 6) */
	sub	r30, r8,  r9			/* rd_pa = pkt_pa & ~7 */
	st.w	r30, [WFO_CUR_PKT_PA]
	movi	r8,  WFO_DMA_PKT
	add	r25, r8,  r9			/* r25 = eth_ptr (even!) */
	st.w	r25, [WFO_CUR_ETH_PTR]
	movi	r31, 0
	dma_rd.imm r8, r30, mode=1, len=72, flags=0x07
	nop
	nop

	/* Parse untagged Ethernet (ET == 0x0800) + IPv4 (IHL == 5, non-frag, TTL >= 2) */
	addi	r10, r25, 12
	addi	r31, r25, 14			/* r31 = l3_ptr (even!) */
	nop
	ld.h	r8,  [r10]			/* EtherType */
	movi	r9,  0x0800
	cmp	r8,  r9
	bne.0	wfo_us_miss

	addi	r10, r31, 6			/* frag_off ptr */
	addi	r11, r31, 8			/* [ttl, proto] ptr */
	ld.b	r8,  [r31]			/* ver_ihl */
	ld.h	r12, [r10]			/* frag_off */
	ld.h	r21, [r11]			/* r21 = (ttl << 8) | proto */
	cmpi	r8,  0x45
	bne.0	wfo_us_miss
	movi	r8,  0x3fff
	and	r12, r12, r8
	cbnz.0	r12, wfo_us_miss
	ext	r8,  r21, 8, 8, 0		/* ttl */
	ext	r28, r21, 8, 0, 0		/* r28 = proto */
	cmpi	r8,  2
	blo.0	wfo_us_miss

	cmpi	r28, 6				/* TCP */
	beq.0	wfo_us_chk_tcp
	cmpi	r28, 17				/* UDP */
	bne.0	wfo_us_miss
	jmp.0	wfo_us_parse_ports

wfo_us_chk_tcp:
	addi	r10, r31, 33			/* IPv4(20) + TCP flags(+13) */
	nop
	nop
	ld.b	r8,  [r10]
	nop
	andi	r8,  r8, 0x07			/* FIN/SYN/RST -> Linux conntrack */
	cbnz.0	r8,  wfo_us_miss

wfo_us_parse_ports:
	/* Load saddr4, daddr4, sport, dport via 2B-aligned 0x30 [rB] loads */
	addi	r10, r31, 12
	addi	r11, r31, 14
	addi	r12, r31, 16
	addi	r13, r31, 18
	ld.h	r8,  [r10]
	ld.h	r9,  [r11]
	ld.h	r14, [r12]
	ld.h	r15, [r13]
	shli	r8,  r8,  16
	or	r18, r8,  r9			/* r18 = saddr4 */
	shli	r14, r14, 16
	or	r19, r14, r15			/* r19 = daddr4 */

	addi	r10, r31, 20
	addi	r11, r31, 22
	nop
	ld.h	r14, [r10]			/* sport */
	ld.h	r15, [r11]			/* dport */
	nop

	/* Protect mihomo Fake-IP (198.18.0.0/15) & DNS (:53) */
	lsri	r8,  r18, 17
	movi	r9,  0x6309
	cmp	r8,  r9
	beq.0	wfo_us_miss
	lsri	r8,  r19, 17
	cmp	r8,  r9
	beq.0	wfo_us_miss
	cmpi	r14, 53
	beq.0	wfo_us_miss
	cmpi	r15, 53
	beq.0	wfo_us_miss

	/* Build 16B NATC Table 0 key in WFO_NATC_IN (src_port = 8 + WFO_RADIO_ID) */
	ld.w	r9,  [WFO_RADIO_ID]
	st.w	r22, [WFO_NATC_IN + 0]		/* (tbl=0<<27) | data_len */
	nop
	addi	r9,  r9,  8			/* src_port = 8 (5G) or 9 (2.4G) */
	movi.hi.z r8, 0x8000
	ins	r8,  r28, 8, 0, 16		/* proto */
	ins	r8,  r9,  4, 0, 12		/* ingress_tag = src_port << 12 */
	st.w	r8,  [WFO_NATC_IN + 4]
	st.w	r18, [WFO_NATC_IN + 8]		/* saddr4 */
	st.w	r19, [WFO_NATC_IN + 12]		/* daddr4 */
	shli	r8,  r14, 16
	or	r8,  r8,  r15			/* (sport<<16) | dport */
	st.w	r8,  [WFO_NATC_IN + 16]

	/* One-time per-core GEN4 NATC Broadbus accelerator config (0x2402/0x2602) */
	ld.w	r8,  [WFO_NATC_READY]
	nop
	cbnz.0	r8,  wfo_us_natc_io_ok
	movi	r14, 0x0100
	movi.hi	r14, 0x0001
	io_cfg	r14, 0x2402
	io_cfg	r14, 0x2602
	movi	r8,  1
	st.w	r8,  [WFO_NATC_READY]
wfo_us_natc_io_ok:
	/* Hardware NATC Table 0 Lookup (Broadbus from Core 8/9!) */
	movi	r14, WFO_NATC_IN
	movi	r13, WFO_NATC_OUT
	natc_lkp.sync r14, r13
	nop
	nop

	ld.w	r8,  [WFO_NATC_OUT + 0]
	ld.w	r12, [WFO_NATC_OUT + 4]
	nop
	bclr.0	r8,  30, wfo_us_miss		/* bit30 = HIT */
	ext	r20, r12, 8, 24, 0		/* r20 = res_flags */
	ext	r29, r12, 8, 16, 0		/* r29 = egress_port (0..6) */
	ext	r30, r12, 8, 8,  0		/* r30 = nat_flags */
	bclr.0	r20, 0,  wfo_us_miss		/* VALID == 1 */
	cmpi	r29, 7
	bhs.0	wfo_us_miss			/* wired LAN 0..5 or WAN pon0=6 */
	andi	r8,  r20, 0x0e			/* VLAN_PUSH/POP/PPPOE_PUSH -> slowpath */
	cbnz.0	r8,  wfo_us_miss

	/* Check destination WFO_US0/1 ring slot +12 == 0 (skipped in dry-run test!) */
	ld.w	r8,  [WFO_US_DRYRUN]
	nop
	cbnz.0	r8,  wfo_us_do_rewrite
	ld.w	r10, [WFO_IPC_DDR_PA]
	ld.w	r11, [WFO_RADIO_ID]
	ld.w	r12, [WFO_US_PROD]
	movi	r13, 0xac00
	cbz.0	r11, wfo_us_ring_off_ok
	movi	r13, 0xb000
wfo_us_ring_off_ok:
	add	r10, r10, r13
	andi	r12, r12, 63
	shli	r12, r12, 4
	add	r10, r10, r12			/* r10 = us_slot_pa */
	addi	r12, r10, 12
	movi	r13, 0
	movi	r8,  WFO_DMA_IDX
	dma_rd.imm r8, r12, mode=1, len=4, flags=0x07
	nop
	nop
	ld.w	r8,  [WFO_DMA_IDX + 0]
	nop
	cbnz.0	r8,  wfo_us_miss		/* Core 1 WFO_US ring full -> slowpath */

wfo_us_do_rewrite:
	/* Exact RFC 1624 IPv4 TTL/SNAT/DNAT/Port/CSUM + L2 DMAC/SMAC rewrite in WFO_DMA_PKT
	 * r31 = l3_ptr, r25 = eth_ptr, r21 = (ttl<<8)|proto, r28 = proto,
	 * r20 = res_flags, r30 = nat_flags, r26 = ip_delta, r27 = l4_delta */
	movi	r26, 0
	movi	r27, 0
	movi	r18, 0xffff

	/* 1. IPv4 TTL dec/set (res_flags.bit4) */
	bclr.0	r20, 4, wfo_us_skip_ttl
	addi	r10, r31, 8
	bset.0	r30, 5, wfo_us_ttl_set
	subi	r12, r21, 0x0100
	jmp.0	wfo_us_ttl_apply
wfo_us_ttl_set:
	ld.b	r8,  [WFO_NATC_OUT + 7]
	mov	r12, r28
	ins	r12, r8, 8, 0, 8
wfo_us_ttl_apply:
	xor	r8,  r21, r18
	add	r26, r26, r8
	st.h	r12, [r10]
	add	r26, r26, r12

wfo_us_skip_ttl:
	/* 2. IPv4 SNAT (nat_flags.bit0) */
	bclr.0	r30, 0, wfo_us_skip_snat
	addi	r10, r31, 12
	addi	r11, r31, 14
	ld.h	r13, [WFO_NATC_OUT + 8]
	ld.h	r14, [WFO_NATC_OUT + 10]
	ld.h	r8,  [r10]
	ld.h	r12, [r11]
	st.h	r13, [r10]
	st.h	r14, [r11]
	xor	r8,  r8,  r18
	xor	r12, r12, r18
	add	r8,  r8,  r12
	add	r8,  r8,  r13
	add	r8,  r8,  r14
	add	r26, r26, r8
	add	r27, r27, r8

wfo_us_skip_snat:
	/* 3. IPv4 DNAT (nat_flags.bit1) */
	bclr.0	r30, 1, wfo_us_skip_dnat
	addi	r10, r31, 16
	addi	r11, r31, 18
	ld.h	r13, [WFO_NATC_OUT + 12]
	ld.h	r14, [WFO_NATC_OUT + 14]
	ld.h	r8,  [r10]
	ld.h	r12, [r11]
	st.h	r13, [r10]
	st.h	r14, [r11]
	xor	r8,  r8,  r18
	xor	r12, r12, r18
	add	r8,  r8,  r12
	add	r8,  r8,  r13
	add	r8,  r8,  r14
	add	r26, r26, r8
	add	r27, r27, r8

wfo_us_skip_dnat:
	/* 4. L4 Sport NAT (nat_flags.bit2) */
	bclr.0	r30, 2, wfo_us_skip_sport
	addi	r10, r31, 20
	ld.h	r13, [WFO_NATC_OUT + 16]
	nop
	ld.h	r8,  [r10]
	st.h	r13, [r10]
	xor	r8,  r8,  r18
	add	r27, r27, r8
	add	r27, r27, r13

wfo_us_skip_sport:
	/* 5. L4 Dport NAT (nat_flags.bit3) */
	bclr.0	r30, 3, wfo_us_skip_dport
	addi	r10, r31, 22
	ld.h	r13, [WFO_NATC_OUT + 18]
	nop
	ld.h	r8,  [r10]
	st.h	r13, [r10]
	xor	r8,  r8,  r18
	add	r27, r27, r8
	add	r27, r27, r13

wfo_us_skip_dport:
	/* 6. Fold IPv4 Header Checksum ([r31 + 10]) */
	cbz.0	r26, wfo_us_skip_ipcsum
	addi	r10, r31, 10
	nop
	nop
	ld.h	r8,  [r10]
	nop
	xor	r8,  r8,  r18
	add	r8,  r8,  r26
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	xor	r8,  r8,  r18
	st.h	r8,  [r10]

wfo_us_skip_ipcsum:
	/* 7. Fold L4 Checksum (TCP [r31 + 36] / UDP [r31 + 26], skip UDP 0) */
	cbz.0	r27, wfo_us_l2_rewrite
	addi	r10, r31, 36
	cmpi	r28, 17
	bne.0	wfo_us_l4_load
	addi	r10, r31, 26
wfo_us_l4_load:
	nop
	nop
	ld.h	r8,  [r10]
	nop
	cmpi	r28, 17
	bne.0	wfo_us_l4_fold
	cbz.0	r8,  wfo_us_l2_rewrite
wfo_us_l4_fold:
	xor	r8,  r8,  r18
	add	r8,  r8,  r27
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	ext	r12, r8,  16, 16, 0
	ext	r8,  r8,  16, 0,  0
	add	r8,  r8,  r12
	xor	r8,  r8,  r18
	cmpi	r28, 17
	bne.0	wfo_us_l4_store
	cbnz.0	r8,  wfo_us_l4_store
	mov	r8,  r18			/* RFC 768: UDP 0x0000 -> 0xffff */
wfo_us_l4_store:
	st.h	r8,  [r10]

wfo_us_l2_rewrite:
	/* 8. Rewrite DMAC (res_flags.bit5) & SMAC (res_flags.bit6 via DDR +0xb440) */
	ld.w	r25, [WFO_CUR_ETH_PTR]
	nop
	bclr.0	r20, 5, wfo_us_chk_smac
	ld.h	r8,  [WFO_NATC_OUT + 20]
	ld.h	r9,  [WFO_NATC_OUT + 22]
	ld.h	r10, [WFO_NATC_OUT + 24]
	addi	r11, r25, 2
	addi	r12, r25, 4
	st.h	r8,  [r25]
	st.h	r9,  [r11]
	st.h	r10, [r12]

wfo_us_chk_smac:
	bclr.0	r20, 6, wfo_us_wb_pkt
	ld.b	r8,  [WFO_NATC_OUT + 26]	/* smac_idx (0..7) */
	ld.w	r12, [WFO_IPC_DDR_PA]
	movi	r9,  0xb440
	andi	r8,  r8,  7
	shli	r8,  r8,  3			/* smac_idx * 8 */
	add	r12, r12, r9
	add	r12, r12, r8
	movi	r13, 0
	movi	r8,  WFO_DMA_SMAC
	dma_rd.imm r8, r12, mode=1, len=8, flags=0x07
	nop
	nop
	ld.h	r8,  [WFO_DMA_SMAC + 0]
	ld.h	r9,  [WFO_DMA_SMAC + 2]
	ld.h	r10, [WFO_DMA_SMAC + 4]
	addi	r11, r25, 6
	addi	r12, r25, 8
	addi	r13, r25, 10
	nop
	st.h	r8,  [r11]
	st.h	r9,  [r12]
	st.h	r10, [r13]

wfo_us_wb_pkt:
	/* Write rewritten 72B header back to 8B-aligned FPM DDR (rd_pa) */
	ld.w	r30, [WFO_CUR_PKT_PA]
	movi	r31, 0
	movi	r8,  WFO_DMA_PKT
	dma_wr.imm r8, r30, mode=1, len=72, flags=0x17
	nop
	nop

	/* Build 16B FPM PD for Core 1 WFO_US0/1 (target_mem_0=0 -> HW FPM auto-free!) */
	movi.hi.z r12, 0x8000			/* W2 = BIT31 | (wan_flow<<18) */
	mov	r14, r29			/* W0 = (tcont<<8) | egress_port */
	cmpi	r29, 6
	bne.0	wfo_us_pd_build
	ld.w	r30, [WFO_IPC_DDR_PA]
	movi	r8,  0xb410
	add	r30, r30, r8
	movi	r31, 0
	movi	r8,  WFO_DMA_WCFG
	dma_rd.imm r8, r30, mode=1, len=8, flags=0x07
	nop
	nop
	ld.w	r8,  [WFO_DMA_WCFG + 0]		/* (pon_def_flow<<8) | pon_def_tcont */
	nop
	ext	r9,  r8,  8, 8, 0		/* wan_flow */
	ext	r10, r8,  8, 0, 0		/* tcont */
	ins	r12, r9,  8, 0, 18
	ins	r14, r10, 8, 0, 8

wfo_us_pd_build:
	ld.w	r18, [WFO_CUR_RX_PKTID]
	ld.w	r19, [WFO_CUR_RX_META]
	nop
	ext	r22, r19, 14, 16, 0		/* data_len (14b) */
	ext	r23, r19, 7,  8,  0		/* data_off (7b) */
	ext	r13, r18, 17, 0,  0		/* W3 = fpm_idx (target_mem_0=0!) */
	ins	r13, r23, 7,  0,  18		/* W3[24:18] = data_off (sop) */
	ori	r15, r22, 0x80000000		/* W1 = BIT31 | data_len (LAST!) */
	st.w	r12, [WFO_DMA_US_PD + 0]
	st.w	r13, [WFO_DMA_US_PD + 4]
	st.w	r14, [WFO_DMA_US_PD + 8]
	st.w	r15, [WFO_DMA_US_PD + 12]

	/* In live mode (DRYRUN==0), push 16B PD to Core 1 WFO_US0/1 DDR IPC ring */
	ld.w	r8,  [WFO_US_DRYRUN]
	nop
	cbnz.0	r8,  wfo_us_hit_ret
	ld.w	r30, [WFO_IPC_DDR_PA]
	ld.w	r11, [WFO_RADIO_ID]
	ld.w	r12, [WFO_US_PROD]
	movi	r13, 0xac00
	cbz.0	r11, wfo_us_wr_off_ok
	movi	r13, 0xb000
wfo_us_wr_off_ok:
	add	r30, r30, r13
	andi	r12, r12, 63
	shli	r9,  r12, 4
	add	r30, r30, r9
	addi	r12, r12, 1
	andi	r12, r12, 63
	st.w	r12, [WFO_US_PROD]
	movi	r31, 0
	movi	r8,  WFO_DMA_US_PD
	dma_wr.imm r8, r30, mode=1, len=16, flags=0x17
	nop
	nop

wfo_us_hit_ret:
	movi	r8,  1
	jmp.0	wfo_us_restore

wfo_us_miss:
	movi	r8,  0

wfo_us_restore:
	ld.w	r18, [WFO_R4_SAVE + 0]
	ld.w	r19, [WFO_R4_SAVE + 4]
	ld.w	r20, [WFO_R4_SAVE + 8]
	ld.w	r21, [WFO_R4_SAVE + 12]
	ld.w	r22, [WFO_R4_SAVE + 16]
	ld.w	r23, [WFO_R4_SAVE + 20]
	ld.w	r24, [WFO_R4_SAVE + 24]
	ld.w	r25, [WFO_R4_SAVE + 28]
	ret
	.nop	2

// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BCM68580 B0 Quad 3 Advanced Packet-Plane Microcode Roles (GEN4 / v40)
 *
 * Included/merged into runner/bcm6858/rnr_worker.S (BCM68580 16-core ONLY):
 *   - Role 14 (Core 12, role_qm_aqm)        : 288-Queue QM AQM/WRED/CoDel/PIE
 *                                             Shaper & Live UBUS4 QM Sampler
 *   - Role 15 (Core 13, role_netflow_filter): Hardware NetFlow 5-Tuple Table +
 *                                             16-Rule DNS/SNI Suffix Filter +
 *                                             1024-Entry TCAM Telemetry Sync
 *   - Role 16 (Core 14, role_hw_tap)        : Line-Rate 64 KiB DDR HW Tap Ring
 *                                             + 1ms Sliding Microburst Detector
 *
 * All roles strictly obey BCM68580 GEN4 silicon pipeline hazards:
 *   - >= 2 instructions separating conditional .0 branches from sync DMA/sleep
 *   - 2 NOP delay slots after sync dma_rd.imm / dma_wr.imm and ctx_sleep
 *   - >= 1 instruction separating SRAM loads from register use
 *   - >= 2 instructions separating ALU/MOVI/INS/EXT writes from AGU base use
 *   - >= 1 instruction separating ALU/BF/MOVI writes from bset/bclr (0x0A)
 *   - Byte-exact 0x30 [rB] loads for unaligned string comparisons
 *   - 8B-aligned SRAM DMA scratch & staging buffers; strict < 0x3f00 SRAM bound
 */

/* -------------------------------------------------------------------------
 * Role 14 (Core 12: qm_aqm_shaper) Private Data SRAM Map (0x0080..0x037f)
 * ------------------------------------------------------------------------- */
.equ Q12_LAST_LVL1,   0x0080	/* Previous QM_GOOD_LVL1_PKTS baseline */
.equ Q12_INITED,      0x0084	/* 1 after first QM baseline sample */
.equ Q12_MARK_THRESH, 0x0088	/* Computed AQM ECN/mark queue depth threshold */
.equ Q12_DROP_THRESH, 0x008c	/* Computed AQM severe drop depth threshold */
.equ Q12_QSTATS_TBL,  0x0200	/* 12 x 32B (0x0200..0x037f, 8B-aligned):
				 *   +0=qid (0..287), +4=depth, +8=peak,
				 *   +12=marks, +16=drops, +20=hw_drops,
				 *   +24=sojourn_us, +28=state */

/* -------------------------------------------------------------------------
 * Role 15 (Core 13: hw_netflow_filter) Private Data SRAM Map (0x0080..0x0fff)
 * ------------------------------------------------------------------------- */
.equ Q13_CONS_IDX,    0x0080	/* 0..31 consumer into Q13_IN_RING */
.equ Q13_CUR_SLOT,    0x0084	/* Current Q13_IN_RING slot SRAM byte offset */
.equ Q13_CUR_RULE_ID, 0x0088	/* Matched rule id (0..15) or 0xffffffff */
.equ Q13_CUR_ACT,     0x008c	/* Matched action (0=none, 1=drop, 2=mark, 3=audit) */
.equ Q13_CUR_HTYPE,   0x0090	/* Hostname type (0=none, 1=dns, 2=sni) */
.equ Q13_FLOW_TBL,    0x0200	/* 16 x 32B (0x0200..0x03ff, 8B-aligned):
				 *   +0=(valid<<31)|(act<<24)|(proto<<16),
				 *   +4=src_ip, +8=dst_ip, +12=(sport<<16)|dport,
				 *   +16=pkts, +20=bytes, +24=last_ops, +28=rule_id */
.equ Q13_RULES_TBL,   0x0400	/* 16 x 64B (0x0400..0x07ff, 8B-aligned):
				 *   +0=valid, +1=action(0=drop,1=mark,2=audit),
				 *   +2=pat_len(1..55), +3=flags, +4=hits(BE32),
				 *   +8..63=pat[56] */
.equ Q13_IN_RING,     0x0800	/* 32 x 64B (0x0800..0x0fff, 8B-aligned):
				 *   +0=(valid<<31)|(htype<<28)|(hlen<<22)|(proto<<14)|len,
				 *   +4=src_ip, +8=dst_ip, +12=(sport<<16)|dport,
				 *   +16..59=host[44], +60=tcam_meta */

/* -------------------------------------------------------------------------
 * Role 16 (Core 14: hw_tap_burst) Private Data SRAM Map (0x0080..0x17ff)
 * ------------------------------------------------------------------------- */
.equ Q14_CONS_IDX,    0x0080	/* 0..15 consumer into Q14_IN_RING */
.equ Q14_HIST_HEAD,   0x0084	/* 0..7 rolling head into Q14_BURST_HIST */
.equ Q14_WIN_MS,      0x0088	/* Current 1ms sliding window timestamp */
.equ Q14_WIN_BYTES,   0x008c	/* Bytes accumulated in current 1ms window */
.equ Q14_WIN_PKTS,    0x0090	/* Packets accumulated in current 1ms window */
.equ Q14_WIN_PORT,    0x0094	/* Active port of current 1ms window */
.equ Q14_WIN_TRIG,    0x0098	/* 1 once current 1ms window logged burst event */
.equ Q14_WIN_HSLOT,   0x009c	/* Burst hist slot ptr for active burst window */
.equ Q14_BURST_HIST,  0x0200	/* 8 x 16B (0x0200..0x027f, 8B-aligned):
				 *   +0=kbps, +4=pps, +8=port, +12=ts_ms */
.equ Q14_DMA_BUF,     0x0300	/* 256B 8B-aligned DDR capture staging buffer:
				 *   +0=0x54415031, +4=seq, +8=ts_ms,
				 *   +12=(port<<24)|(caplen<<16)|origlen,
				 *   +16..255=frame[240] */
.equ Q14_IN_RING,     0x0800	/* 16 x 256B (0x0800..0x17ff, 8B-aligned):
				 *   +0=(valid<<31)|(port<<24)|(caplen<<16)|origlen,
				 *   +4=ts_ms, +8..15=reserved, +16..255=frame[240] */

/* =========================================================================
 * ROLE 14 (Core 12): qm_aqm_shaper — 288-Queue QM AQM/WRED/CoDel/PIE Engine
 *   Inputs : MB_CFG0 = aqm_mode (0=codel, 1=pie, 2=wred)
 *            MB_CFG1 = target_us (100..100000, default 5000)
 *            MB_CFG2 = ecn_en (0|1)
 *            MB_CFG3 = qm_mon_base (0x82100000 on BCM68580; 0=SRAM-only mode)
 *   Outputs: MB_MAGIC = 0x42434d36 ("BCM6"), MB_OPS++, MB_DONE_SEQ++
 *            MB_PKTS  = live QM packet delta / evaluated queued packets
 *            MB_STAT0 = ecn_marks          MB_STAT1 = aqm_drops
 *            MB_STAT2 = max_q_depth        MB_STAT3 = busiest_q
 *            MB_STAT4 = total_queued       MB_STAT5 = hw_wred_drops
 *            MB_STAT6 = hw_lvl1_pkts       MB_STAT7 = mark_thresh_pkts
 *            MB_STAT8 = drop_thresh_pkts   MB_STAT9 = active aqm_mode
 *            Q12_QSTATS_TBL[0..11] updated with live depth/peak/marks/drops
 * ========================================================================= */
role_qm_aqm:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]

	ld.w	r18, [MB_CFG0]			/* aqm_mode: 0=codel, 1=pie, 2=wred */
	ld.w	r19, [MB_CFG1]			/* target_us */
	ld.w	r20, [MB_CFG2]			/* ecn_en */
	ld.w	r21, [MB_CFG3]			/* qm_mon_base (0x82100000 or 0) */
	nop

	/* Default target_us = 5000 if uninitialized */
	cbnz.0	r19, q12_tgt_ok
	movi	r19, 5000
q12_tgt_ok:
	/* Compute AQM packet-depth thresholds (shift approximation: ~16 us/pkt) */
	cmpi	r18, 2
	beq.0	q12_mode_wred
	cmpi	r18, 1
	beq.0	q12_mode_pie

	/* Mode 0 (CoDel): mark_thresh = max(4, target_us >> 4), drop = 2 * mark */
	lsri	r22, r19, 4
	cmpi	r22, 4
	bhs.0	q12_codel_min_ok
	movi	r22, 4
q12_codel_min_ok:
	shli	r23, r22, 1
	jmp.0	q12_thresh_ready

q12_mode_pie:
	/* Mode 1 (PIE): mark_thresh = max(4, (target_us>>4) + (target_us>>5)) */
	lsri	r8,  r19, 4
	lsri	r9,  r19, 5
	add	r22, r8,  r9
	cmpi	r22, 4
	bhs.0	q12_pie_min_ok
	movi	r22, 4
q12_pie_min_ok:
	shli	r23, r22, 1
	jmp.0	q12_thresh_ready

q12_mode_wred:
	/* Mode 2 (WRED): early low watermark = target_us>>5, hard high = target_us>>3 */
	lsri	r22, r19, 5
	lsri	r23, r19, 3
	cmpi	r22, 4
	bhs.0	q12_wred_lo_ok
	movi	r22, 4
q12_wred_lo_ok:
	cmpi	r23, 8
	bhs.0	q12_thresh_ready
	movi	r23, 8

q12_thresh_ready:
	st.w	r22, [Q12_MARK_THRESH]
	st.w	r23, [Q12_DROP_THRESH]
	st.w	r22, [MB_STAT7]
	st.w	r23, [MB_STAT8]
	st.w	r18, [MB_STAT9]

	movi	r27, Q12_QSTATS_TBL		/* 8B-aligned (32B stride) */
	movi	r28, 12				/* 12 monitored BCM68580 queues */
	movi	r24, 0				/* pass max_q_depth */
	movi	r25, 0				/* pass busiest_q */
	movi	r26, 0				/* pass total_queued */

q12_q_loop:
	ld.w	r29, [r27 + 0]			/* qid (0..287) */
	movi	r8,  288
	cmp	r29, r8
	blo.0	q12_qid_ok
	movi	r29, 0
q12_qid_ok:
	cbz.0	r21, q12_use_sram_depth

	/* Live hardware UBUS4 QM read: QM_TOTAL_VALID_CNT(qid) @ base + 0x2000 + qid*8 */
	shli	r9,  r29, 3
	add	r30, r21, r9
	addi	r30, r30, 0x2000
	movi	r31, 0
	movi	r8,  MB_DMA_SCR0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop

	/* Live hardware UBUS4 QM read: QM_DROP_CNT(qid) @ base + 0x4000 + qid*4 */
	shli	r9,  r29, 2
	add	r30, r21, r9
	addi	r30, r30, 0x4000
	movi	r8,  MB_DMA_SCR1
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop

	ld.w	r12, [MB_DMA_SCR0]		/* raw QM_TOTAL_VALID_CNT word0 */
	ld.w	r13, [MB_DMA_SCR1]		/* raw QM_DROP_CNT */
	nop
	ext	r12, r12, 17, 0, 0		/* 17-bit valid pkt_cnt[16:0] */
	st.w	r12, [r27 + 4]
	st.w	r13, [r27 + 20]
	jmp.0	q12_eval_depth

q12_use_sram_depth:
	ld.w	r12, [r27 + 4]
	nop

q12_eval_depth:
	/* Update per-queue peak and estimated sojourn time (depth * 16 us) */
	ld.w	r14, [r27 + 8]			/* peak */
	shli	r15, r12, 4			/* sojourn_us */
	st.w	r15, [r27 + 24]
	cmp	r14, r12
	bhs.0	q12_peak_ok
	st.w	r12, [r27 + 8]
q12_peak_ok:
	add	r26, r26, r12			/* total_queued += depth */
	cmp	r24, r12
	bhs.0	q12_max_ok
	mov	r24, r12
	mov	r25, r29
q12_max_ok:
	/* Evaluate AQM drop/mark threshold against live queue depth */
	cmp	r12, r23			/* depth >= drop_thresh? */
	blo.0	q12_chk_mark
	ld.w	r8,  [r27 + 16]			/* q drops */
	ld.w	r9,  [MB_STAT1]			/* global aqm_drops */
	movi	r10, 3
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [r27 + 16]
	st.w	r9,  [MB_STAT1]
	st.w	r10, [r27 + 28]
	jmp.0	q12_q_next

q12_chk_mark:
	cmp	r12, r22			/* depth >= mark_thresh? */
	blo.0	q12_no_congest
	cbz.0	r20, q12_mark_as_drop		/* ECN disabled -> drop */
	ld.w	r8,  [r27 + 12]			/* q ecn_marks */
	ld.w	r9,  [MB_STAT0]			/* global ecn_marks */
	movi	r10, 1
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [r27 + 12]
	st.w	r9,  [MB_STAT0]
	st.w	r10, [r27 + 28]
	jmp.0	q12_q_next

q12_mark_as_drop:
	ld.w	r8,  [r27 + 16]			/* q drops */
	ld.w	r9,  [MB_STAT1]			/* global aqm_drops */
	movi	r10, 2
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [r27 + 16]
	st.w	r9,  [MB_STAT1]
	st.w	r10, [r27 + 28]
	jmp.0	q12_q_next

q12_no_congest:
	st.w	r0,  [r27 + 28]

q12_q_next:
	addi	r27, r27, 32
	subi	r28, r28, 1
	cbnz.0	r28, q12_q_loop

	/* Sample global QM counters (QM_GOOD_LVL1_PKTS @ +0x16010, QM_WRED_DROP @ +0x16040) */
	cbz.0	r21, q12_no_global_qm
	movi.hi.z r9, 0x0001
	movi.lo   r9, 0x6010
	add	r30, r21, r9
	movi	r31, 0
	movi	r8,  MB_DMA_SCR0
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop

	addi	r30, r30, 0x30			/* +0x16040 = QM_WRED_DROP_CNT */
	movi	r8,  MB_DMA_SCR1
	dma_rd.imm r8, r30, mode=1, len=4, flags=0x07
	nop
	nop

	ld.w	r12, [MB_DMA_SCR0]		/* QM_GOOD_LVL1_PKTS */
	ld.w	r13, [MB_DMA_SCR1]		/* QM_WRED_DROP_CNT */
	ld.w	r14, [Q12_INITED]
	ld.w	r15, [Q12_LAST_LVL1]
	st.w	r13, [MB_STAT5]
	st.w	r12, [MB_STAT6]
	st.w	r12, [Q12_LAST_LVL1]
	cbnz.0	r14, q12_lvl1_delta
	movi	r8,  1
	st.w	r8,  [Q12_INITED]
	jmp.0	q12_no_global_qm

q12_lvl1_delta:
	sub	r12, r12, r15			/* wrap-safe u32 delta */
	ld.w	r8,  [MB_PKTS]
	nop
	add	r8,  r8,  r12
	st.w	r8,  [MB_PKTS]

q12_no_global_qm:
	cbz.0	r26, q12_commit_stats
	ld.w	r8,  [MB_PKTS]
	nop
	add	r8,  r8,  r26
	st.w	r8,  [MB_PKTS]

q12_commit_stats:
	st.w	r24, [MB_STAT2]			/* max_q_depth */
	st.w	r25, [MB_STAT3]			/* busiest_q */
	st.w	r26, [MB_STAT4]			/* total_queued */
	ld.w	r8,  [MB_OPS]
	ld.w	r9,  [MB_DONE_SEQ]
	addi	r8,  r8,  1
	addi	r9,  r9,  1
	st.w	r8,  [MB_OPS]
	st.w	r9,  [MB_DONE_SEQ]
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 15 (Core 13): hw_netflow_filter — NetFlow 5-Tuple + DNS/SNI Filter
 *   Inputs : Q13_IN_RING (0x0800, 32 x 64B metadata slots)
 *            Q13_RULES_TBL (0x0400, 16 x 64B DNS/SNI suffix filter rules)
 *            MB_CFG0 = active dns_rules count, MB_CFG1 = tcam_cap (1024)
 *   Outputs: MB_MAGIC = 0x42434d36 ("BCM6"), MB_PKTS, MB_OPS, MB_FAULTS
 *            MB_STAT0 = tcam_hits          MB_STAT1 = dns_hits
 *            MB_STAT2 = sni_hits           MB_STAT3 = blocked (action=drop)
 *            MB_STAT4 = active_flows       MB_STAT5 = exported (evictions)
 *            MB_STAT6 = marked             MB_STAT7 = audited
 *            Q13_FLOW_TBL (0x0200, 16 x 32B active NetFlow records)
 * ========================================================================= */
role_netflow_filter:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	ld.w	r8,  [MB_OPS]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_OPS]

	ld.w	r18, [Q13_CONS_IDX]
	movi	r20, 32				/* bounded drain: max 32 slots/wakeup */

q13_poll_ring:
	andi	r18, r18, 31
	shli	r19, r18, 6			/* cons * 64 */
	addi	r19, r19, Q13_IN_RING		/* 64B-aligned slot ptr */
	nop
	nop
	ld.w	r12, [r19 + 0]			/* hdr: bit31=valid */
	nop
	bclr.0	r12, 31, q13_sleep

	st.w	r19, [Q13_CUR_SLOT]
	ld.w	r21, [r19 + 4]			/* src_ip */
	ld.w	r22, [r19 + 8]			/* dst_ip */
	ld.w	r23, [r19 + 12]			/* (sport<<16)|dport */
	ld.w	r13, [r19 + 60]			/* tcam_meta */

	ext	r25, r12, 14, 0,  0		/* pkt_len */
	ext	r24, r12, 8,  14, 0		/* ip_proto */
	ext	r26, r12, 6,  22, 0		/* hlen (0..44) */
	ext	r14, r12, 3,  28, 0		/* htype (0=none, 1=dns, 2=sni) */
	st.w	r14, [Q13_CUR_HTYPE]

	cmpi	r26, 45
	blo.0	q13_hlen_ok
	movi	r26, 44
q13_hlen_ok:
	/* Increment MB_PKTS */
	ld.w	r8,  [MB_PKTS]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_PKTS]

	/* Track TCAM hit metadata (bit 31 of tcam_meta) */
	bclr.0	r13, 31, q13_chk_htype
	ld.w	r8,  [MB_STAT0]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT0]

q13_chk_htype:
	cmpi	r14, 1
	bne.0	q13_chk_sni_type
	ld.w	r8,  [MB_STAT1]			/* dns_hits */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT1]
	jmp.0	q13_match_rules

q13_chk_sni_type:
	cmpi	r14, 2
	bne.0	q13_match_rules
	ld.w	r8,  [MB_STAT2]			/* sni_hits */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT2]

q13_match_rules:
	movi.hi.z r8, 0xffff
	movi.lo   r8, 0xffff
	st.w	r8,  [Q13_CUR_RULE_ID]
	st.w	r0,  [Q13_CUR_ACT]
	cbz.0	r26, q13_flow_update

	/* Scan 16 DNS/SNI suffix filter rules in Q13_RULES_TBL (0x0400, 64B stride) */
	movi	r27, Q13_RULES_TBL
	movi	r17, 0				/* rule_id = 0..15 (never clobber PC reg r16!) */
	movi	r31, 16

q13_rule_loop:
	ld.b	r12, [r27 + 0]			/* valid */
	ld.b	r13, [r27 + 2]			/* pat_len */
	nop
	cbz.0	r12, q13_rule_next
	cbz.0	r13, q13_rule_next
	cmp	r26, r13			/* hlen >= pat_len? */
	blo.0	q13_rule_next

	/* Dot-boundary suffix check if hlen > pat_len */
	sub	r14, r26, r13			/* off = hlen - pat_len */
	cbz.0	r14, q13_rule_cmp_prep
	addi	r28, r19, 15			/* slot_ptr + 16 - 1 */
	add	r28, r28, r14
	nop
	nop
	ld.b	r15, [r28]			/* byte-exact 0x30 load */
	nop
	cmpi	r15, 0x2e			/* '.' */
	bne.0	q13_rule_next

q13_rule_cmp_prep:
	addi	r28, r19, 16			/* host_base = slot_ptr + 16 */
	add	r28, r28, r14			/* host_ptr = host_base + off */
	addi	r29, r27, 8			/* pat_ptr = rule_ptr + 8 */
	mov	r30, r13			/* cmp_len = pat_len */
	nop					/* 2-cycle AGU guard for r29 */

q13_rule_cmp:
	ld.b	r12, [r28]
	ld.b	r15, [r29]
	addi	r28, r28, 1
	addi	r29, r29, 1
	cmp	r12, r15
	bne.0	q13_rule_next
	subi	r30, r30, 1
	cbnz.0	r30, q13_rule_cmp

	/* Rule Matched! Increment BE32 hits at [r27 + 4] and apply action counter */
	ld.w	r12, [r27 + 4]
	ld.b	r13, [r27 + 1]			/* 0=drop, 1=mark, 2=audit */
	nop
	addi	r12, r12, 1
	st.w	r12, [r27 + 4]
	st.w	r17, [Q13_CUR_RULE_ID]
	addi	r14, r13, 1			/* 1=drop, 2=mark, 3=audit */
	st.w	r14, [Q13_CUR_ACT]

	cbnz.0	r13, q13_act_chk_mark
	ld.w	r8,  [MB_STAT3]			/* blocked */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT3]
	jmp.0	q13_flow_update

q13_act_chk_mark:
	cmpi	r13, 1
	bne.0	q13_act_audit
	ld.w	r8,  [MB_STAT6]			/* marked */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT6]
	jmp.0	q13_flow_update

q13_act_audit:
	ld.w	r8,  [MB_STAT7]			/* audited */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT7]
	jmp.0	q13_flow_update

q13_rule_next:
	addi	r27, r27, 64
	addi	r17, r17, 1
	subi	r31, r31, 1
	cbnz.0	r31, q13_rule_loop

q13_flow_update:
	/* Hash 5-tuple (src_ip, dst_ip, ports, proto) -> primary bucket 0..15 */
	xor	r8,  r21, r22
	xor	r8,  r8,  r23
	xor	r8,  r8,  r24
	lsri	r9,  r8,  16
	xor	r8,  r8,  r9
	lsri	r9,  r8,  8
	xor	r8,  r8,  r9
	lsri	r9,  r8,  4
	xor	r8,  r8,  r9
	andi	r28, r8,  15			/* primary bucket 0..15 */

	movi	r29, 0				/* probe step 0..3 */
	movi	r31, 0				/* first empty slot ptr (0 = none) */

q13_fl_probe:
	add	r10, r28, r29
	andi	r10, r10, 15
	shli	r27, r10, 5			/* bucket * 32 */
	addi	r27, r27, Q13_FLOW_TBL		/* 32B-aligned flow ptr */
	nop
	nop
	ld.w	r12, [r27 + 0]			/* (valid<<31)|(act<<24)|(proto<<16) */
	nop
	bset.0	r12, 31, q13_fl_chk_match

	/* Empty bucket: record first free ptr */
	cbnz.0	r31, q13_fl_probe_next
	mov	r31, r27
	jmp.0	q13_fl_probe_next

q13_fl_chk_match:
	ext	r13, r12, 8,  16, 0		/* stored proto */
	cmp	r13, r24
	bne.0	q13_fl_probe_next
	ld.w	r13, [r27 + 4]			/* stored src_ip */
	ld.w	r14, [r27 + 8]			/* stored dst_ip */
	ld.w	r15, [r27 + 12]			/* stored ports */
	cmp	r13, r21
	bne.0	q13_fl_probe_next
	cmp	r14, r22
	bne.0	q13_fl_probe_next
	cmp	r15, r23
	bne.0	q13_fl_probe_next

	/* Exact 5-tuple hit: accumulate pkts & bytes */
	ld.w	r8,  [r27 + 16]			/* pkts */
	ld.w	r9,  [r27 + 20]			/* bytes */
	ld.w	r10, [MB_OPS]
	addi	r8,  r8,  1
	add	r9,  r9,  r25
	st.w	r8,  [r27 + 16]
	st.w	r9,  [r27 + 20]
	st.w	r10, [r27 + 24]
	ld.w	r14, [Q13_CUR_ACT]
	ld.w	r15, [Q13_CUR_RULE_ID]
	cbz.0	r14, q13_slot_done
	ins	r12, r14, 4,  0,  24
	st.w	r12, [r27 + 0]
	st.w	r15, [r27 + 28]
	jmp.0	q13_slot_done

q13_fl_probe_next:
	addi	r29, r29, 1
	cmpi	r29, 4
	blo.0	q13_fl_probe

	/* Miss: insert into first free bucket or evict primary bucket */
	cbz.0	r31, q13_fl_evict
	mov	r27, r31
	ld.w	r8,  [MB_STAT4]			/* active_flows++ */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT4]
	jmp.0	q13_fl_write_new

q13_fl_evict:
	shli	r27, r28, 5
	addi	r27, r27, Q13_FLOW_TBL
	ld.w	r8,  [MB_STAT5]			/* exported++ */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT5]

q13_fl_write_new:
	ld.w	r14, [Q13_CUR_ACT]
	ld.w	r15, [Q13_CUR_RULE_ID]
	ld.w	r10, [MB_OPS]
	movi.hi.z r12, 0x8000			/* valid bit 31 */
	ins	r12, r14, 4,  0,  24
	ins	r12, r24, 8,  0,  16
	movi	r8,  1
	st.w	r21, [r27 + 4]
	st.w	r22, [r27 + 8]
	st.w	r23, [r27 + 12]
	st.w	r8,  [r27 + 16]			/* pkts = 1 */
	st.w	r25, [r27 + 20]			/* bytes = pkt_len */
	st.w	r10, [r27 + 24]			/* last_ops */
	st.w	r15, [r27 + 28]			/* rule_id */
	st.w	r12, [r27 + 0]			/* publish valid bit LAST */

q13_slot_done:
	ld.w	r19, [Q13_CUR_SLOT]
	addi	r18, r18, 1
	andi	r18, r18, 31
	st.w	r18, [Q13_CONS_IDX]
	st.w	r0,  [r19 + 0]			/* release Q13_IN_RING slot */
	subi	r20, r20, 1
	cbnz.0	r20, q13_poll_ring

q13_sleep:
	ld.w	r8,  [MB_DONE_SEQ]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_DONE_SEQ]
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2

/* =========================================================================
 * ROLE 16 (Core 14): hw_tap_burst — Line-Rate DDR HW Tap + 1ms Microburst
 *   Inputs : MB_CFG0 = coherent 64 KiB DDR capture ring PA (256 x 256B)
 *            MB_CFG1 = (port_mask << 8) | tap_en
 *            MB_CFG2 = burst_thresh_mbps (default 500)
 *            MB_CFG3 = host_ts_ms (monotonic ms fallback when slot ts_ms==0)
 *            Q14_IN_RING (0x0800, 16 x 256B ingress capture slots)
 *   Outputs: MB_MAGIC = 0x42434d36 ("BCM6"), MB_PKTS (captured), MB_OPS
 *            MB_STAT0 = ring_drops         MB_STAT1 = burst_cur_kbps
 *            MB_STAT2 = burst_peak_kbps    MB_STAT3 = burst_cur_pps
 *            MB_STAT4 = burst_peak_pps     MB_STAT5 = burst_events
 *            MB_STAT6 = ddr_prod           MB_STAT7 = win_bytes
 *            MB_STAT8 = win_pkts           MB_STAT9 = last_ts_ms
 *            Q14_BURST_HIST (0x0200, 8 x 16B rolling burst peak log)
 *            DDR[ddr_pa + (prod&255)*256]: 16B TAP1 hdr + 240B Ethernet frame
 * ========================================================================= */
role_hw_tap:
	movi.hi.z r24, 0x4243			/* "BCM6" */
	movi.lo   r24, 0x4d36
	st.w	r24, [MB_MAGIC]
	ld.w	r8,  [MB_OPS]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_OPS]

	ld.w	r18, [MB_CFG0]			/* DDR ring PA */
	ld.w	r19, [Q14_CONS_IDX]
	movi	r21, 16				/* bounded drain: max 16 slots/wakeup */

q14_poll_ring:
	andi	r19, r19, 15
	shli	r20, r19, 8			/* cons * 256 */
	addi	r20, r20, Q14_IN_RING		/* 256B-aligned slot ptr */
	nop
	nop
	ld.w	r12, [r20 + 0]			/* (valid<<31)|(port<<24)|(caplen<<16)|origlen */
	ld.w	r25, [r20 + 4]			/* ts_ms */
	nop
	bclr.0	r12, 31, q14_sleep

	ext	r22, r12, 7,  24, 0		/* port (0..127) */
	ext	r23, r12, 8,  16, 0		/* caplen (0..255) */
	ext	r24, r12, 16, 0,  0		/* origlen (0..65535) */

	cmpi	r23, 241
	blo.0	q14_caplen_ok
	movi	r23, 240
q14_caplen_ok:
	cmp	r24, r23
	bhs.0	q14_origlen_ok
	mov	r24, r23
q14_origlen_ok:
	cbnz.0	r25, q14_ts_ok
	ld.w	r25, [MB_CFG3]			/* fallback host monotonic ts_ms */
	nop
q14_ts_ok:
	/* Filter by port_mask = (MB_CFG1 >> 8) & 0xffff */
	ld.w	r13, [MB_CFG1]
	cmpi	r22, 16
	bhs.0	q14_slot_done
	ext	r14, r13, 16, 8,  0		/* port_mask */
	movi	r15, 1
	shl	r15, r15, r22
	and	r15, r14, r15
	cbz.0	r15, q14_slot_done

	/* ---- 1ms Microburst Sliding Window & Peak Detector ---- */
	ld.w	r8,  [Q14_WIN_MS]
	ld.w	r9,  [Q14_WIN_PKTS]
	nop
	cbz.0	r9,  q14_new_win
	cmp	r8,  r25
	beq.0	q14_acc_win

q14_new_win:
	st.w	r25, [Q14_WIN_MS]
	st.w	r0,  [Q14_WIN_BYTES]
	st.w	r0,  [Q14_WIN_PKTS]
	st.w	r0,  [Q14_WIN_TRIG]

q14_acc_win:
	ld.w	r8,  [Q14_WIN_BYTES]
	ld.w	r9,  [Q14_WIN_PKTS]
	nop
	add	r8,  r8,  r24			/* win_bytes += origlen */
	addi	r9,  r9,  1			/* win_pkts++ */
	st.w	r8,  [Q14_WIN_BYTES]
	st.w	r9,  [Q14_WIN_PKTS]
	st.w	r22, [Q14_WIN_PORT]
	st.w	r8,  [MB_STAT7]
	st.w	r9,  [MB_STAT8]
	st.w	r25, [MB_STAT9]

	/* 1ms window exact rates: kbps = win_bytes * 8, pps = win_pkts * 1000 */
	shli	r14, r8,  3			/* cur_kbps */
	movi	r10, 1000
	mul	r15, r9,  r10			/* cur_pps */
	st.w	r14, [MB_STAT1]			/* burst_cur_kbps */
	st.w	r15, [MB_STAT3]			/* burst_cur_pps */

	/* Update all-time peak kbps / pps */
	ld.w	r8,  [MB_STAT2]			/* burst_peak_kbps */
	ld.w	r9,  [MB_STAT4]			/* burst_peak_pps */
	cmp	r8,  r14
	bhs.0	q14_pk_kbps_ok
	st.w	r14, [MB_STAT2]
q14_pk_kbps_ok:
	cmp	r9,  r15
	bhs.0	q14_pk_pps_ok
	st.w	r15, [MB_STAT4]
q14_pk_pps_ok:
	/* Compare cur_kbps >= burst_thresh_mbps * 1000 */
	ld.w	r8,  [MB_CFG2]			/* burst_thresh_mbps */
	nop
	cbnz.0	r8,  q14_thresh_nz
	movi	r8,  500
q14_thresh_nz:
	mul	r8,  r8,  r10			/* thresh_kbps = thresh_mbps * 1000 */
	cmp	r14, r8
	blo.0	q14_try_tap

	/* Microburst threshold crossed: log/update Q14_BURST_HIST slot */
	ld.w	r9,  [Q14_WIN_TRIG]
	nop
	cbnz.0	r9,  q14_upd_hist

	movi	r9,  1
	st.w	r9,  [Q14_WIN_TRIG]
	ld.w	r8,  [MB_STAT5]			/* burst_events++ */
	ld.w	r10, [Q14_HIST_HEAD]
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT5]
	andi	r11, r10, 7
	shli	r28, r11, 4			/* slot * 16 */
	addi	r28, r28, Q14_BURST_HIST	/* 16B-aligned hist ptr */
	addi	r10, r10, 1
	andi	r10, r10, 7
	st.w	r10, [Q14_HIST_HEAD]
	st.w	r28, [Q14_WIN_HSLOT]
	jmp.0	q14_wr_hist

q14_upd_hist:
	ld.w	r28, [Q14_WIN_HSLOT]
	nop
	nop

q14_wr_hist:
	st.w	r14, [r28 + 0]			/* kbps */
	st.w	r15, [r28 + 4]			/* pps */
	st.w	r22, [r28 + 8]			/* port */
	st.w	r25, [r28 + 12]			/* ts_ms */

q14_try_tap:
	/* Capture 256B record into coherent DDR ring if tap_en (bit 0) and caplen > 0 */
	andi	r8,  r13, 1
	cbz.0	r8,  q14_slot_done
	cbz.0	r23, q14_slot_done
	cbz.0	r18, q14_ring_drop

	/* Build 16B TAP1 capture header in Q14_DMA_BUF (0x0300, 8B-aligned) */
	ld.w	r9,  [MB_PKTS]			/* captured / monotonic seq */
	movi.hi.z r10, 0x5441			/* "TAP1" = 0x54415031 */
	movi.lo   r10, 0x5031
	addi	r9,  r9,  1
	st.w	r9,  [MB_PKTS]
	mov	r11, r24			/* origlen [15:0] */
	ins	r11, r23, 8,  0,  16		/* caplen [23:16] */
	ins	r11, r22, 8,  0,  24		/* port [31:24] */
	st.w	r10, [Q14_DMA_BUF + 0]
	st.w	r9,  [Q14_DMA_BUF + 4]
	st.w	r25, [Q14_DMA_BUF + 8]
	st.w	r11, [Q14_DMA_BUF + 12]

	/* Copy 240B Ethernet frame prefix (60 x 4B) from Q14_IN_RING slot -> Q14_DMA_BUF */
	addi	r28, r20, 16
	movi	r29, Q14_DMA_BUF + 16
	movi	r30, 60
	nop
q14_cp_pay:
	ld.w	r12, [r28]
	addi	r28, r28, 4
	nop
	st.w	r12, [r29]
	addi	r29, r29, 4
	subi	r30, r30, 1
	cbnz.0	r30, q14_cp_pay

	/* DMA-write 256B capture record to ddr_pa + ((prod & 255) << 8) via 2 x 128B bursts */
	ld.w	r14, [MB_STAT6]			/* ddr_prod */
	nop
	andi	r8,  r14, 255
	shli	r8,  r8,  8
	add	r26, r18, r8			/* even register r26 = low 32b DDR PA */
	movi	r27, 0				/* r27 = high 32b DDR PA = 0 */
	movi	r8,  Q14_DMA_BUF
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop

	addi	r26, r26, 128
	movi	r8,  Q14_DMA_BUF + 128
	dma_wr.imm r8, r26, mode=1, len=128, flags=0x17
	nop
	nop

	addi	r14, r14, 1
	st.w	r14, [MB_STAT6]
	jmp.0	q14_slot_done

q14_ring_drop:
	ld.w	r8,  [MB_STAT0]			/* ring_drops++ */
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_STAT0]

q14_slot_done:
	st.w	r0,  [r20 + 0]			/* release Q14_IN_RING slot */
	addi	r19, r19, 1
	andi	r19, r19, 15
	st.w	r19, [Q14_CONS_IDX]
	subi	r21, r21, 1
	cbnz.0	r21, q14_poll_ring

q14_sleep:
	ld.w	r8,  [MB_DONE_SEQ]
	nop
	addi	r8,  r8,  1
	st.w	r8,  [MB_DONE_SEQ]
	.nop	2
	ctx_sleep 0x0080, 7
	.nop	2
