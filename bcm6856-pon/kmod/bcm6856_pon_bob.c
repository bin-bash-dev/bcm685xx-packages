// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Optical Transceiver (BoB / SFF-8472) Driver, NVMEM Factory Calibration Loader,
 * SFF-8472 DDM Telemetry, and Hardware Eye-Safety Laser Interlock.
 *
 * Supported transceivers:
 *   - Semtech GN28L97B BoB (Tianyi TEWA-1108V, ASCII `<crc=0xXXXXXXXX>` tables)
 *   - FiberHome `fiberhomebdbob` 2048-byte binary BoB (HG5382A3: UX3361/UX3363,
 *     GN28L95, GN25L96, GN28L96, GN28L98_A0)
 *   - Fixed/pluggable SFF-8472 optical modules (Sony NSD-G3000T soldered 10G SFF)
 *
 * ZERO embedded calibration tables: factory LUTs are read exclusively at
 * runtime from UBI `factory` NVMEM cells (`bosa_calibration` / backup) and
 * verified via CRC32 before programming the BOSA transceiver.
 */

#include <linux/bcm6856_xrdp_offload.h>
#include <linux/crc32.h>
#include <linux/ctype.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/i2c.h>
#include <linux/jiffies.h>
#include <linux/log2.h>
#include <linux/nvmem-consumer.h>
#include <linux/of.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#include "bcm6856_pon.h"

/*
 * 65-entry lookup table of round(1_000_000 * log10(1 + i / 64.0)) for i=0..64.
 * Combined with binary exponent normalization, yields <= 1 mdBm (0.001 dBm)
 * error across the entire 1..65535 (0.1 uW) SFF-8472 range without FPU.
 */
static const u32 bcm6856_log10_lut[65] = {
	0U,      6733U,   13364U,  19895U,  26329U,  32669U,  38918U,  45078U,
	51153U,  57143U,  63052U,  68881U,  74634U,  80311U,  85915U,  91447U,
	96910U,  102305U, 107634U, 112898U, 118099U, 123239U, 128318U, 133339U,
	138303U, 143210U, 148063U, 152861U, 157608U, 162303U, 166948U, 171544U,
	176091U, 180592U, 185046U, 189455U, 193820U, 198141U, 202420U, 206657U,
	210853U, 215009U, 219126U, 223204U, 227244U, 231247U, 235213U, 239143U,
	243038U, 246898U, 250725U, 254518U, 258278U, 262006U, 265702U, 269367U,
	273001U, 276605U, 280180U, 283725U, 287242U, 290730U, 294191U, 297624U,
	301030U,
};

s32 bcm6856_pon_uw01_to_mdbm(u16 raw_0p1uw)
{
	u32 k, norm, frac, idx, rem, interp, total_udb;

	if (!raw_0p1uw)
		return BCM6856_POWER_MDBM_DARK;

	k = ilog2(raw_0p1uw);
	norm = (u32)raw_0p1uw << (15U - k);
	frac = norm - 32768U;
	idx = frac >> 9;
	rem = frac & 0x1ffU;

	interp = bcm6856_log10_lut[idx] +
		 ((bcm6856_log10_lut[idx + 1U] - bcm6856_log10_lut[idx]) * rem) / 512U;
	total_udb = k * 301030U + interp;
	return (s32)((total_udb + 50U) / 100U) - 40000;
}

/* -------------------------------------------------------------------------
 * Raw I2C0 helpers (uses i2c_transfer directly; CONFIG_I2C_SMBUS not required)
 * ------------------------------------------------------------------------- */

static int bob_i2c_read_addr_chunk(struct bcm6856_pon_dev *pon, u16 i2c_addr,
				   u8 reg, u8 *buf, size_t len)
{
	struct i2c_msg msgs[2];
	int ret;

	if (!pon->bob.adap || !len)
		return -ENODEV;

	msgs[0].addr = i2c_addr;
	msgs[0].flags = 0;
	msgs[0].len = 1;
	msgs[0].buf = &reg;

	msgs[1].addr = i2c_addr;
	msgs[1].flags = I2C_M_RD;
	msgs[1].len = len;
	msgs[1].buf = buf;

	ret = i2c_transfer(pon->bob.adap, msgs, 2);
	if (ret < 0)
		return ret;
	return (ret == 2) ? 0 : -EIO;
}

static int bob_i2c_read_addr(struct bcm6856_pon_dev *pon, u16 i2c_addr,
			     u8 reg, u8 *buf, size_t len)
{
	size_t off = 0;
	int ret;

	/* Chunk to <= 8 bytes so every transfer fits one brcmper-i2c BSC cmd */
	while (off < len) {
		size_t chunk = min_t(size_t, len - off, 8);

		ret = bob_i2c_read_addr_chunk(pon, i2c_addr, (u8)(reg + off),
					      buf + off, chunk);
		if (ret)
			return ret;
		off += chunk;
	}
	return 0;
}

static int bob_i2c_read_chunk(struct bcm6856_pon_dev *pon, u8 reg,
			      u8 *buf, size_t len)
{
	return bob_i2c_read_addr_chunk(pon, pon->bob.addr, reg, buf, len);
}

static int bob_i2c_read(struct bcm6856_pon_dev *pon, u8 reg, u8 *buf, size_t len)
{
	return bob_i2c_read_addr(pon, pon->bob.addr, reg, buf, len);
}

static void sfp_copy_ascii_field(char *dst, size_t dst_sz,
				 const u8 *src, size_t len)
{
	size_t i = 0, out = 0;

	/* Skip leading NUL padding (e.g. FiberHome A0h vendor "\0ux3363\0\0") */
	while (i < len && src[i] == 0x00)
		i++;

	for (; i < len && out + 1 < dst_sz; i++) {
		if (src[i] == 0x00 || src[i] == 0xff)
			break;
		dst[out++] = isprint(src[i]) ? (char)src[i] : ' ';
	}
	dst[out] = '\0';
	while (out > 0 && isspace((unsigned char)dst[out - 1]))
		dst[--out] = '\0';
	{
		char *trimmed = strim(dst);

		if (trimmed != dst)
			memmove(dst, trimmed, strlen(trimmed) + 1);
	}
}

static int sfp_read_a0_eeprom(struct bcm6856_pon_dev *pon)
{
	struct bcm6856_bob_state *bob = &pon->bob;
	u8 a0[96] = {};
	int ret;

	if (!bob->adap)
		return -ENODEV;

	ret = bob_i2c_read_addr(pon, bob->sfp_a0_addr, 0x00, a0, sizeof(a0));
	if (ret) {
		bob->sfp_a0_valid = false;
		return ret;
	}

	/* SFF-8472 Identifier: 0x03 = SFP/SFP+, 0x02 = SFF soldered */
	if (a0[0] != 0x03 && a0[0] != 0x02) {
		bob->sfp_a0_valid = false;
		return -ENODEV;
	}

	sfp_copy_ascii_field(bob->sfp_vendor, sizeof(bob->sfp_vendor), &a0[0x14], 16);
	sfp_copy_ascii_field(bob->sfp_part, sizeof(bob->sfp_part), &a0[0x28], 16);
	sfp_copy_ascii_field(bob->sfp_rev, sizeof(bob->sfp_rev), &a0[0x38], 4);
	sfp_copy_ascii_field(bob->sfp_sn, sizeof(bob->sfp_sn), &a0[0x44], 16);
	bob->sfp_wavelength_nm = ((u16)a0[0x3c] << 8) | a0[0x3d];
	bob->sfp_has_ddm = !!(a0[0x5c] & BIT(6));
	bob->sfp_a0_valid = true;
	bob->present = true;
	bob->calibrated = true;
	bob->cal.valid = true;
	strscpy(bob->cal.source, "sfp_internal", sizeof(bob->cal.source));
	/*
	 * Sercomm 10G_EPON fixed SFF optical module (Sony NSD-G3000T) asserts
	 * A2h[0x6E] bit 1 = 1 when optical signal is present (-21 dBm, GPIO 49
	 * WAN SD = 1), i.e., active-high Signal Detect (SD) just like GN28L97B.
	 */
	if (!pon->has_dt_i2c_los_pol &&
	    !strcmp(bob->sfp_vendor, "Sercomm") &&
	    !strcmp(bob->sfp_part, "10G_EPON"))
		pon->i2c_rx_los_is_sd = true;
	return 0;
}

static int bob_i2c_write(struct bcm6856_pon_dev *pon, u8 reg,
			 const u8 *data, size_t len)
{
	u8 tx[17];
	struct i2c_msg msg;
	int ret;

	if (!pon->bob.adap || !len || len > 16)
		return -EINVAL;

	tx[0] = reg;
	memcpy(&tx[1], data, len);

	msg.addr = pon->bob.addr;
	msg.flags = 0;
	msg.len = len + 1;
	msg.buf = tx;

	ret = i2c_transfer(pon->bob.adap, &msg, 1);
	if (ret < 0)
		return ret;
	return (ret == 1) ? 0 : -EIO;
}

static int bob_i2c_read_u8(struct bcm6856_pon_dev *pon, u8 reg, u8 *val)
{
	return bob_i2c_read_chunk(pon, reg, val, 1);
}

static int bob_i2c_write_u8(struct bcm6856_pon_dev *pon, u8 reg, u8 val)
{
	return bob_i2c_write(pon, reg, &val, 1);
}

static int bob_write_runtime_password(struct bcm6856_pon_dev *pon)
{
	static const u8 pwd[4] = { 0x0b, 0x0f, 0x0f, 0x0d };

	return bob_i2c_write(pon, GN28L97B_REG_PASSWD, pwd, sizeof(pwd));
}

const char *bcm6856_pon_fh_chip_name(u8 chip_id)
{
	switch (chip_id) {
	case 0x00:
	case FH_BOB_CHIP_GN28L95:
		return "GN28L95";
	case FH_BOB_CHIP_UX3361:
		return "UX3361";
	case FH_BOB_CHIP_GN28L96:
		return "GN28L96";
	case FH_BOB_CHIP_GN25L96:
		return "GN25L96";
	case FH_BOB_CHIP_GN28L98:
		return "GN28L98";
	case FH_BOB_CHIP_GN25L99:
		return "GN25L99";
	case FH_BOB_CHIP_GN25L95:
		return "GN25L95";
	case FH_BOB_CHIP_UX3320:
		return "UX3320";
	case FH_BOB_CHIP_UX3320C:
		return "UX3320C";
	default:
		return "FH_BOSA";
	}
}

const char *bcm6856_pon_bob_trx_type_str(const struct bcm6856_pon_dev *pon)
{
	if (pon_is_sfp(pon))
		return "sfp_sff8472";
	if (pon_is_fh_bob(pon))
		return "fiberhome_bob";
	return "gn28l97b_bob";
}

const char *bcm6856_pon_bob_part_str(const struct bcm6856_pon_dev *pon)
{
	if (!pon)
		return "GN28L97B";
	if (pon_is_sfp(pon))
		return pon->bob.sfp_part[0] ? pon->bob.sfp_part : "SFF-8472";
	if (pon_is_fh_bob(pon)) {
		u8 id = pon->bob.fh_active_chip_id ?
			pon->bob.fh_active_chip_id : pon->bob.cal.fh_chip_id;

		if (id && id != FH_BOB_CHIP_UNKNOWN)
			return bcm6856_pon_fh_chip_name(id);
		if (pon->bob.cal.fh_part[0])
			return pon->bob.cal.fh_part;
		return "FH_BOSA";
	}
	return "GN28L97B";
}

/* -------------------------------------------------------------------------
 * NVMEM Calibration Parsers:
 *   1. FiberHome `fiberhomebdbob` 2048-byte binary container
 *      (128 B header + 1920 B payload, dual CRC32 checked)
 *   2. Semtech GN28L97B ASCII `GN2XL95_datas` (`<crc=0xXXXXXXXX>` + 640 lines)
 * ------------------------------------------------------------------------- */

static bool fh_bob_block_non_uniform(const u8 *blk, size_t len)
{
	bool non_00 = false, non_ff = false, non_30 = false;
	size_t i;

	for (i = 0; i < len; i++) {
		if (blk[i] != 0x00)
			non_00 = true;
		if (blk[i] != 0xff)
			non_ff = true;
		if (blk[i] != 0x30)
			non_30 = true;
	}
	return non_00 && non_ff && non_30;
}

static bool fh_bob_crc_matches(const u8 *buf, size_t len, u32 expected,
			       u32 *std_crc_out)
{
	/*
	 * FiberHome OEM `i2c_debug` verifies CRC32 via zlib-style CRC with
	 * init=0 (standard IEEE 802.3: ~crc32_le(~0U, ...)) OR fallback
	 * init=~0 (~crc32_le(0U, ...), used by stock table.ux3361/table.28L95).
	 */
	u32 crc_std = ~crc32_le(~0U, buf, len);
	u32 crc_alt = ~crc32_le(0U, buf, len);

	if (std_crc_out)
		*std_crc_out = crc_std;
	return (crc_std == expected || crc_alt == expected);
}

static int parse_fh_bob_cal_blob(const u8 *raw, size_t raw_len,
				 struct bcm6856_bob_cal *cal,
				 u32 *crc_out, bool populate_tables)
{
	static const u8 fh_magic[FH_BOB_MAGIC_LEN] = {
		'f', 'i', 'b', 'e', 'r', 'h', 'o', 'm',
		'e', 'b', 'd', 'b', 'o', 'b', 0, 0
	};
	const u8 *pay;
	u32 data_size, expected_data_crc, hdr_size, expected_hdr_crc;
	u32 calc_hdr = 0, calc_data = 0;
	u8 chip_id;
	u16 wl_nm;

	if (!raw || raw_len < FH_BOB_TOTAL_SIZE)
		return -EINVAL;
	if (memcmp(raw, fh_magic, sizeof(fh_magic)) != 0)
		return -EINVAL;

	data_size = get_unaligned_le32(raw + FH_BOB_OFF_DATA_SIZE);
	expected_data_crc = get_unaligned_le32(raw + FH_BOB_OFF_DATA_CRC);
	hdr_size = get_unaligned_le32(raw + FH_BOB_OFF_HDR_SIZE);
	expected_hdr_crc = get_unaligned_le32(raw + FH_BOB_OFF_HDR_CRC);

	if (hdr_size != FH_BOB_HDR_SIZE || data_size != FH_BOB_PAYLOAD_SIZE)
		return -EINVAL;

	if (!fh_bob_crc_matches(raw, FH_BOB_OFF_HDR_CRC,
				expected_hdr_crc, &calc_hdr)) {
		if (crc_out)
			*crc_out = calc_hdr;
		return -EBADMSG;
	}

	pay = raw + FH_BOB_HDR_SIZE;
	if (!fh_bob_crc_matches(pay, FH_BOB_PAYLOAD_SIZE,
				expected_data_crc, &calc_data)) {
		if (crc_out)
			*crc_out = calc_data;
		return -EBADMSG;
	}

	if (crc_out)
		*crc_out = expected_data_crc;

	/*
	 * Anti-overdrive eye/diode safety guard:
	 * Reject calibration images whose A2h lower alarm/control table or
	 * primary bias/mod LUT pages (LUT0..LUT2) are erased/uniform.
	 */
	if (!fh_bob_block_non_uniform(pay + FH_BOB_PAY_A2_LOWER, 128U) ||
	    !fh_bob_block_non_uniform(pay + FH_BOB_PAY_LUT0, 128U) ||
	    !fh_bob_block_non_uniform(pay + FH_BOB_PAY_LUT1, 128U) ||
	    !fh_bob_block_non_uniform(pay + FH_BOB_PAY_LUT2, 128U))
		return -EINVAL;

	/* OEM encodes GN28L95 as 0x00 in factory table header[0x30] */
	chip_id = raw[FH_BOB_OFF_CHIP_ID];
	if (chip_id == 0x00)
		chip_id = FH_BOB_CHIP_GN28L95;

	if (populate_tables && cal) {
		cal->fmt = BCM6856_CAL_FMT_FH_BINARY;
		cal->fh_chip_id = chip_id;
		cal->fh_hdr_crc = expected_hdr_crc;
		sfp_copy_ascii_field(cal->fh_version, sizeof(cal->fh_version),
				     raw + FH_BOB_OFF_VERSION,
				     FH_BOB_VERSION_LEN);
		memcpy(cal->fh_payload, pay, FH_BOB_PAYLOAD_SIZE);

		/*
		 * FiberHome `fiberhomebdbob` calibration tables ship a generic
		 * boilerplate SFF-8472 A0h block (often hardcoded 1310 nm / "GPON"
		 * even on 10G XG-PON/10G-EPON UX3361/UX3363 & GN28L95/96/98 parts,
		 * and OEM `i2c_debug initopt` never writes A0h). Derive the true
		 * optical TX wavelength authoritatively from the BOSA chip ID.
		 */
		wl_nm = ((u16)pay[FH_BOB_PAY_A0 + 0x3c] << 8) |
			pay[FH_BOB_PAY_A0 + 0x3d];
		if (pay[FH_BOB_PAY_A0] == 0x02 || pay[FH_BOB_PAY_A0] == 0x03) {
			sfp_copy_ascii_field(cal->fh_vendor,
					     sizeof(cal->fh_vendor),
					     pay + FH_BOB_PAY_A0 + 0x14, 16);
			sfp_copy_ascii_field(cal->fh_part,
					     sizeof(cal->fh_part),
					     pay + FH_BOB_PAY_A0 + 0x28, 16);
		} else {
			cal->fh_vendor[0] = '\0';
			cal->fh_part[0] = '\0';
		}

		switch (chip_id) {
		case FH_BOB_CHIP_UX3361:
		case FH_BOB_CHIP_GN28L95:
		case FH_BOB_CHIP_GN28L96:
		case FH_BOB_CHIP_GN28L98:
			cal->fh_wavelength_nm = 1270U;
			break;
		case FH_BOB_CHIP_UX3320:
		case FH_BOB_CHIP_UX3320C:
		case FH_BOB_CHIP_GN25L95:
		case FH_BOB_CHIP_GN25L96:
		case FH_BOB_CHIP_GN25L99:
			cal->fh_wavelength_nm = 1310U;
			break;
		default:
			cal->fh_wavelength_nm =
				((pay[FH_BOB_PAY_A0] == 0x02 ||
				  pay[FH_BOB_PAY_A0] == 0x03) &&
				 wl_nm >= 1200U && wl_nm <= 1650U) ? wl_nm : 0U;
			break;
		}
	}

	return 0;
}

static int parse_hex_byte(const char *s, u8 *out)
{
	int hi = hex_to_bin(s[0]);
	int lo = hex_to_bin(s[1]);

	if (hi < 0 || lo < 0)
		return -EINVAL;
	*out = (u8)((hi << 4) | lo);
	return 0;
}

static int parse_bob_cal_blob(const u8 *raw, size_t raw_len,
			      struct bcm6856_bob_cal *cal,
			      u32 *crc_out, bool populate_tables)
{
	char hdr_hex[9];
	u32 expected_crc, actual_crc;
	size_t end, payload_len, pos;
	u8 seen_00[16] = {}, seen_80[16] = {}, seen_81[16] = {};
	u8 seen_82[16] = {}, seen_83[16] = {};
	bool has_non_00[5] = {}, has_non_ff[5] = {}, has_non_30[5] = {};
	u32 entries = 0;
	int ret;

	if (raw && raw_len >= FH_BOB_MAGIC_LEN &&
	    memcmp(raw, "fiberhomebdbob\0", FH_BOB_MAGIC_LEN) == 0)
		return parse_fh_bob_cal_blob(raw, raw_len, cal,
					     crc_out, populate_tables);

	if (!raw || raw_len < GN28L97B_CAL_HDR_LEN + 12)
		return -EINVAL;

	/* Header: "<crc=0xXXXXXXXX>" in bytes 0..15, NUL padding in 16..19 */
	if (memcmp(raw, "<crc=0x", 7) != 0 || raw[15] != '>')
		return -EINVAL;

	memcpy(hdr_hex, raw + 7, 8);
	hdr_hex[8] = '\0';
	ret = kstrtou32(hdr_hex, 16, &expected_crc);
	if (ret)
		return ret;

	/* Trim trailing 0xff / 0x00 UBI/flash cell padding */
	end = raw_len;
	while (end > GN28L97B_CAL_HDR_LEN &&
	       (raw[end - 1] == 0xff || raw[end - 1] == 0x00))
		end--;

	if (end <= GN28L97B_CAL_HDR_LEN)
		return -EINVAL;

	payload_len = end - GN28L97B_CAL_HDR_LEN;
	actual_crc = crc32_le(~0U, raw + GN28L97B_CAL_HDR_LEN, payload_len);
	if (crc_out)
		*crc_out = actual_crc;

	if (actual_crc != expected_crc)
		return -EBADMSG;

	/* Parse "A2,PP,RR,VV\n" lines across all 5 tables (0x00, 0x80..0x83) */
	pos = GN28L97B_CAL_HDR_LEN;
	while (pos < end) {
		size_t line_start = pos;
		size_t line_end;
		u8 page, reg, val;

		while (pos < end && raw[pos] != '\n' && raw[pos] != '\r')
			pos++;
		line_end = pos;
		while (pos < end && (raw[pos] == '\n' || raw[pos] == '\r'))
			pos++;

		if (line_end - line_start < 11)
			continue;
		if (raw[line_start] != 'A' || raw[line_start + 1] != '2' ||
		    raw[line_start + 2] != ',' || raw[line_start + 5] != ',' ||
		    raw[line_start + 8] != ',')
			continue;

		if (parse_hex_byte((const char *)&raw[line_start + 3], &page) ||
		    parse_hex_byte((const char *)&raw[line_start + 6], &reg) ||
		    parse_hex_byte((const char *)&raw[line_start + 9], &val))
			return -EINVAL;

		if (page == 0x00 && reg < GN28L97B_PAGE_SIZE) {
			if (val != 0x00)
				has_non_00[0] = true;
			if (val != 0xff)
				has_non_ff[0] = true;
			if (val != 0x30)
				has_non_30[0] = true;
			if (populate_tables && cal)
				cal->table_00[reg] = val;
			seen_00[reg >> 3] |= BIT(reg & 7);
			entries++;
		} else if (page >= 0x80 && page <= 0x83 && reg >= 0x80) {
			u8 idx = reg - 0x80;
			u8 p = (u8)((page - 0x80) + 1U);

			if (val != 0x00)
				has_non_00[p] = true;
			if (val != 0xff)
				has_non_ff[p] = true;
			if (val != 0x30)
				has_non_30[p] = true;

			if (populate_tables && cal) {
				switch (page) {
				case 0x80:
					cal->table_80[idx] = val;
					break;
				case 0x81:
					cal->table_81[idx] = val;
					break;
				case 0x82:
					cal->table_82[idx] = val;
					break;
				case 0x83:
					cal->table_83[idx] = val;
					break;
				}
			}
			switch (page) {
			case 0x80:
				seen_80[idx >> 3] |= BIT(idx & 7);
				break;
			case 0x81:
				seen_81[idx >> 3] |= BIT(idx & 7);
				break;
			case 0x82:
				seen_82[idx >> 3] |= BIT(idx & 7);
				break;
			case 0x83:
				seen_83[idx >> 3] |= BIT(idx & 7);
				break;
			}
			entries++;
		}
	}

	if (entries < GN28L97B_NUM_PAGES * GN28L97B_PAGE_SIZE)
		goto fail_clear;

	/* Verify every single byte of all 5 128-byte tables was present */
	for (pos = 0; pos < 16; pos++) {
		if (seen_00[pos] != 0xff || seen_80[pos] != 0xff ||
		    seen_81[pos] != 0xff || seen_82[pos] != 0xff ||
		    seen_83[pos] != 0xff)
			goto fail_clear;
	}

	/*
	 * Anti-overdrive eye/diode safety guard:
	 * Reject calibration pages (0x00 and 0x80..0x83) that are all 0x00,
	 * all 0xFF, or repetitive ASCII '0' (0x30) — prevents erased or
	 * uninitialized flash blobs from overdriving the 1270 nm laser diode.
	 */
	for (pos = 0; pos < 5; pos++) {
		if (!has_non_00[pos] || !has_non_ff[pos] || !has_non_30[pos])
			goto fail_clear;
	}

	if (populate_tables && cal)
		cal->fmt = BCM6856_CAL_FMT_GN28L97B_ASCII;

	return 0;

fail_clear:
	if (populate_tables && cal) {
		memset(cal->table_00, 0, sizeof(cal->table_00));
		memset(cal->table_80, 0, sizeof(cal->table_80));
		memset(cal->table_81, 0, sizeof(cal->table_81));
		memset(cal->table_82, 0, sizeof(cal->table_82));
		memset(cal->table_83, 0, sizeof(cal->table_83));
	}
	return -EINVAL;
}

int bcm6856_pon_bob_validate_cal_blob(const u8 *raw, size_t raw_len)
{
	return parse_bob_cal_blob(raw, raw_len, NULL, NULL, false);
}

static int read_nvmem_blob(struct device *dev, const char *name,
			   u8 **buf_out, size_t *len_out)
{
	struct nvmem_cell *cell;
	void *buf;
	size_t len = 0;

	cell = nvmem_cell_get(dev, name);
	if (IS_ERR(cell))
		return PTR_ERR(cell);

	buf = nvmem_cell_read(cell, &len);
	nvmem_cell_put(cell);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	*buf_out = buf;
	*len_out = len;
	return 0;
}

int bcm6856_pon_bob_load_nvmem_cal(struct bcm6856_pon_dev *pon)
{
	struct bcm6856_bob_cal *cal = &pon->bob.cal;
	u8 *pri_buf = NULL, *bak_buf = NULL;
	size_t pri_len = 0, bak_len = 0;
	int ret_pri, ret_bak;

	memset(cal, 0, sizeof(*cal));
	strscpy(cal->source, "none", sizeof(cal->source));

	ret_pri = read_nvmem_blob(pon->dev, "bosa_calibration",
				  &pri_buf, &pri_len);
	if (ret_pri == -EPROBE_DEFER)
		return -EPROBE_DEFER;

	ret_bak = read_nvmem_blob(pon->dev, "bosa_calibration_backup",
				  &bak_buf, &bak_len);
	if (ret_bak == -EPROBE_DEFER) {
		kfree(pri_buf);
		return -EPROBE_DEFER;
	}

	if (!ret_pri && pri_buf) {
		if (!parse_bob_cal_blob(pri_buf, pri_len, cal,
					&cal->primary_crc, true)) {
			cal->primary_valid = true;
			cal->valid = true;
			cal->active_crc = cal->primary_crc;
			strscpy(cal->source, "primary", sizeof(cal->source));
		} else {
			dev_warn(pon->dev,
				 "primary bosa_calibration CRC/parse failed (got 0x%08x)\n",
				 cal->primary_crc);
		}
	}

	bool bak_blank = false;

	if (!ret_bak && bak_buf) {
		bool use_backup = !cal->valid;

		bak_blank = !fh_bob_block_non_uniform(bak_buf, bak_len);
		if (!parse_bob_cal_blob(bak_buf, bak_len, cal,
					&cal->backup_crc, use_backup)) {
			cal->backup_valid = true;
			if (use_backup) {
				cal->valid = true;
				cal->active_crc = cal->backup_crc;
				strscpy(cal->source, "backup", sizeof(cal->source));
				dev_info(pon->dev,
					 "using backup bosa_calibration (crc=0x%08x)\n",
					 cal->backup_crc);
			}
		} else if (cal->primary_valid && bak_blank) {
			dev_dbg(pon->dev,
				"backup bosa_calibration cell is empty/unused (primary ok)\n");
		} else {
			dev_warn(pon->dev,
				 "backup bosa_calibration CRC/parse failed (got 0x%08x)\n",
				 cal->backup_crc);
		}
	}

	kfree(pri_buf);
	kfree(bak_buf);

	if (!cal->valid) {
		dev_err(pon->dev,
			"NO valid bosa_calibration found in NVMEM; laser TX permanently blocked\n");
	} else if (cal->fmt == BCM6856_CAL_FMT_FH_BINARY) {
		dev_info(pon->dev,
			 "verified FiberHome NVMEM calibration (%s, chip=%s(0x%02x), wl=%unm, ver='%s', crc=0x%08x, backup=%s)\n",
			 cal->source, bcm6856_pon_fh_chip_name(cal->fh_chip_id),
			 cal->fh_chip_id, cal->fh_wavelength_nm,
			 cal->fh_version, cal->active_crc,
			 cal->backup_valid ? "ok" : (bak_blank ? "absent" : "invalid"));
	} else {
		dev_info(pon->dev,
			 "verified GN28L97B NVMEM calibration (%s, crc=0x%08x, backup=%s)\n",
			 cal->source, cal->active_crc,
			 cal->backup_valid ? "ok" : (bak_blank ? "absent" : "invalid"));
	}

	return 0;
}

/* -------------------------------------------------------------------------
 * Strict Hardware Eye-Safety Laser Control & Interlocks
 *
 * Safe Shutdown Order (ponmac_spec_serdes.md §6.3):
 *   1. GPIO12 = 0 (tx_power_gpio LOW)
 *   2. GN28L97B Soft TX Disable = 1 (A2h[0x6E] |= 0x40) + Rogue Inhibit
 *   3. MISC_3.laser_oe = 0 + FORCE_LBE_CONTROL = 0x1 (active-high) / 0x3 (active-low)
 * ------------------------------------------------------------------------- */

static inline void bob_set_tx_power_gpio(struct bcm6856_pon_dev *pon,
					 bool enable)
{
	if (pon->tx_power_gpio)
		gpiod_set_value_cansleep(pon->tx_power_gpio,
					 (enable ^ pon->tx_power_invert_quirk) ?
					 1 : 0);
	pon->bob.tx_power_gpio_val = enable;
}

static inline bool bob_get_tx_power_gpio(struct bcm6856_pon_dev *pon)
{
	int raw;

	if (!pon->tx_power_gpio)
		return false;
	raw = gpiod_get_value_cansleep(pon->tx_power_gpio);
	if (raw < 0)
		return false;
	return (!!raw) ^ pon->tx_power_invert_quirk;
}

void bcm6856_pon_bob_force_laser_off(struct bcm6856_pon_dev *pon)
{
	u8 v = 0;

	if (!pon)
		return;

	/* Latch user-disable & active fault inhibit bits immediately */
	pon->mac.laser_inhibit_mask |= PON_LASER_INH_USER_DIS;
	if (pon->stopping)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_SHUTDOWN;
	if (pon->o7_emergency_stop || pon->state == PON_STATE_O7)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_O7_STOP;
	if (pon->serdes.dig_lpbk || pon->mac.loopback_active)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_LOOPBACK;

	/* 1. Hardware TX power/enable GPIO = OFF (TX disabled) immediately */
	bob_set_tx_power_gpio(pon, false);

	/* 2. I2C Soft TX Disable (A2h[0x6E] |= 0x40); GN28L97B also sets Page 0x80 Rogue Inhibit */
	if (pon->bob.adap) {
		if (pon_is_sfp(pon)) {
			if (pon->bob.present && pon->bob.sfp_has_ddm &&
			    !bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v)) {
				if (!(v & GN28L97B_STATUS_SOFT_TX_DIS)) {
					u8 nv = v | GN28L97B_STATUS_SOFT_TX_DIS;

					if (!bob_i2c_write_u8(pon, GN28L97B_REG_STATUS, nv))
						v = nv;
				}
				pon->bob.status_reg = v;
				pon->bob.soft_tx_disable = !!(v & GN28L97B_STATUS_SOFT_TX_DIS);
			} else {
				pon->bob.soft_tx_disable = true;
			}
		} else if (pon_is_fh_bob(pon)) {
			/*
			 * FiberHome BoB (UX3361/GN28L95/GN25L96/GN28L96/GN28L98):
			 * Use standard SFF-8472 Page 0x00 Soft TX Disable ONLY.
			 * NEVER touch GN28L97B runtime password or Page 0x80:0x82!
			 */
			if (!bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00) &&
			    !bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v)) {
				if (!(v & GN28L97B_STATUS_SOFT_TX_DIS)) {
					u8 nv = v | GN28L97B_STATUS_SOFT_TX_DIS;

					if (!bob_i2c_write_u8(pon, GN28L97B_REG_STATUS, nv))
						v = nv;
				}
				pon->bob.status_reg = v;
				pon->bob.soft_tx_disable = !!(v & GN28L97B_STATUS_SOFT_TX_DIS);
			} else {
				pon->bob.soft_tx_disable = true;
			}
		} else {
			(void)bob_write_runtime_password(pon);

			if (!bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00) &&
			    !bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v)) {
				if (!(v & GN28L97B_STATUS_SOFT_TX_DIS)) {
					u8 nv = v | GN28L97B_STATUS_SOFT_TX_DIS;

					if (!bob_i2c_write_u8(pon, GN28L97B_REG_STATUS, nv))
						v = nv;
				}
				pon->bob.status_reg = v;
				pon->bob.soft_tx_disable = !!(v & GN28L97B_STATUS_SOFT_TX_DIS);
			}

			if (!bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80) &&
			    !bob_i2c_read_u8(pon, GN28L97B_P80_REG_CTRL, &v)) {
				if (!(v & GN28L97B_P80_ROGUE_INHIBIT)) {
					u8 nv = v | GN28L97B_P80_ROGUE_INHIBIT;

					if (!bob_i2c_write_u8(pon, GN28L97B_P80_REG_CTRL, nv))
						v = nv;
				}
				pon->bob.p80_ctrl_reg = v;
				pon->bob.rogue_latch_inhibit = !!(v & GN28L97B_P80_ROGUE_INHIBIT);
			}

			(void)bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
		}
	}

	/* 3. WAN_TOP_MISC_3 BIT(7) laser_oe = 0 & FORCE_LBE_CONTROL = INACTIVE */
	bcm6856_pon_serdes_set_laser_oe(pon, false);
	pon->bob.laser_oe = false;

	pon->laser_tx_allow = false;
	pon->bob.laser_tx_enabled = false;
}

static bool bob_ddm_sane(const struct bcm6856_bob_state *bob)
{
	return (bob->temp_mc >= -20000 && bob->temp_mc <= 95000 &&
		bob->vcc_uv >= 2900000U && bob->vcc_uv <= 3700000U);
}

int bcm6856_pon_bob_poll_ddm(struct bcm6856_pon_dev *pon)
{
	struct bcm6856_bob_state *bob = &pon->bob;
	u8 buf[32] = {};
	u8 p80[16] = {};
	s16 temp_raw;
	u16 vcc_raw, bias_raw, txp_raw, rxp_raw;
	int ret;

	/* Always sample hardware GPIOs & WAN_TOP laser_oe even if I2C fails */
	if (pon->los_gpio) {
		bool raw_val = !!gpiod_get_value_cansleep(pon->los_gpio);

		bob->los_gpio = pon->los_gpio_is_sd ? !raw_val : raw_val;
	} else {
		bob->los_gpio = true;
	}

	bob->tx_power_gpio_val = bob_get_tx_power_gpio(pon);

	if (pon->tx_fault_gpio) {
		bob->tx_fault_gpio = gpiod_get_value_cansleep(pon->tx_fault_gpio) > 0;
		if (bob->tx_fault_gpio) {
			bob->tx_fault = true;
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_FAULT_ROGUE;
		}
	} else {
		bob->tx_fault_gpio = false;
	}

	bob->laser_oe = bcm6856_pon_serdes_get_laser_oe(pon);

	if (pon_is_sfp(pon) && pon->mod_def0_gpio) {
		bob->sfp_mod_present = !!gpiod_get_value_cansleep(pon->mod_def0_gpio);
		if (!bob->sfp_mod_present) {
			bob->present = false;
			bob->sfp_a0_valid = false;
			bob->ddm_valid = false;
			bob->calibrated = false;
			bob->cal.valid = false;
			bob->los = true;
			bob->sfp_vendor[0] = '\0';
			bob->sfp_part[0] = '\0';
			bob->sfp_rev[0] = '\0';
			bob->sfp_sn[0] = '\0';
			strscpy(bob->cal.source, "sfp_absent", sizeof(bob->cal.source));
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_BAD_CAL |
						       PON_LASER_INH_NO_RX_TDMA;
			bob->laser_tx_enabled = false;
			return -ENODEV;
		}
	}

	if (!bob->adap) {
		bob->present = false;
		bob->ddm_valid = false;
		bob->los = true;
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_BAD_CAL |
					       PON_LASER_INH_NO_RX_TDMA;
		bob->laser_tx_enabled = false;
		return -ENODEV;
	}

	if (pon_is_sfp(pon)) {
		/* Standard SFF-8472 module: refresh A0h (0x50) EEPROM on presence change */
		if (!bob->sfp_a0_valid)
			(void)sfp_read_a0_eeprom(pon);

		/* Read standard unpaged A2h (0x51) DDM [0x60..0x7F] */
		ret = bob_i2c_read(pon, GN28L97B_REG_DDM_START, buf, sizeof(buf));
		if (ret) {
			if (!bob->sfp_a0_valid) {
				bob->present = false;
				bob->calibrated = false;
				bob->cal.valid = false;
			}
			bob->ddm_valid = false;
			bob->los = true;
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_NO_RX_TDMA;
			bob->laser_tx_enabled = false;
			return ret;
		}
	} else {
		/* GN28L97B BoB: select page 0x00 and read A2h[0x60..0x7F] */
		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
		if (ret) {
			bob->present = false;
			bob->ddm_valid = false;
			bob->los = true;
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_BAD_CAL |
						       PON_LASER_INH_NO_RX_TDMA;
			bob->laser_tx_enabled = false;
			return ret;
		}

		ret = bob_i2c_read(pon, GN28L97B_REG_DDM_START, buf, sizeof(buf));
		if (ret) {
			bob->present = false;
			bob->ddm_valid = false;
			bob->los = true;
			pon->mac.laser_inhibit_mask |= PON_LASER_INH_BAD_CAL |
						       PON_LASER_INH_NO_RX_TDMA;
			bob->laser_tx_enabled = false;
			return ret;
		}
	}

	memcpy(bob->ddm_raw, buf, sizeof(buf));
	bob->present = true;

	temp_raw = (s16)(((u16)buf[0] << 8) | buf[1]);
	vcc_raw = ((u16)buf[2] << 8) | buf[3];
	bias_raw = ((u16)buf[4] << 8) | buf[5];
	txp_raw = ((u16)buf[6] << 8) | buf[7];
	rxp_raw = ((u16)buf[8] << 8) | buf[9];

	bob->temp_mc = ((s32)temp_raw * 1000) / 256;
	bob->vcc_uv = (u32)vcc_raw * 100U;
	bob->tx_bias_ua = (u32)bias_raw * 2U;
	bob->tx_power_0p1uw = txp_raw;
	bob->tx_power_mdbm = bcm6856_pon_uw01_to_mdbm(txp_raw);
	bob->rx_power_0p1uw = rxp_raw;
	bob->rx_power_mdbm = bcm6856_pon_uw01_to_mdbm(rxp_raw);

	bob->status_reg = buf[GN28L97B_REG_STATUS - GN28L97B_REG_DDM_START];
	bob->alarm_flags = ((u16)buf[GN28L97B_REG_ALARM_0 - GN28L97B_REG_DDM_START] << 8) |
			   buf[GN28L97B_REG_ALARM_1 - GN28L97B_REG_DDM_START];
	bob->warning_flags = ((u16)buf[GN28L97B_REG_WARN_0 - GN28L97B_REG_DDM_START] << 8) |
			     buf[GN28L97B_REG_WARN_1 - GN28L97B_REG_DDM_START];

	bob->soft_tx_disable = !!(bob->status_reg & GN28L97B_STATUS_SOFT_TX_DIS);
	bob->tx_fault = !!(bob->status_reg & GN28L97B_STATUS_TX_FAULT) ||
			bob->tx_fault_gpio;
	{
		bool raw_i2c_los = !!(bob->status_reg & GN28L97B_STATUS_RX_LOS);

		bob->rx_los_i2c = pon->i2c_rx_los_is_sd ? !raw_i2c_los : raw_i2c_los;
	}

	/* Read GN28L97B vendor Page 0x80[0x80..0x8F] ONLY on GN28L97B BoB */
	bob->p80_valid = false;
	if (!pon_is_sfp(pon) && !pon_is_fh_bob(pon)) {
		if (!bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80) &&
		    !bob_i2c_read(pon, 0x80, p80, sizeof(p80))) {
			memcpy(bob->p80_raw, p80, sizeof(p80));
			bob->p80_ctrl_reg = p80[GN28L97B_P80_REG_CTRL - 0x80];
			bob->p80_status_reg = p80[GN28L97B_P80_REG_STATUS - 0x80];
			bob->rogue_latch_inhibit = !!(bob->p80_ctrl_reg & GN28L97B_P80_ROGUE_INHIBIT);
			bob->p80_valid = true;
		}
		(void)bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	} else if (pon_is_sfp(pon)) {
		bob->calibrated = bob->present && bob->sfp_a0_valid;
		bob->cal.valid = bob->calibrated;
	}

	/*
	 * Combined LOS: dark fiber if LOS/SD GPIO indicates LOS OR rx_power == 0 OR I2C RX_LOS == 1.
	 * Rogue ONU: detect unexpected continuous laser burst / TX while unarmed,
	 * external rogue GPIO (BCM68580 GPIO 56), OR GN28L97B Page 0x80 fault latch.
	 */
	bob->los = bob->los_gpio || (bob->rx_power_0p1uw == 0) || bob->rx_los_i2c;

	bob->rogue_onu = false;
	if (pon->rogue_gpio && gpiod_get_value_cansleep(pon->rogue_gpio) > 0) {
		bob->rogue_onu = true;
		bob->rogue_latched = true;
	}
	if (!pon->laser_tx_allow) {
		/*
		 * Burst-mode SFF-8472 optical modules (e.g. Sercomm 10G_EPON) may hold
		 * a stale sample-and-hold TX power DDM value while TX_DISABLE
		 * is asserted and TX bias is 0 mA. Require real bias current
		 * (> 5 mA) in SFF-8472 mode before latching rogue_onu.
		 */
		bool ddm_rogue = pon_is_sfp(pon) ?
			(bob->tx_bias_ua > 5000U) :
			(bob->tx_power_0p1uw > 100 || bob->tx_bias_ua > 5000U);

		if (ddm_rogue) {
			bob->rogue_onu = true;
			bob->rogue_latched = true;
		}
	}

	if (bob->p80_valid && !bob->rogue_latch_inhibit) {
		u8 cal_p80_sts = bob->cal.valid ?
			bob->cal.table_80[GN28L97B_P80_REG_STATUS - 0x80] : 0;
		u8 new_p80_fault = (u8)(bob->p80_status_reg & ~cal_p80_sts) &
				   (GN28L97B_P80_ROGUE_LATCH_BIT |
				    GN28L97B_P80_TX_FAULT_BIT);

		if (bob->tx_fault || (pon->laser_tx_allow && new_p80_fault)) {
			bob->rogue_onu = true;
			bob->rogue_latched = true;
		}
	}

	bob->critical_alarm =
		!!((bob->alarm_flags >> 8) & GN28L97B_CRIT_ALARM0_MASK) ||
		!!((bob->alarm_flags & 0xffU) & GN28L97B_CRIT_ALARM1_MASK) ||
		!bob_ddm_sane(bob);

	if (bob->tx_fault || bob->rogue_onu || bob->rogue_latched ||
	    bob->critical_alarm)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_FAULT_ROGUE;
	if (bob->los)
		pon->mac.laser_inhibit_mask |= PON_LASER_INH_NO_RX_TDMA;

	bob->laser_tx_enabled = bob->tx_power_gpio_val &&
				!bob->soft_tx_disable &&
				bob->laser_oe &&
				(pon->mac.laser_inhibit_mask == 0U);
	bob->ddm_valid = true;
	bob->last_ddm_jiffies = jiffies;

	return 0;
}

/*
 * Check ALL mandatory eye-safety, O7 Emergency Stop & anti-rogue-ONU interlocks
 * and update pon->mac.laser_inhibit_mask bit-for-bit across all 8 PON_LASER_INH_*
 * flags. Returns 0 ONLY when all hardware/protocol interlocks permit enabling TX;
 * otherwise -EPERM. Any single inhibit bit guarantees laser_tx_enabled = false.
 */
int bcm6856_pon_bob_check_interlocks(struct bcm6856_pon_dev *pon,
				     const char **reason_out)
{
	const char *reason = NULL;
	u32 hw_mask = 0;

	if (!pon) {
		if (reason_out)
			*reason_out = "no_device";
		return -EPERM;
	}

	if (pon->stopping) {
		hw_mask |= PON_LASER_INH_SHUTDOWN;
		if (!reason)
			reason = "shutdown";
	}
	if (pon->o7_emergency_stop || pon->state == PON_STATE_O7) {
		hw_mask |= PON_LASER_INH_O7_STOP;
		if (!reason)
			reason = "o7_emergency_stop";
	}
	if (((pon->mode == BCM6856_PON_MODE_XGSPON ||
	      pon->active_mode == BCM6856_PON_MODE_XGSPON) &&
	     (!pon->soc || !pon->soc->supports_xgspon)) ||
	    pon->mode == BCM6856_PON_MODE_OFF ||
	    !bcm6856_pon_mode_supported_by_bob(pon, pon->mode) ||
	    (pon->active_mode != BCM6856_PON_MODE_OFF &&
	     !bcm6856_pon_mode_supported_by_bob(pon, pon->active_mode))) {
		hw_mask |= PON_LASER_INH_HW_MODE_BLOCK;
		if (!reason)
			reason = (pon->mode == BCM6856_PON_MODE_OFF) ?
				 "pon_mode_off" :
				 ((pon->mode == BCM6856_PON_MODE_XGSPON ||
				   pon->active_mode == BCM6856_PON_MODE_XGSPON) &&
				  (!pon->soc || !pon->soc->supports_xgspon)) ?
				 "xgspon_2p5g_hw_limit" : "bob_mode_unsupported";
	}
	if (pon->serdes.dig_lpbk || pon->mac.loopback_active) {
		hw_mask |= PON_LASER_INH_LOOPBACK;
		if (!reason)
			reason = "loopback_active";
	}
	if (!pon->bob.calibrated || !pon->bob.cal.valid) {
		hw_mask |= PON_LASER_INH_BAD_CAL;
		if (!reason)
			reason = "bob_not_calibrated";
	} else if (!pon->bob.present) {
		hw_mask |= PON_LASER_INH_BAD_CAL;
		if (!reason)
			reason = "bob_not_present";
	}
	if (pon->bob.tx_fault) {
		hw_mask |= PON_LASER_INH_FAULT_ROGUE;
		if (!reason)
			reason = "tx_fault";
	}
	if (pon->bob.rogue_onu || pon->bob.rogue_latched) {
		hw_mask |= PON_LASER_INH_FAULT_ROGUE;
		if (!reason)
			reason = "rogue_onu";
	}
	if (pon->bob.critical_alarm) {
		hw_mask |= PON_LASER_INH_FAULT_ROGUE;
		if (!reason)
			reason = "critical_alarm";
	}
	if (pon->bob.los || pon->bob.los_gpio || pon->bob.rx_power_0p1uw == 0) {
		hw_mask |= PON_LASER_INH_NO_RX_TDMA;
		if (!reason)
			reason = "los_dark_fiber";
	} else if (!pon->tdma_ready) {
		hw_mask |= PON_LASER_INH_NO_RX_TDMA;
		if (!reason)
			reason = "tdma_not_ready";
	}
	if (!pon->enabled) {
		hw_mask |= PON_LASER_INH_USER_DIS;
		if (!reason)
			reason = "pon_disabled";
	}

	pon->mac.laser_inhibit_mask =
		hw_mask | (!pon->laser_tx_allow ? PON_LASER_INH_USER_DIS : 0U);

	if (pon->mac.laser_inhibit_mask != 0U)
		pon->bob.laser_tx_enabled = false;

	if (hw_mask != 0U) {
		if (reason_out)
			*reason_out = reason ? reason : "interlock_blocked";
		return -EPERM;
	}

	if (reason_out)
		*reason_out = "ok";
	return 0;
}

int bcm6856_pon_bob_set_tx_allow(struct bcm6856_pon_dev *pon, bool allow)
{
	const char *reason = NULL;
	u8 v = 0;
	int ret;

	if (!pon)
		return -ENODEV;

	if (!allow) {
		bcm6856_pon_bob_force_laser_off(pon);
		strscpy(pon->laser_interlock_reason, "disabled_by_user",
			sizeof(pon->laser_interlock_reason));
		bcm6856_pon_log_event(pon, "safety", pon->state, pon->state,
				      "laser TX disabled by user");
		return 0;
	}

	/* Refresh live hardware & optical DDM state before evaluating interlocks */
	(void)bcm6856_pon_bob_poll_ddm(pon);

	ret = bcm6856_pon_bob_check_interlocks(pon, &reason);
	if (ret) {
		bcm6856_pon_bob_force_laser_off(pon);
		strscpy(pon->laser_interlock_reason, reason,
			sizeof(pon->laser_interlock_reason));
		dev_warn(pon->dev,
			 "laser_tx_allow=1 REJECTED (-EPERM): interlock=%s (inh=0x%02x cal=%d los=%d tx_fault=%d rogue=%d crit=%d tdma=%d)\n",
			 reason, pon->mac.laser_inhibit_mask,
			 pon->bob.calibrated, pon->bob.los,
			 pon->bob.tx_fault, pon->bob.rogue_onu,
			 pon->bob.critical_alarm, pon->tdma_ready);
		bcm6856_pon_log_event(pon, "interlock", pon->state, pon->state,
				      "TX enable blocked: %s", reason);
		return -EPERM;
	}

	/* Clear USER_DIS bit now that all hardware/protocol interlocks passed */
	reason = NULL;
	pon->mac.laser_inhibit_mask &= ~PON_LASER_INH_USER_DIS;
	if (pon->mac.laser_inhibit_mask != 0U) {
		reason = "inhibit_mask_nonzero";
		ret = -EPERM;
		goto fail_off;
	}

	/*
	 * Safe Release Order (ponmac_spec_serdes.md §6.3):
	 *   1. Hand LBE to MAC (FORCE_LBE = 0x0) -> enable MISC_3.laser_oe = 1
	 *   2. Unlock GN28L97B runtime password & arm hardware rogue-ONU latch
	 *   3. Clear GN28L97B Soft TX Disable (A2h[0x6E] &= ~0x40)
	 *   4. Assert hardware TX power rail GPIO 12 = 1
	 */
	bcm6856_pon_serdes_set_laser_oe(pon, true);
	if (!bcm6856_pon_serdes_get_laser_oe(pon)) {
		reason = "serdes_oe_blocked";
		ret = -EPERM;
		goto fail_off;
	}

	if (pon_is_sfp(pon)) {
		if (pon->bob.sfp_has_ddm) {
			ret = bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v);
			if (!ret && (v & GN28L97B_STATUS_SOFT_TX_DIS)) {
				ret = bob_i2c_write_u8(pon, GN28L97B_REG_STATUS,
						       v & ~GN28L97B_STATUS_SOFT_TX_DIS);
				if (ret)
					goto fail_off;
			}
		}
		if (pon->tx_pwr_down_gpio)
			gpiod_set_value_cansleep(pon->tx_pwr_down_gpio, 1);
	} else if (pon_is_fh_bob(pon)) {
		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
		if (ret)
			goto fail_off;
		ret = bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v);
		if (ret)
			goto fail_off;
		if (v & GN28L97B_STATUS_SOFT_TX_DIS) {
			ret = bob_i2c_write_u8(pon, GN28L97B_REG_STATUS,
					       v & ~GN28L97B_STATUS_SOFT_TX_DIS);
			if (ret)
				goto fail_off;
		}
	} else {
		ret = bob_write_runtime_password(pon);
		if (ret)
			goto fail_off;

		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80);
		if (ret)
			goto fail_off;
		ret = bob_i2c_read_u8(pon, GN28L97B_P80_REG_CTRL, &v);
		if (ret)
			goto fail_off;
		ret = bob_i2c_write_u8(pon, GN28L97B_P80_REG_CTRL,
				       v & ~GN28L97B_P80_ROGUE_INHIBIT);
		if (ret)
			goto fail_off;

		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
		if (ret)
			goto fail_off;
		ret = bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v);
		if (ret)
			goto fail_off;
		ret = bob_i2c_write_u8(pon, GN28L97B_REG_STATUS,
				       v & ~GN28L97B_STATUS_SOFT_TX_DIS);
		if (ret)
			goto fail_off;
	}

	bob_set_tx_power_gpio(pon, true);

	pon->laser_tx_allow = true;
	(void)bcm6856_pon_bob_poll_ddm(pon);
	if (bcm6856_pon_bob_check_interlocks(pon, &reason)) {
		ret = -EPERM;
		goto fail_off;
	}

	strscpy(pon->laser_interlock_reason, "armed_ok",
		sizeof(pon->laser_interlock_reason));
	bcm6856_pon_log_event(pon, "safety", pon->state, pon->state,
			      "laser TX enabled (all interlocks passed, inh=0x00)");
	return 0;

fail_off:
	bcm6856_pon_bob_force_laser_off(pon);
	strscpy(pon->laser_interlock_reason,
		reason ? reason : "i2c_enable_err",
		sizeof(pon->laser_interlock_reason));
	return ret;
}

/* -------------------------------------------------------------------------
 * GN28L97B 5-Table Initialization Sequence (Cold Boot Only)
 * ------------------------------------------------------------------------- */

static bool bob_verify_page_sig(struct bcm6856_pon_dev *pon, u8 page,
				u8 reg_base, const u8 *expected, u8 off_base)
{
	u8 probe[16] = {};

	if (bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, page))
		return false;
	if (bob_i2c_read(pon, reg_base, probe, sizeof(probe)))
		return false;

	return (probe[0x00] == expected[off_base + 0x00] &&
		probe[0x04] == expected[off_base + 0x04] &&
		probe[0x08] == expected[off_base + 0x08]);
}

static bool bob_is_already_calibrated(struct bcm6856_pon_dev *pon)
{
	u8 probe[16] = {};
	bool ok = false;

	if (!pon->bob.cal.valid)
		return false;

	if (bcm6856_pon_bob_poll_ddm(pon))
		return false;
	if (!bob_ddm_sane(&pon->bob))
		return false;

	(void)bob_write_runtime_password(pon);

	/* Verify Page 0x00 factory alarm threshold signature bytes */
	if (bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00) ||
	    bob_i2c_read(pon, 0x00, probe, sizeof(probe)))
		goto out_restore;

	if (probe[0x04] != pon->bob.cal.table_00[0x04] ||
	    probe[0x08] != pon->bob.cal.table_00[0x08] ||
	    probe[0x0c] != pon->bob.cal.table_00[0x0c])
		goto out_restore;

	/*
	 * Verify static LUT/calibration signature bytes across Pages 0x80..0x83
	 * at 0xA0/0xA4/0xA8 (offset 0x20..0x28), avoiding dynamic control/commit
	 * registers (0x80:0x82, 0x81:0x88, 0x81:0x8D).
	 */
	if (!bob_verify_page_sig(pon, 0x80, 0xa0, pon->bob.cal.table_80, 0x20) ||
	    !bob_verify_page_sig(pon, 0x81, 0xa0, pon->bob.cal.table_81, 0x20) ||
	    !bob_verify_page_sig(pon, 0x82, 0xa0, pon->bob.cal.table_82, 0x20) ||
	    !bob_verify_page_sig(pon, 0x83, 0xa0, pon->bob.cal.table_83, 0x20))
		goto out_restore;

	ok = true;

out_restore:
	(void)bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	return ok;
}

static int bob_write_page_8b_chunks(struct bcm6856_pon_dev *pon, u8 page,
				    u8 start_reg, const u8 *table,
				    bool skip_reg_88)
{
	u8 off;
	int ret;

	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, page);
	if (ret)
		return ret;
	msleep(10);

	for (off = 0; off < GN28L97B_PAGE_SIZE; off += 8) {
		u8 reg = start_reg + off;

		/* Page 0x81 MUST skip byte 0x88 (written last as commit trigger!) */
		if (skip_reg_88 && reg == GN28L97B_P81_REG_COMMIT) {
			ret = bob_i2c_write(pon, (u8)(reg + 1),
					    &table[off + 1], 7);
		} else {
			ret = bob_i2c_write(pon, reg, &table[off], 8);
		}
		if (ret)
			return ret;
		msleep(10);
	}
	return 0;
}

static int bob_program_calibration_tables(struct bcm6856_pon_dev *pon)
{
	static const u8 soft_reset_seq[5] = { 0x5d, 0x2c, 0x6a, 0xc9, 0x8b };
	u8 page0[GN28L97B_PAGE_SIZE];
	u8 page80[GN28L97B_PAGE_SIZE];
	u8 off, commit_val;
	int ret;

	if (!pon->bob.cal.valid)
		return -EINVAL;

	/* Prepare eye-safe modified copies of page 0x00 and page 0x80 */
	memcpy(page0, pon->bob.cal.table_00, sizeof(page0));
	page0[GN28L97B_REG_STATUS] |= GN28L97B_STATUS_SOFT_TX_DIS;

	memcpy(page80, pon->bob.cal.table_80, sizeof(page80));
	page80[GN28L97B_P80_REG_CTRL - 0x80] |= GN28L97B_P80_ROGUE_INHIBIT;

	/* 1. Soft-reset GN28L97B: [0x7B..0x7F] = {0x5D, 0x2C, 0x6A, 0xC9, 0x8B} */
	ret = bob_i2c_write(pon, GN28L97B_REG_PASSWD,
			    soft_reset_seq, sizeof(soft_reset_seq));
	if (ret)
		return ret;
	msleep(1000);

	/* 2. Prep: [0x7F] = 0x81, [0x8D] = 0x00 */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x81);
	if (ret)
		return ret;
	ret = bob_i2c_write_u8(pon, GN28L97B_P81_REG_PREP, 0x00);
	if (ret)
		return ret;
	msleep(10);

	/*
	 * 3. Write Page 0x00 in 8-byte chunks:
	 *    - 0x00..0x5F: alarm/warning thresholds & calibration constants
	 *    - Skip live RO DDM ADC regs 0x60..0x6D
	 *    - 0x6E..0x6F with 0x6E |= 0x40 (Soft TX Disable)
	 *    - Skip RO alarm/warning flags 0x70..0x75, write 0x76..0x7A
	 *    - Skip password/page-select regs 0x7B..0x7F
	 */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	if (ret)
		return ret;
	msleep(10);

	for (off = 0x00; off < 0x60; off += 8) {
		ret = bob_i2c_write(pon, off, &page0[off], 8);
		if (ret)
			return ret;
		msleep(10);
	}
	ret = bob_i2c_write(pon, GN28L97B_REG_STATUS,
			    &page0[GN28L97B_REG_STATUS], 2);
	if (ret)
		return ret;
	msleep(10);
	ret = bob_i2c_write(pon, 0x76, &page0[0x76], 5);
	if (ret)
		return ret;
	msleep(10);

	/* 4. Write Page 0x80 (with 0x82 |= 0x04) */
	ret = bob_write_page_8b_chunks(pon, 0x80, 0x80, page80, false);
	if (ret)
		return ret;

	/* 5. Write Page 0x81 (SKIPPING byte 0x88; writes 7 bytes 0x89..0x8F) */
	ret = bob_write_page_8b_chunks(pon, 0x81, 0x80,
				       pon->bob.cal.table_81, true);
	if (ret)
		return ret;

	/* 6. Write Page 0x82 */
	ret = bob_write_page_8b_chunks(pon, 0x82, 0x80,
				       pon->bob.cal.table_82, false);
	if (ret)
		return ret;

	/* 7. Write Page 0x83 */
	ret = bob_write_page_8b_chunks(pon, 0x83, 0x80,
				       pon->bob.cal.table_83, false);
	if (ret)
		return ret;

	/* 8. Commit: [0x7F] = 0x81, [0x8D] = 0x02, [0x88] = 0x6A */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x81);
	if (ret)
		return ret;
	ret = bob_i2c_write_u8(pon, GN28L97B_P81_REG_PREP, 0x02);
	if (ret)
		return ret;
	msleep(10);

	commit_val = pon->bob.cal.table_81[GN28L97B_P81_REG_COMMIT - 0x80];
	if (!commit_val)
		commit_val = GN28L97B_P81_COMMIT_VAL;
	ret = bob_i2c_write_u8(pon, GN28L97B_P81_REG_COMMIT, commit_val);
	if (ret)
		return ret;
	msleep(50);

	pon->bob.init_loaded = true;
	return 0;
}

/* -------------------------------------------------------------------------
 * FiberHome `fiberhomebdbob` Hardware I2C Chip Probe & Programming Sequences
 * (UX3361/UX3363, GN28L95, GN25L96, GN28L96, GN28L98_A0)
 *
 * Eye-safety invariant: EVERY programming sequence keeps SFF-8472 Soft TX
 * Disable (A2h[0x6E] BIT(6)) ASSERTED (1) throughout init and after commit!
 * ------------------------------------------------------------------------- */

static bool fh_bob_try_select_page(struct bcm6856_pon_dev *pon, u8 page)
{
	u8 rb = 0;

	if (bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, page))
		return false;
	if (bob_i2c_read_u8(pon, GN28L97B_REG_PAGE_SEL, &rb))
		return false;
	return rb == page;
}

static u8 fh_bob_detect_chip_id(struct bcm6856_pon_dev *pon)
{
	u8 buf[10] = {};
	u8 v = 0;
	u8 found = FH_BOB_CHIP_UNKNOWN;

	/* 1. Page 0xFF: Semtech GN28L95 (0xA1), GN28L96, GN28L98_A0 */
	if (fh_bob_try_select_page(pon, 0xff) &&
	    !bob_i2c_read(pon, 0x80, buf, 10)) {
		if (buf[0] == 0xa1) {
			found = FH_BOB_CHIP_GN28L95;
			goto out_restore;
		}
		if (memcmp(buf, "GN28L96", 7) == 0) {
			found = FH_BOB_CHIP_GN28L96;
			goto out_restore;
		}
		if (memcmp(buf, "GN28L98_A0", 10) == 0) {
			found = FH_BOB_CHIP_GN28L98;
			goto out_restore;
		}
	}

	/* 2. Page 0x87: Upcore UX3361 / UX3363 ("UX3363") */
	if (fh_bob_try_select_page(pon, 0x87) &&
	    !bob_i2c_read(pon, 0x80, buf, 6)) {
		if (memcmp(buf, "UX3363", 6) == 0) {
			found = FH_BOB_CHIP_UX3361;
			goto out_restore;
		}
	}

	/* 3. Page 0x02: Semtech GN25L96 (0x91 == 0xC1) */
	if (fh_bob_try_select_page(pon, 0x02) &&
	    !bob_i2c_read_u8(pon, 0x91, &v)) {
		if (v == 0xc1) {
			found = FH_BOB_CHIP_GN25L96;
			goto out_restore;
		}
	}

	/* 4. Page 0x03: Upcore UX3320C ("UX3320C" at 0xF3..0xF9) */
	if (fh_bob_try_select_page(pon, 0x03) &&
	    !bob_i2c_read(pon, 0xf3, buf, 7)) {
		if (memcmp(buf, "UX3320C", 7) == 0) {
			found = FH_BOB_CHIP_UX3320C;
			goto out_restore;
		}
	}

out_restore:
	(void)bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	return found;
}

static int fh_bob_write_bytes(struct bcm6856_pon_dev *pon, u8 page,
			      u8 start_reg, u8 end_reg_incl,
			      const u8 *src, unsigned int delay_us)
{
	u32 reg;
	int ret;

	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, page);
	if (ret)
		return ret;

	for (reg = start_reg; reg <= end_reg_incl; reg++) {
		ret = bob_i2c_write_u8(pon, (u8)reg, src[reg - start_reg]);
		if (ret)
			return ret;
		if (delay_us)
			usleep_range(delay_us, delay_us + 200U);
	}
	return 0;
}

static int fh_bob_poll_ddmi_ready(struct bcm6856_pon_dev *pon, u8 page,
				  u8 reg, u8 bit_mask)
{
	u8 val = 0;
	int tries, ret;

	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, page);
	if (ret)
		return ret;

	for (tries = 0; tries < 200; tries++) {
		ret = bob_i2c_read_u8(pon, reg, &val);
		if (!ret && (val & bit_mask))
			return 0;
		msleep(10);
	}

	dev_warn(pon->dev,
		 "FiberHome BoB DDMI-ready poll timeout (page 0x%02x reg 0x%02x val 0x%02x)\n",
		 page, reg, val);
	return -ETIMEDOUT;
}

static int fh_bob_write_eye_safe_soft_tx_dis(struct bcm6856_pon_dev *pon)
{
	u8 v = 0;
	int ret;

	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	if (ret)
		return ret;
	ret = bob_i2c_read_u8(pon, GN28L97B_REG_STATUS, &v);
	if (ret)
		return ret;
	return bob_i2c_write_u8(pon, GN28L97B_REG_STATUS,
				v | GN28L97B_STATUS_SOFT_TX_DIS);
}

static bool fh_bob_is_already_calibrated(struct bcm6856_pon_dev *pon, u8 chip_id)
{
	const u8 *pay = pon->bob.cal.fh_payload;
	u8 probe[16] = {};
	bool ok = false;

	if (!pon->bob.cal.valid || pon->bob.cal.fmt != BCM6856_CAL_FMT_FH_BINARY)
		return false;

	if (bcm6856_pon_bob_poll_ddm(pon))
		return false;
	if (!bob_ddm_sane(&pon->bob))
		return false;

	/* Verify A2h Lower Page 0x00 alarm threshold signature bytes */
	if (bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00) ||
	    bob_i2c_read(pon, 0x00, probe, sizeof(probe)))
		goto out_restore;

	if (probe[0x00] != pay[FH_BOB_PAY_A2_LOWER + 0x00] ||
	    probe[0x04] != pay[FH_BOB_PAY_A2_LOWER + 0x04] ||
	    probe[0x08] != pay[FH_BOB_PAY_A2_LOWER + 0x08])
		goto out_restore;

	switch (chip_id) {
	case FH_BOB_CHIP_UX3361:
		/* Note: Page 0x83 maps to payload+0x400 (swapped vs Page 0x84) */
		ok = bob_verify_page_sig(pon, 0x81, 0x90,
					 pay + FH_BOB_PAY_LUT1, 0x10) &&
		     bob_verify_page_sig(pon, 0x82, 0x90,
					 pay + FH_BOB_PAY_LUT2, 0x10) &&
		     bob_verify_page_sig(pon, 0x83, 0x90,
					 pay + FH_BOB_PAY_LUT4, 0x10);
		break;
	case FH_BOB_CHIP_GN28L95:
	case FH_BOB_CHIP_GN25L96:
		ok = bob_verify_page_sig(pon, 0x04, 0x90,
					 pay + FH_BOB_PAY_LUT1, 0x10) &&
		     bob_verify_page_sig(pon, 0x05, 0x90,
					 pay + FH_BOB_PAY_LUT2, 0x10);
		break;
	case FH_BOB_CHIP_GN28L96:
	case FH_BOB_CHIP_GN28L98:
		ok = bob_verify_page_sig(pon, 0x82, 0x90,
					 pay + FH_BOB_PAY_LUT2, 0x10) &&
		     bob_verify_page_sig(pon, 0x83, 0x90,
					 pay + FH_BOB_PAY_LUT3, 0x10);
		break;
	default:
		ok = false;
		break;
	}

out_restore:
	(void)bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x00);
	return ok;
}

static int fh_bob_program_ux3361(struct bcm6856_pon_dev *pon)
{
	static const u8 ux_reset_seq[5] = { 0x4a, 0x36, 0x58, 0x6e, 0x7b };
	const u8 *pay = pon->bob.cal.fh_payload;
	u8 a2_lower[128];
	u8 v = 0;
	u32 reg;
	int ret;

	/* 1. UX3361 pre-init soft reset: A2h[0x7B..0x7F] byte-by-byte + 1s settle */
	for (reg = 0; reg < ARRAY_SIZE(ux_reset_seq); reg++) {
		ret = bob_i2c_write_u8(pon, (u8)(0x7b + reg), ux_reset_seq[reg]);
		if (ret)
			return ret;
	}
	msleep(1000);

	/* Re-probe hardware chip ID if chip was unresponsive prior to soft reset */
	if (pon->bob.fh_hw_chip_id == FH_BOB_CHIP_UNKNOWN)
		pon->bob.fh_hw_chip_id = fh_bob_detect_chip_id(pon);

	/* 2. Enter config mode: Page 0x80 reg 0xB7 |= BIT(0) */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80);
	if (ret)
		return ret;
	ret = bob_i2c_read_u8(pon, 0xb7, &v);
	if (ret)
		return ret;
	if (!(v & BIT(0))) {
		ret = bob_i2c_write_u8(pon, 0xb7, v | BIT(0));
		if (ret)
			return ret;
		msleep(10);
	}

	/*
	 * 3. Program UX3361 LUT pages (note Page 0x83 and Page 0x84 are swapped
	 *    relative to the binary payload offsets: 0x83<-0x400, 0x84<-0x380).
	 */
	ret = fh_bob_write_bytes(pon, 0x81, 0x80, 0xe8,
				 pay + FH_BOB_PAY_LUT1, 500U);
	if (ret)
		return ret;

	ret = fh_bob_write_bytes(pon, 0x82, 0x80, 0xe8,
				 pay + FH_BOB_PAY_LUT2, 500U);
	if (ret)
		return ret;

	ret = fh_bob_write_bytes(pon, 0x83, 0x80, 0xe8,
				 pay + FH_BOB_PAY_LUT4, 500U);
	if (ret)
		return ret;

	/* Page 0x84 skips reserved gaps 0xD4..0xD5 and 0xDE..0xDF */
	ret = fh_bob_write_bytes(pon, 0x84, 0x80, 0xd3,
				 pay + FH_BOB_PAY_LUT3, 500U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x84, 0xd6, 0xdd,
				 pay + FH_BOB_PAY_LUT3 + (0xd6 - 0x80), 500U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x84, 0xe0, 0xea,
				 pay + FH_BOB_PAY_LUT3 + (0xe0 - 0x80), 500U);
	if (ret)
		return ret;

	/*
	 * 4. Program A2h Lower Page 0x00 (skip RO live ADC 0x60..0x6D and RO
	 *    alarm/warn flags 0x70..0x71 / 0x74..0x75; force 0x6E |= 0x40!).
	 */
	memcpy(a2_lower, pay + FH_BOB_PAY_A2_LOWER, sizeof(a2_lower));
	a2_lower[GN28L97B_REG_STATUS] |= GN28L97B_STATUS_SOFT_TX_DIS;

	ret = fh_bob_write_bytes(pon, 0x00, 0x00, 0x5f, a2_lower, 500U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x00, 0x6e, 0x6f, &a2_lower[0x6e], 500U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x00, 0x72, 0x73, &a2_lower[0x72], 500U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x00, 0x76, 0x7a, &a2_lower[0x76], 500U);
	if (ret)
		return ret;

	/* 5. Program Page 0x80 control regs 0x80..0xEE (keep 0xB7 |= BIT(0)) */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80);
	if (ret)
		return ret;
	for (reg = 0x80; reg <= 0xee; reg++) {
		u8 byte = pay[FH_BOB_PAY_LUT0 + (reg - 0x80)];

		if (reg == 0xb7)
			byte |= BIT(0);
		ret = bob_i2c_write_u8(pon, (u8)reg, byte);
		if (ret)
			return ret;
		if (reg == 0xb7)
			msleep(10);
		else
			usleep_range(500U, 700U);
	}

	/* 6. Post-init UX3361 errata (OEM rcS2): Page 0x80 reg 0xA4 toggle */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x80);
	if (ret)
		return ret;
	(void)bob_i2c_read_u8(pon, 0xa4, &v);
	ret = bob_i2c_write_u8(pon, 0xa4, 0x12);
	if (ret)
		return ret;
	ret = bob_i2c_write_u8(pon, 0xa4, 0x02);
	if (ret)
		return ret;

	/* 7. Restore Page 0x00 and guarantee Soft TX Disable remains ON */
	return fh_bob_write_eye_safe_soft_tx_dis(pon);
}

static int fh_bob_program_gn28l95(struct bcm6856_pon_dev *pon)
{
	static const u8 extra_lower_regs[] = { 0x6f, 0x72, 0x73, 0x78, 0x79 };
	const u8 *pay = pon->bob.cal.fh_payload;
	size_t i;
	int ret;

	/* 1. Wait for Semtech GN28L95 DDMI ready (Page 0x02[0xC7] & BIT(1)) */
	(void)fh_bob_poll_ddmi_ready(pon, 0x02, 0xc7, BIT(1));

	/* 2. Program LUT Pages 0x04, 0x05, 0x06 (0x80..0xFF) */
	ret = fh_bob_write_bytes(pon, 0x04, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT1, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x05, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT2, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x06, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT3, 200U);
	if (ret)
		return ret;

	/* 3. Program Page 0x02 (0x80..0x87 and 0x89..0xFF, skipping commit 0x88) */
	ret = fh_bob_write_bytes(pon, 0x02, 0x80, 0x87,
				 pay + FH_BOB_PAY_LUT0, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x02, 0x89, 0xff,
				 pay + FH_BOB_PAY_LUT0 + (0x89 - 0x80), 200U);
	if (ret)
		return ret;
	usleep_range(1000U, 1500U);

	/* 4. Program Lower A2h thresholds (0x00..0x5F) & writable control regs */
	ret = fh_bob_write_bytes(pon, 0x00, 0x00, 0x5f,
				 pay + FH_BOB_PAY_A2_LOWER, 200U);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(extra_lower_regs); i++) {
		u8 reg = extra_lower_regs[i];

		ret = bob_i2c_write_u8(pon, reg,
				       pay[FH_BOB_PAY_A2_LOWER + reg]);
		if (ret)
			return ret;
	}
	usleep_range(1000U, 1500U);

	/* Eye-safety: keep Soft TX Disable asserted before & after commit */
	ret = fh_bob_write_eye_safe_soft_tx_dis(pon);
	if (ret)
		return ret;

	/* 5. Commit LUTs via Page 0x02[0x88] = 0x6A */
	ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x02);
	if (ret)
		return ret;
	ret = bob_i2c_write_u8(pon, 0x88, GN28L97B_P81_COMMIT_VAL);
	if (ret)
		return ret;
	msleep(50);

	return fh_bob_write_eye_safe_soft_tx_dis(pon);
}

static int fh_bob_program_gn25l96(struct bcm6856_pon_dev *pon)
{
	const u8 *pay = pon->bob.cal.fh_payload;
	int pass, ret;

	/* 1. Program LUT Pages 0x04, 0x05, 0x06 */
	ret = fh_bob_write_bytes(pon, 0x04, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT1, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x05, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT2, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x06, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT3, 200U);
	if (ret)
		return ret;

	/*
	 * 2. OEM double-pass write loop for Page 0x00 + Page 0x02 + commit
	 *    (0x90 = 0x6A, 0xC2 = 0x03), keeping Soft TX Disable asserted.
	 */
	for (pass = 0; pass < 2; pass++) {
		ret = fh_bob_write_bytes(pon, 0x00, 0x00, 0x5f,
					 pay + FH_BOB_PAY_A2_LOWER, 200U);
		if (ret)
			return ret;
		ret = fh_bob_write_bytes(pon, 0x00, 0x6f, 0x7a,
					 pay + FH_BOB_PAY_A2_LOWER + 0x6f, 200U);
		if (ret)
			return ret;
		ret = fh_bob_write_bytes(pon, 0x00, 0x80, 0xff,
					 pay + FH_BOB_PAY_A2_P00, 200U);
		if (ret)
			return ret;

		/* Page 0x02 control regs (skipping commit regs 0x90 & 0xC2) */
		ret = fh_bob_write_bytes(pon, 0x02, 0x80, 0x8f,
					 pay + FH_BOB_PAY_LUT0, 200U);
		if (ret)
			return ret;
		ret = fh_bob_write_bytes(pon, 0x02, 0x91, 0xc1,
					 pay + FH_BOB_PAY_LUT0 + (0x91 - 0x80),
					 200U);
		if (ret)
			return ret;
		ret = fh_bob_write_bytes(pon, 0x02, 0xc3, 0xff,
					 pay + FH_BOB_PAY_LUT0 + (0xc3 - 0x80),
					 200U);
		if (ret)
			return ret;

		ret = fh_bob_write_eye_safe_soft_tx_dis(pon);
		if (ret)
			return ret;

		/* Commit via Page 0x02[0x90] = 0x6A and Page 0x02[0xC2] = 0x03 */
		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x02);
		if (ret)
			return ret;
		ret = bob_i2c_write_u8(pon, 0x90, GN28L97B_P81_COMMIT_VAL);
		if (ret)
			return ret;
		ret = bob_i2c_write_u8(pon, 0xc2, 0x03);
		if (ret)
			return ret;
		msleep(50);

		ret = fh_bob_write_eye_safe_soft_tx_dis(pon);
		if (ret)
			return ret;
	}

	return 0;
}

static int fh_bob_program_gn28l96_98(struct bcm6856_pon_dev *pon, u8 chip_id)
{
	const u8 *pay = pon->bob.cal.fh_payload;
	int ret;

	/* 1. Wait for DDMI ready (Page 0x81[0x89] & BIT(1)) */
	(void)fh_bob_poll_ddmi_ready(pon, 0x81, 0x89, BIT(1));

	/* 2. Program Pages 0x82..0x85 (128 B each) and Page 0x86 (0x80..0xBF) */
	ret = fh_bob_write_bytes(pon, 0x82, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT2, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x83, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT3, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x84, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT4, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x85, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT5, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x86, 0x80, 0xbf,
				 pay + FH_BOB_PAY_LUT6, 200U);
	if (ret)
		return ret;

	/* 3. Program Page 0x80 and Lower A2h (keep Soft TX Disable ON) */
	ret = fh_bob_write_bytes(pon, 0x80, 0x80, 0xff,
				 pay + FH_BOB_PAY_LUT0, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x00, 0x00, 0x5f,
				 pay + FH_BOB_PAY_A2_LOWER, 200U);
	if (ret)
		return ret;
	ret = fh_bob_write_bytes(pon, 0x00, 0x6f, 0x7a,
				 pay + FH_BOB_PAY_A2_LOWER + 0x6f, 200U);
	if (ret)
		return ret;
	if (chip_id == FH_BOB_CHIP_GN28L96) {
		ret = fh_bob_write_bytes(pon, 0x00, 0xf8, 0xfd,
					 pay + FH_BOB_PAY_A2_P00 + 0x78, 200U);
		if (ret)
			return ret;
	}

	/*
	 * 4. Program Page 0x81:
	 *    - GN28L98 writes all of 0x80..0xFF (including 0x88..0x8D).
	 *    - GN28L96 skips commit/status window 0x88..0x8D until step 5.
	 */
	if (chip_id == FH_BOB_CHIP_GN28L98) {
		ret = fh_bob_write_bytes(pon, 0x81, 0x80, 0xff,
					 pay + FH_BOB_PAY_LUT1, 200U);
		if (ret)
			return ret;
	} else {
		ret = fh_bob_write_bytes(pon, 0x81, 0x80, 0x87,
					 pay + FH_BOB_PAY_LUT1, 200U);
		if (ret)
			return ret;
		ret = fh_bob_write_bytes(pon, 0x81, 0x8e, 0xff,
					 pay + FH_BOB_PAY_LUT1 + (0x8e - 0x80),
					 200U);
		if (ret)
			return ret;
	}

	ret = fh_bob_write_eye_safe_soft_tx_dis(pon);
	if (ret)
		return ret;

	/* 5. Commit GN28L96 via Page 0x81[0x88] = 0x6A, then Page 0x81[0x8D] = 0x00 */
	if (chip_id == FH_BOB_CHIP_GN28L96) {
		ret = bob_i2c_write_u8(pon, GN28L97B_REG_PAGE_SEL, 0x81);
		if (ret)
			return ret;
		ret = bob_i2c_write_u8(pon, GN28L97B_P81_REG_COMMIT,
				       GN28L97B_P81_COMMIT_VAL);
		if (ret)
			return ret;
		msleep(50);
		ret = bob_i2c_write_u8(pon, GN28L97B_P81_REG_PREP, 0x00);
		if (ret)
			return ret;
		msleep(10);
	}

	return fh_bob_write_eye_safe_soft_tx_dis(pon);
}

static int fh_bob_program_calibration_tables(struct bcm6856_pon_dev *pon,
					     u8 chip_id)
{
	int ret;

	if (!pon->bob.cal.valid || pon->bob.cal.fmt != BCM6856_CAL_FMT_FH_BINARY)
		return -EINVAL;

	switch (chip_id) {
	case FH_BOB_CHIP_UX3361:
		ret = fh_bob_program_ux3361(pon);
		break;
	case FH_BOB_CHIP_GN28L95:
		ret = fh_bob_program_gn28l95(pon);
		break;
	case FH_BOB_CHIP_GN25L96:
		ret = fh_bob_program_gn25l96(pon);
		break;
	case FH_BOB_CHIP_GN28L96:
	case FH_BOB_CHIP_GN28L98:
		ret = fh_bob_program_gn28l96_98(pon, chip_id);
		break;
	default:
		dev_err(pon->dev,
			"unsupported FiberHome BoB chip_id 0x%02x (%s); refusing upload\n",
			chip_id, bcm6856_pon_fh_chip_name(chip_id));
		return -EOPNOTSUPP;
	}

	if (!ret)
		pon->bob.init_loaded = true;
	return ret;
}

static int bob_resolve_dt_gpio_pin(struct device_node *np, const char *prop,
				   u32 *pin_out)
{
	struct of_phandle_args args;
	u32 reg = 0, bank = 0;
	int ret;

	if (!np || !prop || !pin_out)
		return -EINVAL;

	ret = of_parse_phandle_with_args(np, prop, "#gpio-cells", 0, &args);
	if (ret)
		return ret;
	if (args.args_count < 1) {
		of_node_put(args.np);
		return -EINVAL;
	}

	/* BCM6856 GPIO banks live at reg 0x500 (0..31), 0x504 (32..63), 0x508 (64..79) */
	if (!of_property_read_u32(args.np, "reg", &reg) &&
	    reg >= 0x500U && reg <= 0x50cU && ((reg - 0x500U) & 3U) == 0U)
		bank = (reg - 0x500U) / 4U;

	*pin_out = bank * 32U + args.args[0];
	of_node_put(args.np);
	return 0;
}

static bool bob_chiptype_looks_fiberhome(const char *chip)
{
	if (!chip || !chip[0])
		return false;
	return (strstr(chip, "UX33") || strstr(chip, "ux33") ||
		strstr(chip, "28L95") || strstr(chip, "25L96") ||
		strstr(chip, "28L96") || strstr(chip, "28L98") ||
		strstr(chip, "FH_BOSA"));
}

static int bob_set_pinmux(struct bcm6856_pon_dev *pon, u32 pin, u32 func)
{
	int ret = bcm6856_xrdp_set_pinmux(pin, func);

	if (ret == -ENODEV)
		return dev_err_probe(pon->dev, -EPROBE_DEFER,
				     "waiting for xrdp pinmux (pin %u)\n", pin);
	if (ret)
		dev_err(pon->dev, "failed to mux pin %u -> func %u: %d\n",
			pin, func, ret);
	return ret;
}

int bcm6856_pon_bob_init(struct bcm6856_pon_dev *pon)
{
	struct device_node *i2c_np;
	u32 addr = GN28L97B_DEFAULT_I2C_ADDR;
	u32 gpio_pin;
	bool sfp_mode = (pon->soc && pon->soc->default_sfp_mode) ||
			of_property_read_bool(pon->dev->of_node, "brcm,sfp-mode");
	int ret;

	pon->bob.trx_type = sfp_mode ? BCM6856_TRX_SFP_SFF8472 :
				       BCM6856_TRX_GN28L97B_BOB;
	pon->bob.sfp_a0_addr = SFF8472_A0_I2C_ADDR;
	pon->bob.fh_hw_chip_id = FH_BOB_CHIP_UNKNOWN;

	/*
	 * Eye-safety init order (P0-PON-5):
	 *   1. Force WAN_TOP laser_oe=0 & FORCE_LBE=INACTIVE BEFORE touching pinmux.
	 *   2. On BCM68560: mux actual DT `los-gpios` & `tx-power-gpios` pins to GPIO
	 *      (e.g. GPIO 8/12 on TEWA-1108V, GPIO 8/9 on FiberHome HG5382A3 — never
	 *      clobber unrelated GPIOs on other boards!).
	 *      On BCM68580: NEVER clobber G3000T LED GPIOs 8/12/10/22!
	 *   3. Acquire tx-power GPIO as GPIOD_OUT_LOW BEFORE muxing LBE pin!
	 *   4. Mux LBE/rogue pins only on BCM68560 or when explicitly specified in DT.
	 */
	bcm6856_pon_serdes_set_laser_oe(pon, false);

	if (!bob_resolve_dt_gpio_pin(pon->dev->of_node,
				     "tx-power-gpios", &gpio_pin)) {
		pon->tx_power_gpio_pin = gpio_pin;
		pon->has_tx_power_gpio_pin = true;
	}

	if (!pon->soc || pon->soc->soc_id == BCM685XX_PON_SOC_6856) {
		if (!bob_resolve_dt_gpio_pin(pon->dev->of_node, "los-gpios",
					     &gpio_pin)) {
			ret = bob_set_pinmux(pon, gpio_pin,
					     BCM6856_PINMUX_FUNC_GPIO);
			if (ret)
				return ret;
		}
		if (pon->has_tx_power_gpio_pin) {
			ret = bob_set_pinmux(pon, pon->tx_power_gpio_pin,
					     BCM6856_PINMUX_FUNC_GPIO);
			if (ret)
				return ret;
		}
		if (!bob_resolve_dt_gpio_pin(pon->dev->of_node, "tx-fault-gpios",
					     &gpio_pin)) {
			ret = bob_set_pinmux(pon, gpio_pin,
					     BCM6856_PINMUX_FUNC_GPIO);
			if (ret)
				return ret;
		}
	}

	/*
	 * Acquire hardware GPIOs: request tx-power with GPIOD_ASIS so we can
	 * apply the HG5382A3 legacy-DTB polarity quirk before driving the pin,
	 * guaranteeing zero momentary TX-enable glitch on both old & new DTBs.
	 */
	pon->tx_power_gpio = devm_gpiod_get_optional(pon->dev, "tx-power",
						     GPIOD_ASIS);
	if (IS_ERR(pon->tx_power_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->tx_power_gpio),
				     "failed to acquire tx-power-gpios\n");
	if (pon->tx_power_gpio) {
		if (of_machine_is_compatible("fiberhome,hg5382a3") &&
		    !gpiod_is_active_low(pon->tx_power_gpio)) {
			pon->tx_power_invert_quirk = true;
			dev_info(pon->dev,
				 "HG5382A3 legacy DTS active-high tx-power-gpios detected; applying active-low TX_DIS polarity quirk\n");
		}
		ret = gpiod_direction_output(pon->tx_power_gpio,
					     pon->tx_power_invert_quirk ? 1 : 0);
		if (ret)
			return dev_err_probe(pon->dev, ret,
					     "failed to configure tx-power-gpios output\n");
		pon->bob.tx_power_gpio_val = false;
	}

	pon->tx_fault_gpio = devm_gpiod_get_optional(pon->dev, "tx-fault",
						     GPIOD_IN);
	if (IS_ERR(pon->tx_fault_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->tx_fault_gpio),
				     "failed to acquire tx-fault-gpios\n");

	pon->los_gpio = devm_gpiod_get_optional(pon->dev, "los", GPIOD_IN);
	if (IS_ERR(pon->los_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->los_gpio),
				     "failed to acquire los-gpios\n");

	pon->mod_def0_gpio = devm_gpiod_get_optional(pon->dev, "mod-def0",
						     GPIOD_IN);
	if (IS_ERR(pon->mod_def0_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->mod_def0_gpio),
				     "failed to acquire mod-def0-gpios\n");

	/*
	 * G3000T Optical TX Power-Down (GPIO 32, active-low): trx_fixup() sets
	 * active (physical LOW) to enable the SFF-8472 optical module power rail while
	 * TX emission remains 4-way blocked via tx-power (GPIO 52), Soft TX Dis,
	 * FORCE_LBE, and MISC_3.laser_oe=0.
	 */
	pon->tx_pwr_down_gpio = devm_gpiod_get_optional(pon->dev, "tx-pwr-down",
							GPIOD_OUT_HIGH);
	if (IS_ERR(pon->tx_pwr_down_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->tx_pwr_down_gpio),
				     "failed to acquire tx-pwr-down-gpios\n");

	pon->rogue_gpio = devm_gpiod_get_optional(pon->dev, "rogue", GPIOD_IN);
	if (IS_ERR(pon->rogue_gpio))
		return dev_err_probe(pon->dev, PTR_ERR(pon->rogue_gpio),
				     "failed to acquire rogue-gpios\n");

	if (pon->has_lbe_pin) {
		ret = bob_set_pinmux(pon, pon->lbe_pin, pon->lbe_func);
		if (ret)
			return ret;
	}

	if (pon->has_rogue_pin) {
		ret = bob_set_pinmux(pon, pon->rogue_pin, pon->rogue_func);
		if (ret)
			return ret;
	}

	/* Locate I2C0 adapter via DT phandle (defers cleanly until i2c0 probes) */
	of_property_read_u32(pon->dev->of_node, "brcm,bob-addr", &addr);
	pon->bob.addr = (u16)addr;

	i2c_np = of_parse_phandle(pon->dev->of_node, "i2c-bus", 0);
	if (!i2c_np) {
		dev_err(pon->dev, "missing DT property 'i2c-bus'\n");
		return -ENODEV;
	}
	pon->bob.adap = of_find_i2c_adapter_by_node(i2c_np);
	of_node_put(i2c_np);
	if (!pon->bob.adap)
		return dev_err_probe(pon->dev, -EPROBE_DEFER,
				     "waiting for i2c0 adapter\n");

	/*
	 * For BoB platforms, load & CRC32-verify NVMEM calibration BEFORE the
	 * first I2C access so FiberHome BOSA chips (UX3361/GN28L95/GN25L96/etc.)
	 * select BCM6856_TRX_FIBERHOME_BOB before force_laser_off() runs (never
	 * writing GN28L97B-only Page 0x80 rogue-latch registers to other chips).
	 * Hardware TX emission is ALREADY blocked via tx-power GPIO LOW + laser_oe=0.
	 */
	if (!pon_is_sfp(pon)) {
		ret = bcm6856_pon_bob_load_nvmem_cal(pon);
		if (ret) {
			i2c_put_adapter(pon->bob.adap);
			pon->bob.adap = NULL;
			return ret;
		}
		if (pon->bob.cal.fmt == BCM6856_CAL_FMT_FH_BINARY ||
		    (!pon->bob.cal.valid &&
		     bob_chiptype_looks_fiberhome(pon->factory.bob_chiptype)))
			pon->bob.trx_type = BCM6856_TRX_FIBERHOME_BOB;

		/*
		 * Semtech GN28L97B BoB (Tianyi TEWA-1108V) wires active-HIGH RX
		 * Signal Detect on both GPIO 8 and A2h[0x6E] bit 1, plus
		 * active-LOW pon_lbe_n on GPIO 22. Apply safe defaults when an
		 * older DTB omits explicit polarity flags (never overrides DT or
		 * affects FiberHome HG5382A3 / Sony NSD-G3000T).
		 */
		if (pon->bob.trx_type == BCM6856_TRX_GN28L97B_BOB) {
			if (!pon->has_dt_los_pol)
				pon->los_gpio_is_sd = true;
			if (!pon->has_dt_i2c_los_pol)
				pon->i2c_rx_los_is_sd = true;
			if (!pon->has_dt_lbe_pol)
				pon->lbe_active_low = true;
		}
	}

	/* IMMEDIATELY force laser strictly OFF before any transceiver inspection */
	bcm6856_pon_bob_force_laser_off(pon);

	if (pon_is_sfp(pon)) {
		bool mod_in = !pon->mod_def0_gpio ||
			      !!gpiod_get_value_cansleep(pon->mod_def0_gpio);

		pon->bob.sfp_mod_present = mod_in;
		if (mod_in) {
			if (!sfp_read_a0_eeprom(pon)) {
				dev_info(pon->dev,
					 "SFF-8472 optical module detected on I2C0 (0x%02x/0x%02x): vendor='%s' part='%s' rev='%s' wl=%unm ddm=%u\n",
					 pon->bob.sfp_a0_addr, pon->bob.addr,
					 pon->bob.sfp_vendor, pon->bob.sfp_part,
					 pon->bob.sfp_rev, pon->bob.sfp_wavelength_nm,
					 pon->bob.sfp_has_ddm ? 1U : 0U);
			} else {
				dev_warn(pon->dev,
					 "SFF-8472 MOD_DEF0 active but A0h EEPROM (0x%02x) read failed\n",
					 pon->bob.sfp_a0_addr);
			}
		} else {
			strscpy(pon->bob.cal.source, "sfp_absent",
				sizeof(pon->bob.cal.source));
			dev_info(pon->dev, "SFF-8472 optical module absent (MOD_DEF0 inactive); laser OFF\n");
		}
	} else if (pon_is_fh_bob(pon)) {
		u8 hw_id = fh_bob_detect_chip_id(pon);
		u8 cal_id = pon->bob.cal.fh_chip_id;
		u8 active_id;

		pon->bob.fh_hw_chip_id = hw_id;
		if (hw_id != FH_BOB_CHIP_UNKNOWN && cal_id && hw_id != cal_id) {
			pon->bob.fh_active_chip_id = hw_id;
			strscpy(pon->factory.bob_chiptype,
				bcm6856_pon_fh_chip_name(hw_id),
				sizeof(pon->factory.bob_chiptype));
			dev_err(pon->dev,
				"FiberHome BoB mismatch: hardware I2C=%s(0x%02x) vs NVMEM=%s(0x%02x); refusing upload, laser TX blocked\n",
				bcm6856_pon_fh_chip_name(hw_id), hw_id,
				bcm6856_pon_fh_chip_name(cal_id), cal_id);
		} else {
			active_id = (hw_id != FH_BOB_CHIP_UNKNOWN) ? hw_id : cal_id;
			pon->bob.fh_active_chip_id = active_id;
			if (active_id && active_id != FH_BOB_CHIP_UNKNOWN)
				strscpy(pon->factory.bob_chiptype,
					bcm6856_pon_fh_chip_name(active_id),
					sizeof(pon->factory.bob_chiptype));

			if (pon->bob.cal.valid &&
			    active_id && active_id != FH_BOB_CHIP_UNKNOWN) {
				if (fh_bob_is_already_calibrated(pon, active_id)) {
					pon->bob.calibrated = true;
					dev_info(pon->dev,
						 "FiberHome %s (0x%02x) already calibrated (temp=%d mC vcc=%u uV); skipping reset\n",
						 bcm6856_pon_fh_chip_name(active_id),
						 active_id, pon->bob.temp_mc,
						 pon->bob.vcc_uv);
				} else {
					dev_info(pon->dev,
						 "initializing FiberHome %s (hw=0x%02x cal=0x%02x) from NVMEM '%s' (crc=0x%08x)\n",
						 bcm6856_pon_fh_chip_name(active_id),
						 hw_id, cal_id,
						 pon->bob.cal.source,
						 pon->bob.cal.active_crc);
					ret = fh_bob_program_calibration_tables(pon, active_id);
					if (ret) {
						dev_err(pon->dev,
							"FiberHome %s calibration upload failed: %d\n",
							bcm6856_pon_fh_chip_name(active_id),
							ret);
					} else {
						bcm6856_pon_bob_force_laser_off(pon);
						if (!bcm6856_pon_bob_poll_ddm(pon) &&
						    bob_ddm_sane(&pon->bob)) {
							pon->bob.calibrated = true;
							dev_info(pon->dev,
								 "FiberHome %s calibrated & DDM verified (temp=%d mC vcc=%u uV, laser OFF)\n",
								 bcm6856_pon_fh_chip_name(active_id),
								 pon->bob.temp_mc,
								 pon->bob.vcc_uv);
						} else {
							dev_warn(pon->dev,
								 "FiberHome %s post-cal DDM check out of range (temp=%d mC vcc=%u uV)\n",
								 bcm6856_pon_fh_chip_name(active_id),
								 pon->bob.temp_mc,
								 pon->bob.vcc_uv);
						}
					}
				}
			}
		}
	} else {
		/* Program GN28L97B only if NVMEM cal is valid and chip is uncalibrated */
		if (pon->bob.cal.valid) {
			if (bob_is_already_calibrated(pon)) {
				pon->bob.calibrated = true;
				dev_info(pon->dev,
					 "GN28L97B already calibrated (temp=%d mC vcc=%u uV); skipping reset\n",
					 pon->bob.temp_mc, pon->bob.vcc_uv);
			} else {
				dev_info(pon->dev,
					 "initializing GN28L97B from NVMEM '%s' calibration (crc=0x%08x)\n",
					 pon->bob.cal.source, pon->bob.cal.active_crc);
				ret = bob_program_calibration_tables(pon);
				if (ret) {
					dev_err(pon->dev,
						"GN28L97B calibration upload failed: %d\n",
						ret);
				} else {
					/* Enforce laser OFF again immediately after commit */
					bcm6856_pon_bob_force_laser_off(pon);
					if (!bcm6856_pon_bob_poll_ddm(pon) &&
					    bob_ddm_sane(&pon->bob)) {
						pon->bob.calibrated = true;
						dev_info(pon->dev,
							 "GN28L97B calibrated & DDM verified (temp=%d mC vcc=%u uV, laser OFF)\n",
							 pon->bob.temp_mc,
							 pon->bob.vcc_uv);
					} else {
						dev_warn(pon->dev,
							 "GN28L97B post-cal DDM check out of range (temp=%d mC vcc=%u uV)\n",
							 pon->bob.temp_mc,
							 pon->bob.vcc_uv);
					}
				}
			}
		}
	}

	/* Final guarantee: laser strictly OFF at end of probe, inhibit mask live */
	bcm6856_pon_bob_force_laser_off(pon);
	(void)bcm6856_pon_bob_poll_ddm(pon);
	(void)bcm6856_pon_bob_check_interlocks(pon, NULL);
	return 0;
}

void bcm6856_pon_bob_remove(struct bcm6856_pon_dev *pon)
{
	pon->mac.laser_inhibit_mask |= PON_LASER_INH_SHUTDOWN |
				       PON_LASER_INH_USER_DIS;
	bcm6856_pon_bob_force_laser_off(pon);
	if (pon->tx_pwr_down_gpio)
		gpiod_set_value_cansleep(pon->tx_pwr_down_gpio, 0);
	if (pon->bob.adap) {
		i2c_put_adapter(pon->bob.adap);
		pon->bob.adap = NULL;
	}
}
