# SPDX-License-Identifier: GPL-2.0-or-later
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=bcm6856-rnr-offload
PKG_VERSION:=4.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later

include $(INCLUDE_DIR)/package.mk

define KernelPackage/bcm6856-rnr-offload
  SUBMENU:=Network Devices
  TITLE:=BCM685xx (BCM68560/BCM68580) XRDP Runner & NATC transparent flow offload driver
  DEPENDS:=@TARGET_bcmbca
  FILES:=$(PKG_BUILD_DIR)/kmod/bcm6856_natc.ko
  AUTOLOAD:=$(call AutoLoad,55,bcm6856_natc)
  KCONFIG:=CONFIG_NET_TC_SKB_EXT=y
endef

define KernelPackage/bcm6856-rnr-offload/description
  Pure-source GPL-2.0 Linux 6.18 driver exposing Broadcom BCM68560_B1 (8-core
  2-Quad) and BCM68580_B0 (16-core 4-Quad) NATC (0x82e50000) hardware flow
  engines, QM (0x82100000), FPM (0x82a00000), CNPL (0x82e48000), TCAM
  (0x82e00000), HASH (0x82e20000), SBPM, and Runner Core profiling via
  sysfs/debugfs, plus TC_SETUP_FT offload API. Zero proprietary binary blobs.
endef

define Package/bcm6856-rnr-offload
  SECTION:=net
  CATEGORY:=Network
  TITLE:=BCM685xx Runner transparent offload manager and CLI telemetry
  CONFLICTS:=autocore
  DEPENDS:=+kmod-bcm6856-rnr-offload +kmod-bcm6856-sys +i2c-tools +ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus +rpcd +rpcd-mod-ucode
endef

define Package/bcm6856-rnr-offload/description
  Clean-room UCI orchestrator, ucode CLI (bcm6856-rnr-ctl), and rpcd/ubus
  telemetry backend for BCM685xx (BCM68560_B1 & BCM68580_B0) XRDP/Runner/NATC/
  SBPM/TCAM/HASH/CNPL status and transparent hardware flow offload control.
endef

define Package/bcm6856-rnr-offload/conffiles
/etc/config/bcm6856_rnr
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/kmod $(PKG_BUILD_DIR)/runner
	$(CP) ./kmod/. $(PKG_BUILD_DIR)/kmod/
	$(CP) ./runner/. $(PKG_BUILD_DIR)/runner/
endef

define Build/Compile
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6856 asm $(PKG_BUILD_DIR)/runner/rnr_worker.S -o $(PKG_BUILD_DIR)/kmod/rnr_worker_fw.h -f c --symbol bcm6856_rnr_worker_fw
	sed -i 's|#include <stdint.h>|#include <linux/types.h>|; s|uint32_t|u32|g' $(PKG_BUILD_DIR)/kmod/rnr_worker_fw.h
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6858 asm $(PKG_BUILD_DIR)/runner/bcm6858/rnr_worker.S -o $(PKG_BUILD_DIR)/kmod/rnr_worker_fw_6858.h -f c --symbol bcm6858_rnr_worker_fw
	sed -i 's|#include <stdint.h>|#include <linux/types.h>|; s|uint32_t|u32|g' $(PKG_BUILD_DIR)/kmod/rnr_worker_fw_6858.h
	+$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/kmod" modules
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6856 asm $(PKG_BUILD_DIR)/runner/rnr_host_bridge.S -o $(PKG_BUILD_DIR)/runner/rnr_host_bridge.bin -f bin
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6856 asm $(PKG_BUILD_DIR)/runner/rnr_natc_fastpath.S -o $(PKG_BUILD_DIR)/runner/rnr_natc_fastpath.bin -f bin
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6858 asm $(PKG_BUILD_DIR)/runner/bcm6858/rnr_host_bridge.S -o $(PKG_BUILD_DIR)/runner/bcm6858/rnr_host_bridge.bin -f bin
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6858 asm $(PKG_BUILD_DIR)/runner/bcm6858/rnr_natc_fastpath.S -o $(PKG_BUILD_DIR)/runner/bcm6858/rnr_natc_fastpath.bin -f bin
	python3 $(PKG_BUILD_DIR)/runner/rnr-asm.py --arch bcm6858 asm $(PKG_BUILD_DIR)/runner/bcm6858/rnr_worker.S -o $(PKG_BUILD_DIR)/runner/bcm6858/rnr_worker.bin -f bin
endef

define Package/bcm6856-rnr-offload/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/bcm6856_rnr $(1)/etc/config/bcm6856_rnr

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/bcm6856-rnr $(1)/etc/init.d/bcm6856-rnr

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/96-bcm6856-rnr-perms $(1)/etc/uci-defaults/96-bcm6856-rnr-perms

	$(INSTALL_DIR) $(1)/usr/share/ucode/bcm6856
	$(INSTALL_DATA) ./files/usr/share/ucode/bcm6856/rnr.uc $(1)/usr/share/ucode/bcm6856/rnr.uc

	$(INSTALL_DIR) $(1)/sbin
	$(INSTALL_BIN) ./files/sbin/cpuinfo $(1)/sbin/cpuinfo

	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/bcm6856-rnr-ctl $(1)/usr/sbin/bcm6856-rnr-ctl
	$(INSTALL_BIN) ./files/usr/sbin/bcm6856-bob-init $(1)/usr/sbin/bcm6856-bob-init
	$(INSTALL_BIN) ./files/usr/sbin/bcm6856-mihomo-tune $(1)/usr/sbin/bcm6856-mihomo-tune

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_BIN) ./files/usr/share/rpcd/ucode/luci.bcm6856-rnr $(1)/usr/share/rpcd/ucode/luci.bcm6856-rnr

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/bcm6856-rnr-offload $(1)/lib/upgrade/keep.d/bcm6856-rnr-offload

	$(INSTALL_DIR) $(1)/lib/firmware/bcm6856
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/runner/rnr_host_bridge.bin $(1)/lib/firmware/bcm6856/rnr_host_bridge.bin
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/runner/rnr_natc_fastpath.bin $(1)/lib/firmware/bcm6856/rnr_natc_fastpath.bin

	$(INSTALL_DIR) $(1)/lib/firmware/bcm6858
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/runner/bcm6858/rnr_host_bridge.bin $(1)/lib/firmware/bcm6858/rnr_host_bridge.bin
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/runner/bcm6858/rnr_natc_fastpath.bin $(1)/lib/firmware/bcm6858/rnr_natc_fastpath.bin
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/runner/bcm6858/rnr_worker.bin $(1)/lib/firmware/bcm6858/rnr_worker.bin
endef

$(eval $(call KernelPackage,bcm6856-rnr-offload))
$(eval $(call BuildPackage,bcm6856-rnr-offload))
