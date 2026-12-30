# SPDX-License-Identifier: GPL-2.0-or-later
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=bcm6856-sys
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later

include $(INCLUDE_DIR)/package.mk

define KernelPackage/bcm6856-sys
  SUBMENU:=Other modules
  TITLE:=BCM685xx (BCM68560/BCM68580) PMC/PVT hwmon, CPUFREQ, BPCM, CCI-400 and Dying Gasp driver
  DEPENDS:=@TARGET_bcmbca
  FILES:=$(PKG_BUILD_DIR)/kmod/bcm6856_sys.ko
  AUTOLOAD:=$(call AutoLoad,50,bcm6856_sys)
endef

define KernelPackage/bcm6856-sys/description
  Pure-source GPL-2.0-or-later Linux 6.18 platform infrastructure driver for
  Broadcom BCM685xx (BCM68560_B1 and BCM68580_B0). Supports PMC v3.1 lock-free
  keyhole PVT + BIU_PLL frequency scaling/Turbo on BCM68560_B1 and PMC v2 DQM
  PVT/BPCM + Quad Brahma-B53 BIU duty-cycle CPUFREQ + UBUS4 USB/PCIe bringup
  on BCM68580_B0, plus PROCMON SSBM telemetry, CCI-400 S3 cache coherency,
  reset reason, and Dying Gasp (GIC_SPI 29) brownout protection.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/kmod
	$(CP) ./kmod/. $(PKG_BUILD_DIR)/kmod/
endef

define Build/Compile
	+$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/kmod" modules
endef

$(eval $(call KernelPackage,bcm6856-sys))
