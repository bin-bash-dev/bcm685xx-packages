# SPDX-License-Identifier: GPL-2.0-or-later
#
# Broadcom BCM685xx SoC PVT & Optical BOSA temperature row for LuCI Status Overview.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bcm685xx-status-temp
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=BCM685xx Open SoC Enablement Stack

LUCI_TITLE:=BCM685xx SoC & Optical BOSA temperature row for LuCI Status Overview
LUCI_DESCRIPTION:=Inserts a sleek, compact Broadcom BCM685xx SoC PVT & Optical \
  transceiver (BOSA / SFF-8472) temperature row into LuCI Status Overview via the \
  luci.bcm685xx-status-temp ubus RPC, without modifying feeds/luci.
LUCI_DEPENDS:=@TARGET_bcmbca +luci-base +luci-mod-status +rpcd-mod-ucode +ucode-mod-fs
LUCI_PKGARCH:=all
LUCI_MAINTAINER:=BCM685xx Open SoC Enablement Stack

define Package/luci-app-bcm685xx-status-temp/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
}
exit 0
endef

define Package/luci-app-bcm685xx-status-temp/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
}
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
