# SPDX-License-Identifier: GPL-2.0-or-later

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-bcm6858-smarthub
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_PO_VERSION:=$(PKG_VERSION)-r$(PKG_RELEASE)
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=BCM685xx Open Source Enablement

LUCI_TITLE:=LuCI BCM68580 SmartHub (Home Assistant, Matter 1.4, BLE, Z-Wave 700 & SPU-M)
LUCI_DESCRIPTION:=Open-source Smart Home Hub for Home Assistant & Apple Home (Matter 1.4 Bridge, BCM20703A2 BLE MiBeacon/BTHome gateway, ZGM130S Z-Wave 700 SerialAPI/ser2net, Local Automation, HA MQTT Auto-Discovery & BCM68580 SPU-M hardware crypto monitor).
LUCI_DEPENDS:=@TARGET_bcmbca +luci-base +luci-lib-bcm685xx-ui +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +bcm6858-smarthub
LUCI_PKGARCH:=all
CONFIG_LUCI_CSSTIDY:=

define Package/luci-app-bcm6858-smarthub/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/bcm6858-smarthub enable 2>/dev/null || true
}
exit 0
endef

define Package/luci-app-bcm6858-smarthub/postrm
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
