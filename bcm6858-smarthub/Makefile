# SPDX-License-Identifier: GPL-2.0-or-later
include $(TOPDIR)/rules.mk

PKG_NAME:=bcm6858-smarthub
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=BCM685xx Open Source Enablement

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/bcm6858-smarthub
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=BCM68580 Pure-Rust SmartHub for Home Assistant (Matter 1.4, BLE, Z-Wave, MQTT)
  DEPENDS:=@TARGET_bcmbca +ucode +ucode-mod-fs +ucode-mod-uci
  URL:=https://github.com/project-chip/rs-matter
endef

define Package/bcm6858-smarthub/description
  Pure open-source Rust static musl daemon turning Broadcom BCM68580 / Sony NSD-G3000T into
  a Smart Home Hub for Home Assistant & Apple Home (Matter 1.4 Aggregator Bridge + BlueZ HCI
  MiBeacon/BTHome BLE gateway + ZGM130S Z-Wave 700 + Local Automation + HA MQTT Auto-Discovery).
endef

define Package/bcm6858-smarthub/conffiles
/etc/config/bcm6858_smarthub
/etc/bcm6858-smarthub/
endef

SMARTHUB_SRC_DIR:=$(CURDIR)
SMARTHUB_TARGET:=aarch64-unknown-linux-musl
SMARTHUB_BIN:=$(SMARTHUB_SRC_DIR)/target/$(SMARTHUB_TARGET)/release/bcm6858-smarthub

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
	export PATH="$(TOOLCHAIN_DIR)/bin:$(HOME)/.cargo/bin:$(PATH)"; \
	export STAGING_DIR="$(STAGING_DIR)"; \
	export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(TARGET_CC)"; \
	export CC_aarch64_unknown_linux_musl="$(TARGET_CC)"; \
	cd "$(SMARTHUB_SRC_DIR)" && \
	cargo build --release --target $(SMARTHUB_TARGET)
	$(CP) "$(SMARTHUB_BIN)" "$(PKG_BUILD_DIR)/bcm6858-smarthub"
endef

define Package/bcm6858-smarthub/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bcm6858-smarthub $(1)/usr/sbin/bcm6858-smarthub

	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/bcm6858-smarthub-genconf $(1)/usr/libexec/bcm6858-smarthub-genconf

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/bcm6858-smarthub.init $(1)/etc/init.d/bcm6858-smarthub

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/bcm6858-smarthub.hotplug $(1)/etc/hotplug.d/iface/96-bcm6858-smarthub-mdns

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/bcm6858_smarthub.config $(1)/etc/config/bcm6858_smarthub

	$(INSTALL_DIR) $(1)/etc/bcm6858-smarthub
endef

$(eval $(call BuildPackage,bcm6858-smarthub))
