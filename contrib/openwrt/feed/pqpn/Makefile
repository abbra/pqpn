include $(TOPDIR)/rules.mk

PKG_NAME:=pqpn
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/pqpn
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Post-Quantum Private Network over HTTPS (gateway and client)
  URL:=https://github.com/abokovoy/pqpn
  DEPENDS:=+kmod-tun +ca-bundle
endef

define Package/pqpn/description
  PQPN is a post-quantum VPN (ML-KEM, ML-DSA, AES-256-GCM) over HTTPS/2.
  This package provides the statically linked pqpn binary, UCI configuration,
  procd service management for both gateway and client modes, and firewall
  integration for OpenWrt routers.
endef

define Package/pqpn/conffiles
/etc/config/pqpn
/etc/pqpn/
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	true
endef

define Package/pqpn/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PQPN_BIN) $(1)/usr/bin/pqpn
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/pqpn.config $(1)/etc/config/pqpn
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/pqpn.init $(1)/etc/init.d/pqpn
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/pqpn-render $(1)/usr/libexec/pqpn-render
	$(INSTALL_BIN) ./files/pqpn-lanroute $(1)/usr/libexec/pqpn-lanroute
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/99-pqpn-firewall $(1)/etc/uci-defaults/99-pqpn-firewall
endef

$(eval $(call BuildPackage,pqpn))
