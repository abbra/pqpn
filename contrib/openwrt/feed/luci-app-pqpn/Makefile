include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-pqpn
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later
PKG_MAINTAINER:=PQPN Project

PKGARCH:=all

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-pqpn
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for PQPN post-quantum VPN
  DEPENDS:=+pqpn +luci-base +rpcd +rpcd-mod-file
endef

define Package/luci-app-pqpn/description
  Web management interface for PQPN gateway and client on OpenWrt.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	true
endef

define Package/luci-app-pqpn/install
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-pqpn.json $(1)/usr/share/luci/menu.d/luci-app-pqpn.json
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-pqpn.json $(1)/usr/share/rpcd/acl.d/luci-app-pqpn.json
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./root/usr/libexec/rpcd/luci.pqpn $(1)/usr/libexec/rpcd/luci.pqpn
	$(INSTALL_DIR) $(1)/www/luci-static/resources/pqpn
	$(INSTALL_DATA) ./htdocs/luci-static/resources/pqpn/qrcode.js $(1)/www/luci-static/resources/pqpn/qrcode.js
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/pqpn
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/pqpn/status.js $(1)/www/luci-static/resources/view/pqpn/status.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/pqpn/gateway.js $(1)/www/luci-static/resources/view/pqpn/gateway.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/pqpn/peers.js $(1)/www/luci-static/resources/view/pqpn/peers.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/pqpn/client.js $(1)/www/luci-static/resources/view/pqpn/client.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/pqpn/logs.js $(1)/www/luci-static/resources/view/pqpn/logs.js
endef

$(eval $(call BuildPackage,luci-app-pqpn))
