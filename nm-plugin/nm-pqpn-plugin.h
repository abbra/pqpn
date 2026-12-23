/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NM_PQPN_PLUGIN_H
#define NM_PQPN_PLUGIN_H

#include <NetworkManager.h>

#define NM_PQPN_SERVICE_TYPE   "org.freedesktop.NetworkManager.pqpn"
#define NM_PQPN_PLUGIN_NAME    "PQPN"
#define NM_PQPN_PLUGIN_DESC    "Post-quantum VPN over HTTPS/2 (ML-KEM + ML-DSA)"

/* vpn.data keys — must match crates/pqpn-cli/src/nm.rs */
#define NM_PQPN_KEY_CONFIG                  "config"
#define NM_PQPN_KEY_GATEWAY                 "gateway"
#define NM_PQPN_KEY_SNI                     "sni"
#define NM_PQPN_KEY_SERVER_PEER_ID          "server-peer-id"
#define NM_PQPN_KEY_IDENTITY                "identity"
#define NM_PQPN_KEY_CLIENT_CERT             "client-cert"
#define NM_PQPN_KEY_CA_CERT                 "ca-cert"
#define NM_PQPN_KEY_SUITE                   "suite"
#define NM_PQPN_KEY_SHARDS                  "shards"
#define NM_PQPN_KEY_ROUTES                  "routes"
#define NM_PQPN_KEY_EXIT_NODE               "exit-node"
#define NM_PQPN_KEY_KUIPA_BIN               "kuipa-bin"
#define NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE   "kuipa-passphrase-file"
#define NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE  "kuipa-passkey-pin-file"
#define NM_PQPN_KEY_KUIPA_REQUEST           "kuipa-request"
#define NM_PQPN_KEY_KUIPA_ASK_PASSPHRASE    "kuipa-ask-passphrase"
#define NM_PQPN_KEY_KUIPA_ASK_PASSKEY_PIN   "kuipa-ask-passkey-pin"

#define NM_PQPN_GTK4_EDITOR_SO "libnm-gtk4-vpn-plugin-pqpn-editor.so"
#define NM_PQPN_GTK3_EDITOR_SO "libnm-gtk3-vpn-plugin-pqpn-editor.so"

typedef NMVpnEditor *(*PqpnEditorFactoryFunc)(NMVpnEditorPlugin *plugin,
                                              NMConnection *connection,
                                              GError **error);

#endif /* NM_PQPN_PLUGIN_H */
