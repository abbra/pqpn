/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * NetworkManager NMVpnEditor widget for PQPN.
 *
 * Compiled twice:
 *   - `-DPQPN_GTK4=1` -> libnm-gtk4-vpn-plugin-pqpn-editor.so (GNOME Settings)
 *   - default (GTK3)  -> libnm-gtk3-vpn-plugin-pqpn-editor.so (nm-connection-editor)
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include <gtk/gtk.h>
#include <NetworkManager.h>

#include "nm-pqpn-plugin.h"

#define PQPN_TYPE_EDITOR (pqpn_editor_get_type())
G_DECLARE_FINAL_TYPE(PqpnEditor, pqpn_editor, PQPN, EDITOR, GObject)

struct _PqpnEditor {
    GObject parent;
    GtkWidget *widget;

    GtkWidget *config_entry;
    GtkWidget *gateway_entry;
    GtkWidget *peer_id_entry;
    GtkWidget *identity_entry;
    GtkWidget *client_cert_entry;
    GtkWidget *sni_entry;
    GtkWidget *ca_cert_entry;
    GtkWidget *suite_combo;
    GtkWidget *shards_spin;
    GtkWidget *routes_entry;
    GtkWidget *exit_combo;
    GtkWidget *kuipa_bin_entry;
    GtkWidget *kuipa_passphrase_file_entry;
    GtkWidget *kuipa_passkey_pin_file_entry;
    GtkWidget *kuipa_request_entry;
    GtkWidget *kuipa_ask_passphrase_check;
    GtkWidget *kuipa_ask_passkey_pin_check;
};

static void pqpn_editor_iface_init(NMVpnEditorInterface *iface);

G_DEFINE_TYPE_WITH_CODE(
    PqpnEditor,
    pqpn_editor,
    G_TYPE_OBJECT,
    G_IMPLEMENT_INTERFACE(NM_TYPE_VPN_EDITOR, pqpn_editor_iface_init))

/* ── GTK3 / GTK4 compatibility helpers ─────────────────────────────────── */

static const char *
entry_get_text(GtkWidget *w)
{
#ifdef PQPN_GTK4
    return gtk_editable_get_text(GTK_EDITABLE(w));
#else
    return gtk_entry_get_text(GTK_ENTRY(w));
#endif
}

static void
entry_set_text(GtkWidget *w, const char *text)
{
#ifdef PQPN_GTK4
    gtk_editable_set_text(GTK_EDITABLE(w), text ? text : "");
#else
    gtk_entry_set_text(GTK_ENTRY(w), text ? text : "");
#endif
}

static GtkWidget *
make_suite_combo(void)
{
#ifdef PQPN_GTK4
    const char *const items[] = {
        "768 (ML-KEM-768 / ML-DSA-65)",
        "1024 (ML-KEM-1024 / ML-DSA-87)",
        NULL,
    };
    return gtk_drop_down_new_from_strings(items);
#else
    GtkWidget *c = gtk_combo_box_text_new();
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(c), "768", "768 (ML-KEM-768 / ML-DSA-65)");
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(c), "1024", "1024 (ML-KEM-1024 / ML-DSA-87)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(c), 0);
    return c;
#endif
}

static void
suite_combo_set(GtkWidget *w, const char *suite)
{
    guint idx = (g_strcmp0(suite, "1024") == 0) ? 1 : 0;
#ifdef PQPN_GTK4
    gtk_drop_down_set_selected(GTK_DROP_DOWN(w), idx);
#else
    gtk_combo_box_set_active(GTK_COMBO_BOX(w), (gint)idx);
#endif
}

static const char *
suite_combo_get(GtkWidget *w)
{
#ifdef PQPN_GTK4
    return gtk_drop_down_get_selected(GTK_DROP_DOWN(w)) == 1 ? "1024" : "768";
#else
    return gtk_combo_box_get_active(GTK_COMBO_BOX(w)) == 1 ? "1024" : "768";
#endif
}

static GtkWidget *
make_exit_combo(void)
{
#ifdef PQPN_GTK4
    const char *const items[] = {
        "Follow gateway and profile routes", "Use IPv4 exit node", "Do not use IPv4 exit node", NULL
    };
    return gtk_drop_down_new_from_strings(items);
#else
    GtkWidget *c = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(c), "Follow gateway and profile routes");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(c), "Use IPv4 exit node");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(c), "Do not use IPv4 exit node");
    gtk_combo_box_set_active(GTK_COMBO_BOX(c), 0);
    return c;
#endif
}

static guint
exit_combo_get(GtkWidget *w)
{
#ifdef PQPN_GTK4
    return gtk_drop_down_get_selected(GTK_DROP_DOWN(w));
#else
    return (guint)gtk_combo_box_get_active(GTK_COMBO_BOX(w));
#endif
}

static void
exit_combo_set(GtkWidget *w, guint selected)
{
#ifdef PQPN_GTK4
    gtk_drop_down_set_selected(GTK_DROP_DOWN(w), selected);
#else
    gtk_combo_box_set_active(GTK_COMBO_BOX(w), (gint)selected);
#endif
}

static gboolean
check_get_active(GtkWidget *w)
{
#ifdef PQPN_GTK4
    return gtk_check_button_get_active(GTK_CHECK_BUTTON(w));
#else
    return gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(w));
#endif
}

static void
check_set_active(GtkWidget *w, gboolean active)
{
#ifdef PQPN_GTK4
    gtk_check_button_set_active(GTK_CHECK_BUTTON(w), active);
#else
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(w), active);
#endif
}

static gboolean
is_truthy(const char *val)
{
    if (!val)
        return FALSE;
    return g_strcmp0(val, "yes") == 0 ||
           g_strcmp0(val, "true") == 0 ||
           g_strcmp0(val, "1") == 0;
}

/* ── Validation & change notification ──────────────────────────────────── */

static gboolean
is_valid_hex64(const char *s)
{
    if (!s || strlen(s) != 64)
        return FALSE;
    for (size_t i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)s[i]))
            return FALSE;
    }
    return TRUE;
}

static gboolean
check_validity(PqpnEditor *self, GError **error)
{
    const char *cfg = entry_get_text(self->config_entry);
    const char *gw = entry_get_text(self->gateway_entry);
    const char *pid = entry_get_text(self->peer_id_entry);
    const char *id = entry_get_text(self->identity_entry);

    gboolean has_cfg = cfg && *cfg;
    if (!has_cfg) {
        if (!gw || !*gw || !strchr(gw, ':')) {
            g_set_error(error,
                        NM_CONNECTION_ERROR,
                        NM_CONNECTION_ERROR_INVALID_PROPERTY,
                        "Set either a Profile (.toml) file or Gateway (host:port)");
            return FALSE;
        }
        if (!is_valid_hex64(pid)) {
            g_set_error(error,
                        NM_CONNECTION_ERROR,
                        NM_CONNECTION_ERROR_INVALID_PROPERTY,
                        "Gateway Peer ID must be a 64-character hex SHA-256 digest");
            return FALSE;
        }
        if (!id || !*id) {
            g_set_error(error,
                        NM_CONNECTION_ERROR,
                        NM_CONNECTION_ERROR_INVALID_PROPERTY,
                        "Client identity.json path is required");
            return FALSE;
        }
    } else if (pid && *pid && !is_valid_hex64(pid)) {
        g_set_error(error,
                    NM_CONNECTION_ERROR,
                    NM_CONNECTION_ERROR_INVALID_PROPERTY,
                    "Gateway Peer ID override must be 64 hex characters");
        return FALSE;
    }
    return TRUE;
}

static void
stuff_changed_cb(GObject *widget, gpointer user_data)
{
    g_signal_emit_by_name(PQPN_EDITOR(user_data), "changed");
}

#ifdef PQPN_GTK4
static void
dropdown_changed_cb(GObject *obj, GParamSpec *pspec, gpointer user_data)
{
    g_signal_emit_by_name(PQPN_EDITOR(user_data), "changed");
}
#endif

static void
add_row(GtkGrid *grid, int row, const char *label_text, GtkWidget *field)
{
    GtkWidget *label = gtk_label_new(label_text);
    gtk_widget_set_halign(label, GTK_ALIGN_END);
    gtk_widget_set_hexpand(field, TRUE);
    gtk_grid_attach(grid, label, 0, row, 1, 1);
    gtk_grid_attach(grid, field, 1, row, 1, 1);
}

static GtkWidget *
make_entry(PqpnEditor *self, const char *placeholder)
{
    GtkWidget *e = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(e), placeholder);
    g_signal_connect(e, "changed", G_CALLBACK(stuff_changed_cb), self);
    return e;
}

static GtkWidget *
make_check(PqpnEditor *self, const char *label)
{
    GtkWidget *c = gtk_check_button_new_with_label(label);
    g_signal_connect(c, "toggled", G_CALLBACK(stuff_changed_cb), self);
    return c;
}

static void
add_section_header(GtkGrid *grid, int row, const char *title)
{
    GtkWidget *label = gtk_label_new(NULL);
    g_autofree char *markup = g_markup_printf_escaped("<b>%s</b>", title);
    gtk_label_set_markup(GTK_LABEL(label), markup);
    gtk_widget_set_halign(label, GTK_ALIGN_START);
    gtk_widget_set_margin_top(label, 8);
    gtk_grid_attach(grid, label, 0, row, 2, 1);
}

static void
set_or_skip(NMSettingVpn *s_vpn, const char *key, const char *val)
{
    if (!val)
        return;
    g_autofree char *trimmed = g_strdup(val);
    g_strstrip(trimmed);
    if (*trimmed)
        nm_setting_vpn_add_data_item(s_vpn, key, trimmed);
}

/* ── NMVpnEditor interface ─────────────────────────────────────────────── */

static GObject *
get_widget(NMVpnEditor *iface)
{
    return G_OBJECT(PQPN_EDITOR(iface)->widget);
}

static gboolean
update_connection(NMVpnEditor *iface, NMConnection *connection, GError **error)
{
    PqpnEditor *self = PQPN_EDITOR(iface);
    if (!check_validity(self, error))
        return FALSE;

    NMSettingVpn *existing = nm_connection_get_setting_vpn(connection);
    NMSettingVpn *s_vpn = existing
        ? NM_SETTING_VPN(nm_setting_duplicate(NM_SETTING(existing)))
        : NM_SETTING_VPN(nm_setting_vpn_new());
    g_object_set(s_vpn, NM_SETTING_VPN_SERVICE_TYPE, NM_PQPN_SERVICE_TYPE, NULL);
    const char *edited_keys[] = {
        NM_PQPN_KEY_CONFIG, NM_PQPN_KEY_GATEWAY, NM_PQPN_KEY_SERVER_PEER_ID,
        NM_PQPN_KEY_IDENTITY, NM_PQPN_KEY_CLIENT_CERT, NM_PQPN_KEY_SNI,
        NM_PQPN_KEY_CA_CERT, NM_PQPN_KEY_SUITE, NM_PQPN_KEY_SHARDS,
        NM_PQPN_KEY_ROUTES, NM_PQPN_KEY_EXIT_NODE, NM_PQPN_KEY_KUIPA_BIN,
        NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE, NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE,
        NM_PQPN_KEY_KUIPA_REQUEST, NM_PQPN_KEY_KUIPA_ASK_PASSPHRASE,
        NM_PQPN_KEY_KUIPA_ASK_PASSKEY_PIN, NULL
    };
    for (int i = 0; edited_keys[i]; i++)
        nm_setting_vpn_remove_data_item(s_vpn, edited_keys[i]);

    set_or_skip(s_vpn, NM_PQPN_KEY_CONFIG, entry_get_text(self->config_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_GATEWAY, entry_get_text(self->gateway_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_SERVER_PEER_ID, entry_get_text(self->peer_id_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_IDENTITY, entry_get_text(self->identity_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_CLIENT_CERT, entry_get_text(self->client_cert_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_SNI, entry_get_text(self->sni_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_CA_CERT, entry_get_text(self->ca_cert_entry));

    const char *suite = suite_combo_get(self->suite_combo);
    if (g_strcmp0(suite, "1024") == 0)
        nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SUITE, "1024");

    int shards = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(self->shards_spin));
    if (shards > 1) {
        g_autofree char *s = g_strdup_printf("%d", shards);
        nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SHARDS, s);
    }

    set_or_skip(s_vpn, NM_PQPN_KEY_ROUTES, entry_get_text(self->routes_entry));
    guint exit_mode = exit_combo_get(self->exit_combo);
    if (exit_mode == 1 || exit_mode == 2)
        nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_EXIT_NODE, exit_mode == 1 ? "yes" : "no");
    set_or_skip(s_vpn, NM_PQPN_KEY_KUIPA_BIN, entry_get_text(self->kuipa_bin_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE, entry_get_text(self->kuipa_passphrase_file_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE, entry_get_text(self->kuipa_passkey_pin_file_entry));
    set_or_skip(s_vpn, NM_PQPN_KEY_KUIPA_REQUEST, entry_get_text(self->kuipa_request_entry));
    if (check_get_active(self->kuipa_ask_passphrase_check))
        nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_ASK_PASSPHRASE, "yes");
    if (check_get_active(self->kuipa_ask_passkey_pin_check))
        nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_ASK_PASSKEY_PIN, "yes");

    nm_connection_add_setting(connection, NM_SETTING(s_vpn));
    return TRUE;
}

static void
pqpn_editor_iface_init(NMVpnEditorInterface *iface)
{
    iface->get_widget = get_widget;
    iface->update_connection = update_connection;
}

static void
pqpn_editor_dispose(GObject *object)
{
    PqpnEditor *self = PQPN_EDITOR(object);
    g_clear_object(&self->widget);
    G_OBJECT_CLASS(pqpn_editor_parent_class)->dispose(object);
}

static void
pqpn_editor_init(PqpnEditor *self)
{
}

static void
pqpn_editor_class_init(PqpnEditorClass *klass)
{
    GObjectClass *object_class = G_OBJECT_CLASS(klass);
    object_class->dispose = pqpn_editor_dispose;
}

static void
init_ui(PqpnEditor *self, NMConnection *connection)
{
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);

    self->config_entry = make_entry(self, "/home/user/.config/pqpn/client.toml (optional)");
    self->gateway_entry = make_entry(self, "vpn.example.com:8444");
    self->peer_id_entry = make_entry(self, "64-hex SHA-256 gateway PeerId");
    self->identity_entry = make_entry(self, "/home/user/.config/pqpn/client/identity.json");
    self->client_cert_entry = make_entry(self, "optional ML-DSA X.509 client certificate chain PEM");
    self->sni_entry = make_entry(self, "optional (defaults to gateway host)");
    self->ca_cert_entry = make_entry(self, "optional PEM CA bundle");
    self->suite_combo = make_suite_combo();
    self->shards_spin = gtk_spin_button_new_with_range(1, 16, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(self->shards_spin), 1);
    self->routes_entry = make_entry(self, "10.100.0.0/16, 192.168.50.0/24 (optional)");
    self->exit_combo = make_exit_combo();
    self->kuipa_bin_entry = make_entry(self, "kuipa (optional binary override)");
    self->kuipa_passphrase_file_entry = make_entry(self, "optional passphrase file for sealed identity");
    self->kuipa_passkey_pin_file_entry = make_entry(self, "optional FIDO2 passkey PIN file");
    self->kuipa_request_entry = make_entry(self, "optional kuipa seal request label");
    self->kuipa_ask_passphrase_check = make_check(self, "Prompt for kuipa passphrase on connect");
    self->kuipa_ask_passkey_pin_check = make_check(self, "Prompt for FIDO2 passkey PIN on connect");

#ifdef PQPN_GTK4
    g_signal_connect(self->suite_combo, "notify::selected", G_CALLBACK(dropdown_changed_cb), self);
    g_signal_connect(self->exit_combo, "notify::selected", G_CALLBACK(dropdown_changed_cb), self);
#else
    g_signal_connect(self->suite_combo, "changed", G_CALLBACK(stuff_changed_cb), self);
    g_signal_connect(self->exit_combo, "changed", G_CALLBACK(stuff_changed_cb), self);
#endif
    g_signal_connect(self->shards_spin, "value-changed", G_CALLBACK(stuff_changed_cb), self);

    int row = 0;
    add_row(GTK_GRID(grid), row++, "Profile (.toml):", self->config_entry);
    add_row(GTK_GRID(grid), row++, "Gateway (host:port):", self->gateway_entry);
    add_row(GTK_GRID(grid), row++, "Gateway Peer ID:", self->peer_id_entry);
    add_row(GTK_GRID(grid), row++, "Identity Key:", self->identity_entry);
    add_row(GTK_GRID(grid), row++, "Client Certificate:", self->client_cert_entry);
    add_row(GTK_GRID(grid), row++, "TLS SNI:", self->sni_entry);
    add_row(GTK_GRID(grid), row++, "CA Certificate:", self->ca_cert_entry);
    add_row(GTK_GRID(grid), row++, "Cipher Suite:", self->suite_combo);
    add_row(GTK_GRID(grid), row++, "Parallel Shards:", self->shards_spin);
    add_row(GTK_GRID(grid), row++, "Extra Routes:", self->routes_entry);
    add_row(GTK_GRID(grid), row++, "IPv4 exit node:", self->exit_combo);
    add_section_header(GTK_GRID(grid), row++, "IPv6: not routed by this NetworkManager plugin");

    add_section_header(GTK_GRID(grid), row++, "FreeIPA & kuipa");
    add_row(GTK_GRID(grid), row++, "kuipa Binary:", self->kuipa_bin_entry);
    add_row(GTK_GRID(grid), row++, "Passphrase File:", self->kuipa_passphrase_file_entry);
    add_row(GTK_GRID(grid), row++, "Passkey PIN File:", self->kuipa_passkey_pin_file_entry);
    add_row(GTK_GRID(grid), row++, "Seal Request:", self->kuipa_request_entry);
    gtk_grid_attach(GTK_GRID(grid), self->kuipa_ask_passphrase_check, 1, row++, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), self->kuipa_ask_passkey_pin_check, 1, row++, 1, 1);

    /* Populate existing settings if editing an existing connection. */
    NMSettingVpn *s_vpn = connection ? nm_connection_get_setting_vpn(connection) : NULL;
    if (s_vpn) {
        entry_set_text(self->config_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_CONFIG));
        entry_set_text(self->gateway_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_GATEWAY));
        entry_set_text(self->peer_id_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SERVER_PEER_ID));
        entry_set_text(self->identity_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_IDENTITY));
        entry_set_text(self->client_cert_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_CLIENT_CERT));
        entry_set_text(self->sni_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SNI));
        entry_set_text(self->ca_cert_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_CA_CERT));
        suite_combo_set(self->suite_combo, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SUITE));
        const char *shards = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SHARDS);
        if (shards && *shards) {
            int n = atoi(shards);
            if (n >= 1 && n <= 16)
                gtk_spin_button_set_value(GTK_SPIN_BUTTON(self->shards_spin), n);
        }
        entry_set_text(self->routes_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_ROUTES));
        const char *exit_node = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_EXIT_NODE);
        exit_combo_set(self->exit_combo, g_strcmp0(exit_node, "yes") == 0 ? 1 :
                                          g_strcmp0(exit_node, "no") == 0 ? 2 : 0);
        entry_set_text(self->kuipa_bin_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_BIN));
        entry_set_text(self->kuipa_passphrase_file_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE));
        entry_set_text(self->kuipa_passkey_pin_file_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE));
        entry_set_text(self->kuipa_request_entry, nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_REQUEST));
        check_set_active(self->kuipa_ask_passphrase_check,
                         is_truthy(nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_ASK_PASSPHRASE)));
        check_set_active(self->kuipa_ask_passkey_pin_check,
                         is_truthy(nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_ASK_PASSKEY_PIN)));
    }

#ifndef PQPN_GTK4
    gtk_widget_show_all(grid);
#endif
    self->widget = g_object_ref_sink(grid);
}

G_MODULE_EXPORT NMVpnEditor *
nm_vpn_editor_factory_pqpn(NMVpnEditorPlugin *plugin,
                           NMConnection *connection,
                           GError **error)
{
    PqpnEditor *self = g_object_new(PQPN_TYPE_EDITOR, NULL);
    init_ui(self, connection);
    return NM_VPN_EDITOR(self);
}
