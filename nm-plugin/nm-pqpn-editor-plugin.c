/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * NetworkManager NMVpnEditorPlugin for PQPN.
 *
 * Kept intentionally free of GTK linkage so libnm can load it in headless
 * tools (nmcli) as well as GTK4 (GNOME Settings) and GTK3 (nm-connection-editor).
 * The matching GTK editor shared object is dlopen()'d on demand in get_editor().
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>
#include <glib/gstdio.h>
#include <NetworkManager.h>

#include "nm-pqpn-plugin.h"

#define PQPN_TYPE_EDITOR_PLUGIN (pqpn_editor_plugin_get_type())
G_DECLARE_FINAL_TYPE(PqpnEditorPlugin, pqpn_editor_plugin, PQPN, EDITOR_PLUGIN, GObject)

struct _PqpnEditorPlugin {
    GObject parent;
};

enum {
    PROP_0,
    PROP_NAME,
    PROP_DESC,
    PROP_SERVICE,
};

static void pqpn_editor_plugin_iface_init(NMVpnEditorPluginInterface *iface);

G_DEFINE_TYPE_WITH_CODE(
    PqpnEditorPlugin,
    pqpn_editor_plugin,
    G_TYPE_OBJECT,
    G_IMPLEMENT_INTERFACE(NM_TYPE_VPN_EDITOR_PLUGIN, pqpn_editor_plugin_iface_init))

static guint32
get_capabilities(NMVpnEditorPlugin *plugin)
{
    return NM_VPN_EDITOR_PLUGIN_CAPABILITY_IMPORT | NM_VPN_EDITOR_PLUGIN_CAPABILITY_EXPORT;
}

static char *
sibling_module_path(const char *filename)
{
    Dl_info info;
    if (dladdr((const void *)sibling_module_path, &info) && info.dli_fname) {
        g_autofree char *dir = g_path_get_dirname(info.dli_fname);
        return g_build_filename(dir, filename, NULL);
    }
    return g_strdup(filename);
}

static gboolean
host_uses_gtk4(void)
{
    if (dlsym(RTLD_DEFAULT, "gtk_widget_get_first_child") != NULL)
        return TRUE;
    void *h = dlopen("libgtk-4.so.1", RTLD_LAZY | RTLD_NOLOAD);
    if (h) {
        dlclose(h);
        return TRUE;
    }
    return FALSE;
}

static NMVpnEditor *
get_editor(NMVpnEditorPlugin *plugin, NMConnection *connection, GError **error)
{
    /* Detect whether the host process linked or loaded GTK4 vs GTK3. */
    const gboolean is_gtk4 = host_uses_gtk4();
    const char *so_name = is_gtk4 ? NM_PQPN_GTK4_EDITOR_SO : NM_PQPN_GTK3_EDITOR_SO;
    g_autofree char *so_path = sibling_module_path(so_name);

    void *handle = dlopen(so_path, RTLD_LAZY | RTLD_LOCAL);
    if (!handle) {
        g_set_error(error,
                    NM_CONNECTION_ERROR,
                    NM_CONNECTION_ERROR_FAILED,
                    "Failed to load PQPN %s editor (%s): %s",
                    is_gtk4 ? "GTK4" : "GTK3",
                    so_path,
                    dlerror());
        return NULL;
    }

    PqpnEditorFactoryFunc factory =
        (PqpnEditorFactoryFunc)dlsym(handle, "nm_vpn_editor_factory_pqpn");
    if (!factory) {
        g_set_error(error,
                    NM_CONNECTION_ERROR,
                    NM_CONNECTION_ERROR_FAILED,
                    "Editor module %s is missing nm_vpn_editor_factory_pqpn: %s",
                    so_path,
                    dlerror());
        return NULL;
    }

    return factory(plugin, connection, error);
}

/* Strip surrounding quotes and whitespace from a simple TOML value. */
static char *
unquote_toml_scalar(const char *raw)
{
    g_autofree char *s = g_strdup(raw);
    g_strstrip(s);
    size_t len = strlen(s);
    if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
        s[len - 1] = '\0';
        return g_strcompress(s + 1);
    }
    if (len >= 2 && s[0] == '\'' && s[len - 1] == '\'') {
        s[len - 1] = '\0';
        return g_strdup(s + 1);
    }
    return g_strdup(s);
}

/* Parse a simple TOML string array `["a", "b"]` into comma-separated text. */
static char *
parse_toml_string_list(const char *raw)
{
    g_autofree char *s = g_strdup(raw);
    g_strstrip(s);
    size_t len = strlen(s);
    if (len < 2 || s[0] != '[' || s[len - 1] != ']')
        return NULL;
    s[len - 1] = '\0';

    g_auto(GStrv) parts = g_strsplit(s + 1, ",", -1);
    g_autoptr(GPtrArray) items = g_ptr_array_new_with_free_func(g_free);
    for (int i = 0; parts && parts[i]; i++) {
        char *item = unquote_toml_scalar(parts[i]);
        if (item && *item)
            g_ptr_array_add(items, item);
        else
            g_free(item);
    }
    if (items->len == 0)
        return NULL;
    g_ptr_array_add(items, NULL);
    return g_strjoinv(",", (char **)items->pdata);
}

static char *
resolve_relative(const char *val, const char *base_dir)
{
    if (!val || !*val)
        return NULL;
    if (g_path_is_absolute(val) || val[0] == '~')
        return g_strdup(val);
    return g_build_filename(base_dir, val, NULL);
}

/* Import a PQPN `.toml` client profile directly in GNOME Settings / nmcli. */
static NMConnection *
import_from_file(NMVpnEditorPlugin *plugin, const char *path, GError **error)
{
    if (!g_str_has_suffix(path, ".toml")) {
        g_set_error(error,
                    NM_CONNECTION_ERROR,
                    NM_CONNECTION_ERROR_FAILED,
                    "Not a PQPN .toml profile");
        return NULL;
    }

    g_autofree char *contents = NULL;
    if (!g_file_get_contents(path, &contents, NULL, error))
        return NULL;

    g_autofree char *base_dir = g_path_get_dirname(path);
    g_autofree char *basename = g_path_get_basename(path);
    if (g_str_has_suffix(basename, ".toml"))
        basename[strlen(basename) - 5] = '\0';

    NMConnection *connection = nm_simple_connection_new();
    NMSettingConnection *s_con = NM_SETTING_CONNECTION(nm_setting_connection_new());
    g_autofree char *con_id = g_strdup_printf("pqpn-%s", basename);
    g_object_set(s_con,
                 NM_SETTING_CONNECTION_ID, con_id,
                 NM_SETTING_CONNECTION_TYPE, NM_SETTING_VPN_SETTING_NAME,
                 NULL);
    nm_connection_add_setting(connection, NM_SETTING(s_con));

    NMSettingVpn *s_vpn = NM_SETTING_VPN(nm_setting_vpn_new());
    g_object_set(s_vpn, NM_SETTING_VPN_SERVICE_TYPE, NM_PQPN_SERVICE_TYPE, NULL);

    g_auto(GStrv) lines = g_strsplit(contents, "\n", -1);
    for (int i = 0; lines && lines[i]; i++) {
        char *line = g_strstrip(lines[i]);
        if (!*line || *line == '#')
            continue;
        /* Strip trailing comments outside quotes. */
        gboolean in_quote = FALSE;
        for (char *p = line; *p; p++) {
            if (*p == '"' && (p == line || p[-1] != '\\'))
                in_quote = !in_quote;
            else if (*p == '#' && !in_quote) {
                *p = '\0';
                break;
            }
        }
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = '\0';
        char *key = g_strstrip(line);
        char *val = g_strstrip(eq + 1);

        if (g_strcmp0(key, "server") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_GATEWAY, v);
        } else if (g_strcmp0(key, "sni") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SNI, v);
        } else if (g_strcmp0(key, "server_peer_id") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SERVER_PEER_ID, v);
        } else if (g_strcmp0(key, "identity") == 0) {
            g_autofree char *raw = unquote_toml_scalar(val);
            g_autofree char *resolved = resolve_relative(raw, base_dir);
            if (resolved)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_IDENTITY, resolved);
        } else if (g_strcmp0(key, "client_cert") == 0) {
            g_autofree char *raw = unquote_toml_scalar(val);
            g_autofree char *resolved = resolve_relative(raw, base_dir);
            if (resolved)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_CLIENT_CERT, resolved);
        } else if (g_strcmp0(key, "ca_cert") == 0) {
            g_autofree char *raw = unquote_toml_scalar(val);
            g_autofree char *resolved = resolve_relative(raw, base_dir);
            if (resolved)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_CA_CERT, resolved);
        } else if (g_strcmp0(key, "suite") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SUITE, v);
        } else if (g_strcmp0(key, "shards") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_SHARDS, v);
        } else if (g_strcmp0(key, "routes") == 0) {
            g_autofree char *v = parse_toml_string_list(val);
            if (v && *v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_ROUTES, v);
        } else if (g_strcmp0(key, "exit_node") == 0) {
            if (g_strcmp0(val, "true") == 0 || g_strcmp0(val, "false") == 0)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_EXIT_NODE,
                                             g_strcmp0(val, "true") == 0 ? "yes" : "no");
        } else if (g_strcmp0(key, "kuipa_bin") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_BIN, v);
        } else if (g_strcmp0(key, "kuipa_passphrase_file") == 0) {
            g_autofree char *raw = unquote_toml_scalar(val);
            g_autofree char *resolved = resolve_relative(raw, base_dir);
            if (resolved)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE, resolved);
        } else if (g_strcmp0(key, "kuipa_passkey_pin_file") == 0) {
            g_autofree char *raw = unquote_toml_scalar(val);
            g_autofree char *resolved = resolve_relative(raw, base_dir);
            if (resolved)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE, resolved);
        } else if (g_strcmp0(key, "kuipa_request") == 0) {
            g_autofree char *v = unquote_toml_scalar(val);
            if (*v)
                nm_setting_vpn_add_data_item(s_vpn, NM_PQPN_KEY_KUIPA_REQUEST, v);
        }
    }

    if (!nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_GATEWAY) ||
        !nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SERVER_PEER_ID)) {
        g_object_unref(s_vpn);
        g_object_unref(connection);
        g_set_error(error,
                    NM_CONNECTION_ERROR,
                    NM_CONNECTION_ERROR_FAILED,
                    "PQPN profile is missing required `server` or `server_peer_id`");
        return NULL;
    }

    nm_connection_add_setting(connection, NM_SETTING(s_vpn));
    return connection;
}

static gboolean
export_to_file(NMVpnEditorPlugin *plugin,
               const char *path,
               NMConnection *connection,
               GError **error)
{
    NMSettingVpn *s_vpn = nm_connection_get_setting_vpn(connection);
    if (!s_vpn) {
        g_set_error(error, NM_CONNECTION_ERROR, NM_CONNECTION_ERROR_FAILED, "Not a VPN connection");
        return FALSE;
    }

    GString *out = g_string_new("# Exported from NetworkManager by libnm-vpn-plugin-pqpn\n\n");
    const char *v;

    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_GATEWAY)) && *v)
        g_string_append_printf(out, "server = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SERVER_PEER_ID)) && *v)
        g_string_append_printf(out, "server_peer_id = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_IDENTITY)) && *v)
        g_string_append_printf(out, "identity = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_CLIENT_CERT)) && *v)
        g_string_append_printf(out, "client_cert = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SNI)) && *v)
        g_string_append_printf(out, "sni = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_CA_CERT)) && *v)
        g_string_append_printf(out, "ca_cert = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SUITE)) && *v)
        g_string_append_printf(out, "suite = %s\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_SHARDS)) && *v)
        g_string_append_printf(out, "shards = %s\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_ROUTES)) && *v) {
        g_auto(GStrv) parts = g_strsplit(v, ",", -1);
        g_string_append(out, "routes = [");
        gboolean first = TRUE;
        for (int i = 0; parts && parts[i]; i++) {
            char *r = g_strstrip(parts[i]);
            if (!*r)
                continue;
            if (!first)
                g_string_append(out, ", ");
            g_string_append_printf(out, "\"%s\"", r);
            first = FALSE;
        }
        g_string_append(out, "]\n");
    }
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_EXIT_NODE)) && *v)
        g_string_append_printf(out, "exit_node = %s\n", g_strcmp0(v, "yes") == 0 ? "true" : "false");
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_BIN)) && *v)
        g_string_append_printf(out, "kuipa_bin = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSPHRASE_FILE)) && *v)
        g_string_append_printf(out, "kuipa_passphrase_file = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_PASSKEY_PIN_FILE)) && *v)
        g_string_append_printf(out, "kuipa_passkey_pin_file = \"%s\"\n", v);
    if ((v = nm_setting_vpn_get_data_item(s_vpn, NM_PQPN_KEY_KUIPA_REQUEST)) && *v)
        g_string_append_printf(out, "kuipa_request = \"%s\"\n", v);

    gboolean ok = g_file_set_contents(path, out->str, (gssize)out->len, error);
    g_string_free(out, TRUE);
    return ok;
}

static char *
get_suggested_filename(NMVpnEditorPlugin *plugin, NMConnection *connection)
{
    const char *id = nm_connection_get_id(connection);
    return g_strdup_printf("%s.toml", (id && *id) ? id : "pqpn");
}

static void
pqpn_editor_plugin_iface_init(NMVpnEditorPluginInterface *iface)
{
    iface->get_editor = get_editor;
    iface->get_capabilities = get_capabilities;
    iface->import_from_file = import_from_file;
    iface->export_to_file = export_to_file;
    iface->get_suggested_filename = get_suggested_filename;
}

static void
get_property(GObject *object, guint prop_id, GValue *value, GParamSpec *pspec)
{
    switch (prop_id) {
    case PROP_NAME:
        g_value_set_string(value, NM_PQPN_PLUGIN_NAME);
        break;
    case PROP_DESC:
        g_value_set_string(value, NM_PQPN_PLUGIN_DESC);
        break;
    case PROP_SERVICE:
        g_value_set_string(value, NM_PQPN_SERVICE_TYPE);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
        break;
    }
}

static void
pqpn_editor_plugin_init(PqpnEditorPlugin *self)
{
}

static void
pqpn_editor_plugin_class_init(PqpnEditorPluginClass *klass)
{
    GObjectClass *object_class = G_OBJECT_CLASS(klass);
    object_class->get_property = get_property;

    g_object_class_override_property(object_class, PROP_NAME, NM_VPN_EDITOR_PLUGIN_NAME);
    g_object_class_override_property(object_class, PROP_DESC, NM_VPN_EDITOR_PLUGIN_DESCRIPTION);
    g_object_class_override_property(object_class, PROP_SERVICE, NM_VPN_EDITOR_PLUGIN_SERVICE);
}

G_MODULE_EXPORT NMVpnEditorPlugin *
nm_vpn_editor_plugin_factory(GError **error)
{
    if (error)
        g_return_val_if_fail(*error == NULL, NULL);
    return g_object_new(PQPN_TYPE_EDITOR_PLUGIN, NULL);
}
