// Feature flags for optional extension-native apps.
// Overwritten by browser/build.sh when staging with --apps.

export const ENABLED_APPS = Object.freeze({
  ipa: true,
  ldap: true,
  ssh: true,
});

export function hasAnyNativeApp() {
  return Boolean(ENABLED_APPS.ipa || ENABLED_APPS.ldap || ENABLED_APPS.ssh);
}

export function applyAppVisibility(root = globalThis.document) {
  if (!root?.querySelectorAll) return;
  for (const el of root.querySelectorAll("[data-app]")) {
    const app = el.getAttribute("data-app");
    if (app && !ENABLED_APPS[app]) {
      el.hidden = true;
    }
  }
}
