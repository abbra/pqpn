// Feature flags for optional extension-native apps.
// Overwritten by browser/build.sh when staging with --apps.

export const ENABLED_APPS = Object.freeze({
  ipa: true,
  ldap: true,
  ssh: true,
  mgmt: true,
  screenshare: true,
});

export function hasAnyNativeApp() {
  return Boolean(
    ENABLED_APPS.ipa ||
    ENABLED_APPS.ldap ||
    ENABLED_APPS.ssh ||
    ENABLED_APPS.mgmt ||
    ENABLED_APPS.screenshare,
  );
}

export function applyAppVisibility(root = globalThis.document) {
  if (!root?.querySelectorAll) return;
  for (const el of root.querySelectorAll("[data-app]")) {
    const app = el.getAttribute("data-app");
    if (app && !ENABLED_APPS[app]) {
      el.hidden = true;
    }
  }
  const ctx = new URLSearchParams(globalThis.location?.search ?? "").get("ctx")?.trim();
  if (ctx) {
    for (const link of root.querySelectorAll("a.nav-link[href]")) {
      const href = link.getAttribute("href");
      if (href && !href.includes("ctx=")) {
        const sep = href.includes("?") ? "&" : "?";
        link.setAttribute("href", `${href}${sep}ctx=${encodeURIComponent(ctx)}`);
      }
    }
  }
}
