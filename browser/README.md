# PQPN browser extension

Source of the PQPN extension for Chrome and Firefox. It connects the browser
directly to a PQPN gateway; no local `pqpn connect` process is needed.

- [Browser extension](../docs/src/client/browser.md): installing and using it.
- [Browser access](../docs/src/gateway/browser.md): setting up the gateway.
- [Browser extension internals](../docs/src/development/browser-extension.md):
  architecture, files, building with selected apps, demo.

## Quick start for development

```sh
./browser/demo.sh --firefox --allow-loopback --admin   # demo gateway and Firefox
./browser/run-firefox.sh                               # Firefox only, clean profile
```

In Chrome, load this directory at `chrome://extensions` → **Developer mode** →
**Load unpacked**.

The tests are `background.test.cjs` and `tests/`; run them with `node --test`.
