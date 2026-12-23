import { test } from "node:test";
import assert from "node:assert/strict";
import { routeDecision } from "../lib/route.js";

const conn = (httpsOnly = true) => ({
  profile: { name: "Work", httpsOnly },
  gatewayPrefix: "https://gw.example:8444/",
});

test("web pages go through the gateway, with http upgraded when HTTPS-only", () => {
  const r = routeDecision("http://wiki.corp/x", conn());
  assert.equal(r.via, "gateway");
  assert.match(r.reason, /upgraded to https/);
  assert.doesNotMatch(routeDecision("http://wiki.corp/", conn(false)).reason, /upgraded/);
  assert.doesNotMatch(routeDecision("https://wiki.corp/", conn()).reason, /upgraded/);
});

test("direct cases name their reason", () => {
  assert.match(routeDecision("https://wiki.corp/", null).reason, /no gateway/);
  assert.match(routeDecision("about:blank", conn()).reason, /browser or extension page/);
  assert.match(routeDecision("moz-extension://x/popup.html", conn()).reason, /extension page/);
  assert.match(routeDecision("https://gw.example:8444/pqpn/v1/proxy/status", conn()).reason, /gateway itself/);
  for (const u of ["http://localhost:3000/", "https://127.0.0.1/", "http://[::1]:8080/"]) {
    assert.equal(routeDecision(u, conn()).via, "direct", u);
  }
  assert.equal(routeDecision("not a url", conn()).via, "direct");
});
