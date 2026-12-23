import { test } from "node:test";
import assert from "node:assert/strict";
import { failureAdvice } from "../lib/notice.js";

test("a refused token points at getting a new token and editing the profile", () => {
  const n = failureAdvice("Gateway rejected access token");
  assert.match(n.advice, /new browser token/);
  assert.equal(n.action, "profile");
});

test("certificate mismatch warns instead of suggesting a retry", () => {
  assert.match(failureAdvice("TLS certificate mismatch (possible CDN/MITM termination)").advice, /Do not continue/);
});

test("proxy conflict has no profile action; unknown errors have no advice", () => {
  assert.equal(failureAdvice("Browser proxy is controlled by another setting or extension").action, null);
  assert.equal(failureAdvice("something odd"), null);
  assert.equal(failureAdvice(undefined), null);
});

test("an unreachable gateway is told apart from a token problem", () => {
  assert.match(failureAdvice("Gateway status probe failed (502)").advice, /did not answer/);
  assert.match(failureAdvice("TypeError: Failed to fetch").advice, /did not answer/);
});
