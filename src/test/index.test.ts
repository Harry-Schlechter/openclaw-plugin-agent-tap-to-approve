import { test } from "node:test";
import assert from "node:assert/strict";
import { hostOf, matchDomain, urlsInParams } from "../index.js";

// Regression tests for the two authorization gaps ClawHub's security scan flagged in 1.0.0:
// domain rules silently never matching a scheme-less URL, and blockCommandPattern only ever
// checking a "command"-named param that non-exec tools (like browser) don't have.

test("urlsInParams finds a bare domain with no scheme (the scan's core finding)", () => {
  const found = urlsInParams({ url: "chase.com/login" });
  assert.deepEqual(found, ["chase.com/login"]);
});

test("urlsInParams still finds a scheme-prefixed URL", () => {
  const found = urlsInParams({ url: "https://chase.com/login" });
  assert.deepEqual(found, ["https://chase.com/login"]);
});

test("urlsInParams finds a bare host with no path at all", () => {
  const found = urlsInParams({ targetId: "chase.com" });
  assert.deepEqual(found, ["chase.com"]);
});

test("urlsInParams does not treat an unrelated string as a URL", () => {
  const found = urlsInParams({ action: "click", label: "submit button" });
  assert.deepEqual(found, []);
});

test("hostOf resolves a bare domain the same as a scheme-prefixed one", () => {
  assert.equal(hostOf("chase.com/login"), "chase.com");
  assert.equal(hostOf("https://chase.com/login"), "chase.com");
});

test("matchDomain: end-to-end, a scheme-less chase.com URL now matches the ironclad rule", () => {
  const hosts = urlsInParams({ url: "chase.com/login" })
    .map(hostOf)
    .filter((h): h is string => h !== null);
  assert.equal(hosts.length, 1);
  const matched = matchDomain(hosts[0], ["chase.com", "citi.com"]);
  assert.equal(matched, "chase.com");
});

test("matchDomain does not false-positive on a domain that merely contains the target as a substring", () => {
  assert.equal(matchDomain("notchase.com", ["chase.com"]), undefined);
  assert.equal(matchDomain("chase.com.evil-phish.net", ["chase.com"]), undefined);
});

test("matchDomain matches a real subdomain of a listed domain", () => {
  assert.equal(matchDomain("myaccounts.capitalone.com", ["capitalone.com"]), "capitalone.com");
});
