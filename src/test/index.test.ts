import { test } from "node:test";
import assert from "node:assert/strict";
import { hostOf, ironcladPendingKey, matchDomain, resolveTargetUrl, urlFromToolResult, urlsInParams } from "../index.js";

// Regression tests for the authorization gaps ClawHub's security scan flagged: domain rules
// silently never matching a scheme-less URL, blockCommandPattern only ever checking a
// "command"-named param that non-exec tools (like browser) don't have, and an ironclad
// approval being keyed only on session+domain so a second, different action on the same
// domain could silently reuse the first action's phone-tap approval.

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

test("ironcladPendingKey gives two different actions on the same domain different keys", () => {
  const openKey = ironcladPendingKey("session-1", "chase.com", "open", "chase.com/login");
  const transferKey = ironcladPendingKey("session-1", "chase.com", "click", "transfer funds button");
  assert.notEqual(openKey, transferKey, "a second, different action must not reuse the first action's pending/approved record");
});

test("ironcladPendingKey gives the same action+detail on the same domain the same key (so a retry of the same call still resolves)", () => {
  const first = ironcladPendingKey("session-1", "chase.com", "open", "chase.com/login");
  const second = ironcladPendingKey("session-1", "chase.com", "open", "chase.com/login");
  assert.equal(first, second);
});

test("ironcladPendingKey scopes separately per session", () => {
  const sessionA = ironcladPendingKey("session-a", "chase.com", "open", "chase.com/login");
  const sessionB = ironcladPendingKey("session-b", "chase.com", "open", "chase.com/login");
  assert.notEqual(sessionA, sessionB);
});

// Regression tests for the "existing-tab actions" gap the scan also flagged: a click/type on an
// already-open tab carries only a targetId, no url -- so without tracking, a domain rule could
// never match the actual risky step (clicking "Transfer") after the initial navigation.

test("urlFromToolResult reads the url out of a real navigate result shape", () => {
  const result = { details: { ok: true, targetId: "B9037601B967F029677E6417578E484E", url: "https://example.com/" } };
  assert.equal(urlFromToolResult(result), "https://example.com/");
});

test("urlFromToolResult reads the url out of a real click/act result shape", () => {
  const result = { details: { ok: true, targetId: "B9037601B967F029677E6417578E484E", url: "https://www.iana.org/help/example-domains" } };
  assert.equal(urlFromToolResult(result), "https://www.iana.org/help/example-domains");
});

test("urlFromToolResult returns null when there's no details.url at all (e.g. a snapshot call)", () => {
  assert.equal(urlFromToolResult({ details: { ok: true } }), null);
  assert.equal(urlFromToolResult(null), null);
  assert.equal(urlFromToolResult("not an object"), null);
});

test("resolveTargetUrl returns null for a call with no targetId (nothing tracked yet)", () => {
  const tabUrls = new Map<string, string>();
  assert.equal(resolveTargetUrl({ action: "act" }, "session-1", tabUrls), null);
});

test("resolveTargetUrl finds a previously tracked URL for this session+tab", () => {
  const tabUrls = new Map<string, string>();
  tabUrls.set("session-1|t1", "https://chase.com/login");
  assert.equal(resolveTargetUrl({ targetId: "t1" }, "session-1", tabUrls), "https://chase.com/login");
});

test("resolveTargetUrl does not leak a tracked URL across sessions (same targetId, different session)", () => {
  const tabUrls = new Map<string, string>();
  tabUrls.set("session-1|t1", "https://chase.com/login");
  assert.equal(resolveTargetUrl({ targetId: "t1" }, "session-2", tabUrls), null);
});

test("end-to-end: a click on an already-open tab resolves to the tab's tracked domain", () => {
  const tabUrls = new Map<string, string>();
  // Simulates the after_tool_call handler recording where tab t1 is, after a navigate.
  tabUrls.set("session-1|t1", "https://chase.com/login");
  // Simulates a later before_tool_call for a click on that same tab -- no url in its own params.
  const clickParams = { action: "act", targetId: "t1", request: { kind: "click", ref: "e1", targetId: "t1" } };
  assert.deepEqual(urlsInParams(clickParams), []); // confirms the click truly carries no url itself
  const tracked = resolveTargetUrl(clickParams, "session-1", tabUrls);
  assert.equal(tracked, "https://chase.com/login");
  assert.equal(hostOf(tracked!), "chase.com");
  assert.equal(matchDomain(hostOf(tracked!)!, ["chase.com"]), "chase.com");
});
