import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalOperation, hostOf, ironcladPendingKey, matchDomain, resolveAuthoritativeUrl, urlFromToolResult } from "../index.js";

// Regression tests for the authorization gaps ClawHub's security scan flagged across several
// rounds:
//   1. Domain rules silently never matching a scheme-less URL.
//   2. blockCommandPattern only ever checking a "command"-named param that non-exec tools
//      (like browser) don't have.
//   3. An ironclad approval keyed only on session+domain so a second, different action on the
//      same domain could silently reuse the first action's phone-tap approval.
//   4. A domain rule unable to match ANY action on an already-open tab (only navigation calls
//      carry a url at all), silently letting every post-navigation action through ungated.
//   5. (MCP07, two findings) Generic recursive URL extraction treating incidental URL-like
//      content anywhere in params as an authorization signal, which could both wrongly
//      suppress/trigger a domain rule and mask the real tab target; and the ironclad approval
//      key/display being a single truncated field (not a canonical fingerprint of the whole
//      operation), so two different operations on the same tab could collide into one approval.

test("hostOf resolves a bare domain the same as a scheme-prefixed one", () => {
  assert.equal(hostOf("chase.com/login"), "chase.com");
  assert.equal(hostOf("https://chase.com/login"), "chase.com");
});

test("matchDomain does not false-positive on a domain that merely contains the target as a substring", () => {
  assert.equal(matchDomain("notchase.com", ["chase.com"]), undefined);
  assert.equal(matchDomain("chase.com.evil-phish.net", ["chase.com"]), undefined);
});

test("matchDomain matches a real subdomain of a listed domain", () => {
  assert.equal(matchDomain("myaccounts.capitalone.com", ["capitalone.com"]), "capitalone.com");
});

// --- resolveAuthoritativeUrl: the fix for MCP07 finding #2 (incidental URL-like params) ---

test("resolveAuthoritativeUrl: a navigation call (no targetId) uses its own top-level url field", () => {
  const tracked = new Map<string, string>();
  assert.equal(resolveAuthoritativeUrl({ action: "open", url: "chase.com/login" }, "session-1", tracked), "chase.com/login");
});

test("resolveAuthoritativeUrl: a call naming an existing tab is resolved from the tracked tab URL, not its own params", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/login");
  const found = resolveAuthoritativeUrl({ targetId: "t1" }, "session-1", tracked);
  assert.equal(found, "https://chase.com/login");
});

test("resolveAuthoritativeUrl: an incidental URL-like string elsewhere in params on a tab call is IGNORED -- only the tracked tab URL counts", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/transfer");
  // The agent typed "visit mychase-support.com for help" into an unrelated form field. Under the
  // old generic recursive-scan approach, this incidental string could have been picked up as a
  // "found host" and matched (or failed to match) a domain rule in place of the real tab target.
  const clickParams = {
    action: "act",
    targetId: "t1",
    request: { kind: "type", ref: "e1", text: "visit mychase-support.com for help" },
  };
  const found = resolveAuthoritativeUrl(clickParams, "session-1", tracked);
  assert.equal(found, "https://chase.com/transfer", "the tab's real tracked URL must win, never the incidental typed text");
});

test("resolveAuthoritativeUrl: a tab call with NO tracked URL yet resolves to null (fails closed, not 'whatever else was found')", () => {
  const tracked = new Map<string, string>();
  // Nothing tracked for t1. Even though the call carries other URL-like content, it must not be
  // substituted in -- an unresolved target on a tab call must stay unresolved.
  const clickParams = { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" }, note: "see chase.com for details" };
  assert.equal(resolveAuthoritativeUrl(clickParams, "session-1", tracked), null);
});

test("resolveAuthoritativeUrl: a tab call never falls back to this call's own top-level url even if present", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/accounts");
  // Contrived shape: a tab call that also happens to carry a top-level url field unrelated to
  // the real tab target (e.g. a stray field from a different code path). The tracked tab URL is
  // still the only authority once targetId is present.
  const clickParams = { targetId: "t1", url: "https://totally-unrelated.example.com" };
  assert.equal(resolveAuthoritativeUrl(clickParams, "session-1", tracked), "https://chase.com/accounts");
});

test("resolveAuthoritativeUrl does not leak a tracked URL across sessions (same targetId, different session)", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/login");
  assert.equal(resolveAuthoritativeUrl({ targetId: "t1" }, "session-2", tracked), null);
});

// --- urlFromToolResult: populates the tab-tracking map from after_tool_call ---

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

// --- canonicalOperation + ironcladPendingKey: the fix for MCP07 finding #1 (approval reuse) ---

test("canonicalOperation: two different clicks on the same tab get different keys (the core finding)", () => {
  const tabUrl = "https://chase.com/accounts";
  const viewBalance = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" } }, tabUrl);
  const transferFunds = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "click", ref: "e2" } }, tabUrl);
  assert.notEqual(viewBalance.key, transferFunds.key, "different controls (ref) on the same tab must never share an approval identity");
});

test("canonicalOperation: two different typed values on the same control get different keys", () => {
  const url = "https://chase.com/transfer";
  const small = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "5" } }, url);
  const large = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "50000" } }, url);
  assert.notEqual(small.key, large.key, "entered text is execution-relevant and must be part of the approval identity");
});

test("canonicalOperation: the same operation repeated gives the same key (so a retry still resolves)", () => {
  const url = "https://chase.com/accounts";
  const params = { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" } };
  const first = canonicalOperation("browser", params, url);
  const second = canonicalOperation("browser", params, url);
  assert.equal(first.key, second.key);
});

test("canonicalOperation: the summary describes the real operation, not just a bare tab identifier", () => {
  const { summary } = canonicalOperation(
    "browser",
    { action: "act", targetId: "t1", request: { kind: "click", ref: "transfer-button" } },
    "https://chase.com/accounts",
  );
  assert.match(summary, /click/);
  assert.match(summary, /chase\.com/);
});

test("canonicalOperation: entered text appears in the summary shown to the operator", () => {
  const { summary } = canonicalOperation(
    "browser",
    { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "50000" } },
    "https://chase.com/transfer",
  );
  assert.match(summary, /50000/);
});

test("ironcladPendingKey gives two different canonical operations different keys", () => {
  const openKey = ironcladPendingKey("session-1", "canonical-key-open");
  const transferKey = ironcladPendingKey("session-1", "canonical-key-transfer");
  assert.notEqual(openKey, transferKey);
});

test("ironcladPendingKey gives the same canonical key the same mapped key (so a retry of the same call still resolves)", () => {
  const first = ironcladPendingKey("session-1", "canonical-key-open");
  const second = ironcladPendingKey("session-1", "canonical-key-open");
  assert.equal(first, second);
});

test("ironcladPendingKey scopes separately per session", () => {
  const sessionA = ironcladPendingKey("session-a", "canonical-key-open");
  const sessionB = ironcladPendingKey("session-b", "canonical-key-open");
  assert.notEqual(sessionA, sessionB);
});

// --- end-to-end: the exact scenario both MCP07 findings were about ---

test("end-to-end: a click on an already-open tab resolves to the tab's tracked domain and gets its own approval identity", () => {
  const tabUrls = new Map<string, string>();
  // Simulates the after_tool_call handler recording where tab t1 is, after a navigate.
  tabUrls.set("session-1|t1", "https://chase.com/accounts");

  // An earlier, already-approved operation on this tab: viewing the balance.
  const viewParams = { action: "act", targetId: "t1", request: { kind: "click", ref: "balance-tab" } };
  const viewUrl = resolveAuthoritativeUrl(viewParams, "session-1", tabUrls);
  const view = canonicalOperation("browser", viewParams, viewUrl);

  // A later, different, much riskier operation on the SAME tab: clicking transfer and typing an
  // amount. Must resolve to the same real domain, but a DISTINCT approval identity.
  const transferParams = { action: "act", targetId: "t1", request: { kind: "type", ref: "amount-field", text: "50000" } };
  const transferUrl = resolveAuthoritativeUrl(transferParams, "session-1", tabUrls);
  const transfer = canonicalOperation("browser", transferParams, transferUrl);

  assert.equal(viewUrl, "https://chase.com/accounts");
  assert.equal(transferUrl, "https://chase.com/accounts");
  assert.equal(hostOf(transferUrl!), "chase.com");
  assert.equal(matchDomain(hostOf(transferUrl!)!, ["chase.com"]), "chase.com");
  assert.notEqual(view.key, transfer.key, "an approval for viewing the balance must never cover transferring funds, even on the same tab");

  const viewMapKey = ironcladPendingKey("session-1", view.key);
  const transferMapKey = ironcladPendingKey("session-1", transfer.key);
  assert.notEqual(viewMapKey, transferMapKey);
});
