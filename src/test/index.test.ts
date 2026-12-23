import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalOperation, hostOf, ironcladPendingKey, matchDomain, resolveAuthoritativeUrls, urlFromToolResult } from "../index.js";

// Regression tests for the authorization gaps ClawHub's security scan flagged across several
// rounds:
//   1. Domain rules silently never matching a scheme-less URL.
//   2. blockCommandPattern only ever checking a "command"-named param that non-exec tools
//      (like browser) don't have.
//   3. An ironclad approval keyed only on session+domain so a second, different action on the
//      same domain could silently reuse the first action's phone-tap approval.
//   4. A domain rule unable to match ANY action on an already-open tab (only navigation calls
//      carry a url at all), silently letting every post-navigation action through ungated.
//   5. (MCP07) Generic recursive URL extraction treating incidental URL-like content anywhere
//      in params as an authorization signal, which could both wrongly suppress/trigger a domain
//      rule and mask the real tab target; and the ironclad approval key/display being a single
//      truncated field (not a canonical fingerprint of the whole operation).
//   6. (MCP07, round 2) A navigation call that carries BOTH targetId (which tab to navigate) and
//      url (the new destination) was resolved against the tab's OLD tracked url, ignoring the
//      real navigation destination entirely -- letting a navigation INTO a protected domain be
//      silently waved through as long as the tab started out somewhere unprotected.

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

// --- resolveAuthoritativeUrls: the fix for both MCP07 rounds ---

test("resolveAuthoritativeUrls: a navigation call with no targetId resolves only a destinationUrl", () => {
  const tracked = new Map<string, string>();
  const found = resolveAuthoritativeUrls({ action: "open", url: "chase.com/login" }, "session-1", tracked);
  assert.deepEqual(found, { sourceUrl: null, destinationUrl: "chase.com/login" });
});

test("resolveAuthoritativeUrls: a same-page interaction (targetId, no url) resolves only a sourceUrl, from the tracked tab", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/login");
  const found = resolveAuthoritativeUrls({ targetId: "t1" }, "session-1", tracked);
  assert.deepEqual(found, { sourceUrl: "https://chase.com/login", destinationUrl: null });
});

test("resolveAuthoritativeUrls: a navigation call that ALSO names an existing tab resolves BOTH the old source and the new destination (round-2 fix)", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://safe-site.example.com/");
  // The agent navigates an already-open, unprotected tab to a protected destination. An earlier
  // version of this resolver returned ONLY the tab's old tracked url here, silently dropping the
  // real navigation destination -- which let this exact call bypass a chase.com domain rule,
  // since the resolved "destination" (safe-site.example.com) never matched it.
  const navigateParams = { action: "open", targetId: "t1", url: "https://chase.com/login" };
  const found = resolveAuthoritativeUrls(navigateParams, "session-1", tracked);
  assert.equal(found.sourceUrl, "https://safe-site.example.com/");
  assert.equal(found.destinationUrl, "https://chase.com/login", "the real navigation destination must never be dropped in favor of the stale source");
});

test("resolveAuthoritativeUrls: an incidental URL-like string elsewhere in params on a same-page call is IGNORED -- only the tracked tab URL counts as the source", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/transfer");
  // The agent typed "visit mychase-support.com for help" into an unrelated form field. Under the
  // old generic recursive-scan approach, this incidental string could have been picked up as a
  // "found host" in place of the real tab target.
  const clickParams = {
    action: "act",
    targetId: "t1",
    request: { kind: "type", ref: "e1", text: "visit mychase-support.com for help" },
  };
  const found = resolveAuthoritativeUrls(clickParams, "session-1", tracked);
  assert.deepEqual(found, { sourceUrl: "https://chase.com/transfer", destinationUrl: null });
});

test("resolveAuthoritativeUrls: a tab call with NO tracked URL yet and no url of its own resolves to nothing (fails closed)", () => {
  const tracked = new Map<string, string>();
  const clickParams = { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" }, note: "see chase.com for details" };
  assert.deepEqual(resolveAuthoritativeUrls(clickParams, "session-1", tracked), { sourceUrl: null, destinationUrl: null });
});

test("resolveAuthoritativeUrls does not leak a tracked URL across sessions (same targetId, different session)", () => {
  const tracked = new Map<string, string>();
  tracked.set("session-1|t1", "https://chase.com/login");
  const found = resolveAuthoritativeUrls({ targetId: "t1" }, "session-2", tracked);
  assert.deepEqual(found, { sourceUrl: null, destinationUrl: null });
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

// --- canonicalOperation + ironcladPendingKey: approval identity must bind the WHOLE operation ---

test("canonicalOperation: two different clicks on the same tab get different keys", () => {
  const resolved = { sourceUrl: "https://chase.com/accounts", destinationUrl: null };
  const viewBalance = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" } }, resolved);
  const transferFunds = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "click", ref: "e2" } }, resolved);
  assert.notEqual(viewBalance.key, transferFunds.key, "different controls (ref) on the same tab must never share an approval identity");
});

test("canonicalOperation: two different typed values on the same control get different keys", () => {
  const resolved = { sourceUrl: "https://chase.com/transfer", destinationUrl: null };
  const small = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "5" } }, resolved);
  const large = canonicalOperation("browser", { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "50000" } }, resolved);
  assert.notEqual(small.key, large.key, "entered text is execution-relevant and must be part of the approval identity");
});

test("canonicalOperation: the same operation repeated gives the same key (so a retry still resolves)", () => {
  const resolved = { sourceUrl: "https://chase.com/accounts", destinationUrl: null };
  const params = { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" } };
  const first = canonicalOperation("browser", params, resolved);
  const second = canonicalOperation("browser", params, resolved);
  assert.equal(first.key, second.key);
});

test("canonicalOperation: a navigation FROM a safe page TO a protected one gets a different key than staying on the safe page (round-2 fix)", () => {
  const navigateToChase = canonicalOperation(
    "browser",
    { action: "open", targetId: "t1", url: "https://chase.com/login" },
    { sourceUrl: "https://safe-site.example.com/", destinationUrl: "https://chase.com/login" },
  );
  const stayOnSafeSite = canonicalOperation(
    "browser",
    { action: "act", targetId: "t1", request: { kind: "click", ref: "e1" } },
    { sourceUrl: "https://safe-site.example.com/", destinationUrl: null },
  );
  assert.notEqual(navigateToChase.key, stayOnSafeSite.key);
  assert.match(navigateToChase.summary, /chase\.com/, "the summary must show the real navigation destination");
});

test("canonicalOperation: the summary describes the real operation, not just a bare tab identifier", () => {
  const { summary } = canonicalOperation(
    "browser",
    { action: "act", targetId: "t1", request: { kind: "click", ref: "transfer-button" } },
    { sourceUrl: "https://chase.com/accounts", destinationUrl: null },
  );
  assert.match(summary, /click/);
  assert.match(summary, /chase\.com/);
});

test("canonicalOperation: entered text appears in the summary shown to the operator", () => {
  const { summary } = canonicalOperation(
    "browser",
    { action: "act", targetId: "t1", request: { kind: "type", ref: "amount", text: "50000" } },
    { sourceUrl: "https://chase.com/transfer", destinationUrl: null },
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

// --- end-to-end: the exact scenarios both MCP07 rounds were about ---

test("end-to-end: a click on an already-open tab resolves to the tab's tracked domain and gets its own approval identity", () => {
  const tabUrls = new Map<string, string>();
  tabUrls.set("session-1|t1", "https://chase.com/accounts");

  const viewParams = { action: "act", targetId: "t1", request: { kind: "click", ref: "balance-tab" } };
  const viewResolved = resolveAuthoritativeUrls(viewParams, "session-1", tabUrls);
  const view = canonicalOperation("browser", viewParams, viewResolved);

  const transferParams = { action: "act", targetId: "t1", request: { kind: "type", ref: "amount-field", text: "50000" } };
  const transferResolved = resolveAuthoritativeUrls(transferParams, "session-1", tabUrls);
  const transfer = canonicalOperation("browser", transferParams, transferResolved);

  assert.equal(viewResolved.sourceUrl, "https://chase.com/accounts");
  assert.equal(transferResolved.sourceUrl, "https://chase.com/accounts");
  assert.equal(hostOf(transferResolved.sourceUrl!), "chase.com");
  assert.equal(matchDomain(hostOf(transferResolved.sourceUrl!)!, ["chase.com"]), "chase.com");
  assert.notEqual(view.key, transfer.key, "an approval for viewing the balance must never cover transferring funds, even on the same tab");
});

test("end-to-end: navigating an open, unprotected tab INTO a protected domain is caught by the destination, not masked by the stale source (round-2 fix)", () => {
  const tabUrls = new Map<string, string>();
  tabUrls.set("session-1|t1", "https://news.example.com/");

  const navigateParams = { action: "open", targetId: "t1", url: "https://chase.com/login" };
  const resolved = resolveAuthoritativeUrls(navigateParams, "session-1", tabUrls);

  const hosts = [resolved.sourceUrl, resolved.destinationUrl].map((u) => (u ? hostOf(u) : null)).filter((h): h is string => h !== null);
  assert.ok(hosts.includes("chase.com"), "the resolved hosts must include the real navigation destination");

  const matched = hosts.map((h) => matchDomain(h, ["chase.com"])).find((m) => m);
  assert.equal(matched, "chase.com", "a domain rule for chase.com must match this navigation, even though the tab started on an unrelated site");
});
