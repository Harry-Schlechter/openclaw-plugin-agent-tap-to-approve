// agent-tap-to-approve OpenClaw plugin: gate specific tool calls (optionally by domain) behind
// a real human's approval. Three tiers, configured per rule:
//   - blocked:  never allowed, no override.
//   - gated:    needs approval via OpenClaw's own requireApproval flow (whatever surface your
//               host uses -- chat, CLI, etc). Fine for most things; NOT a defense against a
//               hijacked agent/chat channel, since that channel can answer its own prompt.
//   - ironclad: needs a real human to tap a push notification on their phone, via
//               agent-tap-to-approve, on a channel the agent process itself never touches --
//               the real point of this whole plugin. Use this for anything where "the agent
//               could technically forge its own approval" is an unacceptable risk (financial
//               sites, real purchases, irreversible account actions).
//
// Gate coverage is only as good as the rules you write: this plugin protects exactly the tool
// names you list, nothing else. If a gated capability is also reachable through another tool
// (e.g. a raw exec/curl call reaching the same site a "browser" rule protects), write a rule for
// that tool too -- see the README's "gate every path" note.
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { RequestStore } from "agent-tap-to-approve/dist/requests.js";
import { publishApprovalRequest, publishConfirmation } from "agent-tap-to-approve/dist/ntfy.js";
import { startCallbackServer } from "agent-tap-to-approve/dist/callbackServer.js";
import { generateSigningKeyPair, randomToken } from "agent-tap-to-approve/dist/crypto.js";

type Tier = "gated" | "ironclad" | "blocked";

interface Rule {
  tool: string;
  tier: Tier;
  domains?: string[];
  blockCommandPattern?: string;
  // Matches the ROLE and ACCESSIBLE NAME of the element a browser `act` call targets (e.g.
  // "button Confirm Transfer"), not the domain it's on -- gates by what the call actually DOES
  // (sign in, transfer, check out) rather than where it happens, so it isn't vulnerable to the
  // page-location staleness that affects `domains` (see the README's "Known limit" section).
  // May be combined with `domains` on the same rule (both must match: on a protected domain AND
  // the action looks like one of the listed kinds), or used alone (matches anywhere, any site).
  actionPattern?: string;
}

interface IroncladConfig {
  ntfyTopic?: string;
  ntfyBaseUrl?: string;
  callbackPort?: number;
  callbackBaseUrl?: string;
  timeoutMs?: number;
  keysPath?: string;
}

interface PluginConfig {
  logPath?: string;
  approvalWindowMinutes?: number;
  ironclad?: IroncladConfig;
  rules?: Rule[];
}

const IRONCLAD_RETRY_SECONDS = 5;

export const hostOf = (u: string): string | null => {
  try {
    const url = new URL(u.includes("://") ? u : `https://${u}`);
    return url.hostname.toLowerCase();
  } catch {
    return null;
  }
};
export const normDomain = (d: string) => d.trim().toLowerCase().replace(/^\*?\.?/, "");
export const matchDomain = (host: string, list: string[]) => list.find((d) => host === normDomain(d) || host.endsWith(`.${normDomain(d)}`));

// JSON.stringify with object keys sorted at every level, so logically identical params produce
// an identical string regardless of what order a caller happened to build the object in.
// node:crypto's hash has no notion of "equivalent object" -- it hashes exact bytes -- so without
// this, two calls that are the same operation in every way that matters could still get
// different approval identities (or, the real risk, the reverse: a caller could construct the
// same logical params in a different key order specifically to probe whether that changes the
// identity at all, which it must not).
export function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  const keys = Object.keys(v as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify((v as Record<string, unknown>)[k])}`).join(",")}}`;
}

// Keyed on a canonical fingerprint of the WHOLE operation (see canonicalOperation below), not
// just session+domain and not a single truncated display field -- otherwise a second, different
// action on the same domain/tab (e.g. a "transfer funds" click fired while an earlier "open"
// navigation's approval is still pending, or fired right after an approved click once that
// approval is consumed) could silently ride on whatever an unrelated action's phone tap
// resolved to. Each distinct operation gets its own request and its own phone prompt describing
// exactly what it is.
export const ironcladPendingKey = (sessionKey: string, canonicalKey: string) => `${sessionKey}|${canonicalKey}`;

// Matches a bare domain/host too (e.g. "chase.com/login" or "chase.com" with no scheme),
// not just strings that already start with a scheme or "www." -- a tool's url param is not
// guaranteed to include either, and treating "no scheme" as "not a URL" let a rule's domain
// list silently never match, letting the call through completely ungated.
const BARE_HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(\/|:|\?|#|$)/i;
export function looksLikeUrlOrHost(v: string): boolean {
  const s = v.trim();
  if (/^(https?:\/\/|www\.)/i.test(s)) return true;
  return BARE_HOST_RE.test(s);
}

// Resolves the authoritative destination(s) for a tool call -- NOT a generic recursive scan of
// every string in params that happens to look like a URL. That approach let incidental URL-like
// content (a form value, a typed label, an unrelated nested field) stand in for the real
// destination, which could both wrongly match a domain rule that shouldn't apply, and mask the
// real tab target.
//
// An earlier version of this function treated `targetId` presence as proof the call was a
// same-page interaction, and in that case used ONLY the tab's tracked (pre-call) URL, ignoring
// any `url` field on the same call entirely. That was itself a bypass: a navigation call CAN
// legitimately carry both `targetId` (which existing tab to navigate) AND `url` (the new
// destination) -- e.g. "navigate this open tab to chase.com". Resolving that call's destination
// as the tab's OLD url (wherever it happened to be before) rather than the NEW url it's
// navigating to meant a navigation into a protected domain could be silently waved through as
// long as the tab started out somewhere unprotected.
//
// This resolves both pieces of context a call can carry, and a domain rule is checked against
// EACH one that's present (the caller enforces the strictest applicable requirement -- if
// either the source tab or the requested destination matches a protected domain, the rule
// applies):
//   - `destinationUrl`: this call's own top-level `url` field, when present and URL-shaped. This
//     is always a real navigation target when it appears -- never inferred from anything nested,
//     and never substituted with a tracked tab URL.
//   - `sourceUrl`: the named tab's tracked (pre-call) URL, when `targetId` is present. This is
//     the current-page context for an interaction that carries no url of its own (a click, a
//     type), and is ALSO checked for a navigation that has a `targetId`, since the source page
//     matters too (e.g. typing a destination into an address bar already on a protected page).
// If a call has a `targetId` whose URL isn't tracked yet, and no explicit `url` of its own,
// nothing is resolved (fails closed below), not "whatever else was found."
export interface ResolvedUrls {
  sourceUrl: string | null;
  destinationUrl: string | null;
}
export function resolveAuthoritativeUrls(p: Record<string, unknown>, sessionKey: string, tabUrls: Map<string, string>): ResolvedUrls {
  const targetId = p.targetId;
  const sourceUrl = typeof targetId === "string" && targetId ? (tabUrls.get(`${sessionKey}|${targetId}`) ?? null) : null;
  const url = p.url;
  const destinationUrl = typeof url === "string" && looksLikeUrlOrHost(url) ? url.trim() : null;
  return { sourceUrl, destinationUrl };
}

// Finds a tab's resulting URL from a browser tool call's result, after the fact -- the shape
// observed in practice is result.details.url (confirmed against a real navigate and a real
// click result), with the same field also appearing nested in result.content[].text JSON. Only
// details.url is relied on; the nested text copy is not parsed, since it's meant for the model,
// not this gate, and its exact embedding isn't a stable contract.
export function urlFromToolResult(result: unknown): string | null {
  if (result == null || typeof result !== "object") return null;
  const details = (result as Record<string, unknown>).details;
  if (details != null && typeof details === "object") {
    const url = (details as Record<string, unknown>).url;
    if (typeof url === "string" && looksLikeUrlOrHost(url)) return url;
  }
  return null;
}

// Extracts { ref -> {role, name} } from a browser tool result carrying a snapshot -- the shape
// returned by both `browser snapshot` and `browser navigate` (which inlines a snapshot of the
// page it lands on), confirmed in practice: `{ refs: { "e1": { role: "link", name: "Learn
// more", backendDOMNodeId: 15 } } }`. This is the SAME ref format `act` calls use in
// `request.ref`, so a ref captured from a snapshot/navigate result can be looked up when a later
// `act` call on the same tab targets it.
export function refInfoFromToolResult(result: unknown): Record<string, { role: string; name: string }> | null {
  if (result == null || typeof result !== "object") return null;
  const refs = (result as Record<string, unknown>).refs;
  if (refs == null || typeof refs !== "object") return null;
  const out: Record<string, { role: string; name: string }> = {};
  for (const [ref, info] of Object.entries(refs as Record<string, unknown>)) {
    if (info == null || typeof info !== "object") continue;
    const role = (info as Record<string, unknown>).role;
    const name = (info as Record<string, unknown>).name;
    if (typeof role === "string" && typeof name === "string") out[ref] = { role, name };
  }
  return Object.keys(out).length > 0 ? out : null;
}

// Canonical identity of an operation, used both as the ironclad approval key AND as the
// human-readable summary sent in the push notification -- the same data drives both, so the
// approval can never be bound to a looser identity than what the operator actually saw. Includes
// every execution-relevant field: the tool, the resolved destination, the nested operation kind
// (click/type/etc) and its target reference, and -- separately -- any entered text (truncated
// only for DISPLAY, never for the key itself, so two different typed values always get distinct
// keys even if their first 120 characters happen to collide).
export interface CanonicalOperation {
  key: string; // stable, used for the approval map -- never truncated
  summary: string; // human-readable, shown in the push notification
}
export function canonicalOperation(toolName: string, p: Record<string, unknown>, resolved: ResolvedUrls): CanonicalOperation {
  const action = typeof p.action === "string" ? p.action : toolName;
  const request = p.request && typeof p.request === "object" ? (p.request as Record<string, unknown>) : null;
  const kind = request && typeof request.kind === "string" ? request.kind : null;
  const ref = request && typeof request.ref === "string" ? request.ref : null;
  // Entered text (e.g. a "type" action's value) is execution-relevant and must be part of the
  // key, not just the display string -- otherwise two different typed values on the same
  // control would collapse to the same approval.
  const enteredValue =
    (typeof p.text === "string" && p.text) ||
    (typeof p.value === "string" && p.value) ||
    (request && typeof request.text === "string" && request.text) ||
    (request && typeof request.value === "string" && request.value) ||
    null;
  const command = typeof p.command === "string" ? p.command : null;
  const targetId = typeof p.targetId === "string" ? p.targetId : null;

  // The identity is a hash of toolName + the ENTIRE raw params object (stably stringified, see
  // stableStringify) + both resolved URLs -- not a hand-picked list of fields this plugin's
  // author anticipated. An earlier version of this key only included a fixed subset (action,
  // kind, ref, targetId, the resolved URLs, entered text, command): any execution-relevant
  // field outside that subset -- a tool-specific param this plugin's rules don't otherwise
  // inspect, e.g. a hypothetical request.fn on some browser tool -- could change between two
  // calls without changing the key at all, letting an approval for one operation silently cover
  // a materially different one. Hashing the whole params object closes that for good: ANY
  // change to ANY field changes the key, with no need to keep enumerating fields as new tools
  // or params get added. resolved.sourceUrl/destinationUrl are included separately since they
  // are DERIVED (from the tab cache / host lookup), not literally present in p.
  const key = crypto
    .createHash("sha256")
    .update(stableStringify({ toolName, params: p, sourceUrl: resolved.sourceUrl, destinationUrl: resolved.destinationUrl }))
    .digest("hex");

  // The summary must show the real destination, never substitute the source page for it: if
  // this call is navigating somewhere, that new destination is what the operator needs to see
  // and approve, not wherever the tab happened to be a moment ago. It must also show the actual
  // command for an exec-style call -- command is part of the approval KEY (above) but was
  // previously left out of the operator-facing summary entirely, meaning the phone/chat prompt
  // never disclosed the one field that most determines whether an exec call is safe.
  //
  // Security-critical values (entered text, exec commands) are shown in FULL, never silently
  // truncated: a truncated display let an operator approve based on a prefix that looked benign
  // while the full value (the part that actually executes) differed -- e.g. approving
  // "entering "5" ... [120 safe-looking chars]" when the real typed value went on to append a
  // large transfer amount past the cutoff. If a value is unusually long, that itself is disclosed
  // (so the operator knows there's more to it) rather than hidden by a hard slice.
  const disclose = (label: string, value: string) => {
    const LONG_VALUE_WARNING_LENGTH = 300;
    const suffix = value.length > LONG_VALUE_WARNING_LENGTH ? ` [${value.length} chars total]` : "";
    return `${label} "${value}"${suffix}`;
  };
  const target = resolved.destinationUrl || resolved.sourceUrl || ref || "(unknown target)";
  const summaryBits = [action];
  if (kind) summaryBits.push(kind);
  if (enteredValue) summaryBits.push(disclose("entering", enteredValue));
  if (command) summaryBits.push(disclose("running", command));
  summaryBits.push(`on ${target}`);
  if (resolved.destinationUrl && resolved.sourceUrl && resolved.destinationUrl !== resolved.sourceUrl) {
    summaryBits.push(`(navigating from ${resolved.sourceUrl})`);
  }
  // Shown whenever there IS a concrete tab, not only when the URL resolution otherwise failed --
  // the operator should always be able to tell which tab an approval covers, since that's part
  // of what they're actually authorizing (see targetId's inclusion in the key above).
  if (targetId) summaryBits.push(`[tab ${targetId}]`);
  const summary = summaryBits.join(" ");

  return { key, summary };
}

type IroncladPending = { id: string; result?: "approved" | "denied"; createdAt: number };

export default definePluginEntry({
  id: "agent-tap-to-approve",
  name: "Agent Tap to Approve",
  description: "Gate specific tool calls (optionally by domain) behind a real human tapping a push notification on their phone.",
  register(api: any) {
    const cfg = (api.pluginConfig ?? {}) as PluginConfig;
    const dataDir = typeof api.dataDir === "function" ? api.dataDir() : (api.dataDir ?? process.cwd());
    const logPath = cfg.logPath || path.join(dataDir, "agent-tap-to-approve.log");
    const log = (m: string) => {
      try {
        const ts = new Date().toISOString();
        fs.mkdirSync(path.dirname(logPath), { recursive: true });
        fs.appendFileSync(logPath, `${ts} ${m}\n`);
      } catch {}
    };

    const rules: Rule[] = Array.isArray(cfg.rules) ? cfg.rules : [];
    const grants = new Map<string, number>(); // `${session}|${tool}|${matched}` -> expiry ms
    const approvalWindowMinutes = Number(cfg.approvalWindowMinutes) > 0 ? Number(cfg.approvalWindowMinutes) : 30;

    // `${sessionKey}|${targetId}` -> last known URL for that browser tab. Populated from
    // after_tool_call results (see below) so a later action on the same tab that carries no
    // url of its own -- a click, a type, a scroll -- can still be checked against where that
    // tab actually is, instead of silently matching no domain rule at all.
    const tabUrls = new Map<string, string>();

    // `${sessionKey}|${targetId}|${ref}` -> {role, name} for that element, as of the most recent
    // snapshot/navigate result on that tab. Backs actionPattern matching: an `act` call carries
    // only a bare ref (e.g. "e1"), not what that ref actually IS, so without this cache
    // actionPattern would have nothing to match against. Same staleness caveat as tabUrls: a
    // page-initiated DOM change between snapshot and act is not observed, but see the "Future
    // direction" README section for why this is a lower-stakes staleness than the URL cache.
    const refInfo = new Map<string, { role: string; name: string }>();

    // --- ironclad setup (only matters if at least one rule uses tier "ironclad") ---
    const ic = cfg.ironclad ?? {};
    const ironcladKeysPath = ic.keysPath || path.join(dataDir, ".ironclad-keys.json");
    const ironcladPort = Number(ic.callbackPort) > 0 ? Number(ic.callbackPort) : 8788;
    const ironcladCallbackBaseUrl = ic.callbackBaseUrl || `http://127.0.0.1:${ironcladPort}`;
    const ironcladNtfyTopic = ic.ntfyTopic || "";
    const ironcladNtfyBaseUrl = ic.ntfyBaseUrl || "https://ntfy.sh";
    const ironcladTimeoutMs = Number(ic.timeoutMs) > 0 ? Number(ic.timeoutMs) : 10 * 60_000;

    function loadOrCreateIroncladKeys(): { serverSecret: Buffer; privateKeyPem: string } {
      try {
        const j = JSON.parse(fs.readFileSync(ironcladKeysPath, "utf8"));
        return { serverSecret: Buffer.from(j.serverSecret, "base64url"), privateKeyPem: j.privateKeyPem };
      } catch {
        const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
        const serverSecret = randomToken(32);
        fs.mkdirSync(path.dirname(ironcladKeysPath), { recursive: true });
        fs.writeFileSync(ironcladKeysPath, JSON.stringify({ serverSecret, privateKeyPem, publicKeyPem }, null, 2), { mode: 0o600 });
        return { serverSecret: Buffer.from(serverSecret, "base64url"), privateKeyPem };
      }
    }

    const ironcladKeys = loadOrCreateIroncladKeys();
    const ironcladStore = new RequestStore(ironcladKeys.serverSecret, ironcladKeys.privateKeyPem);
    const pendingIronclad = new Map<string, IroncladPending>();

    const hasIroncladRule = rules.some((r) => r.tier === "ironclad");
    let ironcladServerFailed = false;
    if (hasIroncladRule) {
      try {
        const callbackServer = startCallbackServer(ironcladStore, ironcladPort);
        // Binding a port is async even though .listen() returns synchronously -- a conflict
        // (EADDRINUSE, EACCES, ...) surfaces later as an 'error' event, not a throw here. Without
        // this listener Node treats it as uncaught and crashes the whole process (register() must
        // stay synchronous per the plugin SDK, so this can't simply be awaited instead).
        callbackServer.on("error", (e) => {
          ironcladServerFailed = true;
          log(`ironclad callback server error on port ${ironcladPort}: ${String(e).slice(0, 200)} -- ironclad rules will fail closed`);
        });
        callbackServer.once("listening", () => log(`ironclad callback server listening on ${ironcladPort}`));
        api.lifecycle?.onDispose?.(() => {
          callbackServer.close();
          log("ironclad callback server closed (plugin dispose)");
        });
      } catch (e) {
        ironcladServerFailed = true;
        log(`ironclad callback server FAILED to start: ${String(e).slice(0, 200)} -- ironclad rules will fail closed`);
      }
    }

    function startIroncladRequest(mapKey: string, label: string, summary: string): IroncladPending {
      const actionPayload = { label, summary, at: new Date().toISOString() };
      const { id, approveToken, denyToken, wait } = ironcladStore.create(actionPayload, ironcladTimeoutMs);
      const pending: IroncladPending = { id, createdAt: Date.now() };
      pendingIronclad.set(mapKey, pending);

      const approveUrl = `${ironcladCallbackBaseUrl}/resolve/${id}/${encodeURIComponent(approveToken)}`;
      const denyUrl = `${ironcladCallbackBaseUrl}/resolve/${id}/${encodeURIComponent(denyToken)}`;

      (async () => {
        try {
          await publishApprovalRequest(
            { baseUrl: ironcladNtfyBaseUrl, topic: ironcladNtfyTopic },
            {
              title: `Ironclad: ${label}`,
              // The summary (not a bare tab id or label alone) is what the operator actually
              // approves -- it must describe the real operation, since a tab identifier alone
              // doesn't tell a human what they're being asked to allow.
              message: `Agent wants to: ${summary}. Tap to approve or deny.`,
              approveUrl,
              denyUrl,
            },
          );
          log(`IRONCLAD ASK ${label} summary="${summary}" id=${id}`);
        } catch (e) {
          log(`IRONCLAD DENY ${label}: push publish failed, failing closed: ${String(e).slice(0, 200)}`);
          pending.result = "denied";
          return;
        }
        const { decision } = await wait();
        log(`IRONCLAD RESOLVED ${label} id=${id} -> ${decision}`);
        pending.result = decision;
        publishConfirmation(
          { baseUrl: ironcladNtfyBaseUrl, topic: ironcladNtfyTopic },
          { title: decision === "approved" ? "Approved ✅" : "Denied ❌", message: summary },
        ).catch((e) => log(`IRONCLAD confirmation push failed (non-fatal): ${String(e).slice(0, 150)}`));
      })();

      return pending;
    }

    function checkIroncladPresence(sessionKey: string, label: string, canonicalKey: string, summary: string): "approved" | "denied" | "pending" {
      if (!ironcladNtfyTopic) {
        log(`IRONCLAD DENY ${label}: ironclad.ntfyTopic not configured, failing closed`);
        return "denied";
      }
      if (ironcladServerFailed) {
        log(`IRONCLAD DENY ${label}: callback server is down, failing closed`);
        return "denied";
      }
      const mapKey = ironcladPendingKey(sessionKey, canonicalKey);
      const existing = pendingIronclad.get(mapKey);
      if (existing) {
        if (existing.result === "approved") {
          pendingIronclad.delete(mapKey); // single-use: consumed by this call, next action re-asks
          return "approved";
        }
        if (existing.result === "denied") {
          pendingIronclad.delete(mapKey);
          return "denied";
        }
        if (Date.now() - existing.createdAt > ironcladTimeoutMs) {
          pendingIronclad.delete(mapKey); // defensive fallback; the background wait() should already have settled this
          return "denied";
        }
        return "pending";
      }
      startIroncladRequest(mapKey, label, summary);
      return "pending";
    }

    // --- the hook itself, one registration per distinct tool name mentioned in rules ---
    const toolNames = Array.from(new Set(rules.map((r) => r.tool)));
    if (toolNames.length === 0) {
      log("no rules configured -- plugin loaded but gates nothing");
      return;
    }

    // Tracks each tab's resulting URL after every call (navigation or not) that reports one, so
    // a later action on the same tab that carries no url of its own can still be resolved. Runs
    // for every tool, not just the ones with rules -- the tab could be navigated by a tool this
    // config doesn't otherwise gate, and the tracked URL still needs to stay accurate for it.
    //
    // Just as important as setting a fresh value: a tracked URL is DELETED, not left alone,
    // whenever an action targeting that tab completes without this plugin being able to confirm
    // where the tab ended up. A redirect, a page-initiated navigation, a result shape this
    // extraction doesn't recognize, or the target simply closing can all move or invalidate a
    // tab without this call's result saying so in the one field urlFromToolResult looks at --
    // and leaving the OLD entry in place in that case is exactly the staleness this cache is
    // meant never to cause: resolveAuthoritativeUrls would keep handing out a URL that's no
    // longer known to be true. Deleting it instead makes the next check for this tab come back
    // unresolved, which fails closed (see the UNRESOLVED-TARGET branch below) rather than
    // trusting data this plugin can no longer vouch for.
    api.on("after_tool_call", async (event: any, ctx: any) => {
      const p = (event.params || {}) as Record<string, unknown>;
      const targetId = p.targetId;
      if (typeof targetId !== "string" || !targetId) return;
      const sessionKey = String(ctx.sessionKey || "?");
      const mapKey = `${sessionKey}|${targetId}`;
      const url = urlFromToolResult(event.result);
      if (!url) {
        tabUrls.delete(mapKey);
      } else {
        tabUrls.set(mapKey, url);
      }

      // A fresh snapshot/navigate result replaces this tab's ENTIRE ref table, not just adds to
      // it -- refs from the previous page are no longer valid once the page has changed, and
      // leaving them in place could let a stale ref's old {role, name} wrongly back an
      // actionPattern match (or non-match) for a ref that means something different now.
      for (const key of refInfo.keys()) {
        if (key.startsWith(`${mapKey}|`)) refInfo.delete(key);
      }
      const refs = refInfoFromToolResult(event.result);
      if (refs) {
        for (const [ref, info] of Object.entries(refs)) refInfo.set(`${mapKey}|${ref}`, info);
      }
    });

    api.on(
      "before_tool_call",
      async (event: any, ctx: any) => {
        // Evaluated strictest-tier-first, regardless of config order -- otherwise a more
        // permissive rule for the same tool, if it happens to be listed earlier, matches and
        // returns before a stricter rule for the same call is ever checked.
        const TIER_RANK: Record<Tier, number> = { blocked: 0, ironclad: 1, gated: 2 };
        const toolRules = rules
          .filter((r) => r.tool === event.toolName)
          .slice()
          .sort((a, b) => TIER_RANK[a.tier] - TIER_RANK[b.tier]);
        if (toolRules.length === 0) return;
        const p = (event.params || {}) as Record<string, unknown>;
        const sessionKey = String(ctx.sessionKey || "?");

        // Resolved once per call, not per rule: BOTH the source page (the named tab's tracked
        // pre-call URL, if any) and the destination (this call's own top-level url field, if
        // any). Checking only one of these let a navigation that carries both targetId and url
        // bypass a domain rule entirely, by resolving the call against the tab's OLD url and
        // never looking at the real navigation destination at all. Neither is derived from
        // anything else in params -- incidental URL-like content elsewhere (a form value, a
        // typed label, an unrelated field) can never stand in for, or get confused with, either
        // real field.
        const resolved = resolveAuthoritativeUrls(p, sessionKey, tabUrls);
        const resolvedHosts = [resolved.sourceUrl, resolved.destinationUrl]
          .map((u) => (u ? hostOf(u) : null))
          .filter((h): h is string => h !== null);
        const hasTargetId = typeof p.targetId === "string" && p.targetId;
        const hasUrl = typeof p.url === "string" && p.url;

        for (const rule of toolRules) {
          let matchedLabel: string | null = null;
          // True only when this match came SOLELY from resolved.sourceUrl -- a value read from
          // tabUrls, populated by a PRIOR call's result, not verified by this call itself. A
          // hook can't synchronously ask the browser "what is this tab's URL right now"; it can
          // only trust what an earlier after_tool_call reported, which an intervening
          // navigation, redirect, or page-initiated change this plugin never observed could have
          // made stale by the time this call runs. destinationUrl is never stale in this sense:
          // it's this exact call's own url param, fresh on every evaluation. A match resting on
          // cached state alone must never be treated as equivalent to one verified fresh -- see
          // the gated-tier grant-window check below, which this flag exists to gate.
          let matchedViaCacheOnly = false;

          if (rule.domains && rule.domains.length) {
            if (resolvedHosts.length > 0) {
              // Strictest applicable requirement: if EITHER the source page or the navigation
              // destination matches a protected domain, this rule applies -- a protected source
              // page being navigated away from, and an unprotected source page being navigated
              // INTO a protected destination, are both covered. destinationUrl is checked first
              // so a call that has BOTH a matching fresh destination and a matching cached
              // source is recorded as fresh, not cache-only.
              const destHost = resolved.destinationUrl ? hostOf(resolved.destinationUrl) : null;
              const destMatch = destHost ? matchDomain(destHost, rule.domains) : undefined;
              if (destMatch) {
                matchedLabel = destMatch;
              } else {
                const srcHost = resolved.sourceUrl ? hostOf(resolved.sourceUrl) : null;
                const srcMatch = srcHost ? matchDomain(srcHost, rule.domains) : undefined;
                if (srcMatch) {
                  matchedLabel = srcMatch;
                  matchedViaCacheOnly = true;
                }
              }
              if (!matchedLabel) {
                // Neither resolved URL matched this rule's domain list. Logged at this
                // granularity -- not just silently skipped -- specifically because a
                // cache-only non-match carries a real, un-fixable residual risk this plugin
                // cannot close: the sourceUrl came from an earlier after_tool_call, and a
                // page-initiated navigation or client-side redirect that never goes through
                // any tool call this plugin's hooks can see could have since moved the tab to
                // a protected domain without this cache ever being told. No amount of
                // bounding cache lifetime fixes this -- the unobserved move can happen in the
                // gap between any two calls, including back-to-back ones -- it requires a way
                // to query the browser's actual current URL synchronously inside a
                // before_tool_call hook, which the host does not expose. This log line is the
                // honest mitigation available today: it makes a real incident forensically
                // visible (a cache-only non-match immediately followed by evidence the tab was
                // actually on a protected domain) rather than leaving zero trace of why a
                // protected action went ungated.
                if (resolved.sourceUrl && !resolved.destinationUrl) {
                  log(
                    `CACHE-ONLY NON-MATCH rule=${rule.tool}/${rule.tier} domains=${rule.domains.join(",")} cachedSourceUrl=${resolved.sourceUrl} targetId=${String(p.targetId ?? "?")} -- letting this through ungated based on a cached URL this call did not itself verify`,
                  );
                }
                continue;
              }
            } else {
              // Nothing could be resolved at all: no tracked URL for a named tab, and no
              // top-level url on this call. Fail closed rather than silently letting a
              // domain-scoped rule be skipped just because this extraction couldn't find a
              // target -- an unresolved target on a protected tool is exactly the case a rule
              // like this exists to catch, not a reason to wave it through.
              log(
                `UNRESOLVED-TARGET rule=${rule.tool}/${rule.tier} domains=${rule.domains.join(",")} hasTargetId=${Boolean(hasTargetId)} hasUrl=${Boolean(hasUrl)} params=${JSON.stringify(p).slice(0, 200)}`,
              );
              matchedLabel = `unresolved target for ${rule.tool}`;
            }
          } else if (rule.blockCommandPattern) {
            // Checked against the whole params blob, not just a "command"-named field --
            // tools don't agree on a param name (browser calls use "url", not "command"), and
            // checking only p.command meant this rule silently never matched any tool call
            // whose params didn't happen to use that exact key.
            const haystack = JSON.stringify(p);
            if (!new RegExp(rule.blockCommandPattern).test(haystack)) continue;
            matchedLabel = rule.tool;
          } else if (!rule.actionPattern) {
            matchedLabel = rule.tool; // unconditional: every call to this tool matches
          }

          // actionPattern gates on WHAT the call does (the clicked/typed element's role +
          // accessible name), not WHERE -- combines with domains above via AND (both must
          // match) when a rule specifies both, or stands alone (matchedLabel is still unset at
          // this point in that case, so it's the only thing deciding whether this rule applies).
          if (rule.actionPattern) {
            const ref = typeof (p.request as Record<string, unknown> | undefined)?.ref === "string" ? (p.request as Record<string, unknown>).ref as string : null;
            const sessionTargetId = typeof p.targetId === "string" ? p.targetId : null;
            const info = ref && sessionTargetId ? refInfo.get(`${sessionKey}|${sessionTargetId}|${ref}`) : undefined;
            if (info) {
              const re = new RegExp(rule.actionPattern, "i");
              if (!re.test(`${info.role} ${info.name}`)) {
                // A domain match already fired above (matchedLabel set) but the action itself
                // doesn't look like one of the listed kinds -- the AND requirement fails, so
                // this rule does not apply to this call, same as a plain domain non-match.
                continue;
              }
              if (!matchedLabel) matchedLabel = `${info.role} "${info.name}"`;
            } else {
              // Same posture as the domain cache's CACHE-ONLY NON-MATCH: the ref's role/name
              // can't be resolved (no snapshot seen yet for this tab, a stale/unknown ref, or
              // this call has no ref at all), so there's nothing to test actionPattern against.
              // Logged for forensic visibility, then let through rather than failing closed --
              // consistent with the domain cache's accepted tradeoff, not a stricter rule here.
              log(
                `ACTION-UNRESOLVED rule=${rule.tool}/${rule.tier} actionPattern=${rule.actionPattern} ref=${String(ref ?? "?")} targetId=${String(sessionTargetId ?? "?")} -- letting this through ungated, no cached role/name for this ref`,
              );
              if (!matchedLabel) continue; // no domain match to fall back on either -- skip this rule
            }
          }

          // Every branch above either sets matchedLabel or `continue`s -- this should be
          // unreachable, but guards against a future branch silently falling through unset
          // rather than letting a null label reach an approval prompt.
          if (!matchedLabel) continue;

          const { key: canonicalKey, summary } = canonicalOperation(event.toolName, p, resolved);

          if (rule.tier === "blocked") {
            log(`BLOCK ${matchedLabel} tool=${event.toolName} ${summary}`);
            return { block: true, blockReason: `${matchedLabel} is on the blocked list for ${event.toolName}. This cannot be overridden.` };
          }

          if (rule.tier === "ironclad") {
            const status = checkIroncladPresence(sessionKey, matchedLabel, canonicalKey, summary);
            if (status === "pending") {
              return {
                block: true,
                blockReason: `${matchedLabel} requires ironclad approval (a tap on the operator's phone). Waiting for it now -- retry this same action again in about ${IRONCLAD_RETRY_SECONDS} seconds. Do not treat this as a failure; keep retrying until it resolves or the timeout passes.`,
              };
            }
            if (status === "denied") {
              return { block: true, blockReason: `${matchedLabel} requires ironclad approval (a tap on the operator's phone), which was denied or not received in time. Do not retry; report that it was denied.` };
            }
            return; // approved: single-use, falls through to let this one call proceed
          }

          // tier === "gated" -- the approval window is keyed on the canonical operation too, not
          // just session+tool+label, so a previously approved navigation can't silently cover a
          // later, different operation (e.g. a click) on the same matched domain.
          const grantKey = `${sessionKey}|${event.toolName}|${matchedLabel}|${canonicalKey}`;
          // A match resting solely on a cached (possibly stale) tab URL never gets to reuse a
          // standing grant, no matter how recently it was approved -- only a match verified by
          // THIS call's own fresh destinationUrl can rely on the time-window reuse below. This
          // is what actually closes the staleness gap: caching the tab's URL stays useful as a
          // signal that a rule MIGHT apply (so it still fails closed / asks), but it can never by
          // itself be treated as equivalent to state verified on this exact call, so an
          // intervening navigation/redirect this plugin never observed can't silently extend an
          // old approval to a call it was never actually checked against.
          if (!matchedViaCacheOnly && (grants.get(grantKey) || 0) > Date.now()) return; // approved window still open, and verified fresh
          log(`ASK ${matchedLabel} tool=${event.toolName} ${summary}${matchedViaCacheOnly ? " (cache-only match -- no grant reuse)" : ""}`);
          return {
            requireApproval: {
              title: `${event.toolName}: ${matchedLabel}`,
              description: `Agent wants to: ${summary}. ${matchedViaCacheOnly ? "This match relies on a previously tracked page location, so it always requires a fresh approval." : `Approving lets it repeat this exact operation for ${approvalWindowMinutes} minutes in this session.`}`,
              severity: "warning" as const,
              timeoutMs: 10 * 60_000,
              allowedDecisions: ["allow-once", "deny"] as Array<"allow-once" | "deny">,
              onResolution: (d: string) => {
                log(`RESOLVED ${matchedLabel} -> ${d}`);
                // Cache-derived matches never populate the grant map -- there is nothing for a
                // later call to legitimately reuse, since this approval was never verified
                // against fresh state in the first place.
                if (d === "allow-once" && !matchedViaCacheOnly) grants.set(grantKey, Date.now() + approvalWindowMinutes * 60_000);
              },
            },
          };
        }
      },
      { matcher: toolNames, priority: 100 },
    );
  },
});
