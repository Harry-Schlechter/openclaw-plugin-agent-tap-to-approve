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

// Keyed on the specific action+detail too, not just session+domain -- otherwise a second,
// different action on the same domain (e.g. a "transfer funds" click fired while an earlier
// "open" navigation's approval is still pending) would silently ride on whatever the FIRST
// action's phone tap resolves to, even though the human only ever saw the first action's label
// in the push notification. Each distinct action gets its own request and its own phone prompt
// describing exactly what it is.
export const ironcladPendingKey = (sessionKey: string, label: string, action: string, detail: string) =>
  `${sessionKey}|${label}|${action}|${detail}`;

// Matches a bare domain/host too (e.g. "chase.com/login" or "chase.com" with no scheme),
// not just strings that already start with a scheme or "www." -- a tool's url/targetId param
// is not guaranteed to include either, and treating "no scheme" as "not a URL" let a rule's
// domain list silently never match, letting the call through completely ungated.
const BARE_HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(\/|:|\?|#|$)/i;
export function looksLikeUrlOrHost(v: string): boolean {
  const s = v.trim();
  if (/^(https?:\/\/|www\.)/i.test(s)) return true;
  return BARE_HOST_RE.test(s);
}
export function urlsInParams(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 4 || v == null) return out;
  if (typeof v === "string") {
    if (looksLikeUrlOrHost(v)) out.push(v.trim());
  } else if (Array.isArray(v)) v.forEach((x) => urlsInParams(x, out, depth + 1));
  else if (typeof v === "object") Object.values(v as object).forEach((x) => urlsInParams(x, out, depth + 1));
  return out;
}

// A browser tool call's own params only carry a url for navigation (action "open"/"navigate").
// A click/type/scroll on an already-open tab ("act") carries only an opaque targetId -- no url
// at all -- which meant a domain rule could never match ANY post-navigation action, including
// the actual risky step on a gated site (clicking "Transfer", filling a form). This resolves
// a targetId to the last known URL for that tab, tracked separately via trackTabUrl below.
export function resolveTargetUrl(p: Record<string, unknown>, sessionKey: string, tabUrls: Map<string, string>): string | null {
  const targetId = p.targetId;
  if (typeof targetId !== "string" || !targetId) return null;
  return tabUrls.get(`${sessionKey}|${targetId}`) ?? null;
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

    function startIroncladRequest(key: string, label: string, action: string, detail: string): IroncladPending {
      const actionPayload = { label, action, detail, at: new Date().toISOString() };
      const { id, approveToken, denyToken, wait } = ironcladStore.create(actionPayload, ironcladTimeoutMs);
      const pending: IroncladPending = { id, createdAt: Date.now() };
      pendingIronclad.set(key, pending);

      const approveUrl = `${ironcladCallbackBaseUrl}/resolve/${id}/${encodeURIComponent(approveToken)}`;
      const denyUrl = `${ironcladCallbackBaseUrl}/resolve/${id}/${encodeURIComponent(denyToken)}`;

      (async () => {
        try {
          await publishApprovalRequest(
            { baseUrl: ironcladNtfyBaseUrl, topic: ironcladNtfyTopic },
            {
              title: `Ironclad: ${label}`,
              message: `Agent wants to ${action || "do something"} on ${label}${detail ? ` (${detail})` : ""}. Tap to approve or deny.`,
              approveUrl,
              denyUrl,
            },
          );
          log(`IRONCLAD ASK ${label} action=${action} id=${id}`);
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
          { title: decision === "approved" ? "Approved ✅" : "Denied ❌", message: `${label}: ${action || "tool use"}${detail ? ` (${detail})` : ""}` },
        ).catch((e) => log(`IRONCLAD confirmation push failed (non-fatal): ${String(e).slice(0, 150)}`));
      })();

      return pending;
    }

    function checkIroncladPresence(sessionKey: string, label: string, action: string, detail: string): "approved" | "denied" | "pending" {
      if (!ironcladNtfyTopic) {
        log(`IRONCLAD DENY ${label}: ironclad.ntfyTopic not configured, failing closed`);
        return "denied";
      }
      if (ironcladServerFailed) {
        log(`IRONCLAD DENY ${label}: callback server is down, failing closed`);
        return "denied";
      }
      const key = ironcladPendingKey(sessionKey, label, action, detail);
      const existing = pendingIronclad.get(key);
      if (existing) {
        if (existing.result === "approved") {
          pendingIronclad.delete(key); // single-use: consumed by this call, next action re-asks
          return "approved";
        }
        if (existing.result === "denied") {
          pendingIronclad.delete(key);
          return "denied";
        }
        if (Date.now() - existing.createdAt > ironcladTimeoutMs) {
          pendingIronclad.delete(key); // defensive fallback; the background wait() should already have settled this
          return "denied";
        }
        return "pending";
      }
      startIroncladRequest(key, label, action, detail);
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
    api.on("after_tool_call", async (event: any, ctx: any) => {
      const p = (event.params || {}) as Record<string, unknown>;
      const targetId = p.targetId;
      if (typeof targetId !== "string" || !targetId) return;
      const url = urlFromToolResult(event.result);
      if (!url) return;
      const sessionKey = String(ctx.sessionKey || "?");
      tabUrls.set(`${sessionKey}|${targetId}`, url);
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

        for (const rule of toolRules) {
          let matchedLabel: string | null = null;

          if (rule.domains && rule.domains.length) {
            const hosts = new Set<string>();
            for (const u of urlsInParams(p)) {
              const h = hostOf(u);
              if (h) hosts.add(h);
            }
            // No url in this call's own params (e.g. a click/type on an already-open tab) --
            // fall back to the last URL this tab was known to be on.
            if (hosts.size === 0) {
              const tracked = resolveTargetUrl(p, sessionKey, tabUrls);
              const h = tracked ? hostOf(tracked) : null;
              if (h) hosts.add(h);
            }
            for (const h of hosts) {
              const m = matchDomain(h, rule.domains);
              if (m) {
                matchedLabel = m;
                break;
              }
            }
            if (!matchedLabel) {
              // Visible even when nothing matched, so a param shape this extraction doesn't
              // recognize shows up in the log instead of silently passing the gate.
              if (hosts.size === 0) log(`NO-URL-FOUND rule=${rule.tool}/${rule.tier} domains=${rule.domains.join(",")} params=${JSON.stringify(p).slice(0, 200)}`);
              continue; // this rule's domain list didn't match this call
            }
          } else if (rule.blockCommandPattern) {
            // Checked against the whole params blob, not just a "command"-named field --
            // tools don't agree on a param name (browser calls use "url", not "command"), and
            // checking only p.command meant this rule silently never matched any tool call
            // whose params didn't happen to use that exact key.
            const haystack = JSON.stringify(p);
            if (!new RegExp(rule.blockCommandPattern).test(haystack)) continue;
            matchedLabel = rule.tool;
          } else {
            matchedLabel = rule.tool; // unconditional: every call to this tool matches
          }

          const action = String(p.action || event.toolName);
          const detail = String(p.url || p.command || p.targetId || "").slice(0, 120);

          if (rule.tier === "blocked") {
            log(`BLOCK ${matchedLabel} tool=${event.toolName} action=${action}`);
            return { block: true, blockReason: `${matchedLabel} is on the blocked list for ${event.toolName}. This cannot be overridden.` };
          }

          if (rule.tier === "ironclad") {
            const status = checkIroncladPresence(sessionKey, matchedLabel, action, detail);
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

          // tier === "gated"
          const grantKey = `${sessionKey}|${event.toolName}|${matchedLabel}`;
          if ((grants.get(grantKey) || 0) > Date.now()) return; // approved window still open
          log(`ASK ${matchedLabel} tool=${event.toolName} action=${action}`);
          return {
            requireApproval: {
              title: `${event.toolName}: ${matchedLabel}`,
              description: `Agent wants to ${action} on ${matchedLabel}${detail ? ` (${detail})` : ""}. Approving lets it use ${matchedLabel} for ${approvalWindowMinutes} minutes in this session.`,
              severity: "warning" as const,
              timeoutMs: 10 * 60_000,
              allowedDecisions: ["allow-once", "deny"] as Array<"allow-once" | "deny">,
              onResolution: (d: string) => {
                log(`RESOLVED ${matchedLabel} -> ${d}`);
                if (d === "allow-once") grants.set(grantKey, Date.now() + approvalWindowMinutes * 60_000);
              },
            },
          };
        }
      },
      { matcher: toolNames, priority: 100 },
    );
  },
});
