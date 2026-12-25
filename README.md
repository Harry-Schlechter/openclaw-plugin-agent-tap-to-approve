# openclaw-plugin-agent-tap-to-approve

An [OpenClaw](https://openclaw.ai) plugin that gates specific tool calls — optionally scoped by
domain or command pattern — behind real human approval, before the agent is allowed to proceed.

It's the OpenClaw adapter for [`agent-tap-to-approve`](https://github.com/harryschlechter/agent-tap-to-approve):
the library that does the actual work (signed, single-use approval requests delivered as a push
notification to your phone). This package is just the glue that speaks OpenClaw's plugin contract
— registering a `before_tool_call` hook, reading your config, and translating "OpenClaw is about
to run tool X against domain Y" into a call into that library.

## Why a separate tier from OpenClaw's own approvals

OpenClaw already has a `requireApproval` flow. This plugin gives you **two** tiers on top of
"blocked" (never allowed, no override):

- **`gated`** — uses OpenClaw's own approval flow, whatever surface your host uses (chat, CLI,
  etc). Fine for most things. Not a defense against a hijacked agent or compromised chat channel,
  since that same channel can answer its own prompt.
- **`ironclad`** — needs a real human to tap a push notification on their phone, via
  `agent-tap-to-approve`, on a channel the agent process itself never touches. Use this for
  anything where "the agent could technically forge its own approval" is an unacceptable risk —
  financial sites, real purchases, irreversible account actions.

## Install

```bash
npm install agent-tap-to-approve openclaw-plugin-agent-tap-to-approve
openclaw plugins install --link ./node_modules/openclaw-plugin-agent-tap-to-approve
openclaw plugins enable agent-tap-to-approve
```

## Configure

Add to your OpenClaw config:

```json
{
  "plugins": {
    "agent-tap-to-approve": {
      "ironclad": {
        "ntfyTopic": "yourname-agent-ironclad-x7k2",
        "callbackBaseUrl": "http://100.x.x.x:8788"
      },
      "rules": [
        { "tool": "browser", "tier": "ironclad", "domains": ["chase.com", "citi.com", "venmo.com"] },
        { "tool": "browser", "tier": "gated", "domains": ["amazon.com", "airbnb.com", "expedia.com"] },
        { "tool": "exec", "tier": "gated", "blockCommandPattern": "rm -rf|sudo " }
      ]
    }
  }
}
```

See [`openclaw.plugin.json`](openclaw.plugin.json) for the full config schema, including ntfy/callback
server options and the `approvalWindowMinutes` setting for the `gated` tier.

## Gate every path, not just the one you thought of first

Coverage is only as good as the rules you write. This plugin protects exactly the tool names you
list — nothing else. If a gated capability is also reachable through another tool (e.g. a raw
`exec`/`curl` call reaching the same site a `browser` rule protects), write a rule for that tool
too.

## Known limit: a domain rule can't see a page-initiated navigation

For a browser action that carries no `url` of its own (a click, a type), this plugin checks
domain rules against the target tab's last *known* URL — tracked from the result of whatever
tool call most recently touched that tab. That tracked URL is always deleted, never left stale,
whenever a call completes without this plugin being able to confirm where the tab ended up.

That still leaves one real gap this plugin cannot close: a page-initiated navigation or
client-side redirect that never goes through any tool call at all. Nothing this plugin hooks
into fires for that, so the tracked URL can be wrong the instant it happens, for as long as it
takes the next tool call to notice. There is no way to bound this by waiting longer between
checks — the unobserved move can happen in the gap between any two calls, including two calls
back to back — and no documented way for a plugin hook to synchronously ask the browser "what is
this tab's URL right now" to close it outright.

When this happens, it's logged (`CACHE-ONLY NON-MATCH` in the plugin's log file) so a real
incident is at least forensically visible after the fact, rather than leaving no trace. If your
threat model can't tolerate this residual gap, don't rely on a domain-scoped rule alone for
`ironclad`-tier protection of a browser tool — pair it with a rule that gates the *entire* tool,
or review the log for `CACHE-ONLY NON-MATCH` lines regularly.

## Future direction: gate by action, not just by domain

Domain-scoped rules answer "is this tab on a protected site" — a question about *location*,
which is exactly what makes the gap above unavoidable: location can go stale the instant a page
navigates itself, with no tool call to observe it.

Most real risk isn't "being on chase.com" at all — it's a specific *action* taken once there:
signing in, confirming a transfer, submitting a checkout. Browsing a protected site, reading a
balance, scrolling a page are all the same site and carry none of that risk. A rule that matched
on the *action* itself — a form submission to a `/transfer`-shaped path, a click on a ref/label
that looks like "Confirm Payment" or "Place Order", a request body carrying an amount field —
wouldn't depend on tracking where a tab has been at all, so a page-initiated navigation the
plugin never observed couldn't create a silent gap the way it can for a domain rule today.

This would be a new rule shape (something like `actionPattern` alongside today's `domains` and
`blockCommandPattern`), not a patch to the existing domain matcher — and it only replaces the
*risk model*, not the enforcement mechanism (ironclad/gated/blocked tiers, the phone-tap flow,
the canonical-operation binding) that already works today. Not yet built; noted here as the
real fix for this whole class of finding, for whoever picks this up next (including future me).

## Development

```bash
npm install
npm run build
npm test
```

Depends on `agent-tap-to-approve` (the core library) and the real `openclaw` package for plugin
SDK types at build time — `openclaw` requires Node ≥24.16 or ≥26.1 to *run*, but only needs to
resolve for `tsc` here, so `npm install --ignore-scripts` works around that engine check if your
local Node is older.

## License

MIT
