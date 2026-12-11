<p align="center">
  <a href="https://github.com/varium-ai/bosapi">
    <img src="https://raw.githubusercontent.com/varium-ai/.github/main/assets/banner.png" alt="BOS API — Enterprise AI Gateway, Self-Hosted" width="100%">
  </a>
</p>

<h1 align="center">BOS API MCP Server</h1>

<p align="center">
  <strong>Official Model Context Protocol (MCP) server for offline prompt-injection &amp; secret-redaction checks plus read-only governance of self-hosted <a href="https://github.com/varium-ai/bosapi">BOS API</a> gateways.</strong>
</p>

<p align="center">
  <a href="https://github.com/varium-ai/bosapi-mcp-server/actions/workflows/ci.yml"><img src="https://github.com/varium-ai/bosapi-mcp-server/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://glama.ai/mcp/servers/varium-ai/bosapi-mcp-server"><img src="https://glama.ai/mcp/servers/varium-ai/bosapi-mcp-server/badges/score.svg" alt="varium-ai/bosapi-mcp-server MCP server"></a>
  <a href="https://github.com/varium-ai/bosapi"><img src="https://img.shields.io/github/stars/varium-ai/bosapi?style=flat-square&logo=github&label=varium-ai%2Fbosapi&color=111827" alt="BOS API Gateway Stars"></a>
  <a href="https://github.com/varium-ai/bosapi-mcp-server/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/dependencies-0-16a34a?style=flat-square" alt="Zero Dependencies">
</p>

> ⭐ **Powered by [`varium-ai/bosapi`](https://github.com/varium-ai/bosapi)** — Open-source, self-hosted Go AI security gateway that keeps master OpenAI, Anthropic & Gemini keys and OAuth subscriptions off developer laptops, enforces rolling team budgets for **Claude Code**, **Codex**, and **Cursor**, and redacts leaked credentials in memory (`<50ms`, **0% token markup**). **Star the core gateway repo to follow new releases!**

---

## Why `bosapi-mcp-server`?

Coding agents (`Claude Code`, `Cursor`, `Windsurf`, `VS Code Copilot`, `Cline`) routinely read local repositories, `.env` examples, `CLAUDE.md` / `AGENTS.md` instruction files, and external issue threads. `bosapi-mcp-server` equips any MCP-compatible client with **zero-dependency, read-only security and gateway observability tools**:

1. **Works 100% Offline Out of the Box** — `scan_prompt_security` and `build_gateway_request` run locally in memory with **zero external network calls** and require **no environment variables**.
2. **Read-Only Self-Hosted Gateway Telemetry** — When pointed at a self-hosted [`varium-ai/bosapi`](https://github.com/varium-ai/bosapi) instance via `BOSAPI_BASE_URL`, agents can verify readiness latency, inspect masked team key rolling quotas, and triage redacted credential-leak audit events without ever exposing upstream provider secrets.
3. **Zero Third-Party Supply-Chain Surface** — Pure Node.js ESM (`>=18`) over standard `stdio` JSON-RPC (`2025-03-26` / `2024-11-05`) with `readOnlyHint: true` tool annotations.

---

## Available MCP Tools (All Read-Only)

| Tool | Mode | Required Env | Description |
| :--- | :--- | :--- | :--- |
| `scan_prompt_security` | **Offline** | *None* | Scans text, prompts, or agent configs for leaked credentials (`sk-proj-*`, `sk-ant-*`, `AIza*`, GitHub PATs, AWS keys, PEM private keys), direct system-prompt overrides, exfiltration prompts, and **Base64-obfuscated** payloads; returns risk severity + `[REDACTED:*]` sanitized output. |
| `build_gateway_request` | **Offline** | *None* | Generates credential-safe `curl` commands for **OpenAI Chat** (`/v1/chat/completions`), **OpenAI Responses** (`/v1/responses`), **Anthropic Messages** (`/v1/messages`), or **Google Gemini** (`/v1beta/models/...:generateContent`). |
| `check_gateway_health` | Gateway HTTP | `BOSAPI_BASE_URL` *(+ optional `BOSAPI_API_KEY`)* | Probes `/health/ready` and `/v1/models` on your self-hosted BOS API gateway to report readiness latency and authorized model IDs. |
| `list_team_keys_and_quotas` | Gateway HTTP | `BOSAPI_BASE_URL` + `BOSAPI_ADMIN_API_KEY` | Lists **masked** team gateway keys (`bos_...`), active statuses, and rolling USD budget consumption via `/api/v1/admin/keys`. |
| `list_security_events` | Gateway HTTP | `BOSAPI_BASE_URL` + `BOSAPI_ADMIN_API_KEY` | Fetches recent credential-redaction and guardrail security audit events from `/api/v1/admin/security-events` for incident triage. |

---

## Quick Start

### 1. Claude Code CLI

```bash
# Offline prompt-security & multi-protocol request builder (zero env needed):
claude mcp add bosapi -- npx -y github:varium-ai/bosapi-mcp-server

# Or connect to your self-hosted BOS API gateway for health, quota & security-event inspection:
claude mcp add bosapi \
  -e BOSAPI_BASE_URL=https://ai-gateway.internal.example \
  -e BOSAPI_API_KEY=bos_your_team_key \
  -e BOSAPI_ADMIN_API_KEY=bos_your_admin_key \
  -- npx -y github:varium-ai/bosapi-mcp-server
```

### 2. Claude Desktop / Cursor / Windsurf (`mcpServers` JSON)

Add to `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "bosapi": {
      "command": "npx",
      "args": ["-y", "github:varium-ai/bosapi-mcp-server"],
      "env": {
        "BOSAPI_BASE_URL": "https://ai-gateway.internal.example",
        "BOSAPI_API_KEY": "bos_your_team_key",
        "BOSAPI_ADMIN_API_KEY": "bos_your_admin_key"
      }
    }
  }
}
```

*(Leave `env` empty `{}` if you only need offline `scan_prompt_security` and `build_gateway_request`.)*

### 3. Docker (`stdio`, Non-Root `node:22-alpine`)

```bash
git clone https://github.com/varium-ai/bosapi-mcp-server.git
cd bosapi-mcp-server
docker build -t bosapi-mcp-server .

docker run -i --rm \
  -e BOSAPI_BASE_URL=https://ai-gateway.internal.example \
  bosapi-mcp-server
```

---

## Try Online on Glama & MCP Inspector

You can inspect `bosapi-mcp-server`'s security rating, tool schemas, and container build audit on **[Glama MCP Directory](https://glama.ai/mcp/servers/varium-ai/bosapi-mcp-server)**, or test the offline `scan_prompt_security` and `build_gateway_request` tools directly in your browser using the **[Glama MCP Inspector](https://glama.ai/mcp/inspector)** without installing anything locally.

To test locally with the official Anthropic MCP Inspector:

```bash
npx @modelcontextprotocol/inspector node ./bin/bosapi-mcp-server.mjs
```

---

## Environment Variables

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `BOSAPI_BASE_URL` | Optional | Origin URL of your self-hosted [`varium-ai/bosapi`](https://github.com/varium-ai/bosapi) gateway (e.g. `http://localhost:3000` or `https://gateway.company.internal`). |
| `BOSAPI_API_KEY` | Optional | Scoped BOS API team key (`bos_...`) used by `check_gateway_health` to enumerate authorized `/v1/models`. |
| `BOSAPI_ADMIN_API_KEY` | Optional | Read-capable administrator API key for `list_team_keys_and_quotas` and `list_security_events` (alternatively set `BOSAPI_JWT`). |

---

## BOS API Open-Source Ecosystem

- ⭐ **[`varium-ai/bosapi`](https://github.com/varium-ai/bosapi)** — Self-Hosted Enterprise AI Security & Quota Gateway (`Go` + `React` + `Docker`)
- 🛡️ **[`varium-ai/bosapi-guardrail-action`](https://github.com/varium-ai/bosapi-guardrail-action)** — Zero-dependency GitHub Action on [GitHub Marketplace](https://github.com/marketplace/actions/bos-api-prompt-secret-guardrail) for scanning PRs against leaked AI keys & prompt injection
- 🧰 **[Free Browser-Only AI Engineering Tools](https://bosapi.net/tools/)** — Client-side Prompt Security Scanner, LLM Gateway TCO Calculator, and Multi-Protocol Request Builder

## License

[MIT](./LICENSE) © Varium AI
