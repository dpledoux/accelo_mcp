# Accelo remote MCP server

A remote, read-only MCP server on Cloudflare Workers that lets a team use [Accelo](https://www.accelo.com) from Claude Desktop, claude.ai and Claude scheduled tasks. Each person signs in to Accelo as themselves, so Claude sees only what that person can see in Accelo.

## How it works

1. Claude registers with this server and sends the person to a consent page.
2. After approval, the server sends the person to Accelo's own sign-in, requesting `read(all)`.
3. The server stores the person's Accelo tokens encrypted in Workers KV and gives Claude a separate token. Claude never sees the Accelo token.
4. Each tool call uses that person's Accelo token. The server only sends GET requests, and only to `<deployment>.api.accelo.com` (`src/egress.ts`).
5. Every tool call and sign-in event is written to the D1 audit log. Returned data and tokens are never logged.
6. Claude's token lasts 1 hour. Each refresh renews the Accelo token when it is within a day of expiring. A connection unused for 30 days expires and the person reconnects.

No LLM is called by this server.

## Layout

1. `src/index.ts`: MCP tools, audit logging, OAuth provider, token refresh, health check.
2. `src/accelo.ts`: read-only Accelo client and Accelo OAuth helpers.
3. `src/accelo-handler.ts`: consent page, Accelo redirect and callback.
4. `src/egress.ts`: outbound allowlist.
5. `src/workers-oauth-utils.ts`, `src/utils.ts`: from Cloudflare's remote MCP template (MIT).
6. `schema.sql`: audit table.
7. `wrangler.jsonc`: Worker configuration. Secret names only, never values. Fill in your Accelo deployment, Workers URL, KV namespace id and D1 database id.

## Configuration

Secrets, stored with `npx wrangler secret put <NAME>` from a real terminal (not a `!` command in Claude Code, which cannot prompt):

1. `ACCELO_CLIENT_ID`, `ACCELO_CLIENT_SECRET`: an Accelo Web Application you register in Accelo, redirect URI `https://accelo-mcp.<account-subdomain>.workers.dev/callback`.
2. `COOKIE_ENCRYPTION_KEY`: random, `openssl rand -hex 32`.

Bindings: KV `OAUTH_KV` (tokens), D1 `accelo-mcp-audit` (audit), daily cron 03:00 UTC (audit retention, `AUDIT_RETENTION_DAYS`).

## Develop and deploy

```
npm install
cp .dev.vars.example .dev.vars   # fill in; MCP_RESOURCE=http://localhost:8788/mcp
npx wrangler d1 execute accelo-mcp-audit --local --file=schema.sql
npm run dev                      # http://localhost:8788
npx tsc --noEmit
npx wrangler deploy
```

## Operations

1. Health: `GET /health`.
2. Audit: `npx wrangler d1 execute accelo-mcp-audit --remote --command "SELECT * FROM audit ORDER BY id DESC LIMIT 50"`.
3. Revoke one person: `scripts/revoke-user.sh <accelo staff_id>`.
4. Revoke everyone: `scripts/revoke-user.sh --all`. To stop all Accelo access at the source, deactivate the Accelo application in Accelo.
