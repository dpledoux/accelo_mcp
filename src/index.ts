// Accelo connector: a remote, read-only MCP server.
// Each person connects from Claude and signs in to Accelo as themselves. Every tool call
// runs with that person's own Accelo token, so Accelo applies that person's permissions.
// No LLM is called here. Claude does the reasoning on each person's own subscription.
import { env } from "cloudflare:workers";
import OAuthProvider, { OAuthError } from "@cloudflare/workers-oauth-provider";
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { z } from "zod";
import { AcceloHandler } from "./accelo-handler";
import { acceloGet, refreshAccelo, type Props } from "./accelo";
import { installEgressGuard } from "./egress";
import { audit, authEvent } from "./audit";
import { registerTools } from "./tools";

installEgressGuard();

const VERSION = "0.2.2";

const RESOURCES = [
	"activities", "addresses", "affiliations", "assets", "checklists", "companies", "contacts", "contracts",
	"contributors", "divisions", "expenses", "groups", "holidays", "invoices", "issues", "jobs", "ledgers",
	"milestones", "object_budgets", "payments", "prospects", "purchases", "quotes", "rates", "referrals",
	"requests", "resources", "segmentations", "signoffs", "skills", "staff", "tags", "tasks", "taxes", "timers",
] as const;

const DAY_MS = 24 * 3600 * 1000;

function createServer() {
	const server = new McpServer({ name: "Accelo", version: VERSION });
	const props = getMcpAuthContext()?.props as Props | undefined;
	if (!props) return server;

	// Runs one read-only Accelo call as the connected person and records it.
	const run = async (tool: string, path: string, query: Record<string, unknown> = {}) => {
		const started = Date.now();
		const queryText = new URLSearchParams(
			Object.entries(query)
				.filter(([, v]) => v !== undefined && v !== null && v !== "")
				.map(([k, v]) => [k, String(v)]),
		).toString();
		try {
			const result = await acceloGet(props.accessToken, path, query);
			await audit(props, tool, path, queryText, true, Date.now() - started);
			return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
		} catch (e: any) {
			await audit(props, tool, path, queryText, false, Date.now() - started);
			return { isError: true, content: [{ type: "text" as const, text: String(e?.message ?? e) }] };
		}
	};

	const filters = z
		.string()
		.optional()
		.describe(
			"Accelo _filters syntax, e.g. 'staff(28),date_started_after(1793606400)'. Dates are Unix seconds. A filter Accelo does not recognise causes an error rather than being ignored.",
		);
	const search = z.string().optional().describe("Free-text _search across the resource's searchable fields");
	const fields = z
		.string()
		.optional()
		.describe("Comma-separated _fields, e.g. 'subject,billable,nonbillable,against'. Linked objects: 'company(name)'");
	const resource = z.enum(RESOURCES).describe("Accelo resource to read");
	const annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

	// Named tools for common questions (src/tools.ts). The generic tools below cover everything else.
	registerTools(server, props);

	server.registerTool(
		"accelo_whoami",
		{
			title: "Who am I in Accelo",
			description:
				"The Accelo user this connection is signed in as: name, email and staff_id. Use staff_id to filter for 'my' records.",
			annotations,
		},
		async () => run("accelo_whoami", "/tokeninfo"),
	);

	server.registerTool(
		"accelo_list",
		{
			title: "List Accelo records",
			annotations,
			description:
				"List records of any Accelo resource with filters, search and chosen fields. Returns only what the signed-in person can see in Accelo. Time entries are 'activities' (billable and nonbillable are seconds).",
			inputSchema: z.object({
				resource,
				filters,
				search,
				fields,
				limit: z.number().int().min(1).max(100).default(25).describe("Records per page, max 100"),
				page: z.number().int().min(0).default(0).describe("Zero-based page number"),
				order_by: z
					.string()
					.regex(/^[a-z_]+_(asc|desc)$/)
					.optional()
					.describe(
						"Sort as '<field>_asc' or '<field>_desc', e.g. 'date_created_desc' for newest first. Without it, Accelo returns records oldest first.",
					),
			}),
		},
		async ({ resource, filters, search, fields, limit, page, order_by }) =>
			run("accelo_list", `/${resource}`, {
				_filters: withSort(filters, order_by),
				_search: search,
				_fields: fields,
				_limit: limit,
				_page: page,
			}),
	);

	server.registerTool(
		"accelo_count",
		{
			title: "Count Accelo records",
			annotations,
			description: "Count records matching filters without fetching them.",
			inputSchema: z.object({ resource, filters, search }),
		},
		async ({ resource, filters, search }) =>
			run("accelo_count", `/${resource}/count`, { _filters: filters, _search: search }),
	);

	server.registerTool(
		"accelo_get",
		{
			title: "Get Accelo records by path",
			annotations,
			description:
				"Read one record or a sub-resource by API path, e.g. '/jobs/123', '/jobs/123/milestones', '/contracts/45/periods', '/activities/allocations'. Read-only.",
			inputSchema: z.object({
				path: z
					.string()
					.regex(/^\/[a-z_]+(\/[a-z0-9_]+)*$/)
					.describe("API path under /api/v0"),
				filters,
				fields,
			}),
		},
		async ({ path, filters, fields }) => run("accelo_get", path, { _filters: filters, _fields: fields }),
	);

	return server;
}

// Accelo has no _order_by parameter and ignores it without a warning. Sorting is a filter:
// order_by_desc(field) or order_by_asc(field), inside _filters.
function withSort(filters?: string, orderBy?: string) {
	const sort = orderBy?.match(/^([a-z_]+)_(asc|desc)$/);
	return [filters, sort && `order_by_${sort[2]}(${sort[1]})`].filter(Boolean).join(",") || undefined;
}

const mcpHandler = createMcpHandler(createServer);
const apiHandler = {
	fetch(request: Request, bindings: Env, ctx: ExecutionContext) {
		return mcpHandler(request, bindings, ctx);
	},
} satisfies ExportedHandler<Env>;

const provider = new OAuthProvider<Env>({
	apiHandler,
	apiRoute: "/mcp",
	authorizeEndpoint: "/authorize",
	clientRegistrationEndpoint: "/register",
	defaultHandler: AcceloHandler as any,
	tokenEndpoint: "/token",
	resourceMetadata: { resource: env.MCP_RESOURCE },
	// Advertised so clients request a refresh token; scheduled tasks depend on it.
	scopesSupported: ["offline_access"],
	// Claude's access token to this server lasts 1 hour. Claude refreshes it, and each
	// refresh renews the Accelo token when it is within a day of expiring.
	accessTokenTTL: 3600,
	// A connection lasts while it is used. After 30 days without use the person reconnects.
	refreshTokenTTL: 30 * 24 * 3600,
	refreshTokenIdleTTL: 30 * 24 * 3600,
	tokenExchangeCallback: async (options) => {
		if (options.grantType !== "refresh_token") return;
		const props = options.props as Props;
		if (props.expiresAt - Date.now() > DAY_MS) return;
		const next = await refreshAccelo(props);
		await authEvent(props, next ? "refresh" : "refresh_failed", !!next);
		if (!next) {
			// invalid_grant revokes this connection. Claude then asks the person to reconnect.
			throw new OAuthError("invalid_grant", {
				description: "Accelo refused to renew the session. Reconnect the Accelo connector in Claude.",
			});
		}
		return { newProps: next };
	},
});


export default {
	fetch: (request: Request, bindings: Env, ctx: ExecutionContext) => {
		// Unauthenticated health check: returns only the server name and version.
		const { pathname } = new URL(request.url);
		if (pathname === "/health") {
			return Response.json({ status: "ok", name: "accelo-mcp", version: VERSION });
		}
		// Local development only: proves the egress guard blocks a non-Accelo host.
		if (pathname === "/__egress-test" && bindings.MCP_RESOURCE.startsWith("http://localhost")) {
			return Promise.all(
				["https://api.anthropic.com/v1/messages", `https://${bindings.ACCELO_DEPLOYMENT}.api.accelo.com/api/v0/tokeninfo`].map((u) =>
					fetch(u).then(
						(r) => `${new URL(u).hostname}: allowed (HTTP ${r.status})`,
						(e) => `${new URL(u).hostname}: ${e.message}`,
					),
				),
			).then((lines) => Response.json(lines));
		}
		return provider.fetch(request, bindings, ctx);
	},
	// Daily: delete audit rows older than the retention period.
	async scheduled(_event: ScheduledController, bindings: Env) {
		const days = Number(bindings.AUDIT_RETENTION_DAYS || 365);
		const cutoff = new Date(Date.now() - days * DAY_MS).toISOString();
		await bindings.AUDIT_DB.prepare("DELETE FROM audit WHERE ts < ?").bind(cutoff).run();
	},
} satisfies ExportedHandler<Env>;
