// Read-only Accelo tools. Shared conventions:
// 1. Every tool is annotated read-only and only sends GET requests.
// 2. Lists take limit (1-100, default 25) and page (zero-based) and return has_more.
// 3. Dates are taken as YYYY-MM-DD and converted to Accelo's Unix seconds.
// 4. Linked people and companies come back as names, not bare IDs. Every record keeps its Accelo id.
// 5. An Accelo permission refusal is reported in plain words, never as an empty success.
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/server";
import { acceloGet, type Props } from "./accelo";
import { audit } from "./audit";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const PERSON = "(firstname,surname)";

const limit = z.number().int().min(1).max(100).default(25).describe("Records per page, 1 to 100");
const page = z.number().int().min(0).default(0).describe("Zero-based page number");
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).describe("Date as YYYY-MM-DD");
const id = z.number().int().positive();

const toUnix = (d?: string, endOfDay = false) =>
	d ? Math.floor(new Date(`${d}T${endOfDay ? "23:59:59" : "00:00:00"}Z`).getTime() / 1000) : undefined;

// Builds an Accelo _filters string from the parts that are set.
function filters(parts: Record<string, string | number | undefined>, sort?: string) {
	const out = Object.entries(parts)
		.filter(([, v]) => v !== undefined && v !== "")
		.map(([k, v]) => `${k}(${v})`);
	if (sort) out.push(sort);
	return out.join(",") || undefined;
}

class AccessDenied extends Error {}

export function registerTools(server: McpServer, props: Props) {
	// Runs one tool as the connected person: audits it, maps errors, returns JSON text.
	const tool = <S extends z.ZodRawShape>(
		name: string,
		title: string,
		description: string,
		shape: S,
		fn: (args: z.infer<z.ZodObject<S>>, get: (path: string, query?: Record<string, unknown>) => Promise<any>) => Promise<unknown>,
	) =>
		server.registerTool(
			name,
			{ title, description, inputSchema: z.object(shape), annotations: { title, ...READ_ONLY } },
			async (args: any) => {
				const started = Date.now();
				const paths: string[] = [];
				const get = async (path: string, query: Record<string, unknown> = {}) => {
					paths.push(path);
					try {
						return await acceloGet(props.accessToken, path, query);
					} catch (e: any) {
						if (/ returned (401|403):/.test(e.message)) throw new AccessDenied(path);
						throw e;
					}
				};
				const query = JSON.stringify(args ?? {});
				try {
					const result = await fn(args, get);
					await audit(props, name, paths.join(" "), query, true, Date.now() - started);
					return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
				} catch (e: any) {
					await audit(props, name, paths.join(" "), query, false, Date.now() - started);
					const text =
						e instanceof AccessDenied
							? `Accelo refused this request (${e.message}). Your Accelo account does not have permission to see this, or the record does not exist.`
							: String(e?.message ?? e);
					return { isError: true, content: [{ type: "text" as const, text }] };
				}
			},
		);

	const list = async (get: Function, path: string, q: Record<string, unknown>, l: number, p: number, key?: string) => {
		const r = await get(path, { ...q, _limit: l, _page: p });
		const records = (key ? r.response?.[key] : r.response) ?? [];
		return { page: p, limit: l, returned: records.length, has_more: records.length === l, records };
	};

	// ---------- Projects, milestones, tasks ----------
	const projectFields = `title,standing,status(title),job_type,date_started,date_due,date_completed,manager${PERSON},company(name)`;

	tool(
		"accelo_list_projects",
		"List Accelo projects",
		"List Accelo projects (called 'jobs' in Accelo) the signed-in person can see, newest first, with status, dates, manager, client and Accelo id.",
		{
			standing: z.enum(["active", "paused", "pending", "closed", "inactive"]).optional().describe("Project standing, e.g. active"),
			company_id: id.optional().describe("Only projects for this Accelo company id"),
			manager_staff_id: id.optional().describe("Only projects managed by this Accelo staff id"),
			due_after: date.optional(),
			due_before: date.optional(),
			search: z.string().optional().describe("Free-text search on project title"),
			limit,
			page,
		},
		(a, get) =>
			list(
				get,
				"/jobs",
				{
					_fields: projectFields,
					_search: a.search,
					_filters: filters(
						{ standing: a.standing, company: a.company_id, manager: a.manager_staff_id, date_due_after: toUnix(a.due_after), date_due_before: toUnix(a.due_before, true) },
						"order_by_desc(date_started)",
					),
				},
				a.limit,
				a.page,
			),
	);

	tool(
		"accelo_get_project",
		"Get an Accelo project with milestones and tasks",
		"One Accelo project (job) by id, with its milestones and the tasks logged against it.",
		{ project_id: id.describe("Accelo job id") },
		async (a, get) => {
			const project = (await get(`/jobs/${a.project_id}`, { _fields: projectFields })).response;
			const milestones = (await get(`/jobs/${a.project_id}/milestones`, { _fields: `title,standing,status(title),date_started,date_due,date_completed,manager${PERSON}`, _limit: 100 })).response ?? [];
			const tasks =
				(await get("/tasks", { _filters: `against_type(job),against_id(${a.project_id})`, _fields: `title,standing,status(title),date_due,assignee${PERSON}`, _limit: 100 })).response ?? [];
			return { project, milestones, tasks };
		},
	);

	tool(
		"accelo_list_tasks",
		"List Accelo tasks",
		"List Accelo tasks the signed-in person can see, by assignee, parent record or due date, with status, due date, assignee and Accelo id.",
		{
			assignee_staff_id: id.optional().describe("Only tasks assigned to this Accelo staff id"),
			against_type: z.enum(["job", "milestone", "issue", "prospect", "company"]).optional().describe("Parent record type"),
			against_id: id.optional().describe("Parent record id, used with against_type"),
			due_after: date.optional(),
			due_before: date.optional(),
			limit,
			page,
		},
		(a, get) =>
			list(
				get,
				"/tasks",
				{
					_fields: `title,standing,status(title),date_started,date_due,assignee${PERSON},against_type,against_id`,
					_filters: filters(
						{ assignee: a.assignee_staff_id, against_type: a.against_type, against_id: a.against_id, date_due_after: toUnix(a.due_after), date_due_before: toUnix(a.due_before, true) },
						"order_by_asc(date_due)",
					),
				},
				a.limit,
				a.page,
			),
	);

	// ---------- Time ----------
	tool(
		"accelo_list_time_entries",
		"List Accelo time entries with totals",
		"Time entries (Accelo 'activities' with time) for a date range, person, project or ticket. Returns one page of entries plus billable and non-billable hour totals across every matching entry, so totals never need adding up by hand. Use accelo_whoami for the signed-in person's staff id.",
		{
			staff_id: id.optional().describe("Only time logged by this Accelo staff id"),
			from: date.describe("First day, inclusive"),
			to: date.describe("Last day, inclusive"),
			against_type: z.enum(["job", "issue", "contract", "prospect", "company"]).optional().describe("job = project, issue = ticket, contract = retainer"),
			against_id: id.optional().describe("Record id, used with against_type"),
			limit,
			page,
		},
		async (a, get) => {
			const f = filters(
				{ staff: a.staff_id, against_type: a.against_type, against_id: a.against_id, date_logged_after: toUnix(a.from), date_logged_before: toUnix(a.to, true) },
				"order_by_desc(date_logged)",
			);
			const fields = `subject,date_logged,billable,nonbillable,staff${PERSON},against_type,against_id`;
			const hours = (s: unknown) => Math.round((Number(s ?? 0) / 3600) * 100) / 100;
			const shape = (r: any) => ({ ...r, billable_hours: hours(r.billable), nonbillable_hours: hours(r.nonbillable) });
			// Accelo activities include system events with no time; they are not time entries.
			const hasTime = (r: any) => Number(r.billable ?? 0) + Number(r.nonbillable ?? 0) > 0;
			const pageResult = await list(get, "/activities", { _filters: f, _fields: fields }, a.limit, a.page);
			// Totals across all matching entries, 100 per request, capped at 3,000 entries.
			let billable = 0, nonbillable = 0, entries = 0, p = 0, capped = false;
			for (;;) {
				const rows = (await get("/activities", { _filters: f, _fields: "billable,nonbillable", _limit: 100, _page: p })).response ?? [];
				for (const r of rows) { if (!hasTime(r)) continue; billable += Number(r.billable ?? 0); nonbillable += Number(r.nonbillable ?? 0); entries++; }
				if (rows.length < 100) break;
				if (++p >= 30) { capped = true; break; }
			}
			return {
				totals: { entries, billable_hours: hours(billable), nonbillable_hours: hours(nonbillable), total_hours: hours(billable + nonbillable), capped_at_3000_entries: capped },
				...pageResult,
				records: pageResult.records.filter(hasTime).map(shape),
				note: "Activities without time (system events) are excluded from records and totals; has_more refers to Accelo's underlying page.",
			};
		},
	);

	// ---------- Companies and contacts ----------
	tool(
		"accelo_find_companies",
		"Find Accelo companies",
		"Search Accelo companies (clients) by name, with status, phone, website and Accelo id.",
		{ search: z.string().optional().describe("Part of the company name"), standing: z.enum(["active", "inactive"]).optional(), limit, page },
		(a, get) =>
			list(get, "/companies", { _search: a.search, _fields: "name,standing,status(title),phone,website", _filters: filters({ standing: a.standing }, "order_by_asc(name)") }, a.limit, a.page),
	);

	tool(
		"accelo_list_contacts",
		"List Accelo contacts",
		"Contacts at a company (Accelo affiliations), or contacts matching a name, with position, email, phone and Accelo ids.",
		{ company_id: id.optional().describe("Accelo company id"), search: z.string().optional().describe("Part of the contact's name"), limit, page },
		(a, get) =>
			list(
				get,
				"/affiliations",
				{ _search: a.search, _fields: "position,email,phone,mobile,contact(firstname,surname,email),company(name)", _filters: filters({ company: a.company_id }) },
				a.limit,
				a.page,
			),
	);

	// ---------- Tickets ----------
	const ticketFields = `title,standing,status(title),issue_priority,assignee${PERSON},date_submitted,date_due,date_resolved,company(name)`;

	tool(
		"accelo_list_tickets",
		"List Accelo tickets",
		"List Accelo tickets ('issues' in Accelo), newest first, with status, priority, assignee, dates, client and Accelo id.",
		{
			standing: z.enum(["submitted", "open", "resolved", "closed", "inactive"]).optional(),
			company_id: id.optional(),
			assignee_staff_id: id.optional(),
			submitted_after: date.optional(),
			submitted_before: date.optional(),
			limit,
			page,
		},
		(a, get) =>
			list(
				get,
				"/issues",
				{
					_fields: ticketFields,
					_filters: filters(
						{ standing: a.standing, company: a.company_id, assignee: a.assignee_staff_id, date_submitted_after: toUnix(a.submitted_after), date_submitted_before: toUnix(a.submitted_before, true) },
						"order_by_desc(date_submitted)",
					),
				},
				a.limit,
				a.page,
			),
	);

	tool(
		"accelo_get_ticket",
		"Get an Accelo ticket",
		"One Accelo ticket by id with its description and the time logged against it (entries and totals).",
		{ ticket_id: id.describe("Accelo issue id") },
		async (a, get) => {
			const ticket = (await get(`/issues/${a.ticket_id}`, { _fields: `${ticketFields},description` })).response;
			const time = ((await get("/activities", { _filters: `against_type(issue),against_id(${a.ticket_id}),order_by_desc(date_logged)`, _fields: `subject,date_logged,billable,nonbillable,staff${PERSON}`, _limit: 100 })).response ?? [])
				.filter((r: any) => Number(r.billable ?? 0) + Number(r.nonbillable ?? 0) > 0);
			const sum = (k: string) => Math.round((time.reduce((s: number, r: any) => s + Number(r[k] ?? 0), 0) / 3600) * 100) / 100;
			return { ticket, time_totals: { entries: time.length, billable_hours: sum("billable"), nonbillable_hours: sum("nonbillable"), first_100_only: time.length === 100 }, time_entries: time };
		},
	);

	// ---------- Sales ----------
	tool(
		"accelo_list_sales",
		"List Accelo sales opportunities",
		"List Accelo sales opportunities ('prospects' in Accelo) with status (stage), progress, value, expected close date, owner, client and Accelo id. Returns nothing if the person has no sales access in Accelo.",
		{
			standing: z.enum(["active", "won", "lost", "abandoned", "inactive"]).optional().describe("active = open opportunities"),
			manager_staff_id: id.optional().describe("Owner's Accelo staff id"),
			close_after: date.optional().describe("Expected close on or after"),
			close_before: date.optional().describe("Expected close on or before"),
			limit,
			page,
		},
		(a, get) =>
			list(
				get,
				"/prospects",
				{
					_fields: `title,standing,status(title),progress,value,date_due,date_created,manager${PERSON},affiliation(company(name))`,
					_filters: filters(
						{ standing: a.standing, manager: a.manager_staff_id, date_due_after: toUnix(a.close_after), date_due_before: toUnix(a.close_before, true) },
						"order_by_asc(date_due)",
					),
				},
				a.limit,
				a.page,
			),
	);

	// ---------- Retainers ----------
	tool(
		"accelo_list_retainers",
		"List Accelo retainers",
		"List Accelo retainers ('contracts' in Accelo) with status, dates, value, client, manager and Accelo id.",
		{ standing: z.enum(["active", "pending", "closed", "inactive"]).optional(), company_id: id.optional(), limit, page },
		(a, get) =>
			list(
				get,
				"/contracts",
				{ _fields: `title,standing,status(title),date_started,date_expires,value,company(name),manager${PERSON}`, _filters: filters({ standing: a.standing, company: a.company_id }, "order_by_desc(date_started)") },
				a.limit,
				a.page,
			),
	);

	tool(
		"accelo_get_retainer_periods",
		"Get Accelo retainer periods",
		"Periods of one Accelo retainer (contract), newest first, with dates, allowance, budget and usage to date.",
		{ retainer_id: id.describe("Accelo contract id"), limit, page },
		(a, get) =>
			list(
				get,
				`/contracts/${a.retainer_id}/periods`,
				{ _fields: "date_commenced,date_expires,date_closed,standing,allowance_type,allowance,budget_type,budget,budget_used,usage,on_budget", _filters: "order_by_desc(date_commenced)" },
				a.limit,
				a.page,
				"periods",
			),
	);
}
