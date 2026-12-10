// Audit log: one row per tool call or sign-in event. Never returned data, never a token.
import { env } from "cloudflare:workers";

export async function audit(
	who: { staffId: string; name?: string },
	tool: string,
	path: string,
	query: string,
	ok: boolean,
	ms: number,
) {
	try {
		await env.AUDIT_DB.prepare(
			"INSERT INTO audit (ts, staff_id, name, tool, path, query, ok, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		)
			.bind(new Date().toISOString(), who.staffId || "unknown", who.name ?? "", tool, path, query, ok ? 1 : 0, ms)
			.run();
	} catch (e: any) {
		// A failed audit write must be visible in Cloudflare's logs.
		console.error("AUDIT WRITE FAILED", tool, path, e?.message);
	}
}

// Sign-in and token events use tool names starting with "auth:".
export const authEvent = (who: { staffId: string; name?: string }, event: string, ok: boolean, detail = "") =>
	audit(who, `auth:${event}`, "", detail, ok, 0);
