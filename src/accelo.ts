// Read-only Accelo API client and Accelo OAuth helpers.
// Every request is a GET, made with the connecting person's own Accelo token.
import { env } from "cloudflare:workers";

const DEPLOYMENT = env.ACCELO_DEPLOYMENT;
export const API_BASE = `https://${DEPLOYMENT}.api.accelo.com`;
export const AUTHORIZE_URL = `${API_BASE}/oauth2/v0/authorize`;
const TOKEN_URL = `${API_BASE}/oauth2/v0/token`;

// Read-only scope. The Accelo app is registered with this scope, and the code only sends GET.
export const SCOPE = "read(all)";

// Context stored, encrypted, with each person's grant. Never sent to Claude.
export type Props = {
	staffId: string;
	name: string;
	email: string;
	accessToken: string;
	refreshToken: string;
	expiresAt: number; // epoch ms
};

const SAFE_PATH = /^\/[a-z_]+(\/[a-z0-9_]+)*$/;

export async function acceloGet(token: string, path: string, query: Record<string, unknown> = {}) {
	if (!SAFE_PATH.test(path)) throw new Error(`Invalid Accelo path: ${path}`);
	const url = new URL(`${API_BASE}/api/v0${path}`);
	for (const [k, v] of Object.entries(query)) {
		if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
	}
	const res = await fetch(url, {
		method: "GET",
		headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
	});
	const text = await res.text();
	let json: any;
	try {
		json = JSON.parse(text);
	} catch {
		json = { raw: text };
	}
	if (!res.ok) throw new Error(`Accelo GET ${path} returned ${res.status}: ${text.slice(0, 500)}`);

	// Accelo ignores a malformed filter and returns a warning instead of failing,
	// which silently widens the result. Treat any filter warning as an error.
	const warnings: string[] = json?.meta?.warnings ?? [];
	const filterWarnings = warnings.filter((w) => /filter/i.test(w));
	if (filterWarnings.length) throw new Error(`Accelo ignored part of the request: ${filterWarnings.join("; ")}`);
	return json;
}

async function tokenRequest(params: Record<string, string>) {
	const basic = btoa(`${env.ACCELO_CLIENT_ID}:${env.ACCELO_CLIENT_SECRET}`);
	const res = await fetch(TOKEN_URL, {
		method: "POST",
		headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams(params).toString(),
	});
	const text = await res.text();
	let json: any;
	try {
		json = JSON.parse(text);
	} catch {
		json = { raw: text };
	}
	return { ok: res.ok && !json.error, status: res.status, json };
}

function expiresAt(json: any) {
	return Date.now() + Number(json.expires_in ?? 2592000) * 1000;
}

// Exchange the authorization code from Accelo's callback for the person's tokens and identity.
export async function exchangeCode(code: string, redirectUri: string): Promise<Props> {
	const r = await tokenRequest({ grant_type: "authorization_code", code, redirect_uri: redirectUri });
	if (!r.ok) throw new Error(`Accelo token exchange failed: ${r.status} ${r.json?.error ?? ""}`);
	const info = (await acceloGet(r.json.access_token, "/tokeninfo")).response ?? {};
	return {
		staffId: String(info.staff_id ?? info.user_id ?? ""),
		name: [info.firstname, info.surname].filter(Boolean).join(" "),
		email: info.email ?? "",
		accessToken: r.json.access_token,
		refreshToken: r.json.refresh_token,
		expiresAt: expiresAt(r.json),
	};
}

// Renew the person's Accelo access token. Returns null when Accelo refuses, which means
// the person has to reconnect the connector in Claude.
export async function refreshAccelo(props: Props): Promise<Props | null> {
	const r = await tokenRequest({ grant_type: "refresh_token", refresh_token: props.refreshToken });
	if (!r.ok) return null;
	return {
		...props,
		accessToken: r.json.access_token,
		// Keep the old refresh token if Accelo does not issue a new one.
		refreshToken: r.json.refresh_token ?? props.refreshToken,
		expiresAt: expiresAt(r.json),
	};
}
