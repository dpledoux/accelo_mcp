// Outbound allowlist. Cloudflare Workers has no network-level egress firewall, so every
// outbound fetch from this Worker goes through this check. Only your Accelo deployment API host
// is allowed. Any other destination, including any LLM endpoint, is refused before the
// request leaves the Worker.
import { env } from "cloudflare:workers";

export const ALLOWED_HOSTS = new Set([`${env.ACCELO_DEPLOYMENT}.api.accelo.com`]);

export class EgressBlockedError extends Error {}

export function hostOf(input: RequestInfo | URL): string {
	const url = input instanceof Request ? input.url : String(input);
	return new URL(url).hostname;
}

const originalFetch = globalThis.fetch.bind(globalThis);

export function installEgressGuard() {
	globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
		const host = hostOf(input);
		if (!ALLOWED_HOSTS.has(host)) {
			console.error("EGRESS BLOCKED", host);
			return Promise.reject(new EgressBlockedError(`Outbound request to ${host} is not allowed`));
		}
		return originalFetch(input, init);
	}) as typeof fetch;
}
