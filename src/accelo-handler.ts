import { env } from "cloudflare:workers";
import { AuthorizationError, type AuthRequest, type OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { Hono } from "hono";
import { AUTHORIZE_URL, SCOPE, exchangeCode, type Props } from "./accelo";
import { getUpstreamAuthorizeUrl } from "./utils";
import { authEvent } from "./audit";
import {
	addApprovedClient,
	bindStateToSession,
	createOAuthState,
	generateCSRFProtection,
	isClientApproved,
	OAuthError,
	renderApprovalDialog,
	validateCSRFToken,
	validateOAuthState,
} from "./workers-oauth-utils";

const app = new Hono<{ Bindings: Env & { OAUTH_PROVIDER: OAuthHelpers } }>();

app.get("/authorize", async (c) => {
	let oauthReqInfo: AuthRequest;
	try {
		oauthReqInfo = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
	} catch (error: any) {
		// Invalid authorization request, e.g. missing or non-S256 PKCE. Redirect the error to the
		// client only when the library has validated the redirect URI; otherwise answer here.
		if (error instanceof AuthorizationError) {
			if (error.redirectTo) return Response.redirect(error.redirectTo, 302);
			return c.json({ error: error.code, error_description: error.description }, 400);
		}
		console.error("GET /authorize error:", error?.message);
		return c.json({ error: "invalid_request", error_description: "Invalid authorization request" }, 400);
	}
	const { clientId } = oauthReqInfo;
	if (!clientId) {
		return c.text("Invalid request", 400);
	}

	// Check if client is already approved
	if (await isClientApproved(c.req.raw, clientId, env.COOKIE_ENCRYPTION_KEY)) {
		// Skip approval dialog but still create secure state and bind to session
		const { stateToken } = await createOAuthState(oauthReqInfo, c.env.OAUTH_KV);
		const { setCookie: sessionBindingCookie } = await bindStateToSession(stateToken);
		return redirectToAccelo(c.req.raw, stateToken, { "Set-Cookie": sessionBindingCookie });
	}

	// Generate CSRF protection for the approval form
	const { token: csrfToken, setCookie } = generateCSRFProtection();

	return renderApprovalDialog(c.req.raw, {
		client: await c.env.OAUTH_PROVIDER.lookupClient(clientId),
		csrfToken,
		server: {
			description:
				"Lets Claude read Accelo as you, with read-only access. Claude sees only what your own Accelo account can see. After you approve, Accelo asks you to sign in.",
			name: "Accelo connector",
		},
		setCookie,
		state: { oauthReqInfo },
	});
});

app.post("/authorize", async (c) => {
	try {
		// Read form data once
		const formData = await c.req.raw.formData();

		// Validate CSRF token
		validateCSRFToken(formData, c.req.raw);

		// Extract state from form data
		const encodedState = formData.get("state");
		if (!encodedState || typeof encodedState !== "string") {
			return c.text("Missing state in form data", 400);
		}

		let state: { oauthReqInfo?: AuthRequest };
		try {
			state = JSON.parse(atob(encodedState));
		} catch (_e) {
			return c.text("Invalid state data", 400);
		}

		if (!state.oauthReqInfo || !state.oauthReqInfo.clientId) {
			return c.text("Invalid request", 400);
		}

		// Add client to approved list
		const approvedClientCookie = await addApprovedClient(
			c.req.raw,
			state.oauthReqInfo.clientId,
			c.env.COOKIE_ENCRYPTION_KEY,
		);

		// Create OAuth state and bind it to this user's session
		const { stateToken } = await createOAuthState(state.oauthReqInfo, c.env.OAUTH_KV);
		const { setCookie: sessionBindingCookie } = await bindStateToSession(stateToken);

		// Set both cookies: approved client list + session binding
		const headers = new Headers();
		headers.append("Set-Cookie", approvedClientCookie);
		headers.append("Set-Cookie", sessionBindingCookie);

		return redirectToAccelo(c.req.raw, stateToken, Object.fromEntries(headers));
	} catch (error: any) {
		console.error("POST /authorize error:", error);
		if (error instanceof OAuthError) {
			return error.toResponse();
		}
		// Unexpected non-OAuth error
		return c.text(`Internal server error: ${error.message}`, 500);
	}
});

async function redirectToAccelo(
	request: Request,
	stateToken: string,
	headers: Record<string, string> = {},
) {
	return new Response(null, {
		headers: {
			...headers,
			location: getUpstreamAuthorizeUrl({
				client_id: env.ACCELO_CLIENT_ID,
				redirect_uri: new URL("/callback", request.url).href,
				scope: SCOPE,
				state: stateToken,
				upstream_url: AUTHORIZE_URL,
			}),
		},
		status: 302,
	});
}

/**
 * OAuth Callback Endpoint
 *
 * This route handles the callback from Accelo after the person signs in.
 * It exchanges the temporary code for an access token, then stores some
 * user metadata & the auth token as part of the 'props' on the token passed
 * down to the client. It ends by redirecting the client back to _its_ callback URL
 *
 * SECURITY: This endpoint validates that the state parameter from Accelo
 * matches both:
 * 1. A valid state token in KV (proves it was created by our server)
 * 2. The __Host-CONSENTED_STATE cookie (proves THIS browser consented to it)
 *
 * This prevents CSRF attacks where an attacker's state token is injected
 * into a victim's OAuth flow.
 */
app.get("/callback", async (c) => {
	// Validate OAuth state with session binding
	// This checks both KV storage AND the session cookie
	let oauthReqInfo: AuthRequest;
	let clearSessionCookie: string;

	try {
		const result = await validateOAuthState(c.req.raw, c.env.OAUTH_KV);
		oauthReqInfo = result.oauthReqInfo;
		clearSessionCookie = result.clearCookie;
	} catch (error: any) {
		if (error instanceof OAuthError) {
			return error.toResponse();
		}
		// Unexpected non-OAuth error
		return c.text("Internal server error", 500);
	}

	if (!oauthReqInfo.clientId) {
		return c.text("Invalid OAuth request data", 400);
	}

	const noStaff = { staffId: "unknown" };
	const done = (status: number, title: string, message: string) => {
		const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
		if (clearSessionCookie) headers.set("Set-Cookie", clearSessionCookie);
		return new Response(resultPage(title, message), { status, headers });
	};

	// The person declined in Accelo, or Accelo refused the request. No token is issued.
	const upstreamError = c.req.query("error");
	if (upstreamError) {
		await authEvent(noStaff, upstreamError === "access_denied" ? "denied" : "sign_in_failed", false, `accelo_error=${upstreamError}`);
		return done(
			403,
			"Accelo access not granted",
			upstreamError === "access_denied"
				? "You declined access in Accelo, so Claude is not connected to Accelo. To connect, start again from Claude and choose Allow in Accelo."
				: "Accelo did not complete the sign-in. Close this window and try connecting again from Claude.",
		);
	}

	const code = c.req.query("code");
	if (!code) return done(400, "Accelo sign-in incomplete", "Accelo did not return a sign-in code. Close this window and try connecting again from Claude.");

	// Exchange the code for this person's Accelo tokens and identity
	let props: Props;
	try {
		props = await exchangeCode(code, new URL("/callback", c.req.url).href);
	} catch (error: any) {
		console.error("Accelo callback error:", error?.message);
		await authEvent(noStaff, "sign_in_failed", false, "token_exchange");
		return done(502, "Accelo sign-in failed", "Accelo sign-in failed. Close this window and try connecting again from Claude. If it keeps failing, contact the connector's operator.");
	}
	if (!props.staffId) {
		await authEvent(noStaff, "sign_in_failed", false, "no_staff_id");
		return done(502, "Accelo sign-in failed", "Accelo did not identify the signed-in user. Contact the connector's operator.");
	}
	await authEvent(props, "sign_in", true);

	// Return back to the MCP client a new token
	const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
		metadata: {
			label: props.name,
		},
		// Encrypted with the grant. Available through getMcpAuthContext() in MCP handlers.
		props,
		request: oauthReqInfo,
		scope: oauthReqInfo.scope,
		userId: props.staffId,
	});

	// Clear the session binding cookie (one-time use) by creating response with headers
	const headers = new Headers({ Location: redirectTo });
	if (clearSessionCookie) {
		headers.set("Set-Cookie", clearSessionCookie);
	}

	return new Response(null, {
		status: 302,
		headers,
	});
});

function resultPage(title: string, message: string) {
	const esc = (s: string) => s.replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[ch]!);
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#333;background:#f5f5f5;margin:0;padding:48px 16px}
main{max-width:520px;margin:0 auto;background:#fff;border:1px solid #ddd;border-radius:12px;padding:32px}h1{color:#222;font-size:24px;margin:0 0 12px}p{font-size:16px;line-height:1.5;margin:0}</style>
</head><body><main><h1>${esc(title)}</h1><p>${esc(message)}</p></main></body></html>`;
}

export { app as AcceloHandler };
