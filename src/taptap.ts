// Stand-ins for the TapTap account endpoints the game's login SDK (TapSDK Android 3.30.3) calls:
//   accounts.taptap.cn   GET  /authorize              the login screen in the SDK's WebView
//   accounts.tapapis.cn  POST /oauth2/v1/token        code -> MAC token
//   open.tapapis.cn      GET  /account/profile/v1     MAC-signed profile fetch
// Who the player is comes from Discord (discord.ts); these only speak the SDK's protocol.
import { createLogin, discordReady } from "./discord";
import { messagePage, signInPage } from "./pages";
import {
	ALNUM,
	SDK_REDIRECT,
	b64ToUrl,
	hmacSha1B64,
	isoNow,
	json,
	overLimit,
	publicOrigin,
	randString,
	readCapped,
	safeEqual,
	sha256B64Url,
	unixNow,
	type Env,
	type TokenRow,
	type UserRow,
} from "./util";

const tapOk = (data: unknown) => json({ data, now: unixNow(), success: true });
const tapErr = (status: number, error: string, description: string) =>
	json(
		{
			data: {
				code: -1,
				msg: description,
				error,
				error_description: description,
			},
			now: unixNow(),
			success: false,
		},
		status,
	);

/** GET /authorize: opened by the game's login SDK, or by anyone in a browser to check that sign-in works. */
export async function authorizePage(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	if (!discordReady(env))
		return messagePage(
			"Sign-in is not set up yet",
			"This server has no Discord application configured.",
			503,
		);
	if (await overLimit(env, req, "login"))
		return messagePage(
			"Too many sign-in attempts",
			"Wait a minute and try again.",
			429,
		);
	const q = url.searchParams;
	const login = await createLogin(env, {
		state: q.get("state"),
		codeChallenge: q.get("code_challenge"),
		forGame: q.get("redirect_uri") === SDK_REDIRECT,
	});
	return signInPage({
		// Absolute and on this server's own origin: it opens in the system browser, outside any relay.
		startUrl: `${publicOrigin(env, req)}/auth/discord/start?id=${login.id}`,
		pollUrl: `/auth/poll?id=${login.id}&key=${login.poll_key}`,
		userCode: login.user_code,
	});
}

/**
 * GET /api/*: TapTap's own login web app asking for its API. That app only runs when the
 * game's login screen loaded the real accounts.taptap.cn page outside the relay while its
 * later requests do arrive here — seen on the first login after the game starts, behind a
 * Wi-Fi proxy. Answered in TapTap's error shape, so the page can show what to do.
 */
export const webAppApi = () =>
	tapErr(
		400,
		"not_taptap",
		"请关闭此页面，再点一次登录。Close this screen and tap Login again.",
	);

const tokenData = (t: TokenRow) => ({
	kid: t.kid,
	access_token: t.access_token,
	token_type: "mac",
	mac_key: t.mac_key,
	mac_algorithm: "hmac-sha-1",
	scope: "public_profile",
});

const TOKEN_MAX_BODY = 16 * 1024;

export async function token(req: Request, env: Env): Promise<Response> {
	const raw = await readCapped(req, TOKEN_MAX_BODY);
	if (!raw) return tapErr(413, "invalid_request", "Request too large.");
	const form = new URLSearchParams(new TextDecoder().decode(raw));
	const grant = form.get("grant_type");

	if (grant === "authorization_code") {
		// DELETE ... RETURNING makes the code single-use even under concurrent redemption.
		const row = await env.DB.prepare(
			"DELETE FROM auth_codes WHERE code = ? AND expires_at > ? RETURNING user_id, code_challenge",
		)
			.bind(form.get("code") ?? "", unixNow())
			.first<{ user_id: string; code_challenge: string | null }>();
		if (!row)
			return tapErr(
				400,
				"invalid_grant",
				"Authorization code is invalid or expired.",
			);
		if (row.code_challenge) {
			const verifier = form.get("code_verifier") ?? "";
			if (
				!verifier ||
				!safeEqual(await sha256B64Url(verifier), b64ToUrl(row.code_challenge))
			) {
				return tapErr(400, "invalid_grant", "PKCE verification failed.");
			}
		}
		const kid = randString(ALNUM, 64);
		const t: TokenRow = {
			kid,
			access_token: kid,
			mac_key: randString(ALNUM, 43),
			user_id: row.user_id,
			created_at: isoNow(),
		};
		await env.DB.batch([
			env.DB.prepare(
				"INSERT INTO tap_tokens (kid, access_token, mac_key, user_id, created_at) VALUES (?, ?, ?, ?, ?)",
			).bind(t.kid, t.access_token, t.mac_key, t.user_id, t.created_at),
			// One token per device login; keep the ten most recent per player.
			env.DB.prepare(
				"DELETE FROM tap_tokens WHERE user_id = ?1 AND kid NOT IN (SELECT kid FROM tap_tokens WHERE user_id = ?1 ORDER BY created_at DESC LIMIT 10)",
			).bind(t.user_id),
		]);
		return tapOk(tokenData(t));
	}

	// The SDK's token validity check. A token this server never issued (for example a real
	// TapTap one left on the device) is reported invalid, which makes the SDK ask for a new login.
	if (grant === "refresh_token") {
		const t = await env.DB.prepare("SELECT * FROM tap_tokens WHERE kid = ?")
			.bind(form.get("token") ?? "")
			.first<TokenRow>();
		return t
			? tapOk(tokenData(t))
			: tapErr(400, "invalid_grant", "Unknown token.");
	}

	return tapErr(400, "unsupported_grant_type", "Unsupported grant type.");
}

function parseMac(header: string | null): Record<string, string> | null {
	const m = header?.match(/^MAC\s+(.+)$/i);
	if (!m) return null;
	const out: Record<string, string> = {};
	for (const p of m[1].matchAll(/(\w+)="([^"]*)"/g)) out[p[1]] = p[2];
	return out.id ? out : null;
}

/** mac = base64(HMAC-SHA1(mac_key, "ts\nnonce\nMETHOD\npath?query\nhost\nport\n\n")) */
async function macVerifies(
	req: Request,
	url: URL,
	mac: Record<string, string>,
	key: string,
): Promise<boolean> {
	// Behind a relay the client signed for TapTap's host, not this Worker's.
	for (const host of [url.hostname, "open.tapapis.cn"]) {
		for (const port of ["443", "80"]) {
			const base = `${mac.ts}\n${mac.nonce}\n${req.method}\n${url.pathname}${url.search}\n${host}\n${port}\n\n`;
			if (safeEqual(await hmacSha1B64(key, base), mac.mac ?? "")) return true;
		}
	}
	return false;
}

export async function profile(
	req: Request,
	env: Env,
	url: URL,
	basicOnly: boolean,
): Promise<Response> {
	const mac = parseMac(req.headers.get("authorization"));
	if (!mac) return tapErr(401, "access_denied", "Missing MAC authorization.");
	const t = await env.DB.prepare(
		"SELECT tap_tokens.mac_key, users.openid, users.unionid, users.nickname, users.discord_name FROM tap_tokens JOIN users ON users.id = tap_tokens.user_id WHERE tap_tokens.kid = ?",
	)
		.bind(mac.id)
		.first<
			Pick<TokenRow, "mac_key"> &
				Pick<UserRow, "openid" | "unionid" | "nickname" | "discord_name">
		>();
	if (!t) return tapErr(401, "access_denied", "Unknown token.");
	if (!(await macVerifies(req, url, mac, t.mac_key))) {
		console.warn("profile: MAC signature did not verify", {
			strict: env.STRICT_MAC === "1",
		});
		if (env.STRICT_MAC === "1")
			return tapErr(401, "access_denied", "Bad MAC signature.");
	}
	const ids = { openid: t.openid, unionid: t.unionid };
	return tapOk(
		basicOnly
			? ids
			: { name: t.nickname || t.discord_name, avatar: "", ...ids },
	);
}
