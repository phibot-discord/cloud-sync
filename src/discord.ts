// Sign-in with Discord, split across two places:
//   the game's login screen   GET /authorize (taptap.ts) creates a login and waits on GET /auth/poll
//   the system browser        GET /auth/discord/start -> Discord -> GET /auth/discord/callback -> POST /auth/confirm
import { confirmPage, messagePage } from "./pages";
import {
	ALNUM,
	ALNUM_LOWER,
	SDK_REDIRECT,
	isoNow,
	json,
	newObjectId,
	newSessionToken,
	publicOrigin,
	randHex,
	randString,
	readCapped,
	safeEqual,
	unixNow,
	type Env,
	type UserRow,
} from "./util";

interface LoginRow {
	id: string;
	poll_key: string;
	confirm_key: string | null;
	user_code: string;
	sdk_state: string | null;
	code_challenge: string | null;
	for_game: number;
	status: "pending" | "authenticated" | "approved" | "denied";
	user_id: string | null;
	expires_at: number;
}

const LOGIN_TTL_SECONDS = 600;

const discordBase = (env: Env) =>
	(env.DISCORD_BASE || "https://discord.com").replace(/\/+$/, "");
const callbackUrl = (env: Env, req: Request) =>
	`${publicOrigin(env, req)}/auth/discord/callback`;

export const discordReady = (env: Env) =>
	Boolean(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET);

const expired = () =>
	messagePage(
		"This sign-in has expired",
		"Go back to the game and start again.",
		410,
	);

const liveLogin = (env: Env, id: string | null) =>
	env.DB.prepare("SELECT * FROM logins WHERE id = ? AND expires_at > ?")
		.bind(id ?? "", unixNow())
		.first<LoginRow>();

export async function createLogin(
	env: Env,
	sdk: { state: string | null; codeChallenge: string | null; forGame: boolean },
): Promise<LoginRow> {
	const login: LoginRow = {
		id: randHex(16),
		poll_key: randHex(16),
		confirm_key: null,
		user_code: randString("0123456789", 4),
		sdk_state: sdk.state?.slice(0, 512) ?? null,
		code_challenge: sdk.codeChallenge?.slice(0, 512) ?? null,
		for_game: sdk.forGame ? 1 : 0,
		status: "pending",
		user_id: null,
		expires_at: unixNow() + LOGIN_TTL_SECONDS,
	};
	const insert = env.DB.prepare(
		"INSERT INTO logins (id, poll_key, user_code, sdk_state, code_challenge, for_game, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
	).bind(
		login.id,
		login.poll_key,
		login.user_code,
		login.sdk_state,
		login.code_challenge,
		login.for_game,
		login.expires_at,
	);
	await env.DB.batch(
		Math.random() < 1 / 16
			? [
					env.DB.prepare("DELETE FROM logins WHERE expires_at <= ?").bind(
						unixNow(),
					),
					insert,
				]
			: [insert],
	);
	return login;
}

/** GET /auth/discord/start?id=: sends the browser to Discord, carrying the login id as the OAuth state. */
export async function start(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	const login = await liveLogin(env, url.searchParams.get("id"));
	if (!login || login.status !== "pending") return expired();
	const to = new URL(`${discordBase(env)}/oauth2/authorize`);
	to.search = new URLSearchParams({
		client_id: env.DISCORD_CLIENT_ID ?? "",
		response_type: "code",
		scope: "identify",
		redirect_uri: callbackUrl(env, req),
		state: login.id,
		// Skips Discord's consent screen for someone who has approved this before.
		prompt: "none",
	}).toString();
	return Response.redirect(to.toString(), 302);
}

async function discordIdentity(
	req: Request,
	env: Env,
	code: string,
): Promise<{ id: string; name: string } | null> {
	const tokenRes = await fetch(`${discordBase(env)}/api/oauth2/token`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({
			client_id: env.DISCORD_CLIENT_ID ?? "",
			client_secret: env.DISCORD_CLIENT_SECRET ?? "",
			grant_type: "authorization_code",
			code,
			redirect_uri: callbackUrl(env, req),
		}),
		signal: AbortSignal.timeout(10_000),
	});
	if (!tokenRes.ok) {
		await tokenRes.body?.cancel();
		console.warn("discord token exchange failed", tokenRes.status);
		return null;
	}
	const { access_token } = (await tokenRes.json()) as { access_token?: string };
	const meRes = await fetch(`${discordBase(env)}/api/users/@me`, {
		headers: { authorization: `Bearer ${access_token}` },
		signal: AbortSignal.timeout(10_000),
	});
	if (!meRes.ok) {
		await meRes.body?.cancel();
		console.warn("discord identity lookup failed", meRes.status);
		return null;
	}
	const me = (await meRes.json()) as {
		id?: string;
		username?: string;
		global_name?: string | null;
	};
	if (typeof me.id !== "string" || !/^\d{5,25}$/.test(me.id)) return null;
	return {
		id: me.id,
		name: (me.global_name || me.username || "Discord user").slice(0, 64),
	};
}

/**
 * The account for a Discord identity, created when it has none. Null when sign-ups are closed
 * and it has none. A sign-in keeps the stored name up to date; `rename` is off for a caller
 * that does not have the name from Discord itself.
 */
export async function accountFor(
	env: Env,
	who: { id: string; name: string },
	rename = true,
): Promise<UserRow | null> {
	const existing = await env.DB.prepare(
		"SELECT * FROM users WHERE discord_id = ?",
	)
		.bind(who.id)
		.first<UserRow>();
	if (existing) {
		if (!rename) return existing;
		if (existing.discord_name !== who.name) {
			await env.DB.prepare("UPDATE users SET discord_name = ? WHERE id = ?")
				.bind(who.name, existing.id)
				.run();
		}
		return { ...existing, discord_name: who.name };
	}
	if (env.REGISTRATION === "closed") return null;
	const at = isoNow();
	const user: UserRow = {
		id: newObjectId(),
		discord_id: who.id,
		discord_name: who.name,
		openid: randString(ALNUM, 22),
		unionid: randString(ALNUM, 22),
		session_token: newSessionToken(),
		short_id: randString(ALNUM_LOWER, 8),
		nickname: null,
		extra: "{}",
		created_at: at,
		updated_at: at,
	};
	// Two first sign-ins racing: the second insert is ignored and the first row is read back.
	await env.DB.prepare(
		"INSERT INTO users (id, discord_id, discord_name, openid, unionid, session_token, short_id, extra, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (discord_id) DO NOTHING",
	)
		.bind(
			user.id,
			user.discord_id,
			user.discord_name,
			user.openid,
			user.unionid,
			user.session_token,
			user.short_id,
			user.extra,
			at,
			at,
		)
		.run();
	return env.DB.prepare("SELECT * FROM users WHERE discord_id = ?")
		.bind(who.id)
		.first<UserRow>();
}

const settle = (
	env: Env,
	id: string,
	from: LoginRow["status"],
	to: LoginRow["status"],
) =>
	env.DB.prepare("UPDATE logins SET status = ? WHERE id = ? AND status = ?")
		.bind(to, id, from)
		.run();

/** GET /auth/discord/callback: Discord has said who this is; ask them to confirm before the game is let in. */
export async function callback(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	const login = await liveLogin(env, url.searchParams.get("state"));
	if (!login || login.status !== "pending") return expired();
	const code = url.searchParams.get("code");
	if (!code) {
		await settle(env, login.id, "pending", "denied");
		return messagePage(
			"Sign-in cancelled",
			"Nothing was changed. You can close this tab.",
			200,
		);
	}
	const who = await discordIdentity(req, env, code);
	if (!who)
		return messagePage(
			"Discord sign-in failed",
			"Discord did not confirm the sign-in. Go back to the game and try again.",
			502,
		);
	const user = await accountFor(env, who);
	if (!user) {
		await settle(env, login.id, "pending", "denied");
		return messagePage(
			"Sign-ups are closed",
			"This service is not taking new accounts right now.",
			403,
		);
	}
	const confirmKey = randHex(16);
	await env.DB.prepare(
		"UPDATE logins SET status = 'authenticated', user_id = ?, confirm_key = ? WHERE id = ? AND status = 'pending'",
	)
		.bind(user.id, confirmKey, login.id)
		.run();
	return confirmPage({
		id: login.id,
		confirmKey,
		name: user.discord_name,
		userCode: login.user_code,
	});
}

const CONFIRM_MAX_BODY = 16 * 1024;

/** POST /auth/confirm: the Continue / Cancel choice from the confirmation page. */
export async function confirm(req: Request, env: Env): Promise<Response> {
	const ct = (req.headers.get("content-type") ?? "").toLowerCase();
	const isUrlEncoded = ct.startsWith("application/x-www-form-urlencoded");
	const isMultipart = ct.startsWith("multipart/form-data");
	if (!isUrlEncoded && !isMultipart) {
		await req.body?.cancel().catch(() => {});
		return expired();
	}
	const raw = await readCapped(req, CONFIRM_MAX_BODY);
	if (!raw) return expired();
	let id = "";
	let key = "";
	let okVal = "";
	if (isUrlEncoded) {
		const params = new URLSearchParams(new TextDecoder().decode(raw));
		id = params.get("id") ?? "";
		key = params.get("key") ?? "";
		okVal = params.get("ok") ?? "";
	} else {
		const form = await new Request("https://local/confirm", {
			method: "POST",
			headers: { "content-type": req.headers.get("content-type") ?? "" },
			body: raw,
		})
			.formData()
			.catch(() => null);
		if (!form) return expired();
		id = String(form.get("id") ?? "");
		key = String(form.get("key") ?? "");
		okVal = String(form.get("ok") ?? "");
	}
	const login = await liveLogin(env, id);
	if (
		!login ||
		login.status !== "authenticated" ||
		!login.confirm_key ||
		!safeEqual(key, login.confirm_key)
	) {
		return expired();
	}
	if (okVal !== "1") {
		await settle(env, login.id, "authenticated", "denied");
		return messagePage(
			"Sign-in cancelled",
			"Nothing was changed. You can close this tab.",
			200,
		);
	}
	await settle(env, login.id, "authenticated", "approved");
	return messagePage(
		"Signed in",
		login.for_game
			? "Go back to Phigros — it continues on its own. You can close this tab."
			: "You can close this tab.",
		200,
	);
}

/** GET /auth/poll: what the waiting login screen asks every couple of seconds. An outcome is handed out once. */
export async function poll(env: Env, url: URL): Promise<Response> {
	const login = await env.DB.prepare(
		"SELECT logins.*, users.discord_name FROM logins LEFT JOIN users ON users.id = logins.user_id WHERE logins.id = ? AND logins.expires_at > ?",
	)
		.bind(url.searchParams.get("id") ?? "", unixNow())
		.first<LoginRow & { discord_name: string | null }>();
	if (!login || !safeEqual(url.searchParams.get("key") ?? "", login.poll_key))
		return json({ status: "expired" });
	if (login.status === "pending" || login.status === "authenticated")
		return json({ status: "pending" });

	const taken = await env.DB.prepare(
		"DELETE FROM logins WHERE id = ? RETURNING id",
	)
		.bind(login.id)
		.first();
	if (!taken) return json({ status: "expired" });
	const state = encodeURIComponent(login.sdk_state ?? "");
	if (login.status === "denied") {
		return json({
			status: "denied",
			...(login.for_game
				? { returnUrl: `${SDK_REDIRECT}?error=access_denied&state=${state}` }
				: {}),
		});
	}
	if (login.discord_name === null) return json({ status: "expired" });
	if (!login.for_game)
		return json({ status: "approved", name: login.discord_name });

	const code = randHex(24);
	await env.DB.batch([
		env.DB.prepare("DELETE FROM auth_codes WHERE expires_at < ?").bind(
			unixNow(),
		),
		env.DB.prepare(
			"INSERT INTO auth_codes (code, user_id, code_challenge, expires_at) VALUES (?, ?, ?, ?)",
		).bind(code, login.user_id, login.code_challenge, unixNow() + 300),
	]);
	return json({
		status: "approved",
		returnUrl: `${SDK_REDIRECT}?code=${code}&state=${state}`,
	});
}
