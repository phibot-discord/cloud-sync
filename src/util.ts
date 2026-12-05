export interface Env {
	DB: D1Database;
	LIMITER?: RateLimit;
	/** Discord application used for sign-in (OAuth2, scope "identify"). */
	DISCORD_CLIENT_ID?: string;
	DISCORD_CLIENT_SECRET?: string;
	/** Origin of Discord's endpoints; only tests change it. */
	DISCORD_BASE?: string;
	/** "open" (default) lets any Discord account sign in; "closed" only ones that already have an account here. */
	REGISTRATION?: string;
	/** Where to tell the web UI that a Discord account has a save here, and the key it expects. Unset: not told. */
	WEBUI_BIND_URL?: string;
	WEBUI_BIND_KEY?: string;
	/** "1" rejects profile requests whose MAC signature does not verify. */
	STRICT_MAC?: string;
	MAX_SAVE_BYTES?: string;
	KEEP_HISTORY?: string;
	/** Origin put into URLs handed to the game and to Discord. Defaults to the request's origin. */
	PUBLIC_URL?: string;
	/** How long a device keeps a relay tunnel, in minutes. Defaults to thirty days. */
	RELAY_LEASE_MINUTES?: string;
	/** How many relay tunnels may run at once, over all players. Defaults to what the relay's ports hold. */
	RELAY_MAX_TUNNELS?: string;
	RELAY_RENEW_MINUTES?: string;
	RELAY_PER_PORT?: string;
	/** What the trace keeps: unset, requests through the relay that were refused; "all", every game request; "off", nothing. */
	TRACE?: string;
	/** How old an unattached file must be before it can be trimmed, in seconds. Ten minutes; shorter only in tests. */
	BACKUP_SETTLE_SECONDS?: string;
}

export interface UserRow {
	id: string;
	discord_id: string;
	discord_name: string;
	openid: string;
	unionid: string;
	session_token: string;
	short_id: string;
	nickname: string | null;
	extra: string;
	created_at: string;
	updated_at: string;
}

export interface TokenRow {
	kid: string;
	access_token: string;
	mac_key: string;
	user_id: string;
	created_at: string;
}

export interface FileRow {
	id: string;
	user_id: string;
	key: string;
	name: string;
	mime_type: string;
	meta: string;
	upload_token: string;
	uploaded: number;
	size: number | null;
	created_at: string;
	updated_at: string;
}

export interface SaveRow {
	id: string;
	user_id: string;
	data: string;
	history?: string | null;
	created_at: string;
	updated_at: string;
}

/** Where the game's login SDK expects to be sent once sign-in is done; the only place a login is ever handed to. */
export const SDK_REDIRECT = "tapoauth://authorize";

export const isoNow = () => new Date().toISOString();
export const unixNow = () => Math.floor(Date.now() / 1000);

export const ALNUM_LOWER = "abcdefghijklmnopqrstuvwxyz0123456789";
export const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + ALNUM_LOWER;

const toHex = (buf: ArrayBuffer | Uint8Array) =>
	Array.from(buf instanceof Uint8Array ? buf : new Uint8Array(buf), (b) =>
		b.toString(16).padStart(2, "0"),
	).join("");

export const randHex = (bytes: number) =>
	toHex(crypto.getRandomValues(new Uint8Array(bytes)));

/** Uniform random string over `alphabet` (rejection sampling, no modulo bias). */
export function randString(alphabet: string, length: number): string {
	const limit = 256 - (256 % alphabet.length);
	let out = "";
	while (out.length < length) {
		for (const b of crypto.getRandomValues(new Uint8Array(length * 2))) {
			if (b < limit && out.length < length)
				out += alphabet[b % alphabet.length];
		}
	}
	return out;
}

/** LeanCloud objectIds are 24 hex characters. */
export const newObjectId = () => randHex(12);

/**
 * Session tokens have LeanCloud's shape (25 alphanumerics) so existing tools accept them, and
 * start with "CS", which LeanCloud's all-lowercase tokens never do, so tools can tell which
 * server a token belongs to.
 */
export const newSessionToken = () => "CS" + randString(ALNUM_LOWER, 23);

const enc = new TextEncoder();

function toB64(buf: ArrayBuffer): string {
	let s = "";
	for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
	return btoa(s);
}

export const b64ToUrl = (s: string) =>
	s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export async function sha256B64Url(s: string): Promise<string> {
	return b64ToUrl(toB64(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}

export async function sha256Hex(s: string): Promise<string> {
	return toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}

export async function hmacSha1B64(
	key: string,
	message: string,
): Promise<string> {
	const k = await crypto.subtle.importKey(
		"raw",
		enc.encode(key),
		{ name: "HMAC", hash: "SHA-1" },
		false,
		["sign"],
	);
	return toB64(await crypto.subtle.sign("HMAC", k, enc.encode(message)));
}

export async function hmacSha256Hex(
	key: string,
	message: string,
): Promise<string> {
	const k = await crypto.subtle.importKey(
		"raw",
		enc.encode(key),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	return toHex(await crypto.subtle.sign("HMAC", k, enc.encode(message)));
}

/** Constant-time string comparison. */
export function safeEqual(a: string, b: string): boolean {
	const x = enc.encode(a);
	const y = enc.encode(b);
	let diff = x.length ^ y.length;
	for (let i = 0; i < x.length; i++)
		diff |= x[i] ^ (y[i % (y.length || 1)] ?? 0);
	return diff === 0;
}

export function json(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: {
			"content-type": "application/json; charset=utf-8",
			"cache-control": "no-store",
		},
	});
}

let cachedRelayKeyHash: { hash: string | null; at: number } | null = null;
const RELAY_HASH_TTL_MS = 60_000;

export function setCachedRelayKeyHash(hash: string | null): void {
	cachedRelayKeyHash = { hash, at: Date.now() };
}

async function getRelayKeyHash(env: Env): Promise<string | null> {
	const now = Date.now();
	if (cachedRelayKeyHash && now - cachedRelayKeyHash.at < RELAY_HASH_TTL_MS) {
		return cachedRelayKeyHash.hash;
	}
	const row = await env.DB.prepare("SELECT key_hash FROM relay WHERE id = 1")
		.first<{ key_hash: string | null }>()
		.catch(() => null);
	const hash = row?.key_hash ?? null;
	cachedRelayKeyHash = { hash, at: now };
	return hash;
}

const PEER_TAG = /^[0-9a-f]{16}$/;
const PEER_PROOF = /^[0-9a-f]{64}$/;

export async function overLimit(
	env: Env,
	req: Request,
	prefix: string,
): Promise<boolean> {
	if (!env.LIMITER) return false;
	const peer = req.headers.get("x-phi-relay-peer") ?? "";
	const proof = req.headers.get("x-phi-relay-proof") ?? "";
	if (PEER_TAG.test(peer) && PEER_PROOF.test(proof)) {
		const keyHash = await getRelayKeyHash(env);
		if (keyHash && safeEqual(await hmacSha256Hex(keyHash, peer), proof)) {
			return !(await env.LIMITER.limit({ key: `${prefix}:peer:${peer}` }))
				.success;
		}
	}
	const ip = req.headers.get("cf-connecting-ip") ?? "local";
	return !(await env.LIMITER.limit({ key: `${prefix}:${ip}` })).success;
}

export const publicOrigin = (env: Env, req: Request) =>
	(env.PUBLIC_URL || new URL(req.url).origin).replace(/\/+$/, "");

/** Reads a request or response body, giving up (null) as soon as it exceeds `max` bytes. */
export async function readCapped(
	req: Pick<Request, "headers" | "body">,
	max: number,
): Promise<Uint8Array | null> {
	const declared = Number(req.headers.get("content-length"));
	if (Number.isFinite(declared) && declared > max) {
		await req.body?.cancel().catch(() => {});
		return null;
	}
	if (!req.body) return new Uint8Array();
	const reader = req.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > max) {
			await reader.cancel().catch(() => {});
			return null;
		}
		chunks.push(value);
	}
	const out = new Uint8Array(total);
	let offset = 0;
	for (const c of chunks) {
		out.set(c, offset);
		offset += c.byteLength;
	}
	return out;
}
