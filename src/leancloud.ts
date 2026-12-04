// The slice of the TDS (LeanCloud) REST API that the game's cloud save uses, served at
// /1.1/* in place of rak3ffdi.cloud.tds1.tapapis.cn. Client: LeanCloud C# SDK 1.0.3.
import { accountFor } from "./discord";
import { isService } from "./relay";
import {
	isoNow,
	json,
	newObjectId,
	newSessionToken,
	publicOrigin,
	randHex,
	readCapped,
	safeEqual,
	type Env,
	type FileRow,
	type SaveRow,
	type UserRow,
} from "./util";

const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

type Json = Record<string, any>;

interface LcResult {
	status: number;
	body: unknown;
}

interface Ctx {
	env: Env;
	exec: ExecutionContext;
	origin: string;
	user: UserRow | null;
}

interface Authed extends Ctx {
	user: UserRow;
}

interface Args {
	id: string;
	q: URLSearchParams;
	body: Json;
}

const MAX_BODY = 256 * 1024;
const MAX_OBJECT = 64 * 1024;
const MAX_SAVES = 20;
const MAX_FILES = 50;

/** A save file is stored in one D1 row, and D1 caps a row at 2 MB. */
const D1_BLOB_CEILING = 1_900_000;
const maxSaveBytes = (env: Env) =>
	Math.min(Number(env.MAX_SAVE_BYTES) || 1024 * 1024, D1_BLOB_CEILING);

/** Every files column except `content`: the bytes are only read when a file is downloaded. */
const FILE_COLS =
	"id, user_id, key, name, mime_type, meta, upload_token, uploaded, size, created_at, updated_at";

const ok = (body: unknown, status = 200): LcResult => ({ status, body });
const err = (status: number, code: number, error: string): LcResult => ({
	status,
	body: { code, error },
});
const notFound = () => err(404, 101, "Object not found.");
const malformedPath = () => err(400, 107, "Malformed path.");
const ptr = (className: string, objectId: string) => ({
	__type: "Pointer",
	className,
	objectId,
});
const isDelete = (v: any) => v && typeof v === "object" && v.__op === "Delete";
export const isFileRef = (v: any): v is { objectId: string } =>
	v &&
	typeof v === "object" &&
	typeof v.objectId === "string" &&
	(v.__type === "File" || (v.__type === "Pointer" && v.className === "_File"));

function userJson(u: UserRow, withSession: boolean, authData?: Json): Json {
	return {
		...JSON.parse(u.extra),
		objectId: u.id,
		username: u.discord_name,
		// TDS fills a new account's nickname from the TapTap profile, and the game shows it as the
		// player's name ("GUEST" without one). Here it is the Discord name until the player sets another.
		nickname: u.nickname || u.discord_name,
		shortId: u.short_id,
		emailVerified: false,
		mobilePhoneVerified: false,
		authData: authData ?? { taptap: { openid: u.openid, unionid: u.unionid } },
		createdAt: u.created_at,
		updatedAt: u.updated_at,
		...(withSession ? { sessionToken: u.session_token } : {}),
	};
}

/** A file's URL names it by id, which is how it is found; the random part of its key is what makes the URL unguessable. */
const fileUrl = (origin: string, f: Pick<FileRow, "id" | "key">) =>
	`${origin}/f/${f.id}/${f.key.split("/").map(encodeURIComponent).join("/")}`;

function fileJson(f: FileRow, origin: string): Json {
	return {
		objectId: f.id,
		name: f.name,
		url: fileUrl(origin, f),
		key: f.key,
		bucket: "saves",
		provider: "s3",
		mime_type: f.mime_type,
		metaData: JSON.parse(f.meta),
		createdAt: f.created_at,
		updatedAt: f.updated_at,
	};
}

/**
 * A save's file pointers come back included: the pointer with the file's own fields beside it,
 * which is the only form the game's SDK reads as a file. Given anything else it sees a save
 * with no file, ignores it, and uploads a new save instead of syncing.
 */
function saveJson(
	row: SaveRow,
	files: Map<string, FileRow>,
	origin: string,
): Json {
	const data: Json = JSON.parse(row.data);
	for (const [k, v] of Object.entries(data)) {
		const f = isFileRef(v) ? files.get(v.objectId) : undefined;
		if (f) data[k] = { ...ptr("_File", f.id), ...fileJson(f, origin) };
	}
	return {
		...data,
		user: ptr("_User", row.user_id),
		objectId: row.id,
		createdAt: row.created_at,
		updatedAt: row.updated_at,
	};
}

const filesOf = (c: Authed) =>
	c.env.DB.prepare(
		`SELECT ${FILE_COLS} FROM files WHERE user_id = ? AND uploaded = 1`,
	).bind(c.user.id);

// ---------------------------------------------------------------- users

/** POST /1.1/users with authData.taptap: what TDSUser.LoginWithTapTap() sends after the SDK login. */
async function loginWithAuthData(c: Ctx, body: Json): Promise<LcResult> {
	const t = body?.authData?.taptap;
	const invalid = () => err(400, 251, "Invalid TapTap access token.");
	if (!t || typeof t.kid !== "string" || typeof t.mac_key !== "string")
		return invalid();
	// Real TDS validates the token with TapTap; here it must be one this server issued.
	const user = await c.env.DB.prepare(
		"SELECT tap_tokens.mac_key, users.* FROM tap_tokens JOIN users ON users.id = tap_tokens.user_id WHERE tap_tokens.kid = ?",
	)
		.bind(t.kid)
		.first<UserRow & { mac_key: string }>();
	if (!user || !safeEqual(user.mac_key, t.mac_key)) return invalid();
	return ok(userJson(user, true, { taptap: t }));
}

const USER_PROTECTED = new Set([
	"objectId",
	"createdAt",
	"updatedAt",
	"username",
	"password",
	"sessionToken",
	"authData",
	"shortId",
	"email",
	"emailVerified",
	"mobilePhoneNumber",
	"mobilePhoneVerified",
	"ACL",
	"__type",
	"className",
]);

async function getUser(c: Authed, { id }: Args): Promise<LcResult> {
	return id === c.user.id ? ok(userJson(c.user, true)) : notFound();
}

async function updateUser(c: Authed, { id, q, body }: Args): Promise<LcResult> {
	if (id !== c.user.id)
		return err(
			403,
			206,
			"The user cannot be altered by a client without the session.",
		);
	const extra: Json = JSON.parse(c.user.extra);
	let nickname = c.user.nickname;
	for (const [k, v] of Object.entries(body)) {
		if (USER_PROTECTED.has(k) || UNSAFE_KEYS.has(k)) continue;
		if (k === "nickname")
			nickname = typeof v === "string" ? v.slice(0, 64) : null;
		else if (isDelete(v)) delete extra[k];
		else extra[k] = v;
	}
	const extraText = JSON.stringify(extra);
	if (extraText.length > 8192) return err(400, 116, "Object too large.");
	const updatedAt = isoNow();
	await c.env.DB.prepare(
		"UPDATE users SET nickname = ?, extra = ?, updated_at = ? WHERE id = ?",
	)
		.bind(nickname, extraText, updatedAt, id)
		.run();
	const fresh: UserRow = {
		...c.user,
		nickname,
		extra: extraText,
		updated_at: updatedAt,
	};
	sessions.set(fresh.session_token, { user: fresh, at: Date.now() });
	return ok(
		q.get("fetchWhenSave") === "true"
			? userJson(fresh, true)
			: { objectId: id, updatedAt },
	);
}

// ---------------------------------------------------------------- files

const cleanName = (s: unknown, fallback: string) =>
	(typeof s === "string"
		? s.replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64)
		: "") || fallback;

/** POST /1.1/fileTokens: registers a file and tells the SDK where to PUT its bytes. */
async function createFileToken(c: Authed, { body }: Args): Promise<LcResult> {
	const max = maxSaveBytes(c.env);
	const meta: Json =
		body.metaData && typeof body.metaData === "object" ? body.metaData : {};
	if (JSON.stringify(meta).length > 2048)
		return err(400, 116, "Object too large.");
	if (Number(meta.size) > max) return err(413, 116, "File too large.");
	const at = isoNow();
	const name = cleanName(body.name, "file");
	const prefix = cleanName(body.prefix ?? meta.prefix, "gamesaves");
	const f: FileRow = {
		id: newObjectId(),
		user_id: c.user.id,
		// The random segment is what keeps the download URL unguessable.
		key: `${prefix}/${randHex(16)}/${name}`,
		name,
		mime_type:
			typeof body.mime_type === "string"
				? body.mime_type.slice(0, 100)
				: "application/octet-stream",
		meta: JSON.stringify(meta),
		upload_token: randHex(24),
		uploaded: 0,
		size: null,
		created_at: at,
		updated_at: at,
	};
	// The quota is checked by the insert itself: one statement instead of a count and an insert.
	const insert = c.env.DB.prepare(
		"INSERT INTO files (id, user_id, key, name, mime_type, meta, upload_token, created_at, updated_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8 WHERE (SELECT COUNT(*) FROM files WHERE user_id = ?2) < ?9",
	).bind(
		f.id,
		f.user_id,
		f.key,
		f.name,
		f.mime_type,
		f.meta,
		f.upload_token,
		at,
		MAX_FILES,
	);
	let made = (await insert.run()).meta.changes;
	if (!made)
		made = (await c.env.DB.batch([prune(c.env, c.user.id), insert]))[1].meta
			.changes;
	if (!made) return err(403, 119, "File quota reached.");
	// provider "s3" selects the SDK's simplest uploader: a single PUT of the bytes to upload_url.
	// The token names the file by id, so that an upload finds its row by primary key.
	const token = `${f.id}.${f.upload_token}`;
	return ok(
		{
			...fileJson(f, c.origin),
			token,
			upload_url: `${c.origin}/_upload/${token}`,
		},
		201,
	);
}

/** POST /1.1/fileCallback: the SDK reports whether its upload worked. */
async function fileCallback(c: Ctx, { body }: Args): Promise<LcResult> {
	if (body.result === false && typeof body.token === "string") {
		const [id, secret] = body.token.split(".");
		if (id && secret)
			await c.env.DB.prepare(
				"DELETE FROM files WHERE id = ? AND upload_token = ? AND uploaded = 0",
			)
				.bind(id, secret)
				.run();
	}
	return ok({});
}

async function getFile(c: Authed, { id }: Args): Promise<LcResult> {
	const f = await c.env.DB.prepare(
		`SELECT ${FILE_COLS} FROM files WHERE id = ? AND user_id = ? AND uploaded = 1`,
	)
		.bind(id, c.user.id)
		.first<FileRow>();
	return f ? ok(fileJson(f, c.origin)) : notFound();
}

/**
 * The game deletes a save file once a newer one replaces it. Here the replaced file is the
 * backup, and files are trimmed in the same step as a save write (see prune), so this has
 * nothing to do and touches no table.
 */
async function deleteFile(): Promise<LcResult> {
	return ok({});
}

/**
 * Tells the web UI which session reads this Discord account's save, so it can bind the two
 * without the player pasting a token. Best effort: a later save write tells it again.
 */
export async function notifyWebui(
	env: Env,
	user: Pick<UserRow, "discord_id" | "session_token">,
): Promise<void> {
	if (!env.WEBUI_BIND_URL || !env.WEBUI_BIND_KEY) return;
	try {
		const res = await fetch(env.WEBUI_BIND_URL, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				authorization: `Bearer ${env.WEBUI_BIND_KEY}`,
			},
			body: JSON.stringify({
				discordId: user.discord_id,
				sessionToken: user.session_token,
			}),
			signal: AbortSignal.timeout(10_000),
		});
		if (!res.ok) console.warn("web UI did not take the binding", res.status);
		await res.body?.cancel();
	} catch (e) {
		console.warn("web UI could not be reached", e);
	}
}

/**
 * POST /bind/account, from the web UI: this Discord account's session here, with an account
 * opened for it if it has none. For copying a save in before the game has ever signed in; the
 * name is only used for a new account, and a later sign-in from the game puts Discord's own.
 */
export async function accountSession(
	req: Request,
	env: Env,
): Promise<Response> {
	if (!isService(req, env)) return json({ code: "unauthorized" }, 401);
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
		name?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	if (!/^\d{5,25}$/.test(discordId)) return json({ code: "bad_request" }, 400);
	const name =
		typeof body?.name === "string" && body.name.trim()
			? body.name.trim().slice(0, 64)
			: "Discord user";
	const user = await accountFor(env, { id: discordId, name }, false);
	return user
		? json({ sessionToken: user.session_token })
		: json({ code: "registration_closed" }, 403);
}

/**
 * GET /bind/session?discordId=..., from the web UI: the session that reads this Discord
 * account's save, once it has one. What notifyWebui pushes, for a web UI to ask for instead:
 * one this Worker cannot reach (a preview behind a login wall), or after a notice that was lost.
 */
export async function sessionFor(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	if (!isService(req, env)) return json({ code: "unauthorized" }, 401);
	const discordId = url.searchParams.get("discordId") ?? "";
	if (!/^\d{5,25}$/.test(discordId)) return json({ code: "bad_request" }, 400);
	const user = await env.DB.prepare(
		"SELECT session_token, (SELECT COUNT(*) FROM game_saves WHERE user_id = users.id) AS saves FROM users WHERE discord_id = ?",
	)
		.bind(discordId)
		.first<{ session_token: string; saves: number }>();
	if (!user) return json({ code: "no_account" }, 404);
	if (!user.saves) return json({ code: "no_save" }, 404);
	return json({ sessionToken: user.session_token });
}

export async function revokeSession(req: Request, env: Env): Promise<Response> {
	if (!isService(req, env)) return json({ code: "unauthorized" }, 401);
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	if (!/^\d{5,25}$/.test(discordId)) return json({ code: "bad_request" }, 400);
	const fresh = newSessionToken();
	const owner = "(SELECT id FROM users WHERE discord_id = ?)";
	const [before, renewed] = await env.DB.batch<{ session_token: string }>([
		env.DB.prepare("SELECT session_token FROM users WHERE discord_id = ?").bind(
			discordId,
		),
		env.DB.prepare(
			"UPDATE users SET session_token = ?, updated_at = ? WHERE discord_id = ?",
		).bind(fresh, isoNow(), discordId),
		env.DB.prepare(`DELETE FROM tap_tokens WHERE user_id = ${owner}`).bind(
			discordId,
		),
		env.DB.prepare(`DELETE FROM auth_codes WHERE user_id = ${owner}`).bind(
			discordId,
		),
	]);
	if (!renewed.meta.changes) return json({ code: "no_account" }, 404);
	const old = before.results[0]?.session_token;
	if (old) sessions.delete(old);
	return json({ sessionToken: fresh });
}

/** How many replaced save files a player keeps as backups. */
export function keepHistory(env: Env): number {
	const n = Number(env.KEEP_HISTORY ?? 1);
	return Number.isInteger(n) && n >= 0 ? Math.min(n, MAX_KEEP) : 1;
}

export const MAX_KEEP = 2;

/** The ids of the files a player's saves point at. */
export const referenced = (owner: string) =>
	`SELECT json_extract(j.value, '$.objectId') FROM game_saves s, json_each(s.data) j WHERE s.user_id = ${owner} AND j.type = 'object' AND json_extract(j.value, '$.objectId') IS NOT NULL`;

/**
 * One statement that deletes a player's files no save points at, beyond the newest
 * KEEP_HISTORY uploaded ones: the backups. It goes in the same batch as the save write, so trimming
 * costs no round trip of its own. A file not yet ten minutes old is left alone: an upload on
 * its way to being attached to a save looks unreferenced too.
 */
export function pruneOwner(
	env: Env,
	owner: string,
	value: string,
): D1PreparedStatement {
	const settle =
		Number(env.BACKUP_SETTLE_SECONDS) > 0
			? Number(env.BACKUP_SETTLE_SECONDS)
			: 600;
	const refs = referenced(owner);
	const keep = `MAX(0, MIN(?4, COALESCE((SELECT keep_backups FROM users WHERE id = ${owner}), ?3)) - (SELECT COUNT(*) FROM files p WHERE p.user_id = ${owner} AND p.uploaded = 1 AND p.pinned = 1 AND p.id NOT IN (${refs})))`;
	return env.DB.prepare(
		`DELETE FROM files WHERE user_id = ${owner} AND created_at < ?2 AND pinned = 0 AND id NOT IN (${refs}) AND id NOT IN (SELECT f.id FROM files f WHERE f.user_id = ${owner} AND f.uploaded = 1 AND f.pinned = 0 AND f.id NOT IN (${refs}) ORDER BY f.created_at DESC LIMIT ${keep})`,
	).bind(
		value,
		new Date(Date.now() - settle * 1000).toISOString(),
		keepHistory(env),
		MAX_KEEP,
	);
}

const prune = (env: Env, userId: string) => pruneOwner(env, "?1", userId);

/** PUT /_upload/<id>.<secret>: the bytes of a file registered through fileTokens. */
export async function upload(
	req: Request,
	env: Env,
	token: string,
): Promise<Response> {
	const [id, secret] = token.split(".");
	if (!id || !secret)
		return json({ code: 101, error: "Unknown upload token." }, 404);
	const bytes = await readCapped(req, maxSaveBytes(env));
	if (!bytes) return json({ code: 116, error: "File too large." }, 413);
	if (bytes.byteLength === 0)
		return json({ code: 100, error: "Empty upload." }, 400);
	// One statement: the row is found by its id, and taken only if the secret fits and nothing was uploaded yet.
	const stored = await env.DB.prepare(
		"UPDATE files SET content = ?, uploaded = 1, size = ?, updated_at = ? WHERE id = ? AND upload_token = ? AND uploaded = 0",
	)
		.bind(bytes, bytes.byteLength, isoNow(), id, secret)
		.run();
	if (stored.meta.changes) return new Response(null, { status: 200 });
	const known = await env.DB.prepare(
		"SELECT 1 FROM files WHERE id = ? AND upload_token = ?",
	)
		.bind(id, secret)
		.first();
	return known
		? json({ code: 137, error: "Already uploaded." }, 409)
		: json({ code: 101, error: "Unknown upload token." }, 404);
}

/** GET /f/<id>/<key>: file download. As on TapTap's CDN, the unguessable key is the only credential. */
export async function download(
	req: Request,
	env: Env,
	raw: string,
): Promise<Response> {
	const head = req.method === "HEAD";
	let path: string;
	try {
		path = decodeURIComponent(raw);
	} catch {
		return new Response("Not found", { status: 404 });
	}
	const cut = path.indexOf("/");
	const f =
		cut > 0
			? await env.DB.prepare(
					`SELECT mime_type, size${head ? "" : ", content"} FROM files WHERE id = ? AND key = ? AND uploaded = 1`,
				)
					.bind(path.slice(0, cut), path.slice(cut + 1))
					.first<{
						mime_type: string;
						size: number;
						content?: ArrayBuffer | number[];
					}>()
			: null;
	if (!f) return new Response("Not found", { status: 404 });
	// Always serve save blobs as inert downloads so untrusted mime_type cannot run JS on this origin.
	const headers = {
		"content-type": "application/octet-stream",
		"content-length": String(f.size),
		"content-disposition": "attachment",
		"x-content-type-options": "nosniff",
		"content-security-policy": "sandbox",
		"cache-control": "private, no-store",
	};
	// D1 returns a BLOB as an array of byte values.
	return new Response(head ? null : new Uint8Array(f.content ?? []), {
		headers,
	});
}

// ---------------------------------------------------------------- _GameSave

const SAVE_RESERVED = new Set([
	"objectId",
	"createdAt",
	"updatedAt",
	"user",
	"__type",
	"className",
]);

/** The files a save write points at. */
const fileIdsIn = (body: Json): string[] =>
	Object.values(body)
		.filter(isFileRef)
		.map((v) => v.objectId)
		.slice(0, 8);

/** Which of these are uploaded files of the caller's: asked in the same round trip as the save itself. */
function ownFiles(c: Authed, ids: string[]): D1PreparedStatement {
	const marks = ids.map(() => "?").join(", ") || "''";
	return c.env.DB.prepare(
		`SELECT id FROM files WHERE user_id = ? AND uploaded = 1 AND id IN (${marks})`,
	).bind(c.user.id, ...ids);
}

/** Applies a client write to a save's stored fields. Returns an error result, or null when applied. */
function mergeSave(data: Json, body: Json, own: Set<string>): LcResult | null {
	for (const [k, v] of Object.entries(body)) {
		if (SAVE_RESERVED.has(k) || UNSAFE_KEYS.has(k)) continue;
		if (isDelete(v)) {
			delete data[k];
		} else if (isFileRef(v)) {
			if (!own.has(v.objectId))
				return err(400, 101, `File for "${k}" not found.`);
			data[k] = ptr("_File", v.objectId);
		} else {
			data[k] = v;
		}
	}
	return JSON.stringify(data).length > MAX_OBJECT
		? err(400, 116, "Object too large.")
		: null;
}

const ORDERS: Record<string, string> = {
	createdAt: "created_at ASC",
	"-createdAt": "created_at DESC",
	updatedAt: "updated_at ASC",
	"-updatedAt": "updated_at DESC",
};

/** GET /1.1/classes/_GameSave. Saves are owner-only, so every query is scoped to the caller. */
async function listSaves(c: Authed, { q }: Args): Promise<LcResult> {
	let where: Json;
	try {
		where = JSON.parse(q.get("where") ?? "{}") ?? {};
	} catch {
		return err(400, 107, "Malformed where.");
	}
	if (
		typeof where.user?.objectId === "string" &&
		where.user.objectId !== c.user.id
	)
		return ok({ results: [] });
	const binds: unknown[] = [c.user.id];
	let filter = "user_id = ?";
	if (typeof where.objectId === "string") {
		filter += " AND id = ?";
		binds.push(where.objectId);
	}
	const limit = Math.min(Math.max(Number(q.get("limit") ?? 100) || 0, 0), 1000);
	const skip = Math.max(Number(q.get("skip") ?? 0) || 0, 0);
	const order = ORDERS[q.get("order") ?? "createdAt"] ?? ORDERS.createdAt;
	// The saves and the files they point at, in one round trip.
	const [rows, fileRows] = await c.env.DB.batch<SaveRow | FileRow>([
		c.env.DB.prepare(
			`SELECT * FROM game_saves WHERE ${filter} ORDER BY ${order} LIMIT ? OFFSET ?`,
		).bind(...binds, limit, skip),
		filesOf(c),
	]);
	const files = new Map((fileRows.results as FileRow[]).map((f) => [f.id, f]));
	const out: Json = {
		results: (rows.results as SaveRow[]).map((r) =>
			saveJson(r, files, c.origin),
		),
	};
	if (q.get("count") === "1") {
		const n = await c.env.DB.prepare(
			`SELECT COUNT(*) AS n FROM game_saves WHERE ${filter}`,
		)
			.bind(...binds)
			.first<{ n: number }>();
		out.count = n?.n ?? 0;
	}
	return ok(out);
}

async function createSave(c: Authed, { q, body }: Args): Promise<LcResult> {
	const [count, mine] = await c.env.DB.batch<{ n: number } | { id: string }>([
		c.env.DB.prepare(
			"SELECT COUNT(*) AS n FROM game_saves WHERE user_id = ?",
		).bind(c.user.id),
		ownFiles(c, fileIdsIn(body)),
	]);
	if (((count.results[0] as { n: number } | undefined)?.n ?? 0) >= MAX_SAVES)
		return err(403, 119, "Save quota reached.");
	const data: Json = {};
	const bad = mergeSave(
		data,
		body,
		new Set((mine.results as { id: string }[]).map((f) => f.id)),
	);
	if (bad) return bad;
	const at = isoNow();
	const row: SaveRow = {
		id: newObjectId(),
		user_id: c.user.id,
		data: JSON.stringify(data),
		created_at: at,
		updated_at: at,
	};
	const whole = q.get("fetchWhenSave") === "true";
	const done = await c.env.DB.batch<FileRow>([
		c.env.DB.prepare(
			"INSERT INTO game_saves (id, user_id, data, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		).bind(row.id, row.user_id, row.data, at, at),
		prune(c.env, c.user.id),
		...(whole ? [filesOf(c)] : []),
	]);
	c.exec.waitUntil(notifyWebui(c.env, c.user));
	return ok(
		whole
			? saveJson(row, new Map(done[2].results.map((f) => [f.id, f])), c.origin)
			: { objectId: row.id, createdAt: at },
		201,
	);
}

async function getSave(c: Authed, { id }: Args): Promise<LcResult> {
	const [found, fileRows] = await c.env.DB.batch<SaveRow | FileRow>([
		c.env.DB.prepare(
			"SELECT * FROM game_saves WHERE id = ? AND user_id = ?",
		).bind(id, c.user.id),
		filesOf(c),
	]);
	const row = found.results[0] as SaveRow | undefined;
	return row
		? ok(
				saveJson(
					row,
					new Map((fileRows.results as FileRow[]).map((f) => [f.id, f])),
					c.origin,
				),
			)
		: notFound();
}

const HISTORY_MAX = 8;

function replaced(
	history: string | null | undefined,
	before: { file: unknown; summary: unknown; modifiedAt: unknown },
	now: unknown,
	at: string,
): string | null {
	const old = isFileRef(before.file) ? before.file.objectId : null;
	const next = isFileRef(now) ? now.objectId : null;
	if (!old || old === next) return history ?? null;
	let list: Json[] = [];
	try {
		const parsed = JSON.parse(history ?? "[]");
		if (Array.isArray(parsed)) list = parsed;
	} catch {}
	list.push({
		file: old,
		summary: typeof before.summary === "string" ? before.summary : null,
		modifiedAt:
			typeof (before.modifiedAt as Json | undefined)?.iso === "string"
				? (before.modifiedAt as Json).iso
				: null,
		replacedAt: at,
	});
	return JSON.stringify(list.slice(-HISTORY_MAX));
}

async function updateSave(c: Authed, { id, q, body }: Args): Promise<LcResult> {
	const [found, mine] = await c.env.DB.batch<SaveRow | { id: string }>([
		c.env.DB.prepare(
			"SELECT * FROM game_saves WHERE id = ? AND user_id = ?",
		).bind(id, c.user.id),
		ownFiles(c, fileIdsIn(body)),
	]);
	const row = found.results[0] as SaveRow | undefined;
	if (!row) return notFound();
	const data: Json = JSON.parse(row.data);
	const before = {
		file: data.gameFile,
		summary: data.summary,
		modifiedAt: data.modifiedAt,
	};
	const bad = mergeSave(
		data,
		body,
		new Set((mine.results as { id: string }[]).map((f) => f.id)),
	);
	if (bad) return bad;
	const updatedAt = isoNow();
	const fresh: SaveRow = {
		...row,
		data: JSON.stringify(data),
		history: replaced(row.history, before, data.gameFile, updatedAt),
		updated_at: updatedAt,
	};
	// The write, and the trim of the file it replaced, in one step.
	const whole = q.get("fetchWhenSave") === "true";
	const done = await c.env.DB.batch<FileRow>([
		c.env.DB.prepare(
			"UPDATE game_saves SET data = ?, history = ?, updated_at = ? WHERE id = ?",
		).bind(fresh.data, fresh.history ?? null, fresh.updated_at, id),
		prune(c.env, c.user.id),
		...(whole ? [filesOf(c)] : []),
	]);
	c.exec.waitUntil(notifyWebui(c.env, c.user));
	return ok(
		whole
			? saveJson(
					fresh,
					new Map(done[2].results.map((f) => [f.id, f])),
					c.origin,
				)
			: { objectId: id, updatedAt: fresh.updated_at },
	);
}

async function deleteSave(c: Authed, { id }: Args): Promise<LcResult> {
	const [done] = await c.env.DB.batch([
		c.env.DB.prepare(
			"DELETE FROM game_saves WHERE id = ? AND user_id = ?",
		).bind(id, c.user.id),
		prune(c.env, c.user.id),
	]);
	return done.meta.changes ? ok({}) : notFound();
}

// ---------------------------------------------------------------- routing

type Handler = (c: Authed, a: Args) => Promise<LcResult>;

const CLASS_ROUTES: Record<
	string,
	{ collection?: Record<string, Handler>; object?: Record<string, Handler> }
> = {
	_User: { object: { GET: getUser, PUT: updateUser } },
	_File: { object: { GET: getFile, DELETE: deleteFile } },
	_GameSave: {
		collection: { GET: listSaves, POST: createSave },
		object: { GET: getSave, PUT: updateSave, DELETE: deleteSave },
	},
};

const NO_SESSION = () => err(401, 211, "Could not find user.");

/** Runs one REST call. Null means this server has no such endpoint. */
async function dispatch(
	c: Ctx,
	method: string,
	path: string,
	q: URLSearchParams,
	body: Json,
	inBatch = false,
): Promise<LcResult | null> {
	let seg: string[];
	try {
		seg = path.split("/").filter(Boolean).map(decodeURIComponent);
	} catch {
		return malformedPath();
	}
	// Users, files and saves are reachable both by their own paths and as classes; clients use either.
	if (seg[0] === "users" && seg[1] && seg[1] !== "me")
		seg.splice(0, 1, "classes", "_User");
	if (seg[0] === "files" && seg[1]) seg.splice(0, 1, "classes", "_File");
	if (seg[0] === "gamesaves") seg.splice(0, 1, "classes", "_GameSave");
	const [a, b, id] = seg;
	const args: Args = { id: id ?? "", q, body };

	if (seg.length === 1) {
		if (a === "date" && method === "GET")
			return ok({ __type: "Date", iso: isoNow() });
		if (a === "users" && method === "POST") return loginWithAuthData(c, body);
		if (a === "batch" && method === "POST")
			return inBatch ? null : batch(c, body);
		if (a === "fileCallback" && method === "POST") return fileCallback(c, args);
		if (a === "fileTokens" && method === "POST")
			return c.user ? createFileToken(c as Authed, args) : NO_SESSION();
		return null;
	}
	if (a === "users" && b === "me" && seg.length === 2 && method === "GET") {
		return c.user
			? ok(userJson(c.user, true))
			: err(404, 211, "Could not find user.");
	}
	if (a === "classes" && seg.length <= 3) {
		const handler = CLASS_ROUTES[b]?.[id ? "object" : "collection"]?.[method];
		if (handler) return c.user ? handler(c as Authed, args) : NO_SESSION();
	}
	return null;
}

/** POST /1.1/batch: several calls in one request; the SDK uses it when saving dependent objects. */
async function batch(c: Ctx, body: Json): Promise<LcResult> {
	if (!Array.isArray(body?.requests) || body.requests.length > 20)
		return err(400, 107, "Malformed batch.");
	const out: unknown[] = [];
	for (const r of body.requests) {
		const u = URL.parse(String(r?.path ?? ""), "http://batch");
		const path = u?.pathname.replace(/^\/1\.1\//, "") ?? "";
		const res = !u
			? malformedPath()
			: await dispatch(
					c,
					String(r?.method ?? "GET").toUpperCase(),
					path,
					u.searchParams,
					r?.body ?? {},
					true,
				);
		out.push(
			!res
				? { error: { code: 404, error: "API not found." } }
				: res.status < 300
					? { success: res.body }
					: { error: res.body },
		);
	}
	return ok(out);
}

/**
 * The player a session belongs to. A sync is a handful of requests within seconds, each of
 * which would otherwise look the player up again, so this isolate remembers them briefly.
 */
const SESSION_MEMORY_MS = 30_000;
const sessions = new Map<string, { user: UserRow; at: number }>();

async function userOf(
	env: Env,
	session: string | null,
): Promise<UserRow | null> {
	if (!session) return null;
	const seen = sessions.get(session);
	if (seen && Date.now() - seen.at < SESSION_MEMORY_MS) return seen.user;
	const user = await env.DB.prepare(
		"SELECT * FROM users WHERE session_token = ?",
	)
		.bind(session)
		.first<UserRow>();
	if (user) {
		if (sessions.size >= 500) sessions.clear();
		sessions.set(session, { user, at: Date.now() });
	}
	return user;
}

/** Entry point for /1.1/*. Returns null for endpoints this server does not implement. */
export async function handle(
	req: Request,
	env: Env,
	exec: ExecutionContext,
	url: URL,
): Promise<Response | null> {
	let body: Json = {};
	if (req.method !== "GET" && req.method !== "HEAD") {
		const raw = await readCapped(req, MAX_BODY);
		if (!raw) return json({ code: 116, error: "Request too large." }, 413);
		if (raw.byteLength) {
			try {
				body = JSON.parse(new TextDecoder().decode(raw));
			} catch {
				return json({ code: 107, error: "Malformed json object." }, 400);
			}
			if (!body || typeof body !== "object")
				return json({ code: 107, error: "Malformed json object." }, 400);
		}
	}
	const user = await userOf(env, req.headers.get("x-lc-session"));
	const res = await dispatch(
		{ env, exec, origin: publicOrigin(env, req), user },
		req.method,
		url.pathname.replace(/^\/1\.1\//, ""),
		url.searchParams,
		body,
	);
	return res && json(res.body, res.status);
}
