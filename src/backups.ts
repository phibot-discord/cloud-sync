import {
	isFileRef,
	keepHistory,
	MAX_KEEP,
	pruneOwner,
	referenced,
} from "./leancloud";
import { isService } from "./relay";
import { isoNow, json, type Env } from "./util";

const DISCORD_ID = /^\d{5,25}$/;
const FILE_ID = /^[0-9a-f]{24}$/;
const OWNER = "(SELECT id FROM users WHERE discord_id = ?1)";
const REFS = referenced(OWNER);
const PINNED = `(SELECT COUNT(*) FROM files p WHERE p.user_id = ${OWNER} AND p.uploaded = 1 AND p.pinned = 1 AND p.id NOT IN (${REFS}))`;

type Json = Record<string, any>;

type FileInfo = {
	id: string;
	size: number | null;
	created_at: string;
	pinned: number;
};

type SaveInfo = {
	id: string;
	data: string;
	history: string | null;
	updated_at: string;
};

type Entry = {
	file: string;
	summary?: string | null;
	modifiedAt?: string | null;
	replacedAt?: string | null;
};

export type Backups = {
	keep: number;
	maxKeep: number;
	current: {
		id: string;
		size: number | null;
		createdAt: string;
		summary: string | null;
		modifiedAt: string | null;
	} | null;
	backups: {
		id: string;
		size: number | null;
		createdAt: string;
		pinned: boolean;
		summary: string | null;
		modifiedAt: string | null;
		replacedAt: string | null;
	}[];
};

export function backupReads(
	env: Env,
	discordId: string,
): D1PreparedStatement[] {
	return [
		env.DB.prepare(
			"SELECT id, keep_backups FROM users WHERE discord_id = ?1",
		).bind(discordId),
		env.DB.prepare(
			`SELECT id, size, created_at, pinned FROM files WHERE user_id = ${OWNER} AND uploaded = 1 ORDER BY created_at DESC`,
		).bind(discordId),
		env.DB.prepare(
			`SELECT id, data, history, updated_at FROM game_saves WHERE user_id = ${OWNER}`,
		).bind(discordId),
	];
}

function parse(json: string | null): unknown {
	try {
		return JSON.parse(json ?? "null");
	} catch {
		return null;
	}
}

const isoOf = (v: unknown) =>
	typeof (v as Json | null)?.iso === "string" ? (v as Json).iso : null;

export function backupsOf(env: Env, results: D1Result[]): Backups | null {
	const user = results[0]?.results[0] as
		| { keep_backups: number | null }
		| undefined;
	if (!user) return null;
	const files = results[1].results as FileInfo[];
	const saves = (results[2].results as SaveInfo[])
		.map((s) => {
			const data = (parse(s.data) ?? {}) as Json;
			const history = parse(s.history);
			const fileRefs = Object.values(data)
				.filter(isFileRef)
				.map((v) => v.objectId);
			return {
				file: isFileRef(data.gameFile) ? data.gameFile.objectId : null,
				fileRefs,
				summary: typeof data.summary === "string" ? data.summary : null,
				modifiedAt: isoOf(data.modifiedAt) ?? s.updated_at,
				history: (Array.isArray(history) ? history : []) as Entry[],
			};
		})
		.sort((a, b) => b.modifiedAt.localeCompare(a.modifiedAt));
	const refs = new Set(saves.flatMap((s) => s.fileRefs));
	const known = new Map<string, Entry>();
	for (const s of saves)
		for (const e of s.history)
			if (typeof e?.file === "string") known.set(e.file, e);
	const latest = saves[0];
	const now = latest?.file
		? files.find((f) => f.id === latest.file)
		: undefined;
	const keep = Math.min(MAX_KEEP, user.keep_backups ?? keepHistory(env));
	return {
		keep,
		maxKeep: MAX_KEEP,
		current:
			now && latest
				? {
						id: now.id,
						size: now.size,
						createdAt: now.created_at,
						summary: latest.summary,
						modifiedAt: latest.modifiedAt,
					}
				: null,
		backups: files
			.filter(
				(f) =>
					!refs.has(f.id) &&
					(known.has(f.id) ||
						f.pinned === 1 ||
						!now ||
						f.created_at < now.created_at),
			)
			.map((f) => {
				const e = known.get(f.id);
				return {
					id: f.id,
					size: f.size,
					createdAt: f.created_at,
					pinned: f.pinned === 1,
					summary: e?.summary ?? null,
					modifiedAt: e?.modifiedAt ?? null,
					replacedAt: e?.replacedAt ?? null,
				};
			}),
	};
}

const refuse = (status: number, code: string) => json({ code }, status);

export async function list(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	if (!isService(req, env)) return refuse(401, "unauthorized");
	const discordId = url.searchParams.get("discordId") ?? "";
	if (!DISCORD_ID.test(discordId)) return refuse(400, "bad_request");
	const state = backupsOf(env, await env.DB.batch(backupReads(env, discordId)));
	return state ? json(state) : refuse(404, "no_account");
}

export async function file(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response> {
	if (!isService(req, env)) return refuse(401, "unauthorized");
	const discordId = url.searchParams.get("discordId") ?? "";
	const id = url.searchParams.get("id") ?? "";
	if (!DISCORD_ID.test(discordId) || !FILE_ID.test(id))
		return refuse(400, "bad_request");
	const f = await env.DB.prepare(
		`SELECT size, created_at, content FROM files WHERE id = ?2 AND user_id = ${OWNER} AND uploaded = 1`,
	)
		.bind(discordId, id)
		.first<{
			size: number;
			created_at: string;
			content: ArrayBuffer | number[];
		}>();
	if (!f) return refuse(404, "no_file");
	return new Response(new Uint8Array(f.content ?? []), {
		headers: {
			"content-type": "application/octet-stream",
			"content-length": String(f.size),
			"last-modified": new Date(f.created_at).toUTCString(),
			"cache-control": "private, no-store",
		},
	});
}

type Action = "restore" | "pin" | "unpin" | "delete" | "keep";
const ACTIONS: readonly Action[] = [
	"restore",
	"pin",
	"unpin",
	"delete",
	"keep",
];

const ACTIVE_SAVE = `SELECT id FROM game_saves WHERE user_id = ${OWNER} ORDER BY COALESCE(json_extract(data, '$.modifiedAt.iso'), updated_at) DESC, updated_at DESC LIMIT 1`;
const SUMMARY_OF = `(SELECT json_extract(h.value, '$.summary') FROM game_saves gs, json_each(gs.history) h WHERE gs.user_id = ${OWNER} AND json_extract(h.value, '$.file') = ?2 ORDER BY gs.updated_at DESC, CAST(h.key AS INTEGER) DESC LIMIT 1)`;
const APPEND_AND_TRIM_HISTORY = `(SELECT COALESCE(json_group_array(json(v)), '[]') FROM (SELECT v FROM (SELECT CAST(key AS INTEGER) AS k, value AS v FROM json_each(json_insert(COALESCE(history, '[]'), '$[#]', json_object('file', json_extract(data, '$.gameFile.objectId'), 'summary', json_extract(data, '$.summary'), 'modifiedAt', json_extract(data, '$.modifiedAt.iso'), 'replacedAt', ?3))) ORDER BY k DESC LIMIT 8) ORDER BY k ASC))`;

function writes(
	env: Env,
	action: Action,
	discordId: string,
	id: string,
	keep: number,
): D1PreparedStatement[] {
	const prune = pruneOwner(env, OWNER, discordId);
	const now = isoNow();
	if (action === "pin")
		return [
			env.DB.prepare(
				`UPDATE files SET pinned = 1 WHERE id = ?2 AND user_id = ${OWNER} AND uploaded = 1 AND pinned = 0 AND id NOT IN (${REFS}) AND ${PINNED} < MIN(?3, COALESCE((SELECT keep_backups FROM users WHERE discord_id = ?1), ?4))`,
			).bind(discordId, id, MAX_KEEP, keepHistory(env)),
		];
	if (action === "unpin")
		return [
			env.DB.prepare(
				`UPDATE files SET pinned = 0 WHERE id = ?2 AND user_id = ${OWNER} AND pinned = 1`,
			).bind(discordId, id),
			prune,
		];
	if (action === "delete")
		return [
			env.DB.prepare(
				`DELETE FROM files WHERE id = ?2 AND user_id = ${OWNER} AND uploaded = 1 AND id NOT IN (${REFS})`,
			).bind(discordId, id),
		];
	if (action === "keep")
		return [
			env.DB.prepare(
				`UPDATE users SET keep_backups = ?2 WHERE discord_id = ?1 AND ${PINNED} <= ?2`,
			).bind(discordId, keep),
			prune,
		];
	return [
		env.DB.prepare(
			`UPDATE game_saves SET data = json_set(data, '$.gameFile', json_object('__type', 'Pointer', 'className', '_File', 'objectId', ?2), '$.summary', ${SUMMARY_OF}, '$.modifiedAt', json_object('__type', 'Date', 'iso', ?3)), history = ${APPEND_AND_TRIM_HISTORY}, updated_at = ?3 WHERE id = (${ACTIVE_SAVE}) AND ${SUMMARY_OF} IS NOT NULL AND EXISTS (SELECT 1 FROM files WHERE id = ?2 AND user_id = ${OWNER} AND uploaded = 1 AND id NOT IN (${REFS}))`,
		).bind(discordId, id, now),
		env.DB.prepare(
			`UPDATE files SET pinned = 0 WHERE id = ?2 AND user_id = ${OWNER} AND pinned = 1 AND id IN (${REFS})`,
		).bind(discordId, id),
		env.DB.prepare(
			`UPDATE files SET updated_at = ?2 WHERE user_id = ${OWNER} AND id = (SELECT json_extract(h.value, '$.file') FROM game_saves gs, json_each(gs.history) h WHERE gs.id = (${ACTIVE_SAVE}) AND json_extract(h.value, '$.replacedAt') = ?2 ORDER BY CAST(h.key AS INTEGER) DESC LIMIT 1)`,
		).bind(discordId, now),
		prune,
	];
}

function whyNot(action: Action, state: Backups, id: string): string {
	if (action === "keep") return "unpin_first";
	if (state.current?.id === id) return "current";
	const b = state.backups.find((f) => f.id === id);
	if (!b) return "no_file";
	if (action === "pin") return b.pinned ? "" : "pin_limit";
	if (action === "unpin") return b.pinned ? "failed" : "";
	if (action === "restore") return b.summary ? "no_save" : "no_summary";
	return "failed";
}

export async function change(req: Request, env: Env): Promise<Response> {
	if (!isService(req, env)) return refuse(401, "unauthorized");
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
		action?: unknown;
		id?: unknown;
		keep?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	const action = ACTIONS.find((a) => a === body?.action);
	const id = typeof body?.id === "string" ? body.id : "";
	const keep = Number(body?.keep);
	if (
		!DISCORD_ID.test(discordId) ||
		!action ||
		(action === "keep"
			? !Number.isInteger(keep) || keep < 1 || keep > MAX_KEEP
			: !FILE_ID.test(id))
	)
		return refuse(400, "bad_request");
	const write = writes(env, action, discordId, id, keep);
	const done = await env.DB.batch([...write, ...backupReads(env, discordId)]);
	const state = backupsOf(env, done.slice(write.length));
	if (!state) return refuse(404, "no_account");
	const changed = done[0].meta.changes > 0;
	const code = changed ? "" : whyNot(action, state, id);
	return code
		? json({ code, backups: state }, 409)
		: json({ ok: true, changed, backups: state });
}
