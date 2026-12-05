// Phigros cloud-sync Worker: answers, on one origin, the requests the game would send to
// TapTap's account servers and to its TDS (LeanCloud) save backend. Routing is by path only,
// so it does not matter which of those hostnames a relay or patched client mapped here.
//
// TapTap's real-name / anti-addiction service (tds-tapsdk.cn.tapapis.com) is deliberately
// not handled here.
import * as backups from "./backups";
import * as discord from "./discord";
import * as lc from "./leancloud";
import * as relay from "./relay";
import * as tap from "./taptap";
import { isoNow, json, overLimit, readCapped, type Env } from "./util";

/** The relay names the host the game was really calling in this header. */
const ORIGINAL_HOST = "x-phi-original-host";

/**
 * Whether an unanswered request plausibly came from the game. Anything on the public internet
 * gets probed for /.env and the like within minutes, and those would bury the game's requests.
 */
const fromGame = (req: Request, url: URL) =>
	req.headers.has(ORIGINAL_HOST) ||
	url.pathname.startsWith("/1.1/") ||
	/LeanCloud|TapTap|UnityPlayer|Dalvik|okhttp/i.test(
		req.headers.get("user-agent") ?? "",
	);

/** Records a request from the game that nothing here answers, so gaps show up when it is pointed at this. */
async function logUnknown(env: Env, req: Request, url: URL): Promise<void> {
	console.warn("unhandled request", req.method, url.pathname);
	if (await overLimit(env, req, "log")) return;
	const made = await env.DB.prepare(
		"INSERT INTO unknown_requests (ts, method, host, path, query, ua) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
	)
		.bind(
			isoNow(),
			req.method,
			(req.headers.get(ORIGINAL_HOST) ?? url.hostname).slice(0, 100),
			url.pathname.slice(0, 300),
			[...url.searchParams.keys()].join(",").slice(0, 300),
			(req.headers.get("user-agent") ?? "").slice(0, 200),
		)
		.first<{ id: number }>();
	if (made && made.id % 50 === 0)
		await env.DB.prepare("DELETE FROM unknown_requests WHERE id <= ?")
			.bind(made.id - 500)
			.run();
}

const TRACED = /^\/(1\.1\/(?!date$)|f\/|_upload\/|oauth2\/|account\/)/;
const SAVE_LIST = /^\/1\.1\/(gamesaves|classes\/_GameSave)\/?$/;
const SAVE_WRITE = /^\/1\.1\/(gamesaves|classes\/_GameSave)(\/[^/]*)?$/;

const TRACE_MAX_BODY = 256 * 1024;

async function readJsonCapped(
	msg: Pick<Request, "headers" | "body"> | null,
	max: number,
): Promise<unknown> {
	if (!msg) return null;
	const raw = await readCapped(msg, max).catch(() => null);
	if (!raw || !raw.byteLength) return null;
	try {
		return JSON.parse(new TextDecoder().decode(raw));
	} catch {
		return null;
	}
}

function safeDecodeQuery(search: string): string {
	try {
		return decodeURIComponent(search);
	} catch {
		return search;
	}
}

/**
 * Keeps what the game asked and what it was told (`pnpm trace`), so that a sync that went wrong
 * can be read back. A file's key and an upload's token are credentials, so those are cut short.
 *
 * Every kept request is a written row, so by default only requests that came through the relay
 * and were refused are kept. TRACE=all keeps every game request, for looking into a problem;
 * TRACE=off keeps none.
 */
async function trace(
	env: Env,
	req: Request,
	url: URL,
	status: number,
	answer: Response | null,
	sent: Request | null,
): Promise<void> {
	if (await overLimit(env, req, "log")) {
		await answer?.body?.cancel().catch(() => {});
		await sent?.body?.cancel().catch(() => {});
		return;
	}
	const notes: string[] = [];
	const body = (await readJsonCapped(answer, TRACE_MAX_BODY)) as {
		results?: { gameFile?: { url?: unknown } }[];
		code?: unknown;
		error?: unknown;
	} | null;
	if (body && status < 300 && Array.isArray(body.results)) {
		notes.push(
			`saves=${body.results.length} with-file=${body.results.filter((r) => typeof r?.gameFile?.url === "string").length}`,
		);
	} else if (body && status >= 400) {
		notes.push(
			`refused: ${String(body.code ?? "")} ${String(body.error ?? "").slice(0, 80)}`,
		);
	}
	// A save write: which fields, and which file it points at (ids are not secrets; keys and tokens are).
	let wrote: Record<
		string,
		{ __type?: unknown; className?: unknown; objectId?: unknown } | undefined
	> | null = null;
	if (status === 413) {
		await sent?.body?.cancel().catch(() => {});
	} else {
		wrote = (await readJsonCapped(sent, TRACE_MAX_BODY)) as Record<
			string,
			{ __type?: unknown; className?: unknown; objectId?: unknown } | undefined
		> | null;
	}
	if (wrote && typeof wrote === "object") {
		const f = wrote.gameFile;
		notes.push(
			`sent: ${Object.keys(wrote).join(",").slice(0, 80)}${f ? `; gameFile=${String(f.__type ?? "?")}/${String(f.className ?? "-")}/${String(f.objectId ?? "none").slice(0, 8)}` : ""}`,
		);
	}
	const note = notes.join(" | ").slice(0, 300);
	const path = url.pathname.replace(
		/^\/(f|_upload)\/.*?([^/]{0,6})(\/[^/]*)?$/,
		"/$1/…$2$3",
	);
	const made = await env.DB.prepare(
		"INSERT INTO trace (ts, method, host, path, query, status, note, ua) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
	)
		.bind(
			isoNow(),
			req.method,
			(req.headers.get(ORIGINAL_HOST) ?? url.hostname).slice(0, 100),
			path.slice(0, 200),
			safeDecodeQuery(url.search).slice(0, 300),
			status,
			note,
			(req.headers.get("user-agent") ?? "").slice(0, 120),
		)
		.first<{ id: number }>();
	// Trimmed now and then, not with every row.
	if (made && made.id % 50 === 0)
		await env.DB.prepare("DELETE FROM trace WHERE id <= ?")
			.bind(made.id - 400)
			.run();
}

/** Whether this request and its answer are worth a row in the trace. */
function traced(env: Env, req: Request, url: URL, status: number): boolean {
	if (env.TRACE === "off" || !TRACED.test(url.pathname)) return false;
	return (
		env.TRACE === "all" || (status >= 400 && req.headers.has(ORIGINAL_HOST))
	);
}

/**
 * A relay sends a /1.1/ query base64url-encoded in one parameter, q64. LeanCloud's queries are
 * JSON in the URL, which a web firewall in front of this Worker can take for an attack and
 * answer itself; the game then finds no cloud save and uploads a new one.
 */
function unpackQuery(url: URL): void {
	const packed = url.pathname.startsWith("/1.1/")
		? url.searchParams.get("q64")
		: null;
	if (!packed) return;
	try {
		url.search = new TextDecoder().decode(
			Uint8Array.from(atob(packed.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
				c.charCodeAt(0),
			),
		);
	} catch {
		// not a packed query: leave it as it came
	}
}

async function route(
	req: Request,
	env: Env,
	exec: ExecutionContext,
	url: URL,
): Promise<Response | null> {
	const { method } = req;
	const path = url.pathname;
	const read = method === "GET" || method === "HEAD";

	if (path.startsWith("/1.1/")) return lc.handle(req, env, exec, url);
	if (path === "/authorize" && read) return tap.authorizePage(req, env, url);
	if (path === "/auth/discord/start" && read)
		return discord.start(req, env, url);
	if (path === "/auth/discord/callback" && read)
		return discord.callback(req, env, url);
	if (path === "/auth/confirm" && method === "POST")
		return discord.confirm(req, env);
	if (path === "/auth/poll" && read) return discord.poll(env, url);
	if (path === "/relay" || path.startsWith("/relay/"))
		return relay.handle(req, env, url);
	if (path === "/bind/session" && read) return lc.sessionFor(req, env, url);
	if (path.startsWith("/api/")) return tap.webAppApi();
	if (path === "/bind/account" && method === "POST")
		return lc.accountSession(req, env);
	if (path === "/bind/revoke" && method === "POST")
		return lc.revokeSession(req, env);
	if (path === "/bind/backups" && read) return backups.list(req, env, url);
	if (path === "/bind/backups" && method === "POST")
		return backups.change(req, env);
	if (path === "/bind/backups/file" && read) return backups.file(req, env, url);
	if (path === "/oauth2/v1/token" && method === "POST")
		return tap.token(req, env);
	if (path === "/account/profile/v1" && read)
		return tap.profile(req, env, url, false);
	if (path === "/account/basic-info/v1" && read)
		return tap.profile(req, env, url, true);
	if (path.startsWith("/_upload/") && method === "PUT")
		return lc.upload(req, env, path.slice("/_upload/".length));
	if (path.startsWith("/f/") && read)
		return lc.download(req, env, path.slice("/f/".length));
	if (path === "/favicon.ico" && read)
		return new Response(null, { status: 204 });
	if (path === "/" && read)
		return new Response(
			"Phigros cloud-sync (unofficial). Sign in with Discord at /authorize.\n",
		);
	return null;
}

export default {
	async fetch(
		req: Request,
		env: Env,
		exec: ExecutionContext,
	): Promise<Response> {
		const url = new URL(req.url);
		unpackQuery(url);
		// A copy of a save write's body for the trace; the handler reads the original.
		const sent =
			env.TRACE !== "off" &&
			SAVE_WRITE.test(url.pathname) &&
			(req.method === "POST" || req.method === "PUT")
				? req.clone()
				: null;
		try {
			const res = await route(req, env, exec, url);
			if (res) {
				if (traced(env, req, url, res.status)) {
					const lean = url.pathname.startsWith("/1.1/");
					const answer =
						lean &&
						(res.status >= 400 ||
							(req.method === "GET" && SAVE_LIST.test(url.pathname)))
							? res.clone()
							: null;
					exec.waitUntil(
						trace(env, req, url, res.status, answer, sent).catch((e) =>
							console.warn("trace failed", e),
						),
					);
				} else if (sent?.body) {
					exec.waitUntil(sent.body.cancel().catch(() => {}));
				}
				return res;
			}
			if (sent?.body) exec.waitUntil(sent.body.cancel().catch(() => {}));
			if (fromGame(req, url)) exec.waitUntil(logUnknown(env, req, url));
			return json({ code: 404, error: "API not found." }, 404);
		} catch (e) {
			if (sent?.body) exec.waitUntil(sent.body.cancel().catch(() => {}));
			console.error("request failed", req.method, url.pathname, e);
			return json({ code: 1, error: "Internal server error." }, 500);
		}
	},
} satisfies ExportedHandler<Env>;
