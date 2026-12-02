// Plays the game's side of sign-in and cloud save against a running Worker. Discord and the
// web UI's bind endpoint are stood in for by a small server this script runs itself:
//
//   pnpm dev --var PUBLIC_URL:http://127.0.0.1:8787 \
//            --var DISCORD_CLIENT_ID:test-client --var DISCORD_CLIENT_SECRET:test-secret \
//            --var DISCORD_BASE:http://127.0.0.1:8799 \
//            --var WEBUI_BIND_URL:http://127.0.0.1:8799/webui-bind --var WEBUI_BIND_KEY:test-key
//   node test/e2e.mjs            (STRICT=1 when the Worker also has --var STRICT_MAC:1)
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";

const BASE = (process.env.BASE ?? "http://127.0.0.1:8787").replace(/\/+$/, "");
const FAKE_PORT = Number(process.env.FAKE_PORT ?? 8799);
const FAKE = `http://127.0.0.1:${FAKE_PORT}`;
const STRICT = process.env.STRICT === "1";
const CLIENT_ID = "rAK3FfdieFob2Nn8Am";
const ok = (name) => console.log("ok  " + name);
const ptr = (className, objectId) => ({
	__type: "Pointer",
	className,
	objectId,
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- stand-ins for Discord's OAuth endpoints and the web UI's bind endpoint
const binds = [];
const fake = http.createServer(async (req, res) => {
	let body = "";
	for await (const chunk of req) body += chunk;
	const send = (status, data) =>
		res
			.writeHead(status, { "content-type": "application/json" })
			.end(JSON.stringify(data));
	if (req.method === "POST" && req.url === "/api/oauth2/token") {
		const f = new URLSearchParams(body);
		const id = /^code-(\d+)$/.exec(f.get("code") ?? "")?.[1];
		const valid =
			f.get("client_id") === "test-client" &&
			f.get("client_secret") === "test-secret" &&
			f.get("grant_type") === "authorization_code" &&
			f.get("redirect_uri") === `${BASE}/auth/discord/callback`;
		return valid && id
			? send(200, {
					access_token: `at-${id}`,
					token_type: "Bearer",
					scope: "identify",
				})
			: send(400, { error: "invalid_grant" });
	}
	if (req.method === "GET" && req.url === "/api/users/@me") {
		const id = /^Bearer at-(\d+)$/.exec(req.headers.authorization ?? "")?.[1];
		return id
			? send(200, {
					id,
					username: `user${id.slice(-4)}`,
					global_name: `Player ${id.slice(-4)}`,
				})
			: send(401, { message: "401: Unauthorized" });
	}
	if (req.method === "POST" && req.url === "/webui-bind") {
		if (req.headers.authorization !== "Bearer test-key") return send(401, {});
		binds.push(JSON.parse(body));
		return send(200, { status: "bound" });
	}
	send(404, {});
});
await new Promise((resolve) => fake.listen(FAKE_PORT, "127.0.0.1", resolve));

async function lc(method, path, { session, body } = {}) {
	const res = await fetch(`${BASE}/1.1/${path}`, {
		method,
		headers: {
			"X-LC-Id": CLIENT_ID,
			"User-Agent": "LeanCloud-CSharp-SDK/1.0.3",
			...(session ? { "X-LC-Session": session } : {}),
			...(body ? { "Content-Type": "application/json" } : {}),
		},
		body: body && JSON.stringify(body),
	});
	return { status: res.status, json: await res.json() };
}

/** The login screen the game's SDK opens: returns what that page holds and what the SDK sent. */
async function openLogin({ game = true } = {}) {
	const verifier = crypto.randomBytes(48).toString("base64url");
	const sdk = {
		client_id: CLIENT_ID,
		response_type: "code",
		scope: "public_profile",
		state: crypto.randomUUID(),
		code_challenge: crypto
			.createHash("sha256")
			.update(verifier)
			.digest("base64url"),
		code_challenge_method: "S256",
		...(game ? { redirect_uri: "tapoauth://authorize" } : {}),
	};
	const res = await fetch(`${BASE}/authorize?${new URLSearchParams(sdk)}`);
	assert.equal(res.status, 200);
	const html = await res.text();
	return {
		verifier,
		state: sdk.state,
		startUrl: html.match(/id="go" href="([^"]+)"/)[1].replaceAll("&amp;", "&"),
		pollUrl: BASE + JSON.parse(html.match(/fetch\(("[^"]+")/)[1]),
		userCode: html.match(/Confirmation code<b>(\d{4})<\/b>/)[1],
	};
}

const poll = async (login) => (await fetch(login.pollUrl)).json();

/** The browser half: through (fake) Discord as `discordId`, up to the confirmation page. */
async function throughDiscord(login, discordId) {
	const toDiscord = await fetch(login.startUrl, { redirect: "manual" });
	assert.equal(toDiscord.status, 302);
	const at = new URL(toDiscord.headers.get("location"));
	assert.equal(at.origin + at.pathname, `${FAKE}/oauth2/authorize`);
	assert.deepEqual(
		[
			at.searchParams.get("client_id"),
			at.searchParams.get("scope"),
			at.searchParams.get("response_type"),
			at.searchParams.get("redirect_uri"),
		],
		["test-client", "identify", "code", `${BASE}/auth/discord/callback`],
	);
	const back = await fetch(
		`${BASE}/auth/discord/callback?code=code-${discordId}&state=${at.searchParams.get("state")}`,
	);
	const html = await back.text();
	return {
		status: back.status,
		html,
		id: html.match(/name="id" value="([^"]+)"/)?.[1],
		key: html.match(/name="key" value="([^"]+)"/)?.[1],
		userCode: html.match(/Confirmation code<b>(\d{4})<\/b>/)?.[1],
	};
}

const confirm = (c, okValue = "1", key = c.key) =>
	fetch(`${BASE}/auth/confirm`, {
		method: "POST",
		body: new URLSearchParams({ id: c.id, key, ok: okValue }),
	});

async function exchange(code, verifier) {
	const res = await fetch(`${BASE}/oauth2/v1/token`, {
		method: "POST",
		body: new URLSearchParams({
			client_id: CLIENT_ID,
			grant_type: "authorization_code",
			secret_type: "hmac-sha-1",
			code,
			redirect_uri: "tapoauth://authorize",
			code_verifier: verifier,
			version: "3.30.3",
			platform: "android",
		}),
	});
	return { status: res.status, json: await res.json() };
}

/** Signs the way the unmodified game does: for TapTap's host on 443, wherever a relay actually sends the request. */
function macHeader(token, method, url, key = token.mac_key) {
	const u = new URL(url);
	const ts = String(Math.floor(Date.now() / 1000)).padStart(10, "0");
	const nonce = crypto.randomBytes(8).toString("hex");
	const base = `${ts}\n${nonce}\n${method}\n${u.pathname}${u.search}\nopen.tapapis.cn\n443\n\n`;
	const mac = crypto.createHmac("sha1", key).update(base).digest("base64");
	return `MAC id="${token.kid}",ts="${ts}",nonce="${nonce}",mac="${mac}"`;
}

async function profile(token, key) {
	const url = `${BASE}/account/profile/v1?client_id=${CLIENT_ID}`;
	const res = await fetch(url, {
		headers: { Authorization: macHeader(token, "GET", url, key) },
	});
	return { status: res.status, json: await res.json() };
}

/** A whole sign-in as the game and the player do it; returns the LeanCloud user and the SDK token. */
async function signIn(discordId) {
	const login = await openLogin();
	const c = await throughDiscord(login, discordId);
	assert.equal(c.status, 200);
	assert.equal((await confirm(c)).status, 200);
	const done = await poll(login);
	const back = new URL(done.returnUrl);
	assert.equal(back.searchParams.get("state"), login.state);
	const code = back.searchParams.get("code");
	const t = await exchange(code, login.verifier);
	assert.equal(t.status, 200);
	const token = t.json.data;
	const p = await profile(token);
	assert.equal(p.status, 200);
	const user = await lc("POST", "users", {
		body: { authData: { taptap: { ...token, ...p.json.data } } },
	});
	assert.equal(user.status, 200);
	return {
		user: user.json,
		token,
		profile: p.json.data,
		code,
		verifier: login.verifier,
	};
}

/** LCFile.Save(): fileTokens -> PUT bytes -> fileCallback. */
async function uploadFile(session, uid, bytes) {
	const ft = await lc("POST", "fileTokens", {
		session,
		body: {
			name: ".save",
			__type: "File",
			mime_type: "application/octet-stream",
			prefix: "gamesaves",
			ACL: { [uid]: { read: true, write: true } },
			metaData: {
				size: bytes.length,
				_checksum: crypto.createHash("md5").update(bytes).digest("hex"),
				prefix: "gamesaves",
			},
		},
	});
	assert.equal(ft.status, 201);
	assert.equal(ft.json.provider, "s3");
	const put = await fetch(ft.json.upload_url, {
		method: "PUT",
		headers: { "Content-Type": "application/octet-stream" },
		body: bytes,
	});
	assert.equal(put.status, 200);
	assert.equal(
		(
			await lc("POST", "fileCallback", {
				session,
				body: { result: true, token: ft.json.token },
			})
		).status,
		200,
	);
	return ft.json;
}

const run = String(crypto.randomInt(1e9, 9e9));
const ALICE = `1000${run}`;
const BOB = `2000${run}`;

try {
	// --- sign-in: the game waits while the browser goes through Discord and confirms
	const login = await openLogin();
	assert.equal((await poll(login)).status, "pending");
	const c = await throughDiscord(login, ALICE);
	assert.equal(
		c.userCode,
		login.userCode,
		"browser and game show the same code",
	);
	assert.match(c.html, /Player /);
	assert.equal(
		(await poll(login)).status,
		"pending",
		"Discord alone does not let the game in",
	);
	assert.equal((await confirm(c, "1", "wrong-key")).status, 410);
	assert.equal((await poll(login)).status, "pending");
	assert.equal((await confirm(c)).status, 200);
	assert.equal(
		(await (await fetch(login.pollUrl.replace(/key=\w+/, "key=guess"))).json())
			.status,
		"expired",
	);
	const approved = await poll(login);
	assert.equal(approved.status, "approved");
	assert.match(approved.returnUrl, /^tapoauth:\/\/authorize\?code=\w+&state=/);
	assert.equal(
		(await poll(login)).status,
		"expired",
		"the outcome is handed out once",
	);
	assert.equal((await confirm(c)).status, 410);
	ok(
		"browser hand-off: poll stays pending until confirmed; outcome is single-use",
	);

	const cancelled = await openLogin();
	assert.equal(
		(await confirm(await throughDiscord(cancelled, ALICE), "0")).status,
		200,
	);
	assert.match(
		(await poll(cancelled)).returnUrl,
		/^tapoauth:\/\/authorize\?error=access_denied&state=/,
	);
	assert.equal(
		(await fetch(`${BASE}/auth/discord/callback?code=code-${ALICE}&state=nope`))
			.status,
		410,
	);
	assert.equal(
		(await fetch(`${BASE}/auth/discord/start?id=nope`, { redirect: "manual" }))
			.status,
		410,
	);
	const refused = await openLogin();
	const badCode = await fetch(
		`${BASE}/auth/discord/callback?code=not-a-code&state=${new URL(refused.startUrl).searchParams.get("id")}`,
	);
	assert.equal(badCode.status, 502);
	ok("cancel, unknown sign-ins and a failed Discord exchange are refused");

	const web = await openLogin({ game: false });
	assert.equal((await confirm(await throughDiscord(web, ALICE))).status, 200);
	assert.deepEqual(await poll(web), {
		status: "approved",
		name: `Player ${ALICE.slice(-4)}`,
	});
	ok("sign-in from a plain browser ends without a game redirect");

	// --- the SDK's token exchange and the LeanCloud login behind it
	const a = await signIn(ALICE);
	assert.equal(a.profile.name, `Player ${ALICE.slice(-4)}`);
	assert.match(a.user.objectId, /^[0-9a-f]{24}$/);
	assert.match(a.user.sessionToken, /^CS[a-z0-9]{23}$/);
	assert.equal((await exchange(a.code, a.verifier)).status, 400);
	const spare = await openLogin();
	await confirm(await throughDiscord(spare, ALICE));
	assert.equal(
		(
			await exchange(
				new URL((await poll(spare)).returnUrl).searchParams.get("code"),
				"not-the-verifier",
			)
		).status,
		400,
	);
	ok(
		"code -> token -> profile -> LeanCloud login; codes are single-use and PKCE-bound",
	);

	assert.equal(
		(await profile(a.token, "wrong-key")).status,
		STRICT ? 401 : 200,
	);
	assert.equal((await profile({ ...a.token, kid: "nope" })).status, 401);
	const forged = await lc("POST", "users", {
		body: { authData: { taptap: { ...a.token, mac_key: "forged" } } },
	});
	assert.deepEqual([forged.status, forged.json.code], [400, 251]);
	const refresh = (token) =>
		fetch(`${BASE}/oauth2/v1/token`, {
			method: "POST",
			body: new URLSearchParams({
				client_id: CLIENT_ID,
				grant_type: "refresh_token",
				token,
				token_type_hint: "access_token",
			}),
		});
	assert.equal((await refresh(a.token.access_token)).status, 200);
	assert.equal((await refresh("a-real-taptap-token")).status, 400);
	ok(
		`tokens this server did not issue are refused (MAC ${STRICT ? "enforced" : "not enforced"})`,
	);

	// --- user object
	const session = a.user.sessionToken;
	const uid = a.user.objectId;
	const me = await lc("GET", "users/me", { session });
	assert.deepEqual(
		[me.status, me.json.objectId, me.json.sessionToken],
		[200, uid, session],
	);
	assert.deepEqual(
		[
			(await lc("GET", "users/me")).status,
			(await lc("GET", "users/me", { session: "bogus" })).json.code,
		],
		[404, 211],
	);
	assert.match(
		(await lc("GET", "users/me", { session })).json.nickname,
		/^Player \d{4}$/,
		"the game shows the nickname as the player name: the Discord name until one is set",
	);
	assert.equal(
		(
			await lc("PUT", `classes/_User/${uid}`, {
				session,
				body: { nickname: "Alice" },
			})
		).status,
		200,
	);
	assert.equal(
		(await lc("GET", `users/${uid}`, { session })).json.nickname,
		"Alice",
	);
	assert.equal((await profile(a.token)).json.data.name, "Alice");
	ok("users/me and nickname update");

	// --- first sync: upload a save, create the row, read it back both ways clients do
	const userPtr = ptr("_User", uid);
	const where = encodeURIComponent(JSON.stringify({ user: userPtr }));
	assert.deepEqual(
		(
			await lc(
				"GET",
				`classes/_GameSave?where=${where}&include=cover,gameFile`,
				{ session },
			)
		).json,
		{ results: [] },
	);
	assert.equal(binds.length, 0);

	const v1 = crypto.randomBytes(15000);
	const f1 = await uploadFile(session, uid, v1);
	const created = await lc("POST", "classes/_GameSave", {
		session,
		body: {
			name: "save",
			summary: "AQIDBA==",
			modifiedAt: { __type: "Date", iso: new Date().toISOString() },
			gameFile: ptr("_File", f1.objectId),
			user: userPtr,
			ACL: { [uid]: { read: true, write: true } },
		},
	});
	assert.equal(created.status, 201);
	const saveId = created.json.objectId;

	// the path the web UI and PhigrosLibrary-based tools read
	let q = await lc(
		"GET",
		`gamesaves/?skip=0&limit=100&where=${where}&include=cover,gameFile`,
		{ session },
	);
	assert.equal(q.json.results.length, 1);
	let save = q.json.results[0];
	assert.deepEqual(
		[save.objectId, save.name, save.summary, save.user.objectId],
		[saveId, "save", "AQIDBA==", uid],
	);
	// the included file must be a pointer to _File carrying the file's fields: the game's SDK reads no other form
	assert.deepEqual(
		[
			save.gameFile.__type,
			save.gameFile.className,
			save.gameFile.objectId,
			save.gameFile.metaData.size,
			save.gameFile.name,
		],
		["Pointer", "_File", f1.objectId, v1.length, ".save"],
	);
	assert.ok(save.modifiedAt.iso && save.createdAt && save.updatedAt);
	assert.ok(
		Buffer.from(await (await fetch(save.gameFile.url)).arrayBuffer()).equals(
			v1,
		),
	);
	assert.deepEqual(
		(await lc("GET", `classes/_GameSave?where=${where}`, { session })).json,
		q.json,
	);
	// The relay's form of the same query, which a firewall in front of the Worker does not read as an attack.
	const packed = (query) => Buffer.from(query).toString("base64url");
	assert.deepEqual(
		(
			await lc(
				"GET",
				`classes/_GameSave?q64=${packed(`where=${where}&include=cover,gameFile`)}`,
				{ session },
			)
		).json,
		q.json,
	);
	const elsewhere = encodeURIComponent(
		JSON.stringify({ user: ptr("_User", "0123456789abcdef01234567") }),
	);
	assert.deepEqual(
		(
			await lc("GET", `classes/_GameSave?q64=${packed(`where=${elsewhere}`)}`, {
				session,
			})
		).json,
		{ results: [] },
		"the packed query is the one answered",
	);
	ok(
		"upload save, create row, read it back through /gamesaves and /classes/_GameSave",
	);

	for (let i = 0; i < 50 && !binds.length; i++) await sleep(100);
	assert.deepEqual(binds, [{ discordId: ALICE, sessionToken: session }]);
	ok("the web UI is told which session reads this Discord account's save");
	// The same, asked for by the web UI: for one this Worker cannot reach, or after a lost notice.
	const pull = (discordId, key = "test-key") =>
		fetch(`${BASE}/bind/session?discordId=${discordId}`, {
			headers: { authorization: `Bearer ${key}` },
		});
	assert.equal((await pull(ALICE, "wrong")).status, 401);
	assert.deepEqual(
		[
			(await pull("4000" + run)).status,
			(await (await pull("4000" + run)).json()).code,
		],
		[404, "no_account"],
	);
	assert.equal((await (await pull(ALICE)).json()).sessionToken, session);
	ok(
		"the web UI can ask which session reads a Discord account's save, once there is one",
	);
	// An account for a Discord id that has never signed in from the game: for copying a save in first.
	const open = (discordId, name, key = "test-key") =>
		fetch(`${BASE}/bind/account`, {
			method: "POST",
			headers: {
				authorization: `Bearer ${key}`,
				"content-type": "application/json",
			},
			body: JSON.stringify({ discordId, name }),
		});
	assert.equal((await open(ALICE, "x", "wrong")).status, 401);
	assert.equal((await open("not-an-id", "x")).status, 400);
	assert.equal(
		(await (await open(ALICE, "Someone else")).json()).sessionToken,
		session,
		"an account that exists is the one given, as it is",
	);
	const opened = (await (await open("5000" + run, "Newcomer")).json())
		.sessionToken;
	assert.match(opened, /^CS[a-z0-9]{23}$/);
	assert.equal(
		(await lc("GET", "users/me", { session: opened })).json.nickname,
		"Newcomer",
	);
	assert.equal(
		(await (await open("5000" + run, "Renamed")).json()).sessionToken,
		opened,
	);
	assert.equal(
		(await lc("GET", "users/me", { session: opened })).json.nickname,
		"Newcomer",
		"only a sign-in from the game changes the name",
	);
	ok(
		"the web UI can open an account for a Discord id, to copy a save into before the game has signed in",
	);
	const revoke = (discordId, key = "test-key") =>
		fetch(`${BASE}/bind/revoke`, {
			method: "POST",
			headers: {
				authorization: `Bearer ${key}`,
				"content-type": "application/json",
			},
			body: JSON.stringify({ discordId }),
		});
	const erin = await signIn(`8000${run}`);
	assert.equal((await revoke(`8000${run}`, "wrong")).status, 401);
	assert.equal((await revoke("not-an-id")).status, 400);
	assert.equal((await revoke(`9000${run}`)).status, 404);
	const renewed = await (await revoke(`8000${run}`)).json();
	assert.match(renewed.sessionToken, /^CS[a-z0-9]{23}$/);
	assert.notEqual(renewed.sessionToken, erin.user.sessionToken);
	assert.equal(
		(await lc("GET", "users/me", { session: erin.user.sessionToken })).status,
		404,
	);
	assert.equal(
		(await lc("GET", "users/me", { session: renewed.sessionToken })).json
			.objectId,
		erin.user.objectId,
	);
	assert.equal((await refresh(erin.token.access_token)).status, 400);
	assert.equal((await profile(erin.token)).status, 401);
	ok(
		"the web UI can sign a player's devices out: a new session, and the game's logins end",
	);

	// --- later sync: new file, update the same row, delete the old file
	const v2 = crypto.randomBytes(16000);
	const f2 = await uploadFile(session, uid, v2);
	const updated = await lc("PUT", `gamesaves/${saveId}?fetchWhenSave=true`, {
		session,
		body: { summary: "BQYHCA==", gameFile: ptr("_File", f2.objectId) },
	});
	assert.equal(updated.status, 200);
	assert.deepEqual(
		[
			updated.json.summary,
			updated.json.gameFile.objectId,
			updated.json.gameFile.url,
		],
		["BQYHCA==", f2.objectId, f2.url],
	);
	assert.equal(
		(await lc("DELETE", `files/${f1.objectId}`, { session })).status,
		200,
	);
	save = (await lc("GET", `classes/_GameSave/${saveId}`, { session })).json;
	assert.deepEqual(
		[save.summary, save.gameFile.objectId, save.name],
		["BQYHCA==", f2.objectId, "save"],
	);
	assert.ok(
		Buffer.from(await (await fetch(save.gameFile.url)).arrayBuffer()).equals(
			v2,
		),
	);
	assert.ok(
		Buffer.from(await (await fetch(f1.url)).arrayBuffer()).equals(v1),
		"previous version is kept as a backup",
	);
	ok("update save; previous file kept as history");

	// --- the same Discord account on a second device reaches the same save
	const again = await signIn(ALICE);
	assert.deepEqual(
		[again.user.objectId, again.user.sessionToken],
		[uid, session],
	);
	q = await lc("GET", `classes/_GameSave?where=${where}`, {
		session: again.user.sessionToken,
	});
	assert.equal(q.json.results[0].gameFile.objectId, f2.objectId);
	ok("second sign-in with the same Discord account reaches the same save");

	// --- another Discord account cannot see or touch it
	const b = await signIn(BOB);
	const bs = b.user.sessionToken;
	assert.notEqual(b.user.objectId, uid);
	assert.deepEqual(
		(await lc("GET", `classes/_GameSave?where=${where}`, { session: bs })).json,
		{ results: [] },
	);
	assert.deepEqual((await lc("GET", "gamesaves", { session: bs })).json, {
		results: [],
	});
	assert.equal(
		(await lc("GET", `classes/_GameSave/${saveId}`, { session: bs })).status,
		404,
	);
	assert.equal(
		(
			await lc("PUT", `classes/_GameSave/${saveId}`, {
				session: bs,
				body: { summary: "x" },
			})
		).status,
		404,
	);
	assert.equal(
		(await lc("DELETE", `gamesaves/${saveId}`, { session: bs })).status,
		404,
	);
	assert.equal(
		(
			await lc("POST", "classes/_GameSave", {
				session: bs,
				body: { name: "save", gameFile: ptr("_File", f2.objectId) },
			})
		).status,
		400,
	);
	assert.equal(
		(
			await lc("PUT", `classes/_User/${uid}`, {
				session: bs,
				body: { nickname: "pwned" },
			})
		).status,
		403,
	);
	assert.equal((await lc("GET", `users/${uid}`, { session: bs })).status, 404);
	assert.equal(
		(await lc("GET", `files/${f2.objectId}`, { session: bs })).status,
		404,
	);
	assert.equal((await lc("GET", "classes/_GameSave")).status, 401);
	ok("saves, files and users are isolated per player");

	// --- limits and odds and ends
	const big = await lc("POST", "fileTokens", {
		session,
		body: { name: ".save", metaData: { size: 1 } },
	});
	assert.equal(
		(
			await fetch(big.json.upload_url, {
				method: "PUT",
				body: Buffer.alloc(5 * 1024 * 1024),
			})
		).status,
		413,
	);
	assert.equal(
		(await fetch(f2.upload_url, { method: "PUT", body: v1 })).status,
		409,
	);
	assert.equal(
		(await fetch(`${BASE}/_upload/unknown`, { method: "PUT", body: v1 }))
			.status,
		404,
	);
	ok("oversized, repeated and unknown uploads are refused");

	const large = crypto.randomBytes(900 * 1024);
	const fl = await uploadFile(session, uid, large);
	assert.ok(
		Buffer.from(await (await fetch(fl.url)).arrayBuffer()).equals(large),
	);
	assert.equal(
		(await fetch(fl.url, { method: "HEAD" })).headers.get("content-length"),
		String(large.length),
	);
	ok("a 900 KB file round-trips intact");

	const batch = await lc("POST", "batch", {
		session,
		body: {
			requests: [
				{
					method: "PUT",
					path: `/1.1/classes/_GameSave/${saveId}`,
					body: { summary: "CQoLDA==" },
				},
				{ method: "GET", path: "/1.1/classes/Nope/1" },
			],
		},
	});
	assert.ok(batch.json[0].success.updatedAt && batch.json[1].error);
	assert.equal((await lc("GET", "date")).json.__type, "Date");
	assert.equal(
		(await lc("GET", "classes/Leaderboard", { session })).status,
		404,
	);
	assert.equal(
		(await fetch(`${BASE}/real-name/v2/get-global-config`)).status,
		404,
	);
	const strayApp = await fetch(`${BASE}/api/config?X-UA=V%3D1`);
	assert.deepEqual(
		[strayApp.status, (await strayApp.json()).success],
		[400, false],
	);
	ok("batch, date, unknown endpoints, TapTap web app calls");

	assert.equal((await fetch(`${BASE}/f/%E0%A4%A/x`)).status, 404);
	const undecodable = await lc("GET", "classes/%E0%A4%A", { session });
	assert.deepEqual([undecodable.status, undecodable.json.code], [400, 107]);
	const notAForm = await fetch(`${BASE}/auth/confirm`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: "{}",
	});
	assert.equal(notAForm.status, 410);
	const oddBatch = await lc("POST", "batch", {
		session,
		body: {
			requests: [
				{ method: "GET", path: "http://[" },
				{ method: "GET", path: "/1.1/classes/%E0%A4%A" },
				{ method: "GET", path: `/1.1/classes/_GameSave/${saveId}` },
			],
		},
	});
	assert.deepEqual(
		[
			oddBatch.status,
			oddBatch.json[0].error.code,
			oddBatch.json[1].error.code,
			oddBatch.json[2].success.objectId,
		],
		[200, 107, 107, saveId],
	);
	ok("malformed paths, forms and batch entries are refused, not failed on");

	// --- one backup: the file before the current one stays, older ones go with the save write that replaces them
	const bobId = b.user.objectId;
	const [old, mid, cur] = [
		crypto.randomBytes(3000),
		crypto.randomBytes(3100),
		crypto.randomBytes(3200),
	];
	const fOld = await uploadFile(bs, bobId, old);
	const bobSave = await lc("POST", "classes/_GameSave?fetchWhenSave=true", {
		session: bs,
		body: {
			name: "save",
			summary: "AA==",
			gameFile: ptr("_File", fOld.objectId),
		},
	});
	assert.equal(bobSave.status, 201);
	assert.equal(bobSave.json.gameFile.url, fOld.url);
	const fMid = await uploadFile(bs, bobId, mid);
	assert.equal(
		(
			await lc("PUT", `classes/_GameSave/${bobSave.json.objectId}`, {
				session: bs,
				body: { gameFile: ptr("_File", fMid.objectId) },
			})
		).status,
		200,
	);
	assert.ok(
		Buffer.from(await (await fetch(fOld.url)).arrayBuffer()).equals(old),
		"the replaced file is the backup",
	);
	assert.equal(
		(await lc("DELETE", `files/${fOld.objectId}`, { session: bs })).status,
		200,
	);
	assert.equal(
		(await fetch(fOld.url)).status,
		200,
		"the game's own delete does not take the backup away",
	);
	await sleep(1300);
	const fCur = await uploadFile(bs, bobId, cur);
	assert.equal(
		(
			await lc("PUT", `classes/_GameSave/${bobSave.json.objectId}`, {
				session: bs,
				body: { gameFile: ptr("_File", fCur.objectId) },
			})
		).status,
		200,
	);
	assert.ok(
		Buffer.from(await (await fetch(fCur.url)).arrayBuffer()).equals(cur),
	);
	assert.ok(
		Buffer.from(await (await fetch(fMid.url)).arrayBuffer()).equals(mid),
		"one backup: the file before the current one",
	);
	if ((await fetch(fOld.url)).status === 404) {
		ok(
			"a save keeps its current file and one backup; older files go with the write that replaces them",
		);
	} else {
		console.log(
			"skip older backups being trimmed (start the Worker with --var BACKUP_SETTLE_SECONDS:1; a file is otherwise left alone for ten minutes)",
		);
	}
	assert.equal(
		(await fetch(fCur.url.replace(/\/f\/[0-9a-f]+\//, `/f/${fMid.objectId}/`)))
			.status,
		404,
		"one file's key does not open another",
	);
	assert.equal((await fetch(`${BASE}/f/${fCur.objectId}`)).status, 404);
	const wrongKey = fCur.url.replace(/\/[0-9a-f]{32}\//, `/${"0".repeat(32)}/`);
	assert.notEqual(wrongKey, fCur.url);
	assert.deepEqual(
		[
			(await fetch(wrongKey)).status,
			(await fetch(wrongKey, { method: "HEAD" })).status,
			(await fetch(fCur.url, { method: "HEAD" })).status,
		],
		[404, 404, 200],
	);
	ok("a file opens with its own key only");

	{
		const service = (method, path, body, key = "test-key") =>
			fetch(`${BASE}${path}`, {
				method,
				headers: {
					authorization: `Bearer ${key}`,
					...(body ? { "content-type": "application/json" } : {}),
				},
				body: body && JSON.stringify(body),
			});
		const state = async () =>
			(await service("GET", `/bind/backups?discordId=${BOB}`)).json();
		const act = async (body) => {
			const res = await service("POST", "/bind/backups", {
				discordId: BOB,
				...body,
			});
			return { status: res.status, ...(await res.json()) };
		};
		const pointBobAt = async (f) =>
			(
				await lc("PUT", `classes/_GameSave/${bobSave.json.objectId}`, {
					session: bs,
					body: { gameFile: ptr("_File", f.objectId) },
				})
			).status;
		const backupOf = (s, f) => s.backups.find((b) => b.id === f.objectId);
		assert.equal(
			(await service("GET", `/bind/backups?discordId=${BOB}`, undefined, "x"))
				.status,
			401,
		);
		let s = await state();
		assert.deepEqual(
			[s.keep, s.maxKeep, s.current.id, s.current.summary],
			[1, 2, fCur.objectId, "AA=="],
		);
		assert.equal(backupOf(s, fMid)?.summary, "AA==", "a backup keeps the summary it was saved with");
		assert.ok(
			Buffer.from(
				await (
					await service(
						"GET",
						`/bind/backups/file?discordId=${BOB}&id=${fMid.objectId}`,
					)
				).arrayBuffer(),
			).equals(mid),
		);
		assert.equal(
			(
				await service(
					"GET",
					`/bind/backups/file?discordId=${ALICE}&id=${fMid.objectId}`,
				)
			).status,
			404,
			"a backup is only handed to its owner",
		);
		let r = await act({ action: "pin", id: fMid.objectId });
		assert.equal(r.status, 200);
		assert.ok(backupOf(r.backups, fMid).pinned);
		r = await act({ action: "pin", id: fCur.objectId });
		assert.deepEqual([r.status, r.code], [409, "current"]);
		assert.equal((await act({ action: "keep", keep: 3 })).status, 400);
		r = await act({ action: "keep", keep: 2 });
		assert.deepEqual([r.status, r.backups.keep], [200, 2]);
		r = await act({ action: "restore", id: fMid.objectId });
		assert.equal(r.status, 200);
		assert.equal(r.backups.current.id, fMid.objectId);
		assert.ok(!backupOf(r.backups, fMid));
		assert.deepEqual(
			[backupOf(r.backups, fCur)?.summary, backupOf(r.backups, fCur)?.pinned],
			["AA==", false],
			"the save a restore replaces is a backup itself",
		);
		const restored = (
			await lc("GET", `classes/_GameSave/${bobSave.json.objectId}`, {
				session: bs,
			})
		).json;
		assert.deepEqual(
			[restored.gameFile.objectId, restored.gameFile.url, restored.summary],
			[fMid.objectId, fMid.url, "AA=="],
		);
		assert.ok(
			Date.parse(restored.modifiedAt.iso) > Date.now() - 60_000,
			"a restored save is newer than the game's copy, so the game offers to download it",
		);
		r = await act({ action: "restore", id: fMid.objectId });
		assert.deepEqual([r.status, r.code], [409, "current"]);
		r = await act({ action: "delete", id: fCur.objectId });
		assert.equal(r.status, 200);
		assert.equal((await fetch(fCur.url)).status, 404);
		ok("backups: listed with their summaries, downloaded by their owner, pinned, restored, deleted");

		const f4 = await uploadFile(bs, bobId, crypto.randomBytes(3300));
		assert.equal(await pointBobAt(f4), 200);
		assert.equal((await act({ action: "pin", id: fMid.objectId })).status, 200);
		await sleep(1300);
		const f5 = await uploadFile(bs, bobId, crypto.randomBytes(3400));
		assert.equal(await pointBobAt(f5), 200);
		s = await state();
		assert.ok(backupOf(s, fMid)?.pinned, "a pinned backup outlives later syncs");
		if (backupOf(s, f4)) {
			assert.equal((await act({ action: "pin", id: f4.objectId })).status, 200);
			r = await act({ action: "keep", keep: 1 });
			assert.deepEqual([r.status, r.code], [409, "unpin_first"]);
			assert.equal((await act({ action: "unpin", id: f4.objectId })).status, 200);
			r = await act({ action: "keep", keep: 1 });
			assert.equal(r.status, 200);
			assert.deepEqual(
				r.backups.backups.map((b) => b.id),
				[fMid.objectId],
				"with one kept and that one pinned, the rest go",
			);
			ok("backups: pins count against how many are kept, and lowering it trims the rest");
		} else {
			console.log(
				"skip backups: pins and how many are kept (start the Worker with --var BACKUP_SETTLE_SECONDS:1)",
			);
		}
	}

	const carol = (await (await open("6000" + run, "Carol")).json()).sessionToken;
	const carolId = (await lc("GET", "users/me", { session: carol })).json
		.objectId;
	const [cOne, cTwo, cThree] = [
		crypto.randomBytes(2000),
		crypto.randomBytes(2100),
		crypto.randomBytes(2200),
	];
	const g1 = await uploadFile(carol, carolId, cOne);
	const carolSave = await lc("POST", "classes/_GameSave", {
		session: carol,
		body: { name: "save", gameFile: ptr("_File", g1.objectId) },
	});
	assert.equal(carolSave.status, 201);
	const pointCarolAt = async (f) =>
		(
			await lc("PUT", `classes/_GameSave/${carolSave.json.objectId}`, {
				session: carol,
				body: { gameFile: ptr("_File", f.objectId) },
			})
		).status;
	const g2 = await uploadFile(carol, carolId, cTwo);
	assert.equal(await pointCarolAt(g2), 200);
	const abandoned = await lc("POST", "fileTokens", {
		session: carol,
		body: { name: ".save", metaData: { size: 10 } },
	});
	assert.equal(abandoned.status, 201);
	await sleep(1300);
	const g3 = await uploadFile(carol, carolId, cThree);
	assert.equal(await pointCarolAt(g3), 200);
	assert.ok(
		Buffer.from(await (await fetch(g2.url)).arrayBuffer()).equals(cTwo),
		"the backup is the last uploaded file, not an upload that never finished",
	);
	const settled = (await fetch(g1.url)).status === 404;
	if (settled) {
		assert.equal(
			(
				await fetch(abandoned.json.upload_url, {
					method: "PUT",
					body: Buffer.from("late"),
				})
			).status,
			404,
			"the upload that never finished is trimmed",
		);
		ok(
			"an upload that never finished does not take the backup's place, and is trimmed",
		);
	} else {
		console.log(
			"skip abandoned uploads being trimmed (start the Worker with --var BACKUP_SETTLE_SECONDS:1)",
		);
	}

	const dave = (await (await open("7000" + run, "Dave")).json()).sessionToken;
	const daveToken = () =>
		lc("POST", "fileTokens", {
			session: dave,
			body: { name: ".save", metaData: { size: 10 } },
		});
	for (let i = 0; i < 50; i++) assert.equal((await daveToken()).status, 201);
	if (settled) {
		await sleep(1300);
		assert.equal(
			(await daveToken()).status,
			201,
			"uploads that never finished do not hold the file quota",
		);
		ok("a player whose uploads all failed is not locked out of uploading");
	} else {
		assert.equal((await daveToken()).json.code, 119);
		console.log(
			"skip the file quota freeing up (start the Worker with --var BACKUP_SETTLE_SECONDS:1)",
		);
	}

	// --- the relay's bookkeeping. Only against a local Worker: it rewrites the relay's record.
	if (/^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(BASE + "/")) {
		const svc = (method, path, body, key = "test-key") =>
			fetch(`${BASE}${path}`, {
				method,
				headers: {
					authorization: `Bearer ${key}`,
					...(body ? { "content-type": "application/json" } : {}),
				},
				body: body && JSON.stringify(body),
			});
		const wgKey = () => crypto.randomBytes(32).toString("base64");
		/** The public key for a WireGuard private key, as `wg pubkey` gives it. */
		const publicOf = (privateKey) => {
			const pkcs8 = Buffer.concat([
				Buffer.from("302e020100300506032b656e04220420", "hex"),
				Buffer.from(privateKey, "base64"),
			]);
			return crypto
				.createPublicKey(
					crypto.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }),
				)
				.export({ format: "der", type: "spki" })
				.subarray(-32)
				.toString("base64");
		};
		const privateIn = (config) => config.match(/PrivateKey = (\S+)\n/)[1];
		const relay = {
			host: "relay.example",
			port: 21000,
			ports: 2,
			serverPublicKey: wgKey(),
			caCert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
			relayKeyHash: crypto
				.createHash("sha256")
				.update("relay-key")
				.digest("hex"),
		};
		assert.equal((await fetch(`${BASE}/relay/ca.crt`)).status, 404);
		assert.equal(
			(
				await svc("POST", "/relay/devices", {
					discordId: ALICE,
					device: "Pixel",
				})
			).status,
			503,
		);
		assert.equal((await svc("PUT", "/relay", relay, "wrong-key")).status, 401);
		assert.equal(
			(await svc("PUT", "/relay", { ...relay, serverPublicKey: "short" }))
				.status,
			400,
		);
		const published = await (await svc("PUT", "/relay", relay)).json();
		assert.deepEqual(
			[published.host, published.port, published.tunnels],
			["relay.example", 21000, 0],
		);
		assert.match(
			await (await fetch(`${BASE}/relay/ca.crt`)).text(),
			/BEGIN CERTIFICATE/,
		);

		const add = async (discordId, device) => {
			const res = await svc("POST", "/relay/devices", { discordId, device });
			return { status: res.status, ...(await res.json()) };
		};
		const first = await add(ALICE, "Pixel");
		assert.equal(first.devices.length, 1);
		const life = Date.parse(first.devices[0].expiresAt) - Date.parse(first.now);
		assert.ok(
			life > 0 && life <= first.leaseMinutes * 60_000,
			"a tunnel is lent for a set time, told with the server's clock",
		);
		const cfg = first.devices[0].config;
		assert.match(cfg, /Endpoint = relay\.example:21000\n/);
		assert.ok(
			!/IncludedApplications/.test(cfg),
			"one profile for every WireGuard app: not limited to the game, which only Android's understands",
		);
		assert.match(cfg, /AllowedIPs = 10\.0\.0\.53\/32, 10\.0\.0\.80\/32\n/);
		assert.ok(cfg.includes(`PublicKey = ${relay.serverPublicKey}\n`));
		assert.equal(
			first.devices[0].id,
			publicOf(privateIn(cfg)),
			"the key pair made here is a real one",
		);
		assert.equal(
			(await add(ALICE, "Pixel")).devices[0].id,
			first.devices[0].id,
			"asking again gives the same tunnel",
		);
		const other = await add(BOB, "Tablet");
		assert.notEqual(other.devices[0].id, first.devices[0].id);
		for (const name of ["two", "three", "four", "five"])
			assert.equal((await add(ALICE, name)).status, 200);
		assert.deepEqual(
			[(await add(ALICE, "six")).status, (await add(ALICE, "six")).code],
			[409, "device_limit"],
		);
		const listed = await (
			await svc("GET", `/relay/devices?discordId=${ALICE}`)
		).json();
		assert.equal(new Set(listed.devices.map((d) => d.id)).size, 5);
		assert.equal(
			(
				await svc(
					"GET",
					`/relay/devices?discordId=${ALICE}`,
					undefined,
					"wrong-key",
				)
			).status,
			401,
		);
		const spread = published.perPort === 2;
		if (spread) {
			assert.deepEqual(
				listed.devices.map((d) => [d.device, d.port]),
				[
					["Pixel", 21000],
					["two", 21000],
					["three", 21001],
					["four", 21002],
					["five", 21002],
				],
				"tunnels go to the emptiest port, and a new port opens once every open one is full",
			);
			assert.match(listed.devices[3].config, /Endpoint = relay\.example:21002\n/);
			ok("relay: tunnels are spread over ports, and more ports open as they fill");
		} else {
			console.log(
				"skip relay: ports (start the Worker with --var RELAY_PER_PORT:2)",
			);
		}
		const late = await add("3000" + run, "Late");
		if ((await (await svc("PUT", "/relay", relay)).json()).max === 6) {
			assert.deepEqual([late.status, late.code], [503, "relay_full"]);
			assert.ok(
				Date.parse(late.retryAt) > Date.parse(late.now),
				"with every tunnel running, the answer says when the next one ends",
			);
		} else {
			console.log(
				"skip relay: the cap on running tunnels (start the Worker with --var RELAY_MAX_TUNNELS:6)",
			);
		}
		ok(
			"relay: a key pair per device, the same tunnel when asked again, per-account limit, a cap on all",
		);

		// --- what the relay itself is told
		const peers = (key = "relay-key") =>
			svc("GET", "/relay/peers", undefined, key);
		assert.equal(
			(await peers("test-key")).status,
			401,
			"the web UI's key is not the relay's",
		);
		assert.equal((await peers("wrong")).status, 401);
		assert.equal((await fetch(`${BASE}/relay/peers`)).status, 401);
		const running = (await (await peers()).json()).peers;
		assert.ok(
			running.some(
				(p) =>
					p.publicKey === first.devices[0].id &&
					p.secondsLeft > 0 &&
					p.secondsLeft <= first.leaseMinutes * 60,
			),
		);
		assert.ok(running.some((p) => p.publicKey === other.devices[0].id));
		assert.ok(
			!JSON.stringify(running).includes(privateIn(cfg)),
			"the relay is given public keys only",
		);
		assert.ok(running.every((p) => Number.isInteger(p.port)));

		const change = async (what, body) => {
			const res = await svc("POST", `/relay/devices/${what}`, {
				discordId: ALICE,
				...body,
			});
			return { status: res.status, ...(await res.json()) };
		};
		const named = (list, name) => list.find((d) => d.device === name);
		const two = named(listed.devices, "two");
		assert.equal(
			(await change("rename", { id: two.id, device: "Pixel" })).code,
			"name_taken",
		);
		assert.equal(
			named((await change("rename", { id: two.id, device: "Phone" })).devices, "Phone")
				?.id,
			two.id,
		);
		assert.equal(
			(await change("revoke", { id: other.devices[0].id })).status,
			404,
			"another account's tunnel cannot be touched",
		);
		const before = (await (await peers()).json()).version;
		assert.deepEqual(
			await (await svc("GET", `/relay/peers?since=${before}`, undefined, "relay-key")).json(),
			{ version: before, unchanged: true },
			"an unchanged list is answered without it",
		);
		const renewed = await change("renew", { id: first.devices[0].id });
		if (renewed.status === 200) {
			const after = named(renewed.devices, "Pixel");
			assert.ok(after.renewedAt);
			assert.ok(Date.parse(after.expiresAt) > Date.parse(first.devices[0].expiresAt));
			assert.equal(after.id, first.devices[0].id, "a renewed tunnel keeps its keys");
		} else {
			assert.deepEqual([renewed.status, renewed.code], [409, "not_yet"]);
			assert.ok(Date.parse(renewed.renewAt) > Date.parse(renewed.now));
		}
		const three = named(listed.devices, "three");
		const revoked = await change("revoke", { id: three.id });
		assert.equal(revoked.devices.length, 4);
		assert.ok(!named(revoked.devices, "three"));
		const told = await (
			await svc("POST", "/relay/peers", {
				since: before,
				used: [
					{ publicKey: first.devices[0].id, secondsAgo: 30 },
					{ publicKey: "nonsense", secondsAgo: 1 },
				],
			}, "relay-key")
		).json();
		assert.ok(told.version > before, "a change moves the list on");
		assert.ok(!told.peers.some((p) => p.publicKey === three.id), "an invalidated tunnel is off the list");
		const usedAt = Date.parse(
			named(
				(await (await svc("GET", `/relay/devices?discordId=${ALICE}`)).json()).devices,
				"Pixel",
			).lastUsedAt,
		);
		assert.ok(Math.abs(usedAt - (Date.now() - 30_000)) < 10_000, "the relay says when a tunnel was last used");
		const both = await (
			await svc("GET", `/relay/devices?discordId=${BOB}&backups=1`)
		).json();
		assert.ok(both.devices.length === 1 && both.backups?.current, "tunnels and backups in one call");
		ok("relay: rename, renew and invalidate a tunnel; the relay is told what changed and says what was used");
		if (first.leaseMinutes <= 1) {
			await sleep(first.leaseMinutes * 60_000 + 1500);
			assert.deepEqual(
				(await (await svc("GET", `/relay/devices?discordId=${ALICE}`)).json())
					.devices,
				[],
			);
			assert.deepEqual(
				(await (await peers()).json()).peers,
				[],
				"a tunnel whose time is up is off the list the relay lets in",
			);
			const again = await add(ALICE, "Pixel");
			assert.notEqual(
				again.devices[0].id,
				first.devices[0].id,
				"and the next one has new keys",
			);
			ok(
				"relay: the relay is told who has a tunnel, a tunnel ends on time, and keys are not reused",
			);
		} else {
			console.log(
				"skip relay: tunnels ending (start the Worker with --var RELAY_LEASE_MINUTES:0.1)",
			);
		}
	}

	if (/^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(BASE + "/")) {
		const client = `2001:db8::${crypto.randomInt(1, 65536).toString(16)}:${crypto.randomInt(1, 65536).toString(16)}`;
		let limited;
		for (let i = 0; i < 125 && limited === undefined; i++) {
			const res = await fetch(`${BASE}/authorize`, {
				headers: { "cf-connecting-ip": client },
			});
			const text = await res.text();
			if (res.status === 429) limited = text;
			else assert.equal(res.status, 200);
		}
		assert.match(limited ?? "", /Too many sign-in attempts/);
		assert.equal(
			(await fetch(`${BASE}/authorize`)).status,
			200,
			"another client is not held up",
		);
		ok("opening the sign-in page is rate limited per client");
	}

	console.log("\nall checks passed against " + BASE);
} finally {
	fake.close();
}
