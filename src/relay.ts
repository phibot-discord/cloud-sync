// The relay's bookkeeping. The relay itself (../cloud-sync-proxy) is a WireGuard endpoint on a
// server of the operator's; this Worker knows where it is and which devices it should let in.
//
//   PUT  /relay            service key   where the relay is: host, port, its WireGuard key, its CA
//   GET  /relay/devices    service key   the tunnels one Discord account has running
//   POST /relay/devices    service key   a tunnel for one more device
//   GET  /relay/peers      relay key     the relay: every device that has a tunnel right now
//   GET  /relay/ca.crt     public        the CA certificate, for a device to install
//
// A tunnel is a WireGuard key pair made here and lent for thirty days. The relay asks for the
// list every few seconds and lets in the keys on it; when a tunnel's time is up its key is off
// the list and stops working. Keys are never reused, so there is no pool to run dry, only a cap
// on how many tunnels may run at once.
import { backupReads, backupsOf } from "./backups";
import {
	isoNow,
	json,
	readCapped,
	safeEqual,
	setCachedRelayKeyHash,
	sha256Hex,
	type Env,
} from "./util";

interface RelayRow {
	host: string;
	port: number | null;
	server_public_key: string | null;
	ports: number | null;
	per_port: number | null;
}

interface TunnelRow {
	public_key: string;
	private_key: string;
	discord_id: string;
	device: string;
	created_at: string;
	expires_at: string;
	port: number | null;
	last_used_at: string | null;
	renewed_at: string | null;
}

const MAX_DEVICES = 5;
const LEASE_MINUTES = 30 * 24 * 60;
const RENEW_MINUTES = 5 * 24 * 60;
const MAX_PORTS = 100;
const PER_PORT = 1000;
const KEY = /^[A-Za-z0-9+/]{43}=$/;
const DISCORD_ID = /^\d{5,25}$/;
const MAX_USED_AGO_S = 31 * 86_400;

function positive(raw: string | undefined, fallback: number): number {
	const set = Number(raw);
	return Number.isFinite(set) && set > 0 ? set : fallback;
}

/** How long a device keeps a tunnel. */
function leaseMinutes(env: Env): number {
	return positive(env.RELAY_LEASE_MINUTES, LEASE_MINUTES);
}

function renewMinutes(env: Env): number {
	return Math.min(
		positive(env.RELAY_RENEW_MINUTES, RENEW_MINUTES),
		leaseMinutes(env),
	);
}

function maxTunnels(env: Env, relay: Relay): number {
	const set = Number(env.RELAY_MAX_TUNNELS);
	return Number.isInteger(set) && set > 0
		? set
		: maxPorts(relay) * relay.perPort;
}

const maxPorts = (relay: Pick<Relay, "port">) =>
	Math.max(1, Math.min(MAX_PORTS, 65536 - relay.port));

/** The web UI and the relay's own `publish` identify themselves with the shared service key. */
export function isService(req: Request, env: Env): boolean {
	return (
		Boolean(env.WEBUI_BIND_KEY) &&
		safeEqual(
			req.headers.get("authorization") ?? "",
			`Bearer ${env.WEBUI_BIND_KEY}`,
		)
	);
}

/** The relay identifies itself with a key of its own, of which it published the hash. The
 * server it runs on then holds nothing that can bind accounts or read anyone's profile. */
async function relayKeyHash(req: Request): Promise<string | null> {
	const sent = /^Bearer (.+)$/.exec(
		req.headers.get("authorization") ?? "",
	)?.[1];
	return sent ? sha256Hex(sent) : null;
}

const refuse = (status: number, code: string) => json({ code }, status);

type Relay = {
	host: string;
	port: number;
	serverKey: string;
	ports: number;
	perPort: number;
};

const RELAY_ROW =
	"SELECT host, port, server_public_key, ports, per_port FROM relay WHERE id = 1";

/** The relay, once it has published where it is. */
function relayOf(env: Env, row: RelayRow | undefined): Relay | null {
	if (!row?.port || !row.server_public_key) return null;
	const perPort = Number(env.RELAY_PER_PORT);
	const base = { port: row.port };
	return {
		host: row.host,
		port: row.port,
		serverKey: row.server_public_key,
		ports: Math.min(maxPorts(base), Math.max(1, row.ports ?? 1)),
		perPort:
			Number.isInteger(perPort) && perPort > 0
				? perPort
				: row.per_port && row.per_port > 0
					? row.per_port
					: PER_PORT,
	};
}

type Load = { port: number | null; n: number; next: string | null };

function pickPort(relay: Relay, loads: Load[]): number | null {
	const count = new Map<number, number>();
	for (const l of loads) {
		const port = l.port ?? relay.port;
		count.set(port, (count.get(port) ?? 0) + l.n);
	}
	const limit = maxPorts(relay);
	let open = relay.ports;
	for (const port of count.keys()) {
		const index = port - relay.port;
		if (index >= 0 && index < limit) open = Math.max(open, index + 1);
	}
	let best: number | null = null;
	for (let i = 0; i < open; i++) {
		const port = relay.port + i;
		const n = count.get(port) ?? 0;
		if (n < relay.perPort && (best === null || n < (count.get(best) ?? 0)))
			best = port;
	}
	if (best !== null) return best;
	return open < limit ? relay.port + open : null;
}

/**
 * A device's WireGuard profile. Only two addresses are routed into the tunnel: the relay's
 * resolver, which answers the game's sign-in and save hosts with the second address, where the
 * relay itself listens. Everything else stays off the relay, except that while the tunnel is on
 * every app's name lookups go to that resolver, which answers them as usual.
 *
 * The same profile for every WireGuard app: it is not limited to the game, a setting only
 * WireGuard for Android knows and others refuse a profile for.
 */
function profile(relay: Relay, tunnel: TunnelRow): string {
	return `[Interface]
PrivateKey = ${tunnel.private_key}
Address = 10.0.0.1/32
DNS = 10.0.0.53

[Peer]
PublicKey = ${relay.serverKey}
AllowedIPs = 10.0.0.53/32, 10.0.0.80/32
Endpoint = ${relay.host}:${tunnel.port ?? relay.port}
PersistentKeepalive = 25
`;
}

const TUNNELS_OF =
	"SELECT * FROM relay_tunnels WHERE discord_id = ? AND expires_at > ? ORDER BY created_at";

const BUMP = "UPDATE relay SET version = version + 1 WHERE id = 1";

/** The tunnels an account has running, with this server's time for a countdown to go by. */
function listing(
	env: Env,
	relay: Relay,
	tunnels: TunnelRow[],
	now: string,
	extra: Record<string, unknown> = {},
): Response {
	return json({
		...extra,
		devices: tunnels.map((t) => ({
			id: t.public_key,
			device: t.device,
			port: t.port ?? relay.port,
			assignedAt: t.created_at,
			expiresAt: t.expires_at,
			renewedAt: t.renewed_at,
			lastUsedAt: t.last_used_at,
			config: profile(relay, t),
		})),
		max: MAX_DEVICES,
		now,
		leaseMinutes: leaseMinutes(env),
		renewMinutes: renewMinutes(env),
	});
}

/** PUT /relay: what `cloud-sync-proxy publish` sends. Tunnels that are running stay as they are. */
async function publish(req: Request, env: Env): Promise<Response> {
	const body = (await req.json().catch(() => null)) as Record<
		string,
		unknown
	> | null;
	const host = typeof body?.host === "string" ? body.host.trim() : "";
	const port = Number.isInteger(body?.port) ? (body?.port as number) : 0;
	const ports = Number.isInteger(body?.ports) ? (body?.ports as number) : 1;
	const perPort = Number.isInteger(body?.perPort)
		? (body?.perPort as number)
		: null;
	const serverKey =
		typeof body?.serverPublicKey === "string" ? body.serverPublicKey : "";
	const caCert = typeof body?.caCert === "string" ? body.caCert.trim() : "";
	const keyHash =
		typeof body?.relayKeyHash === "string" ? body.relayKeyHash : "";
	if (
		!/^[A-Za-z0-9.-]{1,253}$/.test(host) ||
		port < 1 ||
		port > 65535 ||
		ports < 1 ||
		ports > maxPorts({ port }) ||
		(perPort !== null && (perPort < 1 || perPort > 100_000)) ||
		!KEY.test(serverKey) ||
		!caCert.startsWith("-----BEGIN CERTIFICATE-----") ||
		!/^[0-9a-f]{64}$/.test(keyHash)
	) {
		return refuse(400, "bad_manifest");
	}
	const now = isoNow();
	const [, running] = await env.DB.batch<{ n: number }>([
		env.DB.prepare(
			"INSERT INTO relay (id, host, port, server_public_key, ca_cert, key_hash, updated_at, ports, per_port) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT (id) DO UPDATE SET host = ?1, port = ?2, server_public_key = ?3, ca_cert = ?4, key_hash = ?5, updated_at = ?6, ports = ?7, per_port = ?8",
		).bind(host, port, serverKey, caCert, keyHash, now, ports, perPort),
		env.DB.prepare(
			"SELECT COUNT(*) AS n FROM relay_tunnels WHERE expires_at > ?",
		).bind(now),
	]);
	ca = { cert: caCert, at: Date.now() };
	setCachedRelayKeyHash(keyHash);
	const relay = relayOf(env, {
		host,
		port,
		server_public_key: serverKey,
		ports,
		per_port: perPort,
	}) as Relay;
	return json({
		host,
		port,
		ports: relay.ports,
		perPort: relay.perPort,
		tunnels: running.results[0]?.n ?? 0,
		max: maxTunnels(env, relay),
	});
}

async function listDevices(env: Env, url: URL): Promise<Response> {
	const discordId = url.searchParams.get("discordId") ?? "";
	if (!DISCORD_ID.test(discordId)) return refuse(400, "bad_request");
	const now = isoNow();
	const withBackups = url.searchParams.get("backups") === "1";
	const [row, mine, ...saved] = await env.DB.batch<RelayRow | TunnelRow>([
		env.DB.prepare(RELAY_ROW),
		env.DB.prepare(TUNNELS_OF).bind(discordId, now),
		...(withBackups ? backupReads(env, discordId) : []),
	]);
	const relay = relayOf(env, row.results[0] as RelayRow | undefined);
	return relay
		? listing(
				env,
				relay,
				mine.results as TunnelRow[],
				now,
				withBackups ? { backups: backupsOf(env, saved) } : {},
			)
		: refuse(503, "no_relay");
}

const deviceName = (raw: unknown) =>
	typeof raw === "string" ? raw.trim().replace(/\s+/g, " ").slice(0, 32) : "";

/** POST /relay/devices: the named device's tunnel, made when it has none running. */
async function addDevice(req: Request, env: Env): Promise<Response> {
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
		device?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	const device = deviceName(body?.device);
	if (!DISCORD_ID.test(discordId) || !device) return refuse(400, "bad_request");

	const now = isoNow();
	// Everything the decision needs, in one round trip.
	const [row, mine, all] = await env.DB.batch<RelayRow | TunnelRow | Load>([
		env.DB.prepare(RELAY_ROW),
		env.DB.prepare(TUNNELS_OF).bind(discordId, now),
		env.DB.prepare(
			"SELECT port, COUNT(*) AS n, MIN(expires_at) AS next FROM relay_tunnels WHERE expires_at > ? GROUP BY port",
		).bind(now),
	]);
	const relay = relayOf(env, row.results[0] as RelayRow | undefined);
	if (!relay) return refuse(503, "no_relay");
	const tunnels = mine.results as TunnelRow[];
	if (tunnels.some((t) => t.device === device))
		return listing(env, relay, tunnels, now);
	if (tunnels.length >= MAX_DEVICES) return refuse(409, "device_limit");
	const loads = all.results as Load[];
	const cap = maxTunnels(env, relay);
	const running = loads.reduce((sum, l) => sum + l.n, 0);
	const port = running < cap ? pickPort(relay, loads) : null;
	// Every tunnel the relay is allowed is running: say when the next one ends.
	if (port === null) {
		const next = loads
			.map((l) => l.next)
			.filter((n): n is string => Boolean(n))
			.sort()[0];
		return json({ code: "relay_full", now, retryAt: next ?? now }, 503);
	}
	const keys = await newKeyPair();
	const made: TunnelRow = {
		public_key: keys.publicKey,
		private_key: keys.privateKey,
		discord_id: discordId,
		device,
		created_at: now,
		expires_at: new Date(
			Date.parse(now) + leaseMinutes(env) * 60_000,
		).toISOString(),
		port,
		last_used_at: null,
		renewed_at: null,
	};
	const [inserted] = await env.DB.batch([
		env.DB.prepare(
			"INSERT INTO relay_tunnels (public_key, private_key, discord_id, device, created_at, expires_at, port) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE NOT EXISTS (SELECT 1 FROM relay_tunnels WHERE discord_id = ?3 AND device = ?4 AND expires_at > ?5) AND (SELECT COUNT(*) FROM relay_tunnels WHERE discord_id = ?3 AND expires_at > ?5) < ?8 AND (SELECT COUNT(*) FROM relay_tunnels WHERE expires_at > ?5) < ?9 AND (SELECT COUNT(*) FROM relay_tunnels WHERE expires_at > ?5 AND COALESCE(port, ?10) = ?7) < ?11",
		).bind(
			made.public_key,
			made.private_key,
			discordId,
			device,
			now,
			made.expires_at,
			port,
			MAX_DEVICES,
			cap,
			relay.port,
			relay.perPort,
		),
		env.DB.prepare(
			`${BUMP} AND EXISTS (SELECT 1 FROM relay_tunnels WHERE public_key = ?1)`,
		).bind(made.public_key),
		// Ended tunnels are of no use to anyone; a day is kept for looking into a complaint.
		env.DB.prepare("DELETE FROM relay_tunnels WHERE expires_at < ?").bind(
			new Date(Date.now() - 86_400_000).toISOString(),
		),
	]);
	if (!inserted.meta.changes) {
		const [freshMine, freshAll] = await env.DB.batch<TunnelRow | Load>([
			env.DB.prepare(TUNNELS_OF).bind(discordId, now),
			env.DB.prepare(
				"SELECT port, COUNT(*) AS n, MIN(expires_at) AS next FROM relay_tunnels WHERE expires_at > ? GROUP BY port",
			).bind(now),
		]);
		const freshTunnels = freshMine.results as TunnelRow[];
		if (freshTunnels.some((t) => t.device === device))
			return listing(env, relay, freshTunnels, now);
		if (freshTunnels.length >= MAX_DEVICES) return refuse(409, "device_limit");
		const next = (freshAll.results as Load[])
			.map((l) => l.next)
			.filter((n): n is string => Boolean(n))
			.sort()[0];
		return json({ code: "relay_full", now, retryAt: next ?? now }, 503);
	}
	return listing(env, relay, [...tunnels, made], now);
}

type Change = "renew" | "rename" | "revoke";

async function changeDevice(
	req: Request,
	env: Env,
	change: Change,
): Promise<Response> {
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
		id?: unknown;
		device?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	const id = typeof body?.id === "string" ? body.id : "";
	const device = deviceName(body?.device);
	if (
		!DISCORD_ID.test(discordId) ||
		!KEY.test(id) ||
		(change === "rename" && !device)
	)
		return refuse(400, "bad_request");
	const nowMs = Date.now();
	const now = new Date(nowMs).toISOString();
	const renewBefore = new Date(
		nowMs + renewMinutes(env) * 60_000,
	).toISOString();
	const renewedUntil = new Date(
		nowMs + leaseMinutes(env) * 60_000,
	).toISOString();
	const write =
		change === "rename"
			? [
					env.DB.prepare(
						"UPDATE relay_tunnels SET device = ?3 WHERE public_key = ?1 AND discord_id = ?2 AND expires_at > ?4 AND NOT EXISTS (SELECT 1 FROM relay_tunnels o WHERE o.discord_id = ?2 AND o.device = ?3 AND o.expires_at > ?4 AND o.public_key != ?1)",
					).bind(id, discordId, device, now),
				]
			: change === "renew"
				? [
						env.DB.prepare(
							"UPDATE relay SET version = version + 1 WHERE id = 1 AND EXISTS (SELECT 1 FROM relay_tunnels WHERE public_key = ?1 AND discord_id = ?2 AND expires_at > ?3 AND expires_at <= ?4)",
						).bind(id, discordId, now, renewBefore),
						env.DB.prepare(
							"UPDATE relay_tunnels SET expires_at = ?5, renewed_at = ?3 WHERE public_key = ?1 AND discord_id = ?2 AND expires_at > ?3 AND expires_at <= ?4",
						).bind(id, discordId, now, renewBefore, renewedUntil),
					]
				: [
						env.DB.prepare(
							"UPDATE relay SET version = version + 1 WHERE id = 1 AND EXISTS (SELECT 1 FROM relay_tunnels WHERE public_key = ?1 AND discord_id = ?2)",
						).bind(id, discordId),
						env.DB.prepare(
							"DELETE FROM relay_tunnels WHERE public_key = ? AND discord_id = ?",
						).bind(id, discordId),
					];
	const done = await env.DB.batch<RelayRow | TunnelRow>([
		...write,
		env.DB.prepare(RELAY_ROW),
		env.DB.prepare(TUNNELS_OF).bind(discordId, now),
	]);
	const changed = done[write.length - 1].meta.changes > 0;
	const relay = relayOf(env, done[write.length].results[0] as RelayRow);
	if (!relay) return refuse(503, "no_relay");
	const tunnels = done[write.length + 1].results as TunnelRow[];
	if (!changed) {
		const tunnel = tunnels.find((t) => t.public_key === id);
		if (!tunnel) return refuse(404, "no_tunnel");
		if (change === "rename" && tunnel.device !== device)
			return refuse(409, "name_taken");
		if (change === "renew")
			return json(
				{
					code: "not_yet",
					now,
					renewAt: new Date(
						Date.parse(tunnel.expires_at) - renewMinutes(env) * 60_000,
					).toISOString(),
				},
				409,
			);
	}
	return listing(env, relay, tunnels, now);
}

type Used = { publicKey: string; secondsAgo: number };

const isUsed = (u: unknown): u is Used =>
	typeof (u as Used)?.publicKey === "string" &&
	KEY.test((u as Used).publicKey) &&
	typeof (u as Used).secondsAgo === "number" &&
	(u as Used).secondsAgo >= 0 &&
	(u as Used).secondsAgo <= MAX_USED_AGO_S;

const MARK_USED =
	"UPDATE relay_tunnels SET last_used_at = u.at FROM (SELECT json_extract(value, '$.key') AS key, json_extract(value, '$.at') AS at FROM json_each(?2)) AS u WHERE relay_tunnels.public_key = u.key AND (relay_tunnels.last_used_at IS NULL OR relay_tunnels.last_used_at < u.at) AND EXISTS (SELECT 1 FROM relay WHERE id = 1 AND key_hash = ?1)";

const PEERS_MAX_BODY = 512 * 1024;

/**
 * GET or POST /relay/peers, from the relay: the public key of every tunnel that is running, how
 * long it has left and its port. A POST also says which tunnels were used lately; with `since`,
 * an unchanged list is answered in one row.
 */
async function peers(req: Request, env: Env, url: URL): Promise<Response> {
	const keyHash = await relayKeyHash(req);
	if (!keyHash) return refuse(401, "unauthorized");
	const auth = await env.DB.prepare(
		"SELECT version, port FROM relay WHERE id = 1 AND key_hash = ?",
	)
		.bind(keyHash)
		.first<{ version: number | null; port: number | null }>();
	if (!auth) {
		await req.body?.cancel().catch(() => {});
		return refuse(401, "unauthorized");
	}
	let body: { since?: unknown; used?: unknown } | null = null;
	if (req.method === "POST") {
		const raw = await readCapped(req, PEERS_MAX_BODY);
		if (!raw) return refuse(413, "too_large");
		if (raw.byteLength) {
			try {
				body = JSON.parse(new TextDecoder().decode(raw)) as {
					since?: unknown;
					used?: unknown;
				};
			} catch {
				body = null;
			}
		}
	}
	const sinceRaw = body?.since ?? url.searchParams.get("since");
	const since =
		sinceRaw !== null && sinceRaw !== "" && Number.isInteger(Number(sinceRaw))
			? Number(sinceRaw)
			: -1;
	const now = Date.now();
	const used = (Array.isArray(body?.used) ? body.used : [])
		.filter(isUsed)
		.slice(0, 5000)
		.map((u) => ({
			key: u.publicKey,
			at: new Date(now - u.secondsAgo * 1000).toISOString(),
		}));
	const results = await env.DB.batch<{
		version?: number;
		port?: number | null;
		public_key?: string;
		expires_at?: string;
	}>([
		env.DB.prepare(
			"SELECT version, port FROM relay WHERE id = 1 AND key_hash = ?",
		).bind(keyHash),
		...(used.length
			? [env.DB.prepare(MARK_USED).bind(keyHash, JSON.stringify(used))]
			: []),
		env.DB.prepare(
			"SELECT public_key, expires_at, port FROM relay_tunnels WHERE expires_at > ?1 AND EXISTS (SELECT 1 FROM relay WHERE id = 1 AND key_hash = ?2 AND version != ?3)",
		).bind(new Date(now).toISOString(), keyHash, since),
	]);
	const relay = results[0].results[0];
	if (!relay) return refuse(401, "unauthorized");
	const version = relay.version ?? 0;
	if (version === since) return json({ version, unchanged: true });
	const rows = results[results.length - 1].results as {
		public_key: string;
		expires_at: string;
		port: number | null;
	}[];
	return json({
		version,
		peers: rows.map((t) => ({
			publicKey: t.public_key,
			secondsLeft: (Date.parse(t.expires_at) - now) / 1000,
			port: t.port ?? relay.port,
		})),
	});
}

/** A WireGuard key pair, as `wg genkey` and `wg pubkey` would print them. */
async function newKeyPair(): Promise<{
	privateKey: string;
	publicKey: string;
}> {
	const pair = (await crypto.subtle.generateKey({ name: "X25519" }, true, [
		"deriveBits",
	])) as CryptoKeyPair;
	const jwk = (await crypto.subtle.exportKey(
		"jwk",
		pair.privateKey,
	)) as JsonWebKey;
	const plain = (base64url: string | undefined) =>
		`${(base64url ?? "").replace(/-/g, "+").replace(/_/g, "/")}=`;
	return { privateKey: plain(jwk.d), publicKey: plain(jwk.x) };
}

let ca: { cert: string; at: number } | null = null;

async function caCertificate(env: Env): Promise<Response> {
	if (!ca || Date.now() - ca.at >= 300_000) {
		const relay = await env.DB.prepare(
			"SELECT ca_cert FROM relay WHERE id = 1",
		).first<{ ca_cert: string }>();
		if (!relay) return new Response("No relay is set up.\n", { status: 404 });
		ca = { cert: relay.ca_cert, at: Date.now() };
	}
	return new Response(ca.cert + "\n", {
		headers: {
			"content-type": "application/x-x509-ca-cert",
			"content-disposition": 'attachment; filename="phibot-save-ca.crt"',
			"cache-control": "public, max-age=300",
		},
	});
}

const CHANGES = /^\/relay\/devices\/(renew|rename|revoke)$/;

/** Entry point for /relay*. Null when the path or method is not one of these. */
export async function handle(
	req: Request,
	env: Env,
	url: URL,
): Promise<Response | null> {
	const { method } = req;
	const path = url.pathname;
	if (path === "/relay/ca.crt" && (method === "GET" || method === "HEAD"))
		return caCertificate(env);
	if (path === "/relay/peers" && (method === "GET" || method === "POST"))
		return peers(req, env, url);
	const change = method === "POST" ? CHANGES.exec(path)?.[1] : undefined;
	const route =
		path === "/relay" && method === "PUT"
			? "publish"
			: path === "/relay/devices" && (method === "GET" || method === "POST")
				? method
				: change
					? "change"
					: null;
	if (!route) return null;
	if (!isService(req, env)) return refuse(401, "unauthorized");
	if (route === "publish") return publish(req, env);
	if (route === "change") return changeDevice(req, env, change as Change);
	return route === "GET" ? listDevices(env, url) : addDevice(req, env);
}
