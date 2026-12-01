// The relay's bookkeeping. The relay itself (../cloud-sync-proxy) is a WireGuard endpoint on a
// server of the operator's; this Worker knows where it is and which devices it should let in.
//
//   PUT  /relay            service key   where the relay is: host, port, its WireGuard key, its CA
//   GET  /relay/devices    service key   the tunnels one Discord account has running
//   POST /relay/devices    service key   a tunnel for one more device
//   GET  /relay/peers      relay key     the relay: every device that has a tunnel right now
//   GET  /relay/ca.crt     public        the CA certificate, for a device to install
//
// A tunnel is a WireGuard key pair made here and lent for a few hours. The relay asks for the
// list every few seconds and lets in the keys on it; when a tunnel's time is up its key is off
// the list and stops working. Keys are never reused, so there is no pool to run dry, only a cap
// on how many tunnels may run at once.
import { isoNow, json, safeEqual, sha256Hex, type Env } from "./util";

interface RelayRow {
	host: string;
	port: number | null;
	server_public_key: string | null;
}

interface TunnelRow {
	public_key: string;
	private_key: string;
	discord_id: string;
	device: string;
	created_at: string;
	expires_at: string;
}

const MAX_DEVICES = 5;
const LEASE_MINUTES = 180;
const MAX_TUNNELS = 500;
const KEY = /^[A-Za-z0-9+/]{43}=$/;
const DISCORD_ID = /^\d{5,25}$/;

/** How long a device keeps a tunnel. */
function leaseMinutes(env: Env): number {
	const set = Number(env.RELAY_LEASE_MINUTES);
	return Number.isFinite(set) && set > 0 ? set : LEASE_MINUTES;
}

function maxTunnels(env: Env): number {
	const set = Number(env.RELAY_MAX_TUNNELS);
	return Number.isInteger(set) && set > 0 ? set : MAX_TUNNELS;
}

/** The web UI and the relay's own `publish` identify themselves with the shared service key. */
function isService(req: Request, env: Env): boolean {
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

type Relay = { host: string; port: number; serverKey: string };

const RELAY_ROW =
	"SELECT host, port, server_public_key FROM relay WHERE id = 1";

/** The relay, once it has published where it is. */
const relayOf = (row: RelayRow | undefined): Relay | null =>
	row?.port && row.server_public_key
		? { host: row.host, port: row.port, serverKey: row.server_public_key }
		: null;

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
Endpoint = ${relay.host}:${relay.port}
PersistentKeepalive = 25
`;
}

const TUNNELS_OF =
	"SELECT * FROM relay_tunnels WHERE discord_id = ? AND expires_at > ? ORDER BY created_at";

/** The tunnels an account has running, with this server's time for a countdown to go by. */
function listing(
	env: Env,
	relay: Relay,
	tunnels: TunnelRow[],
	now: string,
): Response {
	return json({
		devices: tunnels.map((t) => ({
			id: t.public_key,
			device: t.device,
			assignedAt: t.created_at,
			expiresAt: t.expires_at,
			config: profile(relay, t),
		})),
		max: MAX_DEVICES,
		now,
		leaseMinutes: leaseMinutes(env),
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
	const serverKey =
		typeof body?.serverPublicKey === "string" ? body.serverPublicKey : "";
	const caCert = typeof body?.caCert === "string" ? body.caCert.trim() : "";
	const keyHash =
		typeof body?.relayKeyHash === "string" ? body.relayKeyHash : "";
	if (
		!/^[A-Za-z0-9.-]{1,253}$/.test(host) ||
		port < 1 ||
		port > 65535 ||
		!KEY.test(serverKey) ||
		!caCert.startsWith("-----BEGIN CERTIFICATE-----") ||
		!/^[0-9a-f]{64}$/.test(keyHash)
	) {
		return refuse(400, "bad_manifest");
	}
	const now = isoNow();
	await env.DB.prepare(
		"INSERT INTO relay (id, host, port, server_public_key, ca_cert, key_hash, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (id) DO UPDATE SET host = ?1, port = ?2, server_public_key = ?3, ca_cert = ?4, key_hash = ?5, updated_at = ?6",
	)
		.bind(host, port, serverKey, caCert, keyHash, now)
		.run();
	ca = { cert: caCert, at: Date.now() };
	const running = await env.DB.prepare(
		"SELECT COUNT(*) AS n FROM relay_tunnels WHERE expires_at > ?",
	)
		.bind(now)
		.first<{ n: number }>();
	return json({ host, port, tunnels: running?.n ?? 0, max: maxTunnels(env) });
}

async function listDevices(env: Env, url: URL): Promise<Response> {
	const discordId = url.searchParams.get("discordId") ?? "";
	if (!DISCORD_ID.test(discordId)) return refuse(400, "bad_request");
	const now = isoNow();
	const [row, mine] = await env.DB.batch<RelayRow | TunnelRow>([
		env.DB.prepare(RELAY_ROW),
		env.DB.prepare(TUNNELS_OF).bind(discordId, now),
	]);
	const relay = relayOf(row.results[0] as RelayRow | undefined);
	return relay
		? listing(env, relay, mine.results as TunnelRow[], now)
		: refuse(503, "no_relay");
}

/** POST /relay/devices: the named device's tunnel, made when it has none running. */
async function addDevice(req: Request, env: Env): Promise<Response> {
	const body = (await req.json().catch(() => null)) as {
		discordId?: unknown;
		device?: unknown;
	} | null;
	const discordId = typeof body?.discordId === "string" ? body.discordId : "";
	const device =
		typeof body?.device === "string"
			? body.device.trim().replace(/\s+/g, " ").slice(0, 32)
			: "";
	if (!DISCORD_ID.test(discordId) || !device) return refuse(400, "bad_request");

	const now = isoNow();
	// Everything the decision needs, in one round trip.
	const [row, mine, all] = await env.DB.batch<
		RelayRow | TunnelRow | { n: number; next: string | null }
	>([
		env.DB.prepare(RELAY_ROW),
		env.DB.prepare(TUNNELS_OF).bind(discordId, now),
		env.DB.prepare(
			"SELECT COUNT(*) AS n, MIN(expires_at) AS next FROM relay_tunnels WHERE expires_at > ?",
		).bind(now),
	]);
	const relay = relayOf(row.results[0] as RelayRow | undefined);
	if (!relay) return refuse(503, "no_relay");
	const tunnels = mine.results as TunnelRow[];
	if (tunnels.some((t) => t.device === device))
		return listing(env, relay, tunnels, now);
	if (tunnels.length >= MAX_DEVICES) return refuse(409, "device_limit");
	const running = all.results[0] as
		| { n: number; next: string | null }
		| undefined;
	// Every tunnel the relay is allowed is running: say when the next one ends.
	if ((running?.n ?? 0) >= maxTunnels(env))
		return json(
			{ code: "relay_full", now, retryAt: running?.next ?? now },
			503,
		);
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
	};
	await env.DB.batch([
		env.DB.prepare(
			"INSERT INTO relay_tunnels (public_key, private_key, discord_id, device, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		).bind(
			made.public_key,
			made.private_key,
			discordId,
			device,
			now,
			made.expires_at,
		),
		// Ended tunnels are of no use to anyone; a day is kept for looking into a complaint.
		env.DB.prepare("DELETE FROM relay_tunnels WHERE expires_at < ?").bind(
			new Date(Date.now() - 86_400_000).toISOString(),
		),
	]);
	return listing(env, relay, [...tunnels, made], now);
}

/** GET /relay/peers, from the relay: the public key of every tunnel that is running, and how long it has left. */
async function peers(req: Request, env: Env): Promise<Response> {
	const keyHash = await relayKeyHash(req);
	if (!keyHash) return refuse(401, "unauthorized");
	const now = Date.now();
	// Who is asking and what they are asking for, read together: the relay asks often.
	const [relay, rows] = await env.DB.batch<{
		public_key: string;
		expires_at: string;
	}>([
		env.DB.prepare("SELECT 1 FROM relay WHERE id = 1 AND key_hash = ?").bind(
			keyHash,
		),
		env.DB.prepare(
			"SELECT public_key, expires_at FROM relay_tunnels WHERE expires_at > ? AND EXISTS (SELECT 1 FROM relay WHERE id = 1 AND key_hash = ?)",
		).bind(new Date(now).toISOString(), keyHash),
	]);
	if (!relay.results.length) return refuse(401, "unauthorized");
	return json({
		peers: rows.results.map((t) => ({
			publicKey: t.public_key,
			secondsLeft: (Date.parse(t.expires_at) - now) / 1000,
		})),
	});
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
	if (path === "/relay/peers" && method === "GET") return peers(req, env);
	const route =
		path === "/relay" && method === "PUT"
			? "publish"
			: path === "/relay/devices" && (method === "GET" || method === "POST")
				? method
				: null;
	if (!route) return null;
	if (!isService(req, env)) return refuse(401, "unauthorized");
	if (route === "publish") return publish(req, env);
	return route === "GET" ? listDevices(env, url) : addDevice(req, env);
}
