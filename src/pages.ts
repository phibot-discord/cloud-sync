import { randHex } from "./util";

const esc = (s: string) =>
	s
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;")
		.replace(/'/g, "&#39;");

/** A value as a JavaScript literal that is safe inside a <script> element. */
const js = (v: unknown) => JSON.stringify(v).replace(/</g, "\\u003c");

const TITLE = "Phigros Cloud Sync";

const shell = (nonce: string, body: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${TITLE}</title>
<style nonce="${nonce}">
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px;
    background: #0e1116; color: #e6e9ef; font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  main { width: 100%; max-width: 380px; }
  h1 { font-size: 19px; margin: 0 0 2px; letter-spacing: .01em; }
  .sub { color: #8b93a3; font-size: 13px; margin: 0 0 14px; }
  .note { border-left: 3px solid #d9a441; background: #1a1d24; padding: 8px 10px; font-size: 13px; color: #c9cedb; margin: 0 0 14px; }
  .code { margin: 14px 0 0; font-size: 13px; color: #8b93a3; }
  .code b { color: #e6e9ef; font: 600 20px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .18em; margin-left: 8px; vertical-align: -2px; }
  .row { display: flex; gap: 8px; margin-top: 16px; }
  button, a.btn { flex: 1; padding: 11px; border-radius: 6px; border: 1px solid #2c323d; background: #161a21; color: inherit;
    font: inherit; font-weight: 600; text-align: center; text-decoration: none; cursor: pointer; }
  button.primary, a.btn { background: #5865f2; border-color: #5865f2; color: #fff; }
  button:focus-visible, a.btn:focus-visible { outline: 2px solid #9aa4ff; outline-offset: 2px; }
  #status { margin: 12px 0 0; min-height: 1.45em; }
  /* The game is landscape, so its login screen is short. */
  @media (max-height: 420px) {
    body { place-items: start center; padding: 10px 16px; }
    main { max-width: 520px; }
    .sub { margin-bottom: 8px; }
    .note { font-size: 12px; padding: 6px 10px; margin-bottom: 4px; }
    .row { margin-top: 10px; }
    .code { margin-top: 10px; }
    button, a.btn { padding: 9px; }
  }
</style>
</head>
<body><main>${body}</main></body>
</html>`;

/** An HTML response with a fresh CSP nonce for the page's one style and (optional) one script element. */
export function page(
	render: (nonce: string) => string,
	status = 200,
): Response {
	const nonce = randHex(16);
	return new Response(shell(nonce, render(nonce)), {
		status,
		headers: {
			"content-type": "text/html; charset=utf-8",
			"cache-control": "no-store",
			"content-security-policy": `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
			"referrer-policy": "no-referrer",
		},
	});
}

export const messagePage = (title: string, text: string, status: number) =>
	page(() => `<h1>${esc(title)}</h1><p class="sub">${esc(text)}</p>`, status);

/**
 * What the game's login screen shows. Discord's own sign-in cannot run inside that screen
 * (the SDK's WebView has DOM storage off), so the button hands off to the system browser
 * through the SDK's bridge and this page waits, polling, until the sign-in is confirmed there.
 */
export const signInPage = (o: {
	startUrl: string;
	pollUrl: string;
	userCode: string;
}) =>
	page(
		(nonce) => `<h1>${TITLE}</h1>
<p class="sub">Unofficial, community-run save storage</p>
<p class="note">Sign-in uses your Discord account and opens in your browser. This is not TapTap, and nothing here needs your TapTap password.</p>
<div class="row"><a class="btn" id="go" href="${esc(o.startUrl)}" target="_blank" rel="noopener">Continue with Discord</a></div>
<p class="code">Confirmation code<b>${esc(o.userCode)}</b></p>
<p class="sub" id="status" role="status"></p>
<script nonce="${nonce}">
(() => {
  const go = document.getElementById('go');
  const status = document.getElementById('status');
  const finish = (text) => { status.textContent = text; go.remove(); };
  go.addEventListener('click', (e) => {
    try {
      if (window.urlResource && window.urlResource.TapTapAPI) {
        window.urlResource.TapTapAPI('openBrowser', go.href);
        e.preventDefault();
      }
    } catch (_) {}
    status.textContent = 'Waiting for you to finish in the browser…';
  });
  const poll = async () => {
    try {
      const d = await (await fetch(${js(o.pollUrl)}, { cache: 'no-store' })).json();
      if (d.returnUrl) return location.replace(d.returnUrl);
      if (d.status === 'approved') return finish('Signed in as ' + d.name + '. Open the game and log in from its cloud save screen.');
      if (d.status !== 'pending') return finish('This sign-in expired or was cancelled. Reload to try again.');
    } catch (_) {}
    setTimeout(poll, 2000);
  };
  poll();
})();
</script>`,
	);

/** Shown in the browser after Discord: the player confirms it is their own game asking. */
export const confirmPage = (o: {
	id: string;
	confirmKey: string;
	name: string;
	userCode: string;
}) =>
	page(
		() => `<h1>Sign in to Phigros?</h1>
<p class="sub">Discord account: ${esc(o.name)}</p>
<p class="note">Continue only if you started this from the game just now and it shows the same code. Whoever is signed in can read and replace your cloud save.</p>
<p class="code">Confirmation code<b>${esc(o.userCode)}</b></p>
<form method="post" action="/auth/confirm">
<input type="hidden" name="id" value="${esc(o.id)}">
<input type="hidden" name="key" value="${esc(o.confirmKey)}">
<div class="row">
<button class="primary" name="ok" value="1">Continue</button>
<button name="ok" value="0">Cancel</button>
</div>
</form>`,
	);
