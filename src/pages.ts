import type { Config } from "./config";
import { hasText } from "./text";

type Brand = Config["brand"];

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
const esc = (s: string | null | undefined) =>
  (s ?? "").replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] ?? c);

/** JSON for a <script type="application/json"> block (no "</script>" breakout). */
const jsonData = (v: unknown) => JSON.stringify(v).replace(/</g, "\\u003c");

type Shell = "card" | "page";

/**
 * One document shell for every page. Styling is gui's /html stylesheet (`/assets/gui.css`, generated
 * by scripts/build-ui.ts from @shcallaway/gui) plus `style.css` (tokens only). The CSP allows only
 * same-origin styles and scripts, so nothing is inlined.
 *
 * `card` = a centred card (AuthScreen / gui's consent dialog); `page` = top bar + narrow column
 * (the Account page).
 */
function layout(
  brand: Brand,
  title: string,
  body: string,
  opts: {
    data?: unknown;
    script?: boolean;
    shell?: Shell;
    wide?: boolean;
  } = {},
) {
  const frame =
    opts.shell === "page"
      ? `<header class="gui-topbar"><div class="gui-topbar-in" data-width="narrow"><span class="gui-brand">${esc(brand.name)}</span></div></header>
<main class="gui-main" data-width="narrow">
${body}
</main>
<footer class="gui-footer" data-width="narrow"><p>${esc(brand.host)}</p></footer>`
      : `<main class="gui-center">
<div class="gui-dialog"><div class="gui-card gui-dialog-card"${opts.wide === true ? " data-wide" : ""}>
${body}
<p class="auth-foot">${esc(brand.name)} · ${esc(brand.host)}</p>
</div></div>
</main>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>${esc(title)}</title>
<link rel="stylesheet" href="/assets/gui.css">
<link rel="stylesheet" href="/assets/style.css">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
</head>
<body>
<div class="gui-page">
${frame}
</div>
${opts.data !== undefined ? `<script type="application/json" id="page-data">${jsonData(opts.data)}</script>` : ""}
${opts.script === true ? `<script src="/assets/app.js" defer></script>` : ""}
</body>
</html>`;
}

/** AuthScreen header: brand mark, centred title, optional description. */
const authHead = (title: string, description?: string) =>
  `<header class="auth-head"><span class="auth-mark" aria-hidden="true">S</span><h1>${title}</h1>${hasText(description) ? `<p>${description}</p>` : ""}</header>`;

/** Google's own multicolour mark (brand asset, keeps its colours in both themes). */
const GOOGLE_ICON = `<img class="gicon" src="/assets/google.svg" alt="" width="20" height="20">`;

export interface SignInPageOpts {
  appName: string | null;
  callbackURL: string;
  errorCallbackURL: string;
  googleEnabled: boolean;
  emailEnabled: boolean;
  error?: string | null | undefined;
}

const ERROR_TEXT: Record<string, string> = {
  access_denied: "That account isn't allowed to sign in here.",
  unable_to_create_user: "That account isn't allowed to sign in.",
  forbidden: "That account isn't allowed to sign in.",
  signup_disabled: "That account isn't allowed to sign in.",
  invalid_token:
    "That sign-in link is invalid or was already used. Request a new one.",
  expired_token: "That sign-in link expired. Request a new one.",
  attempts_exceeded: "That sign-in link was already used. Request a new one.",
  state_mismatch:
    "Sign-in took too long or was started in another browser. Try again.",
  please_restart_the_process:
    "Sign-in took too long or was started in another browser. Try again.",
};

/** Why linking another Google account failed (the Account page's `?error=`). */
const LINK_ERROR_TEXT: Record<string, string> = {
  account_already_linked_to_different_user:
    "That Google account is already linked to another user.",
  email_not_verified: "That Google account's email isn't verified.",
  link_not_permitted: "That Google account can't be linked.",
  state_mismatch: "The link expired. Try again.",
  please_restart_the_process: "The link expired. Try again.",
};

export function linkErrorText(code: string | null | undefined): string | null {
  if (!hasText(code)) return null;
  return (
    LINK_ERROR_TEXT[code.toLowerCase()] ??
    "Couldn't link that Google account. Try again."
  );
}

export function errorText(code: string | null | undefined): string | null {
  if (!hasText(code)) return null;
  return ERROR_TEXT[code.toLowerCase()] ?? "Sign-in failed. Try again.";
}

export function signInPage(brand: Brand, o: SignInPageOpts) {
  const heading = hasText(o.appName)
    ? `Sign in to ${esc(o.appName)}`
    : "Sign in";
  const err = errorText(o.error);
  const google = o.googleEnabled
    ? `<button class="gui-btn auth-btn" data-variant="outline" id="google" type="button">${GOOGLE_ICON}<span>Continue with Google</span></button>`
    : `<button class="gui-btn auth-btn" data-variant="outline" type="button" disabled aria-describedby="google-note">${GOOGLE_ICON}<span>Continue with Google</span></button>
<p class="gui-hint auth-note" id="google-note" data-testid="google-not-configured">Google sign-in isn't configured yet.</p>`;
  const email = o.emailEnabled
    ? `<form id="email-form" class="auth-form" novalidate>
<div class="gui-field"><label for="email">Email</label>
<input class="gui-input" id="email" name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="off" spellcheck="false" placeholder="you@example.com" required></div>
<button class="gui-btn auth-btn" data-variant="primary" type="submit">Email me a sign-in link</button>
</form>
<div id="sent" class="gui-callout" data-tone="success" hidden><strong>Check your email.</strong><p>If that address is allowed, a sign-in link is on its way. It expires in 10 minutes.</p><button class="gui-btn" data-variant="ghost" data-size="sm" type="button" id="again">Use a different email</button></div>`
    : `<p class="gui-hint auth-note" data-testid="email-not-configured">Email sign-in isn't configured yet.</p>`;
  const body = `${authHead(heading, esc(brand.signInHint))}
<div class="gui-callout" data-tone="danger" id="alert" role="alert"${hasText(err) ? "" : " hidden"}>${esc(err ?? "")}</div>
${google}
<div class="auth-divider"><span>or</span></div>
${email}`;
  return layout(
    brand,
    hasText(o.appName) ? `Sign in to ${o.appName}` : brand.name,
    body,
    {
      script: true,
      data: {
        callbackURL: o.callbackURL,
        errorCallbackURL: o.errorCallbackURL,
        google: o.googleEnabled,
        email: o.emailEnabled,
      },
    },
  );
}

export interface LoginMethod {
  /** "google" rows carry the Google profile email (null until it is known); "email" is the sign-in link. */
  kind: "google" | "email";
  email: string | null;
  /** Shows Remove. Never the last Google login, and only a row whose email is known (it is the handle). */
  removable?: boolean | undefined;
}

const MAIL_ICON = `<svg class="gicon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 7 8 6 8-6"/></svg>`;

function methodRow(m: LoginMethod) {
  const icon = m.kind === "google" ? GOOGLE_ICON : MAIL_ICON;
  const main = m.email ?? "Google account";
  let sub = "Email sign-in link";
  if (m.kind === "google") sub = hasText(m.email) ? "Google" : "";
  const remove =
    m.removable === true && hasText(m.email)
      ? `<span class="gui-row-end"><button class="gui-btn" data-variant="ghost" data-size="sm" type="button" data-remove="${esc(m.email)}">Remove</button></span>`
      : "";
  return `<li class="gui-row auth-row">${icon}<span class="gui-row-text"><strong>${esc(main)}</strong>${sub ? `<span>${esc(sub)}</span>` : ""}</span>${remove}</li>`;
}

export interface AccountPageOpts {
  /** `?linked=1` after a successful link. */
  linked?: boolean | undefined;
  /** `?error=<code>` after a failed link. */
  error?: string | null | undefined;
}

/** `methods` is null for people who may only sign in (friends admitted per app): they see no login methods. */
export function accountPage(
  brand: Brand,
  user: { email: string },
  methods: readonly LoginMethod[] | null,
  o: AccountPageOpts = {},
) {
  const err = methods ? linkErrorText(o.error) : null;
  const flash = hasText(err)
    ? `<div class="gui-callout gui-notice" data-tone="danger" id="alert" role="alert">${esc(err)}</div>`
    : `<div class="gui-callout gui-notice" data-tone="danger" id="alert" role="alert" hidden></div>`;
  const notice =
    o.linked === true && !hasText(err)
      ? `<div class="gui-callout gui-notice" data-tone="success" role="status"><p>Google account linked.</p></div>`
      : "";
  const manage = methods
    ? `<div class="gui-callout gui-notice" data-tone="info" id="reauth" hidden><p>Confirm it's you to change login methods.</p><a class="gui-btn" data-variant="primary" href="/sign-in">Confirm</a></div>
<section class="gui-section">
<h2>Login methods</h2>
<div class="gui-card" data-flush><ul class="gui-rows">${methods.map(methodRow).join("")}</ul></div>
</section>
<div class="gui-actions auth-actions"><button class="gui-btn" data-variant="primary" id="add-google" type="button">Add Google account</button><button class="gui-btn" data-variant="secondary" id="sign-out" type="button">Sign out</button></div>`
    : `<div class="gui-actions auth-actions"><button class="gui-btn" data-variant="secondary" id="sign-out" type="button">Sign out</button></div>`;
  const body = `<div class="gui-head"><h1>Account</h1><p>${esc(user.email)}</p></div>
<div class="gui-stack">
${notice}${methods ? flash : ""}
${manage}
</div>`;
  return layout(brand, `Account · ${brand.name}`, body, {
    script: true,
    data: {},
    shell: "page",
  });
}

export function messagePage(
  brand: Brand,
  title: string,
  message: string,
  status?: number,
) {
  const body = `${authHead(esc(title), esc(message))}${(status ?? 0) !== 0 ? `<p class="gui-hint auth-note">Error ${status}</p>` : ""}<div class="gui-actions auth-actions"><a class="gui-btn" data-variant="secondary" href="/">Back</a></div>`;
  return layout(brand, title, body);
}

export function debugCallbackPage(
  brand: Brand,
  q: {
    code?: string | null | undefined;
    state?: string | null | undefined;
    error?: string | null | undefined;
    error_description?: string | null | undefined;
    iss?: string | null | undefined;
  },
) {
  const rows = Object.entries(q)
    .filter(
      (entry): entry is [string, string] =>
        entry[1] !== null && entry[1] !== undefined && entry[1] !== "",
    )
    .map(
      ([k, v]) =>
        `<div><dt>${esc(k)}</dt><dd data-mono><code id="cb-${esc(k)}">${esc(v)}</code></dd></div>`,
    )
    .join("");
  const body = `${authHead(hasText(q.error) ? "Authorization failed" : "Authorization code received", "Debug callback for the <code>example</code> test client. The code is single-use, expires in 5 minutes and is useless without the PKCE verifier.")}
<dl class="gui-facts">${rows}</dl>`;
  return layout(brand, "Debug callback", body, { wide: true });
}
