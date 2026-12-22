import { emailTheme as t } from "./email-theme.generated";
import { hasText } from "./text";

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html: string;
}

export interface EmailSender {
  send(msg: OutgoingEmail): Promise<{
    ok: boolean;
    id?: string | undefined;
    error?: string | undefined;
  }>;
}

/** Test transport: keeps messages in memory. */
export class MemoryEmailSender implements EmailSender {
  outbox: OutgoingEmail[] = [];
  send(msg: OutgoingEmail) {
    this.outbox.push(msg);
    return Promise.resolve({ ok: true, id: `mem-${this.outbox.length}` });
  }
}

/** Resend's reply, read defensively: only string `id` and `message` fields count. */
function parseResendBody(raw: unknown): { id?: string; message?: string } {
  if (typeof raw !== "object" || raw === null) return {};
  const out: { id?: string; message?: string } = {};
  if ("id" in raw && typeof raw.id === "string") out.id = raw.id;
  if ("message" in raw && typeof raw.message === "string")
    out.message = raw.message;
  return out;
}

export function resendSender(apiKey: string, from: string): EmailSender {
  return {
    async send(msg) {
      try {
        const res = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            authorization: `Bearer ${apiKey}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            from,
            to: [msg.to],
            subject: msg.subject,
            text: msg.text,
            html: msg.html,
          }),
          signal: AbortSignal.timeout(10_000),
        });
        const body = parseResendBody(
          await res.json().catch((): unknown => null),
        );
        if (!res.ok)
          return {
            ok: false,
            error: `resend ${res.status}: ${body.message ?? "error"}`,
          };
        return { ok: true, id: body.id };
      } catch (e) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }
    },
  };
}

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] ?? c);

/** The one card layout every email here uses. */
function emailHtml(brand: string, heading: string, inner: string) {
  return `<!doctype html><html><body style="margin:0;padding:24px;background:${t.page};font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:${t.text}">
<div style="max-width:440px;margin:0 auto;background:${t.card};border:1px solid ${t.line};border-radius:${t.radiusCard}px;padding:28px">
<p style="margin:0 0 6px;font-size:13px;color:${t.muted}">${esc(brand)}</p>
<h1 style="margin:0 0 18px;font-size:20px;font-weight:600;letter-spacing:-.02em">${esc(heading)}</h1>
${inner}
</div></body></html>`;
}

export function magicLinkEmail(
  brand: string,
  to: string,
  url: string,
  appName: string | null,
): OutgoingEmail {
  const target = hasText(appName) ? ` to ${appName}` : "";
  return {
    to,
    subject: `Your sign-in link${target}`,
    text: `${brand}${target}:\n\n${url}\n\nThis link expires in 10 minutes and works once. If you didn't request it, ignore this email.`,
    html: emailHtml(
      brand,
      `Your sign-in link${target}`,
      `<a href="${esc(url)}" style="display:inline-block;background:${t.primary};color:${t.primaryText};text-decoration:none;padding:12px 18px;border-radius:${t.radiusButton}px;font-weight:600">Sign in</a>
<p style="margin:18px 0 0;font-size:13px;color:${t.muted}">Expires in 10 minutes and works once. If you didn't request it, ignore this email.</p>`,
    ),
  };
}

/** Sent to the primary address whenever a Google login is linked to or removed from the account. */
export function accountChangeEmail(
  brand: string,
  to: string,
  change: {
    kind: "linked" | "unlinked";
    accountEmail: string | null;
    at: Date;
    ip: string | null;
  },
): OutgoingEmail {
  const who = hasText(change.accountEmail)
    ? `Google account ${change.accountEmail}`
    : "A Google account";
  const subject =
    change.kind === "linked"
      ? `${who} was linked to your login`
      : `${who} was removed from your login`;
  const when = change.at
    .toISOString()
    .replace("T", " ")
    .replace(/\.\d+Z$/, " UTC");
  const details = `Time: ${when}${hasText(change.ip) ? `\nIP: ${change.ip}` : ""}`;
  return {
    to,
    subject,
    text: `${subject}.\n\n${details}\n\nIf this wasn't you, sign in at the Account page and remove it.`,
    html: emailHtml(
      brand,
      subject,
      `<p style="margin:0;font-size:14px;line-height:1.6;color:${t.text}">${esc(details).replace(/\n/g, "<br>")}</p>
<p style="margin:18px 0 0;font-size:13px;color:${t.muted}">If this wasn't you, sign in at the Account page and remove it.</p>`,
    ),
  };
}
