import { isIP } from "node:net";

import { hasText } from "./text";

/**
 * The one place that derives the caller's IP (rate limiting, sessions, audit log).
 *
 * Production sits behind Railway's edge proxy, which sets `X-Real-IP` to the connecting
 * client's address and overwrites any client-sent value (verified in prod: rotating
 * spoofed X-Real-IP / X-Forwarded-For values still hit one bucket). The right-most
 * `X-Forwarded-For` hop is NOT stable behind Railway, so it is only a fallback for runs
 * without the edge; the left-most entry is client-controlled and never used.
 */
export function clientIp(headers: Headers): string | null {
  const real = headers.get("x-real-ip")?.trim();
  if (hasText(real)) return isIP(real) ? real : null;
  const last = (headers.get("x-forwarded-for") ?? "")
    .split(",")
    .map((hop) => hop.trim())
    .findLast((hop) => hop !== "");
  return last !== undefined && isIP(last) ? last : null;
}

/**
 * Header Better Auth reads the client IP from (`advanced.ipAddress.ipAddressHeaders`).
 * Set only by `withTrustedClientIp`; any inbound copy is discarded.
 */
export const CLIENT_IP_HEADER = "x-sws-client-ip";

/** Copy of `req` whose CLIENT_IP_HEADER carries clientIp() and nothing client-supplied. */
export function withTrustedClientIp(req: Request): Request {
  const headers = new Headers(req.headers);
  headers.delete(CLIENT_IP_HEADER);
  const ip = clientIp(req.headers);
  if (hasText(ip)) headers.set(CLIENT_IP_HEADER, ip);
  // Not `new Request(req, { headers })`: Bun keeps the original headers when the
  // replacement Headers object is empty, which would let a spoofed value through.
  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  const init: RequestInit = {
    method: req.method,
    headers,
    body: hasBody ? req.body : undefined,
    redirect: req.redirect,
    signal: req.signal,
    ...(hasBody ? { duplex: "half" } : {}),
  };
  return new Request(req.url, init);
}
