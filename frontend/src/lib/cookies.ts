/**
 * Browser cookie lookup utilities strictly limited to non-HttpOnly cookies
 * (such as the JS-readable CSRF double-submit cookie `resilinet_csrf`).
 * Never stores, caches, or touches HttpOnly session credentials.
 */

export function getCookieValue(cookieName: string): string | null {
  if (typeof document === "undefined" || !cookieName) {
    return null;
  }

  const rawCookies = document.cookie;
  if (!rawCookies) {
    return null;
  }

  const target = cookieName.trim();
  const pairs = rawCookies.split(";");
  for (const pair of pairs) {
    const trimmed = pair.trim();
    if (!trimmed) {
      continue;
    }
    const separatorIdx = trimmed.indexOf("=");
    if (separatorIdx <= 0) {
      continue;
    }
    const name = trimmed.slice(0, separatorIdx).trim();
    if (name !== target) {
      continue;
    }
    const rawValue = trimmed.slice(separatorIdx + 1).trim();
    if (!rawValue) {
      return null;
    }
    try {
      return decodeURIComponent(rawValue);
    } catch {
      return rawValue;
    }
  }

  return null;
}
