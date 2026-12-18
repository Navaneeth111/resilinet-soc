/**
 * Strict internal navigation target validation preventing open redirects.
 * Prefers React Router location objects ({ pathname, search, hash }) while also
 * safely validating string targets and always falling back to `{ pathname: "/", search: "", hash: "" }`.
 */

export interface SafeInternalLocation {
  pathname: string;
  search: string;
  hash: string;
}

export const DEFAULT_INTERNAL_LOCATION: SafeInternalLocation = Object.freeze({
  pathname: "/",
  search: "",
  hash: "",
});

const SENTINEL_ORIGIN = "http://resilinet.local";
const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F]/;

function hasForbiddenCharacters(value: string): boolean {
  return (
    value !== value.trim() ||
    CONTROL_CHAR_PATTERN.test(value) ||
    value.includes("\\")
  );
}

function hasSingleLeadingSlashPath(pathname: string): boolean {
  return (
    pathname === "/" ||
    (pathname.startsWith("/") &&
      pathname[1] !== "/" &&
      pathname[1] !== "\\")
  );
}

function validateAndBuildTarget(
  candidateUrl: string,
  expectedPathname?: string
): SafeInternalLocation {
  if (!candidateUrl || hasForbiddenCharacters(candidateUrl)) {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (!hasSingleLeadingSlashPath(candidateUrl)) {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (expectedPathname !== undefined) {
    if (
      !expectedPathname ||
      hasForbiddenCharacters(expectedPathname) ||
      !hasSingleLeadingSlashPath(expectedPathname) ||
      expectedPathname.includes("?") ||
      expectedPathname.includes("#")
    ) {
      return { ...DEFAULT_INTERNAL_LOCATION };
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(candidateUrl, SENTINEL_ORIGIN);
  } catch {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (
    parsed.origin !== SENTINEL_ORIGIN ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (!hasSingleLeadingSlashPath(parsed.pathname)) {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  let decodedPathname: string;
  try {
    decodedPathname = decodeURIComponent(parsed.pathname);
  } catch {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (
    CONTROL_CHAR_PATTERN.test(decodedPathname) ||
    decodedPathname.includes("\\") ||
    !hasSingleLeadingSlashPath(decodedPathname)
  ) {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  if (parsed.pathname === "/login") {
    return { ...DEFAULT_INTERNAL_LOCATION };
  }

  return {
    pathname: parsed.pathname,
    search: parsed.search,
    hash: parsed.hash,
  };
}

export function resolveSafeRedirectLocation(
  rawFrom: unknown
): SafeInternalLocation {
  if (rawFrom !== null && typeof rawFrom === "object" && !Array.isArray(rawFrom)) {
    const loc = rawFrom as Record<string, unknown>;
    const pathname = loc.pathname;
    const search = loc.search === undefined ? "" : loc.search;
    const hash = loc.hash === undefined ? "" : loc.hash;

    if (
      typeof pathname !== "string" ||
      typeof search !== "string" ||
      typeof hash !== "string"
    ) {
      return { ...DEFAULT_INTERNAL_LOCATION };
    }

    if (search.length > 0 && (!search.startsWith("?") || hasForbiddenCharacters(search))) {
      return { ...DEFAULT_INTERNAL_LOCATION };
    }

    if (hash.length > 0 && (!hash.startsWith("#") || hasForbiddenCharacters(hash))) {
      return { ...DEFAULT_INTERNAL_LOCATION };
    }

    return validateAndBuildTarget(`${pathname}${search}${hash}`, pathname);
  }

  if (typeof rawFrom === "string") {
    return validateAndBuildTarget(rawFrom);
  }

  return { ...DEFAULT_INTERNAL_LOCATION };
}

export function formatInternalLocation(location: SafeInternalLocation): string {
  return `${location.pathname}${location.search}${location.hash}`;
}
