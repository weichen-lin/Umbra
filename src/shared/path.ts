// A secret path is a slash-separated list of lowercase segments, e.g. "prod/payment/db".
// The strict charset rules out "..", empty segments, leading slashes and URL tricks,
// so a path can be used as an R2 key and matched against ACL prefixes as-is.
const SEGMENT = "[a-z0-9][a-z0-9_-]{0,63}";
const PATH_RE = new RegExp(`^${SEGMENT}(?:/${SEGMENT}){0,7}$`);

export function isValidSecretPath(path: string): boolean {
  return PATH_RE.test(path);
}

export function assertValidSecretPath(path: string): void {
  if (!isValidSecretPath(path)) {
    throw new Error(
      `Invalid secret path "${path}": use lowercase segments [a-z0-9_-] separated by "/", e.g. prod/payment/db`,
    );
  }
}

export function objectKeyFor(path: string): string {
  return `${path}.json`;
}
