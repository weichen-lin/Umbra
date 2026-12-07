import { isValidSecretPath } from "../shared/path.ts";
import { sha256Hex } from "../shared/token.ts";

// ACL config (the ACL secret) maps a token's SHA-256 hex digest to the paths it may read:
//   { "<sha256 of token>": ["prod/payment/*", "dev/shared/db"] }
// "prefix/*" matches everything below prefix; anything else must match exactly; "*" matches all.
export type Acl = ReadonlyArray<{ hash: string; scopes: readonly string[] }>;

const HEX64 = /^[0-9a-f]{64}$/;

function isValidScope(scope: string): boolean {
  if (scope === "*") return true;
  const base = scope.endsWith("/*") ? scope.slice(0, -2) : scope;
  return isValidSecretPath(base);
}

export function parseAcl(json: string): Acl {
  const value: unknown = JSON.parse(json);
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("ACL must be a JSON object");
  }
  return Object.entries(value).map(([hash, scopes]) => {
    if (!HEX64.test(hash)) throw new Error("ACL keys must be SHA-256 hex digests of tokens");
    if (!Array.isArray(scopes) || !scopes.every((s) => typeof s === "string" && isValidScope(s))) {
      throw new Error(`ACL entry ${hash.slice(0, 8)}… has invalid scopes`);
    }
    return { hash, scopes: scopes as string[] };
  });
}

export function scopeAllows(scope: string, path: string): boolean {
  if (scope === "*") return true;
  if (scope.endsWith("/*")) return path.startsWith(scope.slice(0, -1));
  return scope === path;
}

// Constant-time comparison of two equal-length hex digests.
function digestsEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Returns the matching entry's hash (to log which client read what), or null.
export async function authorize(
  acl: Acl,
  token: string,
  path: string,
): Promise<{ allowed: boolean; tokenHash: string | null }> {
  const hash = await sha256Hex(token);
  let match: Acl[number] | null = null;
  // Check every entry so timing does not depend on where (or whether) the token matches.
  for (const entry of acl) {
    if (digestsEqual(entry.hash, hash)) match = entry;
  }
  if (!match) return { allowed: false, tokenHash: null };
  return { allowed: match.scopes.some((s) => scopeAllows(s, path)), tokenHash: match.hash };
}
