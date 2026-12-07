import { openVersion, parseStoredObject, type Keyring } from "../shared/envelope.ts";
import { isValidSecretPath, objectKeyFor } from "../shared/path.ts";
import { authorize, type Acl } from "./acl.ts";

// Read-only by construction: the handler only receives a `getObject` function,
// never the R2 binding itself, so it cannot write or delete anything.
export interface Deps {
  acl: Acl;
  keyring: Keyring;
  getObject: (objectKey: string) => Promise<string | null>;
  log?: (entry: Record<string, unknown>) => void;
}

const ROUTE = "/secrets/";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function bearerToken(request: Request): string | null {
  const match = /^Bearer ([^\s]+)$/.exec(request.headers.get("authorization") ?? "");
  return match?.[1] ?? null;
}

export async function handleRequest(request: Request, deps: Deps): Promise<Response> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(ROUTE)) return json(404, { error: "not_found" });
  if (request.method !== "GET") return json(405, { error: "method_not_allowed" });

  const path = url.pathname.slice(ROUTE.length);
  if (!isValidSecretPath(path)) return json(400, { error: "invalid_path" });

  const token = bearerToken(request);
  if (!token) return json(401, { error: "unauthorized" });

  // The ACL is checked before storage is touched, so an unauthorized caller
  // cannot tell whether a path exists.
  const { allowed, tokenHash } = await authorize(deps.acl, token, path);
  const client = tokenHash?.slice(0, 12) ?? null;
  if (!allowed) {
    deps.log?.({ event: "denied", path, client });
    return json(tokenHash ? 403 : 401, { error: tokenHash ? "forbidden" : "unauthorized" });
  }

  const raw = await deps.getObject(objectKeyFor(path));
  if (raw === null) {
    deps.log?.({ event: "missing", path, client });
    return json(404, { error: "not_found" });
  }

  const stored = parseStoredObject(raw);
  const data = await openVersion(deps.keyring, path, stored.current);
  deps.log?.({ event: "read", path, client, version: stored.current.at });
  return json(200, { data, version: stored.current.at });
}
