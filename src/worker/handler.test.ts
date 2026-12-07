import { beforeAll, describe, expect, it } from "vite-plus/test";

import {
  createKeyring,
  generateMasterKey,
  sealVersion,
  withNewVersion,
} from "../shared/envelope.ts";
import { generateToken, sha256Hex } from "../shared/token.ts";
import { parseAcl, scopeAllows } from "./acl.ts";
import { handleRequest, type Deps } from "./handler.ts";

const objects = new Map<string, string>();
const paymentToken = generateToken();
const devToken = generateToken();
let deps: Deps;

beforeAll(async () => {
  // Mid-rotation: prod is still sealed with the old key, dev already with the new one.
  const oldKey = generateMasterKey();
  const newKey = generateMasterKey();
  const keyring = await createKeyring(newKey, oldKey);
  for (const [path, data, ring] of [
    ["prod/payment/db", { DB_PASSWORD: "prod-secret" }, await createKeyring(oldKey)],
    ["dev/db", { DB_PASSWORD: "dev-secret" }, keyring],
  ] as const) {
    const sealed = await sealVersion(ring, path, data, "2026-12-06T00:00:00.000Z");
    objects.set(`${path}.json`, JSON.stringify(withNewVersion(null, sealed)));
  }
  const acl = parseAcl(
    JSON.stringify({
      [await sha256Hex(paymentToken)]: ["prod/payment/*"],
      [await sha256Hex(devToken)]: ["dev/*"],
    }),
  );
  deps = { acl, keyring, getObject: async (key) => objects.get(key) ?? null };
});

function get(path: string, token?: string, method = "GET"): Promise<Response> {
  const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
  return handleRequest(new Request(`https://vault.test${path}`, { method, headers }), deps);
}

describe("handleRequest", () => {
  it("reads versions sealed with the current or the previous key", async () => {
    const res = await get("/secrets/dev/db", devToken);
    expect(await res.json()).toMatchObject({ data: { DB_PASSWORD: "dev-secret" } });
  });

  it("returns decrypted data for an allowed path, uncached", async () => {
    const res = await get("/secrets/prod/payment/db", paymentToken);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toMatchObject({ data: { DB_PASSWORD: "prod-secret" } });
  });

  it("forbids a known token outside its scope", async () => {
    const res = await get("/secrets/prod/payment/db", devToken);
    expect(res.status).toBe(403);
    expect(await res.text()).not.toContain("prod-secret");
  });

  it("answers 403, not 404, for a missing path outside scope", async () => {
    expect((await get("/secrets/prod/other", devToken)).status).toBe(403);
    expect((await get("/secrets/dev/missing", devToken)).status).toBe(404);
  });

  it("rejects missing or unknown tokens", async () => {
    expect((await get("/secrets/dev/db")).status).toBe(401);
    expect((await get("/secrets/dev/db", generateToken())).status).toBe(401);
  });

  it("accepts a percent-encoded path (ESO escapes remoteRef.key)", async () => {
    const res = await get("/secrets/prod%2Fpayment%2Fdb", paymentToken);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ data: { DB_PASSWORD: "prod-secret" } });
    expect((await get("/secrets/prod%2Fpayment%2Fdb", devToken)).status).toBe(403);
  });

  it("rejects traversal and non-GET", async () => {
    expect((await get("/secrets/dev/..%2Fprod/payment/db", devToken)).status).toBe(400);
    expect((await get("/secrets/dev%2F%2E%2E%2Fprod%2Fpayment%2Fdb", devToken)).status).toBe(400);
    expect((await get("/secrets/dev/%zz", devToken)).status).toBe(400);
    expect((await get("/secrets/dev/db", devToken, "PUT")).status).toBe(405);
    expect((await get("/other", devToken)).status).toBe(404);
  });
});

describe("ACL", () => {
  it("matches prefixes on segment boundaries", () => {
    expect(scopeAllows("prod/payment/*", "prod/payment/db")).toBe(true);
    expect(scopeAllows("prod/payment/*", "prod/payments/db")).toBe(false);
    expect(scopeAllows("prod/payment/*", "prod/payment")).toBe(false);
    expect(scopeAllows("prod/payment", "prod/payment")).toBe(true);
    expect(scopeAllows("*", "anything/here")).toBe(true);
  });

  it("rejects malformed config", () => {
    expect(() => parseAcl('{"not-a-hash":["dev/*"]}')).toThrow();
    expect(() => parseAcl(`{"${"a".repeat(64)}":["dev/../prod"]}`)).toThrow();
  });
});
