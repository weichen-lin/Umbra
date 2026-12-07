import { beforeEach, describe, expect, it } from "vite-plus/test";

import { createKeyring, generateMasterKey, parseStoredObject } from "../shared/envelope.ts";
import {
  getSecrets,
  listHistory,
  listPaths,
  removeSecrets,
  rollback,
  rotate,
  setSecrets,
  unsetSecrets,
  type Context,
} from "./commands.ts";

let ctx: Context;
let store: Map<string, string>;
let tick = 0;

beforeEach(async () => {
  store = new Map();
  tick = 0;
  ctx = {
    keyring: await createKeyring(generateMasterKey()),
    now: () => new Date(Date.UTC(2026, 11, 6, 0, 0, tick++)),
    storage: {
      get: async (k) => store.get(k) ?? null,
      put: async (k, v) => void store.set(k, v),
      remove: async (k) => void store.delete(k),
    },
  };
});

describe("commands", () => {
  it("merges values on set and stores only ciphertext", async () => {
    await setSecrets(ctx, "dev/db", { USER: "app" });
    await setSecrets(ctx, "dev/db", { PASSWORD: "hunter2" });
    expect(await getSecrets(ctx, "dev/db")).toEqual({ USER: "app", PASSWORD: "hunter2" });
    expect(store.get("dev/db.json")).not.toContain("hunter2");
  });

  it("unsets values and refuses unknown names", async () => {
    await setSecrets(ctx, "dev/db", { A: "1", B: "2" });
    expect(await unsetSecrets(ctx, "dev/db", ["A"])).toEqual(["B"]);
    await expect(unsetSecrets(ctx, "dev/db", ["NOPE"])).rejects.toThrow(/NOPE/);
  });

  it("rolls back to an earlier version without losing history", async () => {
    await setSecrets(ctx, "dev/db", { PASSWORD: "old" });
    await setSecrets(ctx, "dev/db", { PASSWORD: "new" });
    const [current, previous] = await listHistory(ctx, "dev/db");
    expect(current?.current).toBe(true);
    await rollback(ctx, "dev/db", previous?.at ?? "");
    expect(await getSecrets(ctx, "dev/db")).toEqual({ PASSWORD: "old" });
    expect(await listHistory(ctx, "dev/db")).toHaveLength(3);
  });

  it("validates paths and names", async () => {
    await expect(setSecrets(ctx, "../prod", { A: "1" })).rejects.toThrow(/Invalid secret path/);
    await expect(setSecrets(ctx, "dev/db", { "bad name": "1" })).rejects.toThrow(
      /Invalid secret name/,
    );
  });

  it("removes a path", async () => {
    await setSecrets(ctx, "dev/db", { A: "1" });
    await removeSecrets(ctx, "dev/db");
    expect(await getSecrets(ctx, "dev/db")).toBeNull();
  });

  it("keeps the catalog in step with set and rm", async () => {
    await setSecrets(ctx, "prod/db", { A: "1" });
    await setSecrets(ctx, "dev/db", { A: "1" });
    await setSecrets(ctx, "dev/db", { B: "2" });
    expect(await listPaths(ctx)).toEqual(["dev/db", "prod/db"]);
    expect(await listPaths(ctx, "dev/")).toEqual(["dev/db"]);
    await removeSecrets(ctx, "dev/db");
    expect(await listPaths(ctx)).toEqual(["prod/db"]);
  });
});

describe("rotate", () => {
  it("moves every path and every history version to the new key", async () => {
    const oldKey = generateMasterKey();
    const newKey = generateMasterKey();
    ctx.keyring = await createKeyring(oldKey);
    await setSecrets(ctx, "prod/db", { PASSWORD: "v1" });
    await setSecrets(ctx, "prod/db", { PASSWORD: "v2" });
    await setSecrets(ctx, "dev/db", { PASSWORD: "dev" });

    ctx.keyring = await createKeyring(newKey, oldKey);
    const result = await rotate(ctx);
    expect(result.rotated.sort()).toEqual(["dev/db", "prod/db"]);

    // Old key gone: current values and history still open with the new key alone.
    ctx.keyring = await createKeyring(newKey);
    for (const raw of store.values()) {
      if (!raw.includes('"current"')) continue;
      const obj = parseStoredObject(raw);
      for (const v of [obj.current, ...obj.history]) expect(v.kid).toBe(ctx.keyring.current.kid);
    }
    expect(await getSecrets(ctx, "prod/db")).toEqual({ PASSWORD: "v2" });
    const [, previous] = await listHistory(ctx, "prod/db");
    await rollback(ctx, "prod/db", previous?.at ?? "");
    expect(await getSecrets(ctx, "prod/db")).toEqual({ PASSWORD: "v1" });
  });

  it("is a no-op when re-run, and drops cataloged paths with no object", async () => {
    await setSecrets(ctx, "dev/db", { A: "1" });
    await setSecrets(ctx, "dev/gone", { A: "1" });
    store.delete("dev/gone.json");
    const result = await rotate(ctx);
    expect(result).toMatchObject({ rotated: [], unchanged: ["dev/db"], missing: ["dev/gone"] });
    expect(await listPaths(ctx)).toEqual(["dev/db"]);
  });

  it("stops on a version whose key is not loaded", async () => {
    await setSecrets(ctx, "dev/db", { A: "1" });
    ctx.keyring = await createKeyring(generateMasterKey());
    await expect(rotate(ctx)).rejects.toThrow(/No key loaded/);
  });
});
