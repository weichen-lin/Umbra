import { describe, expect, it } from "vite-plus/test";

import {
  MAX_HISTORY,
  createKeyring,
  generateMasterKey,
  openVersion,
  parseStoredObject,
  resealVersion,
  sealVersion,
  withNewVersion,
} from "./envelope.ts";
import { isValidSecretPath } from "./path.ts";

const at = "2026-12-06T00:00:00.000Z";

describe("envelope", () => {
  it("round-trips data", async () => {
    const key = await createKeyring(generateMasterKey());
    const sealed = await sealVersion(key, "prod/db", { PASSWORD: "p@ss" }, at);
    expect(sealed.ct).not.toContain("p@ss");
    expect(await openVersion(key, "prod/db", sealed)).toEqual({ PASSWORD: "p@ss" });
  });

  it("refuses a ciphertext moved to another path", async () => {
    const key = await createKeyring(generateMasterKey());
    const sealed = await sealVersion(key, "prod/db", { A: "1" }, at);
    await expect(openVersion(key, "dev/db", sealed)).rejects.toThrow();
  });

  it("refuses a wrong key or tampered ciphertext", async () => {
    const key = await createKeyring(generateMasterKey());
    const other = await createKeyring(generateMasterKey());
    const sealed = await sealVersion(key, "prod/db", { A: "1" }, at);
    await expect(openVersion(other, "prod/db", sealed)).rejects.toThrow();
    const flipped = sealed.ct.startsWith("A") ? `B${sealed.ct.slice(1)}` : `A${sealed.ct.slice(1)}`;
    await expect(openVersion(key, "prod/db", { ...sealed, ct: flipped })).rejects.toThrow();
  });

  it("rejects master keys of the wrong size", async () => {
    await expect(createKeyring(btoa("short"))).rejects.toThrow(/32 bytes/);
  });

  it("keeps a bounded history, newest first", () => {
    let obj = withNewVersion(null, { at: "t0", kid: "k", iv: "", ct: "" });
    for (let i = 1; i <= MAX_HISTORY + 3; i++)
      obj = withNewVersion(obj, { at: `t${i}`, kid: "k", iv: "", ct: "" });
    expect(obj.current.at).toBe(`t${MAX_HISTORY + 3}`);
    expect(obj.history).toHaveLength(MAX_HISTORY);
    expect(obj.history[0]?.at).toBe(`t${MAX_HISTORY + 2}`);
    expect(parseStoredObject(JSON.stringify(obj))).toEqual(obj);
  });
});

describe("keyring", () => {
  it("derives a stable key id that differs per key", async () => {
    const a = generateMasterKey();
    const [one, two, other] = await Promise.all([
      createKeyring(a),
      createKeyring(a),
      createKeyring(generateMasterKey()),
    ]);
    expect(one.current.kid).toBe(two.current.kid);
    expect(one.current.kid).not.toBe(other.current.kid);
    expect(one.current.kid).toMatch(/^[0-9a-f]{16}$/);
  });

  it("opens old versions with the previous key and reseals them under the new one", async () => {
    const oldKey = generateMasterKey();
    const newKey = generateMasterKey();
    const sealed = await sealVersion(await createKeyring(oldKey), "prod/db", { A: "1" }, at);

    await expect(openVersion(await createKeyring(newKey), "prod/db", sealed)).rejects.toThrow(
      /No key loaded/,
    );
    const rotating = await createKeyring(newKey, oldKey);
    const resealed = await resealVersion(rotating, "prod/db", sealed);
    expect(resealed.kid).toBe(rotating.current.kid);
    expect(resealed.at).toBe(at);
    expect(await openVersion(await createKeyring(newKey), "prod/db", resealed)).toEqual({ A: "1" });
    expect(await resealVersion(rotating, "prod/db", resealed)).toBe(resealed);
  });

  it("ignores a previous key equal to the current one", async () => {
    const key = generateMasterKey();
    expect((await createKeyring(key, key)).previous).toBeNull();
  });
});

describe("isValidSecretPath", () => {
  it.each(["prod/db", "prod/payment/db", "dev", "a_b/c-d"])("accepts %s", (p) => {
    expect(isValidSecretPath(p)).toBe(true);
  });
  it.each([
    "",
    "/prod",
    "prod/",
    "prod//db",
    "dev/../prod/db",
    "Prod/db",
    "prod/db.json",
    "prod/%2e%2e",
  ])("rejects %s", (p) => {
    expect(isValidSecretPath(p)).toBe(false);
  });
});
