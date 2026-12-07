import {
  openVersion,
  parseStoredObject,
  resealVersion,
  sealVersion,
  withNewVersion,
  type Keyring,
  type SecretData,
  type StoredObject,
} from "../shared/envelope.ts";
import { assertValidSecretPath, objectKeyFor } from "../shared/path.ts";
import { addToCatalog, readCatalog, removeFromCatalog } from "./catalog.ts";
import type { Storage } from "./storage.ts";

export interface Context {
  storage: Storage;
  keyring: Keyring;
  now?: () => Date;
}

const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

export function assertValidName(name: string): void {
  if (!ENV_NAME_RE.test(name)) {
    throw new Error(`Invalid secret name "${name}": use letters, digits, "_", "-" or "."`);
  }
}

async function load(ctx: Context, path: string): Promise<StoredObject | null> {
  assertValidSecretPath(path);
  const raw = await ctx.storage.get(objectKeyFor(path));
  return raw === null ? null : parseStoredObject(raw);
}

async function save(
  ctx: Context,
  path: string,
  previous: StoredObject | null,
  data: SecretData,
): Promise<void> {
  const at = (ctx.now ?? (() => new Date()))().toISOString();
  const next = await sealVersion(ctx.keyring, path, data, at);
  if (!previous) await addToCatalog(ctx.storage, path);
  await ctx.storage.put(objectKeyFor(path), JSON.stringify(withNewVersion(previous, next)));
}

export async function getSecrets(ctx: Context, path: string): Promise<SecretData | null> {
  const stored = await load(ctx, path);
  return stored ? openVersion(ctx.keyring, path, stored.current) : null;
}

export async function setSecrets(ctx: Context, path: string, values: SecretData): Promise<void> {
  for (const name of Object.keys(values)) assertValidName(name);
  const stored = await load(ctx, path);
  const current = stored ? await openVersion(ctx.keyring, path, stored.current) : {};
  await save(ctx, path, stored, { ...current, ...values });
}

export async function unsetSecrets(ctx: Context, path: string, names: string[]): Promise<string[]> {
  const stored = await load(ctx, path);
  if (!stored) throw new Error(`No secrets at ${path}`);
  const current = await openVersion(ctx.keyring, path, stored.current);
  const missing = names.filter((n) => !(n in current));
  if (missing.length > 0) throw new Error(`Not set at ${path}: ${missing.join(", ")}`);
  const next = Object.fromEntries(Object.entries(current).filter(([k]) => !names.includes(k)));
  await save(ctx, path, stored, next);
  return Object.keys(next);
}

export async function listHistory(
  ctx: Context,
  path: string,
): Promise<Array<{ at: string; current: boolean }>> {
  const stored = await load(ctx, path);
  if (!stored) throw new Error(`No secrets at ${path}`);
  return [
    { at: stored.current.at, current: true },
    ...stored.history.map((v) => ({ at: v.at, current: false })),
  ];
}

// Restores an older version as a new current version; nothing in history is lost.
export async function rollback(ctx: Context, path: string, at: string): Promise<void> {
  const stored = await load(ctx, path);
  if (!stored) throw new Error(`No secrets at ${path}`);
  const version = stored.history.find((v) => v.at === at);
  if (!version) throw new Error(`No version ${at} in the history of ${path}`);
  await save(ctx, path, stored, await openVersion(ctx.keyring, path, version));
}

export async function removeSecrets(ctx: Context, path: string): Promise<void> {
  const stored = await load(ctx, path);
  if (!stored) throw new Error(`No secrets at ${path}`);
  await ctx.storage.remove(objectKeyFor(path));
  await removeFromCatalog(ctx.storage, [path]);
}

export async function listPaths(ctx: Context, prefix = ""): Promise<string[]> {
  return (await readCatalog(ctx.storage)).filter((p) => p.startsWith(prefix));
}

export interface RotationResult {
  kid: string;
  rotated: string[];
  unchanged: string[];
  missing: string[];
}

// Re-encrypts every version of every cataloged path under the current key. Safe to
// re-run: paths already fully on the current key are left untouched, so an interrupted
// rotation simply continues where it stopped.
export async function rotate(ctx: Context): Promise<RotationResult> {
  const result: RotationResult = {
    kid: ctx.keyring.current.kid,
    rotated: [],
    unchanged: [],
    missing: [],
  };
  for (const path of await readCatalog(ctx.storage)) {
    const stored = await load(ctx, path);
    if (!stored) {
      result.missing.push(path);
      continue;
    }
    const versions = [stored.current, ...stored.history];
    if (versions.every((v) => v.kid === ctx.keyring.current.kid)) {
      result.unchanged.push(path);
      continue;
    }
    const [current, ...history] = await Promise.all(
      versions.map((v) => resealVersion(ctx.keyring, path, v)),
    );
    if (!current) throw new Error(`Unexpected empty object at ${path}`);
    await ctx.storage.put(objectKeyFor(path), JSON.stringify({ v: 1, current, history }));
    result.rotated.push(path);
  }
  if (result.missing.length > 0) await removeFromCatalog(ctx.storage, result.missing);
  return result;
}
