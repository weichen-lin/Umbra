import type { Storage } from "./storage.ts";

// The catalog lists every secret path, because wrangler cannot list R2 objects and the
// key rotation has to visit them all. Its key starts with "_", which no valid secret
// path can, so the Worker can never serve it. It holds path names only, which R2
// already shows as object keys, and no secret values.
//
// Writers keep it a superset of the stored paths: a new path is added before its
// object is written, and a removed path is dropped only after its object is deleted.
// A path listed without an object (an interrupted write) is harmless and is cleaned
// up by the next rotation.
const CATALOG_KEY = "_catalog.json";

export async function readCatalog(storage: Storage): Promise<string[]> {
  const raw = await storage.get(CATALOG_KEY);
  if (raw === null) return [];
  const value: unknown = JSON.parse(raw);
  const paths = (value as { paths?: unknown } | null)?.paths;
  if (!Array.isArray(paths) || !paths.every((p) => typeof p === "string")) {
    throw new Error(`${CATALOG_KEY} is malformed`);
  }
  return paths as string[];
}

async function writeCatalog(storage: Storage, paths: Iterable<string>): Promise<void> {
  await storage.put(CATALOG_KEY, JSON.stringify({ v: 1, paths: [...new Set(paths)].sort() }));
}

export async function addToCatalog(storage: Storage, path: string): Promise<void> {
  const paths = await readCatalog(storage);
  if (!paths.includes(path)) await writeCatalog(storage, [...paths, path]);
}

export async function removeFromCatalog(storage: Storage, removed: string[]): Promise<void> {
  const paths = await readCatalog(storage);
  if (removed.some((p) => paths.includes(p))) {
    await writeCatalog(
      storage,
      paths.filter((p) => !removed.includes(p)),
    );
  }
}
