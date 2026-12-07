// Encrypted storage format shared by the CLI (writes) and the Worker (reads).
//
// Each secret path is one R2 object holding the current version plus a few previous
// versions, each sealed with AES-256-GCM under the master key. The additional
// authenticated data binds every ciphertext to its path and timestamp, so an object
// copied to another path fails to decrypt instead of leaking under the wrong name.
//
// Every version records the id of the key that sealed it (`kid`, derived from the key
// itself), so during a key rotation readers can hold the old and the new key at once
// and pick the right one per version.

export type SecretData = Record<string, string>;

export interface SealedVersion {
  at: string;
  kid: string;
  iv: string;
  ct: string;
}

export interface StoredObject {
  v: 1;
  current: SealedVersion;
  history: SealedVersion[];
}

export const MAX_HISTORY = 10;
const IV_BYTES = 12;
const KEY_BYTES = 32;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function aad(path: string, at: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(`umbra:v1:${path}:${at}`);
}

export function generateMasterKey(): string {
  return toBase64(crypto.getRandomValues(new Uint8Array(KEY_BYTES)));
}

interface MasterKey {
  kid: string;
  key: CryptoKey;
}

// `current` seals new versions; `previous` (only during a rotation) can still open old ones.
export interface Keyring {
  current: MasterKey;
  previous: MasterKey | null;
}

async function importMasterKey(base64Key: string, label: string): Promise<MasterKey> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = fromBase64(base64Key.trim());
  } catch {
    throw new Error(`${label} is not valid base64`);
  }
  if (raw.length !== KEY_BYTES) {
    throw new Error(`${label} must decode to ${KEY_BYTES} bytes, got ${raw.length}`);
  }
  // The key id is a short fingerprint of the key: it names the key without revealing it.
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
  const kid = Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  return { kid, key };
}

export async function createKeyring(
  currentBase64: string,
  previousBase64?: string,
): Promise<Keyring> {
  const current = await importMasterKey(currentBase64, "MASTER_KEY");
  const previous = previousBase64?.trim()
    ? await importMasterKey(previousBase64, "MASTER_KEY_PREVIOUS")
    : null;
  // Equal keys are allowed: secrets are updated one at a time, so during a rotation the
  // Worker briefly sees MASTER_KEY_PREVIOUS set to the key MASTER_KEY still holds.
  return { current, previous: previous?.kid === current.kid ? null : previous };
}

export async function sealVersion(
  keyring: Keyring,
  path: string,
  data: SecretData,
  at: string,
): Promise<SealedVersion> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad(path, at) },
    keyring.current.key,
    encoder.encode(JSON.stringify(data)),
  );
  return { at, kid: keyring.current.kid, iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
}

export async function openVersion(
  keyring: Keyring,
  path: string,
  version: SealedVersion,
): Promise<SecretData> {
  const match = [keyring.current, keyring.previous].find((k) => k?.kid === version.kid);
  if (!match) throw new Error(`No key loaded for key id ${version.kid} (at ${path})`);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(version.iv), additionalData: aad(path, version.at) },
    match.key,
    fromBase64(version.ct),
  );
  return parseSecretData(decoder.decode(plain));
}

// Re-encrypts a version under the current key, keeping its timestamp. Versions already
// under the current key are returned unchanged.
export async function resealVersion(
  keyring: Keyring,
  path: string,
  version: SealedVersion,
): Promise<SealedVersion> {
  if (version.kid === keyring.current.kid) return version;
  return sealVersion(keyring, path, await openVersion(keyring, path, version), version.at);
}

function parseSecretData(json: string): SecretData {
  const value: unknown = JSON.parse(json);
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Secret data must be a JSON object");
  }
  const out: SecretData = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "string") throw new Error(`Secret value for "${k}" must be a string`);
    out[k] = v;
  }
  return out;
}

function isSealedVersion(value: unknown): value is SealedVersion {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.at === "string" &&
    typeof v.kid === "string" &&
    typeof v.iv === "string" &&
    typeof v.ct === "string"
  );
}

export function parseStoredObject(json: string): StoredObject {
  const value: unknown = JSON.parse(json);
  if (typeof value !== "object" || value === null) throw new Error("Stored object is not JSON");
  const obj = value as Record<string, unknown>;
  if (obj.v !== 1) throw new Error(`Unsupported stored object version: ${String(obj.v)}`);
  if (!isSealedVersion(obj.current)) throw new Error("Stored object has no valid current version");
  if (!Array.isArray(obj.history) || !obj.history.every(isSealedVersion)) {
    throw new Error("Stored object has an invalid history");
  }
  return { v: 1, current: obj.current, history: obj.history };
}

// Returns the new object with `next` as current and the previous current pushed to history.
export function withNewVersion(previous: StoredObject | null, next: SealedVersion): StoredObject {
  const history = previous ? [previous.current, ...previous.history].slice(0, MAX_HISTORY) : [];
  return { v: 1, current: next, history };
}
