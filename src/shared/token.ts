// Access tokens are random strings handed to a client (one per namespace or service).
// The Worker only ever stores their SHA-256 hash, so a leaked ACL config does not
// leak usable tokens.

const TOKEN_BYTES = 32;

export function generateToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(TOKEN_BYTES));
  return `umb_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
