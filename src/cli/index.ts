import { existsSync } from "node:fs";
import { parseArgs } from "node:util";

import { createKeyring, generateMasterKey, type SecretData } from "../shared/envelope.ts";
import { generateToken, sha256Hex } from "../shared/token.ts";
import {
  assertValidName,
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
import { readSecretValue } from "./prompt.ts";
import { createWranglerStorage, type Target } from "./storage.ts";

const USAGE = `Usage: pnpm run secrets <command> [--remote] [args]

Secrets (local simulator by default; --remote writes to the real Cloudflare R2):
  set <path> NAME[=VALUE]...   Add or update values. NAME alone prompts for the value
                               (or reads it from stdin), keeping it out of shell history.
  get <path> [--reveal]        Show names; --reveal prints the values as JSON.
  unset <path> NAME...         Remove values.
  history <path>               List stored versions.
  rollback <path> <timestamp>  Restore a version from history as the new current one.
  rm <path> --yes              Delete the path and its history.
  ls [prefix]                  List stored paths.

Setup:
  keygen                       Print a new random master key.
  rotate                       Re-encrypt every path (and its history) under MASTER_KEY.
                               Set MASTER_KEY_PREVIOUS to the old key while rotating.
  token <scope>...             Print a new client token and its ACL entry,
                               e.g. token "prod/payment/*" "dev/*"

Environment:
  MASTER_KEY           base64 AES-256 key. In local mode read from .dev.vars if unset.
  MASTER_KEY_PREVIOUS  The old key, only while rotating (also read from .dev.vars locally).
  UMBRA_BUCKET         R2 bucket name (default: umbra-secrets).`;

function die(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

async function context(target: Target): Promise<Context> {
  if (target === "local" && !process.env.MASTER_KEY && existsSync(".dev.vars")) {
    process.loadEnvFile(".dev.vars");
  }
  const masterKey = process.env.MASTER_KEY;
  if (!masterKey) die("MASTER_KEY is not set (see .dev.vars.example).");
  if (target === "remote") process.stderr.write("Target: REMOTE Cloudflare R2\n");
  const bucket = process.env.UMBRA_BUCKET ?? "umbra-secrets";
  return {
    storage: createWranglerStorage(bucket, target),
    keyring: await createKeyring(masterKey, process.env.MASTER_KEY_PREVIOUS),
  };
}

async function parseAssignments(args: string[]): Promise<SecretData> {
  if (args.length === 0) die("set needs at least one NAME or NAME=VALUE.");
  const values: SecretData = {};
  for (const arg of args) {
    const eq = arg.indexOf("=");
    const name = eq === -1 ? arg : arg.slice(0, eq);
    assertValidName(name);
    values[name] = eq === -1 ? await readSecretValue(name) : arg.slice(eq + 1);
  }
  return values;
}

async function main(): Promise<void> {
  const { values: flags, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      remote: { type: "boolean", default: false },
      reveal: { type: "boolean", default: false },
      yes: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  const [command, path, ...rest] = positionals;
  const target: Target = flags.remote ? "remote" : "local";

  if (flags.help || !command) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }

  switch (command) {
    case "keygen":
      process.stdout.write(`${generateMasterKey()}\n`);
      return;
    case "token": {
      const scopes = [path, ...rest].filter((s): s is string => Boolean(s));
      if (scopes.length === 0) die('token needs at least one scope, e.g. "prod/payment/*".');
      const token = generateToken();
      const entry = { [await sha256Hex(token)]: scopes };
      process.stdout.write(
        `Token (give to the client, store nowhere else):\n${token}\n\n` +
          `ACL entry (merge into the ACL secret):\n${JSON.stringify(entry)}\n`,
      );
      return;
    }
  }

  const ctx = await context(target);

  switch (command) {
    case "ls": {
      const paths = await listPaths(ctx, path);
      if (paths.length > 0) process.stdout.write(`${paths.join("\n")}\n`);
      return;
    }
    case "rotate": {
      const r = await rotate(ctx);
      for (const p of r.rotated) process.stdout.write(`rotated    ${p}\n`);
      for (const p of r.missing) process.stdout.write(`dropped    ${p} (listed but not stored)\n`);
      process.stdout.write(
        `\nAll ${r.rotated.length + r.unchanged.length} paths are now on key ${r.kid} ` +
          `(${r.rotated.length} rotated, ${r.unchanged.length} already current).\n` +
          "The old key can now be removed from the Worker (MASTER_KEY_PREVIOUS).\n",
      );
      return;
    }
  }

  if (!path) die(`${command} needs a <path>, e.g. prod/payment/db.`);

  switch (command) {
    case "set": {
      await setSecrets(ctx, path, await parseAssignments(rest));
      process.stdout.write(`Saved ${path}\n`);
      return;
    }
    case "get": {
      const data = await getSecrets(ctx, path);
      if (!data) die(`No secrets at ${path}`);
      process.stdout.write(
        flags.reveal ? `${JSON.stringify(data, null, 2)}\n` : `${Object.keys(data).join("\n")}\n`,
      );
      return;
    }
    case "unset": {
      if (rest.length === 0) die("unset needs at least one NAME.");
      const remaining = await unsetSecrets(ctx, path, rest);
      process.stdout.write(`Saved ${path} (${remaining.length} left)\n`);
      return;
    }
    case "history": {
      for (const v of await listHistory(ctx, path)) {
        process.stdout.write(`${v.at}${v.current ? "  (current)" : ""}\n`);
      }
      return;
    }
    case "rollback": {
      const at = rest[0];
      if (!at) die("rollback needs a <timestamp> from `history`.");
      await rollback(ctx, path, at);
      process.stdout.write(`Restored ${path} to ${at}\n`);
      return;
    }
    case "rm": {
      if (!flags.yes) die(`rm deletes ${path} and all its history. Re-run with --yes to confirm.`);
      await removeSecrets(ctx, path);
      process.stdout.write(`Deleted ${path}\n`);
      return;
    }
    default:
      die(`Unknown command "${command}".\n\n${USAGE}`);
  }
}

main().catch((error: unknown) => die(error instanceof Error ? error.message : String(error)));
