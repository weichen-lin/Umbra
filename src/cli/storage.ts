import { spawn } from "node:child_process";

// Talks to R2 through the project's wrangler. Local mode uses wrangler's local
// simulator (.wrangler/state, the same storage `wrangler dev` reads); remote mode
// uses the Cloudflare account wrangler is logged into (`wrangler login`).

export type Target = "local" | "remote";

export interface Storage {
  get(objectKey: string): Promise<string | null>;
  put(objectKey: string, body: string): Promise<void>;
  remove(objectKey: string): Promise<void>;
}

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runWrangler(args: string[], input?: string): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn("wrangler", args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => out.push(c));
    child.stderr.on("data", (c: Buffer) => err.push(c));
    child.on("error", reject);
    child.on("close", (code) =>
      resolve({
        code: code ?? 1,
        stdout: Buffer.concat(out).toString("utf8"),
        stderr: Buffer.concat(err).toString("utf8"),
      }),
    );
    child.stdin.end(input ?? "");
  });
}

function fail(action: string, result: RunResult): never {
  const detail = (result.stderr || result.stdout).trim();
  throw new Error(`wrangler ${action} failed (exit ${result.code}):\n${detail}`);
}

export function createWranglerStorage(bucket: string, target: Target): Storage {
  const flag = target === "remote" ? "--remote" : "--local";
  return {
    async get(objectKey) {
      const result = await runWrangler([
        "r2",
        "object",
        "get",
        `${bucket}/${objectKey}`,
        "--pipe",
        flag,
      ]);
      if (result.code === 0) return result.stdout;
      if (/does not exist|not found|NoSuchKey/i.test(result.stderr + result.stdout)) return null;
      return fail("r2 object get", result);
    },
    async put(objectKey, body) {
      const result = await runWrangler(
        [
          "r2",
          "object",
          "put",
          `${bucket}/${objectKey}`,
          "--pipe",
          "--content-type",
          "application/json",
          flag,
        ],
        body,
      );
      if (result.code !== 0) fail("r2 object put", result);
    },
    async remove(objectKey) {
      const result = await runWrangler(["r2", "object", "delete", `${bucket}/${objectKey}`, flag]);
      if (result.code !== 0) fail("r2 object delete", result);
    },
  };
}
