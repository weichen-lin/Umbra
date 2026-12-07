import { stdin, stderr } from "node:process";

let pipedLines: string[] | null = null;

async function readPipedLines(): Promise<string[]> {
  const chunks: Buffer[] = [];
  for await (const chunk of stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8").split(/\r?\n/);
}

function promptHidden(label: string): Promise<string> {
  return new Promise((resolve, reject) => {
    stderr.write(`${label}: `);
    stdin.setRawMode(true);
    stdin.resume();
    let value = "";
    const onData = (chunk: Buffer): void => {
      for (const char of chunk.toString("utf8")) {
        if (char === "\r" || char === "\n") {
          cleanup();
          stderr.write("\n");
          resolve(value);
          return;
        }
        if (char === "\u0003") {
          cleanup();
          reject(new Error("Cancelled"));
          return;
        }
        if (char === "\u007f" || char === "\b") value = value.slice(0, -1);
        else value += char;
      }
    };
    const cleanup = (): void => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
    };
    stdin.on("data", onData);
  });
}

// Reads a value without echoing it (TTY) or as the next line of piped stdin.
export async function readSecretValue(name: string): Promise<string> {
  if (stdin.isTTY) return promptHidden(`Value for ${name}`);
  pipedLines ??= await readPipedLines();
  const line = pipedLines.shift();
  if (line === undefined) throw new Error(`No value on stdin for ${name}`);
  return line;
}
