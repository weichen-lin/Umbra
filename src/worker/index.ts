import { createKeyring, type Keyring } from "../shared/envelope.ts";
import { parseAcl, type Acl } from "./acl.ts";
import { handleRequest } from "./handler.ts";

// Parsed config is cached per isolate; secrets only change on redeploy, which starts new isolates.
// MASTER_KEY_PREVIOUS is set only during a key rotation, so versions sealed with either key open.
let config: { acl: Acl; keyring: Keyring } | null = null;

async function loadConfig(env: Env): Promise<{ acl: Acl; keyring: Keyring }> {
  config ??= {
    acl: parseAcl(env.ACL),
    keyring: await createKeyring(env.MASTER_KEY, env.MASTER_KEY_PREVIOUS),
  };
  return config;
}

export default {
  async fetch(request, env): Promise<Response> {
    try {
      const { acl, keyring } = await loadConfig(env);
      return await handleRequest(request, {
        acl,
        keyring,
        getObject: async (key) => {
          const object = await env.SECRETS.get(key);
          return object ? object.text() : null;
        },
        log: (entry) => console.log(JSON.stringify(entry)),
      });
    } catch (error) {
      // Never echo internals (or anything decrypted) to the caller.
      console.error(JSON.stringify({ event: "error", message: String(error) }));
      return new Response(JSON.stringify({ error: "internal_error" }), {
        status: 500,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
  },
} satisfies ExportedHandler<Env>;
