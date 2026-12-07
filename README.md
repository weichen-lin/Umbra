# Umbra

Minimal secret store on Cloudflare: encrypted JSON objects in R2, served read-only by a Worker,
pulled into Kubernetes by External Secrets Operator (ESO).

```
CLI (your machine) --wrangler--> R2 (AES-256-GCM ciphertext)
                                   | read-only
ESO --HTTPS + Bearer token--> Worker (ACL check -> decrypt -> JSON)
```

## Setup

Requires Node 26.13.1 (`.node-version`) and pnpm.

```bash
pnpm install
cp .dev.vars.example .dev.vars
pnpm run secrets keygen            # -> MASTER_KEY in .dev.vars
pnpm run secrets token "dev/*"     # -> token for the client, ACL entry for .dev.vars
```

## Local development

Everything runs against wrangler's local R2 simulator (`.wrangler/state`); nothing touches Cloudflare.

```bash
pnpm run dev                                     # Worker on http://localhost:8787
pnpm run secrets set dev/db USER=app PASSWORD    # PASSWORD is prompted, not echoed
curl -H "Authorization: Bearer <token>" localhost:8787/secrets/dev/db
```

Run the CLI from the project root, so it and `wrangler dev` share the same local state.

## CLI

```
set <path> NAME[=VALUE]...   get <path> [--reveal]   unset <path> NAME...
history <path>               rollback <path> <timestamp>   rm <path> --yes
ls [prefix]                  keygen                        token <scope>...
rotate
```

Add `--remote` to act on the real R2 bucket (needs `wrangler login`). In remote mode `MASTER_KEY`
must come from the environment, e.g. from your password manager; `.dev.vars` is not read.

## Deploy

```bash
pnpm exec wrangler r2 bucket create umbra-secrets
pnpm exec wrangler secret put MASTER_KEY   # same key the CLI uses with --remote
pnpm exec wrangler secret put ACL          # JSON: { "<sha256 of token>": ["prod/payment/*"] }
pnpm run deploy
```

The Worker is served on `workers.dev` (`preview_urls` stays off). Right after the first deploy,
enable Cloudflare Access on it (Worker → Settings → Domains & Routes) with a service-token
policy. A custom domain can be added later; only it allows WAF IP rules.

## Rotating the master key

Every stored version is tagged with the id of the key that sealed it, and the Worker can hold
two keys at once, so a rotation has no window where secrets fail to decrypt:

1. `pnpm run secrets keygen` → new key. On the Worker, first set `MASTER_KEY_PREVIOUS` to the
   old key, then `MASTER_KEY` to the new one (`wrangler secret put`, in that order: each put
   goes live at once). Both keys now open secrets.
2. With the same two keys in your environment, run `pnpm run secrets rotate --remote`. It
   re-encrypts every path listed in the catalog (`_catalog.json`), history included. It is
   safe to re-run if interrupted.
3. `wrangler secret delete MASTER_KEY_PREVIOUS`, and retire the old key from your password manager.

Rotating the master key does not change the secrets themselves: if the old key leaked
together with the R2 contents, change the actual passwords too.

The catalog exists because wrangler cannot list R2 objects. The CLI keeps it up to date on
`set` and `rm`; objects written to the bucket by other means are not in it.

## API

`GET /secrets/<path>` with `Authorization: Bearer <token>` returns
`{ "data": { "NAME": "value" }, "version": "<timestamp>" }` with `Cache-Control: no-store`.
400 invalid path, 401 unknown token, 403 outside the token's scopes, 404 no such path.
The path may be percent-encoded (`prod%2Fpayment%2Fdb`); it is decoded before validation.

## ESO example

Tested with External Secrets Operator 2.15 (webhook provider) behind Cloudflare Access.

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: umbra
spec:
  provider:
    webhook:
      # ESO percent-encodes remoteRef.key, so "/" arrives as %2F; the Worker decodes it.
      url: "https://umbra.<account>.workers.dev/secrets/{{ .remoteRef.key }}"
      method: GET
      timeout: 10s
      headers:
        Authorization: "Bearer {{ .auth.token }}"
        # Cloudflare Access service token; omit both if Access is not enabled.
        CF-Access-Client-Id: "{{ .auth.cf_client_id }}"
        CF-Access-Client-Secret: "{{ .auth.cf_client_secret }}"
      result:
        jsonPath: "$.data"
      secrets:
        - name: auth
          secretRef:
            name: umbra-auth
---
# The webhook provider only reads Secrets carrying this label; without it every
# ExternalSecret fails with "secret does not contain needed label".
apiVersion: v1
kind: Secret
metadata:
  name: umbra-auth
  labels:
    external-secrets.io/type: webhook
type: Opaque
stringData:
  token: umb_...
  cf_client_id: <id>.access
  cf_client_secret: <secret>
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payment-db
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: umbra
    kind: SecretStore
  target:
    name: payment-db
  dataFrom:
    - extract:
        key: prod/payment/db # every field becomes a key of the Secret
```

Write the `umbra-auth` Secret with your own tooling rather than committing it as above. To
serve several namespaces, use one `ClusterSecretStore` per namespace, each with its own token
scoped to that namespace's prefix and `spec.conditions` limiting it to that namespace; its
`secretRef` then also needs a `namespace`.

With the default `creationPolicy: Owner`, ESO adopts an existing Secret of the same name in
place, and deleting the ExternalSecret deletes the Secret too. A Secret's `type` cannot change,
so set `target.template.type` when adopting a non-Opaque Secret.

## Scripts

`pnpm run check` (format + lint + type check), `test`, `knip`, `types` (regenerate Worker types
after changing `wrangler.jsonc`).
