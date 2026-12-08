# JOTP encrypted sync Worker

Project overview and client: [jotp-chrome/jotp](https://github.com/jotp-chrome/jotp) · [jotp-client](https://github.com/jotp-chrome/jotp-client).

Deploy this directory as a separate, self-hosted Cloudflare Worker. The deployment creates a SQLite-backed Durable Object for one JOTP vault. No database resource needs to be created by hand.

```sh
npx wrangler login
npx wrangler deploy
npx wrangler secret put AUTH_TOKEN
```

Run these commands in this directory. For `AUTH_TOKEN`, supply 32 random bytes as a lowercase hexadecimal string, such as the output of `openssl rand -hex 32`. Keep the token in your password manager. You can use the Worker’s HTTPS address or attach a Cloudflare Custom Domain. For Cloudflare Workers Builds, use the repository root and the deploy command `npm run deploy`.

In JOTP’s preferences, open **Private sync** and enter the address and token. Generate and save a separate encryption key in JOTP. In Chrome, a connection passphrase lets you share the configuration through Chrome Sync. Use the passphrase on your other Chrome devices to restore the connection. For a manual connection, enter the same address, token and encryption key. The first successful connection binds the Worker to this key. The Worker uses a derived identifier to check subsequent connections.

## Protocol

Clients authenticate with an `Authorization: Bearer <AUTH_TOKEN>` header and send JSON. Both endpoints require the 64-character hexadecimal `vault` identifier.

| Endpoint | Request | Response |
|---|---|---|
| `POST /v1/pull` | `{vault, after}` with `after: 0` on first connection | `{records, cursor, more}` with up to 50 records, in ascending revision order |
| `POST /v1/push` | `{vault, changes}` with up to 50 changes of shape `{id, base, payload}` | `{records}` in request order, containing the current cloud record for each ID |

A cloud record has shape `{id, revision, payload}`. The server allocates a new revision only when the supplied `base` matches the current revision. Use `base: 0` to create a new ID. If a different write wins, the response contains the version that was already stored. A missing record with a nonzero base returns `null` for that change. The current revision continues increasing across records. Each client advances its pull cursor after applying a page and pulls again when `more` is true.

The encryption key is 32 random bytes. Derive two 32-byte keys with HKDF-SHA256. The UTF-8 salt is `JOTP private sync v1`, and the UTF-8 info strings are `encryption` and `identifiers`. The `vault` identifier is HMAC-SHA256 of the UTF-8 string `vault` with the identifiers key, as lowercase hex. A wire record ID is the hex HMAC of `record:` followed by its local entry ID.

Encrypt the UTF-8 JSON `{id, entry}` using AES-256-GCM with a random 12-byte IV, a 128-bit tag and the wire record ID as UTF-8 additional authenticated data. The payload is the unpadded Base64URL IV, a dot, and the unpadded Base64URL ciphertext with tag. An `entry` of `null` represents deletion and is still encrypted. The current entry fields are defined in [private-sync-protocol.ts](../src/models/private-sync-protocol.ts).
