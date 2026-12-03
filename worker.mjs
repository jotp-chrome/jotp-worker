import { DurableObject } from "cloudflare:workers";

const PAGE_SIZE = 50;
const MAX_PAYLOAD_LENGTH = 65536;
const hex256 = /^[0-9a-f]{64}$/;
const encryptedPayload = /^[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22,}$/;

function json(value, status = 200) {
  return Response.json(value, {
    status,
    headers: { "Cache-Control": "no-store" },
  });
}

function authorized(request, token) {
  const provided = request.headers.get("Authorization");
  if (!provided || provided.length !== token.length + 7) return false;

  const expected = "Bearer " + token;
  let difference = 0;
  for (let i = 0; i < expected.length; i++) {
    difference |= provided.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return difference === 0;
}

const isRevision = (value) => Number.isSafeInteger(value) && value >= 0;

function validChanges(changes) {
  return (
    Array.isArray(changes) &&
    changes.length > 0 &&
    changes.length <= PAGE_SIZE &&
    changes.every(
      (change) =>
        change &&
        typeof change.id === "string" &&
        hex256.test(change.id) &&
        isRevision(change.base) &&
        typeof change.payload === "string" &&
        change.payload.length <= MAX_PAYLOAD_LENGTH &&
        encryptedPayload.test(change.payload)
    ) &&
    new Set(changes.map((change) => change.id)).size === changes.length
  );
}

export class Vault extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS vault (id INTEGER PRIMARY KEY, tag TEXT NOT NULL)"
    );
    ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS records (
        id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL UNIQUE,
        payload TEXT NOT NULL
      )
    `);
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    let body;
    try {
      const text = await request.text();
      if (text.length > (MAX_PAYLOAD_LENGTH + 128) * PAGE_SIZE) {
        return json({ error: "request_too_large" }, 413);
      }
      body = JSON.parse(text);
    } catch {
      return json({ error: "invalid_request" }, 400);
    }

    if (
      !body ||
      typeof body.vault !== "string" ||
      !hex256.test(body.vault) ||
      (path === "/v1/pull"
        ? !isRevision(body.after)
        : !validChanges(body.changes))
    ) {
      return json({ error: "invalid_request" }, 400);
    }

    const result = this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const vault = sql.exec("SELECT tag FROM vault WHERE id = 1").toArray()[0];
      if (vault && vault.tag !== body.vault) return { error: "incorrect_key" };

      if (!vault) {
        if (path !== "/v1/pull" || body.after !== 0) {
          return { error: "vault_reset" };
        }
        sql.exec("INSERT INTO vault (id, tag) VALUES (1, ?)", body.vault);
      }

      let head = sql
        .exec("SELECT COALESCE(MAX(revision), 0) AS head FROM records")
        .one().head;
      if (path === "/v1/pull") {
        if (body.after > head) return { error: "vault_reset" };
        const page = sql
          .exec(
            "SELECT id, revision, payload FROM records WHERE revision > ? ORDER BY revision LIMIT ?",
            body.after,
            PAGE_SIZE + 1
          )
          .toArray();
        const more = page.length > PAGE_SIZE;
        const records = page.slice(0, PAGE_SIZE);
        return {
          records,
          cursor: records.at(-1)?.revision ?? body.after,
          more,
        };
      }

      const updates = body.changes.map(({ id, base, payload }) => {
        const current = sql
          .exec("SELECT id, revision, payload FROM records WHERE id = ?", id)
          .toArray()[0];
        if ((current?.revision ?? 0) !== base) return current ?? null;
        if (current?.payload === payload) return current;

        const revision = ++head;
        sql.exec(
          `INSERT INTO records (id, revision, payload) VALUES (?, ?, ?)
           ON CONFLICT (id) DO UPDATE SET revision = excluded.revision, payload = excluded.payload`,
          id,
          revision,
          payload
        );
        return { id, revision, payload };
      });
      return { records: updates };
    });
    return json(result, "error" in result ? 409 : 200);
  }
}

export default {
  fetch(request, env) {
    if (!["/v1/pull", "/v1/push"].includes(new URL(request.url).pathname)) {
      return json({ error: "not_found" }, 404);
    }
    if (request.method !== "POST") {
      return json({ error: "method_not_allowed" }, 405);
    }
    if (!hex256.test(env.AUTH_TOKEN ?? "")) {
      return json({ error: "server_not_configured" }, 503);
    }
    if (!authorized(request, env.AUTH_TOKEN)) {
      return json({ error: "unauthorized" }, 401);
    }
    return env.VAULT.get(env.VAULT.idFromName("jotp-v1")).fetch(request);
  },
};
