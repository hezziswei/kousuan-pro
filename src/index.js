async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-Sync-Token",
    };

    if (url.pathname === "/api/sync") {
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
      if (!env.DB) {
        return new Response(JSON.stringify({ error: "未绑定 D1 数据库变量 DB" }), { status: 500, headers });
      }

      const userId = (url.searchParams.get("user") || "")
        .trim()
        .replace(/[^a-zA-Z0-9_-]/g, "_")
        .slice(0, 48);
      const rawToken = (request.headers.get("X-Sync-Token") || "").trim();

      if (!userId || rawToken.length < 4) {
        return new Response(JSON.stringify({ error: "账户名不能为空，且密码至少 4 位" }), { status: 400, headers });
      }

      const passHash = await sha256(`${userId}:${rawToken}`);
      const row = await env.DB
        .prepare("SELECT pass_hash, payload FROM user_snapshots WHERE user_id = ?")
        .bind(userId)
        .first();

      if (row && row.pass_hash !== passHash) {
        return new Response(JSON.stringify({ error: "账户密码错误，无权访问" }), { status: 403, headers });
      }

      if (request.method === "GET") {
        return new Response(row ? row.payload : "null", { status: 200, headers });
      }

      if (request.method === "POST") {
        const body = await request.text();
        const now = Date.now();
        await env.DB
          .prepare(
            `INSERT INTO user_snapshots (user_id, pass_hash, payload, updated_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET
               payload = excluded.payload,
               updated_at = excluded.updated_at`
          )
          .bind(userId, passHash, body, now)
          .run();
        return new Response(JSON.stringify({ ok: true, userId, ts: now }), { status: 200, headers });
      }

      return new Response(JSON.stringify({ error: "Method Not Allowed" }), { status: 405, headers });
    }

    return env.ASSETS.fetch(request);
  },
};
