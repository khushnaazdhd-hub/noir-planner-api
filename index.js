
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Authorization,Content-Type",
  "Access-Control-Max-Age": "86400"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "Content-Type": "application/json; charset=utf-8",
    ...cors
  }
});

async function sha256(s) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(s)
  );
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function newToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function owner(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ")
    ? auth.slice(7).trim()
    : "";

  if (!token) return null;

  const hash = await sha256(token);
  const user = await env.DB.prepare(
    "SELECT id FROM users WHERE token_hash = ?"
  ).bind(hash).first();

  return user?.id || null;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const url = new URL(request.url);

    try {
      if (
        url.pathname === "/api/health" &&
        request.method === "GET"
      ) {
        return json({
          ok: true,
          service: "noir-planner-api"
        });
      }

      if (
        url.pathname === "/api/register" &&
        request.method === "POST"
      ) {
        const token = newToken();
        const hash = await sha256(token);
        const id = crypto.randomUUID();

        await env.DB.prepare(
          "INSERT INTO users (id, token_hash, created_at) VALUES (?, ?, ?)"
        ).bind(id, hash, new Date().toISOString()).run();

        return json({
          token,
          message: "Account created. Store this token safely; it cannot be recovered."
        }, 201);
      }

      const userId = await owner(request, env);

      if (!userId) {
        return json({
          error: "Unauthorized. Check your private access token."
        }, 401);
      }

      if (
        url.pathname === "/api/preferences" &&
        request.method === "GET"
      ) {
        const row = await env.DB.prepare(
          "SELECT preferences FROM user_preferences WHERE user_id = ?"
        ).bind(userId).first();

        let preferences = {};

        try {
          preferences = row?.preferences
            ? JSON.parse(row.preferences)
            : {};
        } catch {}

        return json(preferences);
      }

      if (
        url.pathname === "/api/preferences" &&
        request.method === "POST"
      ) {
        const preferences = await request.json();

        const safe = {
          theme: String(
            preferences.theme || "back-in-black"
          ).slice(0, 40),
          custom: preferences.custom || null
        };

        await env.DB.prepare(
          `INSERT INTO user_preferences
          (user_id, preferences, updated_at)
          VALUES (?, ?, ?)
          ON CONFLICT(user_id) DO UPDATE SET
          preferences=excluded.preferences,
          updated_at=excluded.updated_at`
        ).bind(
          userId,
          JSON.stringify(safe),
          new Date().toISOString()
        ).run();

        return json({ ok: true });
      }

      if (
        url.pathname === "/api/tasks" &&
        request.method === "GET"
      ) {
        const { results = [] } = await env.DB.prepare(
          `SELECT id,title,date,time,category,done,updated_at
          FROM tasks
          WHERE user_id = ?
          ORDER BY date ASC, time ASC`
        ).bind(userId).all();

        return json({
          tasks: results.map(t => ({
            ...t,
            done: !!t.done
          }))
        });
      }

      if (
        url.pathname === "/api/sync" &&
        request.method === "POST"
      ) {
        const body = await request.json();

        if (
          !Array.isArray(body.tasks) ||
          body.tasks.length > 2000
        ) {
          return json({
            error: "tasks must be an array of up to 2000 items"
          }, 400);
        }

        const stmts = [
          env.DB.prepare(
            "DELETE FROM tasks WHERE user_id = ?"
          ).bind(userId)
        ];

        for (const t of body.tasks) {
          if (
            !t ||
            typeof t.id !== "string" ||
            typeof t.title !== "string" ||
            typeof t.date !== "string"
          ) continue;

          stmts.push(env.DB.prepare(
            `INSERT INTO tasks
            (id,user_id,title,date,time,category,done,updated_at)
            VALUES (?,?,?,?,?,?,?,?)`
          ).bind(
            t.id,
            userId,
            t.title.slice(0, 300),
            t.date,
            t.time || "",
            t.category || "Personal",
            t.done ? 1 : 0,
            new Date().toISOString()
          ));
        }

        await env.DB.batch(stmts);

        return json({
          ok: true,
          count: stmts.length - 1
        });
      }

      return json({ error: "Not found" }, 404);

    } catch (e) {
      return json({
        error: "Server error: " + (e?.message || "unknown")
      }, 500);
    }
  }
};
