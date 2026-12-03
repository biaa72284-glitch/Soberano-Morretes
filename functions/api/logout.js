import { cookieValue, json, sessionCookie, sha256 } from "../_lib/auth.js";

export async function onRequestPost({ request, env }) {
  const token = cookieValue(request, "soberano_session");
  if (token && env.DB) {
    const tokenHash = await sha256(token);
    await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}
