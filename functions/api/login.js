import { json, normalizeEmail, normalizePhone, passwordHash, randomToken, sha256, sessionCookie } from "../_lib/auth.js";

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ error: "Banco de dados não configurado." }, 503);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Dados inválidos." }, 400); }
  const login = String(body.login || "").trim();
  const password = String(body.password || "");
  if (!login || !password) return json({ error: "Informe o login e a senha." }, 400);

  const user = login.includes("@")
    ? await env.DB.prepare("SELECT * FROM admin_users WHERE email = ? AND ativo = 1").bind(normalizeEmail(login)).first()
    : await env.DB.prepare("SELECT * FROM admin_users WHERE telefone = ? AND ativo = 1").bind(normalizePhone(login)).first();

  const salt = user?.password_salt || "invalid-user-salt";
  const candidate = await passwordHash(password, salt);
  if (!user || candidate !== user.password_hash) return json({ error: "Login ou senha incorretos." }, 401);

  const token = randomToken(32);
  const tokenHash = await sha256(token);
  const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare("INSERT INTO admin_sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)")
    .bind(user.id, tokenHash, expires).run();

  return json({ ok: true, user: { email: user.email, telefone: user.telefone, role: user.role } }, 200, {
    "set-cookie": sessionCookie(token)
  });
}
