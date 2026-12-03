import { json, normalizeEmail, normalizePhone, passwordHash, randomToken } from "../_lib/auth.js";

export async function onRequestPost({ request, env }) {
  let etapa = "início";
  try {
    etapa = "verificar configurações";
    if (!env.DB || !env.SETUP_SECRET) return json({ error: "Configuração inicial indisponível." }, 503);

    etapa = "ler formulário";
    let body;
    try { body = await request.json(); } catch { return json({ error: "Dados inválidos." }, 400); }

    etapa = "validar chave";
    if (!body.setupSecret || body.setupSecret !== env.SETUP_SECRET) {
      return json({ error: "Chave de configuração inválida." }, 403);
    }

    etapa = "consultar banco";
    const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM admin_users").first();
    if (Number(count?.total || 0) > 0) return json({ error: "A configuração inicial já foi utilizada." }, 409);

    etapa = "validar dados";
    const email = normalizeEmail(body.adminEmail);
    const phone = normalizePhone(body.ownerPhone);
    const adminPassword = String(body.adminPassword || "");
    const ownerPassword = String(body.ownerPassword || "");

    if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) return json({ error: "Informe um e-mail válido para a administradora." }, 400);
    if (phone.length < 10 || phone.length > 15) return json({ error: "Informe um telefone válido com DDD." }, 400);
    if (adminPassword.length < 12 || ownerPassword.length < 12) return json({ error: "As duas senhas precisam ter pelo menos 12 caracteres." }, 400);

    etapa = "gerar proteção das senhas";
    const adminSalt = randomToken(16);
    const ownerSalt = randomToken(16);
    const adminHash = await passwordHash(adminPassword, adminSalt);
    const ownerHash = await passwordHash(ownerPassword, ownerSalt);

    etapa = "gravar acessos no banco";
    await env.DB.batch([
      env.DB.prepare("INSERT INTO admin_users (email, password_hash, password_salt, role, ativo) VALUES (?, ?, ?, 'admin', 1)")
        .bind(email, adminHash, adminSalt),
      env.DB.prepare("INSERT INTO admin_users (email, telefone, password_hash, password_salt, role, ativo) VALUES (?, ?, ?, ?, 'owner', 1)")
        .bind(`owner+${phone}@phone.local`, phone, ownerHash, ownerSalt)
    ]);

    return json({ ok: true, message: "Acessos criados. Remova o segredo SETUP_SECRET das configurações do Cloudflare agora." });
  } catch (error) {
    console.error("Falha na configuração inicial:", etapa, error);
    return json({ error: "O servidor encontrou uma falha na etapa: " + etapa + ". A equipe técnica poderá consultar os detalhes nos registros do Cloudflare." }, 500);
  }
}

export async function onRequestGet() {
  return new Response("Método não permitido.", { status: 405, headers: { Allow: "POST" } });
}
