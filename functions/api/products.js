import { currentUser, json } from "../_lib/auth.js";

export async function onRequestGet({ request, env }) {
  if (!env.DB) return json({ error: "Banco de dados não configurado." }, 503);
  const user = await currentUser(request, env);
  const rows = user
    ? await env.DB.prepare("SELECT id, categoria, nome, preco, descricao, imagem_url, ativo, ordem FROM produtos ORDER BY ordem, categoria, nome").all()
    : await env.DB.prepare("SELECT id, categoria, nome, preco, descricao, imagem_url, ativo, ordem FROM produtos WHERE ativo = 1 ORDER BY ordem, categoria, nome").all();
  return json({ products: rows.results || [] });
}

export async function onRequestPost({ request, env }) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "Acesso não autorizado." }, 401);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Dados inválidos." }, 400); }
  const categoria = String(body.categoria || "").trim();
  const nome = String(body.nome || "").trim();
  const preco = Number(body.preco);
  if (!categoria || !nome || !Number.isFinite(preco) || preco < 0) return json({ error: "Preencha categoria, nome e preço válido." }, 400);
  const result = await env.DB.prepare(
    "INSERT INTO produtos (categoria, nome, preco, descricao, imagem_url, ativo, ordem) VALUES (?, ?, ?, ?, ?, 1, ?)"
  ).bind(categoria, nome, preco, String(body.descricao || ""), String(body.imagem_url || ""), Number(body.ordem || 0)).run();
  return json({ ok: true, id: result.meta.last_row_id }, 201);
}

export async function onRequestPatch({ request, env }) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "Acesso não autorizado." }, 401);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Dados inválidos." }, 400); }
  const id = Number(body.id);
  if (!Number.isInteger(id) || id < 1) return json({ error: "Produto inválido." }, 400);
  const fields = [];
  const values = [];
  for (const key of ["categoria", "nome", "preco", "descricao", "imagem_url", "ativo", "ordem"]) {
    if (Object.prototype.hasOwnProperty.call(body, key)) {
      let value = body[key];
      if (key === "preco" || key === "ordem") value = Number(value);
      if (key === "ativo") value = value ? 1 : 0;
      if (key === "categoria" || key === "nome" || key === "descricao" || key === "imagem_url") value = String(value ?? "").trim();
      if ((key === "preco" || key === "ordem") && !Number.isFinite(value)) return json({ error: "Valor numérico inválido." }, 400);
      fields.push(key + " = ?");
      values.push(value);
    }
  }
  if (!fields.length) return json({ error: "Nenhuma alteração enviada." }, 400);
  values.push(id);
  await env.DB.prepare("UPDATE produtos SET " + fields.join(", ") + " WHERE id = ?").bind(...values).run();
  return json({ ok: true });
}
