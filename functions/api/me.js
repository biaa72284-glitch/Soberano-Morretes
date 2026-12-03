import { currentUser, json } from "../_lib/auth.js";

export async function onRequestGet({ request, env }) {
  const user = await currentUser(request, env);
  if (!user) return json({ user: null }, 401);
  return json({ user });
}
