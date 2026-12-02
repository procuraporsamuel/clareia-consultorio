const APP_ORIGIN = "https://clareia-consultorio.pages.dev";
const SUPABASE_URL = "https://alzhnwvjohavbyjcuacx.supabase.co";

function reply(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "Pragma": "no-cache",
      "Vary": "Origin"
    }
  });
}

async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function onRequestPost({ request, env }) {
  if (request.headers.get("Origin") !== APP_ORIGIN) return reply({ error: "Não foi possível validar a solicitação." }, 403);
  if (!env.SUPABASE_SERVICE_ROLE_KEY) return reply({ error: "Recuperação temporariamente indisponível." }, 503);
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > 4096) return reply({ error: "Solicitação inválida." }, 413);

  let body;
  try { body = await request.json(); } catch { return reply({ error: "Solicitação inválida." }, 400); }
  const recoveryCode = typeof body.code === "string" ? body.code.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  const confirmation = typeof body.confirmation === "string" ? body.confirmation : "";
  if (!/^[A-Za-z0-9_-]{40,100}$/.test(recoveryCode)) return reply({ error: "Código inválido ou expirado." }, 400);
  if (password.length < 12 || password.length > 128 || password !== confirmation) {
    return reply({ error: password !== confirmation ? "As senhas não coincidem." : "A senha precisa ter pelo menos 12 caracteres." }, 400);
  }

  const adminKey = env.SUPABASE_SERVICE_ROLE_KEY;
  const headers = { apikey: adminKey, Authorization: `Bearer ${adminKey}`, "Content-Type": "application/json" };
  const tokenHash = await sha256(recoveryCode);
  const tokenUrl = new URL(`${SUPABASE_URL}/rest/v1/admin_recovery_tokens`);
  tokenUrl.searchParams.set("select", "token_hash,target_user_id,expires_at");
  tokenUrl.searchParams.set("token_hash", `eq.${tokenHash}`);
  tokenUrl.searchParams.set("used_at", "is.null");
  tokenUrl.searchParams.set("expires_at", `gt.${new Date().toISOString()}`);
  tokenUrl.searchParams.set("limit", "1");

  try {
    const tokenResponse = await fetch(tokenUrl, { headers });
    if (!tokenResponse.ok) return reply({ error: "Recuperação temporariamente indisponível." }, 503);
    const [record] = await tokenResponse.json();
    if (!record) return reply({ error: "Código inválido ou expirado." }, 400);

    const adminUrl = new URL(`${SUPABASE_URL}/rest/v1/clareia_admins`);
    adminUrl.searchParams.set("select", "user_id");
    adminUrl.searchParams.set("user_id", `eq.${record.target_user_id}`);
    adminUrl.searchParams.set("limit", "1");
    const adminResponse = await fetch(adminUrl, { headers });
    if (!adminResponse.ok) return reply({ error: "Recuperação temporariamente indisponível." }, 503);
    const [admin] = await adminResponse.json();
    if (!admin) return reply({ error: "Código inválido ou expirado." }, 400);

    const consumeUrl = new URL(`${SUPABASE_URL}/rest/v1/admin_recovery_tokens`);
    consumeUrl.searchParams.set("token_hash", `eq.${tokenHash}`);
    consumeUrl.searchParams.set("used_at", "is.null");
    consumeUrl.searchParams.set("expires_at", `gt.${new Date().toISOString()}`);
    const consumed = await fetch(consumeUrl, {
      method: "PATCH",
      headers: { ...headers, Prefer: "return=representation" },
      body: JSON.stringify({ used_at: new Date().toISOString() })
    });
    if (!consumed.ok) return reply({ error: "Recuperação temporariamente indisponível." }, 503);
    if ((await consumed.json()).length !== 1) return reply({ error: "Código inválido ou já utilizado." }, 400);

    const updateResponse = await fetch(`${SUPABASE_URL}/auth/v1/admin/users/${encodeURIComponent(record.target_user_id)}`, {
      method: "PUT",
      headers,
      body: JSON.stringify({ password, email_confirm: true })
    });
    if (!updateResponse.ok) return reply({ error: "Não foi possível salvar a senha. Gere um novo código de recuperação." }, 503);
    return reply({ ok: true });
  } catch {
    return reply({ error: "Recuperação temporariamente indisponível." }, 503);
  }
}
