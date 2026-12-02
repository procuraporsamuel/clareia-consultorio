function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestPost({ request, env }) {
  const allowedOrigin = "https://clareia-consultorio.pages.dev";
  if (request.headers.get("Origin") !== allowedOrigin) {
    return json({ error: "forbidden_origin" }, 403);
  }

  const authorization = request.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!token) return json({ error: "unauthorized" }, 401);

  const supabaseUrl = String(env.SUPABASE_URL || "").replace(/\/$/, "");
  const anonKey = env.SUPABASE_ANON_KEY;
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !anonKey || !serviceKey) {
    return json({ error: "password_admin_not_configured" }, 503);
  }

  let input;
  try {
    input = await request.json();
  } catch {
    return json({ error: "invalid_request" }, 400);
  }

  const targetUserId = String(input?.targetUserId || "");
  const password = typeof input?.password === "string" ? input.password : "";
  const confirmation = typeof input?.confirmation === "string" ? input.confirmation : "";
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(targetUserId)) {
    return json({ error: "invalid_target" }, 400);
  }
  if (password.length < 12 || password !== confirmation) {
    return json({ error: "invalid_password" }, 400);
  }

  const userHeaders = { apikey: anonKey, Authorization: `Bearer ${token}` };
  let caller;
  try {
    const response = await fetch(`${supabaseUrl}/auth/v1/user`, { headers: userHeaders });
    if (!response.ok) return json({ error: "unauthorized" }, 401);
    caller = await response.json();
  } catch {
    return json({ error: "auth_unavailable" }, 502);
  }

  try {
    const adminUrl = new URL(`${supabaseUrl}/rest/v1/clareia_admins`);
    adminUrl.searchParams.set("select", "user_id");
    adminUrl.searchParams.set("user_id", `eq.${caller.id}`);
    const adminCheck = await fetch(adminUrl, { headers: userHeaders });
    if (!adminCheck.ok) return json({ error: "admin_check_failed" }, 502);
    const adminRows = await adminCheck.json();
    if (!Array.isArray(adminRows) || adminRows.length === 0) return json({ error: "forbidden" }, 403);

    const profileUrl = new URL(`${supabaseUrl}/rest/v1/account_profiles`);
    profileUrl.searchParams.set("select", "user_id");
    profileUrl.searchParams.set("user_id", `eq.${targetUserId}`);
    const profileCheck = await fetch(profileUrl, { headers: userHeaders });
    if (!profileCheck.ok) return json({ error: "target_check_failed" }, 502);
    const profileRows = await profileCheck.json();
    if (!Array.isArray(profileRows) || profileRows.length === 0) return json({ error: "target_not_found" }, 404);

    const update = await fetch(`${supabaseUrl}/auth/v1/admin/users/${encodeURIComponent(targetUserId)}`, {
      method: "PUT",
      headers: {
        apikey: serviceKey,
        Authorization: `Bearer ${serviceKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ password })
    });
    if (!update.ok) return json({ error: "password_update_failed" }, 502);
    return json({ success: true });
  } catch {
    return json({ error: "password_update_failed" }, 502);
  }
}
