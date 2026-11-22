const COOKIE_NAME = "site_auth";
const TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

function base64url(bytes) {
  const str = btoa(String.fromCharCode(...bytes));
  return str.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sign(data, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return base64url(new Uint8Array(sig));
}

async function makeToken(secret) {
  const expiry = Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS;
  const payload = String(expiry);
  const sig = await sign(payload, secret);
  return `${payload}.${sig}`;
}

async function verifyToken(token, secret) {
  if (!token) return false;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return false;
  const expected = await sign(payload, secret);
  if (expected !== sig) return false;
  const expiry = parseInt(payload, 10);
  return Number.isFinite(expiry) && expiry >= Math.floor(Date.now() / 1000);
}

function getCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  const match = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}

function loginPage(error, redirectTo) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password required</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0f1115; color:#eee; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
  form { background:#1a1d24; padding:2rem; border-radius:12px; width:90%; max-width:320px; box-shadow:0 10px 30px rgba(0,0,0,.4); }
  h1 { font-size:1.1rem; margin:0 0 1rem; }
  input[type=password] { width:100%; padding:.6rem .7rem; border-radius:8px; border:1px solid #333; background:#0f1115; color:#eee; margin-bottom:.8rem; box-sizing:border-box; }
  button { width:100%; padding:.6rem; border-radius:8px; border:none; background:#5b8cff; color:#fff; font-weight:600; cursor:pointer; }
  .error { color:#ff6b6b; font-size:.85rem; margin:-0.3rem 0 .8rem; }
</style>
</head>
<body>
<form method="POST" action="/__login">
  <h1>This site is password protected</h1>
  ${error ? `<div class="error">Incorrect password. Try again.</div>` : ""}
  <input type="hidden" name="redirect" value="${redirectTo.replace(/"/g, "&quot;")}">
  <input type="password" name="password" placeholder="Password" autofocus required>
  <button type="submit">Enter</button>
</form>
</body>
</html>`;
}

export default async (request, context) => {
  const url = new URL(request.url);
  const password = Deno.env.get("SITE_PASSWORD");
  const secret = Deno.env.get("SITE_AUTH_SECRET") || password;

  if (!password) {
    return new Response(
      "Site password not configured. Set SITE_PASSWORD in Netlify environment variables.",
      { status: 500 }
    );
  }

  if (url.pathname === "/__login" && request.method === "POST") {
    const form = await request.formData();
    const submitted = form.get("password");
    const redirectTo = (form.get("redirect") || "/").toString();
    const safeRedirect = redirectTo.startsWith("/") ? redirectTo : "/";

    if (submitted === password) {
      const token = await makeToken(secret);
      const headers = new Headers();
      headers.set("Location", safeRedirect);
      headers.set(
        "Set-Cookie",
        `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${TOKEN_TTL_SECONDS}`
      );
      return new Response(null, { status: 303, headers });
    }

    return new Response(loginPage(true, safeRedirect), {
      status: 401,
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  }

  const cookieToken = getCookie(request, COOKIE_NAME);
  if (await verifyToken(cookieToken, secret)) {
    return context.next();
  }

  return new Response(loginPage(false, url.pathname + url.search), {
    status: 401,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
};
