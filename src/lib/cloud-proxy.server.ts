import { isAllowedCloudPath, isPublicCloudRequest } from "./cloud-transport";

export async function proxyCloudRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.slice("/api/cloud/".length);
  const method = request.method;
  const fail = (status: number, message: string) => Response.json({ message }, {
    status, headers: { "Cache-Control": "no-store" },
  });
  if (!isAllowedCloudPath(path, method)) return fail(404, "مسیر مجاز نیست");
  if (!["GET", "HEAD"].includes(method) && request.headers.get("origin") !== url.origin) {
    return fail(403, "درخواست مجاز نیست");
  }
  if (Number(request.headers.get("content-length") ?? 0) > 12 * 1024 * 1024) {
    return fail(413, "حجم فایل بیش از حد مجاز است");
  }
  // Fixed destination and publishable key only: never forward caller-supplied
  // hosts, cookies, API keys or privileged credentials.
  const base = process.env['SUPABASE_URL'] || import.meta.env['VITE_SUPABASE_URL'];
  const key = process.env['SUPABASE_PUBLISHABLE_KEY'] || import.meta.env['VITE_SUPABASE_PUBLISHABLE_KEY'];
  if (!base || !key) return fail(503, "ارتباط با سامانه برقرار نیست");
  const headers = new Headers({ apikey: key });
  const bearer = request.headers.get("authorization");
  if (bearer?.startsWith("Bearer ") && bearer !== `Bearer ${key}`) headers.set("authorization", bearer);
  for (const name of ["content-type", "accept", "prefer", "range", "range-unit", "x-upsert", "x-client-info", "if-none-match"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const target = `${base.replace(/\/$/, "")}/${path}${url.search}`;
  try {
    let body: ArrayBuffer | undefined;
    if (!["GET", "HEAD"].includes(method)) {
      // Check the real stream, not just the optional caller-supplied length.
      const reader = request.body?.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      if (reader) {
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          size += chunk.value.byteLength;
          if (size > 12 * 1024 * 1024) {
            await reader.cancel();
            return fail(413, "حجم فایل بیش از حد مجاز است");
          }
          chunks.push(chunk.value);
        }
      }
      const combined = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) { combined.set(chunk, offset); offset += chunk.byteLength; }
      body = combined.buffer;
    }
    if (!isPublicCloudRequest(path, method)) {
      if (!headers.has("authorization")) return fail(401, "ابتدا وارد سامانه شوید");
      const verified = await fetch(`${base.replace(/\/$/, "")}/auth/v1/user`, {
        headers: { apikey: key, Authorization: headers.get("authorization")! },
        redirect: "error", signal: AbortSignal.timeout(15_000),
      });
      await verified.body?.cancel();
      if (!verified.ok) return fail(401, "نشست شما معتبر نیست؛ دوباره وارد شوید");
    }
    const upstream = await fetch(target, {
      method, headers,
      ...(body !== undefined ? { body } : {}),
      redirect: "error", signal: AbortSignal.timeout(30_000),
    });
    const responseHeaders = new Headers({ "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" });
    for (const name of ["content-type", "content-range", "content-disposition", "etag", "accept-ranges"]) {
      const value = upstream.headers.get(name);
      if (value) responseHeaders.set(name, value);
    }
    if (path.startsWith("storage/") && ["GET", "HEAD"].includes(method)) {
      // User files now share the app origin; never let an uploaded SVG/HTML
      // execute scripts or access the app's session storage when opened.
      responseHeaders.set("Content-Security-Policy", "sandbox; default-src 'none'");
      const contentType = upstream.headers.get("content-type") ?? "";
      if (!/^image\/(png|jpeg|webp|gif)(?:;|$)/i.test(contentType)) {
        responseHeaders.set("Content-Disposition", "attachment");
      }
    }
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
  } catch {
    return fail(502, "ارتباط با سامانه برقرار نشد؛ دوباره تلاش کنید");
  }
}