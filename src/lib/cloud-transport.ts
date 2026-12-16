/** Only the configured Cloud host is rewritten; other services remain untouched. */
export function cloudProxyUrl(value: string, cloudUrl: string): string {
  const url = new URL(value);
  const cloud = new URL(cloudUrl);
  const base = cloud.pathname.replace(/\/$/, "");
  if (url.origin !== cloud.origin || !url.pathname.startsWith(`${base}/`)) return value;
  return `/api/cloud/${url.pathname.slice(base.length + 1)}${url.search}`;
}

export function isAllowedCloudPath(path: string, method: string): boolean {
  if (/%(?:2e|2f|5c)/i.test(path) || path.includes("..") || path.includes("\\")) return false;
  if (path === "auth/v1/token") return method === "POST";
  if (path === "auth/v1/user") return ["GET", "PUT"].includes(method);
  if (path === "auth/v1/logout") return method === "POST";
  if (/^rest\/v1\/(?:[a-z_][a-z0-9_]*|rpc\/[a-z_][a-z0-9_]*)$/.test(path)) {
    return ["GET", "HEAD", "POST", "PATCH", "DELETE"].includes(method);
  }
  return /^storage\/v1\/object\/(?:sign\/)?(?:avatars|travel-tickets)(?:\/[^?#]+)?$/.test(path)
    && ["GET", "HEAD", "POST", "PUT", "DELETE"].includes(method);
}

/** Signed URLs carry their own short-lived credential, checked by Cloud storage. */
export function isPublicCloudRequest(path: string, method: string): boolean {
  return (path === "auth/v1/token" && method === "POST")
    || (path === "rest/v1/rpc/admin_exists" && method === "POST")
    || (path.startsWith("storage/v1/object/sign/") && ["GET", "HEAD"].includes(method));
}

export function sameOriginCloudUrl(value: string): string {
  return cloudProxyUrl(value, import.meta.env['VITE_SUPABASE_URL']);
}