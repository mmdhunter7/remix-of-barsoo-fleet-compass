import { createIsomorphicFn } from "@tanstack/react-start";
import { cloudProxyUrl } from "./cloud-transport";

// Generated Cloud clients use global fetch at request time. Keep them intact,
// including their shared storage, auth event listeners and bearer middleware.
export const installCloudTransport = createIsomorphicFn()
  .server(() => {})
  .client(() => {
    const marker = "__barsooCloudTransport";
    if (Reflect.get(window, marker)) return;
    const originalFetch = window.fetch.bind(window);
    const cloudUrl = import.meta.env['VITE_SUPABASE_URL'];
    window.fetch = (input, init) => {
      const value = input instanceof Request ? input.url : input.toString();
      const absolute = new URL(value, window.location.origin).href;
      const target = cloudProxyUrl(absolute, cloudUrl);
      if (target === absolute) return originalFetch(input, init);
      const destination = new URL(target, window.location.origin).href;
      const request = input instanceof Request ? new Request(destination, input) : destination;
      return originalFetch(request, { ...init, credentials: "omit" });
    };
    Reflect.set(window, marker, true);
  });