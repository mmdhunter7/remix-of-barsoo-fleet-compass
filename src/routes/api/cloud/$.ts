import { createFileRoute } from "@tanstack/react-router";
import { proxyCloudRequest } from "@/lib/cloud-proxy.server";

export const Route = createFileRoute("/api/cloud/$")({
  server: {
    handlers: {
      GET: ({ request }) => proxyCloudRequest(request),
      HEAD: ({ request }) => proxyCloudRequest(request),
      POST: ({ request }) => proxyCloudRequest(request),
      PUT: ({ request }) => proxyCloudRequest(request),
      PATCH: ({ request }) => proxyCloudRequest(request),
      DELETE: ({ request }) => proxyCloudRequest(request),
    },
  },
});