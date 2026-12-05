import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

function resolveBackendBases(): string[] {
  const configured = process.env.INTERNAL_API_URL?.trim();
  if (configured) {
    return [configured.replace(/\/+$/, "")];
  }
  return ["http://backend:17410", "http://127.0.0.1:17410"];
}

async function proxyToBackend(request: NextRequest): Promise<NextResponse> {
  const reqUrl = new URL(request.url);
  const pathAndQuery = `${reqUrl.pathname}${reqUrl.search}`;

  const forwardHeaders = new Headers();
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (["host", "connection", "content-length"].includes(lower)) return;
    forwardHeaders.set(key, value);
  });

  const hasBody = !["GET", "HEAD"].includes(request.method.toUpperCase());
  const bodyBuffer = hasBody ? await request.arrayBuffer() : undefined;

  let lastError: unknown = null;
  for (const base of resolveBackendBases()) {
    try {
      const upstream = await fetch(`${base}${pathAndQuery}`, {
        method: request.method,
        headers: forwardHeaders,
        body: bodyBuffer && bodyBuffer.byteLength > 0 ? bodyBuffer : undefined,
        redirect: "manual",
        signal: AbortSignal.timeout(120_000),
      });

      const respHeaders = new Headers();
      upstream.headers.forEach((value, key) => {
        const lower = key.toLowerCase();
        if (["content-encoding", "content-length", "transfer-encoding", "connection"].includes(lower)) return;
        respHeaders.set(key, value);
      });

      const respBody = upstream.status === 204 || upstream.status === 304 ? null : upstream.body;
      return new NextResponse(respBody, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: respHeaders,
      });
    } catch (err) {
      lastError = err;
    }
  }

  return NextResponse.json(
    {
      detail: `Backend API unreachable via frontend proxy: ${
        lastError instanceof Error ? lastError.message : "unknown error"
      }`,
    },
    { status: 502 }
  );
}

export const GET = proxyToBackend;
export const POST = proxyToBackend;
export const PUT = proxyToBackend;
export const PATCH = proxyToBackend;
export const DELETE = proxyToBackend;
export const OPTIONS = proxyToBackend;
