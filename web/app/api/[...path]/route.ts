// Streams /api/* to the backend. Next's rewrite proxy cuts request bodies at 10 MB.
const API = process.env.API_URL || "http://127.0.0.1:8000";

async function forward(req: Request) {
  const url = new URL(req.url);
  const headers = new Headers();
  for (const name of ["authorization", "content-type", "content-length"]) {
    const value = req.headers.get(name);
    if (value) headers.set(name, value);
  }
  const res = await fetch(API + url.pathname + url.search, {
    method: req.method, headers, body: req.body, cache: "no-store",
    duplex: "half", // required by Node for a streamed body
  } as RequestInit);
  return new Response(res.body, {
    status: res.status,
    headers: { "content-type": res.headers.get("content-type") ?? "application/json" },
  });
}

export { forward as GET, forward as POST };
