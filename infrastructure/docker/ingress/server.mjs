import http from "node:http";

const listenPort = Number(process.env.PORT ?? "3000");
const upstreamHost = "fixture-api";
const upstreamPort = Number(process.env.UPSTREAM_PORT ?? String(listenPort));

if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
  throw new Error(`Invalid PORT: ${process.env.PORT}`);
}

const server = http.createServer((req, res) => {
  if (!req.url || !req.url.startsWith("/") || req.url.startsWith("//")) {
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Only relative origin-form paths allowed" }));
    return;
  }

  const upstreamReq = http.request(
    {
      hostname: upstreamHost,
      port: upstreamPort,
      path: req.url,
      method: req.method,
      headers: {
        ...req.headers,
        host: `${upstreamHost}:${upstreamPort}`,
      },
    },
    (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
      upstreamRes.pipe(res);
    },
  );

  upstreamReq.on("error", () => {
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Upstream fixture-api unavailable" }));
    } else {
      res.destroy();
    }
  });

  req.pipe(upstreamReq);
});

server.on("connect", (_req, socket) => {
  socket.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n");
  socket.destroy();
});

server.listen(listenPort, "0.0.0.0", () => {
  process.stdout.write(
    `fixture-ingress listening on 0.0.0.0:${listenPort} -> ${upstreamHost}:${upstreamPort}\n`,
  );
});

