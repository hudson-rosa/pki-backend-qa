import http from "node:http";

let mode = "good"; // good | revoked | unknown | timeout | error

const server = http.createServer((req, res) => {
  if (req.url === "/__admin/mode" && req.method === "POST") {
    let body = "";
    req.on("data", c => (body += c));
    req.on("end", () => {
      mode = JSON.parse(body).mode;
      res.writeHead(200).end(JSON.stringify({ mode }));
    });
    return;
  }

  if (mode === "timeout") {
    return setTimeout(() => res.writeHead(504).end(), 10_000);
  }
  if (mode === "error") {
    res.writeHead(500).end("OCSP internal error");
    return;
  }

  // Em testes reais, gere DER OCSP assinado com OpenSSL/ASN.1
  res.writeHead(200, {
    "Content-Type": "application/ocsp-response",
    "X-Test-Ocsp-Status": mode
  });
  res.end(Buffer.from(`OCSP_STUB:${mode}`));
});

server.listen(8899);
