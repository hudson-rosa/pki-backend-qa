import http from "k6/http";
import { check, sleep } from "k6";

const API_URL = __ENV.API_URL || "https://localhost:8443";

export const options = {
  insecureSkipTLSVerify: __ENV.SKIP_TLS_VERIFY === "true",
  
  tlsAuth: [
    {
      cert: open("../../fixtures/certs/client-valid-chain.pem"),
      key: open("../../fixtures/certs/client-valid.key"),
    },
  ],

  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<250", "p(99)<500"],
  },

  stages: [
    { duration: "30s", target: 50 },  // warm-up
    { duration: "1m", target: 200 },  // nominal load
    { duration: "20s", target: 500 }, // validation spike
    { duration: "30s", target: 0 },
  ],
};

export default function () {
  const res = http.post(
    `${API_URL}/v1/certs/validate`,
    JSON.stringify({ serial: "VALID_SERIAL", profile: "qualified-auth" }),
    {
      headers: { "Content-Type": "application/json" },
      timeout: "2s",
    }
  );

  check(res, {
    "expected status": (r) => r.status === 200 || r.status === 403,
    "no private key leakage": (r) => !String(r.body ?? "").includes("BEGIN PRIVATE KEY"),
  });

  sleep(0.2);
}
