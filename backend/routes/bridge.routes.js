import { Router } from "express";
import { requireSameOrigin, safeEqualToken } from "../middleware/auth.js";
import { getConnectedClientCount } from "../services/sse.js";
import {
  applyScanIngest,
  getIngestToken,
  getRecentBridgeEvents,
  rotateIngestToken
} from "../store/sessionStore.js";

const router = Router();

router.get("/bridge/config", requireSameOrigin, (req, res) => {
  const protocol = req.get("x-forwarded-proto") || req.protocol || "http";
  const host = req.get("x-forwarded-host") || req.get("host") || "localhost:3000";
  res.json({
    ingestUrl: `${protocol}://${host}/api/ingest`,
    ingestToken: getIngestToken(),
    connectedClients: getConnectedClientCount(),
    recentBridgeEvents: getRecentBridgeEvents()
  });
});

router.post("/bridge/rotate-token", requireSameOrigin, (_req, res) => {
  if (process.env.INGEST_TOKEN?.trim()) {
    res.status(409).json({ error: "Token is locked by INGEST_TOKEN environment variable." });
    return;
  }
  const ingestToken = rotateIngestToken();
  res.json({ ingestToken });
});

router.post("/ingest", (req, res) => {
  const authHeader = req.get("authorization") || "";
  const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const headerToken = (req.get("x-ingest-token") || "").trim();
  const provided = bearerToken || headerToken;
  if (!provided || !safeEqualToken(provided, getIngestToken())) {
    res.status(401).json({ error: "Invalid or missing ingest token." });
    return;
  }
  if (!req.body || typeof req.body !== "object") {
    res.status(400).json({ error: "JSON object payload required." });
    return;
  }
  const result = applyScanIngest(req.body, "kali-bridge");
  if (result.added === 0 && result.updated === 0) {
    res.status(400).json({ error: "No valid findings found in payload." });
    return;
  }
  res.status(200).json({ ok: true, ...result });
});

router.post("/bridge/test-event", requireSameOrigin, (_req, res) => {
  const now = Date.now();
  const randomHostSuffix = 136 + (now % 9);
  const samplePlugins = [
    {
      pluginId: "187315",
      pluginName: "Apache HTTP Server Path Traversal (Live Test Event)",
      severity: "Critical",
      cvssScore: 9.8,
      port: 8080,
      service: "www",
      family: "Web Servers",
      cves: ["CVE-2021-41773"],
      exploitAvailable: true,
      synopsis: "Simulated real-time push event verifying the Windows ↔ Kali SSE stream.",
      solution: "Upgrade Apache HTTP Server to a patched release and tighten Alias permissions."
    },
    {
      pluginId: "169923",
      pluginName: "OpenSSL X.509 Verification Buffer Overflow (Live Test Event)",
      severity: "High",
      cvssScore: 7.5,
      port: 443,
      service: "www",
      family: "General",
      cves: ["CVE-2022-3602"],
      exploitAvailable: false,
      synopsis: "Simulated live collector push verifying real-time chart updates.",
      solution: "Upgrade OpenSSL to 3.0.7 or later inside the affected host."
    },
    {
      pluginId: "201442",
      pluginName: "Redis Unauthenticated Access Exposed (Live Test Event)",
      severity: "Critical",
      cvssScore: 9.1,
      port: 6379,
      service: "redis",
      family: "Databases",
      cves: [],
      exploitAvailable: true,
      synopsis: "Redis instance accepts unauthenticated commands on the lab subnet.",
      solution: "Enable requirepass authentication and bind Redis to loopback."
    }
  ];
  const picked = samplePlugins[now % samplePlugins.length];
  const result = applyScanIngest(
    {
      scanId: "kali-live-stream-check",
      scanName: "Kali Live Push Verification",
      target: `192.168.146.${randomHostSuffix}`,
      scanner: "Kali VM · Bridge Test",
      policy: "Live Push Test",
      source: "test-stream",
      findings: [
        {
          ...picked,
          id: `test:${randomHostSuffix}:${picked.pluginId}:${Math.floor(now / 1000)}`,
          host: `192.168.146.${randomHostSuffix}`,
          hostname: `lab-node-${randomHostSuffix}`,
          protocol: "tcp"
        }
      ]
    },
    "test-stream"
  );
  res.json({ ok: true, ...result });
});

export default router;
