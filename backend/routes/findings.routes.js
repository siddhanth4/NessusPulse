import { Router } from "express";
import { requireSameOrigin } from "../middleware/auth.js";
import { generateOfflinePlaybook } from "../services/offlinePlaybooks.js";
import { generateRemediationPlaybook } from "../services/aiRemediation.js";
import { getStore, touchAndBroadcast } from "../store/sessionStore.js";
import { ALLOWED_TARGET_OS, VALID_STATUSES, cleanStr } from "../utils/sanitize.js";

const router = Router();

router.patch("/findings/:id", requireSameOrigin, (req, res) => {
  const store = getStore();
  const id = req.params.id;
  const status = cleanStr(req.body?.status, 24);
  if (!VALID_STATUSES.has(status)) {
    res.status(400).json({ error: "Invalid remediation status." });
    return;
  }
  const idx = store.findings.findIndex((f) => f.id === id);
  if (idx < 0) {
    res.status(404).json({ error: "Finding not found." });
    return;
  }
  store.findings[idx] = {
    ...store.findings[idx],
    status,
    lastSeen: new Date().toISOString()
  };
  touchAndBroadcast();
  res.json({ ok: true, finding: store.findings[idx] });
});

router.post("/findings/:id/playbook", requireSameOrigin, async (req, res) => {
  const store = getStore();
  const id = req.params.id;
  const targetOsRaw = cleanStr(req.body?.targetOs, 48) || "Ubuntu / Debian Linux";
  const targetOs = ALLOWED_TARGET_OS.has(targetOsRaw) ? targetOsRaw : "Ubuntu / Debian Linux";
  const mode = req.body?.mode === "ai" ? "ai" : "offline";

  const idx = store.findings.findIndex((f) => f.id === id);
  if (idx < 0) {
    res.status(404).json({ error: "Finding not found." });
    return;
  }

  const f = store.findings[idx];
  try {
    const input = {
      pluginId: f.pluginId,
      pluginName: f.pluginName,
      severity: f.severity,
      cvssScore: f.cvssScore,
      host: f.host,
      port: f.port,
      protocol: f.protocol,
      service: f.service,
      family: f.family,
      cves: f.cves,
      synopsis: f.synopsis,
      description: f.description,
      solution: f.solution,
      pluginOutput: f.pluginOutput,
      targetOs
    };
    const playbook =
      mode === "ai" ? await generateRemediationPlaybook(input) : generateOfflinePlaybook(input);

    store.findings[idx] = { ...store.findings[idx], playbook };
    touchAndBroadcast();
    res.json({ ok: true, finding: store.findings[idx], playbook });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to generate remediation playbook.";
    res.status(502).json({ error: msg });
  }
});

router.patch("/findings/:id/playbook-steps", requireSameOrigin, (req, res) => {
  const store = getStore();
  const id = req.params.id;
  const idx = store.findings.findIndex((f) => f.id === id);
  if (idx < 0 || !store.findings[idx].playbook) {
    res.status(404).json({ error: "Playbook not found for finding." });
    return;
  }
  const rawIds = Array.isArray(req.body?.completedStepIds) ? req.body.completedStepIds : [];
  const validIds = new Set(store.findings[idx].playbook.steps.map((s) => s.id));
  const completedStepIds = rawIds
    .map((item) => cleanStr(item, 32))
    .filter((stepId) => validIds.has(stepId));

  store.findings[idx] = {
    ...store.findings[idx],
    playbook: {
      ...store.findings[idx].playbook,
      completedStepIds: Array.from(new Set(completedStepIds))
    }
  };
  touchAndBroadcast();
  res.json({ ok: true, finding: store.findings[idx] });
});

export default router;
