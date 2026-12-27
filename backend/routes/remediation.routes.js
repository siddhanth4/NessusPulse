import { Router } from "express";
import { requireSameOrigin } from "../middleware/auth.js";
import { generateOfflinePlaybook } from "../services/offlinePlaybooks.js";
import { generateRemediationPlaybook } from "../services/aiRemediation.js";
import { getStore, touchAndBroadcast } from "../store/sessionStore.js";
import { ALLOWED_TARGET_OS, cleanStr } from "../utils/sanitize.js";

const router = Router();

router.post("/remediate/bundle", requireSameOrigin, async (req, res) => {
  const store = getStore();
  const rawIds = Array.isArray(req.body?.findingIds) ? req.body.findingIds : [];
  const targetOsRaw = cleanStr(req.body?.targetOs, 48) || "Ubuntu / Debian Linux";
  const targetOs = ALLOWED_TARGET_OS.has(targetOsRaw) ? targetOsRaw : "Ubuntu / Debian Linux";
  const isWindows = targetOs.toLowerCase().includes("windows");

  const selectedIds = Array.from(
    new Set(rawIds.map((id) => cleanStr(id, 180)).filter(Boolean))
  ).slice(0, 6);

  if (selectedIds.length === 0) {
    res.status(400).json({ error: "Select at least one Critical or High finding to bundle." });
    return;
  }

  const mode = req.body?.mode === "ai" ? "ai" : "offline";
  let included = [];
  try {
    const results = await Promise.all(
      selectedIds.map(async (id) => {
        const idx = store.findings.findIndex((f) => f.id === id);
        if (idx < 0) return null;
        let finding = store.findings[idx];
        if (!finding.playbook || finding.playbook.targetOs !== targetOs) {
          const input = {
            pluginId: finding.pluginId,
            pluginName: finding.pluginName,
            severity: finding.severity,
            cvssScore: finding.cvssScore,
            host: finding.host,
            port: finding.port,
            protocol: finding.protocol,
            service: finding.service,
            family: finding.family,
            cves: finding.cves,
            synopsis: finding.synopsis,
            description: finding.description,
            solution: finding.solution,
            pluginOutput: finding.pluginOutput,
            targetOs
          };
          const playbook =
            mode === "ai"
              ? await generateRemediationPlaybook(input)
              : generateOfflinePlaybook(input);
          finding = { ...finding, playbook };
          const currentIdx = store.findings.findIndex((f) => f.id === id);
          if (currentIdx >= 0) store.findings[currentIdx] = finding;
        }
        return finding;
      })
    );
    included = results.filter((item) => item !== null);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Playbook generation failed.";
    res.status(502).json({ error: msg });
    return;
  }

  if (included.length === 0) {
    res.status(404).json({ error: "No matching findings found." });
    return;
  }

  touchAndBroadcast();

  const header = isWindows
    ? [
        "#Requires -RunAsAdministrator",
        '$ErrorActionPreference = "Stop"',
        `# NessusPulse Combined Patch Bundle (${targetOs})`,
        `# Generated: ${new Date().toISOString()}`,
        "# Review every section and create a VMware snapshot BEFORE executing.",
        ""
      ].join("\n")
    : [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        `# NessusPulse Combined Patch Bundle (${targetOs})`,
        `# Generated: ${new Date().toISOString()}`,
        "# Review every section and create a VMware snapshot BEFORE executing.",
        ""
      ].join("\n");

  const body = included
    .map((f, i) => {
      const pb = f.playbook;
      const sep = "# ==========================================================";
      const scriptClean = pb.patchScript
        .replace(/^#!.*\n/, "")
        .replace(/^set -euo pipefail\n?/m, "")
        .replace(/^#Requires -RunAsAdministrator\n?/mi, "")
        .replace(/^\$ErrorActionPreference\s*=.*\n?/m, "")
        .trim();
      return [
        sep,
        `# [${i + 1}/${included.length}] ${f.severity} (CVSS ${f.cvssScore.toFixed(1)}) - ${f.pluginName}`,
        `# Host: ${f.host}${f.port > 0 ? `:${f.port}` : ""} | Plugin ID: ${f.pluginId}${f.cves.length ? ` | ${f.cves.join(", ")}` : ""}`,
        sep,
        scriptClean,
        "",
        "# Verification commands:",
        ...pb.verificationCommands.map((v) => `#   ${v.label}: ${v.command}`),
        ""
      ].join("\n");
    })
    .join("\n");

  const filename = `nessuspulse_patch_bundle_${new Date().toISOString().slice(0, 10)}.${isWindows ? "ps1" : "sh"}`;
  res.json({
    ok: true,
    filename,
    scriptLanguage: isWindows ? "powershell" : "bash",
    includedCount: included.length,
    script: `${header}\n${body}`
  });
});

export default router;
