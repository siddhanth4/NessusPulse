import { GoogleGenAI } from "@google/genai";
function slug(raw) {
  return raw.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 36) || "patch";
}
function getGeminiClient() {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
    throw new Error(
      "GEMINI_API_KEY is not configured on the server. Add your key to .env (local) or Settings > Secrets to use AI Remediation — or switch to Built-In (Instant) mode."
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { "User-Agent": "aistudio-build" } }
  });
}
function formatGeminiError(err) {
  const msg = err instanceof Error ? err.message : String(err);
  if (/API_KEY_INVALID|PERMISSION_DENIED|\b403\b/i.test(msg)) {
    return "Gemini API key was rejected. Check GEMINI_API_KEY in .env (local) or Settings > Secrets.";
  }
  if (/RESOURCE_EXHAUSTED|\b429\b/i.test(msg)) {
    return "Gemini API rate limit or quota reached. Try again shortly or use Built-In mode.";
  }
  if (/NOT_FOUND|\b404\b/i.test(msg)) {
    return "Configured Gemini model was not found. Please verify model availability.";
  }
  return msg || "AI remediation generation failed.";
}
const PLAYBOOK_SCHEMA = {
  type: "object",
  properties: {
    rootCause: { type: "string", description: "Concise technical root cause of the vulnerability." },
    attackImpact: { type: "string", description: "Real-world risk and impact if left unpatched." },
    estimatedDowntime: { type: "string", description: "Expected downtime or service impact during patching." },
    patchMethod: { type: "string", description: "Short label summarizing the remediation approach." },
    immediateWorkaround: {
      type: "object",
      properties: {
        title: { type: "string" },
        description: { type: "string" },
        command: { type: "string" }
      },
      required: ["title", "description", "command"]
    },
    steps: {
      type: "array",
      items: {
        type: "object",
        properties: {
          id: { type: "string" },
          title: { type: "string" },
          command: { type: "string" },
          explanation: { type: "string" },
          requiresSudoOrAdmin: { type: "boolean" }
        },
        required: ["id", "title", "command", "explanation", "requiresSudoOrAdmin"]
      }
    },
    patchScript: {
      type: "string",
      description: "Complete safe defensive remediation script (bash for Linux/Docker, PowerShell for Windows)."
    },
    verificationCommands: {
      type: "array",
      items: {
        type: "object",
        properties: {
          label: { type: "string" },
          command: { type: "string" },
          expectedResult: { type: "string" }
        },
        required: ["label", "command", "expectedResult"]
      }
    },
    rollbackSteps: {
      type: "array",
      items: { type: "string" }
    }
  },
  required: [
    "rootCause",
    "attackImpact",
    "estimatedDowntime",
    "patchMethod",
    "immediateWorkaround",
    "steps",
    "patchScript",
    "verificationCommands",
    "rollbackSteps"
  ]
};
function sanitizeString(value, fallback = "") {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : fallback;
}
async function generateRemediationPlaybook(input) {
  const ai = getGeminiClient();
  const isWin = input.targetOs.toLowerCase().includes("windows");
  const scriptLanguage = isWin ? "powershell" : "bash";
  const systemInstruction = [
    "You are a senior defensive cybersecurity engineer generating practical, safe, OS-specific vulnerability remediation playbooks.",
    "Respond strictly with valid JSON matching the requested schema.",
    "Focus exclusively on defensive hardening, official package/OS updates, firewall workarounds, backups, verification checks, and rollback steps.",
    "Never generate exploit code, attack payloads, or destructive commands.",
    `Generate commands and patchScript specifically for target OS: ${input.targetOs} using ${scriptLanguage}.`,
    "Include 3 to 5 clear ordered remediation steps, 2 to 3 verification commands, and 3 to 4 rollback steps."
  ].join(" ");
  const prompt = [
    `Vulnerability Finding:`,
    `- Plugin ID: ${input.pluginId}`,
    `- Plugin Name: ${input.pluginName}`,
    `- Severity: ${input.severity} (CVSS ${input.cvssScore})`,
    `- Family: ${input.family}`,
    `- Target Host: ${input.host}`,
    `- Port / Protocol / Service: ${input.port}/${input.protocol} (${input.service})`,
    `- CVEs: ${input.cves.length > 0 ? input.cves.join(", ") : "None listed"}`,
    `- Target OS: ${input.targetOs}`,
    `- Synopsis: ${input.synopsis}`,
    `- Description: ${input.description}`,
    `- Nessus Solution Hint: ${input.solution}`,
    input.pluginOutput ? `- Plugin Output:
${input.pluginOutput.slice(0, 1200)}` : "",
    "",
    "Produce a complete, safe defensive remediation playbook tailored to this exact finding and target OS."
  ].filter(Boolean).join("\n");
  let interaction;
  try {
    interaction = await ai.interactions.create({
      model: "gemini-helium",
      input: prompt,
      system_instruction: systemInstruction,
      generation_config: {
        thinking_level: "low"
      },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: PLAYBOOK_SCHEMA
      },
      store: false
    });
  } catch (err) {
    throw new Error(formatGeminiError(err));
  }
  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error("Gemini returned an empty response while generating the remediation playbook.");
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error("Failed to parse structured JSON remediation playbook from Gemini.");
  }
  const workaroundRaw = parsed.immediateWorkaround && typeof parsed.immediateWorkaround === "object" ? parsed.immediateWorkaround : {};
  const stepsRaw = Array.isArray(parsed.steps) ? parsed.steps : [];
  const steps = stepsRaw.filter((item) => Boolean(item && typeof item === "object")).slice(0, 8).map((item, idx) => ({
    id: sanitizeString(item.id, `step-${idx + 1}`).replace(/[^a-zA-Z0-9_-]/g, "-").slice(0, 32),
    title: sanitizeString(item.title, `Remediation Step ${idx + 1}`),
    command: sanitizeString(item.command, "# Review manually before running"),
    explanation: sanitizeString(item.explanation, "Apply this remediation step on the target host."),
    requiresSudoOrAdmin: Boolean(item.requiresSudoOrAdmin)
  }));
  if (steps.length === 0) {
    throw new Error("Gemini did not return any remediation steps.");
  }
  const verifyRaw = Array.isArray(parsed.verificationCommands) ? parsed.verificationCommands : [];
  const verificationCommands = verifyRaw.filter((item) => Boolean(item && typeof item === "object")).slice(0, 6).map((item) => ({
    label: sanitizeString(item.label, "Verify Fix"),
    command: sanitizeString(item.command, "# Re-run Nessus scan to confirm"),
    expectedResult: sanitizeString(item.expectedResult, "Finding is no longer reported by Nessus.")
  }));
  const rollbackRaw = Array.isArray(parsed.rollbackSteps) ? parsed.rollbackSteps : [];
  const rollbackSteps = rollbackRaw.map((item) => sanitizeString(item)).filter(Boolean).slice(0, 8);
  return {
    targetOs: input.targetOs,
    generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    engine: "ai",
    rootCause: sanitizeString(parsed.rootCause, input.synopsis || input.pluginName),
    attackImpact: sanitizeString(parsed.attackImpact, "Potential exploitation if left unpatched."),
    estimatedDowntime: sanitizeString(parsed.estimatedDowntime, "Low; brief service restart may be required."),
    patchMethod: sanitizeString(parsed.patchMethod, "AI-Tailored Remediation"),
    immediateWorkaround: {
      title: sanitizeString(workaroundRaw.title, "Restrict Exposure"),
      description: sanitizeString(
        workaroundRaw.description,
        "Limit access to the affected service until full patching is complete."
      ),
      command: sanitizeString(
        workaroundRaw.command,
        isWin ? "# Review firewall rule before restricting port access" : "# Review ufw/iptables rule before restricting port access"
      )
    },
    steps,
    scriptLanguage,
    scriptFilename: `ai_fix_${slug(input.pluginId)}_${slug(input.service || "host")}.${isWin ? "ps1" : "sh"}`,
    patchScript: sanitizeString(
      parsed.patchScript,
      isWin ? "# Review steps above manually" : "#!/usr/bin/env bash\n# Review steps above manually"
    ),
    verificationCommands: verificationCommands.length > 0 ? verificationCommands : [
      {
        label: "Re-scan with Nessus",
        command: `# Re-run Nessus scan targeting ${input.host} (Plugin ${input.pluginId})`,
        expectedResult: `Plugin ${input.pluginId} no longer appears in the scan results.`
      }
    ],
    rollbackSteps: rollbackSteps.length > 0 ? rollbackSteps : ["Restore the target VM snapshot or configuration backups before restarting the affected service."],
    completedStepIds: []
  };
}
export {
  generateRemediationPlaybook
};
