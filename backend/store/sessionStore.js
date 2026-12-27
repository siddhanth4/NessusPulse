import crypto from "node:crypto";
import {
  VALID_SOURCES,
  cleanStr,
  computeTimelinePoint,
  formatTimeLabel,
  normalizeIso,
  recomputeScanCounts,
  sanitizeIncomingFinding
} from "../utils/sanitize.js";
import { broadcast } from "../services/sse.js";
import { makeSampleStore } from "./sampleData.js";

export function makeEmptyStore() {
  return {
    scans: [],
    findings: [],
    timeline: [],
    lastUpdated: new Date().toISOString()
  };
}

let store = makeEmptyStore();
let recentBridgeEvents = [];
let ingestToken = process.env.INGEST_TOKEN?.trim() || crypto.randomBytes(20).toString("hex");

export function getStore() {
  return store;
}

export function getRecentBridgeEvents() {
  return recentBridgeEvents;
}

export function getIngestToken() {
  return ingestToken;
}

export function rotateIngestToken() {
  ingestToken = crypto.randomBytes(20).toString("hex");
  return ingestToken;
}

export function wipeSession() {
  store = makeEmptyStore();
  recentBridgeEvents = [];
  broadcast("state:updated", { ...store, recentBridgeEvents: [] });
}

export function restoreSampleSession() {
  store = makeSampleStore();
  broadcast("state:updated", store);
}

export function clearSampleFindings() {
  const sampleIds = new Set(store.scans.filter((s) => s.isSample).map((s) => s.id));
  store.scans = store.scans.filter((s) => !s.isSample);
  store.findings = store.findings.filter((f) => !sampleIds.has(f.scanId) && f.source !== "sample");
  store.lastUpdated = new Date().toISOString();
  store.timeline = store.findings.length ? [computeTimelinePoint(store.findings, store.lastUpdated)] : [];
  broadcast("state:updated", store);
}

export function deleteScanById(scanId) {
  const existed = store.scans.some((s) => s.id === scanId);
  if (!existed) return false;
  store.scans = store.scans.filter((s) => s.id !== scanId);
  store.findings = store.findings.filter((f) => f.scanId !== scanId);
  store.lastUpdated = new Date().toISOString();
  store.timeline.push(computeTimelinePoint(store.findings, store.lastUpdated));
  if (store.timeline.length > 30) store.timeline = store.timeline.slice(-30);
  broadcast("state:updated", store);
  return true;
}

export function touchAndBroadcast() {
  store.lastUpdated = new Date().toISOString();
  broadcast("state:updated", store);
}

export function applyScanIngest(body, defaultSource) {
  const nowIso = new Date().toISOString();
  const scanName = cleanStr(body.scanName ?? body.name, 140) || `Kali Live Scan ${formatTimeLabel(nowIso)}`;
  const rawScanId = cleanStr(body.scanId ?? body.id, 100);
  const scanId =
    rawScanId ||
    `scan-${scanName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 32)}-${Date.now().toString(36)}`;
  const rawSource = cleanStr(body.source, 32);
  const source = VALID_SOURCES.has(rawSource) ? rawSource : defaultSource;
  const rawFindings = Array.isArray(body.findings) ? body.findings : [];

  const normalized = [];
  for (const item of rawFindings.slice(0, 2000)) {
    const f = sanitizeIncomingFinding(item, scanId, scanName, source, nowIso);
    if (f) normalized.push(f);
  }
  if (normalized.length === 0) {
    return { added: 0, updated: 0, scanId, total: store.findings.length };
  }

  const byId = new Map();
  for (const f of store.findings) {
    byId.set(f.id, f);
  }

  const newFindings = [];
  let added = 0;
  let updated = 0;

  for (const incoming of normalized) {
    const existing = byId.get(incoming.id);
    if (existing) {
      byId.set(incoming.id, {
        ...incoming,
        status: existing.status,
        firstSeen: existing.firstSeen,
        lastSeen: nowIso,
        playbook: existing.playbook
      });
      updated += 1;
    } else {
      byId.set(incoming.id, incoming);
      newFindings.push(incoming);
      added += 1;
    }
  }

  if (newFindings.length > 0 || updated > 0) {
    const existingIds = new Set(store.findings.map((f) => f.id));
    const refreshedExisting = store.findings.map((f) => byId.get(f.id) || f);
    const uniqueNew = newFindings.filter((f) => !existingIds.has(f.id));
    store.findings = [...uniqueNew, ...refreshedExisting];
  }

  const uniqueHosts = Array.from(new Set(normalized.map((f) => f.host)));
  const targetSummary =
    cleanStr(body.target, 180) ||
    (uniqueHosts.length <= 3
      ? uniqueHosts.join(", ")
      : `${uniqueHosts.slice(0, 2).join(", ")} +${uniqueHosts.length - 2} hosts`);

  const scanIdx = store.scans.findIndex((s) => s.id === scanId);
  if (scanIdx >= 0) {
    store.scans[scanIdx] = {
      ...store.scans[scanIdx],
      name: scanName,
      target: targetSummary || store.scans[scanIdx].target,
      completedAt: nowIso,
      source
    };
  } else {
    store.scans.unshift({
      id: scanId,
      name: scanName,
      target: targetSummary || "Unknown Target",
      scanner: cleanStr(body.scanner, 80) || "Kali VM · Nessus Essentials",
      policy: cleanStr(body.policy, 80) || "Basic Network Scan",
      startedAt: normalizeIso(body.startedAt, nowIso),
      completedAt: normalizeIso(body.completedAt, nowIso),
      source,
      isSample: false,
      findingCount: 0
    });
  }

  recomputeScanCounts(store);
  store.lastUpdated = nowIso;
  store.timeline.push(computeTimelinePoint(store.findings, nowIso));
  if (store.timeline.length > 30) {
    store.timeline = store.timeline.slice(store.timeline.length - 30);
  }

  const logEntry = {
    id: `evt-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`,
    timestamp: nowIso,
    source,
    message: `${scanName}: +${added} new, ${updated} updated`,
    added
  };
  recentBridgeEvents.unshift(logEntry);
  recentBridgeEvents = recentBridgeEvents.slice(0, 15);

  broadcast("state:updated", {
    ...store,
    event: logEntry
  });

  return { added, updated, scanId, total: store.findings.length, event: logEntry };
}
