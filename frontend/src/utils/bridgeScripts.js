function buildDevToolsExtractorScript() {
  return `// Run in Browser DevTools Console while logged into https://localhost:8834 on Kali Linux.
// Fetches REAL Nessus plugin descriptions, synopsis, solution, CVEs, CVSS & output
// via /scans/{scanId}/plugins/{pluginId} so the dashboard matches Nessus 1:1.
// Runs ONCE and stops automatically (no loop to stop).
// You can ignore the "Strict-Transport-Security: ... untrustworthy" self-signed cert notice.
(async () => {
  const sevMap = { 4: 'Critical', 3: 'High', 2: 'Medium', 1: 'Low', 0: 'Info' };

  // 1. Locate Nessus session token automatically
  const tryFindToken = (store) => {
    try {
      for (let i = 0; i < store.length; i++) {
        const k = store.key(i);
        const v = store.getItem(k) || '';
        if (/token/i.test(k) && /^[a-f0-9]{20,}$/i.test(v.trim())) return v.trim();
        const m = v.match(/"token"\\s*:\\s*"([a-f0-9]{20,})"/i);
        if (m) return m[1];
      }
    } catch {}
    return '';
  };
  let token = tryFindToken(sessionStorage) || tryFindToken(localStorage);

  const headers = { Accept: 'application/json' };
  if (token) headers['X-Cookie'] = 'token=' + token;

  console.log('[NessusPulse 1/4] Requesting scan list from /scans ...');
  let listRes = await fetch('/scans', { credentials: 'include', headers });
  if (listRes.status === 401 && !token) {
    const pasted = prompt(
      'Nessus requires your X-Cookie token (DevTools -> Network -> click /scans -> copy value after token=):'
    );
    if (!pasted) {
      console.warn('[NessusPulse] Cancelled \u2014 no token entered.');
      return;
    }
    headers['X-Cookie'] = 'token=' + pasted.replace(/^token=/i, '').trim();
    listRes = await fetch('/scans', { credentials: 'include', headers });
  }

  if (!listRes.ok) {
    console.error('[NessusPulse] Failed to read /scans (HTTP ' + listRes.status + '). Make sure you are logged in to Nessus Essentials.');
    return;
  }

  const { scans = [] } = await listRes.json();
  if (!scans.length) {
    console.warn('[NessusPulse] Connected, but no scans exist in Nessus yet.');
    return;
  }

  console.table(scans.map(s => ({ id: s.id, name: s.name, status: s.status })));
  const defaultScan = scans.find(s => s.status === 'completed') || scans[0];
  let target = defaultScan;
  if (scans.length > 1) {
    const chosenId = prompt(
      'Enter the Scan ID to export (see console table). Press OK for "' + defaultScan.name + '" (ID ' + defaultScan.id + '):',
      String(defaultScan.id)
    );
    if (chosenId === null) {
      console.warn('[NessusPulse] Cancelled.');
      return;
    }
    const found = scans.find(s => String(s.id) === chosenId.trim());
    if (found) target = found;
  }

  console.log('[NessusPulse 2/4] Reading summary for "' + target.name + '" (ID ' + target.id + ') ...');
  const detailRes = await fetch('/scans/' + target.id, { credentials: 'include', headers });
  if (!detailRes.ok) {
    console.error('[NessusPulse] Failed to read /scans/' + target.id + ' (HTTP ' + detailRes.status + ').');
    return;
  }
  const detail = await detailRes.json();

  const hosts = detail.hosts || [];
  const primaryHost = String((detail.info && detail.info.targets) || (hosts[0] && hosts[0].hostname) || 'kali-target')
    .split(',')[0]
    .trim();
  const vulns = detail.vulnerabilities || [];

  const extractCves = (attrs) => {
    const found = new Set();
    const refs = (attrs.ref_information && attrs.ref_information.ref) || [];
    for (const r of refs) {
      if (r && String(r.name || '').toLowerCase() === 'cve') {
        const vals = (r.values && r.values.value) || [];
        for (const c of (Array.isArray(vals) ? vals : [vals])) {
          if (/^CVE-\\d{4}-\\d{4,}$/i.test(String(c))) found.add(String(c).toUpperCase());
        }
      }
    }
    if (attrs.cve) {
      const list = Array.isArray(attrs.cve) ? attrs.cve : String(attrs.cve).split(/[\\s,;]+/);
      for (const c of list) {
        if (/^CVE-\\d{4}-\\d{4,}$/i.test(String(c))) found.add(String(c).toUpperCase());
      }
    }
    return Array.from(found);
  };

  const fetchPluginDetail = async (v) => {
    const pid = String(v.plugin_id);
    const base = {
      pluginId: pid,
      pluginName: v.plugin_name,
      severity: sevMap[v.severity] || 'Info',
      cvssScore: Number(v.score || v.cvss3_base_score || 0),
      host: primaryHost,
      port: 0,
      protocol: 'tcp',
      service: 'general',
      family: v.plugin_family || 'General',
      cves: [],
      exploitAvailable: v.severity === 4,
      synopsis: '',
      description: '',
      solution: '',
      pluginOutput: '',
      source: 'devtools-extractor'
    };

    try {
      const pRes = await fetch('/scans/' + target.id + '/plugins/' + pid, { credentials: 'include', headers });
      if (!pRes.ok) return base;
      const pData = await pRes.json();

      const pDesc = (pData.info && pData.info.plugindescription) || {};
      const attrs = pDesc.pluginattributes || {};
      const risk = attrs.risk_information || {};
      const pInfo = attrs.plugin_information || {};
      const outputs = Array.isArray(pData.outputs) ? pData.outputs : [];

      const cvssRaw = risk.cvss3_base_score || risk.cvss_base_score || v.score || v.cvss3_base_score;
      const cvssNum = cvssRaw !== undefined && cvssRaw !== '' && Number.isFinite(Number(cvssRaw))
        ? Number(cvssRaw)
        : base.cvssScore;

      const outputChunks = [];
      let detectedPort = 0;
      let detectedProto = 'tcp';
      let detectedService = 'general';
      let detectedHost = primaryHost;
      let detectedHostname = '';

      for (const out of outputs) {
        if (out && out.plugin_output) {
          outputChunks.push(String(out.plugin_output).trim());
        }
        const portsObj = (out && out.ports) || {};
        const portKeys = Object.keys(portsObj);
        if (portKeys.length > 0 && detectedPort === 0) {
          const parts = portKeys[0].split('/').map(s => s.trim());
          detectedPort = Number(parts[0]) || 0;
          if (parts[1]) detectedProto = parts[1].toLowerCase();
          if (parts[2]) detectedService = parts[2];
          const entries = portsObj[portKeys[0]];
          if (Array.isArray(entries) && entries[0]) {
            if (entries[0].hostname) {
              detectedHost = String(entries[0].hostname);
              detectedHostname = String(entries[0].hostname);
            }
          }
        }
      }

      const exploitRaw = String(
        (attrs.exploit_information && attrs.exploit_information.exploit_available) ||
        attrs.exploit_available ||
        ''
      ).toLowerCase();

      return {
        ...base,
        cvssScore: cvssNum,
        cvssVector: risk.cvss3_vector || risk.cvss_vector || undefined,
        host: detectedHost,
        hostname: detectedHostname || undefined,
        port: detectedPort,
        protocol: detectedProto,
        service: detectedService,
        family: pInfo.plugin_family || base.family,
        cves: extractCves(attrs),
        exploitAvailable: exploitRaw === 'true' || v.severity === 4 && exploitRaw !== 'false',
        synopsis: String(attrs.synopsis || v.plugin_name || '').trim(),
        description: String(attrs.description || '').trim(),
        solution: String(attrs.solution || 'n/a').trim(),
        pluginOutput: outputChunks.join('\\n\\n---\\n\\n').slice(0, 2000) || undefined,
      };
    } catch {
      return base;
    }
  };

  console.log('[NessusPulse 3/4] Fetching exact descriptions & outputs for ' + vulns.length + ' plugin(s) ...');
  const findings = [];
  const batchSize = 5;
  for (let i = 0; i < vulns.length; i += batchSize) {
    const batch = vulns.slice(i, i + batchSize);
    const results = await Promise.all(batch.map(fetchPluginDetail));
    findings.push(...results);
    if ((i + batchSize) % 20 === 0 || i + batchSize >= vulns.length) {
      console.log('  Progress: ' + Math.min(i + batchSize, vulns.length) + '/' + vulns.length + ' plugins fetched');
    }
  }

  const slug = String(target.name || 'scan').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 32);
  const filename = 'nessus-' + target.id + (slug ? '-' + slug : '') + '.json';
  const payload = {
    scanId: 'nessus-' + target.id,
    scanName: target.name,
    target: String((detail.info && detail.info.targets) || primaryHost),
    scanner: 'Kali VM \xB7 Nessus Essentials',
    policy: (detail.info && detail.info.policy) || 'Network Scan',
    source: 'devtools-extractor',
    findings
  };

  const json = JSON.stringify(payload, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  console.log('[NessusPulse 4/4] SUCCESS \u2014 downloaded ' + filename + ' (' + findings.length + ' findings with full Nessus descriptions & output). Finished!');
})();`;
}
function buildPythonBridgeScript(ingestUrl, ingestToken) {
  return `#!/usr/bin/env python3
"""
NessusPulse Real-Time Collector for Kali Linux (VMware Pro -> Windows Dashboard)
Reads scan results AND exact per-plugin descriptions, synopsis, solution, CVEs,
CVSS score/vector, and plugin output from Nessus Essentials (https://127.0.0.1:8834).

Usage:
  1. Log in to Nessus Essentials in Kali (https://localhost:8834)
  2. Grab your session token in DevTools -> Network -> Request Headers -> X-Cookie (value after token=)
  3. Run:
       python3 nessus_bridge.py --nessus-token "YOUR_NESSUS_X_COOKIE_TOKEN"
     (Optional: override destination with --ingest-url http://YOUR_WINDOWS_IP:3000/api/ingest)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import re
import ssl
import time
import urllib.error
import urllib.request

DEFAULT_INGEST_URL = ${JSON.stringify(ingestUrl)}
INGEST_TOKEN = ${JSON.stringify(ingestToken)}
NESSUS_URL = "https://127.0.0.1:8834"
SEV_MAP = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
CVE_RE = re.compile(r"^CVE-\\d{4}-\\d{4,}$", re.IGNORECASE)


def parse_json_response(resp, source_label):
    status = getattr(resp, "status", "?")
    final_url = resp.geturl()
    ctype = resp.headers.get("Content-Type", "")
    raw = resp.read().decode("utf-8", errors="replace").strip()

    if not raw:
        raise RuntimeError(
            f"{source_label} returned an empty response (HTTP {status} from {final_url})."
        )
    if "html" in ctype.lower() or raw.startswith("<"):
        hint = ""
        if source_label == "Dashboard":
            hint = (
                " The preview URL (ais-dev-*) requires a Google login cookie in a browser. "
                "Publish the app or run it locally on Windows and pass --ingest-url http://<WINDOWS_IP>:3000/api/ingest"
            )
        raise RuntimeError(
            f"{source_label} returned HTML instead of JSON (HTTP {status} from {final_url}).{hint}"
        )
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        preview = raw[:160].replace("\\n", " ")
        raise RuntimeError(
            f"{source_label} returned invalid JSON (HTTP {status}): {exc}. Body starts with: {preview!r}"
        ) from exc


def nessus_get(path, nessus_token):
    clean_token = nessus_token.strip()
    if clean_token.lower().startswith("token="):
        clean_token = clean_token[6:].strip()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Nessus uses a local self-signed cert inside Kali
    req = urllib.request.Request(
        f"{NESSUS_URL}{path}",
        headers={"X-Cookie": f"token={clean_token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            return parse_json_response(resp, "Nessus")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:160].strip()
        raise RuntimeError(
            f"Nessus {path} returned HTTP {exc.code}: {body or exc.reason}. "
            "Re-copy your X-Cookie token from an active Nessus browser session."
        ) from exc


def extract_cves(attrs):
    found = set()
    refs = ((attrs.get("ref_information") or {}).get("ref")) or []
    for ref in refs:
        if isinstance(ref, dict) and str(ref.get("name", "")).lower() == "cve":
            vals = (ref.get("values") or {}).get("value") or []
            if not isinstance(vals, list):
                vals = [vals]
            for c in vals:
                cs = str(c).strip().upper()
                if CVE_RE.match(cs):
                    found.add(cs)
    raw_cve = attrs.get("cve")
    if raw_cve:
        items = raw_cve if isinstance(raw_cve, list) else re.split(r"[\\s,;]+", str(raw_cve))
        for c in items:
            cs = str(c).strip().upper()
            if CVE_RE.match(cs):
                found.add(cs)
    return sorted(found)


def fetch_plugin_finding(scan_id, v, first_host, nessus_token):
    pid = str(v.get("plugin_id", "0"))
    sev_num = v.get("severity", 0)
    sev = SEV_MAP.get(sev_num, "Info")
    base = {
        "pluginId": pid,
        "pluginName": v.get("plugin_name", "Unnamed Finding"),
        "severity": sev,
        "cvssScore": float(v.get("score") or v.get("cvss3_base_score") or 0.0),
        "host": first_host,
        "port": 0,
        "protocol": "tcp",
        "service": "general",
        "family": v.get("plugin_family") or "General",
        "cves": [],
        "exploitAvailable": sev == "Critical",
        "synopsis": str(v.get("plugin_name") or ""),
        "description": "",
        "solution": "",
        "pluginOutput": "",
        "source": "kali-bridge",
    }
    try:
        pdata = nessus_get(f"/scans/{scan_id}/plugins/{pid}", nessus_token)
        pdesc = ((pdata.get("info") or {}).get("plugindescription")) or {}
        attrs = pdesc.get("pluginattributes") or {}
        risk = attrs.get("risk_information") or {}
        pinfo = attrs.get("plugin_information") or {}
        outputs = pdata.get("outputs") or []

        cvss_raw = risk.get("cvss3_base_score") or risk.get("cvss_base_score") or base["cvssScore"]
        try:
            cvss_val = float(cvss_raw)
        except (TypeError, ValueError):
            cvss_val = base["cvssScore"]

        chunks = []
        port = 0
        proto = "tcp"
        service = "general"
        host = first_host
        hostname = ""
        for out in outputs:
            if isinstance(out, dict):
                if out.get("plugin_output"):
                    chunks.append(str(out.get("plugin_output")).strip())
                ports_map = out.get("ports") or {}
                if ports_map and port == 0:
                    pkey = next(iter(ports_map.keys()))
                    parts = [p.strip() for p in str(pkey).split("/")]
                    try:
                        port = int(parts[0])
                    except (TypeError, ValueError):
                        port = 0
                    if len(parts) > 1 and parts[1]:
                        proto = parts[1].lower()
                    if len(parts) > 2 and parts[2]:
                        service = parts[2]
                    entries = ports_map.get(pkey) or []
                    if entries and isinstance(entries[0], dict) and entries[0].get("hostname"):
                        host = str(entries[0]["hostname"])
                        hostname = host

        exploit_raw = str(
            ((attrs.get("exploit_information") or {}).get("exploit_available"))
            or attrs.get("exploit_available")
            or ""
        ).lower()

        return {
            **base,
            "cvssScore": cvss_val,
            "cvssVector": risk.get("cvss3_vector") or risk.get("cvss_vector") or None,
            "host": host,
            "hostname": hostname or None,
            "port": port,
            "protocol": proto,
            "service": service,
            "family": pinfo.get("plugin_family") or base["family"],
            "cves": extract_cves(attrs),
            "exploitAvailable": exploit_raw == "true" or (sev == "Critical" and exploit_raw != "false"),
            "synopsis": str(attrs.get("synopsis") or base["synopsis"]).strip(),
            "description": str(attrs.get("description") or "").strip(),
            "solution": str(attrs.get("solution") or "n/a").strip(),
            "pluginOutput": "\\n\\n---\\n\\n".join(chunks)[:2000] if chunks else None,
        }
    except Exception:
        return base


def push_to_dashboard(ingest_url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ingest_url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {INGEST_TOKEN}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return parse_json_response(resp, "Dashboard")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:160].strip()
        raise RuntimeError(
            f"Dashboard POST returned HTTP {exc.code} ({ingest_url}): {body or exc.reason}"
        ) from exc


def sync_once(ingest_url, nessus_token):
    scans = nessus_get("/scans", nessus_token).get("scans") or []
    print(f"[nessus] Found {len(scans)} scan(s).")
    if not scans:
        return

    for scan in scans:
        scan_id = scan.get("id")
        detail = nessus_get(f"/scans/{scan_id}", nessus_token)
        info = detail.get("info") or {}
        vulns = detail.get("vulnerabilities") or []
        hosts = detail.get("hosts") or []
        target = info.get("targets") or (hosts[0].get("hostname") if hosts else "kali-target")
        first_host = str(target).split(",")[0].strip()

        if not vulns:
            print(f"[skip] '{scan.get('name')}' has 0 findings yet.")
            continue

        print(f"[fetch] Pulling exact plugin descriptions for '{scan.get('name')}' ({len(vulns)} plugins)...")
        findings = []
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = [pool.submit(fetch_plugin_finding, scan_id, v, first_host, nessus_token) for v in vulns]
            for fut in as_completed(futures):
                findings.append(fut.result())

        print(f"[push] Sending {len(findings)} detailed findings from '{scan.get('name')}'...")
        res = push_to_dashboard(ingest_url, {
            "scanId": f"kali-{scan_id}",
            "scanName": scan.get("name") or f"Nessus Scan {scan_id}",
            "target": str(target),
            "scanner": "Kali VM \xB7 Nessus Essentials",
            "policy": info.get("policy") or "Network Scan",
            "source": "kali-bridge",
            "findings": findings,
        })
        print(f"[synced] {scan.get('name')} -> +{res.get('added')} new, {res.get('updated')} updated")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nessus-token", required=True, help="Value of X-Cookie token from Nessus UI")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL, help="Override dashboard /api/ingest URL")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds")
    parser.add_argument("--once", action="store_true", help="Sync once and exit")
    args = parser.parse_args()

    print(f"Watching Nessus Essentials ({NESSUS_URL}) -> {args.ingest_url}")
    while True:
        try:
            sync_once(args.ingest_url, args.nessus_token)
        except Exception as exc:
            print(f"[error] {exc}")
        if args.once:
            break
        time.sleep(max(10, args.interval))


if __name__ == "__main__":
    main()
`;
}
function buildCurlTestCommand(ingestUrl, ingestToken) {
  const payload = JSON.stringify({
    scanId: "kali-curl-check",
    scanName: "Kali VM Curl Check",
    target: "192.168.146.132",
    findings: [
      {
        pluginId: "99901",
        pluginName: "Apache Test Critical Finding from Kali Terminal",
        severity: "Critical",
        cvssScore: 9.8,
        host: "192.168.146.132",
        port: 443,
        protocol: "tcp",
        service: "www",
        cves: ["CVE-2024-38476"],
        exploitAvailable: true
      }
    ]
  });
  return `curl -X POST "${ingestUrl}" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${ingestToken}" \\
  -d '${payload}'`;
}
export {
  buildCurlTestCommand,
  buildDevToolsExtractorScript,
  buildPythonBridgeScript
};
