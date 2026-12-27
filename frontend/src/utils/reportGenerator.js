import { jsPDF } from "jspdf";
import autoTable from "jspdf-autotable";
import { SEVERITY_ORDER } from "../types/nessus";
const DEFAULT_REPORT_OPTIONS = {
  detailLevel: "summary",
  title: "Vulnerability Assessment & Remediation Report",
  organization: "",
  preparedBy: "",
  targetEnv: "Production / Lab Infrastructure",
  classification: "Confidential",
  severityScope: "all",
  includeExecutiveSummary: true,
  includeScanScope: true,
  includeSeverityBreakdown: true,
  includeDetailedFindings: true,
  includePlaybooks: true,
  includeFullInventory: true
};
function escapeHtml(value) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function safeFilename(base, ext) {
  const cleaned = base.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 56);
  return `${cleaned || "nessuspulse-report"}.${ext}`;
}
function getRiskImpactExplanation(f) {
  if (f.playbook?.attackImpact) return f.playbook.attackImpact;
  const serviceLabel = f.service && f.service !== "unknown" ? `${f.service} service` : "affected component";
  if (f.severity === "Critical") {
    return f.exploitAvailable ? `Critical severity with publicly known exploit code. An attacker reaching ${f.host}${f.port > 0 ? `:${f.port}` : ""} could compromise the ${serviceLabel}, execute arbitrary code, or gain unauthorized administrative control.` : `Critical severity flaw affecting the ${serviceLabel} on ${f.host}. Exploitation may lead to full system compromise, severe data exposure, or lateral movement across connected hosts.`;
  }
  if (f.severity === "High") {
    return f.exploitAvailable ? `High severity issue with known exploit availability. Successful exploitation against the ${serviceLabel} can expose sensitive data, escalate privileges, or disrupt availability.` : `High severity weakness that significantly increases attack surface on ${f.host} and could allow unauthorized access, privilege escalation, or service disruption.`;
  }
  if (f.severity === "Medium") {
    return `Medium severity weakness on the ${serviceLabel}. While typically requiring specific conditions or chaining with other flaws, it can expose configuration details or weaken defense-in-depth controls.`;
  }
  if (f.severity === "Low") {
    return `Low severity finding representing a minor hardening gap or information disclosure on ${f.host}. Addressing it reduces reconnaissance value for attackers.`;
  }
  return `Informational observation documenting detected service, banner, or configuration details on ${f.host}. Review to confirm the exposed service matches expected baseline inventory.`;
}
function getVerificationGuidance(f) {
  if (f.playbook?.verificationCommands?.length) {
    return f.playbook.verificationCommands.map((v) => `${v.label}: ${v.command}`).join(" | ");
  }
  const target = `${f.host}${f.port > 0 ? `:${f.port}` : ""}`;
  return `After applying the fix on ${target}, re-run the Nessus scan targeting Plugin ID ${f.pluginId} to confirm the finding no longer appears. Upload the follow-up scan to Scan Diff to verify closure.`;
}
function buildReportData(findings, options) {
  const now = /* @__PURE__ */ new Date();
  const filteredFindings = findings.filter((f) => {
    if (options.severityScope === "critical-high") {
      return f.severity === "Critical" || f.severity === "High";
    }
    if (options.severityScope === "critical-high-medium") {
      return f.severity === "Critical" || f.severity === "High" || f.severity === "Medium";
    }
    return true;
  }).sort((a, b) => {
    const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (diff !== 0) return diff;
    return b.cvssScore - a.cvssScore;
  });
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  const hostSet = /* @__PURE__ */ new Set();
  let openCount = 0;
  let resolvedCount = 0;
  let inProgressCount = 0;
  let acceptedCount = 0;
  let exploitableCount = 0;
  let totalCvss = 0;
  let openCvss = 0;
  for (const f of filteredFindings) {
    counts[f.severity] += 1;
    hostSet.add(f.host);
    totalCvss += f.cvssScore;
    if (f.status === "Resolved") {
      resolvedCount += 1;
    } else if (f.status === "Accepted") {
      acceptedCount += 1;
    } else {
      openCvss += f.cvssScore;
      if (f.status === "In Progress") inProgressCount += 1;
      else openCount += 1;
    }
    if (f.exploitAvailable && f.status !== "Resolved") exploitableCount += 1;
  }
  let riskRating = "Low";
  if (counts.Critical > 0) riskRating = "Critical";
  else if (counts.High > 0) riskRating = "High";
  else if (counts.Medium > 0) riskRating = "Medium";
  const detailedFindings = options.detailLevel === "full" ? filteredFindings : filteredFindings.filter((f) => f.severity === "Critical" || f.severity === "High");
  const playbooks = filteredFindings.filter((f) => Boolean(f.playbook));
  return {
    generatedAt: now.toLocaleString(),
    generatedDateLabel: now.toLocaleDateString("en-US", {
      year: "numeric",
      month: "long",
      day: "numeric"
    }),
    dateSlug: now.toISOString().slice(0, 10),
    filteredFindings,
    detailedFindings,
    playbooks,
    counts,
    uniqueHosts: Array.from(hostSet),
    openCount,
    resolvedCount,
    inProgressCount,
    acceptedCount,
    exploitableCount,
    totalCvss: Number(totalCvss.toFixed(1)),
    openCvss: Number(openCvss.toFixed(1)),
    riskRating
  };
}
function severityRgb(sev) {
  if (sev === "Critical") return [185, 28, 28];
  if (sev === "High") return [194, 65, 12];
  if (sev === "Medium") return [180, 83, 9];
  if (sev === "Low") return [29, 78, 216];
  return [71, 85, 105];
}
function severityHex(sev) {
  if (sev === "Critical") return "#B91C1C";
  if (sev === "High") return "#C2410C";
  if (sev === "Medium") return "#B45309";
  if (sev === "Low") return "#1D4ED8";
  return "#475569";
}
function getLastAutoTableY(doc, fallback) {
  const maybe = doc.lastAutoTable;
  return typeof maybe?.finalY === "number" ? maybe.finalY : fallback;
}
function formatDateSafe(iso) {
  if (!iso) return "\u2014";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}
function generatePdfReport(scans, findings, options) {
  const data = buildReportData(findings, options);
  const isFull = options.detailLevel === "full";
  const doc = new jsPDF({ orientation: "portrait", unit: "mm", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 14;
  const contentWidth = pageWidth - margin * 2;
  let y = 14;
  const ensureSpace = (needed) => {
    if (y + needed > pageHeight - 18) {
      doc.addPage();
      y = 18;
    }
  };
  const writeWrappedBlock = (label, text, mono = false) => {
    if (!text) return;
    const cleanText = text.replace(/\r\n/g, "\n").trim();
    if (!cleanText) return;
    ensureSpace(12);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8);
    doc.setTextColor(30, 41, 59);
    doc.text(label, margin + 2, y);
    y += 3.8;
    doc.setFont(mono ? "courier" : "normal", "normal");
    doc.setFontSize(mono ? 7.2 : 8);
    doc.setTextColor(mono ? 30 : 51, mono ? 41 : 65, mono ? 59 : 85);
    const lines = doc.splitTextToSize(cleanText, contentWidth - (mono ? 8 : 4));
    const lineHeight = mono ? 3.3 : 3.7;
    const chunkSize = 1;
    for (let i = 0; i < lines.length; i += chunkSize) {
      if (y + lineHeight + 2 > pageHeight - 16) {
        doc.addPage();
        y = 18;
      }
      if (mono) {
        doc.setFillColor(241, 245, 249);
        doc.rect(margin + 2, y - 2.6, contentWidth - 4, lineHeight + 0.6, "F");
      }
      doc.text(lines[i], margin + (mono ? 4 : 2), y);
      y += lineHeight;
    }
    y += 2.2;
  };
  const sectionTitle = (num, text) => {
    ensureSpace(14);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(`${num}. ${text}`, margin, y);
    y += 2.2;
    doc.setDrawColor(220, 38, 38);
    doc.setLineWidth(0.5);
    doc.line(margin, y, margin + 22, y);
    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.25);
    doc.line(margin + 22, y, pageWidth - margin, y);
    y += 6;
  };
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 40, "F");
  doc.setFillColor(220, 38, 38);
  doc.rect(0, 40, pageWidth, 1.5, "F");
  doc.setTextColor(248, 250, 252);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8.5);
  doc.text(
    `NESSUSPULSE  |  ${options.classification.toUpperCase()}  |  ${isFull ? "FULL DETAILED REPORT" : "SUMMARISED REPORT"}`,
    margin,
    12
  );
  doc.setFontSize(16.5);
  const titleLines = doc.splitTextToSize(options.title || "Vulnerability Assessment Report", contentWidth);
  doc.text(titleLines[0] || "Vulnerability Assessment Report", margin, 22);
  if (titleLines[1]) {
    doc.setFontSize(12.5);
    doc.text(titleLines[1], margin, 28);
  }
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8.5);
  doc.setTextColor(203, 213, 225);
  doc.text(
    `Generated ${data.generatedAt}  |  ${isFull ? "Complete Technical Breakdown of All Findings" : "Executive Summary & Remediation Overview"}`,
    margin,
    35
  );
  y = 48;
  const metaRows = [
    ["Organization / Client", options.organization || "Not specified", "Overall Risk Rating", data.riskRating.toUpperCase()],
    ["Prepared By", options.preparedBy || "Security Engineering", "Report Date", data.generatedDateLabel],
    ["Target Environment", options.targetEnv || "Not specified", "Report Mode", isFull ? "Full Detailed (All Findings)" : "Summarised Report"],
    ["Scope Coverage", `${scans.length} scan(s) \xB7 ${data.uniqueHosts.length} host(s)`, "Findings Included", String(data.filteredFindings.length)]
  ];
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    styles: {
      fontSize: 8.2,
      cellPadding: 2.3,
      lineColor: [226, 232, 240],
      lineWidth: 0.25,
      textColor: [30, 41, 59]
    },
    columnStyles: {
      0: { fontStyle: "bold", fillColor: [248, 250, 252], cellWidth: 38 },
      1: { cellWidth: 53 },
      2: { fontStyle: "bold", fillColor: [248, 250, 252], cellWidth: 38 },
      3: { cellWidth: 53 }
    },
    body: metaRows
  });
  y = getLastAutoTableY(doc, y + 26) + 8;
  let sectionNum = 1;
  if (options.includeExecutiveSummary) {
    sectionTitle(String(sectionNum++), "Executive Summary");
    const summaryParagraph = `This ${isFull ? "full detailed" : "summarised"} report documents ${data.filteredFindings.length} vulnerability finding(s) across ${data.uniqueHosts.length} host(s) collected from ${scans.length} Nessus scan(s). The overall residual risk posture is rated ${data.riskRating.toUpperCase()} with ${data.counts.Critical} Critical, ${data.counts.High} High, ${data.counts.Medium} Medium, ${data.counts.Low} Low, and ${data.counts.Info} Info findings. ${data.exploitableCount} open finding(s) have known public exploits. Current remediation status: ${data.resolvedCount} resolved, ${data.inProgressCount} in progress, ${data.openCount} open, and ${data.acceptedCount} accepted.`;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9.2);
    doc.setTextColor(51, 65, 85);
    const wrapped = doc.splitTextToSize(summaryParagraph, contentWidth);
    doc.text(wrapped, margin, y);
    y += wrapped.length * 4.4 + 4;
    const kpis = [
      { label: "Total Findings", value: String(data.filteredFindings.length), color: [15, 23, 42] },
      { label: "Critical", value: String(data.counts.Critical), color: [185, 28, 28] },
      { label: "High", value: String(data.counts.High), color: [194, 65, 12] },
      { label: "Open CVSS Sum", value: data.openCvss.toFixed(1), color: [15, 23, 42] },
      { label: "Resolved", value: String(data.resolvedCount), color: [22, 163, 74] }
    ];
    const gap = 3;
    const boxW = (contentWidth - gap * (kpis.length - 1)) / kpis.length;
    ensureSpace(20);
    kpis.forEach((k, idx) => {
      const bx = margin + idx * (boxW + gap);
      doc.setFillColor(248, 250, 252);
      doc.setDrawColor(226, 232, 240);
      doc.setLineWidth(0.3);
      doc.roundedRect(bx, y, boxW, 16, 1.5, 1.5, "FD");
      doc.setFont("helvetica", "normal");
      doc.setFontSize(7.5);
      doc.setTextColor(100, 116, 139);
      doc.text(k.label, bx + 3, y + 5.5);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(k.color[0], k.color[1], k.color[2]);
      doc.text(k.value, bx + 3, y + 12.5);
    });
    y += 23;
  }
  if (options.includeSeverityBreakdown) {
    sectionTitle(String(sectionNum++), "Severity Distribution");
    const maxVal = Math.max(1, ...Object.values(data.counts));
    const sevs = ["Critical", "High", "Medium", "Low", "Info"];
    ensureSpace(sevs.length * 7.5 + 4);
    for (const sev of sevs) {
      const val = data.counts[sev];
      const pct = data.filteredFindings.length > 0 ? Math.round(val / data.filteredFindings.length * 100) : 0;
      const barMaxW = contentWidth - 52;
      const barW = val > 0 ? Math.max(2, val / maxVal * barMaxW) : 0;
      const [r, g, b] = severityRgb(sev);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(8.5);
      doc.setTextColor(r, g, b);
      doc.text(sev, margin, y + 3.8);
      doc.setFillColor(241, 245, 249);
      doc.roundedRect(margin + 22, y + 0.5, barMaxW, 4.2, 0.8, 0.8, "F");
      if (barW > 0) {
        doc.setFillColor(r, g, b);
        doc.roundedRect(margin + 22, y + 0.5, barW, 4.2, 0.8, 0.8, "F");
      }
      doc.setFont("helvetica", "normal");
      doc.setTextColor(51, 65, 85);
      doc.text(`${val} (${pct}%)`, margin + 22 + barMaxW + 4, y + 3.8);
      y += 6.8;
    }
    y += 4;
  }
  if (options.includeScanScope && scans.length > 0) {
    sectionTitle(String(sectionNum++), "Assessment Scope & Imported Scans");
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      head: [["Scan Name", "Target(s)", "Policy", "Completed", "Findings"]],
      body: scans.map((s) => [
        s.name,
        s.target,
        s.policy || "Standard",
        new Date(s.completedAt).toLocaleDateString(),
        String(s.findingCount)
      ]),
      styles: { fontSize: 8, cellPadding: 2.2, textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255], fontStyle: "bold" },
      alternateRowStyles: { fillColor: [248, 250, 252] },
      columnStyles: { 4: { halign: "right" } }
    });
    y = getLastAutoTableY(doc, y + 20) + 8;
  }
  if ((options.includeDetailedFindings || isFull) && data.detailedFindings.length > 0) {
    sectionTitle(
      String(sectionNum++),
      isFull ? `Detailed Vulnerability Analysis \u2014 All Findings (${data.detailedFindings.length})` : "Key Critical & High Findings"
    );
    data.detailedFindings.forEach((f, idx) => {
      ensureSpace(isFull ? 44 : 28);
      const [r, g, b] = severityRgb(f.severity);
      doc.setFillColor(248, 250, 252);
      doc.setDrawColor(203, 213, 225);
      doc.setLineWidth(0.3);
      doc.rect(margin, y, contentWidth, 8.5, "FD");
      doc.setFillColor(r, g, b);
      doc.rect(margin, y, 2.2, 8.5, "F");
      doc.setFont("helvetica", "bold");
      doc.setFontSize(8.8);
      doc.setTextColor(15, 23, 42);
      const prefix = isFull ? `${idx + 1}. ` : "";
      const heading = doc.splitTextToSize(
        `${prefix}[${f.severity.toUpperCase()} \xB7 CVSS ${f.cvssScore.toFixed(1)}] ${f.pluginName}`,
        contentWidth - 8
      );
      doc.text(heading[0], margin + 4, y + 5.5);
      y += 10.5;
      if (isFull) {
        autoTable(doc, {
          startY: y,
          margin: { left: margin, right: margin },
          theme: "grid",
          styles: {
            fontSize: 7.4,
            cellPadding: 1.8,
            lineColor: [226, 232, 240],
            lineWidth: 0.2,
            textColor: [30, 41, 59]
          },
          columnStyles: {
            0: { fontStyle: "bold", fillColor: [248, 250, 252], cellWidth: 28 },
            1: { cellWidth: 63 },
            2: { fontStyle: "bold", fillColor: [248, 250, 252], cellWidth: 28 },
            3: { cellWidth: 63 }
          },
          body: [
            ["Host / Endpoint", `${f.host}${f.hostname ? ` (${f.hostname})` : ""}${f.port > 0 ? `:${f.port}/${f.protocol}` : ""}`, "Plugin ID / Family", `${f.pluginId} \xB7 ${f.family || "General"}`],
            ["Service", f.service || "\u2014", "Severity / CVSS", `${f.severity} (${f.cvssScore.toFixed(1)})${f.cvssVector ? ` \xB7 ${f.cvssVector}` : ""}`],
            ["CVE Identifiers", f.cves.length > 0 ? f.cves.join(", ") : "None listed", "Exploit Available", f.exploitAvailable ? "Yes (Public exploit known)" : "No / Not reported"],
            ["Status", f.status, "Source Scan", f.scanName || "Imported Scan"],
            ["First Seen", formatDateSafe(f.firstSeen), "Last Seen", formatDateSafe(f.lastSeen)]
          ]
        });
        y = getLastAutoTableY(doc, y + 20) + 3.5;
        writeWrappedBlock("Synopsis:", f.synopsis || `${f.severity} finding reported by plugin ${f.pluginId}.`);
        writeWrappedBlock("Detailed Technical Description:", f.description);
        writeWrappedBlock("Risk & Business Impact:", getRiskImpactExplanation(f));
        if (f.pluginOutput) {
          writeWrappedBlock("Scanner Evidence / Plugin Output:", f.pluginOutput, true);
        }
        writeWrappedBlock(
          "Recommended Remediation & Mitigation:",
          f.solution || "Apply vendor patches or compensating controls and verify with a follow-up scan."
        );
        if (f.playbook) {
          writeWrappedBlock(
            `Playbook Summary (${f.playbook.targetOs} \xB7 ${f.playbook.patchMethod} \xB7 Est. Downtime: ${f.playbook.estimatedDowntime}):`,
            f.playbook.steps.map((s, si) => `${si + 1}. ${s.title}: ${s.command}
   ${s.explanation}`).join("\n")
          );
          if (f.playbook.rollbackSteps.length > 0) {
            writeWrappedBlock("Rollback Plan:", f.playbook.rollbackSteps.map((st, si) => `${si + 1}. ${st}`).join(" | "));
          }
        }
        writeWrappedBlock("Verification / Re-Scan Guidance:", getVerificationGuidance(f));
        doc.setDrawColor(226, 232, 240);
        doc.setLineWidth(0.35);
        doc.line(margin, y, pageWidth - margin, y);
        y += 5;
      } else {
        doc.setFont("helvetica", "normal");
        doc.setFontSize(8);
        doc.setTextColor(71, 85, 105);
        const meta = [
          `Host: ${f.host}${f.port > 0 ? `:${f.port}/${f.protocol}` : ""}`,
          `Plugin ID: ${f.pluginId}`,
          `Status: ${f.status}`,
          f.cves.length > 0 ? `CVE: ${f.cves.join(", ")}` : null,
          f.exploitAvailable ? "Exploit: Available" : null
        ].filter(Boolean).join("  |  ");
        doc.text(doc.splitTextToSize(meta, contentWidth), margin, y);
        y += 4.8;
        if (f.synopsis) writeWrappedBlock("Synopsis:", f.synopsis);
        if (f.solution) writeWrappedBlock("Recommended Remediation:", f.solution);
        y += 2;
      }
    });
    y += 2;
  }
  if (options.includePlaybooks && data.playbooks.length > 0 && !isFull) {
    sectionTitle(String(sectionNum++), "Generated Patch Playbooks & Verification Steps");
    for (const f of data.playbooks) {
      const pb = f.playbook;
      ensureSpace(30);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(doc.splitTextToSize(`${f.pluginName} (${f.host})`, contentWidth), margin, y);
      y += 4.5;
      doc.setFont("helvetica", "normal");
      doc.setFontSize(8);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `Target OS: ${pb.targetOs}  |  Method: ${pb.patchMethod}  |  Estimated Downtime: ${pb.estimatedDowntime}`,
        margin,
        y
      );
      y += 4.5;
      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        head: [["#", "Step", "Command", "Notes"]],
        body: pb.steps.map((s, idx) => [String(idx + 1), s.title, s.command, s.explanation]),
        styles: { fontSize: 7.5, cellPadding: 2, textColor: [30, 41, 59], overflow: "linebreak" },
        headStyles: { fillColor: [30, 41, 59], textColor: [255, 255, 255] },
        columnStyles: {
          0: { cellWidth: 8, halign: "center" },
          1: { cellWidth: 34, fontStyle: "bold" },
          2: { cellWidth: 74, font: "courier" }
        }
      });
      y = getLastAutoTableY(doc, y + 16) + 4;
    }
  }
  if (options.includeFullInventory && data.filteredFindings.length > 0) {
    sectionTitle(String(sectionNum++), "Complete Findings Register");
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      head: [["Severity", "CVSS", "Finding Title", "Host:Port", "CVE(s)", "Status"]],
      body: data.filteredFindings.map((f) => [
        f.severity,
        f.cvssScore.toFixed(1),
        f.pluginName,
        `${f.host}${f.port > 0 ? `:${f.port}` : ""}`,
        f.cves.slice(0, 2).join(", ") || "\u2014",
        f.status
      ]),
      styles: { fontSize: 7.5, cellPadding: 2, textColor: [30, 41, 59], overflow: "linebreak" },
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255], fontStyle: "bold" },
      alternateRowStyles: { fillColor: [248, 250, 252] },
      columnStyles: {
        0: { cellWidth: 18, fontStyle: "bold" },
        1: { cellWidth: 12, halign: "right" },
        3: { cellWidth: 32, font: "courier" },
        4: { cellWidth: 28, font: "courier" },
        5: { cellWidth: 20 }
      },
      didParseCell: (hookData) => {
        if (hookData.section === "body" && hookData.column.index === 0) {
          const sev = String(hookData.cell.raw);
          hookData.cell.styles.textColor = severityRgb(sev);
        }
      }
    });
    y = getLastAutoTableY(doc, y + 20) + 10;
  }
  ensureSpace(26);
  doc.setDrawColor(203, 213, 225);
  doc.setLineWidth(0.3);
  doc.line(margin, y, margin + 78, y);
  doc.line(pageWidth - margin - 78, y, pageWidth - margin, y);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  doc.text(`Prepared By: ${options.preparedBy || "Security Assessor"}`, margin, y + 4.5);
  doc.text(`Reviewed / Accepted By: ${options.organization || "Client Representative"}`, pageWidth - margin - 78, y + 4.5);
  doc.text(`Date: ${data.generatedDateLabel}`, margin, y + 8.5);
  doc.text("Date: ______________________", pageWidth - margin - 78, y + 8.5);
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(148, 163, 184);
    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.2);
    doc.line(margin, pageHeight - 11, pageWidth - margin, pageHeight - 11);
    doc.text(
      `${options.title}  \xB7  ${isFull ? "Full Detailed" : "Summarised"}  \xB7  ${options.classification}`,
      margin,
      pageHeight - 6.5
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 6.5, { align: "right" });
  }
  const modeSlug = isFull ? "full-detailed" : "summary";
  const filename = safeFilename(`${options.title}-${modeSlug}-${data.dateSlug}`, "pdf");
  doc.save(filename);
  return filename;
}
function generateHtmlReport(scans, findings, options) {
  const data = buildReportData(findings, options);
  const isFull = options.detailLevel === "full";
  const maxVal = Math.max(1, ...Object.values(data.counts));
  const sevs = ["Critical", "High", "Medium", "Low", "Info"];
  let sectionNum = 1;
  const execHtml = options.includeExecutiveSummary ? `<section>
        <h2>${sectionNum++}. Executive Summary</h2>
        <p>This ${isFull ? "<strong>full detailed</strong>" : "<strong>summarised</strong>"} report documents <strong>${data.filteredFindings.length}</strong> vulnerability finding(s) across <strong>${data.uniqueHosts.length}</strong> host(s) from <strong>${scans.length}</strong> Nessus scan(s). Overall risk posture is rated <strong style="color:${severityHex(data.riskRating)}">${escapeHtml(data.riskRating.toUpperCase())}</strong>, with <strong>${data.counts.Critical}</strong> Critical, <strong>${data.counts.High}</strong> High, <strong>${data.counts.Medium}</strong> Medium, <strong>${data.counts.Low}</strong> Low, and <strong>${data.counts.Info}</strong> Info findings. <strong>${data.exploitableCount}</strong> open finding(s) have known exploits.</p>
        <div class="kpi-grid">
          <div class="kpi"><span>Total Findings</span><strong>${data.filteredFindings.length}</strong></div>
          <div class="kpi"><span>Critical</span><strong style="color:#B91C1C">${data.counts.Critical}</strong></div>
          <div class="kpi"><span>High</span><strong style="color:#C2410C">${data.counts.High}</strong></div>
          <div class="kpi"><span>Open CVSS Sum</span><strong>${data.openCvss.toFixed(1)}</strong></div>
          <div class="kpi"><span>Resolved</span><strong style="color:#16A34A">${data.resolvedCount}</strong></div>
        </div>
      </section>` : "";
  const breakdownHtml = options.includeSeverityBreakdown ? `<section>
        <h2>${sectionNum++}. Severity Distribution</h2>
        <div class="bars">
          ${sevs.map((sev) => {
    const val = data.counts[sev];
    const pct = data.filteredFindings.length > 0 ? Math.round(val / data.filteredFindings.length * 100) : 0;
    const widthPct = val > 0 ? Math.max(2, Math.round(val / maxVal * 100)) : 0;
    return `<div class="bar-row">
                <span class="bar-label" style="color:${severityHex(sev)}">${sev}</span>
                <div class="bar-track"><div class="bar-fill" style="width:${widthPct}%;background:${severityHex(sev)}"></div></div>
                <span class="bar-val">${val} (${pct}%)</span>
              </div>`;
  }).join("")}
        </div>
      </section>` : "";
  const scopeHtml = options.includeScanScope && scans.length > 0 ? `<section>
          <h2>${sectionNum++}. Assessment Scope &amp; Imported Scans</h2>
          <table>
            <thead><tr><th>Scan Name</th><th>Target(s)</th><th>Policy</th><th>Completed</th><th class="num">Findings</th></tr></thead>
            <tbody>
              ${scans.map(
    (s) => `<tr><td><strong>${escapeHtml(s.name)}</strong></td><td class="mono">${escapeHtml(s.target)}</td><td>${escapeHtml(s.policy || "Standard")}</td><td>${escapeHtml(new Date(s.completedAt).toLocaleDateString())}</td><td class="num mono">${s.findingCount}</td></tr>`
  ).join("")}
            </tbody>
          </table>
        </section>` : "";
  const detailedHtml = (options.includeDetailedFindings || isFull) && data.detailedFindings.length > 0 ? `<section>
          <h2>${sectionNum++}. ${isFull ? `Detailed Vulnerability Analysis \u2014 All Findings (${data.detailedFindings.length})` : "Key Critical & High Findings"}</h2>
          ${data.detailedFindings.map((f, idx) => {
    if (!isFull) {
      return `<article class="finding-card" style="border-left:4px solid ${severityHex(f.severity)}">
                  <div class="finding-head">
                    <strong style="color:${severityHex(f.severity)}">${escapeHtml(f.severity.toUpperCase())} \xB7 CVSS ${f.cvssScore.toFixed(1)}</strong>
                    <span class="mono muted">${escapeHtml(f.host)}${f.port > 0 ? `:${f.port}/${escapeHtml(f.protocol)}` : ""} \xB7 Status: ${escapeHtml(f.status)}</span>
                  </div>
                  <h3>${escapeHtml(f.pluginName)}</h3>
                  <p class="meta-line">Plugin ID: <span class="mono">${escapeHtml(f.pluginId)}</span>${f.cves.length ? ` \xB7 CVEs: <span class="mono">${escapeHtml(f.cves.join(", "))}</span>` : ""}${f.exploitAvailable ? " \xB7 <strong>Public Exploit Available</strong>" : ""}</p>
                  ${f.synopsis ? `<p><strong>Synopsis:</strong> ${escapeHtml(f.synopsis)}</p>` : ""}
                  ${f.solution ? `<p><strong>Recommended Remediation:</strong> ${escapeHtml(f.solution)}</p>` : ""}
                </article>`;
    }
    const pb = f.playbook;
    return `<article class="finding-card" style="border-left:4px solid ${severityHex(f.severity)}">
                <div class="finding-head">
                  <strong style="color:${severityHex(f.severity)}">#${idx + 1} \xB7 ${escapeHtml(f.severity.toUpperCase())} \xB7 CVSS ${f.cvssScore.toFixed(1)}</strong>
                  <span class="mono muted">${escapeHtml(f.status)}</span>
                </div>
                <h3>${escapeHtml(f.pluginName)}</h3>
                <table class="mini-meta">
                  <tbody>
                    <tr><th>Host / Endpoint</th><td class="mono">${escapeHtml(f.host)}${f.hostname ? ` (${escapeHtml(f.hostname)})` : ""}${f.port > 0 ? `:${f.port}/${escapeHtml(f.protocol)}` : ""}</td><th>Plugin ID / Family</th><td>${escapeHtml(f.pluginId)} \xB7 ${escapeHtml(f.family || "General")}</td></tr>
                    <tr><th>Service</th><td>${escapeHtml(f.service || "\u2014")}</td><th>CVSS Vector</th><td class="mono">${escapeHtml(f.cvssVector || "Not provided")}</td></tr>
                    <tr><th>CVE Identifiers</th><td class="mono">${escapeHtml(f.cves.length ? f.cves.join(", ") : "None listed")}</td><th>Public Exploit</th><td>${f.exploitAvailable ? "<strong>Yes \u2014 Exploit Available</strong>" : "No / Not reported"}</td></tr>
                    <tr><th>Source Scan</th><td>${escapeHtml(f.scanName || "Imported Scan")}</td><th>First / Last Seen</th><td>${escapeHtml(formatDateSafe(f.firstSeen))} \u2192 ${escapeHtml(formatDateSafe(f.lastSeen))}</td></tr>
                  </tbody>
                </table>
                <div class="detail-block"><strong>Synopsis:</strong><p>${escapeHtml(f.synopsis || `${f.severity} finding reported by plugin ${f.pluginId}.`)}</p></div>
                ${f.description ? `<div class="detail-block"><strong>Detailed Technical Description:</strong><p>${escapeHtml(f.description)}</p></div>` : ""}
                <div class="detail-block"><strong>Risk &amp; Business Impact:</strong><p>${escapeHtml(getRiskImpactExplanation(f))}</p></div>
                ${f.pluginOutput ? `<div class="detail-block"><strong>Scanner Evidence / Plugin Output:</strong><pre>${escapeHtml(f.pluginOutput)}</pre></div>` : ""}
                <div class="detail-block"><strong>Recommended Remediation &amp; Mitigation:</strong><p>${escapeHtml(f.solution)}</p></div>
                ${pb ? `<div class="detail-block">
                        <strong>Actionable Patch Playbook (${escapeHtml(pb.targetOs)} \xB7 ${escapeHtml(pb.patchMethod)} \xB7 Est. Downtime: ${escapeHtml(pb.estimatedDowntime)}):</strong>
                        <ol class="steps">${pb.steps.map((s) => `<li><strong>${escapeHtml(s.title)}:</strong> ${escapeHtml(s.explanation)}<pre>${escapeHtml(s.command)}</pre></li>`).join("")}</ol>
                        ${pb.rollbackSteps.length ? `<p><strong>Rollback Plan:</strong> ${pb.rollbackSteps.map((r) => escapeHtml(r)).join(" \u2192 ")}</p>` : ""}
                      </div>` : ""}
                <div class="detail-block"><strong>Verification / Re-Scan Guidance:</strong><p>${escapeHtml(getVerificationGuidance(f))}</p></div>
              </article>`;
  }).join("")}
        </section>` : "";
  const playbooksHtml = options.includePlaybooks && data.playbooks.length > 0 && !isFull ? `<section>
          <h2>${sectionNum++}. Generated Patch Playbooks &amp; Verification</h2>
          ${data.playbooks.map((f) => {
    const pb = f.playbook;
    return `<article class="finding-card">
                <h3>${escapeHtml(f.pluginName)} <span class="mono muted">(${escapeHtml(f.host)})</span></h3>
                <p class="meta-line">Target OS: <strong>${escapeHtml(pb.targetOs)}</strong> \xB7 Patch Method: <strong>${escapeHtml(pb.patchMethod)}</strong> \xB7 Est. Downtime: <strong>${escapeHtml(pb.estimatedDowntime)}</strong></p>
                <ol class="steps">
                  ${pb.steps.map(
      (s) => `<li><strong>${escapeHtml(s.title)}:</strong> ${escapeHtml(s.explanation)}<pre>${escapeHtml(s.command)}</pre></li>`
    ).join("")}
                </ol>
                ${pb.rollbackSteps.length ? `<p><strong>Rollback Plan:</strong> ${pb.rollbackSteps.map((r) => escapeHtml(r)).join(" \u2192 ")}</p>` : ""}
              </article>`;
  }).join("")}
        </section>` : "";
  const inventoryHtml = options.includeFullInventory && data.filteredFindings.length > 0 ? `<section>
          <h2>${sectionNum++}. Complete Findings Register</h2>
          <table>
            <thead><tr><th>Severity</th><th class="num">CVSS</th><th>Finding Title</th><th>Host:Port</th><th>CVE(s)</th><th>Status</th></tr></thead>
            <tbody>
              ${data.filteredFindings.map(
    (f) => `<tr><td style="color:${severityHex(f.severity)};font-weight:700">${escapeHtml(f.severity)}</td><td class="num mono">${f.cvssScore.toFixed(1)}</td><td><strong>${escapeHtml(f.pluginName)}</strong></td><td class="mono">${escapeHtml(f.host)}${f.port > 0 ? `:${f.port}` : ""}</td><td class="mono">${escapeHtml(f.cves.slice(0, 3).join(", ") || "\u2014")}</td><td>${escapeHtml(f.status)}</td></tr>`
  ).join("")}
            </tbody>
          </table>
        </section>` : "";
  const content = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(options.title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f1f5f9; line-height: 1.5; }
    .toolbar { max-width: 980px; margin: 16px auto 0; display: flex; justify-content: flex-end; gap: 8px; padding: 0 16px; }
    .print-btn { background: #dc2626; color: #fff; border: 0; border-radius: 6px; padding: 8px 16px; font-size: 13px; font-weight: 600; cursor: pointer; }
    .sheet { max-width: 980px; margin: 12px auto 32px; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; overflow: hidden; }
    header { background: #0f172a; color: #f8fafc; padding: 28px 32px; border-bottom: 4px solid #dc2626; }
    .eyebrow { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #cbd5e1; font-weight: 700; }
    header h1 { margin: 6px 0 4px; font-size: 24px; line-height: 1.25; }
    header p { margin: 0; font-size: 12px; color: #cbd5e1; }
    .content { padding: 28px 32px; }
    .meta-table { margin-bottom: 24px; }
    .mini-meta { margin: 10px 0 12px; font-size: 11.5px; }
    .mini-meta th { background: #f8fafc; color: #334155; width: 17%; padding: 5px 7px; }
    .mini-meta td { padding: 5px 7px; }
    section { margin-bottom: 28px; }
    h2 { font-size: 16px; margin: 0 0 12px; padding-bottom: 6px; border-bottom: 1px solid #cbd5e1; color: #0f172a; }
    h3 { font-size: 14px; margin: 6px 0; color: #0f172a; }
    p { font-size: 12.8px; margin: 4px 0; color: #334155; }
    .muted { color: #64748b; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-top: 14px; }
    .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; }
    .kpi span { display: block; font-size: 11px; color: #64748b; }
    .kpi strong { display: block; font-size: 20px; margin-top: 2px; font-variant-numeric: tabular-nums; }
    .bars { display: flex; flex-direction: column; gap: 8px; }
    .bar-row { display: grid; grid-template-columns: 72px 1fr 78px; align-items: center; gap: 10px; font-size: 12px; }
    .bar-label { font-weight: 700; }
    .bar-track { height: 10px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .bar-val { text-align: right; font-variant-numeric: tabular-nums; color: #475569; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border: 1px solid #e2e8f0; padding: 7px 9px; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: #fff; font-weight: 600; }
    .meta-table th { background: #f8fafc; color: #0f172a; width: 18%; }
    tbody tr:nth-child(even) { background: #f8fafc; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .finding-card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 16px; margin-bottom: 14px; break-inside: avoid; }
    .finding-head { display: flex; justify-content: space-between; gap: 12px; font-size: 12px; flex-wrap: wrap; }
    .detail-block { margin-top: 9px; font-size: 12.5px; }
    .detail-block strong { color: #0f172a; font-size: 12px; }
    .meta-line { font-size: 12px; color: #475569; }
    .steps { padding-left: 18px; margin: 8px 0; font-size: 12px; }
    .steps li { margin-bottom: 8px; }
    pre { margin: 4px 0 0; padding: 8px 10px; background: #0f172a; color: #e2e8f0; border-radius: 4px; font-size: 11px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
    .signoff { display: grid; grid-template-columns: 1fr 1fr; gap: 48px; margin-top: 32px; padding-top: 12px; break-inside: avoid; }
    .sign-line { border-top: 1px solid #94a3b8; padding-top: 6px; font-size: 12px; color: #475569; }
    footer { padding: 12px 32px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
    @media print {
      body { background: #fff; }
      .toolbar { display: none; }
      .sheet { border: 0; margin: 0; max-width: none; border-radius: 0; }
      header { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    }
  </style>
</head>
<body>
  <div class="toolbar">
    <button type="button" class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>
  <div class="sheet">
    <header>
      <div class="eyebrow">NessusPulse \xB7 ${escapeHtml(options.classification)} \xB7 ${isFull ? "Full Detailed Report" : "Summarised Report"}</div>
      <h1>${escapeHtml(options.title)}</h1>
      <p>Generated ${escapeHtml(data.generatedAt)} \xB7 ${isFull ? "Complete Technical Breakdown of All Findings" : "Executive Summary & Remediation Overview"}</p>
    </header>
    <div class="content">
      <table class="meta-table">
        <tbody>
          <tr><th>Organization</th><td>${escapeHtml(options.organization || "Not specified")}</td><th>Overall Risk</th><td><strong style="color:${severityHex(data.riskRating)}">${escapeHtml(data.riskRating.toUpperCase())}</strong></td></tr>
          <tr><th>Prepared By</th><td>${escapeHtml(options.preparedBy || "Security Engineering")}</td><th>Report Date</th><td>${escapeHtml(data.generatedDateLabel)}</td></tr>
          <tr><th>Environment</th><td>${escapeHtml(options.targetEnv || "Not specified")}</td><th>Report Mode</th><td>${isFull ? "Full Detailed (All Findings)" : "Summarised Report"}</td></tr>
          <tr><th>Scope</th><td>${scans.length} scan(s) \xB7 ${data.uniqueHosts.length} host(s)</td><th>Total Findings</th><td>${data.filteredFindings.length}</td></tr>
        </tbody>
      </table>
      ${execHtml}
      ${breakdownHtml}
      ${scopeHtml}
      ${detailedHtml}
      ${playbooksHtml}
      ${inventoryHtml}
      <div class="signoff">
        <div class="sign-line"><strong>Prepared By:</strong> ${escapeHtml(options.preparedBy || "Security Assessor")}<br/>Date: ${escapeHtml(data.generatedDateLabel)}</div>
        <div class="sign-line"><strong>Reviewed / Accepted By:</strong> ${escapeHtml(options.organization || "Client Representative")}<br/>Date: ______________________</div>
      </div>
    </div>
    <footer>
      <span>${escapeHtml(options.title)} \xB7 ${isFull ? "Full Detailed" : "Summarised"} \xB7 ${escapeHtml(options.classification)}</span>
      <span>Generated by NessusPulse</span>
    </footer>
  </div>
</body>
</html>`;
  const modeSlug = isFull ? "full-detailed" : "summary";
  return {
    filename: safeFilename(`${options.title}-${modeSlug}-${data.dateSlug}`, "html"),
    content
  };
}
function generateMarkdownReport(scans, findings, options) {
  const data = buildReportData(findings, options);
  const isFull = options.detailLevel === "full";
  const lines = [
    `# ${options.title}`,
    "",
    `- **Report Mode:** ${isFull ? "Full Detailed Report (All Findings)" : "Summarised Report"}`,
    `- **Classification:** ${options.classification}`,
    `- **Organization:** ${options.organization || "Not specified"}`,
    `- **Prepared By:** ${options.preparedBy || "Security Engineering"}`,
    `- **Target Environment:** ${options.targetEnv || "Not specified"}`,
    `- **Generated:** ${data.generatedAt}`,
    `- **Overall Risk Rating:** **${data.riskRating.toUpperCase()}**`,
    ""
  ];
  let sectionNum = 1;
  if (options.includeExecutiveSummary) {
    lines.push(
      `## ${sectionNum++}. Executive Summary`,
      "",
      `This report covers **${data.filteredFindings.length}** vulnerability finding(s) across **${data.uniqueHosts.length}** host(s) from **${scans.length}** scan(s).`,
      "",
      "| Metric | Value |",
      "| --- | ---: |",
      `| Total Findings | ${data.filteredFindings.length} |`,
      `| Critical | ${data.counts.Critical} |`,
      `| High | ${data.counts.High} |`,
      `| Medium | ${data.counts.Medium} |`,
      `| Low | ${data.counts.Low} |`,
      `| Info | ${data.counts.Info} |`,
      `| Open CVSS Sum | ${data.openCvss.toFixed(1)} |`,
      `| Resolved | ${data.resolvedCount} |`,
      ""
    );
  }
  if (options.includeScanScope && scans.length > 0) {
    lines.push(
      `## ${sectionNum++}. Assessment Scope`,
      "",
      "| Scan Name | Target(s) | Policy | Completed | Findings |",
      "| --- | --- | --- | --- | ---: |",
      ...scans.map(
        (s) => `| ${s.name} | \`${s.target}\` | ${s.policy || "Standard"} | ${new Date(s.completedAt).toLocaleDateString()} | ${s.findingCount} |`
      ),
      ""
    );
  }
  if ((options.includeDetailedFindings || isFull) && data.detailedFindings.length > 0) {
    lines.push(
      `## ${sectionNum++}. ${isFull ? `Detailed Vulnerability Analysis \u2014 All Findings (${data.detailedFindings.length})` : "Key Critical & High Findings"}`,
      ""
    );
    data.detailedFindings.forEach((f, idx) => {
      lines.push(
        `### ${isFull ? `${idx + 1}. ` : ""}[${f.severity.toUpperCase()} \xB7 CVSS ${f.cvssScore.toFixed(1)}] ${f.pluginName}`,
        "",
        `- **Host / Endpoint:** \`${f.host}${f.hostname ? ` (${f.hostname})` : ""}${f.port > 0 ? `:${f.port}/${f.protocol}` : ""}\``,
        `- **Plugin ID:** \`${f.pluginId}\` | **Family:** ${f.family || "General"} | **Service:** ${f.service || "\u2014"}`,
        `- **Status:** ${f.status} | **Exploit Available:** ${f.exploitAvailable ? "Yes" : "No"}`,
        f.cvssVector ? `- **CVSS Vector:** \`${f.cvssVector}\`` : "",
        f.cves.length ? `- **CVEs:** ${f.cves.join(", ")}` : "",
        isFull ? `- **Source Scan:** ${f.scanName || "Imported Scan"}` : "",
        isFull ? `- **First Seen:** ${formatDateSafe(f.firstSeen)} | **Last Seen:** ${formatDateSafe(f.lastSeen)}` : "",
        "",
        `**Synopsis:** ${f.synopsis}`,
        ""
      );
      if (isFull) {
        if (f.description) lines.push(`**Detailed Description:** ${f.description}`, "");
        lines.push(`**Risk & Business Impact:** ${getRiskImpactExplanation(f)}`, "");
        if (f.pluginOutput) lines.push("**Scanner Evidence / Output:**", "```", f.pluginOutput, "```", "");
      }
      lines.push(`**Recommended Remediation:** ${f.solution}`, "");
      if (isFull) {
        if (f.playbook) {
          lines.push(
            `**Patch Playbook (${f.playbook.targetOs} \xB7 ${f.playbook.patchMethod} \xB7 Est. Downtime: ${f.playbook.estimatedDowntime}):**`,
            ""
          );
          f.playbook.steps.forEach((s, si) => {
            lines.push(`${si + 1}. **${s.title}** \u2014 ${s.explanation}`, "```", s.command, "```");
          });
          if (f.playbook.rollbackSteps.length) {
            lines.push("", `**Rollback Plan:** ${f.playbook.rollbackSteps.join(" \u2192 ")}`);
          }
          lines.push("");
        }
        lines.push(`**Verification / Re-Scan Guidance:** ${getVerificationGuidance(f)}`, "", "---", "");
      }
    });
  }
  if (options.includeFullInventory && data.filteredFindings.length > 0) {
    lines.push(
      `## ${sectionNum++}. Complete Findings Register`,
      "",
      "| Severity | CVSS | Finding | Host:Port | CVE(s) | Status |",
      "| --- | ---: | --- | --- | --- | --- |",
      ...data.filteredFindings.map(
        (f) => `| ${f.severity} | ${f.cvssScore.toFixed(1)} | ${f.pluginName} | \`${f.host}${f.port > 0 ? `:${f.port}` : ""}\` | ${f.cves.slice(0, 2).join(", ") || "\u2014"} | ${f.status} |`
      ),
      ""
    );
  }
  const modeSlug = isFull ? "full-detailed" : "summary";
  return {
    filename: safeFilename(`${options.title}-${modeSlug}-${data.dateSlug}`, "md"),
    content: lines.filter((line) => line !== void 0).join("\n")
  };
}
function generatePlainTextReport(scans, findings, options) {
  const data = buildReportData(findings, options);
  const isFull = options.detailLevel === "full";
  const lines = [
    options.title.toUpperCase(),
    "=".repeat(Math.min(72, Math.max(36, options.title.length))),
    `Report Mode    : ${isFull ? "Full Detailed Report (All Findings)" : "Summarised Report"}`,
    `Classification : ${options.classification}`,
    `Organization   : ${options.organization || "Not specified"}`,
    `Prepared By    : ${options.preparedBy || "Security Engineering"}`,
    `Environment    : ${options.targetEnv || "Not specified"}`,
    `Generated      : ${data.generatedAt}`,
    `Risk Rating    : ${data.riskRating.toUpperCase()}`,
    `Scope          : ${scans.length} scan(s), ${data.uniqueHosts.length} host(s)`,
    "",
    "SUMMARY",
    "-------",
    `Total: ${data.filteredFindings.length} | Critical: ${data.counts.Critical} | High: ${data.counts.High} | Medium: ${data.counts.Medium} | Low: ${data.counts.Low} | Info: ${data.counts.Info}`,
    `Open CVSS Sum: ${data.openCvss.toFixed(1)} | Resolved: ${data.resolvedCount} | Exploitable Open: ${data.exploitableCount}`,
    "",
    isFull ? "FULL DETAILED FINDINGS & REMEDIATION" : "FINDINGS SUMMARY & REMEDIATION",
    "------------------------------------"
  ];
  data.filteredFindings.forEach((f, idx) => {
    lines.push(
      `${idx + 1}. [${f.severity.toUpperCase()} | CVSS ${f.cvssScore.toFixed(1)}] ${f.pluginName}`,
      `   Host: ${f.host}${f.port > 0 ? `:${f.port}/${f.protocol}` : ""} | Plugin: ${f.pluginId} | Family: ${f.family || "General"} | Status: ${f.status}`,
      f.cves.length ? `   CVEs: ${f.cves.join(", ")}` : ""
    );
    if (isFull) {
      lines.push(
        `   Exploit Available: ${f.exploitAvailable ? "Yes" : "No"} | Service: ${f.service || "\u2014"} | Scan: ${f.scanName || "Imported"}`,
        `   Synopsis: ${f.synopsis}`,
        f.description ? `   Description: ${f.description}` : "",
        `   Risk & Impact: ${getRiskImpactExplanation(f)}`,
        f.pluginOutput ? `   Evidence / Output:
   ${f.pluginOutput.replace(/\n/g, "\n   ")}` : ""
      );
    }
    lines.push(`   Remediation: ${f.solution}`);
    if (isFull) {
      if (f.playbook) {
        lines.push(`   Patch Playbook (${f.playbook.targetOs} - ${f.playbook.patchMethod}):`);
        f.playbook.steps.forEach((s, si) => {
          lines.push(`     ${si + 1}. ${s.title}: ${s.command}`);
        });
      }
      lines.push(`   Verification: ${getVerificationGuidance(f)}`);
    }
    lines.push("");
  });
  const modeSlug = isFull ? "full-detailed" : "summary";
  return {
    filename: safeFilename(`${options.title}-${modeSlug}-${data.dateSlug}`, "txt"),
    content: lines.filter((line) => line !== void 0).join("\n")
  };
}
export {
  DEFAULT_REPORT_OPTIONS,
  buildReportData,
  generateHtmlReport,
  generateMarkdownReport,
  generatePdfReport,
  generatePlainTextReport,
  getRiskImpactExplanation,
  getVerificationGuidance
};
