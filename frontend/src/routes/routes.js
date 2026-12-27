import {
  GitCompareArrows,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
  Wrench
} from "lucide-react";

export const ROUTES = {
  OVERVIEW: "/",
  PATCH_STUDIO: "/patch-studio",
  SCAN_DIFF: "/scan-diff",
  VULNERABILITIES: "/vulnerabilities",
  CONNECT: "/connect",
  CONNECT_BRIDGE: "/connect/bridge",
  CONNECT_HOSTS: "/connect/hosts"
};

export const SECTION_TO_PATH = {
  overview: ROUTES.OVERVIEW,
  "patch-studio": ROUTES.PATCH_STUDIO,
  diff: ROUTES.SCAN_DIFF,
  vulnerabilities: ROUTES.VULNERABILITIES,
  connect: ROUTES.CONNECT_BRIDGE
};

export const NAV_ITEMS = [
  { id: "overview", path: ROUTES.OVERVIEW, label: "Remediation Hub", icon: ShieldCheck, end: true },
  { id: "patch-studio", path: ROUTES.PATCH_STUDIO, label: "Patch Studio", icon: Wrench, end: false },
  { id: "diff", path: ROUTES.SCAN_DIFF, label: "Scan Diff", icon: GitCompareArrows, end: false },
  { id: "vulnerabilities", path: ROUTES.VULNERABILITIES, label: "All Findings", icon: ShieldAlert, end: false },
  { id: "connect", path: ROUTES.CONNECT_BRIDGE, matchPrefix: ROUTES.CONNECT, label: "Kali & Import", icon: UploadCloud, end: false }
];

export function getPageTitle(pathname) {
  if (pathname.startsWith(ROUTES.PATCH_STUDIO)) return "Patch Studio";
  if (pathname.startsWith(ROUTES.SCAN_DIFF)) return "Scan Diff Verification";
  if (pathname.startsWith(ROUTES.VULNERABILITIES)) return "All Findings";
  if (pathname.startsWith(ROUTES.CONNECT_HOSTS)) return "Hosts & Scans";
  if (pathname.startsWith(ROUTES.CONNECT)) return "Kali & Import";
  return "Remediation Hub";
}
