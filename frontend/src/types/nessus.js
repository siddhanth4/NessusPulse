const SEVERITY_ORDER = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Info: 0
};
const SEVERITY_HEX = {
  Critical: "#DC2626",
  High: "#EA580C",
  Medium: "#D97706",
  Low: "#2563EB",
  Info: "#64748B"
};
const TARGET_OS_OPTIONS = [
  "Ubuntu / Debian Linux",
  "Kali Linux / Lab VM",
  "RHEL / CentOS / Rocky",
  "Windows Server / 10 / 11",
  "Docker / Container"
];
export {
  SEVERITY_HEX,
  SEVERITY_ORDER,
  TARGET_OS_OPTIONS
};
