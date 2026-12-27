function slug(raw) {
  return raw.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 36) || "patch";
}
function osFamily(targetOs) {
  const lower = targetOs.toLowerCase();
  if (lower.includes("windows")) return "windows";
  if (lower.includes("rhel") || lower.includes("centos") || lower.includes("rocky")) return "rhel";
  if (lower.includes("docker") || lower.includes("container")) return "docker";
  return "debian";
}
function buildBashScript(title, host, lines) {
  return [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    `# NessusPulse Remediation Script \u2014 ${title}`,
    `# Target Host: ${host}`,
    "# Take a VMware snapshot and review commands before running.",
    "",
    'BACKUP_DIR="/root/nessuspulse-backups/$(date +%Y%m%d_%H%M%S)"',
    'mkdir -p "$BACKUP_DIR"',
    'echo "[1/3] Backup directory created: $BACKUP_DIR"',
    "",
    ...lines,
    "",
    'echo "[done] Remediation commands completed. Run verification checks before re-scanning."'
  ].join("\n");
}
function buildPowerShellScript(title, host, lines) {
  return [
    "#Requires -RunAsAdministrator",
    '$ErrorActionPreference = "Stop"',
    `# NessusPulse Remediation Script \u2014 ${title}`,
    `# Target Host: ${host}`,
    "# Take a VMware snapshot and review commands before running.",
    "",
    '$BackupDir = "C:\\ProgramData\\NessusPulse\\Backups\\$(Get-Date -Format yyyyMMdd_HHmmss)"',
    "New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null",
    'Write-Host "[1/3] Backup directory created: $BackupDir"',
    "",
    ...lines,
    "",
    'Write-Host "[done] Remediation commands completed. Run verification checks before re-scanning."'
  ].join("\n");
}
function finalize(input, osKind, data) {
  const isWin = osKind === "windows";
  const lang = isWin ? "powershell" : "bash";
  return {
    targetOs: input.targetOs,
    generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    engine: "offline",
    scriptLanguage: lang,
    scriptFilename: `fix_${slug(input.pluginId)}_${slug(input.service || "host")}.${isWin ? "ps1" : "sh"}`,
    completedStepIds: [],
    ...data
  };
}
function generateOfflinePlaybook(input) {
  const osKind = osFamily(input.targetOs);
  const isWin = osKind === "windows";
  const pkgMgr = osKind === "rhel" ? "dnf" : "apt";
  const port = input.port > 0 ? input.port : 0;
  const proto = (input.protocol || "tcp").toLowerCase();
  const hay = `${input.pluginName} ${input.cves.join(" ")} ${input.family} ${input.service} ${input.description}`.toLowerCase();
  if (/ms17-010|eternalblue|cve-2017-0144|smbv1/.test(hay)) {
    const fwCmd = 'New-NetFirewallRule -DisplayName "Block SMBv1 445" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Block';
    return finalize(input, isWin ? "windows" : osKind, {
      rootCause: "SMBv1 (legacy unpatched protocol) is enabled and exposed on TCP/445 without MS17-010 security updates.",
      attackImpact: "Unauthenticated remote code execution with SYSTEM privileges across the subnet.",
      estimatedDowntime: "Brief SMB session reset; reboot recommended after patching.",
      patchMethod: isWin ? "Disable SMBv1 + install KB4012212 / cumulative Windows update" : "Block TCP/445 & patch Samba server",
      immediateWorkaround: {
        title: "Block Inbound SMB Port 445 Immediately",
        description: "Restricts external SMB access on the host firewall until patching completes.",
        command: isWin ? fwCmd : "sudo ufw deny 445/tcp || sudo iptables -I INPUT -p tcp --dport 445 -j DROP"
      },
      steps: isWin ? [
        {
          id: "step-1",
          title: "Check current SMBv1 state",
          command: "Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
          explanation: "Confirms whether the vulnerable SMBv1 protocol feature is currently active.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Disable SMBv1 server protocol",
          command: "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
          explanation: "Turns off SMBv1 negotiation while keeping SMBv2/SMBv3 active.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Enforce SMB signing",
          command: "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force",
          explanation: "Prevents NTLM relay and tampering on remaining SMBv2/v3 connections.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-4",
          title: "Install pending Windows security updates",
          command: "Install-Module PSWindowsUpdate -Force -Scope CurrentUser; Get-WindowsUpdate -Install -AcceptAll -IgnoreReboot",
          explanation: "Applies missing MS17-010 / cumulative OS security patches.",
          requiresSudoOrAdmin: true
        }
      ] : [
        {
          id: "step-1",
          title: "Disable SMBv1 in Samba configuration",
          command: `sudo cp /etc/samba/smb.conf /etc/samba/smb.conf.bak && echo 'min protocol = SMB2' | sudo tee -a /etc/samba/smb.conf`,
          explanation: "Forces Samba to reject legacy SMBv1 negotiations.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Upgrade Samba packages",
          command: osKind === "rhel" ? "sudo dnf upgrade -y samba" : "sudo apt update && sudo apt install --only-upgrade -y samba",
          explanation: "Installs patched Samba binaries from your distribution repository.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Restart SMB service",
          command: "sudo systemctl restart smbd || sudo systemctl restart smb",
          explanation: "Applies the updated configuration and binary.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: isWin ? buildPowerShellScript("MS17-010 / SMBv1 Mitigation", input.host, [
        'Write-Host "[2/3] Disabling SMBv1 and enforcing SMB signing..."',
        'Get-SmbServerConfiguration | Export-Clixml "$BackupDir\\smb_config_backup.xml"',
        "Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force",
        "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
        'Write-Host "[3/3] Restarting LanmanServer service..."',
        "Restart-Service LanmanServer -Force"
      ]) : buildBashScript("SMBv1 / Samba Hardening", input.host, [
        'cp /etc/samba/smb.conf "$BACKUP_DIR/smb.conf.bak" 2>/dev/null || true',
        'echo "[2/3] Upgrading Samba and restricting SMBv1..."',
        osKind === "rhel" ? "dnf upgrade -y samba" : "apt-get update && apt-get install --only-upgrade -y samba",
        'grep -qi "min protocol" /etc/samba/smb.conf || sed -i "/\\[global\\]/a min protocol = SMB2" /etc/samba/smb.conf',
        'echo "[3/3] Restarting Samba..."',
        "systemctl restart smbd || systemctl restart smb || true"
      ]),
      verificationCommands: [
        {
          label: "Verify SMBv1 is disabled",
          command: isWin ? "(Get-SmbServerConfiguration).EnableSMB1Protocol" : `nmap -p 445 --script smb-protocols ${input.host}`,
          expectedResult: isWin ? "False" : "Only SMB 2.x / 3.x listed (no NT LM 0.12)."
        },
        {
          label: "Verify MS17-010 check clears",
          command: `nmap -p 445 --script smb-vuln-ms17-010 ${input.host}`,
          expectedResult: "Host is NOT reported as VULNERABLE."
        }
      ],
      rollbackSteps: isWin ? [
        "Restore saved SMB settings using Import-Clixml from C:\\ProgramData\\NessusPulse\\Backups\\.",
        "Restart LanmanServer if a legacy app requires SMBv2 compatibility adjustments."
      ] : [
        "Restore /etc/samba/smb.conf from $BACKUP_DIR/smb.conf.bak.",
        "Restart smbd service via sudo systemctl restart smbd."
      ]
    });
  }
  if (/smb signing/.test(hay)) {
    return finalize(input, isWin ? "windows" : osKind, {
      rootCause: "SMB packet signing is optional rather than mandatory on TCP/445.",
      attackImpact: "Attackers on the local subnet can intercept and perform NTLM relay attacks.",
      estimatedDowntime: "None (applies to new SMB sessions).",
      patchMethod: "Enforce SMB cryptographic signing via policy/config",
      immediateWorkaround: {
        title: "Restrict Port 445 to Trusted Subnet Only",
        description: "Limits SMB exposure to management VLANs while enabling signing.",
        command: isWin ? 'New-NetFirewallRule -DisplayName "Restrict SMB" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress LocalSubnet -Action Allow' : "sudo ufw allow from 192.168.0.0/16 to any port 445 proto tcp"
      },
      steps: [
        {
          id: "step-1",
          title: "Require SMB signing on server",
          command: isWin ? "Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force" : `sudo sed -i '/\\[global\\]/a server signing = mandatory' /etc/samba/smb.conf`,
          explanation: "Forces cryptographic verification of every SMB packet.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Reload SMB service",
          command: isWin ? "Restart-Service LanmanServer -Force" : "sudo systemctl restart smbd",
          explanation: "Activates mandatory signing for incoming connections.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: isWin ? buildPowerShellScript("Enforce SMB Signing", input.host, [
        'Get-SmbServerConfiguration | Export-Clixml "$BackupDir\\smb_signing_backup.xml"',
        "Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force",
        'Write-Host "[3/3] SMB signing enforced."'
      ]) : buildBashScript("Enforce Samba Signing", input.host, [
        'cp /etc/samba/smb.conf "$BACKUP_DIR/smb.conf.bak"',
        'grep -qi "server signing = mandatory" /etc/samba/smb.conf || sed -i "/\\[global\\]/a server signing = mandatory" /etc/samba/smb.conf',
        "systemctl restart smbd"
      ]),
      verificationCommands: [
        {
          label: "Confirm SMB signing required",
          command: `nmap -p 445 --script smb2-security-mode ${input.host}`,
          expectedResult: "Message signing enabled and required."
        }
      ],
      rollbackSteps: [
        isWin ? "Run Set-SmbServerConfiguration -RequireSecuritySignature $false -Force only if a legacy client fails." : "Restore $BACKUP_DIR/smb.conf.bak and restart smbd."
      ]
    });
  }
  if (/bluekeep|cve-2019-0708|rdp|3389|network level authentication/.test(hay)) {
    return finalize(input, "windows", {
      rootCause: "Remote Desktop Services permits pre-authentication connections without NLA or lacks security patches.",
      attackImpact: "Unauthenticated attackers can execute arbitrary code or brute-force RDP sessions.",
      estimatedDowntime: "Brief RDP disconnect when restarting TermService.",
      patchMethod: "Enforce NLA + restrict TCP/3389 + install Windows security updates",
      immediateWorkaround: {
        title: "Restrict RDP Firewall Rule to Trusted Admin IP",
        description: "Immediately blocks unauthorized hosts from reaching TCP/3389.",
        command: 'New-NetFirewallRule -DisplayName "Restrict RDP 3389" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 192.168.146.1 -Action Allow'
      },
      steps: [
        {
          id: "step-1",
          title: "Enable Network Level Authentication (NLA)",
          command: "(Get-WmiObject -Class Win32_TerminalServiceSetting -Namespace root\\cimv2\\TerminalServices).SetUserAuthenticationRequired(1)",
          explanation: "Forces clients to authenticate before a full RDP session is established.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Enforce TLS encryption for RDP",
          command: 'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "SecurityLayer" -Value 2',
          explanation: "Requires TLS 1.2+ transport protection instead of legacy RDP Security.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Install Windows cumulative security updates",
          command: "usoclient StartScan && usoclient StartDownload && usoclient StartInstall",
          explanation: "Triggers Windows Update to install BlueKeep and latest RDP patches.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildPowerShellScript("RDP BlueKeep & NLA Hardening", input.host, [
        'reg export "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" "$BackupDir\\rdp_tcp_backup.reg" /y',
        "(Get-WmiObject -Class Win32_TerminalServiceSetting -Namespace root\\cimv2\\TerminalServices).SetUserAuthenticationRequired(1) | Out-Null",
        'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "UserAuthentication" -Value 1',
        'Set-ItemProperty -Path "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -Name "SecurityLayer" -Value 2',
        "Restart-Service TermService -Force"
      ]),
      verificationCommands: [
        {
          label: "Verify NLA registry value",
          command: '(Get-ItemProperty "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp").UserAuthentication',
          expectedResult: "1 (NLA enforced)."
        },
        {
          label: "Probe RDP encryption layer",
          command: `nmap -p 3389 --script rdp-enum-encryption ${input.host}`,
          expectedResult: "CredSSP / NLA required before login screen."
        }
      ],
      rollbackSteps: [
        "Import saved registry backup: reg import C:\\ProgramData\\NessusPulse\\Backups\\<timestamp>\\rdp_tcp_backup.reg",
        "Restart TermService if console access is required."
      ]
    });
  }
  if (/openssh|regresshion|cve-2024-6387|ssh server|cbc mode ciphers/.test(hay)) {
    const isCbc = /cbc/.test(hay);
    return finalize(input, osKind, {
      rootCause: isCbc ? "SSH daemon advertises legacy CBC encryption ciphers susceptible to padding/plaintext leakage." : "Outdated OpenSSH server build contains a remote signal-handler race condition (CVE-2024-6387).",
      attackImpact: isCbc ? "Weakened cryptographic confidentiality on intercepted SSH traffic." : "Potential unauthenticated remote root code execution on glibc-based Linux hosts.",
      estimatedDowntime: "None for existing sessions; sshd reloads cleanly (~1s).",
      patchMethod: isCbc ? "Disable CBC ciphers in sshd_config" : `Upgrade openssh-server via ${pkgMgr} & harden LoginGraceTime`,
      immediateWorkaround: {
        title: "Mitigate CVE-2024-6387 Instantly (LoginGraceTime 0)",
        description: "Neutralizes the regreSSHion race window in sshd without waiting for package upgrades.",
        command: 'echo "LoginGraceTime 0" | sudo tee /etc/ssh/sshd_config.d/99-regresshion.conf && sudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd'
      },
      steps: [
        {
          id: "step-1",
          title: "Back up SSH configuration",
          command: "sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak",
          explanation: "Ensures safe recovery if any syntax issue occurs.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: isCbc ? "Enforce strong CTR/GCM ciphers only" : "Upgrade OpenSSH server package",
          command: isCbc ? 'echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr" | sudo tee /etc/ssh/sshd_config.d/99-ciphers.conf' : osKind === "rhel" ? "sudo dnf upgrade -y openssh-server" : "sudo apt update && sudo apt install --only-upgrade -y openssh-server",
          explanation: isCbc ? "Removes all weak CBC-mode ciphers from negotiation." : "Installs distribution security backport for OpenSSH.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Validate config and reload SSH safely",
          command: "sudo sshd -t && (sudo systemctl reload ssh || sudo systemctl reload sshd)",
          explanation: "Syntax-checks config before reloading so you keep your active SSH session.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript("OpenSSH Patch & Hardening", input.host, [
        'cp /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config.bak"',
        'echo "[2/3] Upgrading openssh-server and applying hardened config..."',
        osKind === "rhel" ? "dnf upgrade -y openssh-server" : "apt-get update && apt-get install --only-upgrade -y openssh-server",
        "mkdir -p /etc/ssh/sshd_config.d",
        "cat <<EOF > /etc/ssh/sshd_config.d/99-nessuspulse-hardening.conf",
        "LoginGraceTime 0",
        "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr",
        "EOF",
        'echo "[3/3] Testing and reloading sshd..."',
        "sshd -t",
        "systemctl reload ssh || systemctl reload sshd"
      ]),
      verificationCommands: [
        {
          label: "Verify OpenSSH version",
          command: "ssh -V && dpkg -l openssh-server 2>/dev/null || rpm -q openssh-server",
          expectedResult: "Patched OpenSSH build (>= 9.8p1 or distribution security backport)."
        },
        {
          label: "Verify active SSH ciphers",
          command: `nmap -p 22 --script ssh2-enum-algos ${input.host}`,
          expectedResult: "No *-cbc ciphers listed under encryption_algorithms."
        }
      ],
      rollbackSteps: [
        "Remove /etc/ssh/sshd_config.d/99-nessuspulse-hardening.conf or restore /etc/ssh/sshd_config.bak.",
        "Run sudo sshd -t && sudo systemctl reload ssh."
      ]
    });
  }
  if (/log4j|log4shell|cve-2021-44228|cve-2021-45046/.test(hay)) {
    return finalize(input, osKind, {
      rootCause: "Application ships an outdated log4j-core JAR (2.0\u20132.14.x) that evaluates untrusted JNDI lookups.",
      attackImpact: "Unauthenticated remote code execution via crafted HTTP headers or logged user strings.",
      estimatedDowntime: "Application restart (~10\u201330 seconds).",
      patchMethod: "Disable JndiLookup class immediately + upgrade log4j-core to >= 2.17.1",
      immediateWorkaround: {
        title: "Strip JndiLookup.class & Set formatMsgNoLookups",
        description: "Neutralizes Log4Shell immediately without waiting for a full Java rebuild.",
        command: 'sudo find / -name "log4j-core-2.*.jar" -exec zip -q -d {} org/apache/logging/log4j/core/lookup/JndiLookup.class \\; 2>/dev/null || true'
      },
      steps: [
        {
          id: "step-1",
          title: "Locate all vulnerable log4j-core JAR files",
          command: 'sudo find /opt /var /usr /srv -iname "*log4j-core*.jar" 2>/dev/null',
          explanation: "Identifies exact library paths across services and containers.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Disable JNDI lookups via JVM flag",
          command: 'echo "JAVA_TOOL_OPTIONS=-Dlog4j2.formatMsgNoLookups=true" | sudo tee -a /etc/environment',
          explanation: "Mitigates message lookup substitution for Java processes (2.10+).",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Upgrade Log4j dependency to 2.17.1+",
          command: "# Replace log4j-core/api in pom.xml, build.gradle, or lib/ directory with version 2.23.1+ and redeploy service",
          explanation: "Fully eliminates CVE-2021-44228, CVE-2021-45046, and CVE-2021-44832.",
          requiresSudoOrAdmin: false
        },
        {
          id: "step-4",
          title: "Block outbound LDAP/RMI egress on firewall",
          command: "sudo ufw deny out 389/tcp && sudo ufw deny out 1389/tcp && sudo ufw deny out 1099/tcp",
          explanation: "Prevents remote callback staging even if a secondary JAR exists.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript("Log4Shell Mitigation", input.host, [
        'echo "[2/3] Scanning for log4j-core JARs and stripping JndiLookup.class..."',
        'find /opt /var /srv -type f -name "log4j-core-2.*.jar" 2>/dev/null | while read -r jar; do',
        '  cp "$jar" "$BACKUP_DIR/$(basename "$jar").bak"',
        '  zip -q -d "$jar" org/apache/logging/log4j/core/lookup/JndiLookup.class 2>/dev/null || true',
        '  echo "  Mitigated: $jar"',
        "done",
        'echo "[3/3] Blocking outbound LDAP/RMI egress..."',
        "command -v ufw >/dev/null && ufw deny out 389/tcp && ufw deny out 1389/tcp && ufw deny out 1099/tcp || true"
      ]),
      verificationCommands: [
        {
          label: "Confirm JndiLookup class removed",
          command: 'find /opt /var /srv -name "log4j-core-*.jar" -exec sh -c "echo {}; unzip -l {} | grep JndiLookup || echo OK_CLEAN" \\; 2>/dev/null',
          expectedResult: "Every JAR prints OK_CLEAN (no JndiLookup.class present)."
        }
      ],
      rollbackSteps: [
        "Copy original JAR files back from $BACKUP_DIR and restart the Java application service."
      ]
    });
  }
  if (/vsftpd|cve-2011-2523|ftp.*backdoor/.test(hay)) {
    return finalize(input, osKind, {
      rootCause: "A backdoored release of vsftpd 2.3.4 is listening on TCP/21.",
      attackImpact: "Anyone connecting can trigger an unauthenticated root shell on TCP/6200.",
      estimatedDowntime: "FTP service stops immediately (replace with SFTP over SSH).",
      patchMethod: "Stop/remove vsftpd 2.3.4 and block TCP/21 & TCP/6200",
      immediateWorkaround: {
        title: "Kill Backdoor Listener & Block Ports 21 / 6200",
        description: "Immediately shuts down FTP and any spawned backdoor shell.",
        command: "sudo systemctl stop vsftpd || sudo pkill -f vsftpd; sudo ufw deny 21/tcp && sudo ufw deny 6200/tcp"
      },
      steps: [
        {
          id: "step-1",
          title: "Stop and disable vsftpd immediately",
          command: "sudo systemctl disable --now vsftpd || sudo service vsftpd stop",
          explanation: "Terminates the compromised FTP daemon.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Remove compromised package & check port 6200",
          command: 'sudo ss -tulpn | grep -E ":(21|6200)\\b" || echo "Ports closed"',
          explanation: "Confirms no lingering root listener remains open.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Install clean vsftpd or migrate to SFTP",
          command: osKind === "rhel" ? "sudo dnf reinstall -y vsftpd" : "sudo apt update && sudo apt remove --purge -y vsftpd",
          explanation: "Removes the malicious build; prefer SFTP via OpenSSH going forward.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript("Remove vsftpd 2.3.4 Backdoor", input.host, [
        'echo "[2/3] Stopping vsftpd and blocking ports 21 and 6200..."',
        "systemctl disable --now vsftpd 2>/dev/null || service vsftpd stop 2>/dev/null || pkill -f vsftpd || true",
        "command -v ufw >/dev/null && ufw deny 21/tcp && ufw deny 6200/tcp || true",
        'echo "[3/3] Removing compromised package..."',
        osKind === "rhel" ? "dnf remove -y vsftpd || true" : "apt-get remove --purge -y vsftpd || true"
      ]),
      verificationCommands: [
        {
          label: "Confirm ports 21 & 6200 closed",
          command: `nmap -p 21,6200 ${input.host}`,
          expectedResult: "Both 21/tcp and 6200/tcp show closed or filtered."
        }
      ],
      rollbackSteps: [
        "Do NOT restore vsftpd 2.3.4. If FTP is required, install the latest signed vsftpd from official OS repos or enable SFTP."
      ]
    });
  }
  if (/\brsh\b|\brlogin\b|\brexec\b|\btelnet\b/.test(hay) || [512, 513, 514, 23].includes(port)) {
    const targetPort = port || 514;
    return finalize(input, osKind, {
      rootCause: `Unencrypted legacy remote shell daemon is exposed on TCP/${targetPort}.`,
      attackImpact: "Plaintext credentials and unauthenticated host-trust remote root execution.",
      estimatedDowntime: "None for modern SSH sessions.",
      patchMethod: "Disable legacy inetd/xinetd daemon and block port via firewall",
      immediateWorkaround: {
        title: `Block Port ${targetPort}/tcp Immediately`,
        description: "Cuts off remote access to the legacy shell daemon without rebooting.",
        command: `sudo ufw deny ${targetPort}/tcp || sudo iptables -I INPUT -p tcp --dport ${targetPort} -j DROP`
      },
      steps: [
        {
          id: "step-1",
          title: "Disable rsh/rlogin/telnet in xinetd/inetd",
          command: "sudo systemctl disable --now rsh.socket rlogin.socket rexec.socket telnet.socket 2>/dev/null || sudo systemctl disable --now xinetd 2>/dev/null || true",
          explanation: "Prevents the legacy cleartext daemon from accepting connections.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Uninstall insecure client/server packages",
          command: osKind === "rhel" ? "sudo dnf remove -y rsh-server telnet-server" : "sudo apt remove --purge -y rsh-server rsh-redone-server telnetd inetutils-telnetd 2>/dev/null || true",
          explanation: "Removes the vulnerable binaries permanently.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript(`Disable Cleartext Shell (${targetPort})`, input.host, [
        `echo "[2/3] Blocking port ${targetPort}/tcp and disabling legacy sockets..."`,
        `command -v ufw >/dev/null && ufw deny ${targetPort}/tcp || true`,
        "systemctl disable --now rsh.socket rlogin.socket rexec.socket telnet.socket 2>/dev/null || true",
        osKind === "rhel" ? "dnf remove -y rsh-server telnet-server || true" : "apt-get remove --purge -y rsh-server rsh-redone-server telnetd inetutils-telnetd 2>/dev/null || true"
      ]),
      verificationCommands: [
        {
          label: `Confirm port ${targetPort} closed`,
          command: `nmap -p ${targetPort} ${input.host}`,
          expectedResult: `${targetPort}/tcp is closed or filtered.`
        }
      ],
      rollbackSteps: [
        "Use SSH (TCP/22) instead of re-enabling cleartext remote shells."
      ]
    });
  }
  if (/mysql|mariadb|redis|postgres/.test(hay) || [3306, 6379, 5432].includes(port)) {
    const isRedis = /redis/.test(hay) || port === 6379;
    const dbPort = port || (isRedis ? 6379 : 3306);
    return finalize(input, osKind, {
      rootCause: isRedis ? "Redis is bound to a network interface without password authentication." : "Database allows remote root/privileged login over the network with weak or empty credentials.",
      attackImpact: "Full data exfiltration, modification, or command execution via database features.",
      estimatedDowntime: "Brief DB restart (~5 seconds).",
      patchMethod: "Bind DB to 127.0.0.1 + enforce strong password + restrict firewall",
      immediateWorkaround: {
        title: `Block External Access to Port ${dbPort}/tcp`,
        description: "Restricts database access to localhost immediately without interrupting local apps.",
        command: `sudo ufw deny ${dbPort}/tcp || sudo iptables -I INPUT -p tcp --dport ${dbPort} ! -s 127.0.0.1 -j DROP`
      },
      steps: isRedis ? [
        {
          id: "step-1",
          title: "Bind Redis to localhost & require password",
          command: `sudo cp /etc/redis/redis.conf /etc/redis/redis.conf.bak && sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf`,
          explanation: "Stops Redis from listening on external subnet interfaces.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Set requirepass authentication",
          command: `STRONG_PW=$(openssl rand -hex 20) && echo "requirepass $STRONG_PW" | sudo tee -a /etc/redis/redis.conf && echo "Saved Redis password: $STRONG_PW"`,
          explanation: "Forces AUTH before any Redis command can execute.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Restart Redis service",
          command: "sudo systemctl restart redis-server || sudo systemctl restart redis",
          explanation: "Loads the secured configuration.",
          requiresSudoOrAdmin: true
        }
      ] : [
        {
          id: "step-1",
          title: "Bind MySQL to loopback interface",
          command: `sudo sed -i 's/^bind-address.*/bind-address = 127.0.0.1/' /etc/mysql/mysql.conf.d/mysqld.cnf 2>/dev/null || true`,
          explanation: "Prevents remote hosts on the VMware subnet from reaching port 3306.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Set strong root password & remove remote root",
          command: `sudo mysql -e "DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1'); FLUSH PRIVILEGES;"`,
          explanation: "Disables root@% login and enforces local-only admin access.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Restart database service",
          command: "sudo systemctl restart mysql || sudo systemctl restart mariadb",
          explanation: "Applies updated bind-address and privilege rules.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript(`${isRedis ? "Redis" : "MySQL"} Access Hardening`, input.host, [
        `command -v ufw >/dev/null && ufw deny ${dbPort}/tcp || true`,
        isRedis ? 'cp /etc/redis/redis.conf "$BACKUP_DIR/redis.conf.bak" 2>/dev/null || true\nsed -i "s/^bind .*/bind 127.0.0.1 ::1/" /etc/redis/redis.conf\nsystemctl restart redis-server || systemctl restart redis' : 'cp /etc/mysql/mysql.conf.d/mysqld.cnf "$BACKUP_DIR/mysqld.cnf.bak" 2>/dev/null || true\nsed -i "s/^bind-address.*/bind-address = 127.0.0.1/" /etc/mysql/mysql.conf.d/mysqld.cnf 2>/dev/null || true\nsystemctl restart mysql || systemctl restart mariadb'
      ]),
      verificationCommands: [
        {
          label: `Confirm port ${dbPort} not remotely exposed`,
          command: `nmap -p ${dbPort} ${input.host}`,
          expectedResult: `${dbPort}/tcp is closed or filtered from remote hosts.`
        }
      ],
      rollbackSteps: [
        "Restore original config file from $BACKUP_DIR and restart the database service."
      ]
    });
  }
  if (/tls version 1\.0|tls 1\.1|ssl certificate cannot be trusted|self-signed/.test(hay)) {
    return finalize(input, osKind, {
      rootCause: "HTTPS endpoint permits deprecated TLS 1.0/1.1 protocols or presents an untrusted self-signed certificate.",
      attackImpact: "Susceptible to downgrade attacks and man-in-the-middle interception.",
      estimatedDowntime: "Graceful web server reload (~1s).",
      patchMethod: "Restrict SSLProtocol to TLSv1.2 / TLSv1.3 and reload web server",
      immediateWorkaround: {
        title: "Disable TLS 1.0 / 1.1 in Reverse Proxy",
        description: "Immediately forces modern TLS 1.2+ negotiation for all clients.",
        command: 'echo "ssl_protocols TLSv1.2 TLSv1.3;" | sudo tee /etc/nginx/conf.d/99-tls.conf && sudo nginx -t && sudo systemctl reload nginx'
      },
      steps: [
        {
          id: "step-1",
          title: "Update TLS protocol config (Nginx / Apache)",
          command: 'sudo sed -i "s/TLSv1 //g; s/TLSv1.1 //g" /etc/nginx/nginx.conf /etc/apache2/mods-available/ssl.conf 2>/dev/null || true',
          explanation: "Strips legacy TLS 1.0 and 1.1 tokens from active SSL configs.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Reload web server",
          command: "sudo nginx -t && sudo systemctl reload nginx || (sudo apachectl configtest && sudo systemctl reload apache2)",
          explanation: "Applies modern TLS policy without dropping active requests.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript("TLS 1.2+ Hardening", input.host, [
        'cp -r /etc/nginx "$BACKUP_DIR/nginx" 2>/dev/null || true',
        'cp -r /etc/apache2 "$BACKUP_DIR/apache2" 2>/dev/null || true',
        'sed -i "s/TLSv1 //g; s/TLSv1.1 //g" /etc/nginx/nginx.conf /etc/apache2/mods-available/ssl.conf 2>/dev/null || true',
        "systemctl reload nginx 2>/dev/null || systemctl reload apache2 2>/dev/null || true"
      ]),
      verificationCommands: [
        {
          label: "Verify TLS versions accepted",
          command: `nmap -p ${port || 443} --script ssl-enum-ciphers ${input.host}`,
          expectedResult: "Only TLSv1.2 and TLSv1.3 shown (no TLSv1.0 or TLSv1.1)."
        }
      ],
      rollbackSteps: [
        "Restore saved web server configs from $BACKUP_DIR and reload nginx/apache2."
      ]
    });
  }
  if (/apache|php|tomcat|http|trace|web server|cgi/.test(hay) || [80, 443, 8080, 8443].includes(port)) {
    const webPort = port || 80;
    const isTrace = /trace|track/.test(hay);
    return finalize(input, osKind, {
      rootCause: isTrace ? "HTTP TRACE/TRACK debug methods are enabled on the web server." : "Outdated web server or PHP runtime exposes known remote execution or traversal flaws.",
      attackImpact: isTrace ? "Headers/cookies can be reflected to attacker scripts via Cross-Site Tracing." : "Remote attackers can compromise the web application or host OS.",
      estimatedDowntime: "Graceful web server reload (~2\u20135s).",
      patchMethod: isTrace ? "Disable TraceEnable in Apache config" : `Upgrade web/PHP packages via ${pkgMgr} & reload`,
      immediateWorkaround: {
        title: `Restrict Web Port ${webPort}/tcp to Lab Subnet`,
        description: "Limits access to the vulnerable web target while patching.",
        command: `sudo ufw allow from 192.168.146.0/24 to any port ${webPort} proto tcp && sudo ufw deny ${webPort}/tcp`
      },
      steps: isTrace ? [
        {
          id: "step-1",
          title: "Disable TRACE HTTP method in Apache",
          command: 'echo "TraceEnable Off" | sudo tee /etc/apache2/conf-available/security-trace.conf && sudo a2enconf security-trace',
          explanation: "Blocks HTTP TRACE/TRACK requests globally.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Test config and reload Apache",
          command: "sudo apachectl configtest && sudo systemctl reload apache2",
          explanation: "Activates the rule cleanly.",
          requiresSudoOrAdmin: true
        }
      ] : [
        {
          id: "step-1",
          title: "Back up web server configuration",
          command: "sudo cp -r /etc/apache2 /etc/apache2.bak 2>/dev/null || sudo cp -r /etc/nginx /etc/nginx.bak 2>/dev/null || true",
          explanation: "Protects custom virtual hosts and rules prior to upgrade.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-2",
          title: "Upgrade Apache / Nginx / PHP packages",
          command: osKind === "rhel" ? "sudo dnf upgrade -y httpd nginx php*" : "sudo apt update && sudo apt install --only-upgrade -y apache2 nginx php* 2>/dev/null || true",
          explanation: "Installs patched web server and PHP runtime packages.",
          requiresSudoOrAdmin: true
        },
        {
          id: "step-3",
          title: "Reload web service",
          command: "sudo systemctl restart apache2 2>/dev/null || sudo systemctl restart nginx 2>/dev/null || true",
          explanation: "Ensures the updated runtime is serving requests.",
          requiresSudoOrAdmin: true
        }
      ],
      patchScript: buildBashScript("Web Server / Runtime Patch", input.host, [
        'cp -r /etc/apache2 "$BACKUP_DIR/apache2" 2>/dev/null || true',
        'cp -r /etc/nginx "$BACKUP_DIR/nginx" 2>/dev/null || true',
        isTrace ? 'echo "TraceEnable Off" > /etc/apache2/conf-available/security-trace.conf 2>/dev/null && a2enconf security-trace || true' : osKind === "rhel" ? "dnf upgrade -y httpd nginx php* || true" : "apt-get update && apt-get install --only-upgrade -y apache2 nginx php* 2>/dev/null || true",
        "systemctl restart apache2 2>/dev/null || systemctl restart nginx 2>/dev/null || true"
      ]),
      verificationCommands: [
        {
          label: "Inspect live HTTP response headers",
          command: `curl -sI http://${input.host}:${webPort}/ | head -n 15`,
          expectedResult: "Updated server version or suppressed X-Powered-By header."
        },
        {
          label: "Verify HTTP TRACE is blocked",
          command: `curl -s -o /dev/null -w "%{http_code}\\n" -X TRACE http://${input.host}:${webPort}/`,
          expectedResult: "405 (Method Not Allowed) or 403 (Forbidden)."
        }
      ],
      rollbackSteps: [
        "Restore saved web server configs from $BACKUP_DIR and restart apache2/nginx."
      ]
    });
  }
  const svc = input.service && input.service !== "general" ? input.service : input.family.toLowerCase();
  return finalize(input, osKind, {
    rootCause: input.synopsis || `${input.severity} vulnerability (${input.pluginName}) detected on ${input.host}.`,
    attackImpact: `CVSS ${input.cvssScore.toFixed(1)} exposure affecting ${svc}${port > 0 ? ` on ${port}/${proto}` : ""}.`,
    estimatedDowntime: "Brief service restart recommended after applying updates.",
    patchMethod: isWin ? "Windows Update / vendor patch + firewall hardening" : `System package upgrade (${pkgMgr}) + service hardening`,
    immediateWorkaround: {
      title: port > 0 ? `Restrict Inbound Port ${port}/${proto}` : "Restrict Host Exposure via Firewall",
      description: "Limits access to the affected service while applying the permanent patch.",
      command: isWin ? port > 0 ? `New-NetFirewallRule -DisplayName "Temp Block ${port}" -Direction Inbound -Protocol ${proto.toUpperCase()} -LocalPort ${port} -Action Block` : "Get-NetFirewallProfile | Set-NetFirewallProfile -Enabled True" : port > 0 ? `sudo ufw deny ${port}/${proto} || sudo iptables -I INPUT -p ${proto} --dport ${port} -j DROP` : "sudo ufw status verbose"
    },
    steps: [
      {
        id: "step-1",
        title: "Apply vendor / OS security updates",
        command: isWin ? "Get-WindowsUpdate -Install -AcceptAll -IgnoreReboot" : osKind === "rhel" ? "sudo dnf upgrade -y --security" : "sudo apt update && sudo apt upgrade -y",
        explanation: input.solution || "Installs latest security patches addressing this plugin finding.",
        requiresSudoOrAdmin: true
      },
      {
        id: "step-2",
        title: "Confirm active listener & service binary",
        command: isWin ? port > 0 ? `Get-NetTCPConnection -LocalPort ${port} -ErrorAction SilentlyContinue` : 'Get-Service | Where-Object {$_.Status -eq "Running"} | Select-Object -First 15' : port > 0 ? `sudo ss -tulpn | grep ":${port}\\b"` : "sudo ss -tulpn",
        explanation: "Identifies the exact daemon serving this finding so it can be restarted or disabled.",
        requiresSudoOrAdmin: true
      },
      {
        id: "step-3",
        title: "Restart affected service",
        command: isWin ? '# Restart the owning service shown in step 2: Restart-Service -Name "<ServiceName>" -Force' : `# Restart the owning service shown in step 2: sudo systemctl restart ${slug(input.service || "SERVICE")}`,
        explanation: "Ensures memory loads the patched library/binary version.",
        requiresSudoOrAdmin: true
      }
    ],
    patchScript: isWin ? buildPowerShellScript(input.pluginName, input.host, [
      'Write-Host "[2/3] Checking security updates..."',
      "usoclient StartScan",
      port > 0 ? `Write-Host "Target listener port: ${port}/${proto}"` : 'Write-Host "Applying host-level checks..."',
      'Write-Host "[3/3] Restart the service owning this plugin and verify."'
    ]) : buildBashScript(input.pluginName, input.host, [
      'echo "[2/3] Applying security package upgrades..."',
      osKind === "rhel" ? "dnf upgrade -y --security" : "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
      'echo "[3/3] Remember to restart the affected service if updated."',
      port > 0 ? `ss -tulpn | grep ":${port}\\b" || true` : "ss -tulpn | head -n 20 || true"
    ]),
    verificationCommands: [
      {
        label: "Re-check exposed port & banner",
        command: port > 0 ? `nmap -sV -p ${port} ${input.host}` : `nmap -sV ${input.host}`,
        expectedResult: "Updated software version or port filtered/closed."
      },
      {
        label: "Follow-up Nessus verification",
        command: "# Re-run scan in Nessus Essentials and compare in Scan Diff tab.",
        expectedResult: `Plugin ${input.pluginId} moves to "Verified Fixed".`
      }
    ],
    rollbackSteps: [
      "Revert to the VMware snapshot taken before patching if an application regression appears.",
      "Re-enable temporary firewall exceptions only after confirming the service is healthy."
    ]
  });
}
export {
  generateOfflinePlaybook
};
