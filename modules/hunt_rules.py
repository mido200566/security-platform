from __future__ import annotations

import re

RULES = [(rid, tech, tactic, name, sev, re.compile(rx, re.I), kw) for rid, tech, tactic, name, sev, rx, kw in [
    ("enc_powershell", "T1059.001", "execution", "Encoded or download-cradle PowerShell", "high",
     r"powershell[^\n]{0,300}\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{8,}|FromBase64String|\bIEX\s*\(|"
     r"Invoke-Expression|DownloadString\(", ["-enc", "-EncodedCommand", "FromBase64String", "IEX", "DownloadString"]),
    ("certutil", "T1105", "command-and-control", "certutil download/decode", "high",
     r"certutil(?:\.exe)?[^\n]{0,300}(?:-urlcache|-decode|-split)", ["certutil", "-urlcache", "-decode"]),
    ("lolbin_proxy", "T1218", "defense-evasion", "Signed binary proxy execution", "high",
     r"mshta(?:\.exe)?[^\n]{0,300}(?:https?:|javascript:|vbscript:)|regsvr32[^\n]{0,300}/i:\s*https?:|rundll32[^\n]{0,300}"
     r"(?:javascript:|url\.dll)|msbuild(?:\.exe)?[^\n]{0,300}\.(?:xml|csproj)\b|bitsadmin[^\n]{0,300}/transfer",
     ["mshta", "regsvr32 /i:", "rundll32 javascript:", "msbuild", "bitsadmin /transfer"]),
    ("cred_dump", "T1003.001", "credential-access", "LSASS / credential dumping", "critical",
     r"comsvcs(?:\.dll)?[^\n]{0,300}minidump|procdump[^\n]{0,300}lsass|sekurlsa|mimikatz|lsass\.dmp|"
     r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|ntdsutil[^\n]{0,300}ifm",
     ["comsvcs", "MiniDump", "procdump", "sekurlsa", "mimikatz", "reg save hklm", "ntdsutil"]),
    ("inhibit_recovery", "T1490", "impact", "Shadow copy / backup deletion", "critical",
     r"vssadmin(?:\.exe)?[^\n]{0,300}delete\s+shadows|shadowcopy\s+delete|wbadmin[^\n]{0,300}delete\s+(?:catalog|systemstatebackup)|"
     r"bcdedit[^\n]{0,300}recoveryenabled\s+no", ["vssadmin delete shadows", "shadowcopy delete", "wbadmin delete", "bcdedit"]),
    ("log_clear", "T1070.001", "defense-evasion", "Log or history clearing", "high",
     r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog|\bhistory\s+-c\b|rm\s[^\n]{0,300}(?:/var/log/|\.bash_history)",
     ["wevtutil cl", "Clear-EventLog", "history -c", ".bash_history"]),
    ("av_tamper", "T1562.001", "defense-evasion", "Security tool tampering", "high",
     r"Set-MpPreference[^\n]{0,300}-Disable\w+\s+(?:\$true|1)|Add-MpPreference[^\n]{0,300}-ExclusionPath|"
     r"sc(?:\.exe)?\s+(?:stop|delete|config)\s+(?:windefend|sense|wdboot)|setenforce\s+0|"
     r"systemctl\s+(?:stop|disable)\s+(?:auditd|falcon-sensor|apparmor)",
     ["Set-MpPreference", "Add-MpPreference", "sc stop windefend", "setenforce 0", "systemctl stop auditd"]),
    ("persist_task", "T1053.005", "persistence", "Scheduled task / cron job created", "medium",
     r"schtasks(?:\.exe)?\s+/create|Register-ScheduledTask|crontab\s+(?!-l\b)\S+|>>?\s*/etc/cron",
     ["schtasks /create", "Register-ScheduledTask", "crontab", "/etc/cron"]),
    ("persist_run_key", "T1547.001", "persistence", "Registry Run key persistence", "medium",
     r"reg(?:\.exe)?\s+add\s+[^\n]{0,300}\\Run(?:Once)?\b|(?:Set|New)-ItemProperty[^\n]{0,300}CurrentVersion\\Run",
     ["CurrentVersion\\Run", "reg add"]),
    ("service_install", "T1543.003", "persistence", "Service created", "medium",
     r"\bsc(?:\.exe)?\s+create\s|New-Service\s|systemctl\s+enable\s", ["sc create", "New-Service", "systemctl enable"]),
    ("lateral", "T1021", "lateral-movement", "Remote execution / lateral movement", "high",
     r"psexec(?:64)?(?:\.exe)?\s+\\\\|wmic[^\n]{0,300}/node:|Invoke-Command[^\n]{0,300}-ComputerName|Enter-PSSession|"
     r"winrs(?:\.exe)?\s+-r:|wmiexec|smbexec|atexec", ["psexec", "/node:", "Invoke-Command", "Enter-PSSession", "winrs"]),
    ("discovery", "T1087", "discovery", "Account / domain discovery", "low",
     r"\bwhoami(?:\.exe)?\b|\bnet1?(?:\.exe)?\s+(?:user|group|localgroup)\b|nltest[^\n]{0,300}/(?:domain_trusts|dclist)|"
     r"\bsysteminfo\b|\bipconfig\s+/all|AdFind|Get-AD(?:User|Computer|Group)",
     ["whoami", "net user", "net group", "nltest", "systeminfo", "AdFind"]),
    ("linux_revshell", "T1059.004", "execution", "Reverse shell / download-and-execute", "critical",
     r"/dev/tcp/\d|\bnc(?:at)?\b[^\n]{0,300}\s-e\s|bash\s+-i\s+>&|(?:curl|wget)[^\n|]{0,300}\|\s*(?:ba)?sh\b|"
     r"base64\s+-d[^\n]{0,300}\|\s*(?:ba)?sh|python[23]?\s+-c\s[^\n]{0,300}socket", ["/dev/tcp/", "nc -e", "bash -i", "| sh"]),
    ("exfil_tool", "T1567.002", "exfiltration", "Exfiltration to cloud storage", "high",
     r"\brclone(?:\.exe)?\s+(?:copy|sync)|megacmd|mega-put|curl[^\n]{0,300}(?:\s-T\s|--upload-file)|transfer\.sh",
     ["rclone", "megacmd", "--upload-file", "transfer.sh"]),
    ("archive_stage", "T1560.001", "collection", "Data staged in password-protected archive", "medium",
     r"\b(?:7z|7za|rar|winrar)(?:\.exe)?\s+a\s[^\n]{0,300}\s-p|Compress-Archive|tar\s+-?c[zj]?f\s+/tmp/",
     ["7z a", "rar a", "Compress-Archive", "tar czf /tmp/"]),
]]
OFFICE_RULE = ("office_child", "T1204.002", "execution", "Office application spawned a shell", "high", None,
               ["winword", "excel", "outlook"])
KEYWORDS = {r[0]: r[6] for r in RULES + [OFFICE_RULE]}
