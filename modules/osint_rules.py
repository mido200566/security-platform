from __future__ import annotations

RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
               5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
NEW_DOMAIN_DAYS, EXPIRY_WARN_DAYS, MAX_DIGEST_ITEMS = 30, 30, 10


def flag(severity: str, issue: str) -> dict:
    return {"severity": severity, "issue": issue}


def email_flags(dns: dict) -> list[dict]:
    if dns.get("status") != "ok":
        return []
    flags = []
    if not dns["spf"]:
        flags.append(flag("medium", "No SPF record: mail claiming to be from this domain cannot be validated"))
    elif dns["spf_all"] in ("+", "?"):
        flags.append(flag("high" if dns["spf_all"] == "+" else "medium", f"Permissive SPF '{dns['spf_all']}all'"))
    if not dns["dmarc"]:
        flags.append(flag("medium", "No DMARC record: spoofed mail from this domain is not rejected"))
    elif dns["dmarc_policy"] == "none":
        flags.append(flag("low", "DMARC policy is p=none (monitor only, spoofed mail still delivered)"))
    if not dns["records"].get("CAA"):
        flags.append(flag("low", "No CAA record: any certificate authority may issue certificates"))
    return flags


def domain_flags(whois: dict, subs: dict) -> list[dict]:
    flags = []
    if whois.get("status") == "ok":
        if whois["age_days"] is not None and whois["age_days"] < NEW_DOMAIN_DAYS:
            flags.append(flag("high", f"Domain registered only {whois['age_days']} days ago"))
        if whois["expires_in_days"] is not None and whois["expires_in_days"] < EXPIRY_WARN_DAYS:
            flags.append(flag("medium", f"Domain expires in {whois['expires_in_days']} days (takeover risk)"))
    if subs.get("status") == "ok" and subs["sensitive"]:
        flags.append(flag("medium", f"{len(subs['sensitive'])} sensitive-looking subdomains in CT logs: "
                                    f"{', '.join(subs['sensitive'][:5])}"))
    return flags


def reputation_flags(e: dict) -> list[dict]:
    src, who, flags = e.get("sources", {}), e.get("indicator"), []
    if (ab := src.get("abuseipdb", {})).get("status") == "ok" and ab["abuse_score"] >= 50:
        flags.append(flag("high", f"{who} has AbuseIPDB confidence score {ab['abuse_score']}"))
    if (sh := src.get("shodan", {})).get("status") == "ok":
        if risky := sorted(f"{RISKY_PORTS[p]}/{p}" for p in sh["ports"] if p in RISKY_PORTS):
            flags.append(flag("high", f"{who} exposes {', '.join(risky)} to the internet"))
        if sh["vulns"]:
            flags.append(flag("high", f"{who} has {len(sh['vulns'])} CVEs per Shodan: {', '.join(sh['vulns'][:5])}"))
    if (vt := src.get("virustotal", {})).get("status") == "ok" and (n := vt["stats"].get("malicious", 0)):
        flags.append(flag("high", f"{who} flagged malicious by {n} VirusTotal engines"))
    return flags


def slim_reputation(e: dict) -> dict:
    src = e.get("sources", {})
    vt, ab, sh = (src.get(k, {}) for k in ("virustotal", "abuseipdb", "shodan"))
    out = {"indicator": e.get("indicator"), "risk": e.get("risk"), "vt_malicious": vt.get("stats", {}).get("malicious"),
           "abuse_score": ab.get("abuse_score"), "isp": ab.get("isp"), "org": sh.get("org"),
           "ports": sh.get("ports"), "vulns": (sh.get("vulns") or [])[:MAX_DIGEST_ITEMS]}
    return {k: v for k, v in out.items() if v not in (None, [], "")}


def digest(intel: dict) -> dict:
    out = {}
    for name, value in intel.items():
        if isinstance(value, dict) and value.get("status") == "ok":
            out[name] = {k: v[:MAX_DIGEST_ITEMS] if isinstance(v, list) else v
                         for k, v in value.items() if k != "status" and v not in (None, [], {}, "")}
        elif name in ("reputation", "hosts", "apex"):
            out[name] = value
    return out
