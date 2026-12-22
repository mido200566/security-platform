from __future__ import annotations

import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime

from modules.hunt_rules import KEYWORDS, OFFICE_RULE, RULES

FIELD_ALIASES = {
    "ts": ("timestamp", "@timestamp", "time", "TimeGenerated", "Timestamp", "_time", "UtcTime", "date"),
    "host": ("host", "hostname", "computer", "Computer", "DeviceName", "ComputerName"),
    "user": ("user", "username", "User", "AccountName", "SubjectUserName", "TargetUserName"),
    "process": ("process", "image", "Image", "process_name", "FileName", "NewProcessName", "exe"),
    "parent": ("parent", "parent_image", "ParentImage", "parent_process", "InitiatingProcessFileName"),
    "cmd": ("command_line", "cmdline", "CommandLine", "ProcessCommandLine", "command", "cmd"),
    "dest": ("dest", "dest_ip", "destination", "DestinationIp", "RemoteIP", "remote_ip", "dst", "query", "domain"),
}
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
OFFICE = re.compile(r"(?i)\b(?:winword|excel|powerpnt|outlook|onenote|msaccess)(?:\.exe)?\b")
SHELLS = re.compile(r"(?i)\b(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)(?:\.exe)?\b")
SEVERITIES = ("none", "low", "medium", "high", "critical")
BEACON_MIN_EVENTS, BEACON_MAX_CV, BEACON_MIN_INTERVAL = 6, 0.25, 10
MAX_SAMPLES, MAX_EVENT_REFS, MAX_SAMPLE_CHARS = 3, 50, 200
KEY_VALUE = re.compile(r'(?<![\w-])([A-Za-z_@][\w@.]{0,40})=("[^"]*"|\S+)')
SYSLOG_HOST = re.compile(r"^\S{0,60}\d{2}:\d{2}:\d{2}\S{0,30}\s{1,5}([\w.-]{1,253})\s{1,5}[\w./-]{1,100}(?:\[\d{1,10}\])?:")
QUERY_FIELDS = {"office_child": ("ParentImage", "InitiatingProcessFileName")}
DEFAULT_QUERY_FIELDS = ("CommandLine", "ProcessCommandLine")


def _pick(event: dict, field: str) -> str | None:
    return next((str(event[k]) for k in FIELD_ALIASES[field] if event.get(k) not in (None, "")), None)


def normalize(events: list | None, logs: str | None) -> list[dict]:
    out = []
    for i, e in enumerate(list(events or []) + [ln for ln in (logs or "").splitlines() if ln.strip()]):
        if isinstance(e, dict):
            ev = {f: _pick(e, f) for f in FIELD_ALIASES}
            ev["raw"] = " ".join(str(v) for v in e.values() if isinstance(v, (str, int, float)))
        else:
            raw, ts, ip, host = str(e), TS_RE.search(str(e)), IP_RE.search(str(e)), SYSLOG_HOST.search(str(e))
            pairs = {k: v.strip('"') for k, v in KEY_VALUE.findall(raw)}
            ev = {f: _pick(pairs, f) for f in FIELD_ALIASES}
            ev |= {"ts": ev["ts"] or (ts and ts.group(0)), "dest": ev["dest"] or (ip and ip.group(0)),
                   "host": ev["host"] or (host and host.group(1)), "cmd": ev["cmd"] or raw, "raw": raw}
        out.append({**ev, "i": i})
    return out


def parse_ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        num = float(value)
        return num / 1000 if num > 1e11 else num
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def detect(events: list[dict]) -> list[dict]:
    found: dict[str, dict] = {}
    for ev in events:
        text = " ".join(filter(None, (ev["process"], ev["cmd"]))) or ev["raw"]
        if ev["cmd"] == ev["raw"]:  # plain log line: the process name is already inside it
            text = ev["raw"]
        matched = [r for r in RULES if r[5].search(text)]
        if ev["parent"] and OFFICE.search(ev["parent"]) and SHELLS.search(text):
            matched.append(OFFICE_RULE)
        for rid, tech, tactic, name, sev, _, _ in matched:
            d = found.setdefault(rid, {"rule": rid, "technique": tech, "tactic": tactic, "name": name, "severity": sev,
                                       "count": 0, "hosts": Counter(), "users": set(), "samples": [], "events": []})
            d["count"] += 1
            d["hosts"][ev["host"] or "unknown"] += 1
            d["users"].update([ev["user"]] if ev["user"] else [])
            if len(d["samples"]) < MAX_SAMPLES and (s := text[:MAX_SAMPLE_CHARS]) not in d["samples"]:
                d["samples"].append(s)
            if len(d["events"]) < MAX_EVENT_REFS:
                d["events"].append(ev["i"])
    if (disc := found.get("discovery")) and max(disc["hosts"].values()) >= 3:
        disc.update(severity="medium", name="Discovery burst (3+ recon commands on one host)")
    for d in found.values():
        d.update(hosts=sorted(d["hosts"]), users=sorted(d["users"]))
    return sorted(found.values(), key=lambda d: (-SEVERITIES.index(d["severity"]), -d["count"]))


def beacons(events: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for ev in events:
        if ev["dest"] and (t := parse_ts(ev["ts"])) is not None:
            groups[(ev["host"] or "unknown", ev["dest"])].append(t)
    out = []
    for (host, dest), times in groups.items():
        gaps = [b - a for a, b in zip(sorted(times), sorted(times)[1:]) if b > a]
        if len(gaps) < BEACON_MIN_EVENTS - 1 or (mean := statistics.mean(gaps)) < BEACON_MIN_INTERVAL:
            continue
        if (cv := statistics.pstdev(gaps) / mean) <= BEACON_MAX_CV:
            out.append({"rule": "beacon", "technique": "T1071", "tactic": "command-and-control", "host": host,
                        "dest": dest, "connections": len(times), "interval_s": round(mean, 1), "jitter": round(cv, 3),
                        "severity": "high" if cv <= 0.1 else "medium"})
    return sorted(out, key=lambda b: b["jitter"])[:10]


def hunt_queries(rule_ids: list[str]) -> list[dict]:
    out = []
    for rid in rule_ids[:5]:
        kw, (spl_field, kql_field) = KEYWORDS[rid], QUERY_FIELDS.get(rid, DEFAULT_QUERY_FIELDS)
        spl = " OR ".join(f'{spl_field}="*{k.replace(chr(34), chr(92) + chr(34))}*"' for k in kw)
        out.append({"rule": rid,
                    "splunk": f"index=* ({spl}) | stats count min(_time) as first max(_time) as last "
                              "by host, user, CommandLine",
                    "kql": f"DeviceProcessEvents | where {kql_field} has_any ({', '.join(map(json.dumps, kw))}) "
                           "| summarize count(), min(Timestamp), max(Timestamp) by DeviceName, AccountName, "
                           "ProcessCommandLine"})
    return out
