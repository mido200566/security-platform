from __future__ import annotations

import re
import statistics
from collections import defaultdict
from datetime import datetime, timezone

from modules.hunt_analytics import parse_ts

ALIASES = {
    "user": ("user", "username", "user_name", "userPrincipalName", "UserPrincipalName", "upn", "account",
             "AccountName", "TargetUserName", "actor", "userIdentity"),
    "ts": ("timestamp", "@timestamp", "time", "_time", "TimeGenerated", "createdDateTime", "eventTime", "date"),
    "ip": ("src_ip", "ip", "ipAddress", "IPAddress", "client_ip", "ClientIP", "source_ip", "sourceIPAddress"),
    "country": ("country", "geo_country", "countryOrRegion", "Country", "location", "Location"),
    "action": ("action", "event", "event_type", "operation", "Operation", "activity", "eventName",
               "OperationName", "EventID"),
    "outcome": ("outcome", "result", "status", "ResultType", "success", "errorCode"),
    "bytes": ("bytes", "bytes_out", "bytes_sent", "size", "sentbytes", "BytesSent", "file_size"),
    "resource": ("resource", "object", "file", "target", "app", "AppDisplayName", "ObjectId", "url", "bucket"),
    "device": ("device", "host", "workstation", "DeviceName", "computer", "Computer", "user_agent", "deviceDetail"),
    "lat": ("lat", "latitude"),
    "lon": ("lon", "lng", "longitude"),
}
NESTED_KEYS = ("countryOrRegion", "country", "displayName", "deviceId", "userName", "arn", "name")
FAIL_RE = re.compile(r"fail|denied|deny|invalid|error|reject|locked|\bbad\b|\bfalse\b|timeout|unauthori[sz]ed|4625",
                     re.I)
LOGIN_RE = re.compile(r"log.?on|login|sign.?in|authenticat|4624|4625|UserLoggedIn|ConsoleLogin", re.I)
MFA_RE = re.compile(r"mfa|multi.?factor|\bpush\b|2fa|\botp\b|strongauth", re.I)
PRIV_RE = re.compile(r"add\w{0,30}.{0,20}(member|role|admin)|role.?assign|grant|privilege|elevat|\b47(28|32|56)\b|"
                     r"Attach\w{0,30}Policy|Put\w{0,30}Policy|CreateAccessKey", re.I)
DOWNLOAD_RE = re.compile(r"download|export|FileSync|GetObject|copy", re.I)
DELETE_RE = re.compile(r"delet|remov|purge|wipe|DeleteObject", re.I)


def _pick(event: dict, field: str):
    for key in ALIASES[field]:
        value = event.get(key)
        if isinstance(value, dict):
            value = next((value[k] for k in NESTED_KEYS if value.get(k) not in (None, "")), None)
        if value not in (None, ""):
            return value
    return None


def _failed(event: dict) -> bool:
    outcome = _pick(event, "outcome")
    if isinstance(outcome, bool):
        return not outcome
    text = f"{outcome or ''} {_pick(event, 'action') or ''}"
    return bool(FAIL_RE.search(text)) or (str(outcome).isdigit() and str(outcome) != "0")


def _num(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def normalize(events: list) -> list[dict]:
    out = []
    for i, e in enumerate(events or []):
        if not isinstance(e, dict) or not (user := _pick(e, "user")):
            continue
        if (t := parse_ts(str(_pick(e, "ts") or ""))) is None:
            continue
        action = str(_pick(e, "action") or "")
        out.append({"i": i, "user": str(user).lower(), "t": t, "hour": datetime.fromtimestamp(t, timezone.utc).hour,
                    "day": datetime.fromtimestamp(t, timezone.utc).date().isoformat(), "action": action,
                    "ip": str(_pick(e, "ip") or "") or None, "country": str(_pick(e, "country") or "") or None,
                    "device": str(_pick(e, "device") or "") or None, "resource": str(_pick(e, "resource") or "") or None,
                    "bytes": _num(_pick(e, "bytes")) or 0.0, "lat": _num(_pick(e, "lat")), "lon": _num(_pick(e, "lon")),
                    "fail": _failed(e), "login": bool(LOGIN_RE.search(action)) or not action,
                    "mfa": bool(MFA_RE.search(action)), "priv": bool(PRIV_RE.search(action)),
                    "download": bool(DOWNLOAD_RE.search(action)), "delete": bool(DELETE_RE.search(action))})
    return sorted(out, key=lambda ev: ev["t"])


def daily(events: list[dict]) -> dict[str, dict[str, dict]]:
    days: dict[str, dict[str, dict]] = defaultdict(lambda: defaultdict(lambda: {"bytes": 0.0, "resources": set()}))
    for ev in events:
        bucket = days[ev["user"]][ev["day"]]
        bucket["bytes"] += ev["bytes"]
        if ev["resource"]:
            bucket["resources"].add(ev["resource"])
    return days


def profiles(baseline: list[dict]) -> dict[str, dict]:
    by_user: dict[str, list[dict]] = defaultdict(list)
    for ev in baseline:
        by_user[ev["user"]].append(ev)
    days = daily(baseline)
    out = {}
    for user, evs in by_user.items():
        ok = [e for e in evs if not e["fail"]]
        volumes = [d["bytes"] for d in days[user].values()]
        breadth = [len(d["resources"]) for d in days[user].values()]
        out[user] = {"events": len(evs), "hours": {(e["hour"] + d) % 24 for e in ok for d in (-1, 0, 1)},
                     "ips": {e["ip"] for e in ok if e["ip"]},
                     "countries": {e["country"] for e in ok if e["country"]},
                     "devices": {e["device"] for e in ok if e["device"]},
                     "bytes_mean": statistics.fmean(volumes) if volumes else 0.0,
                     "bytes_std": statistics.pstdev(volumes) if len(volumes) > 1 else 0.0,
                     "breadth_mean": statistics.fmean(breadth) if breadth else 0.0, "days": len(volumes)}
    return out
