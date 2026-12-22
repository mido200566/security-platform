from __future__ import annotations

import math
from collections import defaultdict

SEV_POINTS = {"low": 10, "medium": 25, "high": 45, "critical": 70}
LEVELS = ((70, "critical"), (45, "high"), (25, "medium"), (1, "low"), (0, "none"))
MAX_SPEED_KMH, MIN_TRAVEL_KM, COUNTRY_HOP_S = 900, 500, 7200
BRUTE_WINDOW, BRUTE_MIN_FAILS, BRUTE_ALERT_FAILS, SPRAY_USERS = 3600, 5, 10, 10
MFA_WINDOW, MFA_DENIALS, MFA_APPROVE_S = 600, 5, 1800
MB, MASS_DOWNLOADS, MASS_DELETES, MIN_BASELINE = 1024 * 1024, 100, 50, 20
DEFAULT_HOURS = set(range(7, 20))


def _det(user: str | None, rule: str, severity: str, technique: str, detail: str, events: list[dict]) -> dict:
    return {"user": user, "rule": rule, "severity": severity, "technique": technique, "detail": detail,
            "events": [e["i"] for e in events][:20]}


def _km(a: dict, b: dict) -> float:
    p1, p2 = math.radians(a["lat"]), math.radians(b["lat"])
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(b["lon"] - a["lon"]) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))


def travel(user: str, evs: list[dict]) -> list[dict]:
    ok = [e for e in evs if e["login"] and not e["fail"] and (e["country"] or e["lat"] is not None)]
    out = []
    for a, b in zip(ok, ok[1:]):
        dt, where = max(b["t"] - a["t"], 1), f"{a['country'] or a['ip']} -> {b['country'] or b['ip']}"
        if None not in (a["lat"], a["lon"], b["lat"], b["lon"]):
            if (km := _km(a, b)) >= MIN_TRAVEL_KM and km / (dt / 3600) > MAX_SPEED_KMH:
                out.append(_det(user, "impossible_travel", "high", "T1078",
                                f"{round(km)} km in {round(dt / 60)} min ({where})", [a, b]))
        elif a["country"] and b["country"] and a["country"] != b["country"] and dt < COUNTRY_HOP_S:
            out.append(_det(user, "impossible_travel", "medium", "T1078", f"{where} in {round(dt / 60)} min", [a, b]))
    return out[:3]


def unusual_access(user: str, evs: list[dict], prof: dict | None) -> list[dict]:
    ok = [e for e in evs if e["login"] and not e["fail"]]
    hours = prof["hours"] if prof and prof["events"] >= MIN_BASELINE else DEFAULT_HOURS
    out = []
    if off := [e for e in ok if e["hour"] not in hours]:
        out.append(_det(user, "off_hours", "medium" if len(off) >= 5 else "low", "T1078",
                        f"{len(off)} logon(s) outside usual hours (UTC {sorted({e['hour'] for e in off})})", off))
    if prof:
        if new := [e for e in ok if e["country"] and e["country"] not in prof["countries"]]:
            out.append(_det(user, "new_country", "medium", "T1078",
                            f"first logon from {sorted({e['country'] for e in new})}", new))
        if new := [e for e in ok if e["device"] and e["device"] not in prof["devices"]]:
            out.append(_det(user, "new_device", "low", "T1078", f"new device(s) {sorted({e['device'] for e in new})[:3]}",
                            new))
    return out


def brute_force(user: str, evs: list[dict]) -> list[dict]:
    fails, peak = [], []
    for e in (e for e in evs if e["login"] and not e["mfa"]):
        fails = [f for f in fails if e["t"] - f["t"] <= BRUTE_WINDOW]
        if e["fail"]:
            fails.append(e)
            peak = fails if len(fails) > len(peak) else peak
        elif len(fails) >= BRUTE_MIN_FAILS:
            return [_det(user, "brute_force_success", "high", "T1110",
                         f"{len(fails)} failed logons then success from {e['ip'] or 'unknown IP'}", fails[-5:] + [e])]
    if len(peak) >= BRUTE_ALERT_FAILS:
        return [_det(user, "brute_force", "medium", "T1110", f"{len(peak)} failed logons within 1h", peak)]
    return []


def spray(events: list[dict]) -> tuple[list[dict], list[dict]]:
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e["ip"] and e["login"]:
            by_ip[e["ip"]].append(e)
    sprays, hits = [], []
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e["fail"]]
        start = next((f for f in fails if len({x["user"] for x in fails if 0 <= x["t"] - f["t"] <= BRUTE_WINDOW})
                      >= SPRAY_USERS), None)
        if start:
            users = sorted({f["user"] for f in fails if f["t"] >= start["t"]})
            sprays.append(_det(None, "password_spray", "high", "T1110.003",
                               f"{ip} failed against {len(users)} accounts", [f for f in fails if f["t"] >= start["t"]]))
            for e in evs:
                if not e["fail"] and e["t"] >= start["t"]:
                    hits.append(_det(e["user"], "spray_success", "critical", "T1110.003",
                                     f"successful logon from spraying IP {ip}", [e]))
    return sprays, hits


def mfa_fatigue(user: str, evs: list[dict]) -> list[dict]:
    denials = []
    for e in (e for e in evs if e["mfa"]):
        denials = [d for d in denials if e["t"] - d["t"] <= (MFA_APPROVE_S if not e["fail"] else MFA_WINDOW)]
        if e["fail"]:
            denials.append(e)
        elif len(denials) >= MFA_DENIALS:
            return [_det(user, "mfa_fatigue_success", "critical", "T1621",
                         f"{len(denials)} MFA prompts denied then approved", denials[-5:] + [e])]
    if len(denials) >= MFA_DENIALS:
        return [_det(user, "mfa_fatigue", "medium", "T1621", f"{len(denials)} MFA prompts denied/timed out", denials)]
    return []


def data_activity(user: str, evs: list[dict], days: dict, prof: dict | None, peer_median: float) -> list[dict]:
    out = []
    for day, d in sorted(days.items()):
        vol = d["bytes"]
        if prof and prof["days"] >= 3:
            z = (vol - prof["bytes_mean"]) / max(prof["bytes_std"], prof["bytes_mean"] * 0.25, MB)
            if z >= 3 and vol >= 100 * MB:
                out.append(_det(user, "data_volume", "high" if vol >= 1024 * MB else "medium", "T1567",
                                f"{round(vol / MB)} MB on {day} (z={round(z, 1)} vs baseline)", []))
            if len(d["resources"]) >= max(20, 3 * prof["breadth_mean"]):
                out.append(_det(user, "access_breadth", "medium", "T1213",
                                f"{len(d['resources'])} distinct resources on {day} "
                                f"(baseline {round(prof['breadth_mean'], 1)}/day)", []))
        elif peer_median and vol >= 10 * peer_median and vol >= 500 * MB:
            out.append(_det(user, "data_volume", "medium", "T1567",
                            f"{round(vol / MB)} MB on {day} (>=10x peer median)", []))
    hourly: dict[tuple, list[dict]] = defaultdict(list)
    for e in evs:
        if e["download"] or e["delete"]:
            hourly[("delete" if e["delete"] else "download", int(e["t"] // 3600))].append(e)
    for (kind, _), items in hourly.items():
        if kind == "download" and len(items) >= MASS_DOWNLOADS:
            out.append(_det(user, "mass_download", "medium", "T1530", f"{len(items)} downloads in one hour", items))
        elif kind == "delete" and len(items) >= MASS_DELETES:
            out.append(_det(user, "mass_delete", "high", "T1485", f"{len(items)} deletions in one hour", items))
    if priv := [e for e in evs if e["priv"] and not e["fail"]]:
        out.append(_det(user, "privilege_change", "medium", "T1098",
                        f"{len(priv)} privilege change(s): {sorted({e['action'] for e in priv})[:3]}", priv))
    return out


def score(detections: list[dict]) -> tuple[int, str]:
    points = sum(SEV_POINTS[d["severity"]] for d in detections) + (15 if len({d["rule"] for d in detections}) >= 3 else 0)
    points = min(points, 100)
    return points, next(level for floor, level in LEVELS if points >= floor)
