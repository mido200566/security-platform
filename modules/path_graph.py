from __future__ import annotations

import heapq
import math

ATTACKER = "__attacker__"
CRITICALITY = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
CRITICAL_TYPES = {"dc", "domain_controller", "database", "db", "backup", "pki", "hypervisor", "identity", "vault"}
SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}
CRED_VIAS = {"credential", "admin", "assume_role", "trust"}
VIA_P = {"credential": 0.9, "admin": 0.85, "assume_role": 0.85, "trust": 0.6, "smb": 0.4, "rdp": 0.35,
         "winrm": 0.35, "ssh": 0.3, "http": 0.3, "network": 0.2, "exposed": 0.15, "phishing": 0.3}
VIA_TECHNIQUE = {"credential": "T1078", "admin": "T1078.002", "assume_role": "T1078.004", "trust": "T1199",
                 "smb": "T1021.002", "rdp": "T1021.001", "winrm": "T1021.006", "ssh": "T1021.004", "http": "T1210",
                 "network": "T1210", "exposed": "T1133", "phishing": "T1566"}
VIAS = tuple(v for v in VIA_P if v not in ("exposed", "phishing"))


def normalize_asset(raw: dict) -> dict:
    vulns = []
    for v in raw.get("vulns") or []:
        v = {"id": v} if isinstance(v, str) else v
        cvss = v.get("cvss") or v.get("cvss_score") or SEVERITY_CVSS.get(str(v.get("severity", "")).lower())
        vulns.append({"id": str(v.get("id") or v.get("cve") or v.get("title") or "vulnerability").strip(),
                      "cvss": float(cvss) if cvss else None,
                      "kev": bool(v.get("kev") or v.get("known_exploited") or v.get("in_kev"))})
    return {"id": str(raw["id"]).strip(), "type": str(raw.get("type") or "").lower(),
            "exposure": str(raw.get("exposure") or "internal").lower(),
            "criticality": str(raw.get("criticality") or "").lower(), "vulns": vulns}


def impact(assets: list[dict], targets: list[str]) -> dict[str, float]:
    def weight(a: dict) -> float:
        return CRITICALITY.get(a["criticality"], 0.75 if a["type"] in CRITICAL_TYPES else 0.5)
    if targets:
        return {a["id"]: weight(a) for a in assets if a["id"] in targets}
    return {a["id"]: weight(a) for a in assets
            if a["criticality"] in ("high", "critical") or (a["type"] in CRITICAL_TYPES and not a["criticality"])}


def vuln_p(vuln: dict) -> float:
    if vuln.get("kev"):
        return 0.9
    cvss = vuln.get("cvss")
    return 0.15 if cvss is None else 0.75 if cvss >= 9 else 0.55 if cvss >= 7 else 0.3 if cvss >= 4 else 0.15


def best_vuln(asset: dict) -> tuple[float, str | None]:
    scored = [(vuln_p(v), v) for v in asset.get("vulns", [])]
    if not scored:
        return 0.0, None
    p, v = max(scored, key=lambda s: s[0])
    tags = [t for t in ("KEV" if v.get("kev") else "", f"CVSS {v['cvss']}" if v.get("cvss") else "") if t]
    return p, f"{v['id']} ({', '.join(tags)})" if tags else v["id"]


def build(assets: list[dict], edges: list[dict], credentials: list[dict], footholds: list[str]) -> dict:
    graph: dict[str, dict[str, dict]] = {ATTACKER: {}, **{a["id"]: {} for a in assets}}
    for asset_id in footholds:
        graph[ATTACKER][asset_id] = {"from": ATTACKER, "to": asset_id, "via": "foothold", "p": 1.0,
                                     "technique": None, "reason": "assumed breach"}
    vulns = {a["id"]: best_vuln(a) for a in assets}

    def add(src: str, dst: str, via: str, reason: str | None = None) -> None:
        p, technique, why = VIA_P[via], VIA_TECHNIQUE[via], reason or via
        vp, label = vulns[dst]
        if via not in CRED_VIAS and vp > p:
            p, technique, why = vp, "T1190" if src == ATTACKER else "T1210", f"exploit {label}"
        if p > graph[src].get(dst, {}).get("p", 0):
            graph[src][dst] = {"from": src, "to": dst, "via": via, "p": p, "technique": technique, "reason": why}

    for a in assets:
        if a.get("exposure") == "internet":
            add(ATTACKER, a["id"], "exposed", "internet-facing service")
        elif a.get("exposure") == "user":
            add(ATTACKER, a["id"], "phishing", "user targeted by phishing")
    for e in edges:
        add(e["from"], e["to"], e.get("via") or "network", e.get("reason"))
        if e.get("bidirectional"):
            add(e["to"], e["from"], e.get("via") or "network", e.get("reason"))
    for c in credentials:
        for src in c["exposed_on"]:
            for dst in c["admin_on"]:
                if src != dst:
                    add(src, dst, "credential", f"credential {c['account']} cached on {src} is admin on {dst}")
    return graph


def shortest(graph: dict, removed_nodes: frozenset = frozenset(), removed_edges: frozenset = frozenset()):
    dist, prev, heap = {ATTACKER: 0.0}, {}, [(0.0, ATTACKER)]
    while heap:
        d, node = heapq.heappop(heap)
        if d > dist[node]:
            continue
        for nxt, hop in graph[node].items():
            if nxt in removed_nodes or (node, nxt) in removed_edges:
                continue
            if (nd := d - math.log(hop["p"])) < dist.get(nxt, math.inf):
                dist[nxt], prev[nxt] = nd, node
                heapq.heappush(heap, (nd, nxt))
    return dist, prev


def paths(graph: dict, impact: dict[str, float]) -> list[dict]:
    dist, prev = shortest(graph)
    found = []
    for target, weight in impact.items():
        if target not in dist:
            continue
        chain, node = [], target
        while node != ATTACKER:
            chain.append(graph[prev[node]][node])
            node = prev[node]
        likelihood = math.exp(-dist[target])
        found.append({"target": target, "likelihood": round(likelihood, 3), "impact": weight,
                      "risk": round(likelihood * weight, 3), "length": len(chain), "hops": chain[::-1]})
    return sorted(found, key=lambda p: -p["risk"])


def _max_risk(graph: dict, impact: dict, **removed) -> tuple[float, int]:
    dist, _ = shortest(graph, **removed)
    reach = [t for t in impact if t in dist]
    return round(max((math.exp(-dist[t]) * impact[t] for t in reach), default=0.0), 3), len(reach)


def chokepoints(graph: dict, impact: dict, found: list[dict], top: int = 8) -> list[dict]:
    nodes = {h["to"] for p in found for h in p["hops"][:-1]}
    cred_edges = {(h["from"], h["to"]): h["reason"] for p in found for h in p["hops"] if h["via"] in CRED_VIAS}
    results = []
    for node in nodes:
        risk, reach = _max_risk(graph, impact, removed_nodes=frozenset({node}))
        results.append({"kind": "asset", "asset": node, "risk_after": risk, "targets_reachable_after": reach,
                        "paths_through": sum(node in {h["to"] for h in p["hops"]} for p in found)})
    for edge, reason in cred_edges.items():
        risk, reach = _max_risk(graph, impact, removed_edges=frozenset({edge}))
        results.append({"kind": "credential_edge", "asset": edge[0], "to": edge[1], "reason": reason,
                        "risk_after": risk, "targets_reachable_after": reach,
                        "paths_through": sum(any((h["from"], h["to"]) == edge for h in p["hops"]) for p in found)})
    return sorted(results, key=lambda r: (r["risk_after"], -r["paths_through"], r["kind"], r["asset"]))[:top]
