from __future__ import annotations

import json

import yaml

from modules.misconfig_k8s import DANGEROUS_CAPS, Ctx, check_kubernetes, literal_secrets, unpinned

DB_PORTS = {"3306", "5432", "6379", "27017", "9200", "11211", "1433", "5984"}


def check_compose(ctx: Ctx, doc: dict) -> None:
    for name, svc in ((doc or {}).get("services") or {}).items():
        svc, where = svc or {}, f"service {name}"
        if svc.get("privileged") is True:
            ctx.add("dc_privileged", "critical", "CWE-250", "Privileged container", "Remove privileged: true", where,
                    "privileged")
        for key in ("network_mode", "pid", "ipc"):
            if svc.get(key) == "host":
                ctx.add(f"dc_host_{key}", "high", "CWE-250", f"{key}: host shares the host namespace",
                        f"Remove {key}: host", where, f"{key}:")
        if any("docker.sock" in str(v) for v in svc.get("volumes") or []):
            ctx.add("dc_docker_sock", "critical", "CWE-668", "Docker socket mounted (host takeover)",
                    "Remove the docker.sock mount or use a restricted socket proxy", where, "docker.sock")
        if caps := DANGEROUS_CAPS & {str(x).upper() for x in svc.get("cap_add") or []}:
            ctx.add("dc_caps", "high", "CWE-250", f"Dangerous capabilities added: {', '.join(sorted(caps))}",
                    "Drop capabilities you do not need", where, sorted(caps)[0])
        if str(svc.get("user", "")).split(":")[0] in ("root", "0"):
            ctx.add("dc_root", "high", "CWE-250", "Service runs as root", "Run as a non-root user", where, "user:")
        for port in svc.get("ports") or []:
            parts = str(port.get("published", "") if isinstance(port, dict) else port).split(":")
            if parts[-1].split("/")[0] in DB_PORTS and not str(port).startswith("127.0.0.1"):
                ctx.add("dc_db_port", "medium", "CWE-284", f"Data store port {parts[-1]} published on all interfaces",
                        "Bind to 127.0.0.1 or keep it on an internal network", where, parts[-1])
        if (image := svc.get("image")) and unpinned(str(image)):
            ctx.add("dc_unpinned", "medium", "CWE-1357", f"Unpinned image {image}", "Pin a version tag or digest",
                    where, image)
        for key in literal_secrets(svc.get("environment") or []):
            ctx.add("dc_env_secret", "high", "CWE-798", f"Secret '{key}' hardcoded in environment",
                    "Use docker secrets or an env_file excluded from VCS", where, key)


def check_iam(ctx: Ctx, doc: dict) -> None:
    stmts = doc.get("Statement") or []
    for i, s in enumerate([stmts] if isinstance(stmts, dict) else stmts):
        if not isinstance(s, dict) or s.get("Effect") != "Allow":
            continue
        actions = [s["Action"]] if isinstance(s.get("Action"), str) else s.get("Action") or []
        resources = [s["Resource"]] if isinstance(s.get("Resource"), str) else s.get("Resource") or []
        principal, where = s.get("Principal"), f"Statement[{i}] {s.get('Sid', '')}".strip()
        if "*" in actions and "*" in resources:
            ctx.add("iam_admin", "critical", "CWE-269", "Allows * on * (full admin)", "Grant specific actions/resources",
                    where, '"*"')
        elif wild := [a for a in actions if str(a).endswith(":*")]:
            ctx.add("iam_service_wildcard", "high", "CWE-269", f"Wildcard service actions: {', '.join(wild[:3])}",
                    "List only the actions required", where, wild[0])
        if any(a.lower() == "iam:passrole" for a in actions) and "*" in resources:
            ctx.add("iam_passrole", "high", "CWE-269", "iam:PassRole on any role (privilege escalation)",
                    "Restrict PassRole to specific role ARNs", where, "PassRole")
        if (principal == "*" or (isinstance(principal, dict) and "*" in principal.values())) and not s.get("Condition"):
            ctx.add("iam_public", "critical", "CWE-732", "Policy grants access to any principal (public)",
                    "Restrict Principal or add a Condition (aws:SourceArn, aws:PrincipalOrgID)", where, "Principal")
        if s.get("NotAction"):
            ctx.add("iam_notaction", "medium", "CWE-269", "Allow with NotAction grants everything else",
                    "Use explicit Action lists", where, "NotAction")


MAX_YAML_SIZE, MAX_YAML_DEPTH = 500_000, 60


def _expanded_size(node, seen: dict) -> int:
    """Nodes plus characters with every alias written out. A few lines of aliases can mean gigabytes."""
    if id(node) in seen:
        if seen[id(node)] is None:
            raise yaml.YAMLError("self-referencing alias")
        return seen[id(node)]
    seen[id(node)] = None
    size = 1
    if isinstance(node, yaml.ScalarNode):
        size += len(node.value)
    elif isinstance(node, yaml.SequenceNode):
        size += sum(_expanded_size(child, seen) for child in node.value)
    else:
        size += sum(_expanded_size(part, seen) for pair in node.value for part in pair)
    if size > MAX_YAML_SIZE:
        raise yaml.YAMLError("document expands too far (alias bomb?)")
    seen[id(node)] = size
    return size


def load_yaml(text: str) -> list:
    # PyYAML takes many seconds on thousands of nested brackets, so refuse them before parsing.
    depth = 0
    for char in text:
        depth = depth + 1 if char in "[{" else max(depth - 1, 0) if char in "]}" else depth
        if depth > MAX_YAML_DEPTH:
            raise yaml.YAMLError("nested too deeply")
    # Check the node graph first: merge keys ("<<") already blow up while the objects are being built.
    seen: dict = {}
    total = sum(_expanded_size(node, seen) for node in yaml.compose_all(text, Loader=yaml.SafeLoader) if node)
    if total > MAX_YAML_SIZE:
        raise yaml.YAMLError("document expands too far (alias bomb?)")
    return list(yaml.safe_load_all(text))


def scan_structured(path: str, text: str, ctype: str | None) -> tuple[list[dict], str | None]:
    ctx = Ctx(path, text)
    try:
        if ctype == "kubernetes":
            check_kubernetes(ctx, load_yaml(text))
        elif ctype == "compose":
            check_compose(ctx, next(iter(load_yaml(text)), None))
        elif ctype == "iam":
            check_iam(ctx, json.loads(text))
    # ValueError covers bad JSON and impossible YAML dates such as 2001-99-99.
    except (yaml.YAMLError, ValueError, AttributeError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        return ctx.hits, f"{path}: could not parse {ctype} ({type(exc).__name__})"
    return ctx.hits, None
