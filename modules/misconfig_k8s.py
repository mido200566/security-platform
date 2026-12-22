from __future__ import annotations

import re

from modules.misconfig_rules import SECRET_NAME, hit

POD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}
SECRET_KEY = re.compile(rf"(?i){SECRET_NAME}")


class Ctx:
    def __init__(self, path: str, text: str) -> None:
        self.path, self.lines, self.hits = path, text.splitlines(), []

    def line(self, *needles) -> int | None:
        found = next((i for i, ln in enumerate(self.lines, 1) if all(str(n) in ln for n in needles)), None)
        if found is None and needles and str(needles[0]).startswith("- "):
            return self.line(str(needles[0])[2:], *needles[1:])
        return found

    def add(self, rule, sev, cwe, title, fix, where: str, *needles) -> None:
        self.hits.append(hit(rule, self.path, self.line(*needles) if needles else None, sev, cwe, title, fix, where))


def unpinned(image: str) -> bool:
    return "@sha256:" not in image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest"))


def literal_secrets(env) -> list[str]:
    pairs = list(env.items()) if isinstance(env, dict) else [
        (e.get("name"), e.get("value")) if isinstance(e, dict) else (str(e).split("=", 1) + [""])[:2] for e in env]
    return [str(k) for k, v in pairs if k and SECRET_KEY.search(str(k)) and v and not str(v).startswith("${")]


def pod_spec(doc: dict) -> dict:
    spec = doc.get("spec") or {}
    if doc.get("kind") == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    return spec if doc.get("kind") == "Pod" else ((spec.get("template") or {}).get("spec") or {})


def check_kubernetes(ctx: Ctx, docs: list) -> None:
    for doc in (d for d in docs if isinstance(d, dict)):
        kind, name = doc.get("kind"), (doc.get("metadata") or {}).get("name", "?")
        where = f"{kind}/{name}"
        if kind in POD_KINDS:
            spec = pod_spec(doc)
            for key in ("hostNetwork", "hostPID", "hostIPC"):
                if spec.get(key) is True:
                    ctx.add(f"k8s_{key}", "high", "CWE-250", f"{key} enabled", f"Remove {key}", where, f"{key}: true")
            for vol in spec.get("volumes") or []:
                if path := (vol.get("hostPath") or {}).get("path"):
                    sock = "docker.sock" in path or "containerd.sock" in path
                    ctx.add("k8s_hostpath", "critical" if sock else "high", "CWE-668", f"hostPath volume mounts {path}",
                            "Use emptyDir, PVCs or projected volumes instead of hostPath", where, path)
            pod_sc = spec.get("securityContext") or {}
            for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                check_container(ctx, c, pod_sc, f"{where} container {c.get('name', '?')}")
        elif kind == "Service" and (doc.get("spec") or {}).get("type") in ("LoadBalancer", "NodePort"):
            ctx.add("k8s_exposed_svc", "low", "CWE-284", f"Service exposed outside the cluster ({doc['spec']['type']})",
                    "Use ClusterIP behind an ingress with auth/TLS, or restrict loadBalancerSourceRanges", where,
                    f"type: {doc['spec']['type']}")
        elif kind in ("Role", "ClusterRole"):
            for rule in doc.get("rules") or []:
                if "*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or []):
                    ctx.add("k8s_rbac_wildcard", "critical", "CWE-269", "RBAC role grants * on *",
                            "List explicit verbs and resources", where, "*")
                elif "secrets" in (rule.get("resources") or []) and {"get", "list", "*"} & set(rule.get("verbs") or []):
                    ctx.add("k8s_rbac_secrets", "medium", "CWE-269", "RBAC role can read Secrets",
                            "Limit Secret access with resourceNames", where, "secrets")
        elif kind in ("RoleBinding", "ClusterRoleBinding") and (doc.get("roleRef") or {}).get("name") == "cluster-admin":
            ctx.add("k8s_cluster_admin", "high", "CWE-269", "Binding grants cluster-admin",
                    "Bind a least-privilege role instead", where, "cluster-admin")


def check_container(ctx: Ctx, c: dict, pod_sc: dict, where: str) -> None:
    sc = {**pod_sc, **(c.get("securityContext") or {})}
    name = c.get("name", "")
    if sc.get("privileged") is True:
        ctx.add("k8s_privileged", "critical", "CWE-250", "Privileged container", "Remove privileged: true", where,
                "privileged: true")
    if sc.get("runAsUser") == 0:
        ctx.add("k8s_run_as_root", "high", "CWE-250", "Container runs as UID 0", "Set runAsUser to a non-zero UID",
                where, "runAsUser: 0")
    elif sc.get("runAsNonRoot") is not True and sc.get("runAsUser") is None:
        ctx.add("k8s_may_run_root", "medium", "CWE-250", "runAsNonRoot not enforced", "Set runAsNonRoot: true", where,
                f"- name: {name}")
    if sc.get("allowPrivilegeEscalation") is not False:
        ctx.add("k8s_priv_esc", "medium", "CWE-269", "Privilege escalation not disabled",
                "Set allowPrivilegeEscalation: false", where, f"- name: {name}")
    if caps := DANGEROUS_CAPS & {str(x).upper() for x in ((sc.get("capabilities") or {}).get("add") or [])}:
        ctx.add("k8s_caps", "high", "CWE-250", f"Dangerous capabilities added: {', '.join(sorted(caps))}",
                "Drop ALL capabilities and add back only what is required", where, sorted(caps)[0])
    if (image := c.get("image")) and unpinned(str(image)):
        ctx.add("k8s_unpinned", "medium", "CWE-1357", f"Unpinned image {image}", "Pin a version tag or digest",
                where, image)
    if not (c.get("resources") or {}).get("limits"):
        ctx.add("k8s_no_limits", "low", "CWE-770", "No resource limits", "Set CPU and memory limits", where,
                f"- name: {name}")
    for key in literal_secrets(c.get("env") or []):
        ctx.add("k8s_env_secret", "high", "CWE-798", f"Secret '{key}' set as a literal env value",
                "Use valueFrom.secretKeyRef", where, key)
