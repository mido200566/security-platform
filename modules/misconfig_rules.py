from __future__ import annotations

import os
import re

from modules import code_rules

TYPE_ALIASES = {"docker": "dockerfile", "k8s": "kubernetes", "kube": "kubernetes", "tf": "terraform",
                "docker-compose": "compose", "gha": "github_actions", "actions": "github_actions", "ssh": "sshd",
                "aws_iam": "iam"}
SECRET_NAME = r"(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIALS?)"

RULES = [(rid, types.split(), re.compile(rx), sev, cwe, title, fix) for rid, types, rx, sev, cwe, title, fix in [
    ("df_unpinned", "dockerfile", r"(?i)^\s*FROM\s+(?!scratch\b)[^\s:@]+(?::latest)?(?:\s+AS\s+\S+)?\s*$", "medium",
     "CWE-1357", "Unpinned base image", "Pin a version tag or digest (image@sha256:...)"),
    ("df_root_user", "dockerfile", r"(?i)^\s*USER\s+(?:root|0)(?::\S+)?\s*$", "high", "CWE-250",
     "Container runs as root", "Create an unprivileged user and switch to it with USER"),
    ("df_add_url", "dockerfile", r"(?i)^\s*ADD\s+https?://", "medium", "CWE-494", "Remote download via ADD",
     "Download with curl and verify a checksum, or COPY a vetted artifact"),
    ("pipe_to_shell", "dockerfile github_actions", r"(?i)\b(?:curl|wget)\b[^|#]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
     "high", "CWE-494", "Remote script piped to shell", "Download, verify checksum/signature, then execute"),
    ("df_secret", "dockerfile", rf"(?i)^\s*(?:ENV|ARG)\s+\w*{SECRET_NAME}\w*[\s=]+\S+", "high", "CWE-798",
     "Secret baked into image layer", "Use BuildKit secrets (--mount=type=secret) or runtime env injection"),
    ("df_ssh", "dockerfile", r"(?i)^\s*EXPOSE\s+(?:.*\s)?22(?:/tcp)?(?:\s|$)", "medium", "CWE-284",
     "SSH exposed from container", "Remove sshd; use docker exec / kubectl exec"),
    ("chmod_777", "dockerfile github_actions", r"\bchmod\s+(?:-R\s+)?0?777\b", "medium", "CWE-732",
     "World-writable permissions", "Grant the minimum permissions needed"),
    ("tf_open_cidr", "terraform", r"[\"'](?:0\.0\.0\.0/0|::/0)[\"']", "high", "CWE-284", "Open to the internet",
     "Restrict CIDR ranges to known networks"),
    ("tf_public_acl", "terraform", r"\bacl\s*=\s*\"public-read(?:-write)?\"", "critical", "CWE-732",
     "Public S3 bucket ACL", "Use private ACL and serve content via CloudFront with OAC"),
    ("tf_public_block", "terraform", r"\b(?:block_public_acls|block_public_policy|ignore_public_acls|"
     r"restrict_public_buckets)\s*=\s*false", "high", "CWE-732", "S3 public access block disabled",
     "Set all four public access block settings to true"),
    ("tf_unencrypted", "terraform", r"\b(?:encrypted|storage_encrypted|encryption_enabled|enable_encryption)\s*=\s*"
     r"false", "high", "CWE-311", "Encryption at rest disabled", "Enable encryption with a KMS key"),
    ("tf_public_db", "terraform", r"\bpublicly_accessible\s*=\s*true", "critical", "CWE-284",
     "Database publicly accessible", "Set publicly_accessible = false and use private subnets"),
    ("tf_imdsv1", "terraform", r"\bhttp_tokens\s*=\s*\"optional\"", "medium", "CWE-918",
     "IMDSv1 allowed (SSRF credential theft)", "Set http_tokens = \"required\""),
    ("tf_public_ip", "terraform", r"\bassociate_public_ip_address\s*=\s*true", "medium", "CWE-284",
     "Instance gets a public IP", "Place instances in private subnets behind a load balancer"),
    ("tf_iam_wildcard", "terraform", r"(?i)\bactions?\s*=\s*\[?\s*\"\*\"", "high", "CWE-269", "Wildcard IAM action",
     "Grant only the specific actions required"),
    ("ngx_tokens", "nginx", r"^\s*server_tokens\s+on\s*;", "low", "CWE-200", "Server version disclosed",
     "Set server_tokens off;"),
    ("ngx_old_tls", "nginx", r"^\s*ssl_protocols\s+[^;]*\b(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)(?![.\d])", "high", "CWE-326",
     "Deprecated TLS/SSL protocol enabled", "Use ssl_protocols TLSv1.2 TLSv1.3;"),
    ("ngx_weak_cipher", "nginx", r"^\s*ssl_ciphers\s+[^;]*(?<![!\w-])(?:RC4|DES|3DES|NULL|EXPORT|MD5|aNULL|eNULL)\b",
     "high", "CWE-327", "Weak TLS cipher allowed", "Use a modern cipher suite (Mozilla intermediate profile)"),
    ("ngx_autoindex", "nginx", r"^\s*autoindex\s+on\s*;", "medium", "CWE-548", "Directory listing enabled",
     "Set autoindex off;"),
    ("ssh_root", "sshd", r"(?i)^\s*PermitRootLogin\s+yes\b", "high", "CWE-250", "Root login over SSH allowed",
     "Set PermitRootLogin no"),
    ("ssh_password", "sshd", r"(?i)^\s*PasswordAuthentication\s+yes\b", "medium", "CWE-307",
     "SSH password authentication enabled", "Use key-based auth and set PasswordAuthentication no"),
    ("ssh_empty", "sshd", r"(?i)^\s*PermitEmptyPasswords\s+yes\b", "critical", "CWE-258", "Empty SSH passwords allowed",
     "Set PermitEmptyPasswords no"),
    ("ssh_proto1", "sshd", r"(?i)^\s*Protocol\s+(?:.*\D)?1\b", "critical", "CWE-327", "SSH protocol 1 enabled",
     "Use Protocol 2 only"),
    ("ssh_x11", "sshd", r"(?i)^\s*X11Forwarding\s+yes\b", "low", "CWE-16", "X11 forwarding enabled",
     "Set X11Forwarding no"),
    ("gha_injection", "github_actions", r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|review_comment|"
     r"discussion|head_commit|commits)\b[^}]*\.(?:title|body|message|name|ref|label|email)\b", "high", "CWE-78",
     "Untrusted event data interpolated into workflow", "Pass the value through env: and quote it in the script"),
    ("gha_head_ref", "github_actions", r"\$\{\{\s*github\.head_ref", "medium", "CWE-78",
     "Attacker-controlled branch name interpolated", "Pass github.head_ref via env: and quote it"),
    ("gha_unpinned", "github_actions", r"^\s*(?:-\s*)?uses:\s*[^@\s]+@(?:master|main|latest|dev)\b", "medium", "CWE-1357",
     "Action pinned to a mutable branch", "Pin third-party actions to a full commit SHA"),
    ("gha_write_all", "github_actions", r"^\s*permissions:\s*write-all\b", "medium", "CWE-269",
     "Workflow token has write-all permissions", "Declare least-privilege permissions per job"),
]]


def detect(path: str, text: str, hint: str | None = None) -> str | None:
    if hint:
        return TYPE_ALIASES.get(hint.strip().lower(), hint.strip().lower())
    name, norm = os.path.basename(path).lower(), path.replace("\\", "/").lower()
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name.endswith((".tf", ".tfvars", ".hcl")):
        return "terraform"
    if "sshd_config" in name:
        return "sshd"
    if ".github/workflows/" in norm or (re.search(r"(?m)^on:", text) and re.search(r"(?m)^jobs:", text)):
        return "github_actions"
    if '"Statement"' in text and text.lstrip().startswith("{"):
        return "iam"
    if re.search(r"(?m)^services:\s*$", text):
        return "compose"
    if re.search(r"(?m)^apiVersion:", text) and re.search(r"(?m)^kind:", text):
        return "kubernetes"
    if "nginx" in name or re.search(r"(?m)^\s*(?:server|http|location\s+\S+)\s*\{", text):
        return "nginx"
    if re.search(r"(?im)^\s*FROM\s+\S+", text) and re.search(r"(?im)^\s*(?:RUN|CMD|ENTRYPOINT)\b", text):
        return "dockerfile"
    return None


def hit(rule: str, path: str, line: int | None, sev: str, cwe: str, title: str, fix: str, snippet: str) -> dict:
    return {"rule": rule, "file": path, "line": line, "severity": sev, "cwe": cwe, "title": title, "fix": fix,
            "snippet": snippet[:code_rules.MAX_SNIPPET]}


def structural(path: str, text: str, ctype: str | None) -> list[dict]:
    out = []
    if ctype == "dockerfile" and not re.search(r"(?im)^\s*USER\s+", text):
        out.append(hit("df_no_user", path, None, "high", "CWE-250", "No USER instruction: container runs as root",
                       "Add a non-root USER before the final CMD/ENTRYPOINT", "(missing USER)"))
    if ctype == "nginx" and re.search(r"listen\s+[^;]*(?:443|ssl)", text) and "Strict-Transport-Security" not in text:
        out.append(hit("ngx_no_hsts", path, None, "medium", "CWE-319", "HTTPS server without HSTS header",
                       'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                       "(missing Strict-Transport-Security)"))
    if ctype == "github_actions" and "pull_request_target" in text and re.search(
            r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", text):
        out.append(hit("gha_pwn_request", path, None, "critical", "CWE-829",
                       "pull_request_target checks out untrusted PR code with secrets available",
                       "Use pull_request, or never build/run PR head code under pull_request_target",
                       "(pull_request_target + head checkout)"))
    return out


def scan_lines(path: str, text: str, ctype: str | None, redacted: dict[int, str]) -> list[dict]:
    rules = [r for r in RULES if ctype is None or ctype in r[1]]
    return [hit(rid, path, n, sev, cwe, title, fix, redacted.get(n, line.strip()))
            for n, line in enumerate(text.splitlines(), 1) if not code_rules.COMMENT.match(line)
            for rid, _, rx, sev, cwe, title, fix in rules if rx.search(line)]
