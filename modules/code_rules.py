from __future__ import annotations

import os
import re

from modules.secrets_scanner import redact_lines
from modules.secrets_scanner import scan_text as scan_secrets

EXT_LANG = {".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js",
            ".java": "java", ".kt": "java", ".php": "php", ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c",
            ".hpp": "c", ".go": "go"}
LANG_ALIASES = {"python": "py", "javascript": "js", "typescript": "js", "node": "js", "nodejs": "js", "kotlin": "java",
                "c++": "c", "cpp": "c", "golang": "go"}
COMMENT = re.compile(r"^\s*(?:#(?!include)|//|/?\*)")
SENSITIVE = r"^(?=.*(?:token|passw|secret|otp|nonce|salt|session|api_?key))"
USER_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE)"
MAX_LINE, MAX_SNIPPET = 500, 160
SECRET_FIX = "Move the secret to a secrets manager or environment variable and rotate it"

RULES = [(rid, langs.split(), re.compile(rx), sev, cwe, title, fix) for rid, langs, rx, sev, cwe, title, fix in [
    ("py_eval", "py", r"(?<![.\w])(?:eval|exec)\s*\(", "high", "CWE-95", "Dynamic code execution",
     "Remove eval/exec; parse input with ast.literal_eval or explicit logic"),
    ("py_shell", "py", r"subprocess\.\w+\(.*shell\s*=\s*True", "high", "CWE-78", "Shell command with shell=True",
     "Pass an argument list with shell=False"),
    ("py_os_system", "py", r"\bos\.(?:system|popen)\s*\(", "high", "CWE-78", "OS command execution via shell",
     "Use subprocess.run with an argument list"),
    ("py_pickle", "py", r"\b(?:c?[pP]ickle|dill|shelve|jsonpickle)\.loads?\s*\(", "high", "CWE-502",
     "Unsafe deserialization", "Never unpickle untrusted data; use JSON with schema validation"),
    ("py_yaml", "py", r"\byaml\.load\s*\((?!.*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)", "medium", "CWE-502",
     "yaml.load without SafeLoader", "Use yaml.safe_load"),
    ("py_sql", "py", r"\.execute(?:many)?\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\+|\.format))", "high", "CWE-89",
     "SQL built from string formatting", "Use parameterized queries (cursor.execute(sql, params))"),
    ("py_tls", "py", r"verify\s*=\s*False", "medium", "CWE-295", "TLS certificate verification disabled",
     "Keep verify=True or pin a CA bundle"),
    ("py_debug", "py", r"(?i)\bdebug\s*=\s*True\b", "medium", "CWE-489", "Debug mode enabled",
     "Load debug flags from config and disable them in production"),
    ("py_mktemp", "py", r"\btempfile\.mktemp\s*\(", "low", "CWE-377", "Insecure temporary file",
     "Use tempfile.mkstemp or NamedTemporaryFile"),
    ("py_random", "py", SENSITIVE + r".*\brandom\.(?:random|randint|choice|randrange|getrandbits)\s*\(", "medium",
     "CWE-338", "Non-cryptographic RNG for a secret value", "Use the secrets module"),
    ("js_eval", "js", r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(", "high", "CWE-95", "Dynamic code execution",
     "Remove eval/new Function; use JSON.parse or explicit logic"),
    ("js_dom_xss", "js", r"\.(?:innerHTML|outerHTML)\s*\+?=|document\.write\s*\(|dangerouslySetInnerHTML", "medium",
     "CWE-79", "Unsafe HTML sink", "Use textContent or sanitize with DOMPurify"),
    ("js_exec", "js", r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", "high", "CWE-78",
     "Shell command built from input", "Use execFile/spawn with an argument array"),
    ("js_sql", "js", r"\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", "high", "CWE-89",
     "SQL built from string interpolation", "Use parameterized queries / placeholders"),
    ("js_tls", "js", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "medium", "CWE-295",
     "TLS certificate verification disabled", "Remove the override and trust a proper CA"),
    ("js_random", "js", SENSITIVE + r".*\bMath\.random\s*\(", "medium", "CWE-338",
     "Non-cryptographic RNG for a secret value", "Use crypto.randomBytes or crypto.randomUUID"),
    ("java_sql", "java", r"(?:createQuery|executeQuery|executeUpdate|prepareStatement|execute)\s*\(\s*\"[^\"]*\"\s*\+",
     "high", "CWE-89", "SQL built from string concatenation", "Use PreparedStatement with ? placeholders"),
    ("java_exec", "java", r"Runtime\.getRuntime\(\)\.exec\s*\(", "high", "CWE-78", "OS command execution",
     "Use ProcessBuilder with a fixed argument list and validate input"),
    ("java_deser", "java", r"\bnew\s+ObjectInputStream\s*\(", "high", "CWE-502", "Java native deserialization",
     "Avoid ObjectInputStream on untrusted data or apply an ObjectInputFilter allowlist"),
    ("java_xxe", "java", r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(", "low",
     "CWE-611", "XML parser may allow external entities", "Disable DTDs and external entities on the factory"),
    ("php_eval", "php", r"(?<![>\w])(?:eval|assert|create_function)\s*\(", "high", "CWE-95", "Dynamic code execution",
     "Remove eval-style calls"),
    ("php_exec", "php", r"(?<![>\w])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*\$", "high", "CWE-78",
     "OS command with variable input", "Avoid shell calls or wrap every argument with escapeshellarg"),
    ("php_sql", "php", r"(?:mysqli?_query|->query)\s*\(.*" + USER_INPUT, "high", "CWE-89",
     "SQL query with request input", "Use PDO prepared statements"),
    ("php_xss", "php", r"\b(?:echo|print)\b.*" + USER_INPUT, "high", "CWE-79", "Request input echoed unescaped",
     "Escape output with htmlspecialchars"),
    ("php_include", "php", r"\b(?:include|require)(?:_once)?\b.*" + USER_INPUT, "critical", "CWE-98",
     "File inclusion from request input", "Map input to an allowlist of files"),
    ("php_unserialize", "php", r"\bunserialize\s*\(", "high", "CWE-502", "Unsafe deserialization",
     "Use json_decode or allowed_classes => false"),
    ("c_unsafe_copy", "c", r"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(", "high", "CWE-120",
     "Unbounded buffer copy", "Use bounded variants (fgets, strncpy/strlcpy, snprintf)"),
    ("c_format", "c", r"\b(?:printf|syslog)\s*\(\s*[A-Za-z_]\w*\s*\)", "medium", "CWE-134",
     "Format string from variable", "Use printf(\"%s\", value)"),
    ("c_system", "c", r"(?<![.\w])(?:system|popen)\s*\(", "medium", "CWE-78", "Shell command execution",
     "Use execve with a fixed argument vector"),
    ("go_sql", "go", r"\.(?:Query|Exec|QueryRow)(?:Context)?\s*\(.*(?:fmt\.Sprintf|\"\s*\+)", "high", "CWE-89",
     "SQL built from string formatting", "Use placeholders with query arguments"),
    ("go_tls", "go", r"InsecureSkipVerify\s*:\s*true", "medium", "CWE-295", "TLS certificate verification disabled",
     "Remove InsecureSkipVerify"),
    ("go_exec", "go", r"exec\.Command\s*\(\s*\"(?:sh|bash|cmd(?:\.exe)?)\"", "medium", "CWE-78",
     "Command run through a shell", "Call the binary directly with separate arguments"),
    ("weak_hash", "any", r"(?i)(?<![\w-])(?:md5|sha1)\s*\(|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|"
     r"createHash\(\s*['\"](?:md5|sha1)['\"]", "medium", "CWE-328", "Weak hash algorithm",
     "Use SHA-256+ for integrity and bcrypt/argon2 for passwords"),
    ("weak_cipher", "any", r"(?i)\bAES/ECB|\bMODE_ECB\b|['\"](?:DES|DESede|RC4)['\"/]", "medium", "CWE-327",
     "Weak cipher or ECB mode", "Use AES-GCM or ChaCha20-Poly1305"),
    ("jwt_no_verify", "any", r"(?i)algorithms?['\"]?\s*[=:]\s*\[?\s*['\"]none['\"]|verify_signature['\"]?\s*:\s*False",
     "high", "CWE-347", "JWT signature not verified", "Require a fixed signing algorithm and verify signatures"),
    ("cors_wildcard", "any", r"Access-Control-Allow-Origin['\"]?\s*[,:=]\s*['\"]\*|allow_origins\s*=\s*\[\s*['\"]\*",
     "low", "CWE-942", "CORS allows any origin", "Restrict allowed origins to known hosts"),
]]


def language(path: str, hint: str | None = None) -> str | None:
    if lang := EXT_LANG.get(os.path.splitext(path)[1].lower()):
        return lang
    hint = (hint or "").strip().lower()
    return LANG_ALIASES.get(hint, hint) or None


def scan(path: str, text: str, lang: str | None) -> tuple[list[dict], dict[int, str]]:
    secrets, redacted = scan_secrets(text, path), redact_lines(text)
    rules = [r for r in RULES if lang is None or "any" in r[1] or lang in r[1]]
    hits = [{"rule": f"secret:{s['type']}", "file": path, "line": s["line"], "severity": s["severity"],
             "cwe": "CWE-798", "title": f"Hardcoded {s['type'].replace('_', ' ')}", "fix": SECRET_FIX,
             "snippet": redacted.get(s["line"], "")[:MAX_SNIPPET], "test_file": s["test_file"]} for s in secrets]
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_LINE or COMMENT.match(line):
            continue
        hits += [{"rule": rid, "file": path, "line": lineno, "severity": sev, "cwe": cwe, "title": title, "fix": fix,
                  "snippet": redacted.get(lineno, line.strip())[:MAX_SNIPPET]}
                 for rid, _, rx, sev, cwe, title, fix in rules if rx.search(line)]
    return sorted(hits, key=lambda h: h["line"]), redacted


def numbered(text: str, redacted: dict[int, str]) -> str:
    return "\n".join(f"{i}: {redacted.get(i, line)}" for i, line in enumerate(text.splitlines(), 1))
