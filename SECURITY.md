# Security policy

## Reporting a problem

Please report vulnerabilities privately with GitHub's "Report a vulnerability" button on the Security tab of this
repository. Do not open a public issue with exploit details. This is a personal project, so there is no guaranteed
response time.

## Intended use

A single user on their own computer. It has no user accounts, TLS, rate limiting or audit log. Do not expose it to the
internet.

## What is protected

| Risk | Control |
|---|---|
| Other machines on the network | Binds to 127.0.0.1; non-local access needs `API_TOKEN` |
| DNS rebinding | Unknown `Host` headers are refused when no token is set |
| Cross-site requests from your browser | Cross-origin POSTs are refused; no CORS by default |
| Large or hostile input | Body and field size limits; YAML alias bombs refused; modules are time-tested against repetitive input |
| Information leaks in errors | Generic messages; details only in the server console |
| Text in logs or emails trying to steer the model | Model output is validated and mostly may only raise severity |

## Known gaps

- Model output can be wrong or manipulated. Review it before acting.
- A reverse proxy on the same machine makes every client look local. Set `API_TOKEN` and `ALLOWED_HOSTS` if you use one.
- Only direct dependencies are pinned, without hashes.
- There is no per-request time limit. A pattern that turns out to be slow on some input would block the server.
- Secret redaction is pattern matching. Multi-line values (except PEM private keys), XML, command-line arguments
  and other formats listed in the README can slip through, and modules other than the secrets, code and
  configuration scanners do not redact at all.
- Lookups send indicators to third parties (see the README). Use `--offline` for sensitive data.

## Secrets

Keep keys in `.env`, which is git-ignored. Example credentials in this repository are fake.
