# Security Policy

## Honest Security Model

WordYeah Captcha raises the computational and protocol cost of automated abuse using
stateless-signing + one-time-consumed SHA-256 Proof-of-Work, per-IP and subnet
(`/24` IPv4, `/64` IPv6) adaptive difficulty escalation, sitekey burst protection,
and strict `Origin`/`Referer` enforcement.

Proof-of-Work stops the vast majority (>90%) of headless scripts, credential stuffers,
and mass-spam bots. It is **not** a standalone defense against targeted, well-funded
human click-farms or dedicated native-code attackers. Always combine it with:
1. Edge/origin rate limiting (`limit_req` / Fail2ban).
2. Account-level controls (email/SMS verification, MFA, Passkeys).
3. Content moderation for user-generated text.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via `security@wordyeah.com` or
a private repository security advisory rather than opening a public issue.
