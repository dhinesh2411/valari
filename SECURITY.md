# Security policy

Valari is a **self-hosted security-testing orchestration platform**. It is
built for authorized security assessments, labs and engagements where the
operator has explicit permission to test the target.

## Authorized use only

- Use Valari only against systems you own or have written authorization to
  test.
- Keep `authorized_by`, `authorization_reference` and scope rules accurate; the
  consent hash is enforced server-side and scope edits require re-confirmation.
- Do not remove the scope gate, consent checks, approval rules or destructive
  command guardrails to “make automation easier”. They are the safety
  boundary.

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability. Use
GitHub's private vulnerability reporting / security advisory feature on the
repository:

1. Open the repository **Security** tab → **Report a vulnerability**.
2. Include the affected version/commit, reproduction steps, impact and any
   proof-of-concept (redact real credentials and target data).
3. Allow reasonable time for a fix before public disclosure.

## Security model highlights

- **Scope first:** deny-wins compiled scope gate runs before approval rules;
  malformed/empty scope fails closed.
- **Consent binding:** authorization is tied to a SHA-256 hash of the exact
  scope rules; scope edits clear consent.
- **Opaque actions:** opaque `valari_run_command` invocations and dangerous
  registry flags force human approval even in full-auto.
- **Destructive guardrail:** destructive SQL/shell patterns and
  download-and-execute pipelines are blocked before rules.
- **Evidence integrity:** evidence is immutable and SHA-256 hashed; reports and
  verifications reference evidence IDs.
- **Secrets:** LLM API keys are AES-256-GCM encrypted with AAD and never
  returned by the API; JWT/encryption keys come from environment configuration.
- **SSRF protection:** shared `internal/netguard` blocks metadata hostnames,
  link-local/multicast/unspecified and metadata IPs at validation, DNS and dial
  time, revalidates redirects and refuses HTTPS→HTTP downgrades. The sandbox
  egress proxy enforces full scope rules and pins dial IPs.
- **RBAC and sanitization:** roles are enforced server-side; blue receives
  sanitized findings/evidence and cannot read raw PoC/report routes.
- **Local backend:** the Android/Termux helper keeps PostgreSQL on a private
  Unix socket (no TCP listener), stores secrets in mode-0600 `~/.valari/.env`,
  and verifies the exported backend binary with SHA-256.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/FAILURE_MODES.md](docs/FAILURE_MODES.md) and
[docs/RUNBOOK.md](docs/RUNBOOK.md) for deployment hardening and known
limitations.
