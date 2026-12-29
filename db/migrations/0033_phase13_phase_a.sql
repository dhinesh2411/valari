-- ═══════════════════════════════════════════════════════════════════════════════
-- Hackbot 0033 — Phase A (HackPilot 2.4): source scans, validation councils,
-- finding reviews, PoC attack/control runs, and destructive-action policy.
-- ═══════════════════════════════════════════════════════════════════════════════

-- Destructive shell commands are blocked by default; an operator can opt an
-- engagement in explicitly (the guardrail and approval gates still audit).
ALTER TABLE engagements ADD COLUMN allow_destructive boolean NOT NULL DEFAULT false;

-- White-box source scanning (read-only snapshot + coverage plan + candidates).
CREATE TABLE source_scans (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id   uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id         uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    llm_profile_id  uuid REFERENCES llm_profiles(id) ON DELETE SET NULL,
    name            text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 200),
    root_path       text NOT NULL,
    snapshot_dir    text NOT NULL DEFAULT '',
    status          text NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','running','completed','partial','failed','cancelled')),
    phase           text NOT NULL DEFAULT '',
    error           text NOT NULL DEFAULT '',
    inventory       jsonb NOT NULL DEFAULT '{}'::jsonb
                    CHECK (jsonb_typeof(inventory) = 'object'),
    plan            jsonb NOT NULL DEFAULT '{}'::jsonb
                    CHECK (jsonb_typeof(plan) = 'object'),
    summary         jsonb NOT NULL DEFAULT '{}'::jsonb
                    CHECK (jsonb_typeof(summary) = 'object'),
    options         jsonb NOT NULL DEFAULT '{}'::jsonb
                    CHECK (jsonb_typeof(options) = 'object'),
    created_by      text NOT NULL DEFAULT '',
    started_at      timestamptz,
    finished_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX source_scans_engagement_idx ON source_scans (engagement_id, created_at DESC);
CREATE INDEX source_scans_status_idx ON source_scans (status, created_at);
CREATE TRIGGER source_scans_touch BEFORE UPDATE ON source_scans
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE source_candidates (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_scan_id   uuid NOT NULL REFERENCES source_scans(id) ON DELETE CASCADE,
    task_id          uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    fingerprint      text NOT NULL CHECK (length(fingerprint) BETWEEN 1 AND 128),
    title            text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 500),
    severity         text NOT NULL DEFAULT 'medium'
                     CHECK (severity IN ('low','medium','high','critical')),
    cwe              text NOT NULL DEFAULT '',
    vulnerability_class text NOT NULL DEFAULT '',
    file             text NOT NULL,
    line             integer NOT NULL CHECK (line >= 1),
    end_line         integer NOT NULL CHECK (end_line >= line),
    summary          text NOT NULL DEFAULT '',
    evidence         text NOT NULL DEFAULT '',
    data_flow        text NOT NULL DEFAULT '',
    impact           text NOT NULL DEFAULT '',
    remediation      text NOT NULL DEFAULT '',
    state            text NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending','validated','rejected','uncertain','hardening')),
    validation_reason text NOT NULL DEFAULT '',
    advocate_verdict jsonb,
    skeptic_verdict  jsonb,
    judge_verdict    jsonb,
    poc              jsonb NOT NULL DEFAULT '{}'::jsonb
                     CHECK (jsonb_typeof(poc) = 'object'),
    finding_id       uuid REFERENCES findings(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_scan_id, fingerprint)
);
CREATE INDEX source_candidates_scan_idx ON source_candidates (source_scan_id, severity, created_at);
CREATE INDEX source_candidates_state_idx ON source_candidates (state);
CREATE TRIGGER source_candidates_touch BEFORE UPDATE ON source_candidates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Independent validation council (advocate / skeptic / judge) for a finding.
CREATE TABLE validation_councils (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id  uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status      text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued','running','completed','failed')),
    advocate    jsonb,
    skeptic     jsonb,
    judge       jsonb,
    verdict     text NOT NULL DEFAULT ''
                CHECK (verdict IN ('','validated','rejected','uncertain')),
    severity    text NOT NULL DEFAULT ''
                CHECK (severity IN ('','info','low','medium','high','critical')),
    cwe         text NOT NULL DEFAULT '',
    reason      text NOT NULL DEFAULT '',
    error       text NOT NULL DEFAULT '',
    created_by  text NOT NULL DEFAULT '',
    started_at  timestamptz,
    finished_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX validation_councils_finding_idx ON validation_councils (finding_id, created_at DESC);

-- Review/consolidation pass for a task's findings (duplicate groups, drops, hardening).
CREATE TABLE finding_reviews (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id       uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','running','completed','failed')),
    summary       jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (jsonb_typeof(summary) = 'object'),
    error         text NOT NULL DEFAULT '',
    created_by    text NOT NULL DEFAULT '',
    started_at    timestamptz,
    finished_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_reviews_task_idx ON finding_reviews (task_id, created_at DESC);

-- Executed PoC scripts: plain run must show the effect, control run must not.
CREATE TABLE finding_poc_runs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status          text NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','running','proven','unproven','failed')),
    language        text NOT NULL DEFAULT 'bash'
                    CHECK (language IN ('bash','python','javascript','http')),
    script          text NOT NULL DEFAULT '',
    prerequisites   text NOT NULL DEFAULT '',
    expected        text NOT NULL DEFAULT '',
    output          text NOT NULL DEFAULT '',
    control_output  text NOT NULL DEFAULT '',
    reason          text NOT NULL DEFAULT '',
    runner          text NOT NULL DEFAULT '',
    created_by      text NOT NULL DEFAULT '',
    started_at      timestamptz,
    finished_at     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_poc_runs_finding_idx ON finding_poc_runs (finding_id, created_at DESC);

-- Built-in WSTG checklist skill (idempotent; editable like other skills).
INSERT INTO skills (name, description, source, content) VALUES
('wstg-web-checklist',
 'Built-in: WSTG-aligned web application testing checklist for pentest and bug bounty work.',
 'builtin',
 '# WSTG web application checklist

Use between testing passes. For each area, demonstrate the issue on a concrete
endpoint or record why it does not apply. Rules of engagement always override.

## Information gathering (WSTG-INFO)
- Map pages, API routes, parameters, roles and the client-side code that calls them.
- Look for unlinked routes in API descriptions, JS bundles, robots/sitemaps and predictable siblings.

## Configuration and deployment (WSTG-CONF)
- Admin/debug/monitoring interfaces reachable without the right role; unexpected HTTP methods.
- Exposed backups, config files, source control data.

## Identity management (WSTG-IDNT)
- Registration: fields the user should not control (role, tenant, verified status).
- Response differences that reveal which accounts exist.

## Authentication (WSTG-ATHN)
- Weak/default credentials only where policy allows a small check; lockout/throttling with a few attempts.
- Password reset/change: token strength, disclosure, reuse, binding.
- Alternate login paths and MFA steps that can be skipped.

## Authorization (WSTG-ATHZ)
- Object-level: read/change/delete another account object by identifier using your own test accounts.
- Function-level: privileged actions as a lower role or with no session.
- Privilege escalation via parameters or mass assignment; path traversal/file inclusion.

## Session management (WSTG-SESS)
- Token signing/encryption/guessability; cookie attributes; fixation; tokens surviving logout/password change.
- CSRF on state-changing requests.

## Input validation (WSTG-INPV)
- Reflected, stored and DOM XSS; SQL/NoSQL injection in filters, sort, search and lookups.
- Command injection, SSTI, expression injection; SSRF in URL/host inputs.
- XXE, unsafe deserialization, HTTP parameter pollution, header injection, open redirects.

## Error handling (WSTG-ERRH)
- Errors disclosing queries, stack traces, paths or configuration.

## Cryptography (WSTG-CRYP)
- Predictable secrets/tokens, weak signing keys, sensitive data in clear where observable.

## Business logic (WSTG-BUSL)
- Client-controlled prices, totals, quantities, discounts, limits; skipped/repeated/reordered steps.
- Negative/zero/extreme values; concurrent single-use actions; upload handling.

## Client side (WSTG-CLNT)
- CORS trusting arbitrary origins with credentials; clickjacking on sensitive pages; sensitive browser storage.

## API (WSTG-APIT)
- Undocumented versions/routes; excessive data in responses; missing pagination or rate limits.
- GraphQL introspection/batching where used.')
ON CONFLICT (name) DO NOTHING;
