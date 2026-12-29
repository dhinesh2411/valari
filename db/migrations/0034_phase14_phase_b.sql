-- ═══════════════════════════════════════════════════════════════════════════════
-- Hackbot 0034 — Phase B (HackPilot 2.5): consent + budgets + cost controls,
-- mechanical recon + command-derived coverage ledger + shared notes + chains,
-- known-issue retest corpus, persistent triage and provider model breadth.
-- ═══════════════════════════════════════════════════════════════════════════════

-- ── engagement consent, rules and default budgets ────────────────────────────
ALTER TABLE engagements ADD COLUMN authorized_by text NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN authorization_reference text NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN authorization_confirmed boolean NOT NULL DEFAULT false;
ALTER TABLE engagements ADD COLUMN authorization_confirmed_at timestamptz;
ALTER TABLE engagements ADD COLUMN authorization_scope_hash text NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN allow_scanners boolean NOT NULL DEFAULT true;
ALTER TABLE engagements ADD COLUMN accept_invalid_tls boolean NOT NULL DEFAULT false;
ALTER TABLE engagements ADD COLUMN max_requests_per_second double precision NOT NULL DEFAULT 20
    CHECK (max_requests_per_second >= 0.1 AND max_requests_per_second <= 100);
ALTER TABLE engagements ADD COLUMN rules_notes text NOT NULL DEFAULT ''
    CHECK (length(rules_notes) <= 20000);
ALTER TABLE engagements ADD COLUMN budget_minutes double precision NOT NULL DEFAULT 0
    CHECK (budget_minutes >= 0);
ALTER TABLE engagements ADD COLUMN budget_usd double precision NOT NULL DEFAULT 0
    CHECK (budget_usd >= 0);
ALTER TABLE engagements ADD COLUMN recon_enabled boolean NOT NULL DEFAULT false;

-- ── task USD/time budgets, resume tracking and cost ──────────────────────────
ALTER TABLE tasks ADD COLUMN budget_usd double precision NOT NULL DEFAULT 0
    CHECK (budget_usd >= 0);
ALTER TABLE tasks ADD COLUMN budget_seconds integer NOT NULL DEFAULT 0
    CHECK (budget_seconds >= 0);
ALTER TABLE tasks ADD COLUMN cost_usd double precision NOT NULL DEFAULT 0
    CHECK (cost_usd >= 0);
ALTER TABLE tasks ADD COLUMN resume_count integer NOT NULL DEFAULT 0
    CHECK (resume_count >= 0);
ALTER TABLE tasks ADD COLUMN auto_resume boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN auto_resume_count integer NOT NULL DEFAULT 0
    CHECK (auto_resume_count >= 0);
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_status_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_status_check
    CHECK (status IN ('queued','planning','running','paused','awaiting_approval',
                      'completed','failed','cancelled','stalled','partial'));

-- ── usage: input/output split and computed cost ──────────────────────────────
ALTER TABLE llm_usage ADD COLUMN input_tokens bigint NOT NULL DEFAULT 0 CHECK (input_tokens >= 0);
ALTER TABLE llm_usage ADD COLUMN output_tokens bigint NOT NULL DEFAULT 0 CHECK (output_tokens >= 0);
ALTER TABLE llm_usage ADD COLUMN cost_usd double precision NOT NULL DEFAULT 0 CHECK (cost_usd >= 0);

-- ── provider/model breadth and profile-level price overrides ─────────────────
ALTER TABLE llm_profiles ADD COLUMN provider text NOT NULL DEFAULT '';
ALTER TABLE llm_profiles ADD COLUMN reasoning_effort text NOT NULL DEFAULT ''
    CHECK (reasoning_effort IN ('','minimal','low','medium','high'));
ALTER TABLE llm_profiles ADD COLUMN input_price_per_m double precision NOT NULL DEFAULT 0
    CHECK (input_price_per_m >= 0);
ALTER TABLE llm_profiles ADD COLUMN output_price_per_m double precision NOT NULL DEFAULT 0
    CHECK (output_price_per_m >= 0);

CREATE TABLE model_pricing (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    pattern               text NOT NULL UNIQUE CHECK (length(btrim(pattern)) BETWEEN 1 AND 200),
    input_usd_per_m       double precision NOT NULL DEFAULT 0 CHECK (input_usd_per_m >= 0),
    cached_input_usd_per_m double precision NOT NULL DEFAULT 0 CHECK (cached_input_usd_per_m >= 0),
    output_usd_per_m      double precision NOT NULL DEFAULT 0 CHECK (output_usd_per_m >= 0),
    note                  text NOT NULL DEFAULT '',
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER model_pricing_touch BEFORE UPDATE ON model_pricing
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Seed reference prices (USD per million tokens) from published secondary
-- sources; operators can edit or add model patterns through the API/UI.
INSERT INTO model_pricing (pattern, input_usd_per_m, cached_input_usd_per_m, output_usd_per_m, note)
VALUES
    ('gpt-6-sol', 4.0, 0.40, 20.0, 'fast tier; larger prompts cost more; cache writes not counted'),
    ('us.amazon.ergo-1.0', 1.10, 0.033, 3.30, 'US cross-region profile')
ON CONFLICT (pattern) DO NOTHING;

-- ── mechanical recon runs and discovered routes ──────────────────────────────
CREATE TABLE recon_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id       uuid REFERENCES tasks(id) ON DELETE SET NULL,
    base_url      text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','running','completed','failed','cancelled')),
    requests      integer NOT NULL DEFAULT 0 CHECK (requests >= 0),
    routes_found  integer NOT NULL DEFAULT 0 CHECK (routes_found >= 0),
    new_routes    integer NOT NULL DEFAULT 0 CHECK (new_routes >= 0),
    error         text NOT NULL DEFAULT '',
    summary       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(summary) = 'object'),
    created_by    text NOT NULL DEFAULT '',
    started_at    timestamptz,
    finished_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recon_runs_engagement_idx ON recon_runs (engagement_id, created_at DESC);

CREATE TABLE recon_routes (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    recon_run_id  uuid REFERENCES recon_runs(id) ON DELETE SET NULL,
    method        text NOT NULL DEFAULT 'GET',
    path          text NOT NULL,
    url           text NOT NULL DEFAULT '',
    status_code   integer,
    kind          text NOT NULL DEFAULT 'page',
    source        text NOT NULL DEFAULT '',
    allow         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, method, path)
);
CREATE INDEX recon_routes_engagement_idx ON recon_routes (engagement_id, path);
CREATE TRIGGER recon_routes_touch BEFORE UPDATE ON recon_routes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ── command-derived coverage ledger ──────────────────────────────────────────
CREATE TABLE coverage_ledger (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id         uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id               uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    tool_call_id          uuid REFERENCES tool_calls(id) ON DELETE SET NULL,
    method                text NOT NULL DEFAULT 'GET',
    path                  text NOT NULL,
    host                  text NOT NULL DEFAULT '',
    vulnerability_classes text[] NOT NULL DEFAULT '{}',
    identities            text[] NOT NULL DEFAULT '{}',
    excerpt               text NOT NULL DEFAULT '',
    observed_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX coverage_ledger_engagement_idx ON coverage_ledger (engagement_id, observed_at DESC);
CREATE INDEX coverage_ledger_task_idx ON coverage_ledger (task_id, observed_at DESC);

-- ── shared worker notes ──────────────────────────────────────────────────────
CREATE TABLE task_notes (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id       uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    session_id    uuid REFERENCES sessions(id) ON DELETE SET NULL,
    kind          text NOT NULL DEFAULT 'note'
                  CHECK (kind IN ('note','finding','hint')),
    text          text NOT NULL CHECK (length(btrim(text)) BETWEEN 1 AND 4000),
    created_by    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX task_notes_task_idx ON task_notes (task_id, created_at DESC);

-- ── final chaining pass ──────────────────────────────────────────────────────
CREATE TABLE attack_chains (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id       uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','running','completed','failed')),
    chains        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(chains) = 'array'),
    summary       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(summary) = 'object'),
    error         text NOT NULL DEFAULT '',
    created_by    text NOT NULL DEFAULT '',
    started_at    timestamptz,
    finished_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX attack_chains_task_idx ON attack_chains (task_id, created_at DESC);
CREATE INDEX attack_chains_engagement_idx ON attack_chains (engagement_id, created_at DESC);

-- ── known-issue retest corpus ────────────────────────────────────────────────
CREATE TABLE known_issues (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id       uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    finding_id          uuid REFERENCES findings(id) ON DELETE SET NULL,
    title               text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 500),
    vulnerability_class text NOT NULL DEFAULT '',
    cwe                 text NOT NULL DEFAULT '',
    endpoint            text NOT NULL DEFAULT '',
    target_url          text NOT NULL DEFAULT '',
    language            text NOT NULL DEFAULT 'bash',
    poc_script          text NOT NULL DEFAULT '',
    expected            text NOT NULL DEFAULT '',
    last_result         text NOT NULL DEFAULT ''
                        CHECK (last_result IN ('','reproduced','not_reproduced','inconclusive','failed')),
    last_reason         text NOT NULL DEFAULT '',
    last_run_at         timestamptz,
    created_by          text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX known_issues_engagement_idx ON known_issues (engagement_id, created_at DESC);
CREATE UNIQUE INDEX known_issues_engagement_finding_uidx
    ON known_issues (engagement_id, finding_id) WHERE finding_id IS NOT NULL;
CREATE TRIGGER known_issues_touch BEFORE UPDATE ON known_issues
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE known_issue_runs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    known_issue_id uuid NOT NULL REFERENCES known_issues(id) ON DELETE CASCADE,
    engagement_id  uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id        uuid REFERENCES tasks(id) ON DELETE SET NULL,
    status         text NOT NULL DEFAULT 'queued'
                   CHECK (status IN ('queued','running','reproduced','not_reproduced','inconclusive','failed')),
    reason         text NOT NULL DEFAULT '',
    output         text NOT NULL DEFAULT '',
    control_output text NOT NULL DEFAULT '',
    runner         text NOT NULL DEFAULT '',
    created_by     text NOT NULL DEFAULT '',
    started_at     timestamptz,
    finished_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX known_issue_runs_issue_idx ON known_issue_runs (known_issue_id, created_at DESC);
CREATE INDEX known_issue_runs_engagement_idx ON known_issue_runs (engagement_id, created_at DESC);

CREATE TABLE known_issue_matches (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id uuid NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    task_id       uuid REFERENCES tasks(id) ON DELETE SET NULL,
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued','running','completed','failed')),
    matches       jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(matches) = 'array'),
    error         text NOT NULL DEFAULT '',
    created_by    text NOT NULL DEFAULT '',
    started_at    timestamptz,
    finished_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX known_issue_matches_engagement_idx ON known_issue_matches (engagement_id, created_at DESC);

-- ── persistent triage + known-issue matches on findings ──────────────────────
ALTER TABLE findings ADD COLUMN triage_state text NOT NULL DEFAULT 'open'
    CHECK (triage_state IN ('open','resolved','dismissed'));
ALTER TABLE findings ADD COLUMN triage_note text NOT NULL DEFAULT ''
    CHECK (length(triage_note) <= 4000);
ALTER TABLE findings ADD COLUMN triage_updated_by text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN triage_updated_at timestamptz;
ALTER TABLE findings ADD COLUMN known_issue_id uuid REFERENCES known_issues(id) ON DELETE SET NULL;
ALTER TABLE findings ADD COLUMN known_issue_match_reason text NOT NULL DEFAULT '';
CREATE INDEX findings_triage_idx ON findings (triage_state, updated_at DESC);
CREATE INDEX findings_known_issue_idx ON findings (known_issue_id);

CREATE TABLE finding_triage_history (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    state      text NOT NULL CHECK (state IN ('open','resolved','dismissed')),
    note       text NOT NULL DEFAULT '',
    actor      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_triage_history_finding_idx ON finding_triage_history (finding_id, created_at DESC);

-- Recon discovers endpoints; allow that source value and make fingerprints
-- per-engagement instead of globally unique (two engagements may test the
-- same application path and class independently).
ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS endpoints_source_check;
ALTER TABLE endpoints ADD CONSTRAINT endpoints_source_check
    CHECK (source IN ('httpx','katana','nuclei','openapi','graphql','js','evidence','finding','manual','recon'));
DROP INDEX IF EXISTS findings_fingerprint_uidx;
CREATE INDEX IF NOT EXISTS findings_fingerprint_idx ON findings (fingerprint) WHERE fingerprint IS NOT NULL;

-- Internal worker tool for shared notes never touches a target.
UPDATE approval_rules
SET pattern = '^hackbot_(submit_intents|submit_worker_report|record_finding|list_findings|oob|h1_search|redteam_arsenal|redteam_playbook|share_note) ',
    pattern_jsonb = to_jsonb('^hackbot_(submit_intents|submit_worker_report|record_finding|list_findings|oob|h1_search|redteam_arsenal|redteam_playbook|share_note) '::text)
WHERE name = 'auto-approve-hackbot-internal';
