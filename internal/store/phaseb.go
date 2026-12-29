package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

// ── Recon ────────────────────────────────────────────────────────────────────

const reconRunColumns = `id, engagement_id, task_id, base_url, status, requests, routes_found, new_routes,
	error, summary, created_by, started_at, finished_at, created_at`

func scanReconRun(row Scanner) (model.ReconRun, error) {
	var r model.ReconRun
	var summary []byte
	if err := row.Scan(&r.ID, &r.EngagementID, &r.TaskID, &r.BaseURL, &r.Status, &r.Requests, &r.RoutesFound,
		&r.NewRoutes, &r.Error, &summary, &r.CreatedBy, &r.StartedAt, &r.FinishedAt, &r.CreatedAt); err != nil {
		return r, mapErr(err)
	}
	r.Summary = jsonOrEmpty(summary)
	return r, nil
}

func (s *Store) CreateReconRun(ctx context.Context, engagementID uuid.UUID, taskID *uuid.UUID, baseURL, createdBy string) (*model.ReconRun, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO recon_runs (engagement_id, task_id, base_url, created_by)
		VALUES ($1,$2,$3,$4) RETURNING `+reconRunColumns, engagementID, taskID, baseURL, createdBy)
	out, err := scanReconRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) StartReconRun(ctx context.Context, id uuid.UUID) (*model.ReconRun, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE recon_runs SET status='running', error='', started_at=now()
		WHERE id=$1 AND status='queued' RETURNING `+reconRunColumns, id)
	out, err := scanReconRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) FinishReconRun(ctx context.Context, id uuid.UUID, status string, requests, routesFound, newRoutes int, summary json.RawMessage, errMsg string) (*model.ReconRun, error) {
	if len(summary) == 0 {
		summary = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE recon_runs SET status=$2, requests=$3, routes_found=$4, new_routes=$5,
			summary=$6, error=$7, finished_at=now()
		WHERE id=$1 RETURNING `+reconRunColumns,
		id, status, requests, routesFound, newRoutes, []byte(summary), errMsg)
	out, err := scanReconRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetReconRun(ctx context.Context, id uuid.UUID) (*model.ReconRun, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+reconRunColumns+` FROM recon_runs WHERE id=$1`, id)
	out, err := scanReconRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListReconRuns(ctx context.Context, engagementID uuid.UUID, limit, offset int) ([]model.ReconRun, int64, error) {
	limit, offset = clampPagination(limit, offset)
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM recon_runs WHERE engagement_id=$1`, engagementID).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+reconRunColumns+` FROM recon_runs
		WHERE engagement_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`, engagementID, limit, offset)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.ReconRun{}
	for rows.Next() {
		r, err := scanReconRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, mapErr(rows.Err())
}

const reconRouteColumns = `id, engagement_id, recon_run_id, method, path, url, status_code, kind, source, allow, created_at`

func scanReconRoute(row Scanner) (model.ReconRoute, error) {
	var r model.ReconRoute
	if err := row.Scan(&r.ID, &r.EngagementID, &r.ReconRunID, &r.Method, &r.Path, &r.URL, &r.StatusCode,
		&r.Kind, &r.Source, &r.Allow, &r.CreatedAt); err != nil {
		return r, mapErr(err)
	}
	return r, nil
}

// SaveReconRoutes upserts discovered routes and mirrors each into endpoints.
// Returns the number of routes that were not previously known for the engagement.
func (s *Store) SaveReconRoutes(ctx context.Context, engagementID, runID uuid.UUID, routes []model.ReconRoute) (int, error) {
	if len(routes) == 0 {
		return 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, mapErr(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	newCount := 0
	seen := map[string]bool{}
	for _, r := range routes {
		method := strings.ToUpper(strings.TrimSpace(r.Method))
		if method == "" {
			method = "GET"
		}
		path := strings.TrimSpace(r.Path)
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		key := method + " " + path
		if seen[key] {
			continue
		}
		seen[key] = true
		var inserted bool
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `
			INSERT INTO recon_routes (engagement_id, recon_run_id, method, path, url, status_code, kind, source, allow)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (engagement_id, method, path) DO UPDATE SET
				recon_run_id = EXCLUDED.recon_run_id, url = EXCLUDED.url, status_code = EXCLUDED.status_code,
				kind = EXCLUDED.kind, source = EXCLUDED.source, allow = EXCLUDED.allow, updated_at = now()
			RETURNING id, (xmax = 0)`,
			engagementID, runID, method, path, r.URL, r.StatusCode, r.Kind, r.Source, r.Allow).Scan(&id, &inserted); err != nil {
			return 0, mapErr(err)
		}
		if inserted {
			newCount++
		}
		host := ""
		if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
			host = u.Host
		}
		if host == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO endpoints (engagement_id, host, method, path, source)
			VALUES ($1,$2,$3,$4,'recon')
			ON CONFLICT (engagement_id, host, method, path) DO UPDATE SET last_seen=now()`,
			engagementID, host, method, path); err != nil {
			return 0, mapErr(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, mapErr(err)
	}
	return newCount, nil
}

func (s *Store) ListReconRoutes(ctx context.Context, engagementID uuid.UUID, limit int) ([]model.ReconRoute, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	rows, err := s.pool.Query(ctx, `SELECT `+reconRouteColumns+` FROM recon_routes
		WHERE engagement_id=$1 ORDER BY path, method LIMIT $2`, engagementID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.ReconRoute{}
	for rows.Next() {
		r, err := scanReconRoute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, mapErr(rows.Err())
}

// ── command-derived coverage ledger ──────────────────────────────────────────

const ledgerColumns = `id, engagement_id, task_id, tool_call_id, method, path, host,
	vulnerability_classes, identities, excerpt, observed_at`

func scanLedger(row Scanner) (model.CoverageLedgerEntry, error) {
	var e model.CoverageLedgerEntry
	if err := row.Scan(&e.ID, &e.EngagementID, &e.TaskID, &e.ToolCallID, &e.Method, &e.Path, &e.Host,
		&e.VulnerabilityClasses, &e.Identities, &e.Excerpt, &e.ObservedAt); err != nil {
		return e, mapErr(err)
	}
	if e.VulnerabilityClasses == nil {
		e.VulnerabilityClasses = []string{}
	}
	if e.Identities == nil {
		e.Identities = []string{}
	}
	return e, nil
}

func (s *Store) AddCoverageLedgerEntry(ctx context.Context, e model.CoverageLedgerEntry) (*model.CoverageLedgerEntry, error) {
	if e.VulnerabilityClasses == nil {
		e.VulnerabilityClasses = []string{}
	}
	if e.Identities == nil {
		e.Identities = []string{}
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO coverage_ledger (engagement_id, task_id, tool_call_id, method, path, host,
			vulnerability_classes, identities, excerpt)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+ledgerColumns,
		e.EngagementID, e.TaskID, e.ToolCallID, e.Method, e.Path, e.Host,
		e.VulnerabilityClasses, e.Identities, e.Excerpt)
	out, err := scanLedger(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListCoverageLedger(ctx context.Context, engagementID uuid.UUID, limit int) ([]model.CoverageLedgerEntry, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `SELECT `+ledgerColumns+` FROM coverage_ledger
		WHERE engagement_id=$1 ORDER BY observed_at DESC LIMIT $2`, engagementID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.CoverageLedgerEntry{}
	for rows.Next() {
		e, err := scanLedger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

// ── shared task notes ────────────────────────────────────────────────────────

const taskNoteColumns = `id, task_id, engagement_id, session_id, kind, text, created_by, created_at`

func scanTaskNote(row Scanner) (model.TaskNote, error) {
	var n model.TaskNote
	if err := row.Scan(&n.ID, &n.TaskID, &n.EngagementID, &n.SessionID, &n.Kind, &n.Text, &n.CreatedBy, &n.CreatedAt); err != nil {
		return n, mapErr(err)
	}
	return n, nil
}

func (s *Store) AddTaskNote(ctx context.Context, taskID, engagementID uuid.UUID, sessionID *uuid.UUID, kind, text, createdBy string) (*model.TaskNote, error) {
	if kind == "" {
		kind = "note"
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO task_notes (task_id, engagement_id, session_id, kind, text, created_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+taskNoteColumns,
		taskID, engagementID, sessionID, kind, text, createdBy)
	out, err := scanTaskNote(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListTaskNotes(ctx context.Context, taskID uuid.UUID, limit int) ([]model.TaskNote, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+taskNoteColumns+` FROM task_notes
		WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.TaskNote{}
	for rows.Next() {
		n, err := scanTaskNote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, mapErr(rows.Err())
}

// ── final attack chains ──────────────────────────────────────────────────────

const chainColumns = `id, engagement_id, task_id, status, chains, summary, error, created_by, started_at, finished_at, created_at`

func scanChain(row Scanner) (model.AttackChain, error) {
	var c model.AttackChain
	var chains, summary []byte
	if err := row.Scan(&c.ID, &c.EngagementID, &c.TaskID, &c.Status, &chains, &summary, &c.Error,
		&c.CreatedBy, &c.StartedAt, &c.FinishedAt, &c.CreatedAt); err != nil {
		return c, mapErr(err)
	}
	c.Chains, c.Summary = jsonOrEmpty(chains), jsonOrEmpty(summary)
	return c, nil
}

func (s *Store) CreateAttackChainRun(ctx context.Context, engagementID, taskID uuid.UUID, createdBy string) (*model.AttackChain, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO attack_chains (engagement_id, task_id, created_by) VALUES ($1,$2,$3)
		RETURNING `+chainColumns, engagementID, taskID, createdBy)
	out, err := scanChain(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkAttackChainRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE attack_chains SET status='running', started_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

func (s *Store) FinishAttackChainRun(ctx context.Context, id uuid.UUID, status string, chains, summary json.RawMessage, errMsg string) (*model.AttackChain, error) {
	if len(chains) == 0 {
		chains = json.RawMessage("[]")
	}
	if len(summary) == 0 {
		summary = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE attack_chains SET status=$2, chains=$3, summary=$4, error=$5, finished_at=now()
		WHERE id=$1 RETURNING `+chainColumns, id, status, []byte(chains), []byte(summary), errMsg)
	out, err := scanChain(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetAttackChainRun(ctx context.Context, id uuid.UUID) (*model.AttackChain, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+chainColumns+` FROM attack_chains WHERE id=$1`, id)
	out, err := scanChain(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListAttackChainRuns(ctx context.Context, taskID uuid.UUID, limit int) ([]model.AttackChain, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+chainColumns+` FROM attack_chains
		WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.AttackChain{}
	for rows.Next() {
		c, err := scanChain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) HasCompletedChainRun(ctx context.Context, taskID uuid.UUID) bool {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM attack_chains WHERE task_id=$1 AND status='completed'`, taskID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// ── known issues ─────────────────────────────────────────────────────────────

const knownIssueColumns = `id, engagement_id, finding_id, title, vulnerability_class, cwe, endpoint,
	target_url, language, poc_script, expected, last_result, last_reason, last_run_at,
	created_by, created_at, updated_at`

func scanKnownIssue(row Scanner) (model.KnownIssue, error) {
	var k model.KnownIssue
	if err := row.Scan(&k.ID, &k.EngagementID, &k.FindingID, &k.Title, &k.VulnerabilityClass, &k.CWE,
		&k.Endpoint, &k.TargetURL, &k.Language, &k.POCScript, &k.Expected, &k.LastResult, &k.LastReason,
		&k.LastRunAt, &k.CreatedBy, &k.CreatedAt, &k.UpdatedAt); err != nil {
		return k, mapErr(err)
	}
	return k, nil
}

type KnownIssueParams struct {
	EngagementID       uuid.UUID
	FindingID          *uuid.UUID
	Title              string
	VulnerabilityClass string
	CWE                string
	Endpoint           string
	TargetURL          string
	Language           string
	POCScript          string
	Expected           string
	CreatedBy          string
}

func (s *Store) CreateKnownIssue(ctx context.Context, p KnownIssueParams) (*model.KnownIssue, error) {
	if p.Language == "" {
		p.Language = "bash"
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO known_issues (engagement_id, finding_id, title, vulnerability_class, cwe, endpoint,
			target_url, language, poc_script, expected, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING `+knownIssueColumns,
		p.EngagementID, p.FindingID, p.Title, p.VulnerabilityClass, p.CWE, p.Endpoint,
		p.TargetURL, p.Language, p.POCScript, p.Expected, p.CreatedBy)
	out, err := scanKnownIssue(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// UpsertKnownIssueFromFinding records/updates a corpus entry for a finding.
func (s *Store) UpsertKnownIssueFromFinding(ctx context.Context, p KnownIssueParams) (*model.KnownIssue, error) {
	if p.FindingID == nil {
		return s.CreateKnownIssue(ctx, p)
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO known_issues (engagement_id, finding_id, title, vulnerability_class, cwe, endpoint,
			target_url, language, poc_script, expected, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (engagement_id, finding_id) WHERE finding_id IS NOT NULL DO UPDATE SET
			title = EXCLUDED.title, vulnerability_class = EXCLUDED.vulnerability_class,
			cwe = EXCLUDED.cwe, endpoint = EXCLUDED.endpoint, target_url = EXCLUDED.target_url,
			language = EXCLUDED.language, poc_script = EXCLUDED.poc_script, expected = EXCLUDED.expected,
			updated_at = now()
		RETURNING `+knownIssueColumns,
		p.EngagementID, p.FindingID, p.Title, p.VulnerabilityClass, p.CWE, p.Endpoint,
		p.TargetURL, p.Language, p.POCScript, p.Expected, p.CreatedBy)
	out, err := scanKnownIssue(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetKnownIssue(ctx context.Context, id uuid.UUID) (*model.KnownIssue, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+knownIssueColumns+` FROM known_issues WHERE id=$1`, id)
	out, err := scanKnownIssue(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListKnownIssues(ctx context.Context, engagementID *uuid.UUID, limit, offset int) ([]model.KnownIssue, int64, error) {
	limit, offset = clampPagination(limit, offset)
	where, args := "true", []any{}
	if engagementID != nil {
		args = append(args, *engagementID)
		where = "engagement_id=$1"
	}
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM known_issues WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	listArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(ctx, `SELECT `+knownIssueColumns+` FROM known_issues WHERE `+where+
		fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2), listArgs...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.KnownIssue{}
	for rows.Next() {
		k, err := scanKnownIssue(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, k)
	}
	return out, total, mapErr(rows.Err())
}

func (s *Store) DeleteKnownIssue(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM known_issues WHERE id=$1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateKnownIssueLastResult(ctx context.Context, id uuid.UUID, result, reason string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE known_issues SET last_result=$2, last_reason=$3, last_run_at=now() WHERE id=$1`, id, result, reason)
	return mapErr(err)
}

const knownRunColumns = `id, known_issue_id, engagement_id, task_id, status, reason, output,
	control_output, runner, created_by, started_at, finished_at, created_at`

func scanKnownRun(row Scanner) (model.KnownIssueRun, error) {
	var r model.KnownIssueRun
	if err := row.Scan(&r.ID, &r.KnownIssueID, &r.EngagementID, &r.TaskID, &r.Status, &r.Reason, &r.Output,
		&r.ControlOutput, &r.Runner, &r.CreatedBy, &r.StartedAt, &r.FinishedAt, &r.CreatedAt); err != nil {
		return r, mapErr(err)
	}
	return r, nil
}

func (s *Store) CreateKnownIssueRun(ctx context.Context, issue *model.KnownIssue, createdBy string, taskID *uuid.UUID) (*model.KnownIssueRun, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO known_issue_runs (known_issue_id, engagement_id, task_id, created_by)
		VALUES ($1,$2,$3,$4) RETURNING `+knownRunColumns,
		issue.ID, issue.EngagementID, taskID, createdBy)
	out, err := scanKnownRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkKnownIssueRunRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE known_issue_runs SET status='running', started_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

func (s *Store) FinishKnownIssueRun(ctx context.Context, id uuid.UUID, status, reason, output, controlOutput, runner string) (*model.KnownIssueRun, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE known_issue_runs SET status=$2, reason=$3, output=$4, control_output=$5, runner=$6, finished_at=now()
		WHERE id=$1 RETURNING `+knownRunColumns, id, status, reason, output, controlOutput, runner)
	out, err := scanKnownRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetKnownIssueRun(ctx context.Context, id uuid.UUID) (*model.KnownIssueRun, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+knownRunColumns+` FROM known_issue_runs WHERE id=$1`, id)
	out, err := scanKnownRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListKnownIssueRuns(ctx context.Context, engagementID *uuid.UUID, knownIssueID *uuid.UUID, limit int) ([]model.KnownIssueRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"true"}
	args := []any{}
	if engagementID != nil {
		args = append(args, *engagementID)
		where = append(where, fmt.Sprintf("engagement_id=$%d", len(args)))
	}
	if knownIssueID != nil {
		args = append(args, *knownIssueID)
		where = append(where, fmt.Sprintf("known_issue_id=$%d", len(args)))
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `SELECT `+knownRunColumns+` FROM known_issue_runs WHERE `+joinWhere(where)+
		fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.KnownIssueRun{}
	for rows.Next() {
		r, err := scanKnownRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, mapErr(rows.Err())
}

// ── known-issue matching passes ──────────────────────────────────────────────

const matchColumns = `id, engagement_id, task_id, status, matches, error, created_by, started_at, finished_at, created_at`

func scanKnownMatch(row Scanner) (model.KnownIssueMatch, error) {
	var m model.KnownIssueMatch
	var matches []byte
	if err := row.Scan(&m.ID, &m.EngagementID, &m.TaskID, &m.Status, &matches, &m.Error, &m.CreatedBy,
		&m.StartedAt, &m.FinishedAt, &m.CreatedAt); err != nil {
		return m, mapErr(err)
	}
	m.Matches = jsonOrEmpty(matches)
	return m, nil
}

func (s *Store) CreateKnownIssueMatch(ctx context.Context, engagementID uuid.UUID, taskID *uuid.UUID, createdBy string) (*model.KnownIssueMatch, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO known_issue_matches (engagement_id, task_id, created_by) VALUES ($1,$2,$3)
		RETURNING `+matchColumns, engagementID, taskID, createdBy)
	out, err := scanKnownMatch(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkKnownIssueMatchRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE known_issue_matches SET status='running', started_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

func (s *Store) FinishKnownIssueMatch(ctx context.Context, id uuid.UUID, status string, matches json.RawMessage, errMsg string) (*model.KnownIssueMatch, error) {
	if len(matches) == 0 {
		matches = json.RawMessage("[]")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE known_issue_matches SET status=$2, matches=$3, error=$4, finished_at=now()
		WHERE id=$1 RETURNING `+matchColumns, id, status, []byte(matches), errMsg)
	out, err := scanKnownMatch(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetKnownIssueMatch(ctx context.Context, id uuid.UUID) (*model.KnownIssueMatch, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+matchColumns+` FROM known_issue_matches WHERE id=$1`, id)
	out, err := scanKnownMatch(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListKnownIssueMatches(ctx context.Context, engagementID uuid.UUID, limit int) ([]model.KnownIssueMatch, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+matchColumns+` FROM known_issue_matches
		WHERE engagement_id=$1 ORDER BY created_at DESC LIMIT $2`, engagementID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.KnownIssueMatch{}
	for rows.Next() {
		m, err := scanKnownMatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, mapErr(rows.Err())
}

// ListFindingsForEngagement returns findings for every task in an engagement.
func (s *Store) ListFindingsForEngagement(ctx context.Context, engagementID uuid.UUID, limit int) ([]model.Finding, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+prefixedFindingColumns("f")+`
		FROM findings f JOIN tasks t ON t.id=f.task_id
		WHERE t.engagement_id=$1 ORDER BY f.created_at DESC LIMIT $2`, engagementID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, mapErr(rows.Err())
}
