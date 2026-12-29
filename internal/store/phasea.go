package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

// ── Source scans ─────────────────────────────────────────────────────────────

type CreateSourceScanParams struct {
	EngagementID uuid.UUID
	TaskID       uuid.UUID
	LLMProfileID *uuid.UUID
	Name         string
	RootPath     string
	Options      json.RawMessage
	CreatedBy    string
}

const sourceScanColumns = `id, engagement_id, task_id, llm_profile_id, name, root_path, snapshot_dir,
	status, phase, error, inventory, plan, summary, options, created_by, started_at, finished_at, created_at, updated_at`

func scanSourceScan(row Scanner) (model.SourceScan, error) {
	var s model.SourceScan
	var inventory, plan, summary, options []byte
	if err := row.Scan(&s.ID, &s.EngagementID, &s.TaskID, &s.LLMProfileID, &s.Name, &s.RootPath, &s.SnapshotDir,
		&s.Status, &s.Phase, &s.Error, &inventory, &plan, &summary, &options, &s.CreatedBy,
		&s.StartedAt, &s.FinishedAt, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return s, mapErr(err)
	}
	s.Inventory, s.Plan, s.Summary, s.Options = jsonOrEmpty(inventory), jsonOrEmpty(plan), jsonOrEmpty(summary), jsonOrEmpty(options)
	return s, nil
}

func (s *Store) CreateSourceScan(ctx context.Context, p CreateSourceScanParams) (*model.SourceScan, error) {
	if len(p.Options) == 0 {
		p.Options = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO source_scans (engagement_id, task_id, llm_profile_id, name, root_path, options, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING `+sourceScanColumns,
		p.EngagementID, p.TaskID, p.LLMProfileID, p.Name, p.RootPath, []byte(p.Options), p.CreatedBy)
	out, err := scanSourceScan(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetSourceScan(ctx context.Context, id uuid.UUID) (*model.SourceScan, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+sourceScanColumns+` FROM source_scans WHERE id=$1`, id)
	out, err := scanSourceScan(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListSourceScans(ctx context.Context, engagementID *uuid.UUID, limit, offset int) ([]model.SourceScan, int64, error) {
	limit, offset = clampPagination(limit, offset)
	where, args := "true", []any{}
	if engagementID != nil {
		args = append(args, *engagementID)
		where = "engagement_id=$1"
	}
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM source_scans WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	listArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(ctx, `SELECT `+sourceScanColumns+` FROM source_scans WHERE `+where+
		` ORDER BY created_at DESC LIMIT $`+itoa(len(args)+1)+` OFFSET $`+itoa(len(args)+2), listArgs...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.SourceScan{}
	for rows.Next() {
		it, err := scanSourceScan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, mapErr(rows.Err())
}

func (s *Store) StartSourceScan(ctx context.Context, id uuid.UUID, phase string) (*model.SourceScan, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE source_scans SET status='running', phase=$2, error='', started_at=COALESCE(started_at, now())
		WHERE id=$1 AND status='queued' RETURNING `+sourceScanColumns, id, phase)
	out, err := scanSourceScan(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) SetSourceScanPhase(ctx context.Context, id uuid.UUID, phase string) error {
	_, err := s.pool.Exec(ctx, `UPDATE source_scans SET phase=$2 WHERE id=$1`, id, phase)
	return mapErr(err)
}

func (s *Store) SaveSourceScanSnapshot(ctx context.Context, id uuid.UUID, snapshotDir string, inventory, plan json.RawMessage) error {
	if len(inventory) == 0 {
		inventory = json.RawMessage("{}")
	}
	if len(plan) == 0 {
		plan = json.RawMessage("{}")
	}
	_, err := s.pool.Exec(ctx, `UPDATE source_scans SET snapshot_dir=$2, inventory=$3, plan=$4 WHERE id=$1`,
		id, snapshotDir, []byte(inventory), []byte(plan))
	return mapErr(err)
}

func (s *Store) FinishSourceScan(ctx context.Context, id uuid.UUID, status, phase string, summary json.RawMessage, errMsg string) (*model.SourceScan, error) {
	if len(summary) == 0 {
		summary = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE source_scans SET status=$2, phase=$3, summary=$4, error=$5, finished_at=now()
		WHERE id=$1 RETURNING `+sourceScanColumns, id, status, phase, []byte(summary), errMsg)
	out, err := scanSourceScan(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) CancelSourceScansRunning(ctx context.Context, engagementID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE source_scans SET status='cancelled', phase='cancelled', finished_at=now()
		WHERE engagement_id=$1 AND status IN ('queued','running')`, engagementID)
	return mapErr(err)
}

// ── Source candidates ────────────────────────────────────────────────────────

type SourceCandidateParams struct {
	SourceScanID       uuid.UUID
	TaskID             uuid.UUID
	Fingerprint        string
	Title              string
	Severity           string
	CWE                string
	VulnerabilityClass string
	File               string
	Line               int
	EndLine            int
	Summary            string
	Evidence           string
	DataFlow           string
	Impact             string
	Remediation        string
}

const sourceCandidateColumns = `id, source_scan_id, task_id, fingerprint, title, severity, cwe,
	vulnerability_class, file, line, end_line, summary, evidence, data_flow, impact, remediation,
	state, validation_reason, advocate_verdict, skeptic_verdict, judge_verdict, poc, finding_id, created_at, updated_at`

func scanSourceCandidate(row Scanner) (model.SourceCandidate, error) {
	var c model.SourceCandidate
	var adv, skep, judge, poc []byte
	if err := row.Scan(&c.ID, &c.SourceScanID, &c.TaskID, &c.Fingerprint, &c.Title, &c.Severity, &c.CWE,
		&c.VulnerabilityClass, &c.File, &c.Line, &c.EndLine, &c.Summary, &c.Evidence, &c.DataFlow, &c.Impact, &c.Remediation,
		&c.State, &c.ValidationReason, &adv, &skep, &judge, &poc, &c.FindingID, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return c, mapErr(err)
	}
	c.AdvocateVerdict, c.SkepticVerdict, c.JudgeVerdict, c.POC = optionalJSON(adv), optionalJSON(skep), optionalJSON(judge), jsonOrEmpty(poc)
	return c, nil
}

func optionalJSON(b []byte) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	return json.RawMessage(b)
}

func (s *Store) UpsertSourceCandidate(ctx context.Context, p SourceCandidateParams) (*model.SourceCandidate, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO source_candidates (source_scan_id, task_id, fingerprint, title, severity, cwe,
			vulnerability_class, file, line, end_line, summary, evidence, data_flow, impact, remediation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT (source_scan_id, fingerprint) DO UPDATE SET
			title=EXCLUDED.title, severity=EXCLUDED.severity, cwe=EXCLUDED.cwe,
			vulnerability_class=EXCLUDED.vulnerability_class, file=EXCLUDED.file, line=EXCLUDED.line,
			end_line=EXCLUDED.end_line, summary=EXCLUDED.summary, evidence=EXCLUDED.evidence,
			data_flow=EXCLUDED.data_flow, impact=EXCLUDED.impact, remediation=EXCLUDED.remediation,
			updated_at=now()
		RETURNING `+sourceCandidateColumns,
		p.SourceScanID, p.TaskID, p.Fingerprint, p.Title, p.Severity, p.CWE, p.VulnerabilityClass,
		p.File, p.Line, p.EndLine, p.Summary, p.Evidence, p.DataFlow, p.Impact, p.Remediation)
	out, err := scanSourceCandidate(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetSourceCandidate(ctx context.Context, id uuid.UUID) (*model.SourceCandidate, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+sourceCandidateColumns+` FROM source_candidates WHERE id=$1`, id)
	out, err := scanSourceCandidate(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListSourceCandidates(ctx context.Context, scanID uuid.UUID, limit, offset int) ([]model.SourceCandidate, int64, error) {
	limit, offset = clampPagination(limit, offset)
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM source_candidates WHERE source_scan_id=$1`, scanID).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+sourceCandidateColumns+` FROM source_candidates WHERE source_scan_id=$1
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		created_at LIMIT $2 OFFSET $3`, scanID, limit, offset)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.SourceCandidate{}
	for rows.Next() {
		it, err := scanSourceCandidate(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, mapErr(rows.Err())
}

type SourceCandidateCouncil struct {
	State            string
	ValidationReason string
	Advocate         json.RawMessage
	Skeptic          json.RawMessage
	Judge            json.RawMessage
	Severity         string
	CWE              string
	Remediation      string
	POC              json.RawMessage
}

func (s *Store) UpdateSourceCandidateCouncil(ctx context.Context, id uuid.UUID, u SourceCandidateCouncil) (*model.SourceCandidate, error) {
	if len(u.POC) == 0 {
		u.POC = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE source_candidates SET state=$2, validation_reason=$3, advocate_verdict=$4, skeptic_verdict=$5,
			judge_verdict=$6, severity=COALESCE(NULLIF($7,''), severity), cwe=COALESCE(NULLIF($8,''), cwe),
			remediation=COALESCE(NULLIF($9,''), remediation), poc=$10, updated_at=now()
		WHERE id=$1 RETURNING `+sourceCandidateColumns,
		id, u.State, u.ValidationReason, []byte(u.Advocate), []byte(u.Skeptic), []byte(u.Judge), u.Severity, u.CWE, u.Remediation, []byte(u.POC))
	out, err := scanSourceCandidate(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) SetSourceCandidateState(ctx context.Context, id uuid.UUID, state, reason string) (*model.SourceCandidate, error) {
	row := s.pool.QueryRow(ctx, `UPDATE source_candidates SET state=$2, validation_reason=$3, updated_at=now()
		WHERE id=$1 RETURNING `+sourceCandidateColumns, id, state, reason)
	out, err := scanSourceCandidate(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) SetSourceCandidatePOC(ctx context.Context, id uuid.UUID, poc json.RawMessage) (*model.SourceCandidate, error) {
	if len(poc) == 0 {
		poc = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `UPDATE source_candidates SET poc=$2, updated_at=now() WHERE id=$1 RETURNING `+sourceCandidateColumns, id, []byte(poc))
	out, err := scanSourceCandidate(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) LinkSourceCandidateFinding(ctx context.Context, candidateID, findingID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE source_candidates SET finding_id=$2, updated_at=now() WHERE id=$1`, candidateID, findingID)
	return mapErr(err)
}

// ── Validation councils ──────────────────────────────────────────────────────

const councilColumns = `id, finding_id, status, advocate, skeptic, judge, verdict, severity, cwe, reason, error,
	created_by, started_at, finished_at, created_at`

func scanCouncil(row Scanner) (model.ValidationCouncil, error) {
	var c model.ValidationCouncil
	var adv, skep, judge []byte
	if err := row.Scan(&c.ID, &c.FindingID, &c.Status, &adv, &skep, &judge, &c.Verdict, &c.Severity, &c.CWE,
		&c.Reason, &c.Error, &c.CreatedBy, &c.StartedAt, &c.FinishedAt, &c.CreatedAt); err != nil {
		return c, mapErr(err)
	}
	c.Advocate, c.Skeptic, c.Judge = optionalJSON(adv), optionalJSON(skep), optionalJSON(judge)
	return c, nil
}

func (s *Store) CreateValidationCouncil(ctx context.Context, findingID uuid.UUID, createdBy string) (*model.ValidationCouncil, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO validation_councils (finding_id, created_by, status) VALUES ($1,$2,'queued')
		RETURNING `+councilColumns, findingID, createdBy)
	out, err := scanCouncil(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkValidationCouncilRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE validation_councils SET status='running', started_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

func (s *Store) FinishValidationCouncil(ctx context.Context, id uuid.UUID, status, verdict, severity, cwe, reason, errMsg string, advocate, skeptic, judge json.RawMessage) (*model.ValidationCouncil, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE validation_councils SET status=$2, verdict=$3, severity=$4, cwe=$5, reason=$6, error=$7,
			advocate=$8, skeptic=$9, judge=$10, finished_at=now()
		WHERE id=$1 RETURNING `+councilColumns,
		id, status, verdict, severity, cwe, reason, errMsg, []byte(advocate), []byte(skeptic), []byte(judge))
	out, err := scanCouncil(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetValidationCouncil(ctx context.Context, id uuid.UUID) (*model.ValidationCouncil, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+councilColumns+` FROM validation_councils WHERE id=$1`, id)
	out, err := scanCouncil(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListValidationCouncils(ctx context.Context, findingID uuid.UUID, limit int) ([]model.ValidationCouncil, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+councilColumns+` FROM validation_councils WHERE finding_id=$1 ORDER BY created_at DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.ValidationCouncil{}
	for rows.Next() {
		c, err := scanCouncil(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, mapErr(rows.Err())
}

// ── Finding reviews ──────────────────────────────────────────────────────────

const reviewColumns = `id, engagement_id, task_id, status, summary, error, created_by, started_at, finished_at, created_at`

func scanReview(row Scanner) (model.FindingReview, error) {
	var r model.FindingReview
	var summary []byte
	if err := row.Scan(&r.ID, &r.EngagementID, &r.TaskID, &r.Status, &summary, &r.Error, &r.CreatedBy, &r.StartedAt, &r.FinishedAt, &r.CreatedAt); err != nil {
		return r, mapErr(err)
	}
	r.Summary = jsonOrEmpty(summary)
	return r, nil
}

func (s *Store) CreateFindingReview(ctx context.Context, engagementID, taskID uuid.UUID, createdBy string) (*model.FindingReview, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO finding_reviews (engagement_id, task_id, created_by) VALUES ($1,$2,$3)
		RETURNING `+reviewColumns, engagementID, taskID, createdBy)
	out, err := scanReview(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkFindingReviewRunning(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE finding_reviews SET status='running', started_at=now() WHERE id=$1`, id)
	return mapErr(err)
}

func (s *Store) FinishFindingReview(ctx context.Context, id uuid.UUID, status string, summary json.RawMessage, errMsg string) (*model.FindingReview, error) {
	if len(summary) == 0 {
		summary = json.RawMessage("{}")
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE finding_reviews SET status=$2, summary=$3, error=$4, finished_at=now() WHERE id=$1 RETURNING `+reviewColumns,
		id, status, []byte(summary), errMsg)
	out, err := scanReview(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetFindingReview(ctx context.Context, id uuid.UUID) (*model.FindingReview, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+reviewColumns+` FROM finding_reviews WHERE id=$1`, id)
	out, err := scanReview(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListFindingReviews(ctx context.Context, taskID uuid.UUID, limit int) ([]model.FindingReview, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+reviewColumns+` FROM finding_reviews WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.FindingReview{}
	for rows.Next() {
		r, err := scanReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, mapErr(rows.Err())
}

// ── Finding PoC runs ─────────────────────────────────────────────────────────

const pocRunColumns = `id, finding_id, status, language, script, prerequisites, expected, output, control_output,
	reason, runner, created_by, started_at, finished_at, created_at`

func scanPOCRun(row Scanner) (model.FindingPOCRun, error) {
	var p model.FindingPOCRun
	if err := row.Scan(&p.ID, &p.FindingID, &p.Status, &p.Language, &p.Script, &p.Prerequisites, &p.Expected,
		&p.Output, &p.ControlOutput, &p.Reason, &p.Runner, &p.CreatedBy, &p.StartedAt, &p.FinishedAt, &p.CreatedAt); err != nil {
		return p, mapErr(err)
	}
	return p, nil
}

func (s *Store) CreatePOCRun(ctx context.Context, findingID uuid.UUID, language, script, prerequisites, expected, createdBy string) (*model.FindingPOCRun, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO finding_poc_runs (finding_id, language, script, prerequisites, expected, created_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+pocRunColumns,
		findingID, language, script, prerequisites, expected, createdBy)
	out, err := scanPOCRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) UpdatePOCRunScript(ctx context.Context, id uuid.UUID, language, script, prerequisites, expected string) (*model.FindingPOCRun, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE finding_poc_runs SET language=$2, script=$3, prerequisites=$4, expected=$5 WHERE id=$1
		RETURNING `+pocRunColumns, id, language, script, prerequisites, expected)
	out, err := scanPOCRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) MarkPOCRunRunning(ctx context.Context, id uuid.UUID, runner string) error {
	_, err := s.pool.Exec(ctx, `UPDATE finding_poc_runs SET status='running', runner=$2, started_at=now() WHERE id=$1`, id, runner)
	return mapErr(err)
}

func (s *Store) FinishPOCRun(ctx context.Context, id uuid.UUID, status, output, controlOutput, reason, runner string) (*model.FindingPOCRun, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE finding_poc_runs SET status=$2, output=$3, control_output=$4, reason=$5, runner=$6, finished_at=now()
		WHERE id=$1 RETURNING `+pocRunColumns, id, status, output, controlOutput, reason, runner)
	out, err := scanPOCRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) GetPOCRun(ctx context.Context, id uuid.UUID) (*model.FindingPOCRun, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+pocRunColumns+` FROM finding_poc_runs WHERE id=$1`, id)
	out, err := scanPOCRun(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListPOCRuns(ctx context.Context, findingID uuid.UUID, limit int) ([]model.FindingPOCRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `SELECT `+pocRunColumns+` FROM finding_poc_runs WHERE finding_id=$1 ORDER BY created_at DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.FindingPOCRun{}
	for rows.Next() {
		p, err := scanPOCRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, mapErr(rows.Err())
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// keep time import when JSON helpers evolve
var _ = time.Time{}
