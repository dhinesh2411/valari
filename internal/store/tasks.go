package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

const taskColumns = `id, engagement_id, goal, status, llm_profile_id, budget_tokens,
	budget_turns, budget_usd, budget_seconds, tokens_used, turns_used, cost_usd,
	resume_count, auto_resume, auto_resume_count, max_workers, worker_rotation_enabled,
	campaign_id, red_team_activity_id, incident_notes, approval_mode, tool_ids, error, started_at, finished_at, created_at, updated_at`

func scanTask(row Scanner) (model.Task, error) {
	var t model.Task
	if err := row.Scan(&t.ID, &t.EngagementID, &t.Goal, &t.Status, &t.LLMProfileID,
		&t.BudgetTokens, &t.BudgetTurns, &t.BudgetUSD, &t.BudgetSeconds, &t.TokensUsed, &t.TurnsUsed, &t.CostUSD,
		&t.ResumeCount, &t.AutoResume, &t.AutoResumeCount, &t.MaxWorkers,
		&t.WorkerRotationEnabled, &t.CampaignID, &t.RedTeamActivityID, &t.IncidentNotes, &t.ApprovalMode, &t.ToolIDs, &t.Error,
		&t.StartedAt, &t.FinishedAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return t, mapErr(err)
	}
	t.ToolIDs = jsonArrayOrEmpty(t.ToolIDs)
	return t, nil
}

// CreateTaskParams describes a new task and per-role profile overrides.
type CreateTaskParams struct {
	EngagementID          uuid.UUID
	Goal                  string
	LLMProfileID          *uuid.UUID
	BudgetTokens          int64
	BudgetTurns           int
	BudgetUSD             float64
	BudgetSeconds         int
	AutoResume            bool
	MaxWorkers            int
	WorkerRotationEnabled bool
	CampaignID            *uuid.UUID
	RedTeamActivityID     *uuid.UUID
	IncidentNotes         string
	ApprovalMode          string
	ToolIDs               json.RawMessage
	RoleProfiles          map[string]uuid.UUID
	WorkerProfiles        []uuid.UUID
}

// CreateTask inserts the task and its role profiles atomically.
func (s *Store) CreateTask(ctx context.Context, p CreateTaskParams) (*model.Task, error) {
	if p.ApprovalMode == "" {
		p.ApprovalMode = "semi"
	}
	if len(p.ToolIDs) == 0 {
		p.ToolIDs = json.RawMessage("[]")
	}
	if p.MaxWorkers <= 0 {
		p.MaxWorkers = 1
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	row := tx.QueryRow(ctx, `
		INSERT INTO tasks (engagement_id, goal, llm_profile_id, budget_tokens, budget_turns,
			budget_usd, budget_seconds, auto_resume, max_workers,
			worker_rotation_enabled, campaign_id, red_team_activity_id, incident_notes, approval_mode, tool_ids)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		RETURNING `+taskColumns,
		p.EngagementID, p.Goal, p.LLMProfileID, p.BudgetTokens, p.BudgetTurns, p.BudgetUSD, p.BudgetSeconds, p.AutoResume, p.MaxWorkers,
		p.WorkerRotationEnabled, p.CampaignID, p.RedTeamActivityID, p.IncidentNotes, p.ApprovalMode, []byte(p.ToolIDs))
	t, err := scanTask(row)
	if err != nil {
		return nil, err
	}
	for role, profileID := range p.RoleProfiles {
		if _, err := tx.Exec(ctx, `
			INSERT INTO task_profiles (task_id, agent_role, llm_profile_id)
			VALUES ($1,$2,$3)
			ON CONFLICT (task_id, agent_role) DO UPDATE SET llm_profile_id = EXCLUDED.llm_profile_id`,
			t.ID, role, profileID); err != nil {
			return nil, mapErr(err)
		}
	}
	for i, profileID := range p.WorkerProfiles {
		if _, err := tx.Exec(ctx, `
			INSERT INTO task_llm_profiles (task_id, position, llm_profile_id)
			VALUES ($1,$2,$3)`, t.ID, i, profileID); err != nil {
			return nil, mapErr(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, mapErr(err)
	}
	return &t, nil
}

// GetTask loads one task.
func (s *Store) GetTask(ctx context.Context, id uuid.UUID) (*model.Task, error) {
	return retryValue(ctx, func(ctx context.Context) (*model.Task, error) {
		row := s.pool.QueryRow(ctx, `SELECT `+taskColumns+` FROM tasks WHERE id = $1`, id)
		t, err := scanTask(row)
		if err != nil {
			return nil, err
		}
		return &t, nil
	})
}

// GetTaskDetail loads task + role profiles + UI counters.
func (s *Store) GetTaskDetail(ctx context.Context, id uuid.UUID) (*model.TaskDetail, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+taskColumns+`,
			(SELECT count(*) FROM findings f WHERE f.task_id = t.id) AS findings_count,
			(SELECT count(*) FROM approvals a
			   JOIN tool_calls tc ON tc.id = a.tool_call_id
			   JOIN sessions ss ON ss.id = tc.session_id
			 WHERE ss.task_id = t.id AND a.decision = 'pending') AS pending_approvals,
			(SELECT count(*) FROM sessions ss WHERE ss.task_id = t.id) AS session_count
		FROM tasks t WHERE t.id = $1`, id)

	var d model.TaskDetail
	if err := row.Scan(&d.ID, &d.EngagementID, &d.Goal, &d.Status, &d.LLMProfileID,
		&d.BudgetTokens, &d.BudgetTurns, &d.BudgetUSD, &d.BudgetSeconds, &d.TokensUsed, &d.TurnsUsed, &d.CostUSD,
		&d.ResumeCount, &d.AutoResume, &d.AutoResumeCount, &d.MaxWorkers,
		&d.WorkerRotationEnabled, &d.CampaignID, &d.RedTeamActivityID, &d.IncidentNotes, &d.ApprovalMode, &d.ToolIDs, &d.Error,
		&d.StartedAt, &d.FinishedAt, &d.CreatedAt, &d.UpdatedAt,
		&d.FindingsCount, &d.PendingApprovals, &d.SessionCount); err != nil {
		return nil, mapErr(err)
	}
	d.RoleProfiles = map[string]uuid.UUID{}
	rows, err := s.pool.Query(ctx, `SELECT agent_role, llm_profile_id FROM task_profiles WHERE task_id = $1`, id)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		var pid uuid.UUID
		if err := rows.Scan(&role, &pid); err != nil {
			return nil, mapErr(err)
		}
		d.RoleProfiles[role] = pid
	}
	return &d, mapErr(rows.Err())
}

// TaskFilter selects a page of tasks.
type TaskFilter struct {
	EngagementID      *uuid.UUID
	CampaignID        *uuid.UUID
	RedTeamActivityID *uuid.UUID
	Status            string
	Limit             int
	Offset            int
}

// ListTasks returns tasks newest-first.
func (s *Store) ListTasks(ctx context.Context, f TaskFilter) ([]model.Task, int64, error) {
	limit, offset := clampPagination(f.Limit, f.Offset)
	where := []string{"true"}
	args := []any{}
	if f.EngagementID != nil {
		args = append(args, *f.EngagementID)
		where = append(where, fmt.Sprintf("engagement_id = $%d", len(args)))
	}
	if f.CampaignID != nil {
		args = append(args, *f.CampaignID)
		where = append(where, fmt.Sprintf("campaign_id = $%d", len(args)))
	}
	if f.RedTeamActivityID != nil {
		args = append(args, *f.RedTeamActivityID)
		where = append(where, fmt.Sprintf("red_team_activity_id = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	whereSQL := joinWhere(where)

	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	listArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT `+taskColumns+` FROM tasks WHERE %s
		ORDER BY created_at DESC LIMIT $%d OFFSET $%d`, whereSQL, len(args)+1, len(args)+2), listArgs...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, mapErr(rows.Err())
}

// TaskUpdate is a partial update.
type TaskUpdate struct {
	Goal                  *string
	Status                *string
	BudgetTokens          *int64
	BudgetTurns           *int
	BudgetUSD             *float64
	BudgetSeconds         *int
	AutoResume            *bool
	MaxWorkers            *int
	WorkerRotationEnabled *bool
	CampaignID            *uuid.UUID
	ClearCampaign         bool
	RedTeamActivityID     *uuid.UUID
	IncidentNotes         *string
	ApprovalMode          *string
}

// UpdateTask applies a partial update.
func (s *Store) UpdateTask(ctx context.Context, id uuid.UUID, u TaskUpdate) (*model.Task, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE tasks SET
			goal = COALESCE($2, goal),
			status = COALESCE($3, status),
			budget_tokens = COALESCE($4, budget_tokens),
			budget_turns = COALESCE($5, budget_turns),
			max_workers = COALESCE($6, max_workers),
			worker_rotation_enabled = COALESCE($7, worker_rotation_enabled),
			campaign_id = CASE WHEN $9 THEN NULL ELSE COALESCE($8, campaign_id) END,
			red_team_activity_id = COALESCE($12, red_team_activity_id),
			incident_notes = COALESCE($10, incident_notes),
			approval_mode = COALESCE($11, approval_mode),
			budget_usd = COALESCE($13, budget_usd),
			budget_seconds = COALESCE($14, budget_seconds),
			auto_resume = COALESCE($15, auto_resume)
		WHERE id = $1
		RETURNING `+taskColumns,
		id, u.Goal, u.Status, u.BudgetTokens, u.BudgetTurns, u.MaxWorkers, u.WorkerRotationEnabled,
		u.CampaignID, u.ClearCampaign, u.IncidentNotes, u.ApprovalMode, u.RedTeamActivityID,
		u.BudgetUSD, u.BudgetSeconds, u.AutoResume)
	t, err := scanTask(row)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// MarkTaskStarted sets status=running, stamps started_at once and counts
// every start after the first as a resume.
func (s *Store) MarkTaskStarted(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE tasks SET status = 'running', error = '',
			resume_count = CASE WHEN started_at IS NULL THEN resume_count ELSE resume_count + 1 END,
			started_at = now()
		WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// FinishTask sets a terminal status and stamps finished_at.
func (s *Store) FinishTask(ctx context.Context, id uuid.UUID, status string) error {
	return s.FinishTaskWithError(ctx, id, status, "")
}

// FinishTaskWithError also stores the operator-facing terminal reason.
func (s *Store) FinishTaskWithError(ctx context.Context, id uuid.UUID, status, reason string) error {
	_, err := retryValue(ctx, func(ctx context.Context) (struct{}, error) {
		tag, err := s.pool.Exec(ctx, `
			UPDATE tasks SET status = $2, error = $3, finished_at = now() WHERE id = $1`, id, status, reason)
		if err != nil {
			return struct{}{}, mapErr(err)
		}
		if tag.RowsAffected() == 0 {
			return struct{}{}, ErrNotFound
		}
		return struct{}{}, nil
	})
	return err
}

// TaskRoleProfile returns the profile configured for a role, if any.
func (s *Store) TaskRoleProfile(ctx context.Context, taskID uuid.UUID, role string) (*uuid.UUID, error) {
	var pid uuid.UUID
	err := s.pool.QueryRow(ctx,
		`SELECT llm_profile_id FROM task_profiles WHERE task_id = $1 AND agent_role = $2`,
		taskID, role).Scan(&pid)
	if err == nil {
		return &pid, nil
	}
	if err == ErrNotFound {
		return nil, nil
	}
	return nil, mapErr(err)
}

// RequeueTaskForAutoResume moves a stalled task back to queued and increments
// the auto-resume counter. It refuses once the counter reaches limit.
func (s *Store) RequeueTaskForAutoResume(ctx context.Context, id uuid.UUID, limit int) (bool, error) {
	if limit <= 0 {
		limit = 3
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE tasks SET status = 'queued', error = '', finished_at = NULL,
			auto_resume_count = auto_resume_count + 1
		WHERE id = $1 AND status = 'stalled' AND auto_resume = true AND auto_resume_count < $2`, id, limit)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

// UpdateTaskCost recomputes tasks.cost_usd from llm_usage (idempotent).
func (s *Store) UpdateTaskCost(ctx context.Context, taskID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE tasks SET cost_usd = (SELECT COALESCE(sum(cost_usd),0) FROM llm_usage WHERE task_id = $1)
		WHERE id = $1`, taskID)
	return mapErr(err)
}
