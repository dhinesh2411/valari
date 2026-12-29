package store

import (
	"context"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

// UsageRecord is one session's final usage snapshot.
type UsageRecord struct {
	InputTokens  int64
	OutputTokens int64
	TotalTokens  int64
	Turns        int
	CostUSD      float64
}

// RecordUsage upserts one session's usage and recomputes the task totals.
// Idempotent: re-recording a session replaces its row instead of adding.
func (s *Store) RecordUsage(ctx context.Context, taskID, sessionID uuid.UUID, tokens int64, turns int) error {
	return s.RecordUsageDetailed(ctx, taskID, sessionID, UsageRecord{TotalTokens: tokens, Turns: turns})
}

// RecordUsageDetailed records token split, turns and computed cost.
func (s *Store) RecordUsageDetailed(ctx context.Context, taskID, sessionID uuid.UUID, rec UsageRecord) error {
	_, err := retryValue(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, s.recordUsageOnce(ctx, taskID, sessionID, rec)
	})
	return err
}

func (s *Store) recordUsageOnce(ctx context.Context, taskID, sessionID uuid.UUID, rec UsageRecord) error {
	tokens := rec.TotalTokens
	if tokens <= 0 {
		tokens = rec.InputTokens + rec.OutputTokens
	}
	if tokens < 0 {
		tokens = 0
	}
	if rec.InputTokens < 0 {
		rec.InputTokens = 0
	}
	if rec.OutputTokens < 0 {
		rec.OutputTokens = 0
	}
	if rec.Turns < 0 {
		rec.Turns = 0
	}
	if rec.CostUSD < 0 {
		rec.CostUSD = 0
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return mapErr(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if _, err := tx.Exec(ctx, `
		INSERT INTO llm_usage (task_id, session_id, tokens, input_tokens, output_tokens, turns, cost_usd)
		SELECT $1, $2, $3, $4, $5, $6, $7
		WHERE EXISTS (SELECT 1 FROM sessions WHERE id = $2 AND task_id = $1)
		ON CONFLICT (session_id) DO UPDATE
			SET tokens = EXCLUDED.tokens, input_tokens = EXCLUDED.input_tokens,
			    output_tokens = EXCLUDED.output_tokens, turns = EXCLUDED.turns,
			    cost_usd = EXCLUDED.cost_usd`,
		taskID, sessionID, tokens, rec.InputTokens, rec.OutputTokens, rec.Turns, rec.CostUSD); err != nil {
		return mapErr(err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE tasks SET
			tokens_used = (SELECT COALESCE(sum(tokens),0) FROM llm_usage WHERE task_id = $1),
			turns_used  = (SELECT COALESCE(sum(turns),0)  FROM llm_usage WHERE task_id = $1),
			cost_usd    = (SELECT COALESCE(sum(cost_usd),0) FROM llm_usage WHERE task_id = $1)
		WHERE id = $1`, taskID); err != nil {
		return mapErr(err)
	}
	return mapErr(tx.Commit(ctx))
}

// ListUsage returns per-session usage for a task.
func (s *Store) ListUsage(ctx context.Context, taskID uuid.UUID) ([]model.LLMUsage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, task_id, session_id, tokens, input_tokens, output_tokens, turns, cost_usd, created_at
		FROM llm_usage WHERE task_id = $1 ORDER BY created_at`, taskID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.LLMUsage{}
	for rows.Next() {
		var u model.LLMUsage
		if err := rows.Scan(&u.ID, &u.TaskID, &u.SessionID, &u.Tokens, &u.InputTokens, &u.OutputTokens,
			&u.Turns, &u.CostUSD, &u.CreatedAt); err != nil {
			return nil, mapErr(err)
		}
		out = append(out, u)
	}
	return out, mapErr(rows.Err())
}

// SumUsage returns task-wide usage totals.
func (s *Store) SumUsage(ctx context.Context, taskID uuid.UUID) (tokens int64, turns int64, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT COALESCE(sum(tokens),0), COALESCE(sum(turns),0)
		FROM llm_usage WHERE task_id = $1`, taskID).Scan(&tokens, &turns)
	return tokens, turns, mapErr(err)
}

// SumUsageCost returns task-wide cost totals.
func (s *Store) SumUsageCost(ctx context.Context, taskID uuid.UUID) (cost float64, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT COALESCE(sum(cost_usd),0) FROM llm_usage WHERE task_id = $1`, taskID).Scan(&cost)
	return cost, mapErr(err)
}

// AverageWorkerUsage returns the mean tokens/turns of finished-in-any-state
// worker sessions that actually reported usage, plus the sample count.
func (s *Store) AverageWorkerUsage(ctx context.Context, taskID uuid.UUID) (avgTokens, avgTurns float64, count int64, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT COALESCE(avg(u.tokens),0), COALESCE(avg(u.turns),0), count(*)
		FROM llm_usage u
		JOIN sessions ss ON ss.id = u.session_id
		WHERE u.task_id = $1 AND ss.agent_role = 'worker'`, taskID).
		Scan(&avgTokens, &avgTurns, &count)
	return avgTokens, avgTurns, count, mapErr(err)
}
