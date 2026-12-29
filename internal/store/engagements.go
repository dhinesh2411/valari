package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
)

const engagementColumns = `id, name, scope_rules, coverage_profile, allow_destructive,
	authorized_by, authorization_reference, authorization_confirmed, authorization_confirmed_at,
	authorization_scope_hash, allow_scanners, accept_invalid_tls, max_requests_per_second,
	rules_notes, budget_minutes, budget_usd, recon_enabled, created_at, updated_at`

func scanEngagement(row Scanner) (model.Engagement, error) {
	var e model.Engagement
	var scope []byte
	if err := row.Scan(&e.ID, &e.Name, &scope, &e.CoverageProfile, &e.AllowDestructive,
		&e.AuthorizedBy, &e.AuthorizationReference, &e.AuthorizationConfirmed, &e.AuthorizationConfirmedAt,
		&e.AuthorizationScopeHash, &e.AllowScanners, &e.AcceptInvalidTLS, &e.MaxRequestsPerSecond,
		&e.RulesNotes, &e.BudgetMinutes, &e.BudgetUSD, &e.ReconEnabled, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return e, mapErr(err)
	}
	e.ScopeRules = jsonOrEmpty(scope)
	return e, nil
}

// CreateEngagement inserts an engagement. Authorization fields are stored as
// supplied; the HTTP layer enforces that new engagements carry explicit
// consent before this is called.
func (s *Store) CreateEngagement(ctx context.Context, e model.Engagement) (*model.Engagement, error) {
	if e.CoverageProfile == "" {
		e.CoverageProfile = "standard"
	}
	if e.MaxRequestsPerSecond <= 0 {
		e.MaxRequestsPerSecond = 20
	}
	if !e.AuthorizationConfirmed {
		e.AuthorizedBy = ""
		e.AuthorizationReference = ""
		e.AuthorizationScopeHash = ""
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO engagements (name, scope_rules, coverage_profile, allow_destructive,
			authorized_by, authorization_reference, authorization_confirmed, authorization_confirmed_at,
			authorization_scope_hash, allow_scanners, accept_invalid_tls, max_requests_per_second,
			rules_notes, budget_minutes, budget_usd, recon_enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,CASE WHEN $7 THEN now() ELSE NULL END,$8,$9,$10,$11,$12,$13,$14,$15)
		RETURNING `+engagementColumns,
		e.Name, []byte(e.ScopeRules), e.CoverageProfile, e.AllowDestructive,
		e.AuthorizedBy, e.AuthorizationReference, e.AuthorizationConfirmed, e.AuthorizationScopeHash,
		e.AllowScanners, e.AcceptInvalidTLS, e.MaxRequestsPerSecond, e.RulesNotes,
		e.BudgetMinutes, e.BudgetUSD, e.ReconEnabled)
	out, err := scanEngagement(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetEngagement loads one engagement.
func (s *Store) GetEngagement(ctx context.Context, id uuid.UUID) (*model.Engagement, error) {
	return retryValue(ctx, func(ctx context.Context) (*model.Engagement, error) {
		row := s.pool.QueryRow(ctx, `SELECT `+engagementColumns+` FROM engagements WHERE id = $1`, id)
		e, err := scanEngagement(row)
		if err != nil {
			return nil, err
		}
		return &e, nil
	})
}

// ListEngagements returns a page of engagements and the total count.
func (s *Store) ListEngagements(ctx context.Context, limit, offset int) ([]model.Engagement, int64, error) {
	limit, offset = clampPagination(limit, offset)
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM engagements`).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+engagementColumns+`
		FROM engagements ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	defer rows.Close()
	out := []model.Engagement{}
	for rows.Next() {
		e, err := scanEngagement(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, mapErr(rows.Err())
}

// EngagementUpdate applies a partial update.
type EngagementUpdate struct {
	Name                   *string
	ScopeRules             *json.RawMessage
	CoverageProfile        *string
	AllowDestructive       *bool
	AuthorizedBy           *string
	AuthorizationReference *string
	AuthorizationConfirmed *bool
	AuthorizationScopeHash *string
	AllowScanners          *bool
	AcceptInvalidTLS       *bool
	MaxRequestsPerSecond   *float64
	RulesNotes             *string
	BudgetMinutes          *float64
	BudgetUSD              *float64
	ReconEnabled           *bool
}

// UpdateEngagement applies a partial update. When the scope changes and no
// fresh confirmation is supplied in the same update, the caller must clear
// AuthorizationConfirmed (the HTTP handler does this using the new scope hash).
func (s *Store) UpdateEngagement(ctx context.Context, id uuid.UUID, u EngagementUpdate) (*model.Engagement, error) {
	var scopeBytes []byte
	if u.ScopeRules != nil {
		scopeBytes = []byte(*u.ScopeRules)
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE engagements SET
			name = COALESCE($2, name),
			scope_rules = COALESCE($3, scope_rules),
			coverage_profile = COALESCE($4, coverage_profile),
			allow_destructive = COALESCE($5, allow_destructive),
			authorized_by = COALESCE($6, authorized_by),
			authorization_reference = COALESCE($7, authorization_reference),
			authorization_confirmed = COALESCE($8, authorization_confirmed),
			authorization_confirmed_at = CASE
				WHEN $8::boolean IS TRUE THEN COALESCE(authorization_confirmed_at, now())
				WHEN $8::boolean IS FALSE THEN NULL
				ELSE authorization_confirmed_at END,
			authorization_scope_hash = COALESCE($9, authorization_scope_hash),
			allow_scanners = COALESCE($10, allow_scanners),
			accept_invalid_tls = COALESCE($11, accept_invalid_tls),
			max_requests_per_second = COALESCE($12, max_requests_per_second),
			rules_notes = COALESCE($13, rules_notes),
			budget_minutes = COALESCE($14, budget_minutes),
			budget_usd = COALESCE($15, budget_usd),
			recon_enabled = COALESCE($16, recon_enabled)
		WHERE id = $1
		RETURNING `+engagementColumns,
		id, u.Name, scopeBytes, u.CoverageProfile, u.AllowDestructive,
		u.AuthorizedBy, u.AuthorizationReference, u.AuthorizationConfirmed, u.AuthorizationScopeHash,
		u.AllowScanners, u.AcceptInvalidTLS, u.MaxRequestsPerSecond, u.RulesNotes,
		u.BudgetMinutes, u.BudgetUSD, u.ReconEnabled)
	e, err := scanEngagement(row)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// DeleteEngagement removes an engagement and everything cascading from it.
func (s *Store) DeleteEngagement(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM engagements WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

var _ = time.Time{}
