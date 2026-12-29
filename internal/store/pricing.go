package store

import (
	"context"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/pricing"
)

const pricingColumns = `id, pattern, input_usd_per_m, cached_input_usd_per_m, output_usd_per_m, note, created_at, updated_at`

func scanPricing(row Scanner) (model.ModelPricing, error) {
	var p model.ModelPricing
	if err := row.Scan(&p.ID, &p.Pattern, &p.InputUSDPerM, &p.CachedInputUSDPerM, &p.OutputUSDPerM,
		&p.Note, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return p, mapErr(err)
	}
	return p, nil
}

// ListModelPricing returns all price rows.
func (s *Store) ListModelPricing(ctx context.Context) ([]model.ModelPricing, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+pricingColumns+` FROM model_pricing ORDER BY pattern`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []model.ModelPricing{}
	for rows.Next() {
		p, err := scanPricing(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, mapErr(rows.Err())
}

// UpsertModelPricing inserts or updates by pattern.
func (s *Store) UpsertModelPricing(ctx context.Context, p model.ModelPricing) (*model.ModelPricing, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO model_pricing (pattern, input_usd_per_m, cached_input_usd_per_m, output_usd_per_m, note)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (pattern) DO UPDATE SET
			input_usd_per_m = EXCLUDED.input_usd_per_m,
			cached_input_usd_per_m = EXCLUDED.cached_input_usd_per_m,
			output_usd_per_m = EXCLUDED.output_usd_per_m,
			note = EXCLUDED.note
		RETURNING `+pricingColumns,
		p.Pattern, p.InputUSDPerM, p.CachedInputUSDPerM, p.OutputUSDPerM, p.Note)
	out, err := scanPricing(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteModelPricing removes a pricing row by id.
func (s *Store) DeleteModelPricing(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM model_pricing WHERE id=$1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveModelPricing finds the first price row whose pattern matches model.
func (s *Store) ResolveModelPricing(ctx context.Context, modelName string) (pricing.Price, error) {
	rows, err := s.ListModelPricing(ctx)
	if err != nil {
		return pricing.Price{}, err
	}
	for _, p := range rows {
		if pricing.Match(p.Pattern, modelName) {
			return pricing.Price{
				Input: p.InputUSDPerM, CachedInput: p.CachedInputUSDPerM,
				Output: p.OutputUSDPerM, Known: p.InputUSDPerM > 0 || p.OutputUSDPerM > 0,
			}, nil
		}
	}
	return pricing.Price{}, nil
}
