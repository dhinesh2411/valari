package store

import (
	"context"
	"errors"

	"github.com/dhinesh2411/valari/internal/model"
)

const brandingColumns = `org_name,
	(logo IS NOT NULL AND COALESCE(octet_length(logo), 0) > 0) AS has_logo,
	logo_mime, logo_filename, logo_size, logo_width, logo_height, updated_at, updated_by`

func scanBranding(row Scanner) (model.Branding, error) {
	var b model.Branding
	err := row.Scan(&b.OrgName, &b.HasLogo, &b.LogoMime, &b.LogoFilename,
		&b.LogoSize, &b.LogoWidth, &b.LogoHeight, &b.UpdatedAt, &b.UpdatedBy)
	if err != nil {
		return b, mapErr(err)
	}
	return b, nil
}

// GetBranding returns the global branding metadata (never the logo bytes).
func (s *Store) GetBranding(ctx context.Context) (model.Branding, error) {
	b, err := scanBranding(s.pool.QueryRow(ctx, `SELECT `+brandingColumns+` FROM branding WHERE id = 1`))
	if errors.Is(err, ErrNotFound) {
		// Migration 0032 seeds the row; keep a sane fallback for older schemas.
		return model.Branding{OrgName: "Valari"}, nil
	}
	return b, err
}

// GetBrandingLogo returns the uploaded logo bytes and MIME type.
func (s *Store) GetBrandingLogo(ctx context.Context) (data []byte, mime string, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT logo_mime, logo FROM branding
		WHERE id = 1 AND logo IS NOT NULL AND COALESCE(octet_length(logo), 0) > 0`).
		Scan(&mime, &data)
	if err != nil {
		return nil, "", mapErr(err)
	}
	return data, mime, nil
}

// UpdateBrandingOrg updates the organization name shown in the UI and reports.
func (s *Store) UpdateBrandingOrg(ctx context.Context, orgName, actor string) (model.Branding, error) {
	return scanBranding(s.pool.QueryRow(ctx, `
		UPDATE branding SET org_name = $1, updated_by = $2
		WHERE id = 1 RETURNING `+brandingColumns, orgName, actor))
}

// SetBrandingLogo replaces the uploaded logo.
func (s *Store) SetBrandingLogo(ctx context.Context, data []byte, mime, filename string, width, height int, actor string) (model.Branding, error) {
	return scanBranding(s.pool.QueryRow(ctx, `
		UPDATE branding SET
			logo = $1, logo_mime = $2, logo_filename = $3,
			logo_size = $4, logo_width = $5, logo_height = $6, updated_by = $7
		WHERE id = 1 RETURNING `+brandingColumns, data, mime, filename, len(data), width, height, actor))
}

// DeleteBrandingLogo removes the uploaded logo.
func (s *Store) DeleteBrandingLogo(ctx context.Context, actor string) (model.Branding, error) {
	return scanBranding(s.pool.QueryRow(ctx, `
		UPDATE branding SET
			logo = NULL, logo_mime = '', logo_filename = '',
			logo_size = 0, logo_width = 0, logo_height = 0, updated_by = $1
		WHERE id = 1 RETURNING `+brandingColumns, actor))
}
