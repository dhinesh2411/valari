-- ═══════════════════════════════════════════════════════════════════════════════
-- Hackbot 0032 — global branding (uploaded logo and organization name)
--
-- A single row holds the operator-supplied logo shown in the dashboard and
-- exported HTML reports. The logo is stored as bytes in Postgres so it works
-- for single-instance, Docker and native deployments without host mounts.
-- ═══════════════════════════════════════════════════════════════════════════════

CREATE TABLE branding (
    id            smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    org_name      text NOT NULL DEFAULT 'Hackbot'
                  CHECK (length(btrim(org_name)) BETWEEN 1 AND 120),
    logo          bytea,
    logo_mime     text NOT NULL DEFAULT '',
    logo_filename text NOT NULL DEFAULT '',
    logo_size     integer NOT NULL DEFAULT 0 CHECK (logo_size >= 0),
    logo_width    integer NOT NULL DEFAULT 0 CHECK (logo_width >= 0),
    logo_height   integer NOT NULL DEFAULT 0 CHECK (logo_height >= 0),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text NOT NULL DEFAULT ''
);

INSERT INTO branding (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TRIGGER branding_touch BEFORE UPDATE ON branding
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
