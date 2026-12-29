-- ═══════════════════════════════════════════════════════════════════════════════
-- Valari 0035 — rebrand persisted Hackbot/HackPilot identifiers to Valari.
--
-- Earlier migrations stay immutable (forward-only checksum contract); this
-- migration updates existing rows and defaults to match the Valari tool names
-- (`valari_*`) and default branding.
-- ═══════════════════════════════════════════════════════════════════════════════

ALTER TABLE branding ALTER COLUMN org_name SET DEFAULT 'Valari';
UPDATE branding SET org_name = 'Valari' WHERE org_name IN ('Hackbot', 'HackPilot');

UPDATE tool_definitions
SET opencode_name = 'valari_' || substr(opencode_name, 9)
WHERE opencode_name LIKE 'hackbot_%';

UPDATE approval_rules
SET name = replace(name, 'hackbot', 'valari'),
    pattern = replace(pattern, 'hackbot_', 'valari_'),
    pattern_jsonb = to_jsonb(replace(pattern_jsonb #>> '{}', 'hackbot_', 'valari_')),
    tool_pattern = replace(tool_pattern, 'hackbot_', 'valari_')
WHERE name LIKE '%hackbot%'
   OR pattern LIKE '%hackbot_%'
   OR (pattern_jsonb #>> '{}') LIKE '%hackbot_%'
   OR tool_pattern LIKE '%hackbot_%';
