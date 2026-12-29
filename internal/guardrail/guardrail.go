// Package guardrail blocks commands that are destructive by content, before
// they reach the approval gate. Scope enforcement is separate: this layer is
// about damage (dropping data, wiping hosts, overwriting application files)
// and is skipped only when an engagement explicitly allows destructive tests.
package guardrail

import (
	"fmt"
	"regexp"
	"strings"
)

// Violation describes a blocked command.
type Violation struct {
	Rule    string `json:"rule"`
	Match   string `json:"match"`
	Message string `json:"message"`
}

var (
	sqlDamageRE = regexp.MustCompile(`(?i)\b(?:` +
		`drop\s+(?:table|database|schema|user|role)\b|` +
		`truncate\s+(?:table\s+)?[a-z0-9_"` + "`" + `\[\].]+|` +
		`alter\s+(?:table|user|role)\b|` +
		`delete\s+from\s+[a-z0-9_"` + "`" + `\[\].]+\s*(?:;|--|#|/\*|'|"|$)|` +
		`update\s+[a-z0-9_"` + "`" + `\[\].]+\s+set\b[^;]*(?:;|--|#|/\*)|` +
		`pg_terminate_backend|pg_cancel_backend|shutdown\s+with\s+nowait|xp_cmdshell` +
		`)`)
	hostDamageRE = regexp.MustCompile(`(?i)(?:` +
		`\brm\s+-[a-z]*r[a-z]*\s+(?:/(?:\*|\s|$|['";|&])|~/?(?:\s|$)|\*(?:\s|$))|` +
		`\b(?:shutdown\s+(?:-[hr]|now)|reboot\b|halt\b|poweroff\b|mkfs(?:\.[a-z0-9]+)?\s|kill\s+-9\s+-1\b)|` +
		`:\(\)\s*\{\s*:\|:&\s*\};:` +
		`)`)
	appFileRE = regexp.MustCompile(`(?i)(?:^|[/\\"'=\s])(?:` +
		`package(?:-lock)?\.json|tsconfig[a-z0-9._-]*\.json|next\.config\.[a-z0-9]+|` +
		`\.env(?:\.[a-z0-9_-]+)?|composer\.json|requirements\.txt|gemfile(?:\.lock)?|` +
		`settings\.py|web\.config|\.htaccess|(?:etc/)?(?:passwd|shadow|crontab|sudoers)` +
		`)\b`)
	writeRE = regexp.MustCompile(`(?i)(?:\b(?:put|post|patch)\b|-X\s*(?:PUT|POST|PATCH)|` +
		`--data\b|-d\s|-F\s|--form\b|upload\b|filename=|write\b|overwrite\b|` +
		`\brm\s|\bmv\s|\bcp\s|\bsed\s+-i|\btee\b|>>?|\btruncate\b)`)
	pipeExecRE = regexp.MustCompile(`(?i)(?:\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\beval\b|base64\s+-d[^|]*\|\s*(?:ba|z|da|k)?sh)`)
)

func violation(rule, match, msg string) *Violation {
	m := strings.TrimSpace(match)
	if len(m) > 80 {
		m = m[:80] + "…"
	}
	return &Violation{
		Rule:    rule,
		Match:   m,
		Message: fmt.Sprintf("%s — %s", rule, msg),
	}
}

// CheckCommand returns a violation when command looks destructive regardless
// of its network targets. The rules err on the side of blocking: a refused
// command costs a retry, a destructive command can destroy a real target.
func CheckCommand(command string) *Violation {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	if m := sqlDamageRE.FindString(command); m != "" {
		return violation("sql_damage", m,
			"destructive SQL is not allowed on this engagement; read-only proof or objects you created only")
	}
	if m := hostDamageRE.FindString(command); m != "" {
		return violation("host_damage", m,
			"commands that wipe, shut down or fork-bomb a host are not allowed")
	}
	if m := appFileRE.FindString(command); m != "" && writeRE.MatchString(command) {
		return violation("application_file_write", m,
			"do not overwrite or delete application code/configuration; prove file writes with a new uniquely named file")
	}
	if m := pipeExecRE.FindString(command); m != "" {
		// Example: curl ... | sh / base64 -d | sh. Downloading and executing
		// code is destructive by nature and never needed for a read-only proof.
		return violation("download_and_execute", m,
			"download-and-execute pipelines are not allowed; run only inspected, self-contained proof commands")
	}
	return nil
}
