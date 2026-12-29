package toolcall

import (
	"encoding/json"
	"testing"
)

func BenchmarkParseHTTP(b *testing.B) {
	raw := json.RawMessage(`{"method":"GET","url":"https://app.example.com/api/users?id=1","headers":{"Authorization":"Bearer x"}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := Parse("valari_http_request", raw)
		if len(p.Targets) == 0 {
			b.Fatal("no targets")
		}
	}
}

func BenchmarkParseShellCurl(b *testing.B) {
	raw := json.RawMessage(`{"command":"curl -sS -H 'Authorization: Bearer x' https://app.example.com/api/users?limit=10 | jq ."}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := Parse("valari_run_command", raw)
		if len(p.Targets) == 0 {
			b.Fatal("no targets")
		}
	}
}

func BenchmarkParseRegistryArgs(b *testing.B) {
	raw := json.RawMessage(`{"args":["-u","https://app.example.com/FUZZ","-H","Host: app.example.com","-w","/usr/share/seclists/common.txt","-mc","200,204"]}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := Parse("valari_tool_ffuf", raw)
		if len(p.Targets) == 0 {
			b.Fatal("no targets")
		}
		if len(DangerousExternalFlags(p.Args)) != 0 {
			b.Fatal("benign flags flagged")
		}
	}
}
