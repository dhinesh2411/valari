package scope

import (
	"encoding/json"
	"testing"
)

func BenchmarkEvaluateURLAllow(b *testing.B) {
	e, err := Compile(json.RawMessage(`{
		"allowed_domains":["app.example.com","*.example.com"],
		"denied_domains":["admin.example.com"],
		"allowed_ports":[443],
		"allowed_schemes":["https"],
		"denied_path_prefixes":["/admin"]
	}`))
	if err != nil {
		b.Fatal(err)
	}
	target, err := Parse("https://api.example.com:443/v1/users?id=1")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := e.Evaluate(target); !res.Allowed {
			b.Fatal(res.Reason)
		}
	}
}

func BenchmarkEvaluateParseDeny(b *testing.B) {
	e, err := Compile(json.RawMessage(`{
		"allowed_domains":["app.example.com","*.example.com"],
		"denied_domains":["admin.example.com"],
		"allowed_ports":[443],
		"allowed_schemes":["https"]
	}`))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		target, err := Parse("https://admin.example.com/secret")
		if err != nil {
			b.Fatal(err)
		}
		if res := e.Evaluate(target); res.Allowed {
			b.Fatal("denied host allowed")
		}
	}
}
