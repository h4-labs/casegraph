package adapters

import "testing"

func FuzzAdapters(f *testing.F) {
	f.Add("secretscan", []byte(`[{"RuleID":"r","File":"a","StartLine":1,"Secret":"abc"}]`))
	f.Add("zizmor", []byte(`[{"ident":"artipacked","desc":"d","locations":[]}]`))
	f.Add("hayabusa", []byte(`{"RuleTitle":"t","Level":"high","EventID":4688}`))
	f.Add("tshark-tsv", []byte("1\t1.0\t10.0.0.1\t1.1.1.1\t\t\texample.com\t\t\t\n"))
	f.Add("casegraph-jsonl", []byte(`{"type":"fact","title":"x","source_path":"a","anchor_ref":"line:1"}`))
	f.Add("agentir-leakcheck", []byte(`{"exposures":[]}`))
	f.Add("asar-census", []byte(`{"target":"a","findings":[]}`))
	f.Add("mcp-diff", []byte(`{"findings":[]}`))
	f.Add("yara", []byte("R1 [severity=\"HIGH\"] a.bin\n0x4:$a: foo\n"))
	f.Add("ocsf-jsonl", []byte(`{"class_uid":2004,"severity":"HIGH","message":"x"}`))
	f.Add("sarif", []byte(`{"version":"2.1.0","runs":[]}`))

	f.Fuzz(func(t *testing.T, parserID string, data []byte) {
		switch parserID {
		case "secretscan", "zizmor", "hayabusa", "tshark-tsv", "casegraph-jsonl", "agentir-leakcheck", "asar-census", "mcp-diff", "yara", "ocsf-jsonl", "sarif":
			_, _ = Parse(parserID, data, ParseContext{TargetPath: "fuzz"})
		}
	})
}
