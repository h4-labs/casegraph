package adapters

import (
	"strings"
	"testing"
)

func TestParseGrypeJSON(t *testing.T) {
	raw := []byte(`{
		"matches": [
			{
				"vulnerability": {
					"id": "GHSA-xxxx-yyyy-zzzz",
					"severity": "High",
					"description": "Path traversal in hono",
					"dataSource": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
					"fix": {"versions": ["4.0.1"]}
				},
				"relatedVulnerabilities": [{"id": "CVE-2026-5555"}],
				"artifact": {
					"name": "hono",
					"version": "4.0.0",
					"type": "npm",
					"purl": "pkg:npm/hono@4.0.0",
					"locations": [{"path": "package-lock.json"}]
				}
			},
			{
				"vulnerability": {
					"id": "CVE-2026-7777",
					"severity": "Critical"
				},
				"artifact": {
					"name": "golang.org/x/net",
					"version": "0.10.0",
					"type": "go-module"
				}
			}
		],
		"descriptor": {"name": "grype", "version": "0.120.0"}
	}`)

	delta, err := ParseGrypeJSON(raw, ParseContext{TargetPath: "grype.json"})
	if err != nil {
		t.Fatalf("ParseGrypeJSON: %v", err)
	}
	if len(delta.Facts) != 2 {
		t.Fatalf("expected 2 facts, got %d", len(delta.Facts))
	}
	if delta.Facts[0].RuleID != "GRYPE-CVE-2026-5555" || delta.Facts[0].Severity != "HIGH" {
		t.Fatalf("unexpected first fact: %+v", delta.Facts[0])
	}
	if !strings.Contains(delta.Facts[0].Detail, "fixed=4.0.1") {
		t.Fatalf("expected fixed version in detail: %s", delta.Facts[0].Detail)
	}
	if delta.Facts[1].RuleID != "GRYPE-CVE-2026-7777" || delta.Facts[1].Severity != "CRITICAL" {
		t.Fatalf("unexpected second fact: %+v", delta.Facts[1])
	}
	if delta.Facts[1].Links[2].Key == "" {
		t.Fatalf("expected canonical package key fallback when purl empty: %+v", delta.Facts[1].Links)
	}
}

func TestParseSPDXJSON(t *testing.T) {
	raw := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "demo-app",
		"packages": [
			{
				"SPDXID": "SPDXRef-app",
				"name": "demo-app",
				"versionInfo": "1.0.0",
				"externalRefs": [
					{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/demo-app@1.0.0"}
				]
			},
			{
				"SPDXID": "SPDXRef-hono",
				"name": "hono",
				"versionInfo": "4.0.0",
				"externalRefs": [
					{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/hono@4.0.0"}
				]
			}
		],
		"relationships": [
			{"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-hono"},
			{"spdxElementId": "SPDXRef-hono", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-app"}
		]
	}`)

	delta, err := ParseSPDXJSON(raw, ParseContext{TargetPath: "sbom.spdx.json"})
	if err != nil {
		t.Fatalf("ParseSPDXJSON: %v", err)
	}
	if len(delta.Facts) != 2 {
		t.Fatalf("expected 2 SBOM-COMP facts, got %d", len(delta.Facts))
	}
	for _, f := range delta.Facts {
		if f.RuleID != "SBOM-COMP" || f.Severity != "INFO" {
			t.Fatalf("unexpected SPDX fact: %+v", f)
		}
		if !strings.HasPrefix(f.AnchorRef, "spdx:component:") {
			t.Fatalf("unexpected anchor: %s", f.AnchorRef)
		}
	}
	if len(delta.Edges) != 2 {
		t.Fatalf("expected 2 depends_on edges, got %d", len(delta.Edges))
	}
	for _, e := range delta.Edges {
		if e.Rel != "depends_on" || e.SrcKey != "pkg:npm/demo-app@1.0.0" || e.DstKey != "pkg:npm/hono@4.0.0" {
			t.Fatalf("unexpected edge: %+v", e)
		}
	}
}

func TestParseK8sAuditJSONL(t *testing.T) {
	eventList := []byte(`{
		"apiVersion": "audit.k8s.io/v1",
		"kind": "EventList",
		"items": [
			{
				"auditID": "a-1",
				"verb": "delete",
				"requestReceivedTimestamp": "2026-12-26T10:00:00Z",
				"user": {"username": "alice"},
				"sourceIPs": ["203.0.113.42"],
				"objectRef": {"resource": "validatingwebhookconfigurations", "name": "gatekeeper"}
			},
			{
				"auditID": "a-2",
				"verb": "create",
				"requestReceivedTimestamp": "2026-12-26T10:01:00Z",
				"user": {"username": "bob"},
				"sourceIPs": ["203.0.113.42"],
				"objectRef": {"resource": "pods", "namespace": "prod", "name": "escape"},
				"requestObject": {"spec": {"hostPID": true, "containers": [{"name": "c", "securityContext": {"privileged": true}}]}}
			},
			{
				"auditID": "a-3",
				"verb": "get",
				"requestReceivedTimestamp": "2026-12-26T10:02:00Z",
				"user": {"username": "system:anonymous"},
				"sourceIPs": ["198.51.100.5"],
				"objectRef": {"resource": "configmaps", "namespace": "default", "name": "benign"},
				"responseStatus": {"code": 200}
			}
		]
	}`)

	delta, err := ParseK8sAuditJSONL(eventList, ParseContext{TargetPath: "audit.json"})
	if err != nil {
		t.Fatalf("ParseK8sAuditJSONL(EventList): %v", err)
	}
	if len(delta.Facts) != 2 {
		t.Fatalf("expected 2 high-signal facts (skipping benign configmap get), got %d: %+v", len(delta.Facts), delta.Facts)
	}
	if delta.Facts[0].RuleID != "K8S-AUDIT-WEBHOOK-TAMPER" || delta.Facts[0].Severity != "CRITICAL" {
		t.Fatalf("unexpected webhook tamper fact: %+v", delta.Facts[0])
	}
	if delta.Facts[1].RuleID != "K8S-AUDIT-PRIVILEGED-POD" || delta.Facts[1].Severity != "CRITICAL" {
		t.Fatalf("unexpected privileged pod fact: %+v", delta.Facts[1])
	}

	jsonl := []byte(strings.Join([]string{
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-1","verb":"create","stageTimestamp":"2026-12-26T10:03:00Z","user":{"username":"mallory"},"sourceIPs":["203.0.113.9"],"objectRef":{"resource":"pods","namespace":"prod","name":"api","subresource":"exec"}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-2","verb":"get","stageTimestamp":"2026-12-26T10:04:00Z","user":{"username":"mallory"},"sourceIPs":["203.0.113.9"],"objectRef":{"resource":"secrets","namespace":"prod","name":"db-creds"}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-3","verb":"create","stageTimestamp":"2026-12-26T10:05:00Z","user":{"username":"mallory"},"objectRef":{"resource":"clusterrolebindings","name":"pwn"}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-4","verb":"create","stageTimestamp":"2026-12-26T10:06:00Z","user":{"username":"mallory"},"objectRef":{"resource":"serviceaccounts","namespace":"kube-system","name":"admin","subresource":"token"}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-5","verb":"get","stageTimestamp":"2026-12-26T10:07:00Z","user":{"username":"mallory"},"impersonatedUser":{"username":"system:masters"},"objectRef":{"resource":"namespaces"}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-6","verb":"list","stageTimestamp":"2026-12-26T10:08:00Z","user":{"username":"eve"},"objectRef":{"resource":"secrets","namespace":"prod"},"responseStatus":{"code":403}}`,
		`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"j-7","verb":"get","stageTimestamp":"2026-12-26T10:09:00Z","user":{"username":"eve"},"objectRef":{"resource":"pods","namespace":"prod"},"responseStatus":{"code":403}}`,
	}, "\n"))

	jdelta, err := ParseK8sAuditJSONL(jsonl, ParseContext{TargetPath: "audit.jsonl"})
	if err != nil {
		t.Fatalf("ParseK8sAuditJSONL(JSONL): %v", err)
	}
	want := []string{
		"K8S-AUDIT-POD-EXEC",
		"K8S-AUDIT-SECRET-ACCESS",
		"K8S-AUDIT-RBAC-ESCALATION",
		"K8S-AUDIT-TOKEN-REQUEST",
		"K8S-AUDIT-IMPERSONATE",
		"K8S-AUDIT-SECRET-ACCESS",
		"K8S-AUDIT-ACCESS-DENIED",
	}
	if len(jdelta.Facts) != len(want) {
		t.Fatalf("expected %d JSONL facts, got %d", len(want), len(jdelta.Facts))
	}
	for i, w := range want {
		if jdelta.Facts[i].RuleID != w {
			t.Fatalf("fact[%d]: expected %s, got %s", i, w, jdelta.Facts[i].RuleID)
		}
	}
}
