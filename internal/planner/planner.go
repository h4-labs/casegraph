package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
)

// Recommendation is a strictly validated next collector run.
// Planners (deterministic or optional local LLM) can only propose known skills;
// they can never insert findings directly without running a collector.
type Recommendation struct {
	SkillID   string `json:"skill_id"`
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
	Source    string `json:"source"` // deterministic | llm_proposal
}

// RecommendDeterministic inspects the current dual-graph state and ranks unrun
// skills matching discovered artifact types.
func RecommendDeterministic(snap store.Snapshot, specs []skill.Spec) []Recommendation {
	alreadyRun := map[string]bool{}
	for _, r := range snap.SkillRuns {
		if r.Status == "OK" || r.Status == "FINDINGS" {
			alreadyRun[r.SkillID] = true
		}
	}
	hasKind := func(k string) bool {
		return snap.Summary.NodesByKind[k] > 0
	}
	hasFileKind := func(fk string) bool {
		for _, ef := range snap.Evidence {
			if ef.FileKind == fk {
				return true
			}
		}
		return false
	}

	var recs []Recommendation
	for _, sp := range specs {
		if alreadyRun[sp.ID] {
			continue
		}
		reason := ""
		switch sp.ID {
		case "builtin-inventory":
			reason = "Baseline SHA-256 inventory and file-type discovery have not run yet."
		case "zizmor":
			if hasKind("workflow") || hasFileKind("github_workflow") {
				reason = "GitHub Actions workflow files were discovered in the Entity Graph."
			}
		case "asar-census":
			if hasKind("electron_app") || hasFileKind("electron_asar") || hasFileKind("pe") || hasFileKind("macho") || hasFileKind("elf") {
				reason = "Binary or Electron ASAR artifacts are present in the evidence inventory."
			}
		case "agentir-leakcheck":
			if hasKind("agent_session") || hasFileKind("agent_store") || hasFileKind("sqlite_db") || hasFileKind("sqlite_wal") {
				reason = "AI agent configuration or SQLite/WAL stores were discovered."
			}
		case "betterleaks", "gitleaks":
			if snap.Summary.EvidenceCount > 0 {
				reason = "Evidence files exist and have not been scanned for redacted secret fingerprints."
			}
		case "hayabusa":
			if hasFileKind("evtx") {
				reason = "Windows EVTX logs were detected in the evidence inventory."
			}
		case "tshark":
			if hasFileKind("pcap") {
				reason = "Packet capture (.pcap/.pcapng) artifacts were detected."
			}
		}
		if reason != "" {
			recs = append(recs, Recommendation{
				SkillID:   sp.ID,
				Available: sp.ResolveBinary() != "",
				Reason:    reason,
				Source:    "deterministic",
			})
		}
	}
	return recs
}

// SuggestWithLocalLLM asks an optional local OpenAI-compatible endpoint (e.g. llama-server
// on http://127.0.0.1:8080/v1) for ranked next-skill proposals. Every suggested skill_id
// is validated against registered specs; unknown skills or non-skill claims are rejected.
func SuggestWithLocalLLM(ctx context.Context, baseURL, model string, snap store.Snapshot, specs []skill.Spec) ([]Recommendation, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("llm base URL is empty")
	}
	allowed := map[string]skill.Spec{}
	var skillNames []string
	for _, sp := range specs {
		allowed[sp.ID] = sp
		skillNames = append(skillNames, sp.ID)
	}
	prompt := fmt.Sprintf(
		"Given counts nodes=%v evidence=%d facts=%d, pick up to 3 next skill IDs strictly from: %s. "+
			"Reply with a JSON array of objects [{\"skill_id\":\"...\",\"reason\":\"...\"}]. Do not invent findings.",
		snap.Summary.NodesByKind, snap.Summary.EvidenceCount, snap.Summary.FactCount, strings.Join(skillNames, ", "),
	)
	body := map[string]any{
		"model":       model,
		"temperature": 0.1,
		"messages": []map[string]string{
			{"role": "system", "content": "You propose existing collector skill IDs only. Never fabricate findings."},
			{"role": "user", "content": prompt},
		},
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("llm endpoint returned HTTP %d", resp.StatusCode)
	}
	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&completion); err != nil {
		return nil, err
	}
	if len(completion.Choices) == 0 {
		return nil, errors.New("llm returned no choices")
	}
	raw := strings.TrimSpace(completion.Choices[0].Message.Content)
	// Extract first JSON array defensively if wrapped in markdown fences.
	start := strings.Index(raw, "[")
	end := strings.LastIndex(raw, "]")
	if start < 0 || end <= start {
		return nil, errors.New("llm reply did not contain a JSON array")
	}
	var proposals []struct {
		SkillID string `json:"skill_id"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(raw[start:end+1]), &proposals); err != nil {
		return nil, err
	}
	var valid []Recommendation
	seen := map[string]bool{}
	for _, p := range proposals {
		sp, ok := allowed[strings.TrimSpace(p.SkillID)]
		if !ok || seen[sp.ID] {
			continue // reject hallucinated skill IDs
		}
		seen[sp.ID] = true
		valid = append(valid, Recommendation{
			SkillID:   sp.ID,
			Available: sp.ResolveBinary() != "",
			Reason:    strings.TrimSpace(p.Reason),
			Source:    "llm_proposal",
		})
		if len(valid) >= 5 {
			break
		}
	}
	return valid, nil
}
