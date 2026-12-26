package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type k8sAuditEventList struct {
	Kind  string          `json:"kind"`
	Items []k8sAuditEvent `json:"items"`
}

type k8sAuditEvent struct {
	APIVersion               string   `json:"apiVersion"`
	Kind                     string   `json:"kind"`
	AuditID                  string   `json:"auditID"`
	Stage                    string   `json:"stage"`
	Verb                     string   `json:"verb"`
	RequestURI               string   `json:"requestURI"`
	RequestReceivedTimestamp string   `json:"requestReceivedTimestamp"`
	StageTimestamp           string   `json:"stageTimestamp"`
	SourceIPs                []string `json:"sourceIPs"`
	User                     struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	} `json:"user"`
	ImpersonatedUser *struct {
		Username string `json:"username"`
	} `json:"impersonatedUser"`
	ObjectRef *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	ResponseStatus *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"responseStatus"`
	RequestObject json.RawMessage `json:"requestObject"`
}

// ParseK8sAuditJSONL parses Kubernetes audit.k8s.io/v1 EventList JSON, single Event JSON,
// or JSONL event streams into high-signal anchored K8S-AUDIT-* facts with scrubbed details.
func ParseK8sAuditJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return delta, nil
	}

	var events []k8sAuditEvent
	if trimmed[0] == '{' {
		var list k8sAuditEventList
		if err := json.Unmarshal(trimmed, &list); err == nil && strings.EqualFold(list.Kind, "EventList") {
			events = list.Items
		} else {
			var single k8sAuditEvent
			if err := json.Unmarshal(trimmed, &single); err == nil && (strings.EqualFold(single.Kind, "Event") || (single.AuditID != "" && single.Verb != "")) {
				events = append(events, single)
			}
		}
	}
	if len(events) == 0 {
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] != '{' {
				continue
			}
			var ev k8sAuditEvent
			if err := json.Unmarshal(line, &ev); err == nil && ev.Verb != "" && (ev.AuditID != "" || ev.ObjectRef != nil || strings.Contains(ev.APIVersion, "audit.k8s.io")) {
				events = append(events, ev)
			}
		}
		if err := sc.Err(); err != nil {
			return delta, err
		}
	}

	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)
	for i, ev := range events {
		ruleID, sev, reason := classifyK8sAuditEvent(ev)
		if ruleID == "" {
			continue
		}
		verb := strings.ToLower(strings.TrimSpace(ev.Verb))
		var res, ns, name, sub string
		if ev.ObjectRef != nil {
			res = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Resource))
			ns = strings.TrimSpace(ev.ObjectRef.Namespace)
			name = strings.TrimSpace(ev.ObjectRef.Name)
			sub = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Subresource))
		}
		hostKey := "k8s:cluster"
		if ns != "" {
			hostKey = "k8s:" + ns
		}
		aid := firstNonEmpty(strings.TrimSpace(ev.AuditID), fmt.Sprintf("idx-%d", i+1))
		evKey := "k8s:" + aid

		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "host", Key: hostKey, Label: hostKey},
			store.Node{Kind: "event", Key: evKey, Label: ruleID},
		)
		links := []store.NodeRef{
			{Kind: "host", Key: hostKey, Role: "namespace"},
			{Kind: "event", Key: evKey, Role: "event"},
		}

		user := strings.TrimSpace(ev.User.Username)
		if user != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "user", Key: user, Label: user})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "user", SrcKey: user, Rel: "invoked", DstKind: "event", DstKey: evKey, EvidenceRef: verb,
			})
			links = append(links, store.NodeRef{Kind: "user", Key: user, Role: "principal"})
		}

		var validIPs []string
		for _, rawIP := range ev.SourceIPs {
			ip := strings.TrimSpace(rawIP)
			if _, perr := netip.ParseAddr(ip); perr == nil {
				validIPs = append(validIPs, ip)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: ip, Label: ip})
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: ip, Rel: "sourced", DstKind: "event", DstKey: evKey, EvidenceRef: verb,
				})
				links = append(links, store.NodeRef{Kind: "ip", Key: ip, Role: "src_ip"})
			}
		}

		targetDesc := res
		if sub != "" {
			targetDesc += "/" + sub
		}
		if name != "" {
			targetDesc += " " + name
		}
		title := fmt.Sprintf("K8s audit %s: %s %s", reason, verb, strings.TrimSpace(targetDesc))
		detail := fmt.Sprintf("namespace=%s user=%s verb=%s resource=%s", firstNonEmpty(ns, "cluster"), user, verb, res)
		if sub != "" {
			detail += " subresource=" + sub
		}
		if ev.ImpersonatedUser != nil && ev.ImpersonatedUser.Username != "" {
			detail += " impersonated=" + ev.ImpersonatedUser.Username
		}
		if len(validIPs) > 0 {
			detail += " src_ips=" + strings.Join(validIPs, ",")
		}
		if ev.ResponseStatus != nil && ev.ResponseStatus.Code > 0 {
			detail += fmt.Sprintf(" status=%d", ev.ResponseStatus.Code)
		}

		observed := firstNonEmpty(strings.TrimSpace(ev.RequestReceivedTimestamp), strings.TrimSpace(ev.StageTimestamp))
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         ruleID,
			Severity:       sev,
			Title:          redact.ScrubText(title),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      "k8saudit:" + aid + ":" + verb,
			ObservedAt:     observed,
			Links:          links,
		})
	}
	return delta, nil
}

func classifyK8sAuditEvent(ev k8sAuditEvent) (ruleID, sev, reason string) {
	verb := strings.ToLower(strings.TrimSpace(ev.Verb))
	var res, sub string
	if ev.ObjectRef != nil {
		res = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Resource))
		sub = strings.ToLower(strings.TrimSpace(ev.ObjectRef.Subresource))
	}

	// Critical: admission/audit webhook tampering.
	if (res == "validatingwebhookconfigurations" || res == "mutatingwebhookconfigurations" || res == "auditsinks") &&
		(verb == "delete" || verb == "update" || verb == "patch" || verb == "deletecollection") {
		return "K8S-AUDIT-WEBHOOK-TAMPER", "CRITICAL", "webhook/audit tampering"
	}

	// Critical: privileged / hostPID / hostNetwork / hostPath pod or daemonset.
	if (res == "pods" || res == "daemonsets") && (verb == "create" || verb == "update" || verb == "patch") {
		if hasHostEscapeSpec(ev.RequestObject) {
			return "K8S-AUDIT-PRIVILEGED-POD", "CRITICAL", "privileged or host-escape workload"
		}
	}

	// High: pod exec/attach/portforward.
	if res == "pods" && (sub == "exec" || sub == "attach" || sub == "portforward") {
		return "K8S-AUDIT-POD-EXEC", "HIGH", "container exec/attach/portforward"
	}

	// High: user impersonation.
	if ev.ImpersonatedUser != nil && strings.TrimSpace(ev.ImpersonatedUser.Username) != "" {
		return "K8S-AUDIT-IMPERSONATE", "HIGH", "user impersonation"
	}

	// High: service account token request.
	if res == "serviceaccounts" && sub == "token" && verb == "create" {
		return "K8S-AUDIT-TOKEN-REQUEST", "HIGH", "service account token request"
	}

	// High: RBAC escalation.
	if (res == "clusterrolebindings" || res == "rolebindings" || res == "clusterroles" || res == "roles") &&
		(verb == "create" || verb == "update" || verb == "patch") {
		return "K8S-AUDIT-RBAC-ESCALATION", "HIGH", "RBAC mutation"
	}

	// High: secrets read/list/watch.
	if res == "secrets" && (verb == "get" || verb == "list" || verb == "watch") {
		return "K8S-AUDIT-SECRET-ACCESS", "HIGH", "secret access"
	}

	// Medium: unauthorized/forbidden on sensitive resources.
	if ev.ResponseStatus != nil && (ev.ResponseStatus.Code == 401 || ev.ResponseStatus.Code == 403) {
		switch res {
		case "secrets", "pods", "clusterrolebindings", "rolebindings", "serviceaccounts":
			return "K8S-AUDIT-ACCESS-DENIED", "MEDIUM", "access denied on sensitive resource"
		}
	}

	return "", "", ""
}

func hasHostEscapeSpec(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false
	}
	spec, _ := obj["spec"].(map[string]any)
	if tmpl, ok := spec["template"].(map[string]any); ok {
		if innerSpec, ok := tmpl["spec"].(map[string]any); ok {
			spec = innerSpec
		}
	}
	if spec == nil {
		return false
	}
	if b, _ := spec["hostPID"].(bool); b {
		return true
	}
	if b, _ := spec["hostNetwork"].(bool); b {
		return true
	}
	if vols, ok := spec["volumes"].([]any); ok {
		for _, v := range vols {
			if vm, ok := v.(map[string]any); ok {
				if _, hasHP := vm["hostPath"]; hasHP {
					return true
				}
			}
		}
	}
	for _, key := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list, _ := spec[key].([]any)
		for _, c := range list {
			cm, _ := c.(map[string]any)
			sc, _ := cm["securityContext"].(map[string]any)
			if priv, _ := sc["privileged"].(bool); priv {
				return true
			}
		}
	}
	return false
}
