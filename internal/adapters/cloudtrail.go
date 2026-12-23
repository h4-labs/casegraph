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

type ctEnvelope struct {
	Records []ctRecord `json:"Records"`
}

type ctRecord struct {
	EventVersion       string `json:"eventVersion"`
	EventTime          string `json:"eventTime"`
	EventSource        string `json:"eventSource"`
	EventName          string `json:"eventName"`
	AWSRegion          string `json:"awsRegion"`
	SourceIPAddress    string `json:"sourceIPAddress"`
	UserAgent          string `json:"userAgent"`
	ErrorCode          string `json:"errorCode"`
	ErrorMessage       string `json:"errorMessage"`
	EventID            string `json:"eventID"`
	RecipientAccountID string `json:"recipientAccountId"`
	UserIdentity       struct {
		Type        string `json:"type"`
		PrincipalID string `json:"principalId"`
		ARN         string `json:"arn"`
		AccountID   string `json:"accountId"`
		UserName    string `json:"userName"`
	} `json:"userIdentity"`
	ResponseElements map[string]any `json:"responseElements"`
}

// ParseCloudTrailJSON ingests AWS CloudTrail Records[] JSON or JSONL events,
// flagging logging tamper, IAM privilege escalation, secret access, and failed
// console logins while scrubbing error text and anchoring to eventID.
func ParseCloudTrailJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return delta, nil
	}

	var recs []ctRecord
	if trimmed[0] == '{' {
		var env ctEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil && len(env.Records) > 0 {
			recs = env.Records
		}
	}
	if len(recs) == 0 {
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] != '{' {
				continue
			}
			var r ctRecord
			if err := json.Unmarshal(line, &r); err == nil && r.EventName != "" && r.EventSource != "" {
				recs = append(recs, r)
			}
		}
		if err := sc.Err(); err != nil {
			return delta, err
		}
	}

	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)
	for i, r := range recs {
		name := strings.TrimSpace(r.EventName)
		if name == "" {
			continue
		}
		sev := classifyCloudTrailEvent(r)
		if sev == "" {
			continue
		}
		user := firstNonEmpty(r.UserIdentity.ARN, r.UserIdentity.UserName, r.UserIdentity.PrincipalID, r.UserIdentity.Type)
		acct := firstNonEmpty(r.RecipientAccountID, r.UserIdentity.AccountID, "unknown")
		hostKey := "aws:" + acct
		if r.AWSRegion != "" {
			hostKey += ":" + r.AWSRegion
		}
		evID := firstNonEmpty(r.EventID, fmt.Sprintf("idx-%d", i+1))
		evKey := "ct:" + evID

		var links []store.NodeRef
		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "host", Key: hostKey, Label: hostKey},
			store.Node{Kind: "event", Key: evKey, Label: name},
		)
		links = append(links,
			store.NodeRef{Kind: "host", Key: hostKey, Role: "account"},
			store.NodeRef{Kind: "event", Key: evKey, Role: "event"},
		)
		if user != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "user", Key: user, Label: shortIAMLabel(user)})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "user", SrcKey: user, Rel: "invoked", DstKind: "event", DstKey: evKey, EvidenceRef: r.EventSource,
			})
			links = append(links, store.NodeRef{Kind: "user", Key: user, Role: "principal"})
		}
		ip := strings.TrimSpace(r.SourceIPAddress)
		if _, perr := netip.ParseAddr(ip); perr == nil {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: ip, Label: ip})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "ip", SrcKey: ip, Rel: "sourced", DstKind: "event", DstKey: evKey, EvidenceRef: r.EventSource,
			})
			links = append(links, store.NodeRef{Kind: "ip", Key: ip, Role: "src_ip"})
		}

		title := fmt.Sprintf("CloudTrail %s (%s)", name, r.EventSource)
		detail := fmt.Sprintf("account=%s region=%s user=%s src_ip=%s", acct, r.AWSRegion, user, ip)
		if r.ErrorCode != "" {
			detail += fmt.Sprintf(" error=%s", r.ErrorCode)
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "CLOUDTRAIL-" + strings.ToUpper(name),
			Severity:       sev,
			Title:          redact.ScrubText(title),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      "cloudtrail:" + evID + ":" + name,
			ObservedAt:     strings.TrimSpace(r.EventTime),
			Links:          links,
		})
	}
	return delta, nil
}

func classifyCloudTrailEvent(r ctRecord) string {
	switch r.EventName {
	case "StopLogging", "DeleteTrail", "UpdateTrail", "DeleteFlowLogs", "DeleteDetector", "DisableOrganizationAdminAccount", "DeleteMembers", "DisassociateFromMasterAccount":
		return "CRITICAL"
	case "CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
		"CreateLoginProfile", "UpdateLoginProfile", "UpdateAssumeRolePolicy", "CreateUser", "AddUserToGroup",
		"ModifySnapshotAttribute", "PutBucketPolicy", "AuthorizeSecurityGroupIngress", "DisableKey", "ScheduleKeyDeletion":
		return "HIGH"
	case "ConsoleLogin":
		if r.ErrorMessage != "" || strings.EqualFold(fmt.Sprint(r.ResponseElements["ConsoleLogin"]), "Failure") {
			return "MEDIUM"
		}
		return "INFO"
	case "GetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath", "AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity":
		if r.ErrorCode != "" {
			return "MEDIUM"
		}
		return "LOW"
	default:
		if r.ErrorCode == "AccessDenied" || r.ErrorCode == "UnauthorizedOperation" {
			return "LOW"
		}
		return "INFO"
	}
}

func shortIAMLabel(arn string) string {
	if idx := strings.LastIndex(arn, "/"); idx >= 0 && idx+1 < len(arn) {
		return arn[idx+1:]
	}
	return arn
}
