package timeline

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/store"
)

// Event represents a single fact placed on the incident timeline.
type Event struct {
	Timestamp  string `json:"timestamp"`
	Observed   bool   `json:"observed"` // true when derived from artifact evidence, false if undated scan
	Kind       string `json:"kind"`     // fact | correlation
	Severity   string `json:"severity,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
	Collector  string `json:"collector,omitempty"`
	Title      string `json:"title"`
	SourcePath string `json:"source_path"`
	AnchorRef  string `json:"anchor_ref,omitempty"`
	SHA256     string `json:"sha256"`
	Phase      string `json:"phase,omitempty"`
	ClusterID  int    `json:"cluster_id,omitempty"`
}

// Cluster groups observed events separated by gaps <= 24 hours so multi-year
// archived captures never collapse into one distorted dwell-time span.
type Cluster struct {
	ID             int    `json:"id"`
	Start          string `json:"start"`
	End            string `json:"end"`
	DwellSeconds   int64  `json:"dwell_seconds"`
	DwellHuman     string `json:"dwell_human"`
	EventCount     int    `json:"event_count"`
	MaxSeverity    string `json:"max_severity"`
	TacticSequence string `json:"tactic_sequence,omitempty"`
}

// PhaseCount summarizes facts per ATT&CK tactic phase in kill-chain order.
type PhaseCount struct {
	Phase string `json:"phase"`
	Count int    `json:"count"`
}

// Report contains the chronological reconstruction, clusters, phases, and telemetry gaps.
type Report struct {
	Events           []Event      `json:"events"`
	Clusters         []Cluster    `json:"clusters"`
	Phases           []PhaseCount `json:"phases"`
	EarliestObserved string       `json:"earliest_observed,omitempty"`
	LatestObserved   string       `json:"latest_observed,omitempty"`
	DwellSeconds     int64        `json:"dwell_seconds,omitempty"`
	DwellHuman       string       `json:"dwell_human,omitempty"`
	ObservedCount    int          `json:"observed_count"`
	UndatedCount     int          `json:"undated_count"`
	BlindSpots       []string     `json:"blind_spots,omitempty"`
}

var phaseOrder = []string{
	"Initial Access",
	"Execution",
	"Persistence",
	"Privilege Escalation",
	"Defense Evasion",
	"Credential Access",
	"Discovery",
	"Lateral Movement",
	"Collection",
	"Command and Control",
	"Exfiltration",
	"Impact",
}

var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02 15:04:05.999999999 -07:00",
	"2006-01-02 15:04:05.999999999 +00:00",
	"2006-01-02 15:04:05 -07:00",
	"2006-01-02 15:04:05.999999999Z",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05.000000-0700",
	"2006-01-02T15:04:05-0700",
}

// ParseTimestamp parses heterogeneous DFIR/cloud timestamps (RFC3339, Hayabusa,
// Suricata offset without colon, or Unix epoch float/integer) into UTC.
func ParseTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() < 1995 || t.Year() > 2100 {
				return time.Time{}, false
			}
			return t.UTC(), true
		}
	}
	// Unix epoch seconds or milliseconds (float or int).
	if v, err := strconv.ParseFloat(s, 64); err == nil && v > 946684800 && v < 4102444800000 {
		if v > 1e12 {
			ms := int64(v)
			return time.UnixMilli(ms).UTC(), true
		}
		sec := int64(v)
		nsec := int64((v - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	}
	return time.Time{}, false
}

// Build reconstructs chronological incident clusters, kill-chain phases, and
// telemetry blind spots strictly separating observed evidence timestamps from
// undated static scan findings.
func Build(snap store.Snapshot) Report {
	rep := Report{
		Events:   []Event{},
		Clusters: []Cluster{},
		Phases:   []PhaseCount{},
	}
	type parsedItem struct {
		ev  Event
		t   time.Time
		has bool
	}
	items := make([]parsedItem, 0, len(snap.Facts))
	phaseCounts := map[string]int{}
	hasNetAlert, hasHostAlert, hasLogClear, hasCloudTamper, hasK8sTamper, hasSecret := false, false, false, false, false, false

	for _, f := range snap.Facts {
		k := "fact"
		if strings.HasPrefix(strings.ToUpper(f.RuleID), "CORR-") {
			k = "correlation"
		}
		t, ok := ParseTimestamp(f.ObservedAt)
		ts := strings.TrimSpace(f.ObservedAt)
		if ok {
			ts = t.Format(time.RFC3339)
		} else if ts == "" {
			ts = "undated"
		}

		techs := attack.MapFact(f.RuleID, f.Title, f.Detail)
		phase := primaryPhase(techs)
		if phase != "" {
			phaseCounts[phase]++
		}

		ur := strings.ToUpper(f.RuleID)
		lt := strings.ToLower(f.Title + " " + f.Detail)
		if strings.HasPrefix(ur, "SURICATA-ALERT") || strings.HasPrefix(ur, "ZEEK-NOTICE") {
			hasNetAlert = true
		}
		if strings.HasPrefix(ur, "HAYABUSA-") || strings.HasPrefix(ur, "VELO-") {
			hasHostAlert = true
		}
		if strings.Contains(lt, "log cleared") || strings.Contains(lt, "log file cleared") || strings.Contains(lt, "wevtutil cl") {
			hasLogClear = true
		}
		if strings.Contains(ur, "STOPLOGGING") || strings.Contains(ur, "DELETETRAIL") || strings.Contains(ur, "DELETEDETECTOR") {
			hasCloudTamper = true
		}
		if strings.Contains(ur, "K8S-AUDIT-WEBHOOK-TAMPER") {
			hasK8sTamper = true
		}
		if strings.Contains(ur, "SECRET") || strings.HasPrefix(ur, "AGENTIR-") {
			hasSecret = true
		}

		ev := Event{
			Timestamp:  ts,
			Observed:   ok,
			Kind:       k,
			Severity:   f.Severity,
			RuleID:     f.RuleID,
			Collector:  f.SkillID,
			Title:      f.Title,
			SourcePath: f.SourcePath,
			AnchorRef:  f.AnchorRef,
			SHA256:     f.EvidenceSHA256,
			Phase:      phase,
		}
		items = append(items, parsedItem{ev: ev, t: t, has: ok})
		if ok {
			rep.ObservedCount++
		} else {
			rep.UndatedCount++
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].has != items[j].has {
			return items[i].has // observed events first, undated static findings after
		}
		if items[i].has && !items[i].t.Equal(items[j].t) {
			return items[i].t.Before(items[j].t)
		}
		if sevScore(items[i].ev.Severity) != sevScore(items[j].ev.Severity) {
			return sevScore(items[i].ev.Severity) > sevScore(items[j].ev.Severity)
		}
		return items[i].ev.RuleID < items[j].ev.RuleID
	})

	// Build session clusters separated by idle gaps > 24h.
	const maxGap = 24 * time.Hour
	var curStart, curEnd time.Time
	var curEvents int
	var curSev string
	var curPhases []string
	curPhaseSeen := map[string]bool{}
	clusterID := 0
	flush := func() {
		if curEvents == 0 {
			return
		}
		dwell := int64(curEnd.Sub(curStart).Seconds())
		if dwell < 0 {
			dwell = 0
		}
		rep.Clusters = append(rep.Clusters, Cluster{
			ID:             clusterID,
			Start:          curStart.Format(time.RFC3339),
			End:            curEnd.Format(time.RFC3339),
			DwellSeconds:   dwell,
			DwellHuman:     FormatDuration(dwell),
			EventCount:     curEvents,
			MaxSeverity:    curSev,
			TacticSequence: strings.Join(curPhases, " -> "),
		})
	}
	for i := range items {
		it := &items[i]
		if it.has {
			if curEvents == 0 || it.t.Sub(curEnd) > maxGap {
				flush()
				clusterID++
				curStart, curEnd = it.t, it.t
				curEvents = 0
				curSev = "INFO"
				curPhases = nil
				curPhaseSeen = map[string]bool{}
			}
			curEnd = it.t
			curEvents++
			it.ev.ClusterID = clusterID
			if sevScore(it.ev.Severity) > sevScore(curSev) {
				curSev = strings.ToUpper(it.ev.Severity)
			}
			if it.ev.Phase != "" && !curPhaseSeen[it.ev.Phase] {
				curPhaseSeen[it.ev.Phase] = true
				curPhases = append(curPhases, it.ev.Phase)
			}
			if rep.EarliestObserved == "" {
				rep.EarliestObserved = it.t.Format(time.RFC3339)
			}
			rep.LatestObserved = it.t.Format(time.RFC3339)
		}
		rep.Events = append(rep.Events, it.ev)
	}
	flush()

	if rep.EarliestObserved != "" && rep.LatestObserved != "" && len(rep.Clusters) == 1 {
		rep.DwellSeconds = rep.Clusters[0].DwellSeconds
		rep.DwellHuman = rep.Clusters[0].DwellHuman
	} else if len(rep.Clusters) > 1 {
		// Multiple disjoint epochs: report widest single-cluster dwell rather than misleading multi-year gap.
		var maxDwell int64
		for _, cl := range rep.Clusters {
			if cl.DwellSeconds > maxDwell {
				maxDwell = cl.DwellSeconds
			}
		}
		rep.DwellSeconds = maxDwell
		rep.DwellHuman = FormatDuration(maxDwell) + " (max cluster)"
	}

	for _, ph := range phaseOrder {
		if c := phaseCounts[ph]; c > 0 {
			rep.Phases = append(rep.Phases, PhaseCount{Phase: ph, Count: c})
		}
	}
	if hasNetAlert && !hasHostAlert {
		rep.BlindSpots = append(rep.BlindSpots, "Network IDS/Zeek alerts present with zero host EVTX or Velociraptor telemetry — endpoint execution unverified.")
	}
	if hasLogClear {
		rep.BlindSpots = append(rep.BlindSpots, "Event log clearing detected (indicator removal) — events prior to the clear timestamp may be missing.")
	}
	if hasCloudTamper {
		rep.BlindSpots = append(rep.BlindSpots, "CloudTrail/logging tampering detected — cloud audit history after this event cannot be assumed complete.")
	}
	if hasK8sTamper {
		rep.BlindSpots = append(rep.BlindSpots, "Kubernetes admission/audit webhook tampering detected — cluster admission controls or audit logs after this event may be incomplete.")
	}
	if hasSecret && !hasNetAlert && !hasHostAlert {
		rep.BlindSpots = append(rep.BlindSpots, "Exposed credentials observed without runtime host/network logs — verify token misuse in IdP/provider audit logs.")
	}
	return rep
}

// FormatDuration renders seconds into a compact human duration (e.g. 41s, 14m 22s, 2d 5h).
func FormatDuration(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm %ds", sec/60, sec%60)
	}
	if sec < 86400 {
		return fmt.Sprintf("%dh %dm", sec/3600, (sec%3600)/60)
	}
	days := sec / 86400
	hrs := (sec % 86400) / 3600
	return fmt.Sprintf("%dd %dh", days, hrs)
}

func primaryPhase(techs []attack.Technique) string {
	if len(techs) == 0 {
		return ""
	}
	best := ""
	bestIdx := 999
	for _, t := range techs {
		for idx, p := range phaseOrder {
			if strings.EqualFold(t.Tactic, p) && idx < bestIdx {
				bestIdx = idx
				best = p
			}
		}
	}
	if best != "" {
		return best
	}
	if techs[0].Tactic != "" && techs[0].Tactic != "Upstream Tag" {
		return techs[0].Tactic
	}
	return ""
}

func sevScore(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
