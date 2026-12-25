package export

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/chains"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/internal/timeline"
)

type htmlFactRow struct {
	Severity   string
	RuleID     string
	Attack     string
	Title      string
	SourcePath string
	AnchorRef  string
	SHA12      string
}

type htmlChainSVGNode struct {
	X       int
	ArrowX1 int
	ArrowX2 int
	Label   string
	Kind    string
	Color   string
}

type htmlChainCard struct {
	ID         string
	Title      string
	Severity   string
	Score      int
	Summary    string
	Correlated bool
	Collectors string
	Techniques string
	SVGWidth   int
	Nodes      []htmlChainSVGNode
}

type htmlChokeRow struct {
	Kind         string
	Label        string
	FactCount    int
	ChainCount   int
	Disconnected int
	Collectors   string
	Action       string
}

type htmlReportData struct {
	Version            string
	CaseName           string
	TargetPath         string
	EvidenceCount      int
	NodeCount          int
	EdgeCount          int
	FactCount          int
	ChainCount         int
	CorrelatedChains   int
	CompressionPercent int
	CriticalCount      int
	HighCount          int
	ChokePoints        []htmlChokeRow
	Chains             []htmlChainCard
	Phases             []timeline.PhaseCount
	Clusters           []timeline.Cluster
	BlindSpots         []string
	DwellHuman         string
	ObservedCount      int
	UndatedCount       int
	Facts              []htmlFactRow
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>casegraph report — {{.CaseName}}</title>
<style>
  :root { color-scheme:dark; --bg:#0b0d12; --card:#131722; --alt:#191f2e; --border:#273043; --text:#e5e9f2; --muted:#93a0b8; --accent:#58a6ff; --crit:#f85149; --high:#f0883e; --med:#d29922; --low:#58a6ff; --info:#8b949e; --ok:#3fb950; }
  * { box-sizing:border-box; }
  body { margin:0; padding:28px; background:var(--bg); color:var(--text); font:13px/1.45 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; max-width:1280px; margin-inline:auto; }
  header { display:flex; justify-content:space-between; align-items:flex-end; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font:700 22px ui-monospace,SFMono-Regular,Menlo,monospace; letter-spacing:-0.02em; }
  h2 { margin:26px 0 12px; font:600 15px ui-sans-serif,system-ui,sans-serif; color:var(--text); border-left:3px solid var(--accent); padding-left:10px; }
  .meta { color:var(--muted); font:12px ui-monospace,monospace; }
  .hero { display:grid; grid-template-columns:2fr 1fr 1fr 1fr 1fr; gap:12px; margin-bottom:22px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px 16px; }
  .kpi.collapse { border-color:var(--accent); background:linear-gradient(135deg,#131b2c,#131722); }
  .kpi .num { display:block; font:700 22px ui-monospace,monospace; color:var(--text); }
  .kpi.collapse .num { color:var(--accent); font-size:20px; }
  .kpi .lbl { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em; }
  .chain-card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px 16px; margin-bottom:14px; }
  .chain-card.correlated { border-left:4px solid var(--crit); }
  .chain-head { display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px; }
  .chain-title { font:600 14px ui-sans-serif,system-ui,sans-serif; }
  .chain-meta { color:var(--muted); font:11.5px ui-monospace,monospace; margin-bottom:10px; }
  .svg-scroll { overflow-x:auto; background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:8px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font:700 10.5px ui-monospace,monospace; color:#0b0d12; }
  .badge-CRITICAL { background:var(--crit); }
  .badge-HIGH { background:var(--high); }
  .badge-MEDIUM { background:var(--med); }
  .badge-LOW { background:var(--low); }
  .badge-INFO { background:var(--info); }
  .pill { display:inline-block; padding:1px 6px; border:1px solid var(--border); border-radius:999px; font:10.5px ui-monospace,monospace; color:var(--muted); margin-left:6px; }
  .phase-strip { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; }
  .phase-chip { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font:11.5px ui-monospace,monospace; }
  .phase-chip strong { color:var(--accent); margin-left:6px; }
  .blind-box { background:#2a1912; border:1px solid #8a4b1f; border-radius:6px; padding:10px 14px; margin:10px 0 14px; color:#f7c69d; font-size:12px; }
  .blind-box ul { margin:4px 0 0 18px; padding:0; }
  .tbl-scroll { overflow-x:auto; border-radius:8px; border:1px solid var(--border); background:var(--card); }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { background:var(--alt); color:var(--muted); font:600 11px ui-monospace,monospace; text-transform:uppercase; letter-spacing:.04em; white-space:nowrap; }
  .mono { font:11.5px ui-monospace,SFMono-Regular,Menlo,monospace; }
  .nw { white-space:nowrap; }
  .wrap { overflow-wrap:anywhere; }
  footer { margin-top:26px; padding-top:12px; border-top:1px solid var(--border); color:var(--muted); font:11.5px ui-monospace,monospace; }
  @media (max-width:900px) { .hero { grid-template-columns:1fr 1fr; } }
  @media print {
    :root { color-scheme:light; --bg:#ffffff; --card:#ffffff; --alt:#f4f6f9; --border:#cbd5e1; --text:#0f172a; --muted:#475569; --accent:#0369a1; }
    body { padding:12px; max-width:none; }
    .kpi.collapse { background:#f0f9ff; border-color:#0369a1; }
    .chain-card, .tbl-scroll, .blind-box { break-inside:avoid; }
    .blind-box { background:#fff7ed; border-color:#c2410c; color:#7c2d12; }
    .svg-scroll { overflow:visible; background:#ffffff; }
    .chain-card svg rect[fill="#131722"] { fill:#f8fafc; stroke:#94a3b8; }
    .chain-card svg text[fill="#e5e9f2"] { fill:#0f172a; }
    .chain-card svg text[fill="#93a0b8"] { fill:#475569; }
    .badge { color:#ffffff; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
  }
</style>
</head>
<body>
<header>
  <div>
    <h1>casegraph</h1>
    <div class="meta">case={{.CaseName}} · target={{.TargetPath}} · engine=v{{.Version}}</div>
  </div>
  <div class="meta">Zero-CDN static report · CSP default-src 'none' · SHA-256 anchored facts</div>
</header>

<section class="hero">
  <div class="kpi collapse">
    <span class="num">{{.FactCount}} facts → {{.ChainCount}} chains ({{.CompressionPercent}}% collapsed)</span>
    <span class="lbl">Cross-tool noise reduction · {{.CorrelatedChains}} correlated multi-tool chain(s)</span>
  </div>
  <div class="kpi"><span class="num">{{.CriticalCount}} / {{.HighCount}}</span><span class="lbl">Critical / High</span></div>
  <div class="kpi"><span class="num">{{.NodeCount}}</span><span class="lbl">Entities</span></div>
  <div class="kpi"><span class="num">{{.EdgeCount}}</span><span class="lbl">Directed Edges</span></div>
  <div class="kpi"><span class="num">{{.EvidenceCount}}</span><span class="lbl">Evidence Files</span></div>
</section>

{{if .ChokePoints}}
<h2>Choke-Point Remediation Priority</h2>
<div class="tbl-scroll">
<table>
  <thead><tr><th>Observable</th><th>Kind</th><th>High/Crit</th><th>Chains</th><th>Collectors</th><th>Recommended Action</th></tr></thead>
  <tbody>
  {{range .ChokePoints}}
    <tr>
      <td class="mono wrap">{{.Label}}</td>
      <td class="mono nw">{{.Kind}}</td>
      <td class="mono nw">{{.Disconnected}} / {{.FactCount}}</td>
      <td class="mono nw">{{.ChainCount}}</td>
      <td class="mono">{{.Collectors}}</td>
      <td>{{.Action}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{end}}

{{if or .Phases .Clusters .BlindSpots}}
<h2>Kill-Chain Phases &amp; Temporal Clusters ({{.ObservedCount}} observed · {{.UndatedCount}} undated{{if .DwellHuman}} · dwell={{.DwellHuman}}{{end}})</h2>
{{if .Phases}}
<div class="phase-strip">
  {{range .Phases}}<div class="phase-chip">{{.Phase}}<strong>{{.Count}}</strong></div>{{end}}
</div>
{{end}}
{{if .Clusters}}
<div class="tbl-scroll">
<table>
  <thead><tr><th>Cluster</th><th>Start (UTC)</th><th>End (UTC)</th><th>Dwell</th><th>Events</th><th>Max Sev</th><th>Tactic Progression</th></tr></thead>
  <tbody>
  {{range .Clusters}}
    <tr>
      <td class="mono nw">C-{{.ID}}</td>
      <td class="mono nw">{{.Start}}</td>
      <td class="mono nw">{{.End}}</td>
      <td class="mono nw">{{.DwellHuman}}</td>
      <td class="mono nw">{{.EventCount}}</td>
      <td class="nw"><span class="badge badge-{{.MaxSeverity}}">{{.MaxSeverity}}</span></td>
      <td class="mono">{{.TacticSequence}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>
{{end}}
{{if .BlindSpots}}
<div class="blind-box"><strong>Telemetry Blind Spots</strong><ul>{{range .BlindSpots}}<li>{{.}}</li>{{end}}</ul></div>
{{end}}
{{end}}

{{if .Chains}}
<h2>Ranked Attack &amp; Exposure Chains ({{.ChainCount}})</h2>
{{range .Chains}}
<article class="chain-card {{if .Correlated}}correlated{{end}}">
  <div class="chain-head">
    <div class="chain-title"><span class="badge badge-{{.Severity}}">{{.Severity}}</span> {{.ID}} — {{.Title}}{{if .Correlated}}<span class="pill">CORRELATED</span>{{end}}</div>
    <div class="meta">score={{.Score}}</div>
  </div>
  <div class="chain-meta">{{.Summary}} · collectors=[{{.Collectors}}]{{if .Techniques}} · ATT&amp;CK=[{{.Techniques}}]{{end}}</div>
  {{if .Nodes}}
  <div class="svg-scroll">
    <svg width="{{.SVGWidth}}" height="68" viewBox="0 0 {{.SVGWidth}} 68" xmlns="http://www.w3.org/2000/svg">
      {{range $i, $n := .Nodes}}
        {{if $i}}
          <line x1="{{$n.ArrowX1}}" y1="34" x2="{{$n.ArrowX2}}" y2="34" stroke="#58a6ff" stroke-width="1.6"/>
          <path d="M {{$n.ArrowX2}} 34 l -5 -3.5 l 0 7 z" fill="#58a6ff"/>
        {{end}}
        <rect x="{{$n.X}}" y="12" width="138" height="44" rx="5" fill="#131722" stroke="#2c374e" stroke-width="1.2"/>
        <rect x="{{$n.X}}" y="12" width="4" height="44" rx="2" fill="{{$n.Color}}"/>
        <text x="{{$n.X}}" y="29" dx="10" fill="#93a0b8" font-family="ui-monospace,monospace" font-size="9.5">{{$n.Kind}}</text>
        <text x="{{$n.X}}" y="45" dx="10" fill="#e5e9f2" font-family="ui-monospace,monospace" font-size="10.5">{{$n.Label}}</text>
      {{end}}
    </svg>
  </div>
  {{end}}
</article>
{{end}}
{{end}}

<h2>Anchored Facts ({{len .Facts}})</h2>
<div class="tbl-scroll">
<table>
  <thead><tr><th>Severity</th><th>Rule</th><th>ATT&amp;CK</th><th>Title</th><th>Source</th><th>Anchor</th><th>SHA-256</th></tr></thead>
  <tbody>
  {{range .Facts}}
    <tr>
      <td class="nw"><span class="badge badge-{{.Severity}}">{{.Severity}}</span></td>
      <td class="mono wrap">{{.RuleID}}</td>
      <td class="mono nw">{{.Attack}}</td>
      <td>{{.Title}}</td>
      <td class="mono wrap">{{.SourcePath}}</td>
      <td class="mono wrap">{{.AnchorRef}}</td>
      <td class="mono nw">{{.SHA12}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
</div>

<footer>Generated offline by casegraph v{{.Version}} (MIT). All credential values are hashed to canonical 12-hex SHA-256 fingerprints before storage.</footer>
</body>
</html>
`))

// ToHTML renders a self-contained static HTML attack-path report with inline pure-SVG
// chain diagrams, noise-reduction KPIs, choke-point rankings, and strict XSS escaping.
func ToHTML(snap store.Snapshot, version string) ([]byte, error) {
	rep := chains.Analyze(snap)
	tl := timeline.Build(snap)

	kindColors := map[string]string{
		"cve": "#f85149", "package": "#fb7185", "workflow": "#3fb950",
		"electron_app": "#f0883e", "file": "#58a6ff", "secret_fp": "#f85149",
		"process": "#d29922", "hash": "#8b949e", "domain": "#a3e635",
		"ip": "#fb923c", "user": "#2dd4bf", "host": "#38bdf8",
	}

	var chainCards []htmlChainCard
	for _, ch := range rep.Chains {
		var tIDs []string
		for _, t := range ch.Techniques {
			tIDs = append(tIDs, t.ID)
		}
		var svgNodes []htmlChainSVGNode
		for i, step := range ch.PathSteps {
			kind, lbl := splitStep(step)
			// Prefer crisp basenames for filesystem paths so SVG chain nodes stay unambiguous.
			if strings.Contains(lbl, "/") && (kind == "file" || kind == "workflow" || kind == "electron_app") {
				parts := strings.Split(lbl, "/")
				if last := parts[len(parts)-1]; last != "" {
					lbl = last
				}
			}
			if runes := []rune(lbl); len(runes) > 17 {
				lbl = string(runes[:16]) + "…"
			}
			col := kindColors[kind]
			if col == "" {
				col = "#93a0b8"
			}
			x := 6 + i*154
			svgNodes = append(svgNodes, htmlChainSVGNode{
				X:       x,
				ArrowX1: x - 16,
				ArrowX2: x - 1,
				Kind:    kind,
				Label:   lbl,
				Color:   col,
			})
		}
		w := 12 + len(svgNodes)*154
		if w < 200 {
			w = 200
		}
		chainCards = append(chainCards, htmlChainCard{
			ID:         ch.ID,
			Title:      ch.Title,
			Severity:   ch.Severity,
			Score:      ch.Score,
			Summary:    ch.Summary,
			Correlated: ch.Correlated,
			Collectors: strings.Join(ch.Collectors, ", "),
			Techniques: strings.Join(tIDs, ", "),
			SVGWidth:   w,
			Nodes:      svgNodes,
		})
	}

	var chokeRows []htmlChokeRow
	for _, cp := range rep.ChokePoints {
		chokeRows = append(chokeRows, htmlChokeRow{
			Kind:         cp.Kind,
			Label:        cp.Label,
			FactCount:    cp.FactCount,
			ChainCount:   cp.ChainCount,
			Disconnected: cp.Disconnected,
			Collectors:   strings.Join(cp.Collectors, ", "),
			Action:       cp.Action,
		})
	}

	rows := make([]htmlFactRow, 0, len(snap.Facts))
	crit, high := 0, 0
	for _, f := range snap.Facts {
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL":
			crit++
		case "HIGH":
			high++
		}
		techs := attack.MapFact(f.RuleID, f.Title, f.Detail)
		var ids []string
		for _, t := range techs {
			ids = append(ids, t.ID)
		}
		att := "-"
		if len(ids) > 0 {
			att = strings.Join(ids, ", ")
		}
		sha12 := f.EvidenceSHA256
		if len(sha12) > 12 {
			sha12 = sha12[:12]
		}
		rows = append(rows, htmlFactRow{
			Severity:   f.Severity,
			RuleID:     f.RuleID,
			Attack:     att,
			Title:      f.Title,
			SourcePath: f.SourcePath,
			AnchorRef:  f.AnchorRef,
			SHA12:      sha12,
		})
	}

	data := htmlReportData{
		Version:            version,
		CaseName:           snap.Summary.Case.Name,
		TargetPath:         snap.Summary.Case.TargetPath,
		EvidenceCount:      snap.Summary.EvidenceCount,
		NodeCount:          snap.Summary.NodeCount,
		EdgeCount:          snap.Summary.EdgeCount,
		FactCount:          len(snap.Facts),
		ChainCount:         rep.ChainCount,
		CorrelatedChains:   rep.CorrelatedChains,
		CompressionPercent: rep.CompressionPercent,
		CriticalCount:      crit,
		HighCount:          high,
		ChokePoints:        chokeRows,
		Chains:             chainCards,
		Phases:             tl.Phases,
		Clusters:           tl.Clusters,
		BlindSpots:         tl.BlindSpots,
		DwellHuman:         tl.DwellHuman,
		ObservedCount:      tl.ObservedCount,
		UndatedCount:       tl.UndatedCount,
		Facts:              rows,
	}

	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render html report: %w", err)
	}
	return buf.Bytes(), nil
}

func splitStep(s string) (string, string) {
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		return s[:idx], s[idx+1:]
	}
	return "node", s
}
