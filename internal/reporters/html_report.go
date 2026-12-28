package reporters

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"caly/internal/core"
)

func WriteHTML(report *core.AuditReport, outputPath string) error {
	var rows strings.Builder
	for _, f := range report.AllFindings() {
		sev := html.EscapeString(string(f.Severity))
		tgt := html.EscapeString(f.Target)
		evHTML := ""
		if ev := formatEvidenceInline(f.Evidence); ev != "" {
			evHTML = "<div class='evidence'>" + html.EscapeString(ev) + "</div>"
		}
		fmt.Fprintf(
			&rows,
			"<article class='f s-%s' data-sev='%s' data-target='%s'><header><span class='badge %s'>%s</span><h3>%s</h3></header><p class='where'>%s &middot; <code>%s</code> &middot; %s</p><p>%s</p>%s<div class='fix'><b>How to fix</b>%s</div></article>",
			sev, sev, tgt, sev, strings.ToUpper(sev),
			html.EscapeString(f.Title),
			tgt,
			html.EscapeString(f.RuleID),
			html.EscapeString(f.Module),
			html.EscapeString(f.Detail),
			evHTML,
			html.EscapeString(f.Remediation),
		)
	}
	rowsHTML := rows.String()
	if rowsHTML == "" {
		rowsHTML = "<p class='none'>No findings reported.</p>"
	}

	var modRows strings.Builder
	for _, r := range report.Results {
		st := "<span class='badge ok'>OK</span>"
		switch r.Status {
		case "error":
			st = fmt.Sprintf("<span class='badge high'>ERROR</span> <small>%s</small>", html.EscapeString(r.Error))
		case "skipped":
			st = fmt.Sprintf("<span class='badge medium'>SKIPPED</span> <small>%s</small>", html.EscapeString(r.SkipReason))
		}
		tgt := html.EscapeString(r.Target)
		fmt.Fprintf(
			&modRows,
			"<tr data-target='%s'><td>%s</td><td><code>%s</code></td><td>%s</td><td>%d</td><td>%dms</td></tr>",
			tgt,
			tgt,
			html.EscapeString(r.Module),
			st,
			len(r.Findings),
			r.DurationMS,
		)
	}

	targetSelectHTML := ""
	if len(report.Targets) > 1 {
		sortedTargets := append([]string(nil), report.Targets...)
		sort.Strings(sortedTargets)
		var opts strings.Builder
		opts.WriteString("<select id=\"targetFilter\" onchange=\"applyFilters()\"><option value=\"\">All targets (" + fmt.Sprintf("%d", len(sortedTargets)) + ")</option>")
		for _, t := range sortedTargets {
			esc := html.EscapeString(t)
			fmt.Fprintf(&opts, "<option value=\"%s\">%s</option>", esc, esc)
		}
		opts.WriteString("</select>")
		targetSelectHTML = opts.String()
	}

	score, grade := report.Score()
	gradeClass := "grade-good"
	if score < 45 {
		gradeClass = "grade-bad"
	} else if score < 65 {
		gradeClass = "grade-warn"
	} else if score < 85 {
		gradeClass = "grade-mid"
	}

	summary := report.ComputeSummary()
	order := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo}
	var cards strings.Builder
	for _, sev := range order {
		s := string(sev)
		fmt.Fprintf(
			&cards,
			"<button class='card sev-card-%s' onclick=\"filterSev('%s')\"><div class='count'>%d</div><div class='label'>%s</div></button>",
			s, s, summary[s], strings.ToUpper(s),
		)
	}

	body := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>caly report</title>
  <style>
:root{--bg:#f6f8f7;--card:#fff;--soft:#eef3f0;--line:#dbe3de;--text:#111815;--muted:#56645d;--acc:#1d5c40}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0a0f0d;--card:#121a16;--soft:#0e1512;--line:#263029;--text:#eef3f0;--muted:#9cada4;--acc:#7fd6a6}}
:root[data-theme=dark]{--bg:#0a0f0d;--card:#121a16;--soft:#0e1512;--line:#263029;--text:#eef3f0;--muted:#9cada4;--acc:#7fd6a6}
*{box-sizing:border-box}
body{font:16px/1.6 system-ui,"Segoe UI",sans-serif;margin:0;padding:24px;background:var(--bg);color:var(--text)}
.container{max-width:960px;margin:0 auto}
.hero{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:24px;padding:28px 32px;border-radius:16px;color:#f2f5f3;background:radial-gradient(60%% 120%% at 90%% 0,rgba(255,111,145,.35),transparent),radial-gradient(70%% 140%% at 20%% 100%%,rgba(127,214,166,.3),transparent),#080d0b}
.brand{display:flex;align-items:center;gap:14px}
h1{margin:0;font-size:40px;line-height:1}
.hero .meta{color:#b7c4bd;font-size:14px;margin-top:12px;overflow-wrap:anywhere}
.grade-box{text-align:center;min-width:120px;padding:12px 20px;border-radius:12px;border:2px solid;background:rgba(0,0,0,.4)}
.grade-letter{font-size:32px;font-weight:800}
.grade-good{color:#7fd6a6}.grade-mid{color:#ffcf5c}.grade-warn{color:#ff9f55}.grade-bad{color:#ff6f91}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:12px;margin:20px 0}
.card{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-top:4px solid;border-radius:10px;padding:10px;cursor:pointer}
.count{font-size:28px;font-weight:800}
.label{font-size:12px;font-weight:700;color:var(--muted)}
.sev-card-critical{border-top-color:#8f0f2f}.sev-card-high{border-top-color:#d6305a}.sev-card-medium{border-top-color:#d98a00}.sev-card-low{border-top-color:#2b8a8f}.sev-card-info{border-top-color:#7b8a82}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:20px}
input,select,.btn{font:inherit;font-size:14px;background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 12px}
input{flex:1;min-width:220px}
.btn{cursor:pointer;font-weight:600}
.f{background:var(--card);border:1px solid var(--line);border-left:5px solid #7b8a82;border-radius:10px;padding:16px 20px;margin-bottom:14px}
.f.s-critical{border-left-color:#8f0f2f}.f.s-high{border-left-color:#d6305a}.f.s-medium{border-left-color:#d98a00}.f.s-low{border-left-color:#2b8a8f}
.f header{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
h3{margin:0;font-size:18px}
.f p{margin:8px 0;overflow-wrap:anywhere}
.f .where{color:var(--muted);font-size:13px}
code,.evidence{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.evidence{background:var(--soft);border-radius:6px;padding:8px 10px;overflow-wrap:anywhere}
.fix{margin-top:10px;border-top:1px solid var(--line);padding-top:10px}
.fix b{display:block;color:var(--acc);font-size:13px}
.badge{display:inline-block;padding:1px 8px;border-radius:5px;font-size:12px;font-weight:700;color:#fff}
.critical{background:#8f0f2f}.high{background:#c4264f}.medium{background:#995f00}.low{background:#1f6f74}.info{background:#5d6b63}.ok{background:#1d5c40}
details{margin-top:28px}
summary{cursor:pointer;font-weight:700}
.scroll{overflow-x:auto}
table{width:100%%;border-collapse:collapse;background:var(--card);margin-top:12px;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.none{text-align:center;color:var(--muted)}
@media print{.toolbar{display:none}.f,.hero{break-inside:avoid}.hero{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
  </style>
</head>
<body>
<div class="container">
  <div class="hero">
	<div>
	  <div class="brand"><svg width='56' height='56' viewBox='0 0 120 120' aria-hidden='true'><path fill='#ff6f91' d='M60 22C74 38 78 52 60 70C42 52 46 38 60 22Z'/><path fill='none' stroke='#7fd6a6' stroke-width='6' stroke-linecap='round' stroke-linejoin='round' d='M60 100C30 98 14 74 18 40C40 48 56 70 60 100C90 98 106 74 102 40C80 48 64 70 60 100V114'/></svg><h1>caly</h1></div>
	  <div class="meta">Security audit report &middot; v%s<br>Generated at %s<br>Targets (%d): %s</div>
	</div>
	<div class="grade-box %s">
	  <div class="grade-letter">%s</div>
	  <div>%d / 100</div>
	</div>
  </div>
  <div class="cards">%s</div>
  <div class="toolbar">
	<input id="q" type="search" placeholder="Filter by rule, module, target, or text..." oninput="applyFilters()">
	%s
	<button class="btn" onclick="resetFilters()">Show All</button>
	<button class="btn" onclick="const r=document.documentElement;r.dataset.theme=(r.dataset.theme||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'))==='dark'?'light':'dark'">Toggle Theme</button>
	<button class="btn" onclick="window.print()">Print</button>
  </div>
  <div id="rows">%s</div>
  <details>
	<summary>Module runs</summary>
	<div class="scroll"><table>
	  <thead><tr><th>Target</th><th>Module</th><th>Status</th><th>Findings</th><th>Duration</th></tr></thead>
	  <tbody id="modRows">%s</tbody>
	</table></div>
  </details>
</div>
  <script>
	let activeSev = "";
	function filterSev(sev) {
	  activeSev = activeSev === sev ? "" : sev;
	  applyFilters();
	}
	function resetFilters() {
	  activeSev = "";
	  document.getElementById("q").value = "";
	  const tf = document.getElementById("targetFilter");
	  if (tf) tf.value = "";
	  applyFilters();
	}
	function applyFilters() {
	  const q = document.getElementById("q").value.toLowerCase();
	  const tf = document.getElementById("targetFilter");
	  const targetVal = tf ? tf.value : "";
	  document.querySelectorAll("#rows [data-sev]").forEach((tr) => {
		const matchSev = !activeSev || tr.dataset.sev === activeSev;
		const matchTarget = !targetVal || tr.dataset.target === targetVal;
		const matchText = !q || tr.innerText.toLowerCase().includes(q);
		tr.style.display = matchSev && matchTarget && matchText ? "" : "none";
	  });
	  document.querySelectorAll("#modRows tr[data-target]").forEach((tr) => {
		const matchTarget = !targetVal || tr.dataset.target === targetVal;
		tr.style.display = matchTarget ? "" : "none";
	  });
	}
  </script>
</body>
</html>
`,
		html.EscapeString(core.Version),
		html.EscapeString(report.StartedAt),
		len(report.Targets),
		html.EscapeString(strings.Join(report.Targets, ", ")),
		gradeClass,
		html.EscapeString(grade),
		score,
		cards.String(),
		targetSelectHTML,
		rowsHTML,
		modRows.String(),
	)

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outputPath, []byte(body), 0o644)
}
