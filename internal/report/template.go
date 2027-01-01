package report

const htmlTemplate = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'unsafe-inline'">
<title>Snuglai AI Risk Audit{{if .R.Client}} - {{.R.Client}}{{end}} - {{.R.Host.Hostname}}</title>
<style>
@page{size:A4;margin:16mm 14mm 20mm}
:root{--navy:#020c27;--teal:#1cb4cc;--blue:#4c8cd4;--violet:#8567e3;--bg:#f4f6fa;--card:#fff;--ink:#1c2230;--mut:#586274;--line:#e1e6ee;
--crit:#a5002a;--high:#d03226;--med:#e3a000;--low:#1b8aa8;--info:#8a94a3;--good:#1e9e5a}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Source Sans 3","Source Sans Pro",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:0 20px 70px}
h1,h2,h3{font-family:"Fraunces",Georgia,"Times New Roman",serif;color:var(--navy);font-weight:600}
h2{font-size:21px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--line);break-after:avoid}
h3{font-size:16px;margin:0}
.cover{background:#fff;border:1px solid var(--line);border-top:0;border-radius:0 0 14px 14px;padding:26px 30px 24px;position:relative;overflow:hidden}
.cover:before{content:"";position:absolute;left:0;right:0;top:0;height:6px;background:linear-gradient(90deg,var(--teal),var(--blue),var(--violet))}
.brand{display:flex;align-items:center;gap:12px}
.brand img{width:54px;height:54px;display:block}
.wordmark{font-family:"Fraunces",Georgia,serif;font-size:30px;font-weight:600;color:var(--navy);letter-spacing:-.01em;line-height:1}
.wordmark small{display:block;font:600 11px/1.2 "Plus Jakarta Sans",-apple-system,"Segoe UI",Arial,sans-serif;letter-spacing:.14em;text-transform:uppercase;color:var(--blue);margin-top:5px}
.title{font-size:34px;line-height:1.15;margin:22px 0 4px}
.sub{color:var(--mut);font-size:14px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px 24px;margin-top:18px;padding-top:14px;border-top:1px solid var(--line)}
.meta div span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut)}
.meta div b{font-weight:600;word-break:break-word}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:12px 0}
.netmap{break-inside:avoid;page-break-inside:avoid;padding:12px}.netmap svg{display:block;max-width:100%;height:auto}
.exec{display:flex;gap:24px;align-items:flex-start;flex-wrap:wrap}
.gauge{width:132px;height:132px;border-radius:50%;flex:none;display:flex;align-items:center;justify-content:center}
.gauge.good{background:conic-gradient(var(--good) var(--deg),#e3e7ed 0)}.gauge.fair{background:conic-gradient(#7aa51a var(--deg),#e3e7ed 0)}.gauge.warn{background:conic-gradient(var(--med) var(--deg),#e3e7ed 0)}.gauge.bad{background:conic-gradient(var(--high) var(--deg),#e3e7ed 0)}
.gauge div{width:102px;height:102px;border-radius:50%;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.gauge b{font-family:"Fraunces",Georgia,serif;font-size:36px;line-height:1;color:var(--navy)}.gauge span{font-size:11px;color:var(--mut);margin-top:3px}
.verdict{font-family:"Fraunces",Georgia,serif;font-size:21px;line-height:1.25;color:var(--navy);margin:0 0 6px}
.chips{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0 0}
.chip,.badge{display:inline-block;padding:2px 10px;border-radius:99px;color:#fff;font-weight:700;font-size:12.5px;white-space:nowrap}
.badge{border-radius:4px;font-size:11px;text-transform:uppercase;letter-spacing:.05em;padding:2px 8px}
.b-new{background:var(--high)}.b-fixed{background:var(--good)}.b-same{background:var(--navy)}
.s-critical{background:var(--crit)}.s-high{background:var(--high)}.s-medium{background:var(--med);color:#2a1d00}.s-low{background:var(--low)}.s-info{background:var(--info)}
.risks{margin:10px 0 0;padding:0;list-style:none;counter-reset:r}
.risks li{counter-increment:r;position:relative;padding:10px 12px 10px 48px;border:1px solid var(--line);border-radius:10px;margin:8px 0;background:#fbfcfe;break-inside:avoid}
.risks li:before{content:counter(r);position:absolute;left:12px;top:10px;width:26px;height:26px;border-radius:50%;background:var(--navy);color:#fff;font-weight:700;text-align:center;line-height:26px;font-size:14px}
.risks b{display:block}.risks span{color:var(--mut);font-size:14px}.risks em{font-style:normal;font-size:12px;color:var(--mut)}
.todo{margin:6px 0 0;padding-left:22px}.todo li{margin:5px 0}
.f{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--info);border-radius:8px;margin:10px 0;break-inside:avoid;page-break-inside:avoid}
.f.s-critical{border-left-color:var(--crit)}.f.s-high{border-left-color:var(--high)}.f.s-medium{border-left-color:var(--med)}.f.s-low{border-left-color:var(--low)}
.f{background:var(--card);color:var(--ink)}
.fh{padding:10px 14px;display:flex;gap:10px;align-items:flex-start}
.fh .t{font-weight:600;flex:1}.fh .id{color:var(--mut);font-size:12px;font-family:ui-monospace,Menlo,Consolas,monospace;padding-top:2px}
.body{padding:2px 16px 14px;border-top:1px solid var(--line)}
.body h4{margin:11px 0 3px;font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}
.body p{margin:0}.body ul{margin:0;padding-left:20px}
code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;background:#eef1f5;padding:1px 5px;border-radius:4px;word-break:break-all}
td.mono{white-space:nowrap}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:11.5px;text-transform:uppercase;color:var(--mut);letter-spacing:.05em}
tr{break-inside:avoid}
.fix{background:#effaf3;border:1px solid #cfeedc;border-radius:6px;padding:8px 10px}
.plain{background:#f3f7ff;border:1px solid #d5e2f5;border-radius:6px;padding:8px 10px;margin-top:10px}
.plain p{margin:0}
.plain .note{margin-top:6px}
.steps{margin:8px 0 0;padding:0;list-style:none;counter-reset:s}
.steps li{counter-increment:s;position:relative;padding:5px 0 5px 32px;border-bottom:1px dashed var(--line);break-inside:avoid}
.steps li:last-child{border-bottom:0}
.steps li:before{content:counter(s);position:absolute;left:0;top:6px;width:22px;height:22px;border-radius:50%;background:var(--teal);color:#fff;font-weight:700;text-align:center;line-height:22px;font-size:12px}
.note{font-size:13px;color:var(--mut)}.warn{background:#fff8e6;border:1px solid #f3dfa2;border-radius:8px;padding:10px 14px;font-size:13px;margin-top:12px}
.connmap{margin-top:14px}.connfilters{display:flex;gap:16px;flex-wrap:wrap;margin:8px 0 10px;font-size:13.5px}
.connfilters label{display:flex;gap:6px;align-items:center}
.connlayout{display:grid;grid-template-columns:minmax(0,1fr) 240px;gap:12px;align-items:start}
.conncanvas{border:1px solid var(--line);border-radius:10px;background:#fbfcfe;overflow:auto;min-height:280px}
.conndetail{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:#fff;min-height:120px;font-size:13px}
.conndetail a{color:var(--blue)}
.conntable{margin-top:12px}.conntable caption{text-align:left;font-weight:700;margin:0 0 6px;color:var(--navy)}
.fwline{margin:0 0 8px;font-size:13.5px}
.exp-localhost td:nth-child(4){color:#146c3e;font-weight:600}.exp-lan td:nth-child(4){color:#8a5a00;font-weight:600}.exp-internet td:nth-child(4){color:#a5002a;font-weight:600}
.connnode,.connedge{cursor:pointer}
@media (max-width:800px){.connlayout{grid-template-columns:1fr}}
.cta{margin-top:26px;padding:14px 18px;border:1px solid var(--line);border-left:4px solid var(--teal);border-radius:10px;background:#fff;color:var(--mut);font-size:13.5px;break-inside:avoid;page-break-inside:avoid}
.cta b{color:var(--navy)}
.cta a{color:var(--blue);font-weight:600;text-decoration:none;white-space:nowrap}
.cta a:hover{text-decoration:underline}
.foot{margin-top:34px;padding-top:14px;border-top:2px solid var(--line);display:flex;gap:16px;justify-content:space-between;flex-wrap:wrap;font-size:13px;color:var(--mut)}
.foot b{color:var(--navy)}
.runfoot{display:none}
@media print{
 body{background:#fff;font-size:12px}.wrap{max-width:none;padding:0}
 .cover,.card,.f{box-shadow:none}
 h2{margin-top:20px}
 .xs{break-inside:avoid}
 .cover{padding:16px 24px 14px}.title{font-size:26px;margin-top:12px}.meta{margin-top:10px;padding-top:8px}.brand img{width:44px;height:44px}.wordmark{font-size:26px}
 .card{padding:12px 16px}.gauge{width:110px;height:110px}.gauge div{width:84px;height:84px}.gauge b{font-size:30px}.verdict{font-size:18px}
 .risks li{padding:7px 10px 7px 42px;margin:6px 0}.risks li:before{left:10px;top:7px;width:22px;height:22px;line-height:22px;font-size:12px}.risks span{font-size:12px}
 h2.pb{break-before:page}
 .runfoot{display:block;position:fixed;left:0;right:0;bottom:0;text-align:center;font-size:10px;color:#586274;border-top:1px solid #e1e6ee;padding-top:4px;background:#fff}
 .connfilters,.conndetail{display:none}
 .foot{display:none}
 a{color:inherit;text-decoration:none}
}
</style></head><body>
<div class="wrap">

<header class="cover">
 <div class="brand"><img src="{{.Logo}}" alt="Snuglai logo" width="54" height="54"><div class="wordmark">Snuglai<small>AI Risk Audit</small></div></div>
 <h1 class="title">Snuglai AI Risk Audit</h1>
 <div class="sub">{{if .R.Client}}Prepared for <b>{{.R.Client}}</b>{{else}}Endpoint security review of AI tools, services, keys and assistant settings{{end}}</div>
 <div class="meta">
  {{if .R.Client}}<div><span>Client</span><b>{{.R.Client}}</b></div>{{end}}
  <div><span>Computer</span><b>{{.R.Host.Hostname}}</b> &middot; {{.R.Host.OS}}/{{.R.Host.Arch}}</div>
  <div><span>Scan date</span><b>{{.Date}}</b></div>
  <div><span>Prepared by</span><b>{{if .R.PreparedBy}}{{.R.PreparedBy}}{{else}}Snuglai &middot; snuglai.com{{end}}</b></div>
  <div><span>Scanner</span><b>snuglai-scan v{{.R.Version}}</b></div>
 </div>
</header>

<h2>Executive summary</h2>
<div class="card exec">
 <div class="gauge {{.Exec.VerdictCl}}" style="--deg:{{.Gauge}}deg"><div><b>{{.R.Score}}</b><span>out of 100<br>grade {{.R.Grade}}</span></div></div>
 <div style="flex:1;min-width:280px">
  <p class="verdict">{{.Exec.Verdict}}</p>
  <p style="margin:0">{{.Exec.Overview}}</p>
  <div class="chips">
   <span class="chip s-critical">Critical {{index .R.Counts "critical"}}</span><span class="chip s-high">High {{index .R.Counts "high"}}</span>
   <span class="chip s-medium">Medium {{index .R.Counts "medium"}}</span><span class="chip s-low">Low {{index .R.Counts "low"}}</span><span class="chip s-info">Info {{index .R.Counts "info"}}</span>
  </div>
 </div>
</div>
{{if .Exec.Top}}
<div class="card xs">
 <h3>Top risks in plain English</h3>
 <ol class="risks">{{range .Exec.Top}}<li><b>{{.Title}}</b><span>{{.Why}}</span> <em>({{.Count}} finding(s), worst: {{.Severity}})</em></li>{{end}}</ol>
 <h3 style="margin-top:14px">What to do first</h3>
 <ol class="todo">{{range .Exec.Actions}}<li>{{.}}</li>{{end}}</ol>
 <p class="note" style="margin:8px 0 0">{{.Exec.Closing}}</p>
</div>
{{else}}<div class="card"><p style="margin:0">{{.Exec.Closing}}</p></div>{{end}}

{{if .Diff}}<h2>Changes since baseline</h2>
<div class="card diff">
 <p style="margin:0 0 8px">Compared with the baseline report <code>{{.Diff.BaselineFile}}</code> from {{.Diff.BaselineDate}} (snuglai-scan v{{.Diff.BaselineVersion}}).</p>
 <div class="chips">
  <span class="chip b-new">New {{.Diff.NewCount}}</span><span class="chip b-fixed">Fixed {{.Diff.FixedCount}}</span><span class="chip b-same">Still open {{.Diff.UnchangedCount}}</span>
  <span class="chip b-same">Score {{.Diff.PreviousScore}} &rarr; {{.Diff.CurrentScore}} ({{if gt .Diff.ScoreDelta 0}}+{{end}}{{.Diff.ScoreDelta}})</span>
 </div>
 {{range .Diff.Warnings}}<p class="note" style="margin:8px 0 0">Note: {{.}}</p>{{end}}
 {{if .Diff.New}}<h3 style="margin-top:14px">New since baseline</h3><table><tr><th>ID</th><th>Severity</th><th>Issue</th><th>Where</th></tr>
 {{range .Diff.New}}<tr><td class="mono">{{.ID}}</td><td><span class="badge s-{{.Severity}}">{{.Severity}}</span></td><td>{{.Title}}</td><td>{{if .Path}}<code>{{.Path}}</code>{{end}}</td></tr>{{end}}</table>{{end}}
 {{if .Diff.Fixed}}<h3 style="margin-top:14px">Fixed since baseline</h3><table><tr><th>Severity</th><th>Issue</th><th>Where</th></tr>
 {{range .Diff.Fixed}}<tr><td><span class="badge b-fixed">fixed</span> <span class="badge s-{{.Severity}}">{{.Severity}}</span></td><td>{{.Title}}</td><td>{{if .Path}}<code>{{.Path}}</code>{{end}}</td></tr>{{end}}</table>{{end}}
 {{if and (not .Diff.New) (not .Diff.Fixed)}}<p style="margin:10px 0 0">No findings were added or resolved since the baseline.</p>{{end}}
</div>
{{end}}

<h2>Network map</h2>
<div class="card netmap">
{{if .NetSVG}}{{.NetSVG}}
<p class="note" style="margin:10px 0 0">Built from this computer's view only (no network scanning); devices that haven't talked to this computer recently won't appear.</p>
<p class="note" style="margin:4px 0 0">This map is passive: it only reads what this computer already knows (its interfaces, routes, DNS settings, existing ARP/neighbor cache and Docker's network list). Nothing was pinged or scanned. Device makers are guessed from a small built-in table and may be wrong.</p>
{{else}}<p style="margin:0">The network map is unavailable for this report (the network details could not be read on this system).</p>{{end}}
{{.ConnMap}}
</div>

{{if .Priority}}<h2>Fix first: critical and high findings</h2>
<div class="card"><table><tr><th>ID</th><th>Severity</th><th>Issue</th><th>Where</th></tr>
{{range .Priority}}<tr><td class="mono">{{.ID}}{{if index $.NewIDs .ID}} <span class="badge b-new">new</span>{{end}}</td><td><span class="badge s-{{sev .Severity}}">{{.Severity}}</span></td><td>{{.Title}}</td><td>{{if .Path}}<code>{{.Path}}</code>{{end}}</td></tr>{{end}}
</table></div>{{end}}

{{if .Cards}}<h2>Findings in detail ({{len .Cards}})</h2>
{{range .Cards}}<div class="f s-{{sev .Severity}}" id="{{.ID}}">
<div class="fh"><span class="badge s-{{sev .Severity}}">{{.Severity}}</span>{{if index $.NewIDs .ID}}<span class="badge b-new">new</span>{{else if $.Diff}}<span class="badge b-same">still open</span>{{end}}<span class="t">{{.Title}}</span><span class="id">{{.ID}}</span></div>
<div class="body">
{{if .Path}}<h4>Where</h4><p><code>{{.Path}}</code>{{if .Lines}} &middot; line {{lines .Lines}}{{end}}</p>{{end}}
{{if .Evidence}}<h4>Evidence (secret values are never shown)</h4><ul>{{range .Evidence}}<li>{{.}}</li>{{end}}</ul>{{end}}
<h4>Why it matters</h4><p>{{.Impact}}</p>
<h4>How to fix</h4><p class="fix"><b>In short:</b> {{.Fix}}</p>
{{if .Remediation}}<ol class="steps">{{range .Remediation}}<li>{{steps .}}</li>{{end}}</ol>{{end}}
{{if .Explanation}}<div class="plain"><h4>In plain English</h4><p>{{.Explanation}}</p><p class="note">AI-written by a local model ({{.ExplanationModel}}). This text may be imperfect. The finding, severity, and fix steps above come from the scanner rules.</p></div>{{end}}
{{if .Refs}}<h4>References</h4><p>{{join .Refs ", "}}</p>{{end}}
</div></div>{{end}}{{end}}

{{if .Info}}<h2>For your records: informational items ({{len .Info}})</h2>
<div class="card"><table><tr><th>ID</th><th>Item</th><th>Where</th></tr>
{{range .Info}}<tr><td class="mono">{{.ID}}</td><td>{{.Title}}{{range .Evidence}}<div class="note">{{.}}</div>{{end}}</td><td>{{if .Path}}<code>{{.Path}}</code>{{end}}</td></tr>{{end}}
</table></div>{{end}}

<h2>Inventory</h2>
<div class="card"><strong>AI tools</strong>
{{if .R.Inventory.Apps}}<table><tr><th>Tool</th><th>Kind</th><th>Version</th><th>Found at</th></tr>
{{range .R.Inventory.Apps}}<tr><td>{{.Name}}</td><td>{{.Kind}}</td><td>{{.Version}}</td><td>{{range .Paths}}<code>{{.}}</code> {{end}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
<div class="card"><strong>Local AI services listening</strong>
{{if .R.Inventory.Listeners}}<table><tr><th>Port</th><th>Service</th><th>Process</th><th>Bound to</th><th>Scope</th><th>Version</th><th>Identified</th></tr>
{{range .R.Inventory.Listeners}}<tr><td>{{.Port}}</td><td>{{.Service}}</td><td>{{.Process}}</td><td><code>{{.Addr}}</code></td><td>{{.Scope}}</td><td>{{.Version}}</td><td>{{.Confidence}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
<div class="card"><strong>MCP servers (AI assistant add-ons)</strong>
{{if .R.Inventory.MCPServers}}<table><tr><th>Server</th><th>Client</th><th>Transport</th><th>Command / package / URL</th><th>Flags</th></tr>
{{range .R.Inventory.MCPServers}}<tr><td>{{.Name}}</td><td>{{.Client}}</td><td>{{.Transport}}</td><td><code>{{.Command}} {{.Package}} {{.URL}}</code></td><td>{{join .Flags ", "}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
<div class="card"><strong>AI agent files: skills, MCP configs and instruction files</strong>
<p class="note">{{assetSummary .R.Inventory.AgentAssets}} Every file found is listed, flagged or not. "Findings" counts issues above Info at that path.</p>
{{if .R.Inventory.AgentAssets}}<table><tr><th>Type</th><th>Tool</th><th>Scope</th><th>Where</th><th>Items</th><th>Findings</th></tr>
{{range .R.Inventory.AgentAssets}}<tr><td>{{assetType .Type}}</td><td>{{.Tool}}</td><td>{{.Scope}}</td><td><code>{{.Path}}</code>{{if .Source}}<div class="note">{{.Source}}</div>{{end}}{{if .Names}}<div class="note">{{join .Names ", "}}</div>{{end}}{{if .Note}}<div class="note">{{.Note}}</div>{{end}}</td><td>{{.Items}}</td><td>{{.Findings}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
<div class="card"><strong>AI containers (Docker)</strong>
{{if .R.Inventory.Containers}}<table><tr><th>Image</th><th>Tag</th><th>Floating tag</th><th>Host ports</th><th>Source</th></tr>
{{range .R.Inventory.Containers}}<tr><td><code>{{.Image}}</code></td><td>{{.Tag}}</td><td>{{if .Floating}}yes{{else}}no{{end}}</td><td>{{range .Ports}}{{.}} {{end}}</td><td>{{.Source}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
<div class="card"><strong>AI browser extensions</strong>
{{if .R.Inventory.BrowserExtensions}}<table><tr><th>Browser</th><th>Extension</th><th>Version</th><th>All-site access</th><th>Matched by</th></tr>
{{range .R.Inventory.BrowserExtensions}}<tr><td>{{.Browser}} / {{.Profile}}</td><td>{{.Name}}</td><td>{{.Version}}</td><td>{{if .Broad}}yes{{else}}no{{end}}</td><td>{{.Match}}</td></tr>{{end}}</table>{{else}}<p class="note">None found.</p>{{end}}</div>
{{if .R.Inventory.Editors}}<div class="card"><strong>AI editor extensions</strong><ul>{{range .R.Inventory.Editors}}<li>{{.}}</li>{{end}}</ul></div>{{end}}

<h2>What this audit covers</h2>
<div class="card note">
<p>Checks run: {{join .R.Coverage.ChecksRun ", "}}. Files scanned for secrets: {{.R.Coverage.FilesScanned}}. Unreadable paths: {{.R.Coverage.UnreadablePaths}}. Localhost probes: {{.R.Coverage.ProbesEnabled}}.{{if .R.Coverage.WalkTruncated}} <strong>The file walk hit a limit; results may be incomplete.</strong>{{end}}{{if .R.Coverage.TimedOutPaths}} Folders skipped because opening them timed out: {{.R.Coverage.TimedOutPaths}}.{{end}}{{if .R.Coverage.SkippedMounts}} Network mounts skipped: {{.R.Coverage.SkippedMounts}}.{{end}}</p>
{{if .R.Coverage.Partial}}<p class="warn"><strong>Partial report:</strong> the scan hit its time limit, so some checks are incomplete or were skipped. See the notes below. Re-run with a larger <code>--timeout</code> for a complete audit.</p>{{end}}
{{if .R.Coverage.Notes}}<ul>{{range .R.Coverage.Notes}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p>The scan is read-only: it changed nothing and made no network calls apart from optional requests to this computer's own localhost to identify AI services. Keys are never tested against providers and never printed; only type, file, line and a hash fingerprint are recorded. Source code, browser storage, running-process memory and containers are not inspected. A score of 100 means these checks found nothing, not that the computer is secure.</p>
</div>
<div class="warn">{{.R.VulnTable}}</div>

<aside class="cta">
 <b>Generated by snuglai-scan</b>, the free and open-source local AI risk scanner. It runs entirely on this computer and sends no data anywhere.<br>
 For teams and businesses that want a done-for-you AI Risk Audit or help with remediation, visit <a href="https://snuglai.com/ai-risk-audit.html">snuglai.com/ai-risk-audit.html</a>.
</aside>

<footer class="foot">
 <div><b>Prepared by Snuglai &middot; snuglai.com</b><br>{{.Contact}}</div>
 <div>Confidential: contains file paths and host names. Share only with the owner of this computer.</div>
</footer>
</div>
<div class="runfoot">Prepared by Snuglai &middot; snuglai.com &nbsp;|&nbsp; {{.Contact}} &nbsp;|&nbsp; Confidential</div>
</body></html>`
