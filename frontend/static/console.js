"use strict";
const groups = [
  ["Workspace", [["overview","Security Overview","grid"],["scan","New Repository Scan","scan"],["repository","Repository Analysis","repo"]]],
  ["Analysis", [["vulnerabilities","Vulnerability Findings","shield"],["secrets","Secret Detection","key"],["dependencies","Dependency Vulnerabilities","box"],
    ["quality","Code Quality","code"],["debt","Technical Debt","code"],["coverage","Scanner Status & Coverage","activity"]]],
  ["Reports", [["summary","AI Executive Summary","file"],["remediation","Remediation","tool"],["history","Scan History","history"],
    ["report","Detailed Reports","file"],["export","Report Export","download"],["settings","Settings","settings"],
    ["integrations","Integration Status","database"]]],
];
const pages = Object.fromEntries(groups.flatMap(([,items]) => items.map(([id,title]) => [id,title])));
const levels = ["critical","high","medium","low","informational"];
const names = {semgrep:"Semgrep",bandit:"Bandit","web-static":"Web Static",gitleaks:"Gitleaks",radon:"Radon","osv-scanner":"OSV-Scanner",git:"Git"};
const stages = [["queued","Queued"],["cloning","Fetching snapshot"],["scanning","Running scanners"],["reporting","Preparing report"]];
const findingViews = {vulnerabilities:["security","Review static analysis findings from source and configuration."],
  secrets:["secrets","Review credential matches in the snapshot. Matched values are redacted."],
  dependencies:["dependency","Review OSV advisories matched to dependency versions."],
  quality:["complexity","Review Python complexity and maintainability findings."],
  debt:["complexity","Prioritize sources of Python technical debt and review suggested refactorings."],
  remediation:["","Open a finding for rule-specific guidance and optional Gemini assistance."]};
const $ = selector => document.querySelector(selector);
const view = $("#view");
const state = {page:"overview",report:null,selected:null,history:[],loaded:false,historyError:"",reportError:"",
  draft:"",draftCommit:"",job:null,busy:false,settings:null,tools:null,checkingTools:false,settingsError:"",toolsError:"",
  search:"",severity:"",sort:"severity",offset:0,navigation:0};
const activeScanKey = "devflow-active-scan";
const apiOrigin = globalThis.DEVFLOW_API_ORIGIN || "";
let accessToken = "";
let workspaceOpen = false;
const esc = value => String(value ?? "").replace(/[&<>"']/g, letter =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[letter]);
const title = value => value ? value[0].toUpperCase() + value.slice(1) : "";
const icon = name => `<svg aria-hidden="true"><use href="/assets/icons.svg#${name}"></use></svg>`;
const pill = value => `<span class="pill ${esc(value)}">${esc(title(value))}</span>`;
function scannerPill(item) {
  const labels = {success:item.finding_count ? "Completed with findings" : "Completed with no findings",
    partial:"Partial coverage", failed:"Failed", skipped:item.required ? "Coverage gap" : "Not applicable",
    unavailable:"Unavailable", timeout:"Timed out"};
  const fallback = item.engine === "osv-api";
  const label = fallback && item.status === "success" ? "API fallback completed" : labels[item.status];
  return `<span class="pill ${fallback || item.status === "partial" ? "medium" : esc(item.status)}">${esc(label)}</span>`;
}
const route = (page,id=state.report?.id) => `#${page}${id ? "/"+id : ""}`;
const link = (label,url,image="arrow",primary=false) =>
  `<a class="button ${primary ? "primary" : ""}" href="${esc(url)}">${icon(image)}${label}</a>`;
const action = (id,label) => `<button class="button" type="button" id="${id}">${label}</button>`;
const duration = value => Number(value).toFixed(1) + " s";
const dateFormat = new Intl.DateTimeFormat(undefined,{dateStyle:"medium",timeStyle:"short"});
const date = value => value && !Number.isNaN(Date.parse(value)) ? dateFormat.format(new Date(value)) : "—";
const repoName = report => esc(report.repo_url?.replace("https://github.com/","") || report.repo_name || "Unknown repository");
const heading = (copy="",cta=link("New scan",route("scan"),"plus",true)) =>
  `<div class="page-heading"><div><h1>${pages[state.page]}</h1>${copy ? `<p>${copy}</p>` : ""}</div>${cta}</div>`;
const notice = (message,error=false) =>
  `<div class="notice ${error ? 'error" role="alert' : ""}">${icon("alert")}<p>${esc(message)}</p></div>`;
const empty = (label,copy,cta="",image="scan") =>
  `<section class="panel empty"><span class="empty-icon">${icon(image)}</span><h2>${label}</h2><p>${esc(copy)}</p>${cta}</section>`;
const panel = (label,body,description="",cta="") =>
  `<section class="panel"><div class="panel-heading"><div><h2>${label}</h2>${description ? `<p class="small muted">${description}</p>` : ""}</div>${cta}</div>${body}</section>`;
function table(columns,rows,style) {
  return `<div class="table-wrap"><table class="${style}"><thead><tr>${columns.map(column => `<th scope="col">${column}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function record(report) {
  return `<section class="panel record"><span class="record-icon">${icon("repo")}</span><div><strong class="mono">${repoName(report)}</strong>
    <small class="muted">${date(report.scanned_at)} · ${duration(report.duration)}</small></div>${pill(report.status)}</section>`;
}
function missing() {
  if (!state.loaded || (state.selected && !state.reportError)) return '<p class="panel" role="status">Loading scan reports…</p>';
  if (state.reportError) return empty("Report unavailable",state.reportError,action("retry-report","Try again"),"alert");
  return empty("No scan selected","Scan a public GitHub repository or open a saved report from Scan History.",link("Start a scan",route("scan"),"plus",true));
}
function history(compact=false) {
  if (state.historyError) return empty("Scan history unavailable",state.historyError,action("retry-history","Try again"),"history");
  const items = compact ? state.history.slice(0,5) : state.history;
  const rows = items.map(row => [`<a class="table-action mono" href="${route("overview",row.id)}">${repoName(row)}</a>`,
    date(row.scanned_at),pill(row.status || "Saved"),row.health_score ?? "Withheld",
    row.coverage_percent == null ? "—" : `${row.coverage_percent}%`,row.finding_count ?? "—"]);
  return panel(compact ? "Recent scans" : "Saved scan reports",
    rows.length ? table(["Repository","Scanned","Result","Score","Coverage","Findings"],rows,"history-table")
      : `<p class="muted small">${state.loaded ? "No scans have been saved." : "Loading history…"}</p>`,
    apiOrigin ? "Stored in Appwrite." : "Stored in local SQLite.",compact ? `<a class="small" href="${route("history")}">View history</a>` : "");
}
function overview() {
  const report = state.report;
  const metrics = [
    ["Health score",report ? (report.health_score === null ? "Withheld" : report.health_score+" / 100") : "—",
      report?.grade ? "Grade "+report.grade : report ? "See coverage details" : "Awaiting a scan"],
    ["Scanner coverage",report ? report.coverage.percent+"%" : "—",report ?
      `${report.coverage.successful} of ${report.coverage.required} required scanners` : "Successful required checks"],
    ["Findings",report?.findings.length ?? "—",report ? `${report.counts.critical} critical · ${report.counts.high} high` : "Deduplicated scan results"],
    ["Secret matches",report?.counts.secrets ?? "—","Credential patterns in the snapshot"],
  ];
  const maximum = Math.max(1,...levels.map(level => report?.counts[level] || 0));
  const chart = `<div class="chart">${levels.map(level => `<div class="chart-row ${level}">
    <span class="chart-label"><i class="legend-dot"></i>${title(level)}</span>
    ${report ? `<meter min="0" max="${maximum}" value="${report.counts[level]}" aria-label="${title(level)} findings"></meter>` : '<span aria-hidden="true"></span>'}
    <span>${report?.counts[level] ?? "—"}</span></div>`).join("")}</div>`;
  const toolList = `<ul class="list">${Object.entries(names).filter(([key]) => key !== "git").map(([key,label]) => {
    const scanner = report?.scanners.find(item => item.scanner === key);
    return `<li><span>${label}</span>${scanner ? scannerPill(scanner) : '<span class="small muted">Awaiting scan</span>'}</li>`;
  }).join("")}</ul>`;
  return heading("Review repository findings, scanner coverage and the observed health score.") +
    (report ? record(report) : state.loaded ? missing() : "") +
    (report?.scoring_reasons.length ? notice("Health score withheld. "+report.scoring_reasons.join(" ")) : "") +
    `<section class="panel metrics" aria-label="Scan metrics">${metrics.map(([name,value,sub]) =>
      `<div class="metric"><span class="metric-label">${name}</span><strong class="metric-value">${value}</strong><small>${sub}</small></div>`).join("")}</section>
    <div class="dual">${panel("Findings by severity",chart,"Deduplicated results in the selected report")}
      ${panel("Scanner coverage",toolList,report ? "Execution outcomes for this snapshot" : "Configured scan tools",
      `<a class="small" href="${route("coverage")}">Details</a>`)}</div><div class="section-gap">${history(true)}</div>`;
}
function progress() {
  if (!state.job) return "";
  const job = state.job;
  if (job.state === "failed") {
    return notice(job.error_status === 409 ? "Scan cancelled." : job.message, job.error_status !== 409);
  }
  if (job.state === "disconnected") {
    return notice(job.message,true) + action("resume-scan","Resume status checks");
  }
  if (job.state === "finished") return panel("Scan report ready",link("View report",route("overview",job.id)));
  const cancellable = job.id && ["queued","cloning","scanning"].includes(job.state);
  return `<section class="panel" aria-live="polite"><h2>Scan in progress</h2><p class="small muted">${esc(job.message)}</p>
    <ol class="progress-list">${stages.map(([key,label]) => `<li ${key === job.state ? 'aria-current="step"' : ""}>${label}</li>`).join("")}</ol>
    <ul class="list">${(job.scanners || []).map(item => `<li><span>${names[item.scanner]}</span>${scannerPill(item)}</li>`).join("")}</ul>
    ${cancellable ? action("cancel-scan","Cancel scan") : ""}<div id="cancel-error"></div></section>`;
}
function scan() {
  return heading("Analyze a public GitHub repository at its default branch or a pinned commit.","") +
    `<section class="panel scan-form"><h2>Repository source</h2><form class="section-gap" id="scan-form" novalidate>
    <label class="form-label" for="repo-url">GitHub repository URL</label><div class="field-row">
    <input class="field mono" type="url" id="repo-url" name="repo_url" maxlength="200" inputmode="url" spellcheck="false" autocomplete="url"
      value="${esc(state.draft)}" placeholder="https://github.com/owner/repository" required aria-describedby="repo-help">
    <button class="button primary" type="submit" ${state.busy ? "disabled" : ""}>${icon("scan")}Start scan</button></div>
    <p class="form-help" id="repo-help">Use a public GitHub HTTPS URL. Analysis starts after the snapshot is fetched.</p>
    <label class="form-label section-gap" for="repo-commit">Commit SHA (optional)</label>
    <input class="field mono" type="text" id="repo-commit" maxlength="40" spellcheck="false" autocomplete="off"
      value="${esc(state.draftCommit)}" aria-describedby="commit-help">
    <p class="form-help" id="commit-help">Enter a full 40-character Git SHA to repeat a scan at the same revision.</p>
    <div id="form-error"></div></form></section><div class="section-gap" id="scan-progress">${progress()}</div>`;
}
function reportView(copy,body) {
  return heading(copy) + (state.report ? record(state.report) + body(state.report) : missing());
}
function details(items) {
  return `<dl class="details">${items.map(([label,value]) => `<dt>${label}</dt><dd>${value}</dd>`).join("")}</dl>`;
}
function repository() {
  return reportView("Inspect the revision, file inventory and detected languages.",report => {
    const repo = report.repository;
    const summary = details([["Repository",`<span class="mono">${esc(report.repo_url)}</span>`],["Commit",`<span class="mono">${esc(repo.commit)}</span>`],
      ["Files available",repo.files],["Tracked entries",repo.tracked_entries],["Omitted entries",repo.omitted_files],["Scan duration",duration(report.duration)]]);
    const languages = Object.entries(repo.languages);
    return `<div class="dual">${panel("Snapshot",summary)}${panel("Detected languages",languages.length ?
      `<ul class="list">${languages.map(([key,count]) => `<li><span>${esc(key)}</span><strong>${count}</strong></li>`).join("")}</ul>` :
      '<p class="muted small">No supported file extensions were identified.</p>')}</div>` +
      (repo.unsupported_languages.length ? `<div class="section-gap">${notice("Static analysis rules do not cover "+repo.unsupported_languages.join(", ")+".")}</div>` : "");
  });
}
function coverage() {
  return reportView("Inspect scan outcomes, target counts, diagnostics and scoring rules.",report => {
    const rows = report.scanners.map(item => [names[item.scanner],scannerPill(item),item.required ? "Yes" : "No",item.targets,item.finding_count,
      duration(item.duration),item.exit_code ?? "—",esc(item.message)+(item.stderr_present ? '<br><small class="muted">Stderr captured</small>' : "")]);
    return (report.scoring_reasons.length ? notice(report.scoring_reasons.join(" ")) : "") +
      panel("Scanner outcomes",table(["Scanner","Status","Required","Targets","Findings","Duration","Exit code","Diagnostic"],rows,"scanner-table"),
        `${report.coverage.successful} of ${report.coverage.required} required scanners completed. Scanner counts are before deduplication.`) +
      panel("Health score methodology",`<p>${esc(report.scoring_explanation)}</p><p class="small muted section-gap">
        Grades use cutoffs of A ≥ 90, B ≥ 75, C ≥ 60 and D ≥ 40. Scoring requires complete configured coverage.</p>`);
  });
}
function summary() {
  return reportView("Review scan coverage, priorities and the summary source.",report => panel(
    report.ai_status === "success" ? "Gemini summary" : "Local executive summary",
    `<p class="block-text">${esc(report.ai_summary)}</p>`,esc(report.ai_message),pill(report.ai_status)));
}
function detailedReport() {
  return reportView("Review the selected report and open its supporting results.",report => {
    const rows = [["Vulnerability Findings","vulnerabilities","security"],["Secret Detection","secrets","secrets"],
      ["Dependency Vulnerabilities","dependencies","dependency"],["Technical Debt","debt","complexity"]]
      .map(([label,page,category]) => [`<a href="${route(page)}">${label}</a>`,
        report.findings.filter(item => item.category === category).length]);
    return panel("Findings by category",table(["Category","Findings"],rows)) +
      panel("Report evidence",`<div class="table-actions">${link("Scanner coverage",route("coverage"))}
        ${link("Executive summary",route("summary"))}${link("Export report",route("export"),"download")}</div>`);
  });
}
function exportPage() {
  return reportView("Download scan results for review or handoff.",report => panel("Available formats",`<ul class="list">
    <li><span><strong>JSON</strong><br><small class="muted">Coverage, metadata and all findings</small></span>${link("Download JSON",`/api/scans/${report.id}/export/json`,"download")}</li>
    <li><span><strong>CSV</strong><br><small class="muted">Deduplicated findings for spreadsheets</small></span>${link("Download CSV",`/api/scans/${report.id}/export/csv`,"download")}</li></ul><div id="export-error"></div>`));
}


function findings() {
  const [,copy] = findingViews[state.page];
  return reportView(copy,report => {
    const debt = state.page === "debt" ? panel("Refactoring candidates",details([
      ["Complex blocks",report.findings.filter(item => item.rule_id === "radon-cc").length],
      ["Maintainability findings",report.findings.filter(item => item.rule_id === "radon-mi").length],
    ]),"Python metrics from the selected report.") : "";
    return debt + `<section class="panel"><div class="filters">
    <label class="search">${icon("search")}<span class="visually-hidden">Search findings</span><input class="field" type="search" id="search"
    placeholder="Search title, file, rule or package" value="${esc(state.search)}"></label>
    <label><span class="visually-hidden">Severity</span><select class="select" id="severity"><option value="">All severities</option>
    ${levels.map(level => `<option value="${level}" ${state.severity === level ? "selected" : ""}>${title(level)}</option>`).join("")}</select></label>
    <label><span class="visually-hidden">Sort findings</span><select class="select" id="sort">
    ${[["severity","Severity"],["title","Title A–Z"],["file_path","File and line"],["scanner","Scanner"]].map(([key,label]) =>
      `<option value="${key}" ${state.sort === key ? "selected" : ""}>Sort by ${label}</option>`).join("")}</select></label></div>
    <div id="finding-results">${findingTable()}</div></section>`;
  });
}
function reference(finding) {
  const start = finding.line_number;
  const end = finding.end_line_number;
  const location = start ? ":" + start + (end > start ? "–" + end : "") : "";
  return `<span class="mono">${esc(finding.file_path || "—")}${esc(location)}</span>`;
}
function findingTable() {
  const [category] = findingViews[state.page];
  const search = state.search.trim().toLowerCase();
  const report = state.report;
  const result = report.findings.filter(item => (!category || item.category === category) && (!state.severity || item.severity === state.severity) &&
    (!search || [item.title,item.file_path,item.package,...item.rule_ids,...item.sources].join(" ").toLowerCase().includes(search)));
  result.sort((a,b) => state.sort === "severity" ? levels.indexOf(a.severity)-levels.indexOf(b.severity) :
    String(a[state.sort] || "").localeCompare(String(b[state.sort] || "")) || (a.line_number || 0)-(b.line_number || 0));
  if (!result.length) {
    const related = {security:["semgrep","bandit","web-static"],secrets:["gitleaks"],dependency:["osv-scanner"],complexity:["radon"]};
    const scans = report.scanners.filter(item => !category || related[category].includes(item.scanner));
    const uncertain = !scans.some(item => item.status === "success") ||
      scans.some(item => item.required && item.status !== "success") ||
      (category !== "complexity" && report.repository.omitted_files > 0);
    const filtered = Boolean(search || state.severity);
    return `<div class="empty"><h2>${filtered ? "No matching findings" : "No findings to display"}</h2>
      <p>${filtered ? "Clear your search or severity filter." : uncertain ? "Coverage was incomplete or no scanner applied to this category."
      : "Completed scanners reported no findings in this view."}</p>${uncertain && !filtered ? link("View coverage",route("coverage"),"activity") : ""}</div>`;
  }
  const size = 40;
  const rows = result.slice(state.offset,state.offset+size).map(item => [pill(item.severity),
    `<button type="button" class="table-action" data-finding="${esc(item.id)}">${esc(item.title)}</button><br><small class="mono muted">${esc(item.rule_id)}</small>`,
    reference(item),item.sources.map(source => esc(names[source] || source)).join(", "),esc(title(item.confidence))]);
  return table(["Severity","Finding","File reference","Scanner","Confidence"],rows,"finding-table") +
    `<div class="result-footer"><span class="muted small" role="status">${state.offset+1}–${state.offset+rows.length} of ${result.length} findings</span>
    <div class="table-actions"><button type="button" class="button" data-offset="-40" ${state.offset ? "" : "disabled"}>Previous</button>
    <button type="button" class="button" data-offset="40" ${state.offset+size < result.length ? "" : "disabled"}>Next</button></div></div>`;
}
function detail(item) {
  $("#detail-content").innerHTML = `<article class="drawer-body"><button class="icon-button" type="button" id="close-finding"
    aria-label="Close finding">${icon("close")}</button><div class="drawer-title">${pill(item.severity)}
    <h2 id="detail-title">${esc(item.title)}</h2><p>${esc(item.description)}</p></div>
    ${details([["File",reference(item)],["Rules",`<span class="mono">${esc(item.rule_ids.join(", "))}</span>`],
      ["Scanner",item.sources.map(source => esc(names[source] || source)).join(", ")],["Confidence",esc(title(item.confidence))],
      ...(item.cwe ? [["CWE",esc(item.cwe)]] : []),
      ...(item.package ? [["Dependency",esc([item.package,item.version].filter(Boolean).join(" "))]] : []),
      ...(item.fixed_versions?.length ? [["Fixed releases listed by OSV",esc(item.fixed_versions.join(", "))]] : [])])}
    ${panel("Remediation",`<p>${esc(item.remediation || "Review the scanner rule and verify the finding.")}</p>`)}
    <div><button class="button" type="button" id="guidance" data-id="${esc(item.id)}">${icon("tool")}Request additional guidance</button>
    <div id="guidance-output" class="section-gap" aria-live="polite"></div></div></article>`;
  $("#finding-detail").showModal();
  $("#close-finding").focus();
}
function integrations() {
  const cfg = state.settings;
  const report = state.report;
  const list = cfg ? `<ul class="list"><li><span>Persistence</span><strong>${esc(cfg.persistence)}</strong></li>
    <li><span>Gemini</span>${cfg.gemini.status === "success" ? '<span class="pill success">Responded</span>' :
      pill(cfg.gemini.status || (cfg.gemini.configured ? "configured" : "disabled"))}</li>
    <li><span>${apiOrigin ? "Appwrite" : "Appwrite mirror"}</span>${cfg.appwrite.configured ? '<span class="pill success">Configured</span>' : pill("disabled")}</li>
    ${cfg.gemini.model ? `<li><span>Model</span><strong class="mono">${esc(cfg.gemini.model)}</strong></li>` : ""}</ul>` : '<p class="muted small">Waiting for settings.</p>';
  return (state.page === "integrations" ? heading("Review configured services and the selected report’s integration outcomes.","") : "") +
    (state.settingsError ? notice(state.settingsError,true) : "") +
    panel("Integrations",list + (cfg?.gemini.message ? `<p class="muted small section-gap">${esc(cfg.gemini.message)}</p>` : "") +
      (report?.persistence ? `<p class="muted small section-gap">${esc(report.persistence.message)}
      ${report.persistence.local === "failed" ? "Local storage failed for this scan." : ""}</p>
      <p class="muted small section-gap">${esc(report.ai_message)}</p>` : ""),"Configuration is loaded from the API environment.");
}
function settings() {
  const status = state.checkingTools ? '<p class="small muted" role="status">Checking installed scanner executables…</p>' :
    state.tools ? `<ul class="list">${state.tools.map(item => `<li><span>${esc(names[item.scanner] || item.scanner)}<br><small class="muted">${esc(item.message)}</small></span>
    ${pill(item.status)}</li>`).join("")}</ul>` : '<p class="muted small">Run a tool check to verify availability.</p>';
  return heading("Inspect report storage, integrations and scanner availability.","") + `<div class="dual">${integrations()}
    ${panel("Tool availability",(state.toolsError ? notice(state.toolsError,true) : "")+status,"Backend executable probes",
      `<button class="button" type="button" id="check-tools" ${state.checkingTools ? "disabled" : ""}>Check tools</button>`)}</div>`;
}
const renderers = {overview,scan,repository,coverage,summary,report:detailedReport,export:exportPage,settings,integrations,
  history:() => heading("Reopen previously saved repository scans.") + history()};
function nav() {
  $("#navigation").innerHTML = groups.map(([label,items]) => `<div class="nav-group"><p class="nav-label">${label}</p>
    ${items.map(([id,name,symbol]) => `<a class="nav-link" href="${route(id)}" ${id === state.page ? 'aria-current="page"' : ""}>${icon(symbol)}${name}</a>`).join("")}</div>`).join("");
}
function render() {
  nav();
  $("#breadcrumb").textContent = pages[state.page];
  document.title = pages[state.page] + " | DevFlow Sentinel";
  view.innerHTML = (renderers[state.page] || findings)();
}
function menu(open,focus=true) {
  $("#sidebar").classList.toggle("open",open);
  $("#nav-overlay").hidden = !open;
  $("#menu-toggle").setAttribute("aria-expanded",String(open));
  $("#menu-toggle").setAttribute("aria-label",open ? "Close navigation" : "Open navigation");
  if (open && focus) $(".nav-link[aria-current]")?.focus();
  if (!open && focus) $("#menu-toggle").focus();
}
async function apiResponse(url,options={}) {
  const {timeout=15000,...request} = options;
  const headers = new Headers(request.headers);
  if (apiOrigin && accessToken) headers.set("Authorization", "Bearer " + accessToken);
  const response = await fetch(apiOrigin + url,{...request,headers,redirect:"error",signal:AbortSignal.timeout(timeout)});
  if (!response.ok) {
    if (apiOrigin && workspaceOpen && response.status === 401 && !url.startsWith("/api/auth/")) {
      location.reload();
    }
    let error;
    try { error = (await response.json()).detail; } catch { /* Retain the HTTP status. */ }
    if (Array.isArray(error)) error = error[0]?.msg?.replace(/^Value error, /,"");
    const failure = new Error(error || `The request failed (HTTP ${response.status}).`);
    failure.status = response.status;
    throw failure;
  }
  return response;
}
const api = async (url,options) => (await apiResponse(url,options)).json();
const post = (url,data) => api(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
async function connection() {
  $("#connection").dataset.state = "checking";
  $("#connection-label").textContent = "Checking API";
  try {
    await api(apiOrigin ? "/api/settings" : "/health");
    $("#connection").dataset.state = "online";
    $("#connection-label").textContent = "API connected";
  } catch {
    $("#connection").dataset.state = "offline";
    $("#connection-label").textContent = "API unreachable";
  }
}
async function loadHistory() {
  try { state.history = await api("/api/scans"); state.historyError = ""; }
  catch (error) { state.historyError = error.message; }
  state.loaded = true;
}
async function loadSettings(probe=false) {
  if (probe && state.checkingTools) return;
  if (probe) {
    state.checkingTools = true;
    state.toolsError = "";
    render();
  }
  const tasks = [api("/api/settings").then(value => {state.settings=value; state.settingsError="";})
    .catch(error => {state.settingsError=error.message;})];
  if (probe) tasks.push(api("/api/tools",{timeout:60000}).then(value => {state.tools=value; state.toolsError="";})
    .catch(error => {state.toolsError=error.message;}));
  await Promise.all(tasks);
  if (probe) state.checkingTools = false;
  if (["settings","integrations"].includes(state.page)) render();
}
async function navigate() {
  const [requested,id] = location.hash.slice(1).split("/");
  if (requested === "main") { $("#main").focus(); return; }
  const run = ++state.navigation;
  const old = state.page;
  state.page = Object.hasOwn(pages,requested) ? requested : "overview";
  if (old !== state.page) {
    Object.assign(state,{search:"",severity:"",sort:"severity",offset:0});
    $("#main").focus({preventScroll:true});
    window.scrollTo(0,0);
  }
  menu(false,false);
  const selected = /^[0-9a-f]{32}$/.test(id || "") ? id : state.report?.id || state.history[0]?.id;
  state.selected = selected;
  if (selected && state.report?.id !== selected) {
    state.report = null;
    state.reportError = "";
    render();
    try {
      const report = await api(`/api/scans/${selected}`);
      if (run === state.navigation) state.report = report;
    } catch (error) {
      if (run === state.navigation) state.reportError = error.message;
    }
  }
  if (run !== state.navigation) return;
  render();
  if (["settings","integrations"].includes(state.page) && !state.settings) loadSettings();
}
function plausibleUrl(value) {
  const match = /^https:\/\/github\.com\/[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\/([a-z0-9_.-]{1,100})\/?$/i.exec(value);
  const repo = match?.[1].replace(/\.git$/i,"");
  return Boolean(repo && !repo.endsWith("."));
}
function updateProgress() {
  const target = $("#scan-progress");
  if (!target) return;
  const active = document.activeElement;
  const focusId = target.contains(active) ? active.id : "";
  const markup = progress();
  if (target.innerHTML === markup) return;
  target.innerHTML = markup;
  if (focusId) (document.getElementById(focusId) || $("#scan-form button"))?.focus();
}
function storedJob(id) {
  try {
    if (id === undefined) return sessionStorage.getItem(activeScanKey);
    if (id) sessionStorage.setItem(activeScanKey,id);
    else sessionStorage.removeItem(activeScanKey);
  } catch { /* Polling still works if this browser blocks session storage. */ }
  return null;
}
async function trackJob(id) {
  let failures = 0;
  for (;;) {
    try {
      state.job = await api(`/api/scans/${id}/status`);
      failures = 0;
    } catch (error) {
      if (error.status === 404) {
        storedJob(null);
        state.job = {state:"failed",message:error.message};
        break;
      }
      if (++failures >= 3) {
        state.job = {id,state:"disconnected",message:"Scan status is temporarily unreachable. The scan may still be running."};
        break;
      }
    }
    updateProgress();
    if (["finished","failed"].includes(state.job.state)) {
      storedJob(null);
      break;
    }
    await new Promise(resolve => setTimeout(resolve,apiOrigin ? 2500 : 1100));
  }
  if (state.job.state === "finished") {
    await loadHistory();
    $("#announcement").textContent = "Scan report ready.";
    if (state.page === "scan") location.hash = route("overview",state.job.id);
  }
}
async function resumeJob(id) {
  if (state.busy || !/^[0-9a-f]{32}$/.test(id || "")) return;
  state.busy = true;
  state.job = {id,state:"queued",message:"Reconnecting to the repository scan."};
  render();
  try { await trackJob(id); }
  finally { state.busy = false; render(); }
}
async function scanSubmit(event) {
  event.preventDefault();
  if (state.busy) return;
  const input = $("#repo-url");
  const revision = $("#repo-commit");
  state.draft = input.value.trim();
  state.draftCommit = revision.value.trim().toLowerCase();
  if (!plausibleUrl(state.draft)) {
    input.setAttribute("aria-invalid","true");
    $("#form-error").innerHTML = notice("Enter a public GitHub HTTPS repository URL.",true);
    input.focus();
    return;
  }
  if (state.draftCommit && !/^[0-9a-f]{40}$/.test(state.draftCommit)) {
    revision.setAttribute("aria-invalid","true");
    $("#form-error").innerHTML = notice("Enter a full 40-character Git commit SHA.",true);
    revision.focus();
    return;
  }
  state.busy = true;
  state.job = {state:"queued",message:"Submitting the repository scan."};
  render();
  try {
    const payload = {repo_url:state.draft};
    if (state.draftCommit) payload.commit = state.draftCommit;
    const job = await post("/api/scans",payload);
    storedJob(job.id);
    await trackJob(job.id);
  } catch (error) { state.job = {state:"failed",message:error.message}; }
  finally { state.busy = false; render(); }
}
function updateFindings() {
  if ($("#finding-results")) $("#finding-results").innerHTML = findingTable();
}
view.addEventListener("submit",event => { if (event.target.id === "scan-form") scanSubmit(event); });
view.addEventListener("input",event => {
  if (event.target.id === "repo-url") {
    state.draft = event.target.value;
    event.target.removeAttribute("aria-invalid");
    $("#form-error").textContent = "";
  }
  if (event.target.id === "repo-commit") {
    state.draftCommit = event.target.value;
    event.target.removeAttribute("aria-invalid");
    $("#form-error").textContent = "";
  }
  if (event.target.id === "search") { state.search=event.target.value; state.offset=0; updateFindings(); }
});
view.addEventListener("change",event => {
  if (["severity","sort"].includes(event.target.id)) {state[event.target.id]=event.target.value; state.offset=0; updateFindings();}
});
view.addEventListener("click",async event => {
  const download = event.target.closest('a[href^="/api/scans/"]');
  if (apiOrigin && download && state.page === "export") {
    event.preventDefault();
    const target = $("#export-error");
    target.textContent = "";
    try {
      const path = download.getAttribute("href");
      const response = await apiResponse(path,{timeout:60000});
      const objectUrl = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = "devflow-" + path.split("/")[3] + "." + path.split("/").at(-1);
      link.click();
      setTimeout(() => URL.revokeObjectURL(objectUrl),1000);
    } catch (error) { target.innerHTML = notice(error.message,true); }
    return;
  }
  const button = event.target.closest("button");
  if (!button) return;
  if (button.dataset.finding) detail(state.report.findings.find(item => item.id === button.dataset.finding));
  if (button.dataset.offset) {state.offset+=Number(button.dataset.offset); updateFindings(); $("[data-finding]")?.focus();}
  if (button.id === "retry-history") { await loadHistory(); await navigate(); }
  if (button.id === "retry-report") await navigate();
  if (button.id === "check-tools") loadSettings(true);
  if (button.id === "resume-scan") resumeJob(state.job?.id);
  if (button.id === "cancel-scan") {
    button.disabled = true;
    try { await post(`/api/scans/${state.job.id}/cancel`,{}); }
    catch (error) {
      const output = $("#cancel-error");
      if (output) output.innerHTML = notice(error.message,true);
      button.disabled = false;
    }
  }
});
$("#finding-detail").addEventListener("click",async event => {
  const button = event.target.closest("button");
  if (button?.id === "close-finding") $("#finding-detail").close();
  if (button?.id !== "guidance") return;
  const output = $("#guidance-output");
  button.disabled = true;
  output.textContent = "Retrieving remediation guidance…";
  try {
    const result = await post("/api/remediate",{scan_id:state.report.id,finding_id:button.dataset.id});
    output.innerHTML = `<p class="block-text">${esc(result.remediation)}</p><p class="small muted section-gap">${esc(result.message)}</p>`;
  } catch (error) { output.innerHTML = notice(error.message,true); }
  finally { button.disabled = false; }
});
$("#connection").addEventListener("click",connection);
$("#menu-toggle").addEventListener("click",() => menu(!$("#sidebar").classList.contains("open")));
$("#nav-overlay").addEventListener("click",() => menu(false));
$("#navigation").addEventListener("click",event => { if (event.target.closest("a")) menu(false,false); });
document.addEventListener("keydown",event => {if (event.key === "Escape" && $("#sidebar").classList.contains("open")) menu(false);});
function startConsole() {
  window.addEventListener("hashchange",navigate);
  connection();
  navigate();
  loadHistory().then(() => { if (state.page !== "scan") navigate(); });
  const active = storedJob();
  if (active) resumeJob(active);
}

async function startCloudConsole() {
  const dialog = $("#workspace-access");
  const accountForm = $("#account-form");
  const tokenForm = $("#access-form");
  const signOut = $("#sign-out");
  const errorMessage = $("#access-error");
  const modeButton = $("#account-mode");
  const tokenButton = $("#token-mode");
  const accountPassword = $("#account-password");
  let mode = "token";
  let busy = false;
  let visitorAccounts = false;
  const sessionEvents = apiOrigin === location.origin && "BroadcastChannel" in window
    ? new BroadcastChannel("devflow-account-session") : null;

  function setMode(next) {
    mode = next;
    const signup = next === "signup";
    const token = next === "token";
    const label = signup ? "Create account" : "Sign in";
    $("#access-title").textContent = token && visitorAccounts ? "Workspace token" : label;
    accountForm.querySelector("button").textContent = label;
    $("#access-description").hidden = next !== "login";
    $("#signup-help").hidden = !signup;
    accountForm.hidden = token;
    tokenForm.hidden = !token;
    modeButton.hidden = token;
    modeButton.textContent = signup ? "Back to sign in" : "Create an account";
    tokenButton.textContent = token ? "Use username and password" : "Use a workspace token";
    accountPassword.autocomplete = signup ? "new-password" : "current-password";
    accountPassword.minLength = signup ? 12 : 0;
    accountPassword.value = "";
    $("#access-token").value = "";
    errorMessage.textContent = "";
    if (dialog.open) (token ? $("#access-token") : $("#account-username")).focus();
  }

  function enterWorkspace() {
    workspaceOpen = true;
    if (dialog.open) dialog.close();
    signOut.hidden = false;
    startConsole();
    $("#main").focus();
  }

  $("#workspace-label").textContent = "Cloud workspace";
  $("#connection-label").textContent = "Sign in required";
  dialog.addEventListener("cancel",event => event.preventDefault());
  sessionEvents?.addEventListener("message",() => {
    if (!accessToken) location.reload();
  });
  window.addEventListener("pageshow",event => { if (event.persisted) location.reload(); });

  async function submitAccess(event) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    const button = event.currentTarget.querySelector("button");
    for (const control of [button,modeButton,tokenButton]) control.disabled = true;
    errorMessage.textContent = "";
    if (mode === "token") accessToken = $("#access-token").value.trim();
    try {
      if (mode === "token") {
        state.settings = await api("/api/settings");
      } else {
        await post("/api/auth/" + mode,{username:$("#account-username").value,password:accountPassword.value});
        storedJob(null);
        sessionEvents?.postMessage("changed");
      }
      event.target.reset();
      enterWorkspace();
    } catch (error) {
      accessToken = "";
      errorMessage.textContent = error.message;
    } finally {
      busy = false;
      for (const control of [button,modeButton,tokenButton]) control.disabled = false;
    }
  }

  accountForm.addEventListener("submit",submitAccess);
  tokenForm.addEventListener("submit",submitAccess);
  modeButton.addEventListener("click",() => setMode(mode === "signup" ? "login" : "signup"));
  tokenButton.addEventListener("click",() => setMode(mode === "token" ? "login" : "token"));
  signOut.addEventListener("click",async () => {
    signOut.disabled = true;
    try {
      if (!accessToken) {
        await post("/api/auth/logout",{});
        sessionEvents?.postMessage("changed");
      }
      storedJob(null);
      location.hash = "";
      location.reload();
    } catch (error) {
      $("#announcement").textContent = "Sign-out failed. " + error.message;
      signOut.disabled = false;
    }
  });

  if (apiOrigin === location.origin) {
    try {
      visitorAccounts = (await api("/api/auth/methods")).accounts === true;
      if (visitorAccounts) {
        state.settings = await api("/api/settings");
        enterWorkspace();
        return;
      }
    } catch (error) {
      if (error.status !== 401) $("#connection-label").textContent = "Account service unavailable";
    }
  }
  $("#access-options").hidden = !visitorAccounts;
  setMode(visitorAccounts ? "login" : "token");
  dialog.showModal();
}

if (apiOrigin) {
  startCloudConsole();
} else {
  startConsole();
}
