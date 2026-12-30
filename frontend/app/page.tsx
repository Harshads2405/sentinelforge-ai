"use client";

import { FormEvent, useEffect, useState } from "react";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000/api/v1";
const API_ROOT = API.replace(/\/api\/v1\/?$/, "");
const isLocalApi = API_ROOT.includes("localhost") || API_ROOT.includes("127.0.0.1");
type Project = { id: string; name: string; organization_id: string };
type Incident = { id: string; title: string; severity: string; status: string; fingerprint: string };
type Evidence = { id: string; source_type: string; source_reference: string; content_hash: string; content: Record<string, unknown>; occurred_at: string };
type TimelineEntry = { id: string; event_type: string; source: string; summary: Record<string, unknown>; occurred_at: string };
type Note = { id: string; body: string; author_user_id: string; created_at: string };
type Repository = { id: string; url: string; status: string; last_commit_sha?: string; credentials_configured?: boolean };
type RemediationPlan = { id: string; title: string; summary: string; status: string; risk: string; confidence: number };
type AnalysisRun = { id: string; incident_id: string; status: string; provider: string; model: string; result?: Record<string, unknown>; error?: string; context_metadata?: Record<string, unknown> };
type RemediationProposal = { id: string; incident_id: string; status: string; base_commit_sha: string; patch_digest: string; candidate_paths: string[]; patch_diff: string; rationale: string; test_strategy: string; rollback_strategy: string; risk: string; confidence: number; approval_digest?: string | null };
type RemediationExecution = { id: string; proposal_id: string; status: string; command: string; exit_code?: number | null; stdout: string; stderr: string; workspace_metadata: Record<string, unknown> };
type RecoveryRun = { id: string; status: string; result?: Record<string, unknown>; idempotent_replay?: boolean };
type ReplayRun = { id: string; status: string; read_only: boolean; result?: Record<string, unknown>; idempotent_replay?: boolean };
type EvaluationResult = { id: string; status: string; summary: string; scores: Record<string, number> };
type AuthUser = { id: string; email: string; is_active?: boolean };

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

async function request(path: string, options: RequestInit = {}) {
  const response = await fetch(`${API}${path}`, { ...options, credentials: "include", headers: { "Content-Type": "application/json", ...(options.headers ?? {}) } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && typeof window !== "undefined") window.dispatchEvent(new Event("sentinelforge:session-expired"));
    throw new Error(body.detail ?? `Request failed (${response.status})`);
  }
  return body;
}

export default function Home() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [organization, setOrganization] = useState("");
  const [token, setToken] = useState("");
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [projects, setProjects] = useState<Project[]>([]);
  const [project, setProject] = useState<Project | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [message, setMessage] = useState("");
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [timeline, setTimeline] = useState<TimelineEntry[]>([]);
  const [notes, setNotes] = useState<Note[]>([]);
  const [noteBody, setNoteBody] = useState("");
  const [investigatedIncidentId, setInvestigatedIncidentId] = useState("");
  const [evidenceSource, setEvidenceSource] = useState("manual");
  const [evidenceReference, setEvidenceReference] = useState("");
  const [evidenceContent, setEvidenceContent] = useState("");
  const [assigneeId, setAssigneeId] = useState("");
  const [repositories, setRepositories] = useState<Repository[]>([]);
  const [plans, setPlans] = useState<RemediationPlan[]>([]);
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [planTitle, setPlanTitle] = useState("");
  const [planSummary, setPlanSummary] = useState("");
  const [analysisRun, setAnalysisRun] = useState<AnalysisRun | null>(null);
  const [proposal, setProposal] = useState<RemediationProposal | null>(null);
  const [execution, setExecution] = useState<RemediationExecution | null>(null);
  const [recoveryRun, setRecoveryRun] = useState<RecoveryRun | null>(null);
  const [replayRun, setReplayRun] = useState<ReplayRun | null>(null);
  const [evaluation, setEvaluation] = useState<EvaluationResult | null>(null);
  const [executionProfile, setExecutionProfile] = useState("python_compile");
  const [busy, setBusy] = useState(false);
  const authHeaders: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const analysisCitations = stringList(analysisRun?.result?.source_citations);
  const ragStatus = String(analysisRun?.context_metadata?.rag_status ?? "unknown");
  const knowledgeCount = Number(analysisRun?.context_metadata?.knowledge_count ?? 0);

  async function hydrateSession(accessToken: string) {
    const profile = await request("/auth/me", { headers: { Authorization: `Bearer ${accessToken}` } });
    setCurrentUser(profile);
    await loadProjects(accessToken);
  }

  async function loadProjects(accessToken = token) {
    const result = await request("/projects", { headers: { Authorization: `Bearer ${accessToken}` } });
    setProjects(result.projects);
    if (!project && result.projects[0]) setProject(result.projects[0]);
  }
  async function loadIncidents(selected = project) {
    if (!selected) return;
    const result = await request(`/projects/${selected.id}/incidents`, { headers: authHeaders });
    setIncidents(result.incidents);
  }
  async function loadRepositories(selected = project) {
    if (!selected) return;
    const result = await request(`/projects/${selected.id}/repositories`, { headers: authHeaders });
    setRepositories(result.repositories);
  }
  async function loadInvestigation(incidentId: string) {
    setInvestigatedIncidentId(incidentId);
    setAnalysisRun(null); setProposal(null); setExecution(null); setRecoveryRun(null); setReplayRun(null); setEvaluation(null);
    const [evidenceResult, timelineResult, notesResult] = await Promise.all([
      request(`/incidents/${incidentId}/evidence`, { headers: authHeaders }),
      request(`/incidents/${incidentId}/timeline`, { headers: authHeaders }),
      request(`/incidents/${incidentId}/notes`, { headers: authHeaders }),
    ]);
    setEvidence(evidenceResult.evidence); setTimeline(timelineResult.entries); setNotes(notesResult.notes);
    const [plansResult] = await Promise.all([request(`/incidents/${incidentId}/remediation-plans`, { headers: authHeaders })]);
    setPlans(plansResult.plans);
  }
  useEffect(() => { if (project && token) { loadIncidents(project).catch((error) => setMessage(error.message)); loadRepositories(project).catch((error) => setMessage(error.message)); } }, [project, token]);
  useEffect(() => {
    const expireSession = () => { setToken(""); setCurrentUser(null); setProjects([]); setProject(null); setMessage("Your session expired. Sign in again to continue."); };
    window.addEventListener("sentinelforge:session-expired", expireSession);
    request("/auth/refresh", { method: "POST" }).then(async (result) => { setToken(result.access_token); await hydrateSession(result.access_token); }).catch(() => undefined);
    return () => window.removeEventListener("sentinelforge:session-expired", expireSession);
  }, []);

  async function authenticate(path: string, event: FormEvent) {
    event.preventDefault(); setBusy(true); setMessage("");
    try {
      const result = await request(path, { method: "POST", body: JSON.stringify(path.endsWith("register") ? { email, password, organization_name: organization } : { email, password }) });
      setToken(result.access_token); await hydrateSession(result.access_token); setMessage(authMode === "register" ? "Workspace created successfully." : "Signed in successfully.");
    } catch (error) { setMessage(error instanceof Error ? error.message : "Authentication failed"); }
    finally { setBusy(false); }
  }
  async function logout() {
    setBusy(true);
    try { await request("/auth/logout", { method: "POST" }); }
    catch { /* The local session is cleared even if the cookie is already expired. */ }
    finally { setToken(""); setCurrentUser(null); setProjects([]); setProject(null); setIncidents([]); setInvestigatedIncidentId(""); setBusy(false); setMessage("You have been signed out."); }
  }
  async function createProject(event: FormEvent) {
    event.preventDefault(); setBusy(true);
    try { const created = await request("/projects", { method: "POST", headers: authHeaders, body: JSON.stringify({ name: "Demo Commerce" }) }); setProjects((items) => [created, ...items]); setProject(created); setMessage("Project created."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Project creation failed"); }
    finally { setBusy(false); }
  }
  async function triggerIncident() {
    if (!project) return; setBusy(true);
    try { await request(`/projects/${project.id}/events/logs`, { method: "POST", headers: authHeaders, body: JSON.stringify({ severity: "error", deduplication_key: `checkout-db-${Date.now()}`, correlation_id: `demo-${Date.now()}`, payload: { message: "Database connection pool exhausted", source: "demo-commerce" } }) }); await loadIncidents(); setMessage("Failure telemetry ingested and incident refreshed."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Telemetry ingestion failed"); }
    finally { setBusy(false); }
  }
  async function updateIncident(id: string, status: string) {
    try { await request(`/incidents/${id}/status`, { method: "PATCH", headers: authHeaders, body: JSON.stringify({ status }) }); await loadIncidents(); setMessage(`Incident marked ${status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Incident update failed"); }
  }
  async function addNote(incidentId: string) {
    if (!noteBody.trim()) return;
    try { await request(`/incidents/${incidentId}/notes`, { method: "POST", headers: authHeaders, body: JSON.stringify({ body: noteBody }) }); setNoteBody(""); await loadInvestigation(incidentId); setMessage("Investigation note added."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Note creation failed"); }
  }
  async function addEvidence() {
    if (!investigatedIncidentId || !evidenceReference.trim() || !evidenceContent.trim()) return;
    try { await request(`/incidents/${investigatedIncidentId}/evidence`, { method: "POST", headers: authHeaders, body: JSON.stringify({ source_type: evidenceSource, source_reference: evidenceReference, content: { message: evidenceContent } }) }); setEvidenceReference(""); setEvidenceContent(""); await loadInvestigation(investigatedIncidentId); setMessage("Evidence added and redacted before storage."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Evidence creation failed"); }
  }
  async function assignIncident() {
    if (!investigatedIncidentId || !assigneeId.trim()) return;
    try { await request(`/incidents/${investigatedIncidentId}/assignment`, { method: "PATCH", headers: authHeaders, body: JSON.stringify({ assignee_user_id: assigneeId, status: "assigned" }) }); setMessage("Incident assignment updated."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Assignment update failed"); }
  }
  async function connectRepository() {
    if (!project || !repositoryUrl.trim()) return;
    try { const result = await request(`/projects/${project.id}/repositories`, { method: "POST", headers: authHeaders, body: JSON.stringify({ url: repositoryUrl }) }); setRepositories((items) => [result, ...items]); setRepositoryUrl(""); setMessage("Repository connected."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Repository connection failed"); }
  }
  async function syncRepository(repositoryId: string) {
    try { const result = await request(`/repositories/${repositoryId}/sync`, { method: "POST", headers: authHeaders }); setRepositories((items) => items.map((item) => item.id === repositoryId ? { ...item, status: result.status, last_commit_sha: result.commit_sha } : item)); setMessage(`Repository sync ${result.status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Repository sync failed"); }
  }
  async function createPlan() {
    if (!investigatedIncidentId || !planTitle.trim() || !planSummary.trim()) return;
    try { const result = await request(`/incidents/${investigatedIncidentId}/remediation-plans`, { method: "POST", headers: authHeaders, body: JSON.stringify({ title: planTitle, summary: planSummary, risk: "medium", test_strategy: "Run the affected service test suite", rollback_strategy: "Revert the approved change", confidence: 0.7, evidence_ids: evidence.map((item) => item.id) }) }); setPlans((items) => [result, ...items]); setPlanTitle(""); setPlanSummary(""); setMessage("Remediation plan created for review."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Plan creation failed"); }
  }
  async function updatePlanStatus(planId: string, status: string) {
    try { const result = await request(`/remediation-plans/${planId}/status`, { method: "PATCH", headers: authHeaders, body: JSON.stringify({ status }) }); setPlans((items) => items.map((item) => item.id === planId ? { ...item, status: result.status } : item)); setMessage(`Plan ${status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Plan status update failed"); }
  }
  async function pollAnalysis(runId: string) {
    for (let attempt = 0; attempt < 120; attempt += 1) {
      const result = await request(`/analysis-runs/${runId}`, { headers: authHeaders });
      setAnalysisRun(result);
      if (result.status === "completed") {
        const citationCount = stringList(result.result?.source_citations).length;
        setMessage(citationCount > 0 ? `Incident analysis completed with ${citationCount} verified citation${citationCount === 1 ? "" : "s"}.` : "Incident analysis completed without retrieved source citations.");
        return;
      }
      if (result.status === "failed") { setMessage(result.error ?? "Incident analysis failed."); return; }
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
    setMessage("Analysis is still running. You can remain on this page and try again shortly.");
  }
  async function analyzeIncident() {
    if (!investigatedIncidentId) return;
    setBusy(true);
    try { const result = await request(`/incidents/${investigatedIncidentId}/remediation/analyze/async`, { method: "POST", headers: authHeaders }); setAnalysisRun(result); setProposal(null); setExecution(null); setMessage("Incident analysis queued. Ollama is processing it in the background."); await pollAnalysis(result.id); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Incident analysis failed"); }
    finally { setBusy(false); }
  }
  async function generateProposal() {
    if (!analysisRun) return;
    setBusy(true);
    try { const created = await request(`/analysis-runs/${analysisRun.id}/proposal`, { method: "POST", headers: authHeaders }); const detail = await request(`/remediation-proposals/${created.id}`, { headers: authHeaders }); setProposal(detail); setMessage("Commit-bound remediation proposal created."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Proposal generation failed"); }
    finally { setBusy(false); }
  }
  async function updateProposalStatus(status: string) {
    if (!proposal) return;
    try { await request(`/remediation-proposals/${proposal.id}/status`, { method: "PATCH", headers: authHeaders, body: JSON.stringify({ status }) }); const detail = await request(`/remediation-proposals/${proposal.id}`, { headers: authHeaders }); setProposal(detail); setMessage(`Proposal ${status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Proposal approval failed"); }
  }
  async function executeProposal() {
    if (!proposal) return;
    setBusy(true);
    try { const result = await request(`/remediation-proposals/${proposal.id}/execute`, { method: "POST", headers: authHeaders, body: JSON.stringify({ test_profile: executionProfile, timeout_seconds: 300 }) }); setExecution(result); setMessage(`Validation ${result.status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Validation execution failed"); }
    finally { setBusy(false); }
  }
  async function verifyRecovery() {
    if (!investigatedIncidentId || !execution || execution.status !== "passed") return;
    setBusy(true);
    try { const result = await request(`/incidents/${investigatedIncidentId}/recovery/verify`, { method: "POST", headers: authHeaders, body: JSON.stringify({ execution_id: execution.id, idempotency_key: `ui-recovery-${execution.id}` }) }); setRecoveryRun(result); setMessage(`Recovery verification ${result.status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Recovery verification failed"); }
    finally { setBusy(false); }
  }
  async function runReplay() {
    if (!investigatedIncidentId) return;
    setBusy(true);
    try { const result = await request(`/incidents/${investigatedIncidentId}/replay`, { method: "POST", headers: authHeaders, body: JSON.stringify({ idempotency_key: `ui-replay-${investigatedIncidentId}` }) }); setReplayRun(result); setMessage(`Read-only replay ${result.status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Replay failed"); }
    finally { setBusy(false); }
  }
  async function evaluateRecovery() {
    if (!recoveryRun || !replayRun) return;
    setBusy(true);
    try { const result = await request(`/recovery-runs/${recoveryRun.id}/evaluate`, { method: "POST", headers: authHeaders, body: JSON.stringify({ replay_run_id: replayRun.id, status: "accepted", summary: "Validation and read-only replay passed in the control plane.", scores: { recovery: 1, replay: 1 } }) }); setEvaluation(result); setMessage(`Recovery evaluation ${result.status}.`); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Recovery evaluation failed"); }
    finally { setBusy(false); }
  }
  async function finalizeRecovery() {
    if (!investigatedIncidentId || !recoveryRun || evaluation?.status !== "accepted") return;
    setBusy(true);
    try { await request(`/incidents/${investigatedIncidentId}/recovery/finalize`, { method: "POST", headers: authHeaders, body: JSON.stringify({ recovery_run_id: recoveryRun.id }) }); await loadIncidents(); await loadInvestigation(investigatedIncidentId); setMessage("Recovery finalized and incident resolved."); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Recovery finalization failed"); }
    finally { setBusy(false); }
  }

  return <main className="shell">
    <header className="topbar"><div className="brand-lockup"><div className="brand-mark">SF</div><div><span className="eyebrow">SENTINELFORGE AI</span><h1>Engineering reliability, with evidence.</h1><p className="topbar-subtitle">Operational control plane for engineering teams</p></div></div><div className="session-bar">{token && currentUser ? <div className="session-identity"><span className="session-status" /> <span>{currentUser.email}</span></div> : <span className="badge">SECURE ACCESS</span>}{token ? <button className="button-quiet" onClick={logout} disabled={busy}>Sign out</button> : <a className="button-quiet" href="#auth">Sign in</a>}</div></header>
    <nav className="main-nav" aria-label="Primary navigation"><a className="active" href="#overview">Overview</a><a href="#guide">How to use</a><a href="#projects">Projects</a><a href="#incidents">Incidents</a><a href="#investigation">Investigation</a><a href={`${API_ROOT}/docs`} target="_blank" rel="noreferrer">API Docs ↗</a></nav>
    <section id="overview" className="hero"><div><p className="eyebrow">INDUSTRY-TRACK CONTROL PLANE</p><h2>Detect, investigate, and recover with evidence.</h2><p className="muted light">A connected workspace for engineering teams. Follow the guided workflow below to create your first incident safely.</p><div className="hero-actions"><a className="hero-link" href="#guide">Start the guided workflow <span>↓</span></a><a className="hero-link subtle" href="#incidents">Open incident queue <span>→</span></a></div></div><div className="hero-mark"><span>SF</span></div></section>
    <section id="guide" className="card guide-card"><div className="section-head"><div><p className="eyebrow">OPERATOR GUIDE</p><h3>How to use SentinelForge</h3><p className="muted">Use this sequence for a normal incident response. Every step is saved to PostgreSQL and included in the audit trail.</p></div><span className="badge">5-STEP WORKFLOW</span></div><div className="workflow-steps"><a href="#projects"><span>01</span><strong>Choose a project</strong><small>Select an existing workspace or create one.</small></a><a href="#incidents"><span>02</span><strong>Create an incident</strong><small>Use demo telemetry or connect your service.</small></a><a href="#investigation"><span>03</span><strong>Investigate with evidence</strong><small>Add evidence, notes, and an assignee.</small></a><a href="#investigation"><span>04</span><strong>Review remediation</strong><small>Create a plan and require approval.</small></a><a href="#investigation"><span>05</span><strong>Validate and recover</strong><small>Run validation, replay, evaluate, and resolve.</small></a></div><details className="guide-details"><summary>Read the operator rules before using production data</summary><ul><li>Start with a project before creating telemetry or incidents.</li><li>Use <strong>Investigate</strong> to load the timeline, evidence, notes, and remediation controls for one incident.</li><li>Evidence is immutable after storage; include a clear source reference.</li><li>Approval is required before any remediation validation can run.</li><li>Recovery is complete only after validation, read-only replay, evaluation, and finalization.</li></ul></details></section>
    {!token ? <section id="auth" className="card auth-card"><div className="auth-copy"><p className="eyebrow">SECURE ACCESS</p><h3>{authMode === "login" ? "Sign in to your workspace" : "Create your workspace"}</h3><p className="muted">Access incidents, evidence, approvals, and recovery controls from one audited workspace.</p></div><div className="auth-tabs"><button className={authMode === "login" ? "selected" : ""} type="button" onClick={() => setAuthMode("login")}>Sign in</button><button className={authMode === "register" ? "selected" : ""} type="button" onClick={() => setAuthMode("register")}>Create account</button></div><form onSubmit={(event) => authenticate(authMode === "register" ? "/auth/register" : "/auth/login", event)}><label>Email<input aria-label="Email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" type="email" required /></label><label>Password<input aria-label="Password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="12+ characters" type="password" required /></label>{authMode === "register" && <label>Organization<input aria-label="Organization" value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder="Your engineering organization" required /></label>}<button className="primary-action" disabled={busy}>{busy ? "Working…" : authMode === "login" ? "Sign in to SentinelForge" : "Create secure workspace"}</button></form><p className="auth-footnote">Protected by expiring access tokens, refresh rotation, and audited access.</p></section> : <>
      <section className="grid"><article className="card"><p className="label">Projects</p><strong>{projects.length}</strong><p className="muted">PostgreSQL-backed workspaces</p></article><article className="card"><p className="label">Incidents</p><strong>{incidents.length}</strong><p className="muted">Current project incidents</p></article><article className="card"><p className="label">Security</p><strong>RBAC</strong><p className="muted">Audited project access</p></article></section>
      <section id="projects" className="card workspace"><div><p className="eyebrow">STEP 1 · PROJECTS</p><h3>{project?.name ?? "No project selected"}</h3><p className="section-help">Select the workspace you are operating in. Create a project if this is your first run.</p><select aria-label="Project" value={project?.id ?? ""} onChange={(e) => setProject(projects.find((item) => item.id === e.target.value) ?? null)}><option value="">Select project</option>{projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></div><div className="actions"><button onClick={createProject} disabled={busy}>Create project</button><button onClick={triggerIncident} disabled={busy || !project}>Create demo incident</button></div></section>
      <section className="card repository-panel"><div className="section-head"><div><p className="eyebrow">REPOSITORIES</p><h3>Repository intelligence</h3></div><span className="badge">READ-ONLY SYNC</span></div><div className="actions"><input aria-label="Repository URL" value={repositoryUrl} onChange={(e) => setRepositoryUrl(e.target.value)} placeholder="https://github.com/org/repository.git" /><button disabled={!repositoryUrl.trim() || !project} onClick={connectRepository}>Connect repository</button></div>{repositories.map((repository) => <div className="investigation-row" key={repository.id}><span><strong>{repository.url}</strong><small>{repository.status} {repository.last_commit_sha ? `· ${repository.last_commit_sha.slice(0, 8)}` : ""}</small></span><button onClick={() => syncRepository(repository.id)}>Sync</button></div>)}</section>
      <section id="incidents" className="card"><div className="section-head"><div><p className="eyebrow">STEP 2 · INCIDENTS</p><h3>Operational signal</h3><p className="section-help">Create or select a failure signal, then use <strong>Investigate</strong> to open the response workspace.</p></div><span className="badge">LIVE API</span></div>{incidents.length === 0 ? <p className="muted">No incidents for this project yet. Create the demo incident above to begin.</p> : <div className="incident-list">{incidents.map((incident) => <div className="incident" key={incident.id}><div><strong>{incident.title}</strong><p className="muted">{incident.severity} · {incident.status}</p></div><div className="actions"><button onClick={() => { loadInvestigation(incident.id); document.getElementById("investigation")?.scrollIntoView({ behavior: "smooth" }); }}>Investigate</button><select aria-label={`Status for ${incident.title}`} value={incident.status} onChange={(e) => updateIncident(incident.id, e.target.value)}><option>open</option><option>investigating</option><option>resolved</option><option>reopened</option></select></div></div>)}</div>}</section>
      <section id="investigation" className="grid"><article className="card"><p className="eyebrow">TIMELINE</p>{timeline.length === 0 ? <p className="muted">Select Investigate on an incident.</p> : timeline.map((entry) => <div className="investigation-row" key={`${entry.source}-${entry.id}`}><strong>{entry.event_type}</strong><span className="muted">{new Date(entry.occurred_at).toLocaleString()}</span></div>)}</article><article className="card"><p className="eyebrow">EVIDENCE</p>{evidence.length === 0 ? <p className="muted">No evidence selected.</p> : evidence.map((item) => <div className="investigation-row" key={item.id}><strong>{item.source_reference}</strong><span className="muted">{item.content_hash.slice(0, 12)}…</span></div>)}<input aria-label="Evidence source" value={evidenceSource} onChange={(e) => setEvidenceSource(e.target.value)} placeholder="Source type" /><input aria-label="Evidence reference" value={evidenceReference} onChange={(e) => setEvidenceReference(e.target.value)} placeholder="Source reference" /><textarea aria-label="Evidence content" value={evidenceContent} onChange={(e) => setEvidenceContent(e.target.value)} placeholder="Evidence summary" /><button disabled={!investigatedIncidentId || !evidenceReference.trim() || !evidenceContent.trim()} onClick={addEvidence}>Add evidence</button></article><article className="card"><p className="eyebrow">NOTES & ASSIGNMENT</p>{notes.map((note) => <div className="investigation-row" key={note.id}><span>{note.body}</span></div>)}<textarea aria-label="Investigation note" value={noteBody} onChange={(e) => setNoteBody(e.target.value)} placeholder="Add an investigation note" /><button disabled={!noteBody.trim() || !investigatedIncidentId} onClick={() => addNote(investigatedIncidentId)}>Add note</button><input aria-label="Assignee user ID" value={assigneeId} onChange={(e) => setAssigneeId(e.target.value)} placeholder="Assignee user UUID (admin)" /><button disabled={!assigneeId.trim() || !investigatedIncidentId} onClick={assignIncident}>Assign incident</button></article></section>
      <section className="card"><div className="section-head"><div><p className="eyebrow">REMEDIATION PLANS</p><h3>Evidence-backed change proposals</h3></div><span className="badge">APPROVAL REQUIRED</span></div>{plans.length === 0 ? <p className="muted">Select Investigate to load plans for an incident.</p> : plans.map((plan) => <div className="investigation-row" key={plan.id}><span><strong>{plan.title}</strong><small>{plan.status} · {plan.risk} risk · {Math.round(plan.confidence * 100)}% confidence</small></span><select aria-label={`Plan status for ${plan.title}`} value={plan.status} onChange={(e) => updatePlanStatus(plan.id, e.target.value)}><option>draft</option><option>review</option><option>approved</option><option>rejected</option><option>superseded</option></select></div>)}<div className="plan-form"><input aria-label="Remediation plan title" value={planTitle} onChange={(e) => setPlanTitle(e.target.value)} placeholder="Plan title" /><textarea aria-label="Remediation plan summary" value={planSummary} onChange={(e) => setPlanSummary(e.target.value)} placeholder="Proposed change summary" /><button disabled={!investigatedIncidentId || !planTitle.trim() || !planSummary.trim()} onClick={createPlan}>Create plan for review</button></div></section>
      <section className="card remediation-intelligence"><div className="section-head"><div><p className="eyebrow">AI REMEDIATION</p><h3>Analyze, review, validate</h3></div><span className="badge">APPROVAL-BOUND</span></div><div className="actions"><button disabled={!investigatedIncidentId || busy} onClick={analyzeIncident}>Analyze selected incident</button>{analysisRun && analysisRun.status === "completed" && <button disabled={busy || Boolean(proposal)} onClick={generateProposal}>Generate commit-bound proposal</button>}</div>{analysisRun && <div className="analysis-summary"><small>{analysisRun.status} · {analysisRun.provider} · {analysisRun.model}</small><div className="rag-status"><span>Grounding: <strong>{ragStatus}</strong></span><span>{knowledgeCount} retrieved source{knowledgeCount === 1 ? "" : "s"}</span></div>{analysisRun.status !== "completed" && !analysisRun.error && <p className="muted">Analysis is running in the background. This page will poll for the result.</p>}{analysisRun.error && <p className="muted">{analysisRun.error}</p>}<strong>{String(analysisRun.result?.summary ?? (analysisRun.status === "completed" ? "Analysis completed" : "Waiting for Ollama"))}</strong><p className="muted">{String(analysisRun.result?.root_cause ?? "The final summary and citations will appear when processing completes.")}</p>{analysisCitations.length > 0 ? <div className="citation-list"><small>SOURCE CITATIONS</small><p>{analysisCitations.map((citation) => <code key={citation}>{citation}</code>)}</p></div> : analysisRun.status === "completed" && <div className="citation-empty">No retrieved source citations were available for this analysis.</div>}</div>}{proposal && <div className="proposal-review"><div className="investigation-row"><span><strong>Proposal {proposal.status}</strong><small>Base commit {proposal.base_commit_sha.slice(0, 12)} · {Math.round(proposal.confidence * 100)}% confidence · {proposal.risk} risk</small></span><div className="actions">{proposal.status === "draft" && <button onClick={() => updateProposalStatus("review")}>Submit for review</button>}{proposal.status === "review" && <><button onClick={() => updateProposalStatus("approved")}>Approve</button><button onClick={() => updateProposalStatus("rejected")}>Reject</button></>}{proposal.status === "approved" && <><select aria-label="Validation profile" value={executionProfile} onChange={(e) => setExecutionProfile(e.target.value)}><option value="python_compile">Python compile</option><option value="python_pytest">Python tests</option><option value="node_test">Node tests</option></select><button disabled={busy} onClick={executeProposal}>Run validation</button></>}</div></div><p><strong>Candidate files:</strong> {proposal.candidate_paths.join(", ")}</p><p className="muted">{proposal.rationale}</p><pre className="diff-view">{proposal.patch_diff}</pre><div className="strategy-grid"><div><small>TEST STRATEGY</small><p>{proposal.test_strategy}</p></div><div><small>ROLLBACK STRATEGY</small><p>{proposal.rollback_strategy}</p></div></div></div>}{execution && <div className={`execution-result ${execution.status}`}><strong>Validation {execution.status}</strong><small>{execution.command} · exit code {execution.exit_code ?? "timeout"}</small><pre>{execution.stdout || execution.stderr || "No output"}</pre></div>}</section>
      <section className="card recovery-panel"><div className="section-head"><div><p className="eyebrow">RECOVERY CONTROL</p><h3>Verify, replay, and finalize</h3></div><span className="badge">READ-ONLY REPLAY</span></div><p className="muted">Recovery requires a passed isolated validation, then a read-only replay and reviewer evaluation before resolution.</p><div className="actions"><button disabled={!execution || execution.status !== "passed" || busy} onClick={verifyRecovery}>Verify recovery</button><button disabled={!investigatedIncidentId || busy} onClick={runReplay}>Run read-only replay</button><button disabled={!recoveryRun || !replayRun || busy} onClick={evaluateRecovery}>Accept evaluation</button><button disabled={evaluation?.status !== "accepted" || busy} onClick={finalizeRecovery}>Finalize and resolve</button></div><div className="recovery-states"><span>Validation: <strong>{execution?.status ?? "pending"}</strong></span><span>Recovery: <strong>{recoveryRun?.status ?? "pending"}</strong></span><span>Replay: <strong>{replayRun?.status ?? "pending"}</strong></span><span>Evaluation: <strong>{evaluation?.status ?? "pending"}</strong></span></div>{evaluation && <p className="notice">{evaluation.summary}</p>}</section>
    </>}
    {message && <p className="notice" role="status">{message}</p>}<footer>SentinelForge AI <span>•</span> {isLocalApi ? "Local development mode" : "Hosted staging environment"}</footer>
  </main>;
}
