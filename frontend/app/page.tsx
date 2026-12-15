const cards = [
  [
    "Platform status",
    "Foundation online",
    "Ready for project registration",
  ],
  [
    "Incidents",
    "0 active",
    "Telemetry pipeline not connected yet",
  ],
  [
    "AI runtime",
    "Local model gateway",
    "Ollama is optional during setup",
  ],
];

export default function Home() {
  return (
    <main className="shell">
      {/* Header */}
      <header className="topbar">
        <div>
          <span className="eyebrow">SENTINELFORGE AI</span>
          <h1>Engineering reliability, with evidence.</h1>
        </div>

        <span className="badge">DAY 1 FOUNDATION</span>
      </header>

      {/* Hero Section */}
      <section className="hero">
        <div>
          <p className="eyebrow">CONTROL PLANE</p>

          <h2>Welcome to your reliability workspace.</h2>

          <p className="muted light">
            The local platform foundation is ready. Incidents, code
            intelligence, evaluations, approvals, and replay workflows
            will land here.
          </p>

          <button>Register a project</button>
        </div>

        <div className="hero-mark">
          <span>SF</span>
        </div>
      </section>

      {/* Platform Status Cards */}
      <section className="grid">
        {cards.map(([title, value, detail]) => (
          <article className="card" key={title}>
            <p className="label">{title}</p>
            <strong>{value}</strong>
            <p className="muted">{detail}</p>
          </article>
        ))}
      </section>

      {/* Foundation Checklist */}
      <section className="card checklist">
        <div>
          <p className="eyebrow">NEXT UP</p>
          <h3>Day 1 foundation checklist</h3>
        </div>

        <ul>
          <li className="done">Frontend shell created</li>
          <li className="done">Backend health API available</li>
          <li className="done">Local service configuration defined</li>
          <li>Project registration and authentication</li>
          <li>Demo application telemetry</li>
        </ul>
      </section>

      {/* Footer */}
      <footer>
        SentinelForge AI <span>•</span> Local development mode
      </footer>
    </main>
  );
}