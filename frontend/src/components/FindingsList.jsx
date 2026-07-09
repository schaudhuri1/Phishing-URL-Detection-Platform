export default function FindingsList({ findings }) {
  if (!findings || findings.length === 0) {
    return (
      <div className="no-findings">
        <CheckIcon /> No suspicious URL characteristics detected by heuristic analysis.
      </div>
    );
  }

  return (
    <div>
      {findings.map((f) => (
        <div className="finding" key={f.id}>
          <span className={`finding-dot ${f.severity}`} />
          <div>
            <span className="finding-tag">{f.id.replace(/_/g, ' ')}</span>
            <span className="finding-text">{f.message}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

function CheckIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}
