export default function ScanHistory({ scans, activeId, onSelect }) {
  if (!scans || scans.length === 0) {
    return (
      <div className="panel">
        <h2 className="panel-title">Scan History</h2>
        <p style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Scanned URLs will appear here for quick recall during an investigation.
        </p>
      </div>
    );
  }

  return (
    <div className="panel">
      <h2 className="panel-title">Scan History ({scans.length})</h2>
      <div className="history-list">
        {scans.map((s) => (
          <div
            key={s.id}
            className={`history-row ${s.id === activeId ? 'active' : ''}`}
            onClick={() => onSelect(s)}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => (e.key === 'Enter' ? onSelect(s) : null)}
          >
            <span className={`history-dot ${s.risk.severity}`} />
            <div className="history-main">
              <div className="url">{s.url.hostname}{s.url.path !== '/' ? s.url.path : ''}</div>
              <div className="time">{timeAgo(s.createdAt)}</div>
            </div>
            <span className={`history-score ${s.risk.severity}`}>{s.risk.overallScore}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function timeAgo(iso) {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.round(diffMs / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}
