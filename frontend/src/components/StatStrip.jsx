export default function StatStrip({ stats }) {
  if (!stats) return null;
  const cards = [
    { key: 'critical', label: 'Critical' },
    { key: 'high', label: 'High' },
    { key: 'medium', label: 'Medium' },
    { key: 'low', label: 'Low' },
  ];

  return (
    <div className="stat-strip">
      {cards.map((c) => (
        <div className={`stat-card ${c.key}`} key={c.key}>
          <div className="num">{stats.bySeverity[c.key] || 0}</div>
          <div className="lbl">{c.label} Severity</div>
        </div>
      ))}
    </div>
  );
}
