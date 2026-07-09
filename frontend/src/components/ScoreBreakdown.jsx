const SEVERITY_COLOR = {
  critical: '#ff4d4f',
  high: '#f2843b',
  medium: '#e8c547',
  low: '#33d6a0',
};

function colorFor(score) {
  if (score === null || score === undefined) return '#3a4351';
  if (score >= 75) return SEVERITY_COLOR.critical;
  if (score >= 50) return SEVERITY_COLOR.high;
  if (score >= 25) return SEVERITY_COLOR.medium;
  return SEVERITY_COLOR.low;
}

export default function ScoreBreakdown({ breakdown }) {
  const rows = [
    { label: 'VirusTotal', value: breakdown.virusTotal },
    { label: 'AbuseIPDB', value: breakdown.abuseIpdb },
    { label: 'Heuristics', value: breakdown.heuristics },
  ];

  return (
    <div style={{ marginTop: 18 }}>
      {rows.map((r) => (
        <div className="score-row" key={r.label}>
          <span className="label">{r.label}</span>
          <div className="bar-track">
            <div
              className="bar-fill"
              style={{
                width: `${r.value ?? 0}%`,
                background: colorFor(r.value),
                opacity: r.value === null ? 0.3 : 1,
              }}
            />
          </div>
          <span className="value">{r.value === null ? 'n/a' : `${r.value}`}</span>
        </div>
      ))}
    </div>
  );
}
