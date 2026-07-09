const SEVERITY_COLOR = {
  critical: '#ff4d4f',
  high: '#f2843b',
  medium: '#e8c547',
  low: '#33d6a0',
};

export default function RiskGauge({ score, severity }) {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  // Gauge sweeps 270 degrees (like a SOC dial), leaving a gap at the bottom.
  const sweepFraction = 0.75;
  const dashTotal = circumference * sweepFraction;
  const dashOffset = dashTotal * (1 - score / 100);
  const color = SEVERITY_COLOR[severity] || SEVERITY_COLOR.low;

  return (
    <div className="gauge-wrap">
      <svg width="140" height="140" viewBox="0 0 140 140" style={{ transform: 'rotate(135deg)' }}>
        <circle
          cx="70" cy="70" r={radius}
          fill="none"
          stroke="#1a212b"
          strokeWidth="10"
          strokeDasharray={`${dashTotal} ${circumference}`}
          strokeLinecap="round"
        />
        <circle
          cx="70" cy="70" r={radius}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeDasharray={`${dashTotal} ${circumference}`}
          strokeDashoffset={dashOffset}
          strokeLinecap="round"
          style={{ transition: 'stroke-dashoffset 0.6s ease, stroke 0.3s ease' }}
        />
        <text
          x="70" y="70"
          textAnchor="middle"
          dominantBaseline="central"
          fill={color}
          fontSize="30"
          fontWeight="700"
          fontFamily="'JetBrains Mono', monospace"
          style={{ transform: 'rotate(-135deg)', transformOrigin: '70px 70px' }}
        >
          {score}
        </text>
      </svg>
      <div>
        <span className={`severity-badge ${severity}`}>
          <DotIcon /> {severity}
        </span>
        <div style={{ marginTop: 10, fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.5 }}>
          Blended score from threat-intel<br />consensus and URL heuristics.
        </div>
      </div>
    </div>
  );
}

function DotIcon() {
  return (
    <svg width="7" height="7" viewBox="0 0 7 7">
      <circle cx="3.5" cy="3.5" r="3.5" fill="currentColor" />
    </svg>
  );
}
