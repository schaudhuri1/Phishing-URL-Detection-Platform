import RiskGauge from './RiskGauge.jsx';
import ScoreBreakdown from './ScoreBreakdown.jsx';
import IocDetails from './IocDetails.jsx';
import FindingsList from './FindingsList.jsx';
import IntelCards from './IntelCards.jsx';
import { reportUrl } from '../api/client.js';

export default function ResultsPanel({ scan }) {
  if (!scan) {
    return (
      <div className="panel" style={{ minHeight: 420 }}>
        <div className="empty-state">
          <ShieldIcon />
          <p style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>No scan selected</p>
          <p>Submit a URL above, or select a past scan from the investigation history to view its findings here.</p>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="panel">
        <h2 className="panel-title">Risk Assessment</h2>
        <RiskGauge score={scan.risk.overallScore} severity={scan.risk.severity} />
        <ScoreBreakdown breakdown={scan.risk.breakdown} />
        <a href={reportUrl(scan.id)} target="_blank" rel="noreferrer" style={{ textDecoration: 'none' }}>
          <button className="report-btn">
            <DownloadIcon /> Generate Investigation Report (PDF)
          </button>
        </a>
      </div>

      <div className="panel">
        <h2 className="panel-title">Indicator of Compromise</h2>
        <IocDetails scan={scan} />
      </div>

      <div className="panel">
        <h2 className="panel-title">Threat Intelligence</h2>
        <IntelCards virusTotal={scan.virusTotal} abuseIpdb={scan.abuseIpdb} />
      </div>

      <div className="panel">
        <h2 className="panel-title">Heuristic Findings</h2>
        <FindingsList findings={scan.heuristics.findings} />
      </div>
    </div>
  );
}

function ShieldIcon() {
  return (
    <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6">
      <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" />
    </svg>
  );
}

function DownloadIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3v12" />
      <path d="m7 10 5 5 5-5" />
      <path d="M5 21h14" />
    </svg>
  );
}
