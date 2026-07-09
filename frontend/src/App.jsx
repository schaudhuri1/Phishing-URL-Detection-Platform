import { useEffect, useState, useCallback } from 'react';
import ScanForm from './components/ScanForm.jsx';
import ResultsPanel from './components/ResultsPanel.jsx';
import ScanHistory from './components/ScanHistory.jsx';
import StatStrip from './components/StatStrip.jsx';
import { scanUrl, fetchScans, fetchStats, fetchHealth } from './api/client.js';

export default function App() {
  const [activeScan, setActiveScan] = useState(null);
  const [scans, setScans] = useState([]);
  const [stats, setStats] = useState(null);
  const [health, setHealth] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const [scanList, statData] = await Promise.all([fetchScans({ limit: 50 }), fetchStats()]);
      setScans(scanList);
      setStats(statData);
    } catch (err) {
      // Non-fatal: history/stats are supplementary to the main scan flow.
      console.error(err);
    }
  }, []);

  useEffect(() => {
    refresh();
    fetchHealth().then(setHealth).catch(() => setHealth(null));
  }, [refresh]);

  async function handleScan(url) {
    setIsLoading(true);
    setError(null);
    try {
      const scan = await scanUrl(url);
      setActiveScan(scan);
      await refresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setIsLoading(false);
    }
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand">
          <SentinelMark />
          <div className="brand-text">
            <h1>Sentinel</h1>
            <p>Phishing URL Detection Platform</p>
          </div>
        </div>
        <div className="header-status">
          <span className="status-pill">
            <span className={`status-dot ${health?.virusTotalConfigured ? 'on' : 'off'}`} />
            VirusTotal
          </span>
          <span className="status-pill">
            <span className={`status-dot ${health?.abuseIpdbConfigured ? 'on' : 'off'}`} />
            AbuseIPDB
          </span>
        </div>
      </header>

      <StatStrip stats={stats} />

      <div style={{ marginBottom: 20 }}>
        <ScanForm onScan={handleScan} isLoading={isLoading} />
        {error && <div className="form-error" style={{ marginTop: 12 }}>{error}</div>}
      </div>

      <div className="layout-grid">
        <ResultsPanel scan={activeScan} />
        <ScanHistory scans={scans} activeId={activeScan?.id} onSelect={setActiveScan} />
      </div>
    </div>
  );
}

function SentinelMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 34 34" fill="none">
      <path d="M17 2 4 7v9c0 8 5.5 13.6 13 16 7.5-2.4 13-8 13-16V7L17 2Z" fill="#10151d" stroke="#4f8cff" strokeWidth="1.4" />
      <path d="M12 17.5 15.5 21 22 13" stroke="#4f8cff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
