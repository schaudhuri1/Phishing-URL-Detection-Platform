export default function IntelCards({ virusTotal, abuseIpdb }) {
  return (
    <div>
      <div className="intel-card">
        <div className="intel-card-head">
          <h4>VirusTotal</h4>
          {virusTotal && virusTotal.available && virusTotal.permalink && (
            <a href={virusTotal.permalink} target="_blank" rel="noreferrer" style={{ fontSize: 11 }}>
              View on VT &rarr;
            </a>
          )}
        </div>
        {virusTotal && virusTotal.available ? (
          <>
            <p style={{ margin: '0 0 4px', fontSize: 13, color: 'var(--text-secondary)' }}>
              <strong style={{ color: '#ff4d4f' }}>{virusTotal.malicious}</strong> malicious &middot;{' '}
              <strong style={{ color: '#e8c547' }}>{virusTotal.suspicious}</strong> suspicious &middot;{' '}
              <strong style={{ color: '#33d6a0' }}>{virusTotal.harmless}</strong> harmless of {virusTotal.totalEngines} engines
            </p>
            {virusTotal.flaggedBy && virusTotal.flaggedBy.length > 0 && (
              <div className="engine-tags">
                {virusTotal.flaggedBy.slice(0, 8).map((f) => (
                  <span className="engine-tag" key={f.engine}>{f.engine}</span>
                ))}
              </div>
            )}
          </>
        ) : (
          <p className="intel-unavailable">
            {(virusTotal && virusTotal.reason) || 'No data available.'}
          </p>
        )}
      </div>

      <div className="intel-card">
        <div className="intel-card-head">
          <h4>AbuseIPDB</h4>
        </div>
        {abuseIpdb && abuseIpdb.available ? (
          <>
            <p style={{ margin: '0 0 4px', fontSize: 13, color: 'var(--text-secondary)' }}>
              <strong className="mono" style={{ color: 'var(--text-primary)' }}>{abuseIpdb.ipAddress}</strong>
              {' '}&middot; confidence score{' '}
              <strong style={{ color: abuseIpdb.abuseConfidenceScore >= 50 ? '#ff4d4f' : '#33d6a0' }}>
                {abuseIpdb.abuseConfidenceScore}/100
              </strong>
            </p>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--text-muted)' }}>
              {abuseIpdb.isp || 'Unknown ISP'} &middot; {abuseIpdb.countryCode || 'Unknown country'} &middot;{' '}
              {abuseIpdb.totalReports} community reports
              {abuseIpdb.isTor ? ' \u00b7 Tor exit node' : ''}
            </p>
          </>
        ) : (
          <p className="intel-unavailable">
            {(abuseIpdb && abuseIpdb.reason) || 'No data available.'}
          </p>
        )}
      </div>
    </div>
  );
}
