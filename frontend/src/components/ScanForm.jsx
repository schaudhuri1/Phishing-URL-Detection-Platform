import { useState } from 'react';

export default function ScanForm({ onScan, isLoading }) {
  const [value, setValue] = useState('');
  const [localError, setLocalError] = useState(null);

  function handleSubmit(e) {
    e.preventDefault();
    if (!value.trim()) {
      setLocalError('Enter a URL to analyse.');
      return;
    }
    setLocalError(null);
    onScan(value.trim());
  }

  return (
    <div className="panel">
      <h2 className="panel-title">Submit URL for Analysis</h2>
      <form className="scan-form" onSubmit={handleSubmit}>
        <input
          className="scan-input mono"
          type="text"
          placeholder="e.g. http://secure-paypal-login.verify-account.xyz/signin"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
        />
        <button className="scan-btn" type="submit" disabled={isLoading}>
          {isLoading ? <span className="spinner" /> : <ScanIcon />}
          {isLoading ? 'Scanning' : 'Analyse'}
        </button>
      </form>
      <p className="form-hint">
        Checks heuristic URL characteristics, VirusTotal engine consensus, and AbuseIPDB IP reputation.
      </p>
      {localError && <div className="form-error">{localError}</div>}
    </div>
  );
}

function ScanIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="7" />
      <line x1="21" y1="21" x2="16.5" y2="16.5" />
    </svg>
  );
}
