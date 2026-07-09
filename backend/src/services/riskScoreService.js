/**
 * Blends the three signal sources into a single 0-100 risk score and a
 * severity classification. Threat-intel sources are weighted more heavily
 * than heuristics because they reflect real-world observed behaviour,
 * while heuristics catch novel infrastructure that hasn't been reported yet.
 *
 * Weighting (of the final 0-100 score):
 *   VirusTotal engine consensus   -> up to 45 points
 *   AbuseIPDB confidence score    -> up to 25 points
 *   Heuristic rule findings       -> up to 30 points
 */

const WEIGHTS = { virusTotal: 0.45, abuseIpdb: 0.25, heuristics: 0.30 };

function scoreVirusTotal(vt) {
  if (!vt || !vt.available) return null;
  const total = vt.totalEngines || (vt.malicious + vt.suspicious + vt.harmless + vt.undetected) || 1;
  const weighted = (vt.malicious * 1 + vt.suspicious * 0.5) / total;
  return Math.min(100, Math.round(weighted * 100));
}

function scoreAbuseIpdb(abuse) {
  if (!abuse || !abuse.available) return null;
  return Math.min(100, abuse.abuseConfidenceScore || 0);
}

function classify(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

function computeRiskScore({ heuristics, virusTotal, abuseIpdb }) {
  const vtScore = scoreVirusTotal(virusTotal);
  const abuseScore = scoreAbuseIpdb(abuseIpdb);
  const heuristicScore = heuristics.score;

  const availableSources = [
    vtScore !== null ? { score: vtScore, weight: WEIGHTS.virusTotal } : null,
    abuseScore !== null ? { score: abuseScore, weight: WEIGHTS.abuseIpdb } : null,
    { score: heuristicScore, weight: WEIGHTS.heuristics },
  ].filter(Boolean);

  // Re-normalise weights when a source is unavailable (e.g. no API key
  // configured) so the missing source doesn't silently drag the score down.
  const totalWeight = availableSources.reduce((sum, s) => sum + s.weight, 0);
  const blended = availableSources.reduce((sum, s) => sum + (s.score * s.weight), 0) / totalWeight;

  const overallScore = Math.round(blended);

  return {
    overallScore,
    severity: classify(overallScore),
    breakdown: {
      virusTotal: vtScore,
      abuseIpdb: abuseScore,
      heuristics: heuristicScore,
    },
  };
}

module.exports = { computeRiskScore, classify };
