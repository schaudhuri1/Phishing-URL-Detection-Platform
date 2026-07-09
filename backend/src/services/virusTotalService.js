const axios = require('axios');

const BASE_URL = 'https://www.virustotal.com/api/v3';

function client() {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey || apiKey === 'your_virustotal_api_key_here') {
    return null;
  }
  return axios.create({
    baseURL: BASE_URL,
    headers: { 'x-apikey': apiKey },
    timeout: 15000,
  });
}

/**
 * Submits a URL for analysis (or retrieves the cached report if VirusTotal
 * already has one) and returns a normalised summary.
 */
async function lookupUrl(normalizedUrl) {
  const http = client();
  if (!http) {
    return { available: false, reason: 'VIRUSTOTAL_API_KEY is not configured.' };
  }

  try {
    // VT identifies URLs by the base64url encoding of the URL string, with
    // padding stripped - this lets us fetch a report without re-submitting.
    const urlId = Buffer.from(normalizedUrl).toString('base64url').replace(/=+$/, '');
    const { data } = await http.get(`/urls/${urlId}`);
    return summarize(data);
  } catch (err) {
    if (err.response && err.response.status === 404) {
      // Not seen before - submit it for a fresh scan.
      try {
        const submission = await http.post('/urls', new URLSearchParams({ url: normalizedUrl }));
        const analysisId = submission.data.data.id;
        const { data } = await http.get(`/analyses/${analysisId}`);
        return summarizeAnalysis(data);
      } catch (submitErr) {
        return { available: false, reason: describeError(submitErr) };
      }
    }
    return { available: false, reason: describeError(err) };
  }
}

/**
 * Looks up reputation data for a domain (used as a fallback / supplement
 * when the URL itself has no history but the domain does).
 */
async function lookupDomain(domain) {
  const http = client();
  if (!http || !domain) {
    return { available: false, reason: 'VIRUSTOTAL_API_KEY is not configured or domain is unavailable.' };
  }
  try {
    const { data } = await http.get(`/domains/${domain}`);
    const stats = data.data.attributes.last_analysis_stats || {};
    return {
      available: true,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      reputation: data.data.attributes.reputation,
      categories: data.data.attributes.categories || {},
    };
  } catch (err) {
    return { available: false, reason: describeError(err) };
  }
}

function summarize(vtResource) {
  const stats = vtResource.data.attributes.last_analysis_stats || {};
  const results = vtResource.data.attributes.last_analysis_results || {};
  const flaggedBy = Object.entries(results)
    .filter(([, r]) => r.category === 'malicious' || r.category === 'suspicious')
    .map(([engine, r]) => ({ engine, category: r.category, result: r.result }));

  return {
    available: true,
    malicious: stats.malicious || 0,
    suspicious: stats.suspicious || 0,
    harmless: stats.harmless || 0,
    undetected: stats.undetected || 0,
    timeout: stats.timeout || 0,
    totalEngines: Object.values(stats).reduce((a, b) => a + b, 0),
    flaggedBy: flaggedBy.slice(0, 10),
    scanDate: vtResource.data.attributes.last_analysis_date
      ? new Date(vtResource.data.attributes.last_analysis_date * 1000).toISOString()
      : null,
    permalink: `https://www.virustotal.com/gui/url/${vtResource.data.id}`,
  };
}

function summarizeAnalysis(analysisResource) {
  const stats = analysisResource.data.attributes.stats || {};
  const results = analysisResource.data.attributes.results || {};
  const flaggedBy = Object.entries(results)
    .filter(([, r]) => r.category === 'malicious' || r.category === 'suspicious')
    .map(([engine, r]) => ({ engine, category: r.category, result: r.result }));

  return {
    available: true,
    malicious: stats.malicious || 0,
    suspicious: stats.suspicious || 0,
    harmless: stats.harmless || 0,
    undetected: stats.undetected || 0,
    timeout: stats.timeout || 0,
    totalEngines: Object.values(stats).reduce((a, b) => a + b, 0),
    flaggedBy: flaggedBy.slice(0, 10),
    scanDate: new Date().toISOString(),
    permalink: null,
    note: 'Freshly submitted for analysis - results may still be updating.',
  };
}

function describeError(err) {
  if (err.response) {
    return `VirusTotal API error ${err.response.status}: ${JSON.stringify(err.response.data && err.response.data.error) || err.message}`;
  }
  return err.message;
}

module.exports = { lookupUrl, lookupDomain };
