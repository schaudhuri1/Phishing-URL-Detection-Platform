const psl = require('psl');

const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/;

/**
 * Normalises and decomposes a raw user-supplied URL string into the pieces
 * every downstream service (heuristics, VirusTotal, AbuseIPDB) needs.
 */
function parseUrl(rawUrl) {
  let input = rawUrl.trim();

  // Assume https if no scheme was supplied - most phishing links are pasted
  // without one, and URL() will otherwise throw.
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input)) {
    input = `http://${input}`;
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch (err) {
    const error = new Error(`"${rawUrl}" is not a parseable URL.`);
    error.code = 'INVALID_URL';
    throw error;
  }

  const hostname = parsed.hostname.toLowerCase();
  const isIp = IPV4_REGEX.test(hostname) || IPV6_REGEX.test(hostname);
  const domainInfo = isIp ? null : psl.parse(hostname);

  return {
    original: rawUrl,
    normalized: parsed.toString(),
    protocol: parsed.protocol.replace(':', ''),
    hostname,
    isIp,
    port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    path: parsed.pathname,
    query: parsed.search,
    hasAtSymbol: parsed.href.includes('@'),
    subdomain: domainInfo ? domainInfo.subdomain : null,
    domain: domainInfo ? domainInfo.domain : hostname,
    tld: domainInfo ? domainInfo.tld : null,
    isPunycode: hostname.includes('xn--'),
    fullLength: rawUrl.length,
  };
}

module.exports = { parseUrl, IPV4_REGEX };
