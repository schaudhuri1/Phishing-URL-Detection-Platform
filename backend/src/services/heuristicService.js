/**
 * Heuristic analysis engine.
 *
 * Each rule inspects the parsed URL and, if triggered, contributes weighted
 * points toward a 0-100 heuristic risk score plus a human-readable finding.
 * Weights are deliberately conservative (no single rule can push the score
 * past ~35) so heuristics alone don't dominate the blended score - they are
 * meant to complement threat-intel lookups, not replace them.
 */

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'account',
  'secure', 'security', 'update', 'confirm', 'password', 'banking',
  'wallet', 'invoice', 'suspended', 'unlock', 'support', 'webscr',
  'billing', 'payment', 'gift', 'reward', 'urgent',
];

const KNOWN_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorte.st', 'rb.gy', 'tiny.cc',
];

const SUSPICIOUS_TLDS = [
  'zip', 'mov', 'xyz', 'top', 'gq', 'tk', 'ml', 'cf', 'work', 'click',
  'link', 'country', 'stream', 'download', 'fit',
];

const BRAND_KEYWORDS = [
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'facebook',
  'instagram', 'bankofamerica', 'wellsfargo', 'chase', 'americanexpress',
  'dhl', 'fedex', 'usps', 'irs', 'coinbase', 'binance',
];

function rule(id, triggered, weight, message, severity = 'medium') {
  return triggered ? { id, weight, message, severity } : null;
}

function analyzeHeuristics(parsed) {
  const findings = [];

  findings.push(rule(
    'IP_AS_HOST',
    parsed.isIp,
    25,
    'The URL uses a raw IP address instead of a domain name, a common technique to bypass domain-reputation blocklists.',
    'high',
  ));

  findings.push(rule(
    'AT_SYMBOL',
    parsed.hasAtSymbol,
    20,
    'The URL contains an "@" symbol, which browsers ignore everything before when resolving the host - often used to disguise the real destination.',
    'high',
  ));

  const subdomainCount = parsed.subdomain ? parsed.subdomain.split('.').length : 0;
  findings.push(rule(
    'EXCESSIVE_SUBDOMAINS',
    subdomainCount >= 3,
    15,
    `The hostname has ${subdomainCount} subdomain levels, a pattern often used to bury a spoofed brand name (e.g. "paypal.login.secure.example.com").`,
    'medium',
  ));

  const hyphenCount = (parsed.hostname.match(/-/g) || []).length;
  findings.push(rule(
    'HYPHENATED_DOMAIN',
    hyphenCount >= 2,
    10,
    `The domain contains ${hyphenCount} hyphens, sometimes used to mimic a legitimate brand (e.g. "secure-login-paypal.com").`,
    'low',
  ));

  findings.push(rule(
    'NON_HTTPS',
    parsed.protocol !== 'https',
    10,
    'The link does not use HTTPS, so any submitted credentials would travel unencrypted.',
    'low',
  ));

  findings.push(rule(
    'LONG_URL',
    parsed.fullLength > 90,
    10,
    `The URL is unusually long (${parsed.fullLength} characters), which can be used to hide the true destination or obscure a malicious query string.`,
    'low',
  ));

  const shortener = KNOWN_SHORTENERS.find((s) => parsed.hostname === s || parsed.hostname.endsWith(`.${s}`));
  findings.push(rule(
    'URL_SHORTENER',
    Boolean(shortener),
    15,
    `The domain "${shortener}" is a known URL shortener, which can mask the final destination of the link.`,
    'medium',
  ));

  findings.push(rule(
    'PUNYCODE_HOST',
    parsed.isPunycode,
    25,
    'The hostname is Punycode-encoded (xn--), often used in homograph attacks that visually imitate a trusted domain using look-alike characters.',
    'high',
  ));

  const tldMatch = parsed.tld && SUSPICIOUS_TLDS.includes(parsed.tld.toLowerCase());
  findings.push(rule(
    'SUSPICIOUS_TLD',
    Boolean(tldMatch),
    10,
    `The top-level domain ".${parsed.tld}" is frequently abused for low-cost, disposable phishing infrastructure.`,
    'low',
  ));

  const lowerFull = `${parsed.hostname}${parsed.path}${parsed.query}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((k) => lowerFull.includes(k));
  findings.push(rule(
    'SUSPICIOUS_KEYWORDS',
    matchedKeywords.length > 0,
    Math.min(20, matchedKeywords.length * 7),
    `The URL contains credential-harvesting keywords commonly used in phishing lures: ${matchedKeywords.join(', ')}.`,
    matchedKeywords.length >= 2 ? 'high' : 'medium',
  ));

  const matchedBrand = BRAND_KEYWORDS.find((b) => parsed.domain && !parsed.domain.toLowerCase().includes(b) && lowerFull.includes(b));
  findings.push(rule(
    'BRAND_IMPERSONATION',
    Boolean(matchedBrand),
    20,
    `The URL references the brand "${matchedBrand}" but the registered domain ("${parsed.domain}") does not belong to that brand - a strong indicator of brand impersonation.`,
    'high',
  ));

  const cleaned = findings.filter(Boolean);
  const heuristicScore = Math.min(100, cleaned.reduce((sum, f) => sum + f.weight, 0));

  return {
    score: heuristicScore,
    findings: cleaned,
  };
}

module.exports = { analyzeHeuristics };
