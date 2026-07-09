const axios = require('axios');
const dns = require('dns').promises;

const BASE_URL = 'https://api.abuseipdb.com/api/v2';

function client() {
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey || apiKey === 'your_abuseipdb_api_key_here') {
    return null;
  }
  return axios.create({
    baseURL: BASE_URL,
    headers: { Key: apiKey, Accept: 'application/json' },
    timeout: 15000,
  });
}

/**
 * Resolves a hostname to its IPv4 address(es). If the "host" is already an
 * IP literal, it is returned as-is.
 */
async function resolveHost(hostname, isIp) {
  if (isIp) return [hostname];
  try {
    const addresses = await dns.resolve4(hostname);
    return addresses;
  } catch (err) {
    return [];
  }
}

/**
 * Checks the reputation of the resolved IP address(es) behind a hostname.
 * Returns the worst (highest abuseConfidenceScore) result if multiple IPs
 * are found.
 */
async function lookupIpReputation(hostname, isIp) {
  const http = client();
  if (!http) {
    return { available: false, reason: 'ABUSEIPDB_API_KEY is not configured.' };
  }

  const ips = await resolveHost(hostname, isIp);
  if (ips.length === 0) {
    return { available: false, reason: `Could not resolve "${hostname}" to an IP address.` };
  }

  try {
    const reports = await Promise.all(
      ips.slice(0, 3).map((ip) => http.get('/check', {
        params: { ipAddress: ip, maxAgeInDays: 90, verbose: true },
      }).then((res) => res.data.data)),
    );

    const worst = reports.reduce((acc, r) => (
      !acc || r.abuseConfidenceScore > acc.abuseConfidenceScore ? r : acc
    ), null);

    return {
      available: true,
      ipAddress: worst.ipAddress,
      abuseConfidenceScore: worst.abuseConfidenceScore,
      countryCode: worst.countryCode,
      isp: worst.isp,
      domain: worst.domain,
      usageType: worst.usageType,
      totalReports: worst.totalReports,
      lastReportedAt: worst.lastReportedAt,
      isTor: worst.isTor,
      allResolvedIps: ips,
    };
  } catch (err) {
    const reason = err.response
      ? `AbuseIPDB API error ${err.response.status}: ${JSON.stringify(err.response.data)}`
      : err.message;
    return { available: false, reason };
  }
}

module.exports = { lookupIpReputation };
