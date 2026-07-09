const PDFDocument = require('pdfkit');

const SEVERITY_COLORS = {
  critical: '#d64545',
  high: '#e07b39',
  medium: '#d6a636',
  low: '#3f8f6f',
};

const REMEDIATION_PLAYBOOK = {
  critical: [
    'Block the URL, domain, and resolved IP address(es) at the email gateway, web proxy, and firewall immediately.',
    'Search mail and proxy logs retroactively for any user interaction with this indicator and isolate affected endpoints.',
    'Force a password reset for any user who may have submitted credentials to this URL.',
    'Escalate to the incident response team and open a formal incident ticket.',
    'Submit the indicator to your threat intelligence platform / SIEM watchlist.',
  ],
  high: [
    'Block the URL and domain at the web proxy and email gateway.',
    'Notify the reporting user and any recipients of the same message.',
    'Review logs for other deliveries of the same sender/domain over the last 30 days.',
    'Consider blocking the resolved IP address if it is dedicated malicious infrastructure.',
  ],
  medium: [
    'Add the URL to a watchlist for continued monitoring.',
    'Warn the reporting user to avoid entering credentials on the site.',
    'Re-scan the URL in 24-48 hours, since heuristic-only flags can indicate newly registered infrastructure that has not yet been reported to threat-intel feeds.',
  ],
  low: [
    'No immediate blocking action required based on current evidence.',
    'Log the finding for trend analysis.',
    'Advise standard user caution (verify sender, avoid entering credentials on unfamiliar sites).',
  ],
};

function buildReportPdf(scan) {
  const doc = new PDFDocument({ margin: 50, size: 'A4' });
  const color = SEVERITY_COLORS[scan.risk.severity] || '#555';

  // --- Header -----------------------------------------------------------
  doc.fontSize(20).fillColor('#1a1a1a').text('Phishing URL Investigation Report', { align: 'left' });
  doc.moveDown(0.2);
  doc.fontSize(10).fillColor('#666').text(`Generated ${new Date(scan.createdAt).toLocaleString()}  |  Scan ID: ${scan.id}`);
  doc.moveDown(1);

  drawRule(doc);

  // --- Summary box --------------------------------------------------------
  doc.moveDown(0.5);
  doc.fontSize(13).fillColor('#1a1a1a').text('Indicator of Compromise (IOC)', { underline: false });
  doc.moveDown(0.3);
  doc.fontSize(10).fillColor('#333');
  keyValue(doc, 'Submitted URL', scan.url.original);
  keyValue(doc, 'Normalized URL', scan.url.normalized);
  keyValue(doc, 'Hostname', scan.url.hostname);
  keyValue(doc, 'Registered Domain', scan.url.domain || 'n/a');
  keyValue(doc, 'Resolved IP(s)', (scan.abuseIpdb && scan.abuseIpdb.allResolvedIps || []).join(', ') || 'n/a');

  doc.moveDown(0.8);
  doc.fontSize(13).fillColor('#1a1a1a').text('Severity Classification');
  doc.moveDown(0.3);
  doc.roundedRect(doc.x, doc.y, 160, 26, 4).fillAndStroke(color, color);
  doc.fillColor('#fff').fontSize(12).text(
    `${scan.risk.severity.toUpperCase()}  (${scan.risk.overallScore}/100)`,
    doc.x + 10, doc.y - 20, { width: 140 },
  );
  doc.moveDown(1.6);
  doc.fillColor('#333').fontSize(10);
  keyValue(doc, 'VirusTotal signal', scan.risk.breakdown.virusTotal === null ? 'unavailable' : `${scan.risk.breakdown.virusTotal}/100`);
  keyValue(doc, 'AbuseIPDB signal', scan.risk.breakdown.abuseIpdb === null ? 'unavailable' : `${scan.risk.breakdown.abuseIpdb}/100`);
  keyValue(doc, 'Heuristic signal', `${scan.risk.breakdown.heuristics}/100`);

  doc.moveDown(0.8);
  drawRule(doc);

  // --- Threat intel findings ---------------------------------------------
  doc.moveDown(0.5);
  doc.fontSize(13).fillColor('#1a1a1a').text('Threat Intelligence Findings');
  doc.moveDown(0.3);
  doc.fontSize(10).fillColor('#333');

  if (scan.virusTotal && scan.virusTotal.available) {
    doc.text(`VirusTotal: ${scan.virusTotal.malicious} malicious / ${scan.virusTotal.suspicious} suspicious / ${scan.virusTotal.harmless} harmless out of ${scan.virusTotal.totalEngines} engines.`);
    if (scan.virusTotal.flaggedBy && scan.virusTotal.flaggedBy.length) {
      const engines = scan.virusTotal.flaggedBy.slice(0, 6).map((f) => `${f.engine} (${f.result || f.category})`).join(', ');
      doc.text(`Flagged by: ${engines}`);
    }
  } else {
    doc.text(`VirusTotal: no data available (${(scan.virusTotal && scan.virusTotal.reason) || 'not configured'}).`);
  }
  doc.moveDown(0.4);

  if (scan.abuseIpdb && scan.abuseIpdb.available) {
    doc.text(`AbuseIPDB: ${scan.abuseIpdb.ipAddress} has an abuse confidence score of ${scan.abuseIpdb.abuseConfidenceScore}/100 across ${scan.abuseIpdb.totalReports} community reports (ISP: ${scan.abuseIpdb.isp || 'unknown'}, country: ${scan.abuseIpdb.countryCode || 'unknown'}).`);
  } else {
    doc.text(`AbuseIPDB: no data available (${(scan.abuseIpdb && scan.abuseIpdb.reason) || 'not configured'}).`);
  }

  doc.moveDown(0.8);
  drawRule(doc);

  // --- Heuristic findings ---------------------------------------------
  doc.moveDown(0.5);
  doc.fontSize(13).fillColor('#1a1a1a').text('Heuristic Analysis Findings');
  doc.moveDown(0.3);
  doc.fontSize(10).fillColor('#333');
  if (scan.heuristics.findings.length === 0) {
    doc.text('No suspicious URL characteristics were detected by heuristic analysis.');
  } else {
    scan.heuristics.findings.forEach((f) => {
      doc.fillColor(SEVERITY_COLORS[f.severity] || '#333').text(`\u2022 [${f.severity.toUpperCase()}] ${f.message}`, { indent: 10 });
    });
  }

  doc.moveDown(0.8);
  drawRule(doc);

  // --- Recommended remediation ---------------------------------------------
  doc.moveDown(0.5);
  doc.fillColor('#1a1a1a').fontSize(13).text('Recommended Remediation Actions');
  doc.moveDown(0.3);
  doc.fontSize(10).fillColor('#333');
  const actions = REMEDIATION_PLAYBOOK[scan.risk.severity] || REMEDIATION_PLAYBOOK.low;
  actions.forEach((a, i) => doc.text(`${i + 1}. ${a}`, { indent: 10 }));

  doc.moveDown(1);
  drawRule(doc);
  doc.moveDown(0.3);
  doc.fontSize(8).fillColor('#999').text(
    'This report was generated automatically by the Phishing URL Detection Platform. Findings should be reviewed by a qualified analyst before action is taken on production systems.',
  );

  return doc;
}

function keyValue(doc, key, value) {
  doc.font('Helvetica-Bold').text(`${key}: `, { continued: true }).font('Helvetica').text(String(value));
}

function drawRule(doc) {
  doc.moveTo(doc.page.margins.left, doc.y)
    .lineTo(doc.page.width - doc.page.margins.right, doc.y)
    .strokeColor('#ddd')
    .stroke();
}

module.exports = { buildReportPdf };
