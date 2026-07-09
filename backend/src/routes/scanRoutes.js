const express = require('express');
const { nanoid } = require('nanoid');

const { parseUrl } = require('../utils/urlParser');
const { analyzeHeuristics } = require('../services/heuristicService');
const virusTotal = require('../services/virusTotalService');
const abuseIpdb = require('../services/abuseIPDBService');
const { computeRiskScore } = require('../services/riskScoreService');
const { buildReportPdf } = require('../services/reportService');
const store = require('../data/store');

const router = express.Router();

// POST /api/scan  { url: string }
router.post('/scan', async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'Request body must include a "url" string.' });
  }

  let parsed;
  try {
    parsed = parseUrl(url);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  const heuristics = analyzeHeuristics(parsed);

  const [vtResult, abuseResult] = await Promise.all([
    virusTotal.lookupUrl(parsed.normalized),
    abuseIpdb.lookupIpReputation(parsed.hostname, parsed.isIp),
  ]);

  const risk = computeRiskScore({ heuristics, virusTotal: vtResult, abuseIpdb: abuseResult });

  const scan = {
    id: nanoid(10),
    createdAt: new Date().toISOString(),
    url: parsed,
    heuristics,
    virusTotal: vtResult,
    abuseIpdb: abuseResult,
    risk,
  };

  store.saveScan(scan);
  res.status(201).json(scan);
});

// GET /api/scans?limit=50&severity=high
router.get('/scans', (req, res) => {
  const limit = Math.min(200, Number(req.query.limit) || 50);
  const { severity } = req.query;
  res.json(store.listScans({ limit, severity }));
});

// GET /api/scans/:id
router.get('/scans/:id', (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });
  res.json(scan);
});

// GET /api/scans/:id/report -> streams a PDF
router.get('/scans/:id/report', (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ error: 'Scan not found.' });

  const doc = buildReportPdf(scan);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="phishing-report-${scan.id}.pdf"`);
  doc.pipe(res);
  doc.end();
});

// GET /api/stats -> dashboard summary counts
router.get('/stats', (req, res) => {
  res.json(store.stats());
});

module.exports = router;
