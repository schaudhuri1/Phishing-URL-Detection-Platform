const path = require('path');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');

const adapter = new FileSync(path.join(__dirname, 'db.json'));
const db = low(adapter);

db.defaults({ scans: [] }).write();

function saveScan(scan) {
  db.get('scans').push(scan).write();
  return scan;
}

function getScan(id) {
  return db.get('scans').find({ id }).value();
}

function listScans({ limit = 50, severity } = {}) {
  let query = db.get('scans').orderBy(['createdAt'], ['desc']);
  if (severity) {
    query = query.filter((s) => s.risk.severity === severity);
  }
  return query.take(limit).value();
}

function stats() {
  const scans = db.get('scans').value();
  const bySeverity = scans.reduce((acc, s) => {
    acc[s.risk.severity] = (acc[s.risk.severity] || 0) + 1;
    return acc;
  }, { low: 0, medium: 0, high: 0, critical: 0 });
  return { total: scans.length, bySeverity };
}

module.exports = { saveScan, getScan, listScans, stats };
