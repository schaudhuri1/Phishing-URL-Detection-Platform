require('dotenv').config();
const express = require('express');
const cors = require('cors');

const scanRoutes = require('./src/routes/scanRoutes');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors({ origin: process.env.FRONTEND_ORIGIN || '*' }));
app.use(express.json());

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    virusTotalConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY && process.env.VIRUSTOTAL_API_KEY !== 'your_virustotal_api_key_here'),
    abuseIpdbConfigured: Boolean(process.env.ABUSEIPDB_API_KEY && process.env.ABUSEIPDB_API_KEY !== 'your_abuseipdb_api_key_here'),
  });
});

app.use('/api', scanRoutes);

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`Phishing URL Detection API listening on http://localhost:${PORT}`);
});
