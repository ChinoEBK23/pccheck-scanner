const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'sessions.json');

app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function loadSessions() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    }
  } catch (err) {
    console.error('Error loading sessions:', err);
  }
  return {};
}

function saveSessions(sessions) {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(sessions, null, 2), 'utf8');
  } catch (err) {
    console.error('Error saving sessions:', err);
  }
}

let sessions = loadSessions();

function generatePin() {
  let pin;
  do {
    pin = String(crypto.randomInt(100000, 999999));
  } while (sessions[pin]);
  return pin;
}

// Create a new PC Check session PIN
app.post('/api/sessions', (req, res) => {
  const { staffName = 'Staff', targetPlayer = 'Unknown' } = req.body || {};
  const pin = generatePin();
  sessions[pin] = {
    pin,
    staffName,
    targetPlayer,
    status: 'waiting', // waiting | scanning | completed
    createdAt: new Date().toISOString(),
    completedAt: null,
    report: null
  };
  saveSessions(sessions);
  res.json(sessions[pin]);
});

// List all sessions (summary)
app.get('/api/sessions', (req, res) => {
  const list = Object.values(sessions)
    .map(s => ({
      pin: s.pin,
      staffName: s.staffName,
      targetPlayer: s.targetPlayer,
      status: s.status,
      createdAt: s.createdAt,
      completedAt: s.completedAt,
      summary: s.report ? s.report.summary : null
    }))
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(list);
});

// Get full session details
app.get('/api/sessions/:pin', (req, res) => {
  const session = sessions[req.params.pin];
  if (!session) {
    return res.status(404).json({ error: 'PIN no encontrado' });
  }
  res.json(session);
});

// Client scanner validates PIN and marks as scanning
app.post('/api/scan/:pin/start', (req, res) => {
  const session = sessions[req.params.pin];
  if (!session) {
    return res.status(404).json({ error: 'PIN inválido o expirado' });
  }
  session.status = 'scanning';
  saveSessions(sessions);
  res.json({ ok: true, targetPlayer: session.targetPlayer });
});

// Client scanner submits full forensic report
app.post('/api/scan/:pin/submit', (req, res) => {
  const session = sessions[req.params.pin];
  if (!session) {
    return res.status(404).json({ error: 'PIN inválido o expirado' });
  }
  session.status = 'completed';
  session.completedAt = new Date().toISOString();
  session.report = req.body;
  saveSessions(sessions);
  res.json({ ok: true, message: 'Reporte recibido correctamente' });
});

// Delete a session
app.delete('/api/sessions/:pin', (req, res) => {
  if (!sessions[req.params.pin]) {
    return res.status(404).json({ error: 'PIN no encontrado' });
  }
  delete sessions[req.params.pin];
  saveSessions(sessions);
  res.json({ ok: true });
});

// Download scanner executable (or fallback to scanner.py)
app.get('/download', (req, res) => {
  const exePath = path.join(__dirname, '..', 'client', 'dist', 'pccheck_scanner.exe');
  if (fs.existsSync(exePath)) {
    return res.download(exePath, 'EBK_PC_Check.exe');
  }
  const pyPath = path.join(__dirname, '..', 'client', 'scanner.py');
  if (fs.existsSync(pyPath)) {
    return res.download(pyPath, 'ebk_scanner.py');
  }
  res.status(404).send('Scanner no encontrado. Compila con build_exe.ps1 primero.');
});

app.listen(PORT, () => {
  console.log(`PC Check Dashboard running at http://localhost:${PORT}`);
});
