/*
 * ============================================================================
 *  VulnLab - Aplikasi Web Sengaja Rentan untuk Belajar Penetration Testing
 * ============================================================================
 *
 *  !!! PERINGATAN !!!
 *  Aplikasi ini SENGAJA dibuat tidak aman untuk tujuan EDUKASI (tugas akhir).
 *  Jalankan HANYA di localhost / lab terisolasi. JANGAN deploy ke internet.
 *
 *  Kerentanan yang ditanam:
 *    1. Local File Inclusion (LFI)  -> endpoint  /page?file=...
 *    2. Stored XSS                  -> endpoint  /guestbook
 *
 *  Menjalankan:  node server.js    lalu buka http://localhost:3000
 * ============================================================================
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const PORT = 3000;
const COMMENTS_FILE = path.join(__dirname, 'data', 'comments.json');

// ---------- util penyimpanan komentar (untuk Stored XSS) ----------
function loadComments() {
  try {
    return JSON.parse(fs.readFileSync(COMMENTS_FILE, 'utf8'));
  } catch (e) {
    return [];
  }
}
function saveComments(list) {
  fs.writeFileSync(COMMENTS_FILE, JSON.stringify(list, null, 2));
}

// ---------- layout halaman ----------
function layout(title, body) {
  return `<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} - VulnLab</title>
  <style>
    body{font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:860px;margin:0 auto;padding:24px;background:#0f172a;color:#e2e8f0}
    a{color:#38bdf8}
    header{border-bottom:1px solid #334155;padding-bottom:12px;margin-bottom:20px}
    nav a{margin-right:16px}
    .card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin:12px 0}
    .warn{background:#7f1d1d;border:1px solid #b91c1c;color:#fecaca;padding:10px 14px;border-radius:8px;font-size:14px}
    input,textarea{width:100%;box-sizing:border-box;padding:10px;margin:6px 0;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}
    button{background:#2563eb;color:#fff;border:0;padding:10px 18px;border-radius:6px;cursor:pointer}
    pre{background:#020617;padding:14px;border-radius:8px;overflow:auto;border:1px solid #334155}
    .cmt{border-left:3px solid #38bdf8;padding:8px 12px;margin:10px 0;background:#0f172a;border-radius:4px}
    .cmt .who{color:#38bdf8;font-weight:600}
    code{background:#020617;padding:2px 6px;border-radius:4px}
  </style>
</head>
<body>
  <header>
    <h2>🧪 VulnLab</h2>
    <nav>
      <a href="/">Home</a>
      <a href="/page?file=about">About</a>
      <a href="/page?file=contact">Contact</a>
      <a href="/guestbook">Guestbook</a>
    </nav>
    <p style="color:#fca5a5;font-size:14px;margin:8px 0">⚠️ Aplikasi latihan pentest — sengaja rentan. Hanya untuk lab lokal.</p>
  </header>
  ${body}
</body>
</html>`;
}

// ============================================================================
//  VULN #1 : LOCAL FILE INCLUSION (LFI)
//  Parameter `file` langsung digabung ke path tanpa validasi/sanitasi,
//  sehingga ../ (path traversal) bisa keluar dari folder `pages`.
// ============================================================================
function handlePage(req, res, urlObj) {
  const file = urlObj.searchParams.get('file') || 'home';

  // >>> TITIK RENTAN: tidak ada pengecekan path traversal sama sekali.
  // Suffix .html hanya ditambahkan bila nama belum punya ekstensi (pola umum).
  const name = /\.[a-z0-9]+$/i.test(file) ? file : file + '.html';
  const target = path.join(__dirname, 'pages', name);

  let content;
  try {
    content = fs.readFileSync(target, 'utf8');   // <-- membaca file apa pun
  } catch (e) {
    content = `<div class="warn">Gagal membuka: ${file}<br><small>${e.message}</small></div>`;
  }

  const body = `
    <div class="card">
      <small>Memuat konten dari: <code>pages/${name}</code></small>
      <hr>
      ${content}
    </div>`;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(layout('Page: ' + file, body));
}

// ============================================================================
//  VULN #2 : STORED XSS
//  Nama & pesan dari pengunjung disimpan, lalu DITAMPILKAN MENTAH tanpa
//  encoding HTML. Script yang dikirim akan dieksekusi di browser korban.
// ============================================================================
function renderGuestbook(msg) {
  const comments = loadComments();
  let list = comments.map(c => `
    <div class="cmt">
      <div class="who">${c.name}</div>   <!-- VULN: tidak di-escape -->
      <div class="msg">${c.message}</div> <!-- VULN: tidak di-escape -->
      <small>${c.time}</small>
    </div>`).join('');

  if (!list) list = '<p><em>Belum ada komentar. Jadilah yang pertama!</em></p>';

  const body = `
    <div class="card">
      <h3>📖 Buku Tamu</h3>
      ${msg || ''}
      <form method="POST" action="/guestbook">
        <input name="name" placeholder="Nama kamu" required>
        <textarea name="message" rows="3" placeholder="Tinggalkan pesan..." required></textarea>
        <button type="submit">Kirim</button>
      </form>
    </div>
    <div class="card">
      <h3>Komentar (${comments.length})</h3>
      ${list}
    </div>`;
  return layout('Guestbook', body);
}

function handleGuestbookGet(req, res) {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(renderGuestbook());
}

function handleGuestbookPost(req, res) {
  let data = '';
  req.on('data', chunk => { data += chunk; if (data.length > 1e6) req.destroy(); });
  req.on('end', () => {
    const params = new URLSearchParams(data);
    const name = params.get('name') || 'anon';
    const message = params.get('message') || '';

    const comments = loadComments();
    // >>> TITIK RENTAN: input disimpan apa adanya (raw), tanpa sanitasi.
    comments.push({
      name,
      message,
      time: new Date().toISOString().replace('T', ' ').slice(0, 19)
    });
    saveComments(comments);

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderGuestbook('<div class="warn" style="background:#065f46;border-color:#059669;color:#d1fae5">✔ Komentar tersimpan!</div>'));
  });
}

// ---------- homepage ----------
function handleHome(req, res) {
  const body = `
    <div class="card">
      <h3>Selamat datang di VulnLab</h3>
      <p>Aplikasi mini berisi dua kerentanan klasik untuk latihan pentest:</p>
      <ul>
        <li><b>Local File Inclusion (LFI)</b> — lihat fitur <a href="/page?file=about">About / Contact</a> yang memuat halaman lewat parameter <code>?file=</code>.</li>
        <li><b>Stored XSS</b> — coba fitur <a href="/guestbook">Buku Tamu</a>.</li>
      </ul>
    </div>`;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(layout('Home', body));
}

// ---------- router ----------
const server = http.createServer((req, res) => {
  const urlObj = new URL(req.url, `http://localhost:${PORT}`);
  const p = urlObj.pathname;

  if (p === '/' && req.method === 'GET') return handleHome(req, res);
  if (p === '/page' && req.method === 'GET') return handlePage(req, res, urlObj);
  if (p === '/guestbook' && req.method === 'GET') return handleGuestbookGet(req, res);
  if (p === '/guestbook' && req.method === 'POST') return handleGuestbookPost(req, res);

  res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(layout('404', '<div class="warn">404 - Halaman tidak ditemukan</div>'));
});

// Bind ke semua interface supaya bisa diakses dari perangkat lain di LAN.
const HOST = process.env.HOST || '0.0.0.0';
server.listen(PORT, HOST, () => {
  console.log('='.repeat(56));
  console.log(' VulnLab berjalan! (LFI + Stored XSS — lab lokal saja)');
  console.log('='.repeat(56));
  console.log(` Lokal      : http://localhost:${PORT}`);
  const nets = require('os').networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const ni of nets[name]) {
      if (ni.family === 'IPv4' && !ni.internal) {
        console.log(` LAN (${name}): http://${ni.address}:${PORT}`);
      }
    }
  }
  console.log('='.repeat(56));
  console.log(' Tekan Ctrl+C untuk menghentikan.');
});
