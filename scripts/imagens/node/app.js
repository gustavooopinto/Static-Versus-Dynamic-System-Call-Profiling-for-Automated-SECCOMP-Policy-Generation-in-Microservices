// Small HTTP application using only the Node.js standard library.
// It exercises several subsystems: JSON, files, compression and hashing.
// Endpoints (the same as in the Python application):
//   GET  /            plain text
//   POST /items       stores an item (JSON) in a file
//   GET  /items       returns the stored items (JSON)
//   GET  /ficheiro    writes and reads a temporary file
//   GET  /comprimido  gzip-compressed response
//   GET  /hash        SHA-256 of a block of data
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const DADOS = '/tmp/items.json';

function lerItems() {
  try { return JSON.parse(fs.readFileSync(DADOS, 'utf8')); } catch { return []; }
}

function responder(res, codigo, corpo, tipo = 'text/plain', extra = {}) {
  res.writeHead(codigo, { 'Content-Type': tipo, 'Content-Length': Buffer.byteLength(corpo), ...extra });
  res.end(corpo);
}

http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    responder(res, 200, 'ok');
  } else if (req.method === 'GET' && req.url === '/items') {
    responder(res, 200, JSON.stringify(lerItems()), 'application/json');
  } else if (req.method === 'POST' && req.url === '/items') {
    let corpo = '';
    req.on('data', (b) => { corpo += b; });
    req.on('end', () => {
      const items = lerItems();
      const item = { id: items.length + 1, ...JSON.parse(corpo) };
      items.push(item);
      fs.writeFileSync(DADOS, JSON.stringify(items));
      responder(res, 201, JSON.stringify({ id: item.id }), 'application/json');
    });
  } else if (req.method === 'GET' && req.url === '/ficheiro') {
    const caminho = path.join(os.tmpdir(), `f-${process.pid}-${Date.now()}-${Math.random()}`);
    fs.writeFileSync(caminho, crypto.randomBytes(4096));
    const tamanho = fs.readFileSync(caminho).length;
    fs.unlinkSync(caminho);
    responder(res, 200, String(tamanho));
  } else if (req.method === 'GET' && req.url === '/comprimido') {
    zlib.gzip(Buffer.from('dados '.repeat(2000)), (err, corpo) => {
      responder(res, 200, corpo, 'text/plain', { 'Content-Encoding': 'gzip' });
    });
  } else if (req.method === 'GET' && req.url === '/hash') {
    responder(res, 200, crypto.createHash('sha256').update(crypto.randomBytes(65536)).digest('hex'));
  } else {
    responder(res, 404, 'nao existe');
  }
}).listen(Number(process.env.PORTA || 3000), '0.0.0.0');
