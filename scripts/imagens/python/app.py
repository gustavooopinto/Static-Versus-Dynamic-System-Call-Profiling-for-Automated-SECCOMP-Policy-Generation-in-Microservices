"""Small HTTP application using only the Python standard library.
It exercises several subsystems: JSON, SQLite, files, compression, hashing and threads.
Endpoints:
  GET  /            plain text
  POST /items       stores an item (JSON) in SQLite
  GET  /items       returns the stored items (JSON)
  GET  /ficheiro    writes and reads a temporary file
  GET  /comprimido  gzip-compressed response
  GET  /hash        SHA-256 of a block of data
"""
import gzip
import hashlib
import json
import os
import sqlite3
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BD = "/tmp/app.db"


def bd():
    """Opens the SQLite database and creates the items table if needed."""
    ligacao = sqlite3.connect(BD)
    ligacao.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, nome TEXT, valor INTEGER)")
    return ligacao


class App(BaseHTTPRequestHandler):
    def responder(self, codigo, corpo, tipo="text/plain", extra=None):
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        if self.path == "/":
            self.responder(200, b"ok")
        elif self.path == "/items":
            with bd() as ligacao:
                linhas = ligacao.execute("SELECT id, nome, valor FROM items").fetchall()
            corpo = json.dumps([{"id": i, "nome": n, "valor": v} for i, n, v in linhas]).encode()
            self.responder(200, corpo, "application/json")
        elif self.path == "/ficheiro":
            with tempfile.NamedTemporaryFile(delete=False) as f:
                f.write(os.urandom(4096))
                caminho = f.name
            with open(caminho, "rb") as f:
                tamanho = len(f.read())
            os.remove(caminho)
            self.responder(200, str(tamanho).encode())
        elif self.path == "/comprimido":
            corpo = gzip.compress(b"dados " * 2000)
            self.responder(200, corpo, extra={"Content-Encoding": "gzip"})
        elif self.path == "/hash":
            self.responder(200, hashlib.sha256(os.urandom(65536)).hexdigest().encode())
        else:
            self.responder(404, b"nao existe")

    def do_POST(self):
        if self.path != "/items":
            self.responder(404, b"nao existe")
            return
        dados = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        with bd() as ligacao:
            cursor = ligacao.execute("INSERT INTO items (nome, valor) VALUES (?, ?)", (dados["nome"], dados["valor"]))
        self.responder(201, json.dumps({"id": cursor.lastrowid}).encode(), "application/json")

    def log_message(self, *args):
        pass  # do not log each request


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORTA", "8000"))), App).serve_forever()
