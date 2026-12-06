"""Workload client for the applications in scripts/imagens/{python,node}.
Usage: python app.py <port> treino|teste
  treino (training): GET /, POST /items, GET /items
  teste (test):      GET /ficheiro, GET /comprimido, GET /hash and a missing page (404)
Each operation runs 200 times, 10 at a time. Exits with code 1 if any response is
not the expected one."""
import gzip
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

porta, modo = int(sys.argv[1]), sys.argv[2]
BASE = f"http://127.0.0.1:{porta}"
REPETICOES = 200


def pedido(caminho, dados=None, esperado=200):
    """Sends a GET (or a POST with JSON data) and checks the status code; returns the body."""
    corpo = json.dumps(dados).encode() if dados is not None else None
    req = urllib.request.Request(BASE + caminho, data=corpo, method="POST" if dados is not None else "GET",
                                 headers={"Content-Type": "application/json"} if dados is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            codigo, resposta, enc = r.status, r.read(), r.headers.get("Content-Encoding")
    except urllib.error.HTTPError as e:
        codigo, resposta, enc = e.code, e.read(), None
    if codigo != esperado:
        raise RuntimeError(f"{caminho}: código {codigo}, esperado {esperado}")
    if enc == "gzip":
        resposta = gzip.decompress(resposta)
    return resposta


def operacoes_treino(i):
    assert pedido("/") == b"ok"
    json.loads(pedido("/items", {"nome": f"item{i}", "valor": i}, esperado=201))
    assert isinstance(json.loads(pedido("/items")), list)


def operacoes_teste(i):
    assert pedido("/ficheiro") == b"4096"
    assert pedido("/comprimido").startswith(b"dados ")
    assert len(pedido("/hash")) == 64
    pedido("/naoexiste", esperado=404)


operacao = operacoes_treino if modo == "treino" else operacoes_teste
try:
    with ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(operacao, range(REPETICOES)))
except Exception as e:  # any error counts as a workload failure
    print(f"FALHA ({modo}): {e!r}")
    sys.exit(1)
print(f"app {modo} na porta {porta}: OK ({REPETICOES} repetições)")
