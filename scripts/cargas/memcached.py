"""Minimal memcached client (text protocol), used as a workload.
Usage: python memcached.py treino|teste   (connects to 127.0.0.1:11211)
Exits with code 1 if any response is not the expected one."""
import socket
import sys

s = socket.create_connection(("127.0.0.1", 11211), timeout=10)


def pedido(cmd, fim):
    """Sends a command and reads the reply until it ends with one of the sequences in `fim`."""
    s.sendall(cmd.encode())
    dados = b""
    while not any(dados.endswith(f.encode()) for f in fim):
        bloco = s.recv(65536)
        if not bloco:
            break
        dados += bloco
    return dados.decode(errors="replace")


def esperar(resposta, contem):
    """Exits with code 1 if the reply does not contain the expected text."""
    if contem not in resposta:
        print(f"Resposta inesperada: {resposta!r} (esperava {contem!r})")
        sys.exit(1)


modo = sys.argv[1] if len(sys.argv) > 1 else "treino"

if modo == "treino":  # training: simple SET and GET
    for i in range(500):
        esperar(pedido(f"set k{i} 0 0 5\r\nvalor\r\n", ["\r\n"]), "STORED")
        esperar(pedido(f"get k{i}\r\n", ["END\r\n"]), "VALUE")
else:  # test: add, append, prepend, incr, decr, gets/cas, touch, delete, stats, flush_all
    esperar(pedido("add c 0 0 1\r\n5\r\n", ["\r\n"]), "STORED")
    esperar(pedido("append c 0 0 1\r\n0\r\n", ["\r\n"]), "STORED")
    esperar(pedido("prepend c 0 0 1\r\n1\r\n", ["\r\n"]), "STORED")
    esperar(pedido("incr c 7\r\n", ["\r\n"]), "157")
    esperar(pedido("decr c 2\r\n", ["\r\n"]), "155")
    r = pedido("gets c\r\n", ["END\r\n"])
    esperar(r, "VALUE")
    cas = r.split("\r\n")[0].split()[-1]
    esperar(pedido(f"cas c 0 0 2 {cas}\r\n99\r\n", ["\r\n"]), "STORED")
    esperar(pedido("touch c 100\r\n", ["\r\n"]), "TOUCHED")
    esperar(pedido("delete c\r\n", ["\r\n"]), "DELETED")
    esperar(pedido("stats\r\n", ["END\r\n"]), "STAT pid")
    esperar(pedido("flush_all\r\n", ["\r\n"]), "OK")

print(f"memcached {modo}: OK")
