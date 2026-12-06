#!/usr/bin/env python3
"""Saturation of the dynamic capture: how many distinct system calls the container
had made by each second of the capture.

For each image, reads capturas/<image>.scap with the same filter as the
extraction (target container, without runc's PARENT process) and records when
each system call first appears. Names are converted and filtered as in
scripts/gerar_perfil_dinamico.py, and the final set is compared with
capturas/<image>.syscalls.txt.

t = 0 is the first event of the container. The training window is approximated
by [wait, wait + 60 s], using each image's start-up wait (executar.sh).

Writes resultados/saturacao.csv (image, second, distinct) and
resultados/saturacao_resumo.csv.
Usage: python3 scripts/saturacao.py [images...]
"""
import csv, re, subprocess, sys

ESPERA = {"nginx": 15, "httpd": 15, "redis": 15, "postgres": 20, "mysql": 45,
          "mariadb": 30, "memcached": 15, "mongo": 20, "caddy": 15, "traefik": 15,
          "registry": 15, "influxdb": 20, "tomcat": 20, "zookeeper": 20,
          "cassandra": 90, "rabbitmq": 30, "wordpress": 20, "node": 10, "python": 10}
TREINO = 60
NOMES_SYSDIG = {"pread": "pread64", "pwrite": "pwrite64", "prlimit": "prlimit64"}
HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
UNIVERSO = set(re.findall(r"#define __NR_(\w+)", open(HDR).read()))


def primeiras_vezes(img):
    """Seconds from the first container event to the first occurrence of each system call."""
    cid = open(f"capturas/{img}.cid").read().strip()
    filtro = f'container.id={cid} and not proc.name contains "runc:[0"'
    cmd = ["sudo", "sysdig", "-r", f"capturas/{img}.scap", "-p", "%evt.rawtime %evt.type", filtro]
    primeira, t0 = {}, None
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as p:
        for linha in p.stdout:
            partes = linha.split()
            if len(partes) != 2 or not partes[0].isdigit():
                continue
            ns, nome = int(partes[0]), NOMES_SYSDIG.get(partes[1], partes[1])
            if nome not in UNIVERSO:
                continue
            if t0 is None:
                t0 = ns
            if nome not in primeira:
                primeira[nome] = (ns - t0) / 1e9
    return primeira


def main():
    imgs = sys.argv[1:] or list(ESPERA)
    serie, resumo = [], []
    for img in imgs:
        primeira = primeiras_vezes(img)
        esperado = {NOMES_SYSDIG.get(l.strip(), l.strip())
                    for l in open(f"capturas/{img}.syscalls.txt") if l.strip()} & UNIVERSO
        aviso = "" if set(primeira) == esperado else \
            f"DIFERE do syscalls.txt ({len(primeira)} vs {len(esperado)})"
        tempos = sorted(primeira.values())
        fim = int(tempos[-1]) + 1 if tempos else 0
        for s in range(fim + 1):
            serie.append((img, s, sum(1 for t in tempos if t <= s)))
        e = ESPERA.get(img, 0)
        conta = lambda limite: sum(1 for t in tempos if t <= limite)
        linha = {
            "imagem": img,
            "total": len(tempos),
            "ate_fim_espera": conta(e),
            "ate_fim_treino": conta(e + TREINO),
            "novas_ultimos_10s_treino": conta(e + TREINO) - conta(e + TREINO - 10),
            "novas_depois_treino": len(tempos) - conta(e + TREINO),
            "ultima_nova_s": round(tempos[-1], 1) if tempos else "",
            "aviso": aviso,
        }
        resumo.append(linha)
        print(",".join(str(v) for v in linha.values()), flush=True)

    with open("resultados/saturacao.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["imagem", "segundo", "distintas"])
        w.writerows(serie)
    with open("resultados/saturacao_resumo.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(resumo[0]))
        w.writeheader()
        w.writerows(resumo)
    print("Escrito resultados/saturacao.csv e resultados/saturacao_resumo.csv")


if __name__ == "__main__":
    main()
