#!/usr/bin/env python3
"""Summarizes the CVEs neutralized per image and method (output of filterProfileToCve.py)."""
import csv, os

def conta(p):
    """Number of lines (CVEs) in an output file, or None if it does not exist."""
    return sum(1 for _ in open(p)) if os.path.exists(p) else None

# Total number of CVEs considered (same selection rule as filterProfileToCve.py)
ids = set()
for l in open("confine/cve.files/cveToStartNodes.csv.validated"):
    c = l.rstrip("\n").split(";")
    if len(c) <= 2 or int(c[2]) == 1:
        ids.add(c[0])
n_main = len(ids)
for l in open("confine/cve.files/cve.to.syscall.manual"):
    if l.strip():
        ids.add(l.strip().split(";")[0])
print("CVEs consideradas: %d (principal %d, manual acrescenta %d)" % (len(ids), n_main, len(ids) - n_main))

mets = ["estatico_g223", "estatico_g231", "dinamico"]
imgs = sorted(f.split(".filtro")[0] for f in os.listdir("resultados/cve/estatico_g231") if f.endswith(".filtro.csv"))
linhas = []
print("%-12s %13s %13s %9s" % ("imagem", "estatico_g223", "estatico_g231", "dinamico"))
for i in imgs:
    v = [conta("resultados/cve/%s/%s.container.csv" % (m, i)) for m in mets]
    linhas.append([i] + v)
    print("%-12s %13s %13s %9s" % (i, *v))
dd = conta("resultados/cve/docker_default/docker-default.container.csv")
print("Docker default (lista medida, 70): %s" % dd)
with open("resultados/cve_resumo.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["imagem"] + mets)
    w.writerows(linhas)
    w.writerow(["docker_default", dd, dd, dd])
