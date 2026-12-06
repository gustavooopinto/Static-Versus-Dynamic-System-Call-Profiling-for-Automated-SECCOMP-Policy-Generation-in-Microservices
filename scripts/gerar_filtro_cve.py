#!/usr/bin/env python3
"""Writes -f files (the format of Confine's profile.report.details.csv) with the
system calls BLOCKED by each profile, as input to filterProfileToCve.py.
Line: index;image;0;0;0;0;0;{set of blocked system calls}"""
import json, glob, os, re

HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
universo = set()
for l in open(HDR):
    m = re.match(r"#define __NR_(\w+)\s+\d+", l)
    if m:
        universo.add(m.group(1))

FONTES = {
    "estatico_g223": "perfis/estatico_g223",
    "estatico_g231": "perfis/estatico",
    "dinamico": "perfis/dinamico",
}
OUT = "resultados/cve"
os.makedirs(OUT, exist_ok=True)

def bloqueadas(p):
    allow = {n for r in p.get("syscalls", []) if r.get("action") == "SCMP_ACT_ALLOW" for n in r.get("names", [])}
    deny = {n for r in p.get("syscalls", []) if r.get("action") != "SCMP_ACT_ALLOW" for n in r.get("names", [])}
    return (deny & universo) if p.get("defaultAction") == "SCMP_ACT_ALLOW" else (universo - allow)

print("Universo:", len(universo), "syscalls")
for met, pasta in FONTES.items():
    linhas = []
    for f in sorted(glob.glob(os.path.join(pasta, "*.json"))):
        img = os.path.basename(f).replace(".seccomp.json", "")
        if "antigo" in img:
            continue
        b = bloqueadas(json.load(open(f)))
        linhas.append("%d;%s;0;0;0;0;0;%s" % (len(linhas) + 1, img, repr(set(sorted(b)))))
    open(os.path.join(OUT, "filtro_%s.csv" % met), "w").write("\n".join(linhas) + "\n")
    print("%-14s %2d imagens -> %s/filtro_%s.csv" % (met, len(linhas), OUT, met))

dd = {l.strip() for l in open("resultados/bloqueadas_docker_default.txt") if l.strip()}
dd &= universo
open(os.path.join(OUT, "filtro_docker_default.csv"), "w").write("1;docker-default;0;0;0;0;0;%s\n" % repr(set(sorted(dd))))
print("docker_default: %d bloqueadas" % len(dd))
