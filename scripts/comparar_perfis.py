"""Compares static and dynamic profiles: allowed system calls, coverage and disagreements.
Usage: python3 scripts/comparar_perfis.py"""
import json, re, os

HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
U = set(re.findall(r"#define __NR_(\w+)", open(HDR).read()))

def permitidas(f):
    p = json.load(open(f))
    allow = {n for r in p["syscalls"] if r.get("action") == "SCMP_ACT_ALLOW" for n in r["names"]}
    deny = {n for r in p["syscalls"] if r.get("action") != "SCMP_ACT_ALLOW" for n in r["names"]}
    return (U - deny) if p["defaultAction"] == "SCMP_ACT_ALLOW" else (allow & U)

for f in sorted(os.listdir("perfis/dinamico")):
    nome = f.split(".")[0]
    fe = f"perfis/estatico/{f}"
    if not os.path.exists(fe):
        print(f"== {nome}: sem perfil estático, a saltar"); continue
    E, D = permitidas(fe), permitidas(f"perfis/dinamico/{f}")
    print(f"== {nome}")
    print(f"  Permitidas: estático {len(E)} | dinâmico {len(D)}")
    print(f"  Cobertura (dinâmico ∩ estático / estático): {len(D & E)}/{len(E)} = {100*len(D & E)/len(E):.1f}%")
    print(f"  Usadas na captura mas BLOQUEADAS pelo estático ({len(D - E)}): {sorted(D - E)}")