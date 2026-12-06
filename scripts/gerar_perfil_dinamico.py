"""Builds an allow-list Seccomp profile (defaultAction ERRNO) from the observed system calls.
Usage: python3 scripts/gerar_perfil_dinamico.py <list.syscalls.txt> <profile.json>"""
import json, re, sys

RUNTIME = {"statx", "pivot_root"}   # runtime system calls that runc needs (also allowed in static profiles)
NOMES_SYSDIG = {"pread": "pread64", "pwrite": "pwrite64", "prlimit": "prlimit64"}  # Sysdig name -> kernel name
INTERNOS = {"procexit", "signaldeliver", "switch", "container", "notification", "drop"}  # Sysdig events, not system calls

HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
universo = set(re.findall(r"#define __NR_(\w+)", open(HDR).read()))

entrada, saida = sys.argv[1], sys.argv[2]
observados = {l.strip() for l in open(entrada) if l.strip()}
convertidos = {NOMES_SYSDIG.get(n, n) for n in observados}
validas = convertidos & universo
internos = sorted(observados & INTERNOS)
desconhecidos = sorted(convertidos - universo - INTERNOS)
permitidas = sorted(validas | RUNTIME)

perfil = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
    "syscalls": [{"names": permitidas, "action": "SCMP_ACT_ALLOW"}],
}
json.dump(perfil, open(saida, "w"), indent=2)
print(f"Syscalls válidas: {len(validas)} | Permitidas no perfil: {len(permitidas)} | "
      f"Convertidas: {sorted(n for n in observados if n in NOMES_SYSDIG)} | Internos ignorados: {internos}")
print(f"DESCONHECIDOS (verificar!): {desconhecidos}")