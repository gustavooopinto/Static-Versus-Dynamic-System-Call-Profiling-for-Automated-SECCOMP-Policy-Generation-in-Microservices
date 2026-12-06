"""Counts the system calls blocked by each profile, out of the kernel's universe (unistd_64.h).
Usage: python3 scripts/contar_bloqueadas.py <profile_folder>"""
import json, glob, os, re, sys

HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
universo = set(re.findall(r"#define __NR_(\w+)", open(HDR).read()))

print(f"Universo: {len(universo)} syscalls")
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.json"))):
    p = json.load(open(f))
    allow = {n for r in p.get("syscalls", []) if r.get("action") == "SCMP_ACT_ALLOW" for n in r.get("names", [])}
    deny = {n for r in p.get("syscalls", []) if r.get("action") != "SCMP_ACT_ALLOW" for n in r.get("names", [])}
    bloq = (deny & universo) if p.get("defaultAction") == "SCMP_ACT_ALLOW" else (universo - allow)
    print(f"  {os.path.basename(f)}: {len(bloq)} bloqueadas")