"""Diagnosis only (does not change the results): copies a static profile without the given system calls.
Usage: python3 scripts/diagnostico_remover.py <profile.json> <output.json> <syscall> [<syscall> ...]"""
import json, sys
p = json.load(open(sys.argv[1])); tirar = set(sys.argv[3:])
for r in p.get("syscalls", []):
    if r.get("action") != "SCMP_ACT_ALLOW":
        r["names"] = [n for n in r["names"] if n not in tirar]
json.dump(p, open(sys.argv[2], "w"), indent=2)
