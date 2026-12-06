"""Counts the system calls blocked by Docker's default profile (moby/profiles),
evaluating its conditions (includes/excludes) for an x86-64 container WITHOUT extra
capabilities on kernel 6.6. Usage: python3 scripts/contar_docker_default.py <profile.json> [blocked_output.txt]"""
import json, re, sys

HDR = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
universo = set(re.findall(r"#define __NR_(\w+)", open(HDR).read()))

# Docker's default capabilities (only CAP_SYS_CHROOT has an associated Seccomp rule)
CAPS = {"CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_MKNOD","CAP_NET_RAW",
        "CAP_SETGID","CAP_SETUID","CAP_SETFCAP","CAP_SETPCAP","CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT","CAP_KILL","CAP_AUDIT_WRITE"}
KERNEL = (6, 6)

def aplica(r):
    """True if a rule applies to this container (capabilities, architecture, kernel)."""
    inc, exc = r.get("includes") or {}, r.get("excludes") or {}
    if "caps" in inc and not set(inc["caps"]) & CAPS: return False
    if "arches" in inc and not set(inc["arches"]) & {"amd64"}: return False
    if "minKernel" in inc and KERNEL < tuple(int(x) for x in inc["minKernel"].split(".")): return False
    if "caps" in exc and set(exc["caps"]) & CAPS: return False
    if "arches" in exc and set(exc["arches"]) & {"amd64"}: return False
    return True

p = json.load(open(sys.argv[1]))
assert p["defaultAction"] == "SCMP_ACT_ERRNO"
livres, com_args = set(), set()
for r in p["syscalls"]:
    if r["action"] != "SCMP_ACT_ALLOW" or not aplica(r): continue
    (com_args if r.get("args") else livres).update(r["names"])
livres &= universo; com_args &= universo
permitidas = livres | com_args
bloq = sorted(universo - permitidas)
print(f"Universo: {len(universo)} | permitidas sem condições: {len(livres)} | permitidas só com certos argumentos (e não livres): {len(com_args - livres)}")
print(f"Bloqueadas (universo - permitidas): {len(bloq)}")
print(f"Bloqueadas se as 'só com argumentos' contassem como bloqueadas: {len(universo - livres)}")
if len(sys.argv) > 2:
    open(sys.argv[2], "w").write("\n".join(bloq) + "\n")
print("Bloqueadas:", " ".join(bloq))
