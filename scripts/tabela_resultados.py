#!/usr/bin/env python3
"""Builds the per-image results table: blocked system calls (static, dynamic),
validation (static, dynamic, Docker default), CVEs neutralized, profile
generation time and coverage.

Coverage = share of the system calls allowed by the static profile that the
dynamic profile also allows (that is, that were observed during training).

Writes resultados/tabela_resultados.csv and prints a summary.
Usage: python3 scripts/tabela_resultados.py [--hdr PATH] [--estatico perfis/estatico]
"""
import argparse, csv, json, os, re, statistics, sys

ALLOW = "SCMP_ACT_ALLOW"


def universo(hdr):
    """System call names and numbers from the kernel header: {name: number}."""
    nums = {}
    with open(hdr, encoding="utf-8") as f:
        for linha in f:
            m = re.match(r"#define\s+__NR_(\w+)\s+(\d+)", linha)
            if m:
                nums[m.group(1)] = int(m.group(2))
    return nums


def hdr_de_contar_bloqueadas():
    """Header path used by contar_bloqueadas.py, so both scripts use the same universe."""
    try:
        txt = open("scripts/contar_bloqueadas.py", encoding="utf-8").read()
    except OSError:
        return None
    m = re.search(r"""HDR\s*=\s*['"]([^'"]+)['"]""", txt)
    return m.group(1) if m else None


def bloqueadas_do_perfil(caminho, univ):
    """Returns (blocked, conditional) system calls for a profile in Docker's format."""
    p = json.load(open(caminho, encoding="utf-8"))
    default_allow = p.get("defaultAction") == ALLOW
    listadas_allow, listadas_outras, cond = set(), set(), set()
    for r in p.get("syscalls", []):
        nomes = r.get("names") or ([r["name"]] if "name" in r else [])
        if r.get("args"):
            cond.update(nomes)
        (listadas_allow if r.get("action") == ALLOW else listadas_outras).update(nomes)
    if default_allow:
        bloq = listadas_outras & univ
    else:
        bloq = univ - listadas_allow
    return bloq, cond


def contagens_txt(caminho):
    """Reads a bloqueadas_*.txt file: {image: number of blocked system calls}."""
    res = {}
    if not os.path.exists(caminho):
        return res
    for linha in open(caminho, encoding="utf-8"):
        m = re.match(r"\s*(\S+?)\.seccomp\.json:\s*(\d+)\s+bloqueadas", linha)
        if m:
            res[m.group(1)] = int(m.group(2))
    return res


def ultimo_por_par(caminho, campo):
    """Value of a column in the last row of each (image, method) pair of a CSV file."""
    res = {}
    if not os.path.exists(caminho):
        return res
    with open(caminho, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            res[(r["imagem"], r["metodo"])] = r[campo]   # the last row wins
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hdr")
    ap.add_argument("--estatico", default="perfis/estatico")
    ap.add_argument("--dinamico", default="perfis/dinamico")
    ap.add_argument("--versao", default="g231", help="glibc graph version of the profiles in --estatico")
    a = ap.parse_args()

    hdr = a.hdr or hdr_de_contar_bloqueadas()
    if not hdr:
        sys.exit("Nao encontrei HDR em scripts/contar_bloqueadas.py; use --hdr")
    nums = universo(hdr)
    univ = set(nums)
    print(f"Universo: {len(univ)} syscalls ({hdr})")

    txt_est = contagens_txt(f"resultados/bloqueadas_estatico_{a.versao}.txt")
    txt_din = contagens_txt("resultados/bloqueadas_dinamico.txt")
    imgs = sorted(set(txt_est) & set(txt_din))
    val = ultimo_por_par("resultados/validacao.csv", "resultado")
    tempos = ultimo_por_par("resultados/tempos.csv", "segundos")
    cves = {}
    if os.path.exists("resultados/cve_resumo.csv"):
        with open("resultados/cve_resumo.csv", newline="", encoding="utf-8") as f:
            cves = {r["imagem"]: r for r in csv.DictReader(f)}

    linhas, avisos = [], []
    for i in imgs:
        be, ce = bloqueadas_do_perfil(f"{a.estatico}/{i}.seccomp.json", univ)
        bd, cd = bloqueadas_do_perfil(f"{a.dinamico}/{i}.seccomp.json", univ)
        if len(be) != txt_est[i]:
            avisos.append(f"{i}: estatico calculado {len(be)} != {txt_est[i]} no txt")
        if len(bd) != txt_din[i]:
            avisos.append(f"{i}: dinamico calculado {len(bd)} != {txt_din[i]} no txt")
        if ce or cd:
            avisos.append(f"{i}: regras com argumentos (estatico {len(ce)}, dinamico {len(cd)})")
        ae, ad = univ - be, univ - bd
        so_din = bd - be   # allowed by the static profile, blocked by the dynamic one
        so_est = be - bd   # blocked by the static profile, allowed by the dynamic one
        linhas.append({
            "imagem": i,
            "bloq_estatico": len(be), "bloq_dinamico": len(bd),
            "pct_estatico": round(100 * len(be) / len(univ), 1),
            "pct_dinamico": round(100 * len(bd) / len(univ), 1),
            "val_estatico": val.get((i, "estatico"), "NA"),
            "val_dinamico": val.get((i, "dinamico"), "NA"),
            "val_padrao": val.get((i, "padrao"), "NA"),
            "cve_estatico": cves.get(i, {}).get(f"estatico_{a.versao}", "NA"),
            "cve_dinamico": cves.get(i, {}).get("dinamico", "NA"),
            "tempo_estatico_s": tempos.get((i, "estatico"), "NA"),
            "tempo_dinamico_s": tempos.get((i, "dinamico"), "NA"),
            "cobertura_pct": round(100 * len(ae & ad) / len(ae), 1) if ae else "NA",
            "so_dinamico_bloqueia": len(so_din),
            "so_dinamico_bloqueia_nr424": sum(1 for s in so_din if nums[s] >= 424),
            "so_estatico_bloqueia": len(so_est),
        })

    if not linhas:
        sys.exit("Nenhuma imagem com contagens nos dois ficheiros bloqueadas_*.txt")
    with open("resultados/tabela_resultados.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)

    cols = list(linhas[0])
    print(",".join(cols))
    for l in linhas:
        print(",".join(str(l[c]) for c in cols))
    print()
    for c in ("bloq_estatico", "bloq_dinamico", "cobertura_pct", "so_dinamico_bloqueia",
              "so_dinamico_bloqueia_nr424", "so_estatico_bloqueia",
              "tempo_estatico_s", "tempo_dinamico_s"):
        v = [float(l[c]) for l in linhas if l[c] != "NA"]
        if v:
            print(f"{c}: mediana={statistics.median(v):g} min={min(v):g} max={max(v):g} (n={len(v)})")
    print("Avisos:" if avisos else "Sem avisos: contagens calculadas = ficheiros txt.")
    for x in avisos:
        print("  " + x)


if __name__ == "__main__":
    main()
