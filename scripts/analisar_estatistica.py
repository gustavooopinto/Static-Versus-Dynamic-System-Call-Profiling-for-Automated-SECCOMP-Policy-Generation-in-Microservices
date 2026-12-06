#!/usr/bin/env python3
"""Statistical tests for H1 (blocked system calls), H2 (validation failures)
and, as an exploratory analysis, the CVEs neutralized. Standard library only.

Reads:  resultados/bloqueadas_{estatico_<version>,dinamico}.txt
        resultados/validacao.csv, resultados/cve_resumo.csv
Writes: resultados/estatisticas.txt

Usage: python3 scripts/analisar_estatistica.py [--estatico g231] [--desde "YYYY-MM-DD HH:MM"]
"""
import argparse, csv, re, statistics, sys
from collections import defaultdict
from math import comb


def ranks_medios(valores):
    """Ranks of the values, with tied values given the mean of their ranks."""
    ordem = sorted(range(len(valores)), key=lambda i: valores[i])
    r = [0.0] * len(valores)
    i = 0
    while i < len(ordem):
        j = i
        while j + 1 < len(ordem) and valores[ordem[j + 1]] == valores[ordem[i]]:
            j += 1
        medio = (i + j) / 2 + 1
        for k in range(i, j + 1):
            r[ordem[k]] = medio
        i = j + 1
    return r


def wilcoxon_exato(difs):
    """Exact two-sided Wilcoxon signed-rank test for paired differences.

    The null distribution is computed by dynamic programming over the mid-ranks,
    so ties are handled exactly. Zero differences are discarded.
    Returns n, the number of zeros, p and the rank-biserial correlation
    rbc = (W+ - W-) / (W+ + W-), positive when the first group is larger."""
    d = [x for x in difs if x != 0]
    n = len(d)
    if n == 0:
        return {"n": 0, "zeros": len(difs), "p": 1.0, "rbc": 0.0}
    r2 = [int(round(2 * x)) for x in ranks_medios([abs(x) for x in d])]
    total = sum(r2)
    dist = {0: 1}
    for v in r2:
        novo = defaultdict(int)
        for s, c in dist.items():
            novo[s] += c
            novo[s + v] += c
        dist = novo
    w = sum(v for v, x in zip(r2, d) if x > 0)
    desvio = abs(2 * w - total)
    fav = sum(c for s, c in dist.items() if abs(2 * s - total) >= desvio)
    return {"n": n, "zeros": len(difs) - n, "p": fav / 2 ** n,
            "rbc": (2 * w - total) / total}


def mcnemar_exato(b, c):
    """Exact two-sided McNemar test from the two discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def holm(ps):
    """Holm-adjusted p-values for a dict {name: p}."""
    ordem = sorted(ps, key=lambda k: ps[k])
    m = len(ordem)
    aj, maximo = {}, 0.0
    for i, k in enumerate(ordem):
        maximo = max(maximo, min(1.0, (m - i) * ps[k]))
        aj[k] = maximo
    return aj


def ler_bloqueadas(caminho):
    """Reads a bloqueadas_*.txt file: {image: number of blocked system calls}."""
    res = {}
    with open(caminho, encoding="utf-8") as f:
        for linha in f:
            m = re.match(r"\s*(\S+?)\.seccomp\.json:\s*(\d+)\s+bloqueadas", linha)
            if m:
                res[m.group(1)] = int(m.group(2))
    return res


def ler_validacao(caminho, desde):
    """Reads validacao.csv and keeps the last row of each (image, method) pair."""
    ultimo = {}
    with open(caminho, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if desde and r["data"] < desde:
                continue
            ultimo[(r["imagem"], r["metodo"])] = r  # the last row of each pair wins
    return ultimo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--estatico", default="g231", help="glibc graph version used for the main results")
    ap.add_argument("--outra", default="g223", help="version reported as sensitivity analysis ('' for none)")
    ap.add_argument("--desde", default="", help="ignore validation rows with an earlier 'data' value (text comparison)")
    ap.add_argument("--metodo-estatico", default="estatico")
    ap.add_argument("--metodo-dinamico", default="dinamico")
    ap.add_argument("--metodo-base", default="padrao")
    ap.add_argument("--dir", default="resultados")
    a = ap.parse_args()

    saida = []

    def p(*x):
        linha = " ".join(str(i) for i in x)
        print(linha)
        saida.append(linha)

    def fmt(x):
        return "<0.0001" if x < 0.0001 else f"{x:.4f}"

    din = ler_bloqueadas(f"{a.dir}/bloqueadas_dinamico.txt")
    versoes = [a.estatico] + ([a.outra] if a.outra else [])
    est = {v: ler_bloqueadas(f"{a.dir}/bloqueadas_estatico_{v}.txt") for v in versoes}

    p("== H1: syscalls bloqueadas (de 373), Wilcoxon exato bilateral; dif = dinamico - estatico ==")
    p1 = None
    for v in versoes:
        imgs = sorted(set(din) & set(est[v]))
        faltam = sorted((set(din) | set(est[v])) - set(imgs))
        if faltam:
            p("  AVISO: imagens sem par:", faltam)
        w = wilcoxon_exato([din[i] - est[v][i] for i in imgs])
        p(f"  estatico {v}{' (principal)' if v == a.estatico else ' (sensibilidade)'}: "
          f"n={len(imgs)} (pares sem diferenca: {w['zeros']}); "
          f"mediana estatico={statistics.median(est[v][i] for i in imgs)}, "
          f"mediana dinamico={statistics.median(din[i] for i in imgs)}; "
          f"p={fmt(w['p'])}; rank-biserial={w['rbc']:+.3f}")
        if v == a.estatico:
            p1 = w["p"]

    p("")
    p("== H2: falhas de validacao, McNemar exato bilateral ==")
    val = ler_validacao(f"{a.dir}/validacao.csv", a.desde)
    metodos = sorted({m for _, m in val})
    if a.metodo_estatico not in metodos or a.metodo_dinamico not in metodos:
        p("  ERRO: nomes de metodo na validacao.csv:", metodos,
          "- use --metodo-estatico / --metodo-dinamico / --metodo-base")
        sys.exit(1)
    imgs = sorted(set(din) & {i for i, m in val if m == a.metodo_estatico} &
                  {i for i, m in val if m == a.metodo_dinamico})
    falha = lambda i, m: val[(i, m)]["resultado"] != "OK"
    b = [i for i in imgs if falha(i, a.metodo_estatico) and not falha(i, a.metodo_dinamico)]
    c = [i for i in imgs if falha(i, a.metodo_dinamico) and not falha(i, a.metodo_estatico)]
    ambos = [i for i in imgs if falha(i, a.metodo_estatico) and falha(i, a.metodo_dinamico)]
    p2 = mcnemar_exato(len(b), len(c))
    p(f"  n={len(imgs)}; falham so no estatico (b)={len(b)} {b}; falham so no dinamico (c)={len(c)} {c}; "
      f"falham nos dois={len(ambos)} {ambos}")
    p(f"  taxa de falsos positivos: estatico={sum(falha(i, a.metodo_estatico) for i in imgs)}/{len(imgs)}, "
      f"dinamico={sum(falha(i, a.metodo_dinamico) for i in imgs)}/{len(imgs)}; p={fmt(p2)}")
    if a.metodo_base in metodos:
        bi = sorted({i for i, m in val if m == a.metodo_base})
        p(f"  base ({a.metodo_base}): {sum(falha(i, a.metodo_base) for i in bi)}/{len(bi)} falham")
    p("  Linhas usadas (ultima de cada imagem/metodo):")
    for i in imgs:
        for m in (a.metodo_estatico, a.metodo_dinamico):
            r = val[(i, m)]
            p(f"    {r['data']}  {i:10s} {m:9s} {r['resultado']}")

    p("")
    p("== Holm sobre as hipoteses principais (H1, H2) ==")
    if p1 is not None:
        aj = holm({"H1": p1, "H2": p2})
        p(f"  H1: p={fmt(p1)} -> ajustado {fmt(aj['H1'])}; H2: p={fmt(p2)} -> ajustado {fmt(aj['H2'])}")

    p("")
    p("== Exploratorio: CVEs neutralizados, Wilcoxon exato bilateral; dif = dinamico - estatico ==")
    with open(f"{a.dir}/cve_resumo.csv", newline="", encoding="utf-8") as f:
        linhas = {r["imagem"]: r for r in csv.DictReader(f)}
    for v in versoes:
        col = f"estatico_{v}"
        imgs = sorted(set(linhas) & set(din))
        try:
            ds = [int(linhas[i]["dinamico"]) - int(linhas[i][col]) for i in imgs]
        except (KeyError, ValueError):
            p(f"  coluna {col} em falta ou nao numerica")
            continue
        w = wilcoxon_exato(ds)
        p(f"  estatico {v}: n={len(imgs)}; mediana estatico={statistics.median(int(linhas[i][col]) for i in imgs)}, "
          f"mediana dinamico={statistics.median(int(linhas[i]['dinamico']) for i in imgs)}; "
          f"p={fmt(w['p'])}; rank-biserial={w['rbc']:+.3f} (sem correcao: exploratorio)")

    with open(f"{a.dir}/estatisticas.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(saida) + "\n")


if __name__ == "__main__":
    main()
