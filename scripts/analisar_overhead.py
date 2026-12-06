"""Runtime overhead analysis: no Seccomp / Docker default / static / dynamic.
Usage: python3 scripts/analisar_overhead.py [resultados/overhead.csv] ["YYYY-MM-DD HH:MM"]
The second argument is the time from which rows are used (earlier test rows are ignored).
Writes resultados/overhead_resumo.csv. Comparisons are paired by repetition (each
repetition runs the 4 conditions in random order); exact Wilcoxon test; Holm correction."""
import csv, sys, itertools, numpy as np
from scipy import stats

ficheiro = sys.argv[1] if len(sys.argv) > 1 else "resultados/overhead.csv"
desde = sys.argv[2] if len(sys.argv) > 2 else ""
CONDS = ["sem", "padrao", "estatico", "dinamico"]

d = {}
for r in csv.DictReader(open(ficheiro)):
    if r["data"] < desde or r["metrica"] == "estado":
        continue
    d.setdefault((r["imagem"], r["metrica"]), {}).setdefault(r["condicao"], {})[int(r["rep"])] = float(r["valor"])

def wilcoxon_exato(x):
    """Exact two-sided Wilcoxon signed-rank test by enumerating all sign assignments."""
    x = np.array([v for v in x if v != 0]); n = len(x)
    if n == 0: return 1.0
    r = stats.rankdata(np.abs(x)); w = min(r[x > 0].sum(), r[x < 0].sum()); cnt = 0
    for s in itertools.product([1, -1], repeat=n):
        wp = (r * (np.array(s) > 0)).sum()
        cnt += min(wp, r.sum() - wp) <= w + 1e-9
    return cnt / 2 ** n

saida = []; res = []
for (img, met), cs in sorted(d.items()):
    reps = sorted(set.intersection(*[set(cs[c]) for c in CONDS]))
    print(f"\n== {img} / {met}  (n={len(reps)} repetições completas)")
    for c in CONDS:
        v = np.array([cs[c][i] for i in reps])
        linha = f"  {c:9s} mediana {np.median(v):9.0f} [{np.percentile(v,25):9.0f}-{np.percentile(v,75):9.0f}] CV {v.std(ddof=1)/v.mean():5.1%}"
        vs = ""
        if c != "sem":
            dif = [(cs[c][i] - cs["sem"][i]) / cs["sem"][i] for i in reps]
            p = wilcoxon_exato([cs[c][i] - cs["sem"][i] for i in reps])
            linha += f" | vs sem {np.median(dif):+6.2%} (p={p:.3f})"
            res.append((img, met, c, "sem", np.median(dif), p)); vs = f"{np.median(dif):.4f}"
        print(linha)
        saida.append([img, met, c, len(reps), f"{np.median(v):.1f}", f"{np.percentile(v,25):.1f}", f"{np.percentile(v,75):.1f}", f"{v.std(ddof=1)/v.mean():.4f}", vs])
    for a, b in [("estatico", "padrao"), ("dinamico", "padrao"), ("estatico", "dinamico")]:
        dif = [(cs[a][i] - cs[b][i]) / cs[b][i] for i in reps]
        p = wilcoxon_exato([cs[a][i] - cs[b][i] for i in reps])
        print(f"  {a} vs {b}: {np.median(dif):+6.2%} (p={p:.3f})")
        res.append((img, met, a, b, np.median(dif), p))

ps = np.array([r[5] for r in res]); ordem = np.argsort(ps); m = len(ps); adj = np.empty(m); acum = 0
for k, i in enumerate(ordem):
    acum = max(acum, (m - k) * ps[i]); adj[i] = min(1, acum)
print(f"\nComparações: {m}; p mínimo bruto {ps.min():.3f}; p mínimo após Holm {adj.min():.3f}")
for r, a in zip(res, adj):
    if r[5] < 0.05: print(f"  p<0.05 bruto: {r[0]}/{r[1]} {r[2]} vs {r[3]}: {r[4]:+.2%} (p={r[5]:.3f}, Holm {a:.3f})")
with open("resultados/overhead_resumo.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["imagem", "metrica", "condicao", "n_reps", "mediana", "q1", "q3", "cv", "variacao_vs_sem"]); w.writerows(saida)
print("Escrito resultados/overhead_resumo.csv")