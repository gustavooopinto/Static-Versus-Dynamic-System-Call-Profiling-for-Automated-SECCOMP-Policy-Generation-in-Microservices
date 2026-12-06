# Scripts

All scripts run from the repository root. `executar.sh` runs the experiment stage by stage and calls
several of the other scripts; the rest are run on their own for counting, CVE analysis and statistics.
The scripts refer to each other by path, so they all stay in this folder.

The files below are grouped in the order they are used.

## 1. Pipeline

| File | What it does |
| --- | --- |
| `executar.sh` | Main pipeline: `scripts/executar.sh <stage> [images...]`. Stages: `estatico` (static profiles), `dinamico` (dynamic profiles), `validacao` (functional validation), `overhead` (runtime overhead), `analise` (counts and comparison of the profiles), `cargas` (checks the training and test workloads without Seccomp), `reextrair` (extracts the system calls again from existing captures), `arranque` (start-up check only; not used for the results), `fixar` (adds images missing from `digests.lock`) and `tudo` (`estatico`, `dinamico`, `validacao` and `analise`). The training and test workload of each image are defined in its `configurar()` function. |
| `digests.lock` | Every image pinned by digest: the 19 targets, the load clients and the base images of our test applications. |

## 2. Image selection (before the experiment)

| File | What it does |
| --- | --- |
| `verificar_imagens.sh` | Checks whether each candidate image starts on its own, without Seccomp. Used only to choose the dataset. |

## 3. Profile generation

| File | What it does |
| --- | --- |
| `corrigir_perfis_runc.py` | Copies the static profiles produced by Confine to `perfis/estatico`, allowing four system calls that runc 1.3.4 needs (`statx`, `pivot_root`, `fstatfs`, `getcwd`). Called by `executar.sh estatico`. |
| `gerar_perfil_dinamico.py` | Turns the list of system calls observed by Sysdig into an allow-list profile, adding `statx` and `pivot_root` and translating Sysdig names to kernel names. Called by `executar.sh dinamico`. |
| `patches/confine-exec-root.patch` | The change made to Confine so that its `docker exec` commands run as root. It is already committed in the `confine` submodule; the patch documents it. |

## 4. Workloads

| File | What it does |
| --- | --- |
| `cargas/memcached.py` | memcached client (text protocol): set and get for training; add, append, prepend, incr, decr, cas, touch, delete, stats and flush_all for testing. |
| `cargas/app.py` | Client for the Node.js and Python test applications: GET and POST for training; file, compressed, hash and 404 requests for testing. |
| `cargas/cassandra.env` | Memory settings for cassandra, passed as an environment file. |
| `imagens/node/`, `imagens/python/` | The Node.js and Python test applications (Dockerfile and code), with the same endpoints in both languages. |

The other workloads use clients that already exist in pinned images (`ab`, `redis-benchmark`,
`pgbench`, `cqlsh`, PerfTest and the database clients); their commands are in `executar.sh`.

## 5. Counting and comparison

| File | What it does |
| --- | --- |
| `contar_bloqueadas.py` | Counts the system calls each profile in a folder blocks, out of the universe read from the kernel headers. Produces the `resultados/bloqueadas_*.txt` files. |
| `contar_docker_default.py` | Counts the system calls blocked by Docker's default profile, evaluating its conditions for an x86-64 container without extra capabilities. |
| `comparar_perfis.py` | Compares the static and dynamic profiles: allowed system calls, coverage and disagreements. Called by `executar.sh analise`. |

## 6. CVE analysis

Run in this order:

| File | What it does |
| --- | --- |
| `gerar_filtro_cve.py` | Writes the blocked system calls of every profile in the input format of Confine's `filterProfileToCve.py`. |
| `correr_cve.sh` | Runs Confine's `filterProfileToCve.py` for each image and method. |
| `resumo_cve.py` | Counts the CVEs neutralized per image and method into `resultados/cve_resumo.csv`. |

## 7. Statistics and tables

| File | What it does |
| --- | --- |
| `analisar_estatistica.py` | H1 (Wilcoxon), H2 (McNemar), Holm correction and the exploratory CVE test; writes `resultados/estatisticas.txt`. |
| `tabela_resultados.py` | Builds the per-image table of the paper; writes `resultados/tabela_resultados.csv`. |
| `analisar_overhead.py` | Summarizes the overhead measurements and compares the conditions (paired exact Wilcoxon, Holm); writes `resultados/overhead_resumo.csv`. |
| `saturacao.py` | Replays each Sysdig capture and records when each system call first appeared; writes `resultados/saturacao.csv` and `resultados/saturacao_resumo.csv`. Needs the `.scap` captures, which are not in the repository. |

## 8. Diagnosis

| File | What it does |
| --- | --- |
| `diagnostico_remover.py` | Copies a static profile without the given system calls. Used to find which call caused each validation failure; it does not change the results. |