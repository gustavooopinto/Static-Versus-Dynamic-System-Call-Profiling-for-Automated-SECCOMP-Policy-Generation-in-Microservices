# Read or Watch? Static Versus Dynamic System Call Profiling for Seccomp Policies in Microservice Containers

This repository contains the scripts, Seccomp profiles, workloads, logs and results of the paper
*Read or Watch? Static Versus Dynamic System Call Profiling for Seccomp Policies in Microservice Containers*
(Gustavo Pinto and Francisco Queirós, University of Coimbra).

We compare two ways of generating a Seccomp profile for the same 19 Docker images:

- **Static:** [Confine](https://github.com/shamedgh/confine) analyzes the binaries the container runs
  and produces a deny list.
- **Dynamic:** Sysdig records the system calls the container makes during a 60 s training workload,
  and our scripts turn them into an allow list.

Each profile is then checked with a test workload different from the training one. We compare the number of system calls
blocked (H1), the number of images each profile breaks (H2), the kernel CVEs neutralized and the
runtime overhead. Docker's default profile is the baseline.

File and folder names are in Portuguese (see the [glossary](#glossary)).

## Repository layout

```
scripts/                 pipeline and analysis
  executar.sh            main pipeline (one stage per command, see below)
  digests.lock           every image pinned by digest (targets, load clients, base images)
  cargas/                workload clients and settings (memcached client, cassandra env file)
  imagens/               the Node.js and Python test applications (Dockerfile + app)
  patches/               the change made to Confine (also committed in the confine submodule)
perfis/                  Seccomp profiles
  estatico/              static, Confine with the glibc 2.31 call graph (main results)
  estatico_g223/         static, Confine with its default glibc 2.23 call graph (sensitivity)
  dinamico/              dynamic, from the Sysdig captures
  baseline/              Docker's default profile (moby/profiles, main branch, 2026-12-05)
capturas/                system calls observed per image (*.syscalls.txt) and container ids
resultados/              results, logs and CVE analysis
  diagnostico/           profiles used to find the cause of each validation failure
  controlo/              control experiment with mariadb:10.5
confine/                 Confine fork (git submodule)
ambiente_execucao_final.txt   versions recorded at run time
```

## Where each result in the paper comes from

| Paper | File |
| --- | --- |
| Per-image table (blocked calls, failures, CVEs, coverage, generation time) | `resultados/tabela_resultados.csv` |
| H1, H2, Holm correction and CVE test | `resultados/estatisticas.txt` |
| System calls blocked per profile | `resultados/bloqueadas_estatico_g231.txt`, `bloqueadas_estatico_g223.txt`, `bloqueadas_dinamico.txt`, `bloqueadas_docker_default.txt` |
| Functional validation | `resultados/validacao.csv` and `resultados/validacao_<method>_<image>.log` |
| CVEs neutralized | `resultados/cve_resumo.csv` and `resultados/cve/` |
| Runtime overhead | `resultados/overhead_resumo.csv` (raw data: `resultados/overhead.csv`) |
| Profile generation time | `resultados/tempos.csv` |
| Saturation of the dynamic capture (Fig. 2) | `resultados/saturacao_resumo.csv` (per second: `resultados/saturacao.csv`) |
| Causes of the validation failures | `resultados/diagnostico/`, `resultados/controlo/` |
| Image versions | `scripts/digests.lock` |

`validacao.csv` keeps every validation run; the analysis uses the last row of each image and method.

## Environment used

| Component | Version |
| --- | --- |
| Host | Intel Core i7-11800H, Windows 10.0.26300, WSL 2.6.1, 15.6 GiB RAM (7.6 GiB available to the WSL2 VM) |
| Guest | Ubuntu 24.04.3 LTS, Microsoft Linux kernel 6.6.87.2 |
| Container engine | Docker 29.9.1, runc 1.3.4, cgroup v2 (systemd), overlayfs |
| Tracing | Sysdig 0.41.4 with the modern eBPF probe (`--modern-bpf`) |
| Analysis | Python 3.12.3, packages in `requirements.txt` |

The system call universe (373 calls) is read from
`/usr/include/x86_64-linux-gnu/asm/unistd_64.h`, provided on Ubuntu 24.04 by `linux-libc-dev` 6.8.

## Requirements

- Linux x86-64 (or WSL2) with `sudo`, Docker and runc.
- Sysdig, with the modern eBPF probe if the kernel has no Sysdig module (as on WSL2).
- Python 3 and the packages in `requirements.txt` (`pip install -r requirements.txt`).
- The dependencies of Confine itself, listed in its
  [installation guide](https://www3.cs.stonybrook.edu/~sghavamnia/confine/installationguide.html).
- The kernel headers package (`linux-libc-dev` on Debian and Ubuntu).

Clone with the submodule:

```
git clone --recursive <this repository>
cd <this repository>
pip install -r requirements.txt
```

## Reproducing the results

All commands run from the repository root. `scripts/executar.sh` takes a stage and, optionally,
a list of images; without images it uses all 19. Each run writes a log to `resultados/execucao_*.log`.

`scripts/digests.lock` already pins every image to the version used in the paper. The `fixar` stage
only adds images that are missing from it, so it is not needed to reproduce the study.

### Only the analysis (from the data in this repository)

These steps need neither Docker nor Sysdig and reproduce the numbers in the paper exactly:

```
python3 scripts/analisar_estatistica.py   # H1, H2, Holm, CVE test -> resultados/estatisticas.txt
python3 scripts/tabela_resultados.py      # per-image table        -> resultados/tabela_resultados.csv
python3 scripts/analisar_overhead.py resultados/overhead.csv "2026-12-05 17:26"   # -> overhead_resumo.csv
```

The second argument of `analisar_overhead.py` ignores the test rows recorded before the overhead run.
`tabela_resultados.py` also reads the system call table from
`/usr/include/x86_64-linux-gnu/asm/unistd_64.h`, so it needs the kernel headers package.

### The full experiment

Regenerating the profiles reruns the containers, so small differences from the published profiles
are possible.

```
# 1. Check that the training and test workloads work without Seccomp (optional)
scripts/executar.sh cargas

# 2. Static profiles (Confine + runtime system calls allowed for runc)
GLIBC_GRAFO=glibc.2.31.callgraph scripts/executar.sh estatico   # main results (perfis/estatico)
# Without GLIBC_GRAFO, Confine uses its default graph (glibc 2.23), as in perfis/estatico_g223.

# 3. Dynamic profiles (Sysdig capture during 60 s of training workload)
scripts/executar.sh dinamico

# 4. Functional validation with the test workload (static, dynamic and Docker default)
METODOS="estatico dinamico padrao" scripts/executar.sh validacao

# 5. System calls blocked per profile
python3 scripts/contar_bloqueadas.py perfis/estatico      > resultados/bloqueadas_estatico_g231.txt
python3 scripts/contar_bloqueadas.py perfis/estatico_g223 > resultados/bloqueadas_estatico_g223.txt
python3 scripts/contar_bloqueadas.py perfis/dinamico      > resultados/bloqueadas_dinamico.txt
python3 scripts/contar_docker_default.py perfis/baseline/docker-default.seccomp.json resultados/bloqueadas_docker_default.txt
# (scripts/executar.sh analise prints the same counts and compares the profiles)

# 6. CVEs neutralized (uses Confine's CVE mapping)
python3 scripts/gerar_filtro_cve.py
bash scripts/correr_cve.sh
python3 scripts/resumo_cve.py

# 7. Runtime overhead (nginx, redis and tomcat; 10 repetitions)
REPS=10 scripts/executar.sh overhead

# 8. Statistics and per-image table
python3 scripts/analisar_estatistica.py
python3 scripts/tabela_resultados.py

# 9. Saturation of the dynamic capture (needs the .scap captures of step 3)
python3 scripts/saturacao.py
```

The training and test workloads of each image are defined in `configurar()` in `scripts/executar.sh`.

## Notes

- The Sysdig captures (`capturas/*.scap`) are not included because of their size; the system calls
  extracted from them are in `capturas/*.syscalls.txt`.
- The Confine fork adds two changes to upstream commit `a75dad3`: Sysdig runs with its modern eBPF
  probe, and the commands Confine runs inside the container use `docker exec -u root`, because with
  a non-root default user (for example in memcached) `su` waited for a password.
- `scripts/corrigir_perfis_runc.py` allows in the static profiles four system calls that runc 1.3.4
  needs (`statx`, `pivot_root`, `fstatfs`, `getcwd`); the dynamic profiles always allow `statx` and
  `pivot_root`.
- Static profiles were first built with Confine's default glibc call graph (glibc 2.23). In that
  run mariadb and mysql failed because recent glibc implements `nanosleep` with `clock_nanosleep`,
  which the 2.23 graph does not contain. The static profiles were then rebuilt with the glibc 2.31
  graph, which gives the main results; the 2.23 profiles are kept in `perfis/estatico_g223` and
  reported as a sensitivity analysis.
- `mariadb-antigo` (mariadb:10.5) is a control experiment that tested this explanation: with the
  2.31 graph its static profile starts. It is not part of the 19 images.
- The final results come from the runs of 5 December 2026: static profiles with the glibc 2.31
  graph (14:05–16:06), validation (16:06–16:25) and overhead (17:26–18:08). The logs of each run
  are in `resultados/execucao_*.log`.

## Glossary

| Portuguese | English |
| --- | --- |
| `estatico` / `dinamico` | static / dynamic |
| `padrao` | Docker's default profile |
| `perfis` | profiles |
| `capturas` | captures |
| `resultados` | results |
| `validacao` | validation |
| `cargas`, `treino`, `teste` | workloads, training, test |
| `bloqueadas` | blocked (system calls) |
| `tempos` | times |

## License

Our scripts are released under the MIT License (see `LICENSE`). Confine is distributed under its own
MIT License (see `confine/LICENSE`). `perfis/baseline/docker-default.seccomp.json` is Docker's default
profile, taken from [moby/profiles](https://github.com/moby/profiles) under that project's license.