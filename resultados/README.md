# Results

This folder holds everything the pipeline produced. The scripts write here directly, so the files keep
the names the scripts give them. Start with the summary files: they hold every number in the paper.
The logs are the raw evidence behind them.

## Summary files (start here)

| File | Contents |
| --- | --- |
| `tabela_resultados.csv` | One row per image: system calls blocked, validation result, CVEs neutralized, generation time and coverage, for the static (glibc 2.31) and dynamic profiles. This is the per-image table of the paper. |
| `estatisticas.txt` | Statistical tests: H1 (Wilcoxon), H2 (McNemar), Holm correction and the exploratory CVE test. |
| `bloqueadas_estatico_g231.txt` | System calls blocked by each static profile (glibc 2.31 graph, main results), out of 373. |
| `bloqueadas_estatico_g223.txt` | The same for the static profiles built with Confine's default glibc 2.23 graph (sensitivity analysis). |
| `bloqueadas_dinamico.txt` | The same for the dynamic profiles. |
| `bloqueadas_docker_default.txt` | The system calls blocked by Docker's default profile, one per line. |
| `cve_resumo.csv` | CVEs neutralized per image and method. |
| `saturacao_resumo.csv` | Per image: distinct system calls observed by the end of the start-up wait, of the 60 s training window and of the capture, new calls in the last 10 s of training and after training, the time of the last new call, and a warning if the result differs from `capturas/<image>.syscalls.txt`. |
| `overhead_resumo.csv` | Throughput per image and condition (median, quartiles, coefficient of variation, change relative to running without Seccomp). |
| `imagens_digests.txt` | Output of `docker images --digests` for the pinned images (tag `fixa`) and the locally built `lc/` images at the time of the experiment. Locally built images have no digest; the authoritative list of versions is `scripts/digests.lock`. |

## Raw data

| File | Contents |
| --- | --- |
| `validacao.csv` | Every validation run: date, image, method, container state after start-up, exit code of the test workload, final container state, number of log lines with EPERM, and the result (`OK` or `FALHA`, failure). It keeps all runs, including earlier ones; the analysis uses the last row of each image and method. |
| `tempos.csv` | Profile generation time in seconds, per image and method. |
| `saturacao.csv` | Number of distinct system calls observed at each second of every capture. |
| `overhead.csv` | Every overhead measurement: date, image, condition, repetition, metric (requests per second) and value. |

Method names: `estatico` (static), `dinamico` (dynamic), `padrao` (Docker's default profile).
In `overhead.csv`, `sem` means running without Seccomp.

## Logs

| Files | Contents |
| --- | --- |
| `confine_<image>.json` | Input given to Confine for each image (image name and options). |
| `confine_<image>.log` | Confine's output while building the static profile. |
| `treino_<image>.log` | Output of the training workload during the Sysdig capture (dynamic profile). |
| `teste_<method>_<image>.log` | Output of the test workload during validation. |
| `validacao_<method>_<image>.log` | Container logs during validation; the EPERM lines counted in `validacao.csv` come from here. An empty file means the container wrote nothing, so no EPERM lines. |
| `execucao_<date>_<stage>.log` | Full console output of each run of `scripts/executar.sh`. These include earlier and superseded runs; the main README lists the runs behind the final results. |

The `teste_*` and `validacao_*` logs are overwritten on every validation, so they belong to the last
validation of each image and method. `mariadb-antigo` files belong to the control experiment with
mariadb:10.5 and are not part of the 19 images.

## Subfolders

| Folder | Contents |
| --- | --- |
| `cve/` | CVE analysis with Confine's mapping. `filtro_<method>.csv` lists the blocked system calls of every profile in the input format of Confine's `filterProfileToCve.py`; each `<method>/` folder holds its input and output per image. System calls are written as Python sets, so their order may change between runs; the content and the counts in `cve_resumo.csv` do not. |
| `diagnostico/` | Profiles and logs used to find the cause of each validation failure, built by allowing candidate system calls (`scripts/diagnostico_remover.py`). |
| `controlo/` | Profiles of the control experiment with mariadb:10.5, which isolated the effect of the glibc call graph. |