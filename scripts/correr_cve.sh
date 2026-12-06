#!/usr/bin/env bash
# Runs Confine's filterProfileToCve.py one image at a time, for each method.
set -u
for met in estatico_g223 estatico_g231 dinamico docker_default; do
  mkdir -p resultados/cve/$met
  while IFS= read -r linha; do
    img=$(echo "$linha" | cut -d';' -f2)
    echo "$linha" > resultados/cve/$met/$img.filtro.csv
    ( cd confine && python3 filterProfileToCve.py \
        -c cve.files/cveToStartNodes.csv.validated \
        -f ../resultados/cve/$met/$img.filtro.csv \
        -o ../resultados/cve/$met/$img \
        -v cve.files/cveToFile.json.type.csv \
        --manualcvefile cve.files/cve.to.syscall.manual >/dev/null 2>&1 ) || echo "ERRO $met $img"
  done < resultados/cve/filtro_$met.csv
done
echo "feito"