#!/usr/bin/env bash
# Checks whether each candidate image starts on its own (WITHOUT a Seccomp profile) and
# records its digest. Used only to choose the images of the dataset; not part of the experiment.
# Usage: scripts/verificar_imagens.sh
cd "$(dirname "$0")/.."
mkdir -p resultados
SAIDA=resultados/verificacao_imagens.csv
echo "imagem,linguagem,estado,digest" > "$SAIDA"

verificar() {  # $1 = image, $2 = language, $3 = docker options, $4 = command (optional)
  local img="$1" ling="$2" opc="${3:-}" cmd="${4:-}" cnt="v-${1//[:\/]/-}"
  echo "---- $img ($ling)"
  if ! docker pull -q "$img" >/dev/null 2>&1; then
    echo "   pull falhou"; echo "$img,$ling,pull falhou," >> "$SAIDA"; return; fi
  docker rm -f "$cnt" >/dev/null 2>&1
  # shellcheck disable=SC2086
  docker run -d --name "$cnt" $opc "$img" $cmd >/dev/null 2>&1
  sleep 25
  local estado digest
  estado=$(docker inspect -f '{{.State.Status}} (exit {{.State.ExitCode}})' "$cnt" 2>/dev/null || echo "nao criado")
  digest=$(docker image inspect -f '{{index .RepoDigests 0}}' "$img" 2>/dev/null)
  echo "   $estado"
  if [[ "$estado" != running* ]]; then docker logs "$cnt" 2>&1 | tail -3 | sed 's/^/   | /'; fi
  docker rm -f "$cnt" >/dev/null 2>&1
  echo "$img,$ling,$estado,$digest" >> "$SAIDA"
}

# ---- C/C++
verificar nginx     C
verificar redis     C
verificar postgres  C   "-e POSTGRES_PASSWORD=teste"
verificar mysql     C++ "-e MYSQL_ROOT_PASSWORD=teste"
verificar mariadb   C++ "-e MARIADB_ROOT_PASSWORD=teste"
verificar memcached C
verificar httpd     C
verificar haproxy   C
verificar mongo     C++
# ---- Go
verificar caddy     Go
verificar traefik   Go
verificar registry  Go
verificar influxdb  Go
# ---- Java
verificar tomcat    Java
verificar zookeeper Java
verificar cassandra Java "-e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=128M"
# ---- Erlang
verificar rabbitmq  Erlang
# ---- Interpreted
verificar wordpress PHP
verificar ghost     Node.js
verificar python    Python "" "python -m http.server 8000"

echo
echo "Resultado em $SAIDA:"
column -s, -t < "$SAIDA" | cut -c1-90