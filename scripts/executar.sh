#!/usr/bin/env bash
# =====================================================================
#  Pipeline: static (Confine) vs. dynamic (Sysdig) Seccomp profiles
#
#  Usage:  scripts/executar.sh <stage> [images...]
#
#  Stages:
#    fixar      Records the digest of each image missing from scripts/digests.lock
#    estatico   Generates the static profiles with Confine (+ runc fix)
#    dinamico   Captures with Sysdig (DURACAO_TREINO s of training) and builds dynamic profiles
#    reextrair  Extracts the system calls again from existing captures (no new capture)
#    validacao  Runs each image under each profile and applies the TEST workload
#    arranque   Only checks start-up under each profile (not used for the results)
#    cargas     Checks the TRAINING and TEST workloads in a container WITHOUT Seccomp
#    analise    Counts blocked system calls, compares profiles and summarizes validation
#    tudo       estatico + dinamico + validacao + analise
#
#  Without images, all images in IMAGENS are used. Examples:
#    scripts/executar.sh fixar
#    scripts/executar.sh tudo
#    scripts/executar.sh validacao redis
# =====================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

DURACAO_TREINO=60                 # seconds of training workload per image
LOCK=scripts/digests.lock         # name -> image@sha256:...

# ---------------------------------------------------------------------
#  IMAGE CONFIGURATION
#  To add an image: append it to IMAGENS and add a block to configurar().
#  ALVO is replaced by the name of the container under test.
#  TREINO (training) is repeated until DURACAO_TREINO seconds have elapsed.
#  TESTE (test) must exit with code 0 only if the workload succeeds.
# ---------------------------------------------------------------------
IMAGENS=(nginx httpd redis postgres mysql mariadb memcached mongo caddy traefik registry influxdb tomcat zookeeper cassandra rabbitmq wordpress node python)
CLIENTES=(httpd pivotalrabbitmq/perf-test)   # images used only as workload clients

# Returns the image pinned by digest, if it is recorded in $LOCK.
img_fixa() {
  local d=""
  if [[ -f "$LOCK" ]]; then d=$(awk -v n="$1" '$1==n {print $2}' "$LOCK"); fi
  echo "${d:-$1}"
}

# Pulls an image; if it is not on Docker Hub (locally built images, lc/...),
# accepts it as long as it exists on the machine.
puxar() {
  docker pull -q "$1" >/dev/null 2>&1 || docker image inspect "$1" >/dev/null 2>&1 \
    || { echo "ERRO: imagem $1 não encontrada"; exit 1; }
}

# Builds the local images (small applications in scripts/imagens/<name>/)
# from the pinned version of their base image. Result: lc/<name>-app:1
construir_locais() {
  local d nome
  for d in scripts/imagens/*/; do
    nome=$(basename "$d")
    docker build -q --build-arg BASE="$(img_fixa "$nome")" -t "lc/$nome-app:1" "$d" >/dev/null
  done
}

# HTTP workloads (ab client from the httpd image). $1 = port, $2 = existing path.
http_treino() {
  echo "docker run --rm --network container:ALVO $(img_fixa httpd) ab -n 2000 -c 10 http://127.0.0.1:$1$2"
}
http_teste() {  # missing page (404), HEAD and keep-alive, with up to 50 concurrent requests
  echo "docker run --rm --network container:ALVO $(img_fixa httpd) sh -c 'for a in \"-n 500 -c 50 http://127.0.0.1:$1/naoexiste\" \"-i -n 500 -c 10 http://127.0.0.1:$1$2\" \"-k -n 1000 -c 50 http://127.0.0.1:$1$2\"; do ab \$a > /tmp/o 2>&1 || { cat /tmp/o; exit 1; }; cat /tmp/o; grep -q \"Failed requests: *0\$\" /tmp/o || exit 1; done'"
}

configurar() {
  local REDIS PG MY MDB MG ZK CS PY PT CARGAS
  REDIS=$(img_fixa redis); PG=$(img_fixa postgres); MY=$(img_fixa mysql)
  MDB=$(img_fixa mariadb); MG=$(img_fixa mongo); ZK=$(img_fixa zookeeper)
  CS=$(img_fixa cassandra); PY=$(img_fixa python); PT=$(img_fixa pivotalrabbitmq/perf-test)
  CARGAS="$(pwd)/scripts/cargas"
  case "$1" in
    # ---------------- C/C++ ----------------
    nginx)
      IMAGEM=nginx; OPCOES=""; ESPERA=15
      TREINO=$(http_treino 80 /); TESTE=$(http_teste 80 /) ;;
    httpd)
      IMAGEM=httpd; OPCOES=""; ESPERA=15
      TREINO=$(http_treino 80 /); TESTE=$(http_teste 80 /) ;;
    redis)
      IMAGEM=redis; OPCOES=""; ESPERA=15
      TREINO="docker run --rm --network container:ALVO $REDIS redis-benchmark -h 127.0.0.1 -t set,get -n 20000 -q"
      TESTE="docker run --rm --network container:ALVO $REDIS sh -c 'redis-benchmark -h 127.0.0.1 -t lpush,lpop,incr,hset,sadd,lrange -n 20000 -q && redis-cli -h 127.0.0.1 ping | grep -q PONG'" ;;
    postgres)
      IMAGEM=postgres; OPCOES="-e POSTGRES_PASSWORD=teste"; ESPERA=20
      TREINO="docker run --rm --network container:ALVO -e PGPASSWORD=teste $PG sh -c 'pgbench -h 127.0.0.1 -U postgres -i postgres && pgbench -h 127.0.0.1 -U postgres -T 20 postgres'"
      TESTE="docker run --rm --network container:ALVO -e PGPASSWORD=teste $PG sh -c 'pgbench -h 127.0.0.1 -U postgres -i postgres && pgbench -h 127.0.0.1 -U postgres -S -T 30 postgres && psql -h 127.0.0.1 -U postgres -c \"VACUUM ANALYZE;\" postgres'" ;;
    mysql)
      IMAGEM=mysql; OPCOES="-e MYSQL_ROOT_PASSWORD=teste"; ESPERA=45
      TREINO="docker run --rm --network container:ALVO $MY mysql -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS t; CREATE TABLE IF NOT EXISTS t.a (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO t.a (v) VALUES (1),(2),(3); SELECT COUNT(*) FROM t.a; SELECT * FROM t.a WHERE id < 10;\""
      TESTE="docker run --rm --network container:ALVO $MY mysql -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS u; CREATE TABLE u.b (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO u.b (v) VALUES (5),(6),(7),(8); UPDATE u.b SET v = v + 1; DELETE FROM u.b WHERE id = 1; CREATE INDEX i ON u.b (v); SELECT x.id FROM u.b x JOIN u.b y ON x.v = y.v; ANALYZE TABLE u.b; DROP DATABASE u;\"" ;;
    mariadb)
      IMAGEM=mariadb; OPCOES="-e MARIADB_ROOT_PASSWORD=teste"; ESPERA=30
      TREINO="docker run --rm --network container:ALVO $MDB mariadb -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS t; CREATE TABLE IF NOT EXISTS t.a (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO t.a (v) VALUES (1),(2),(3); SELECT COUNT(*) FROM t.a; SELECT * FROM t.a WHERE id < 10;\""
      TESTE="docker run --rm --network container:ALVO $MDB mariadb -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS u; CREATE TABLE u.b (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO u.b (v) VALUES (5),(6),(7),(8); UPDATE u.b SET v = v + 1; DELETE FROM u.b WHERE id = 1; CREATE INDEX i ON u.b (v); SELECT x.id FROM u.b x JOIN u.b y ON x.v = y.v; ANALYZE TABLE u.b; DROP DATABASE u;\"" ;;
    memcached)
      IMAGEM=memcached; OPCOES=""; ESPERA=15
      TREINO="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/memcached.py treino"
      TESTE="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/memcached.py teste" ;;
    mongo)
      IMAGEM=mongo; OPCOES=""; ESPERA=20
      TREINO="docker run --rm --network container:ALVO $MG mongosh --quiet --host 127.0.0.1 --eval \"db.c.insertMany([{a: 1}, {a: 2}, {a: 3}]); printjson(db.c.find({a: 1}).toArray().length)\" t"
      TESTE="docker run --rm --network container:ALVO $MG mongosh --quiet --host 127.0.0.1 --eval \"db.d.insertMany([{a: 1, b: 2}, {a: 2, b: 3}]); db.d.updateMany({}, {['\u0024inc']: {b: 1}}); db.d.createIndex({b: 1}); printjson(db.d.aggregate([{['\u0024group']: {_id: null, s: {['\u0024sum']: '\u0024b'}}}]).toArray()); db.d.deleteMany({a: 1}); db.dropDatabase()\" u" ;;
    # ---------------- Go ----------------
    caddy)
      IMAGEM=caddy; OPCOES=""; ESPERA=15
      TREINO=$(http_treino 80 /); TESTE=$(http_teste 80 /) ;;
    traefik)
      IMAGEM=traefik; OPCOES=""; ESPERA=15
      TREINO=$(http_treino 80 /); TESTE=$(http_teste 80 /) ;;
    registry)
      IMAGEM=registry; OPCOES=""; ESPERA=15
      TREINO=$(http_treino 5000 /v2/); TESTE=$(http_teste 5000 /v2/_catalog) ;;
    influxdb)
      IMAGEM=influxdb; OPCOES=""; ESPERA=20
      TREINO=$(http_treino 8086 /health); TESTE=$(http_teste 8086 /ping) ;;
    # ---------------- Java ----------------
    tomcat)
      IMAGEM=tomcat; OPCOES=""; ESPERA=20
      TREINO=$(http_treino 8080 /); TESTE=$(http_teste 8080 /manager/html) ;;
    zookeeper)
      IMAGEM=zookeeper; OPCOES=""; ESPERA=20
      TREINO="docker run --rm --network container:ALVO $ZK sh -c 'zkCli.sh -server 127.0.0.1:2181 create -s /treino x && zkCli.sh -server 127.0.0.1:2181 ls /'"
      TESTE="docker run --rm --network container:ALVO $ZK sh -c 'zkCli.sh -server 127.0.0.1:2181 create /teste a && zkCli.sh -server 127.0.0.1:2181 set /teste b && zkCli.sh -server 127.0.0.1:2181 stat /teste && zkCli.sh -server 127.0.0.1:2181 delete /teste'" ;;
    cassandra)
      IMAGEM=cassandra; OPCOES="--env-file=$CARGAS/cassandra.env"; ESPERA=90
      TREINO="docker run --rm --network container:ALVO $CS cqlsh 127.0.0.1 -e \"CREATE KEYSPACE IF NOT EXISTS t WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}; CREATE TABLE IF NOT EXISTS t.a (id int PRIMARY KEY, v int); INSERT INTO t.a (id, v) VALUES (1, 1); INSERT INTO t.a (id, v) VALUES (2, 2); SELECT * FROM t.a;\""
      TESTE="docker run --rm --network container:ALVO $CS cqlsh 127.0.0.1 -e \"CREATE KEYSPACE IF NOT EXISTS u WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}; CREATE TABLE u.b (id int PRIMARY KEY, v int, w text); INSERT INTO u.b (id, v, w) VALUES (1, 1, 'a'); UPDATE u.b SET v = 5 WHERE id = 1; BEGIN BATCH INSERT INTO u.b (id, v, w) VALUES (2, 2, 'b'); INSERT INTO u.b (id, v, w) VALUES (3, 3, 'c'); APPLY BATCH; DELETE FROM u.b WHERE id = 2; SELECT COUNT(*) FROM u.b; TRUNCATE u.b; DROP KEYSPACE u;\"" ;;
    # ---------------- Erlang ----------------
    rabbitmq)
      IMAGEM=rabbitmq; OPCOES=""; ESPERA=30
      TREINO="docker run --rm --network container:ALVO $PT --uri amqp://127.0.0.1 -x 1 -y 1 -z 10"
      TESTE="docker run --rm --network container:ALVO $PT --uri amqp://127.0.0.1 -x 2 -y 2 -s 4000 -f persistent -z 15" ;;
    # ---------------- Interpreted ----------------
    wordpress)
      IMAGEM=wordpress; OPCOES=""; ESPERA=20
      TREINO=$(http_treino 80 /); TESTE=$(http_teste 80 /wp-login.php) ;;
    node)    # small application built locally (scripts/imagens/node)
      IMAGEM=lc/node-app:1; OPCOES=""; ESPERA=10
      TREINO="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/app.py 3000 treino"
      TESTE="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/app.py 3000 teste" ;;
    python)  # small application built locally (scripts/imagens/python)
      IMAGEM=lc/python-app:1; OPCOES=""; ESPERA=10
      TREINO="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/app.py 8000 treino"
      TESTE="docker run --rm --network container:ALVO -v $CARGAS:/cargas:ro $PY python /cargas/app.py 8000 teste" ;;
    # ---------------- Control (not part of the dataset) ----------------
    mariadb-antigo)
      MDBA=$(img_fixa mariadb:10.5)
      IMAGEM=mariadb:10.5; OPCOES="-e MYSQL_ROOT_PASSWORD=teste"; ESPERA=30
      TREINO="docker run --rm --network container:ALVO $MDBA mariadb -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS t; CREATE TABLE IF NOT EXISTS t.a (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO t.a (v) VALUES (1),(2),(3); SELECT COUNT(*) FROM t.a; SELECT * FROM t.a WHERE id < 10;\""
      TESTE="docker run --rm --network container:ALVO $MDBA mariadb -h127.0.0.1 -uroot -pteste -e \"CREATE DATABASE IF NOT EXISTS u; CREATE TABLE u.b (id INT AUTO_INCREMENT PRIMARY KEY, v INT); INSERT INTO u.b (v) VALUES (5),(6),(7),(8); UPDATE u.b SET v = v + 1; DELETE FROM u.b WHERE id = 1; CREATE INDEX i ON u.b (v); SELECT x.id FROM u.b x JOIN u.b y ON x.v = y.v; ANALYZE TABLE u.b; DROP DATABASE u;\"" ;;
    *) echo "ERRO: imagem desconhecida: $1"; exit 1 ;;
  esac
  IMAGEM=$(img_fixa "$IMAGEM")
}

agora() { date "+%Y-%m-%d %H:%M:%S"; }

# ---------------------------------------------------------------------
#  FIXAR: records the digest of the images not yet in the lock file
# ---------------------------------------------------------------------
etapa_fixar() {
  touch "$LOCK"
  local n img digest
  for n in "$@" "${CLIENTES[@]}"; do
    if awk -v n="$n" '$1==n {f=1} END {exit !f}' "$LOCK"; then
      echo "  $n: já fixada ($(img_fixa "$n"))"; continue; fi
    img="$n"
    docker pull -q "$img" >/dev/null
    digest=$(docker image inspect -f '{{index .RepoDigests 0}}' "$img")
    echo "$n $digest" >> "$LOCK"
    echo "  $n: $digest"
  done
}

# ---------------------------------------------------------------------
#  STATIC: Confine + runc fix
# ---------------------------------------------------------------------
# Confine keeps the extracted binaries in confine/output/ and reuses them
# (cache) if present, even if they come from another version of the image.
# We delete everything before each static run, so that the pinned version is
# always analyzed and the measured time includes the full extraction.
limpar_cache_confine() {
  echo "---- A limpar a cache do Confine (confine/output/)"
  sudo rm -rf confine/output
  mkdir -p confine/output
}

etapa_estatico() {
  local n="$1"; configurar "$n"
  echo "---- [estático] $n ($IMAGEM)"
  puxar "$IMAGEM"

  # Confine names the container after the image and does not accept "@sha256:...".
  # We give it a local tag (<name>:fixa) that points to the same exact version.
  local img_confine="$IMAGEM"
  if [[ "$IMAGEM" == *@* ]]; then
    img_confine="$n:fixa"
    docker tag "$IMAGEM" "$img_confine"
  fi

  # Delete old results for this image, so that a profile from another run is never reused
  sudo rm -f "confine/results/$n.seccomp.json"
  rm -f "perfis/estatico/$n.seccomp.json"

  # Confine passes "options" to Docker as ONE argument, so it must be --env=VAR=value
  local opc="${OPCOES//-e /--env=}" extra=""
  if [[ "$opc" == *" "* ]]; then echo "AVISO: o Confine não aceita opções com espaços: '$opc'"; fi
  if [[ -n "$opc" ]]; then extra=", \"options\": \"$opc\""; fi
  printf '{ "%s": {"enable": "true", "image-name": "%s", "image-url": "%s"%s} }\n' \
    "$n" "$n" "$img_confine" "$extra" > "resultados/confine_$n.json"

  local t0=$SECONDS
  ( cd confine && sudo python3 confine.py \
      -l libc-callgraphs/${GLIBC_GRAFO:-glibc.callgraph} -m libc-callgraphs/musllibc.callgraph \
      -i "../resultados/confine_$n.json" -o output/ -p default.seccomp.json \
      -r results/ -g go.syscalls/ ) > "resultados/confine_$n.log" 2>&1 || true
  echo "$(agora),$n,estatico,$((SECONDS - t0))" >> resultados/tempos.csv

  if grep -q "Num of filtered syscalls" "resultados/confine_$n.log"; then
    grep "Num of filtered syscalls" "resultados/confine_$n.log" | tail -1
  else
    echo "AVISO: o Confine não gerou perfil para $n (ver resultados/confine_$n.log)"
  fi
  python3 scripts/corrigir_perfis_runc.py confine/results perfis/estatico
}

# ---------------------------------------------------------------------
#  DYNAMIC: capture (Sysdig) + extraction + profile
# ---------------------------------------------------------------------
extrair() {
  local n="$1"
  if [[ ! -f "capturas/$n.scap" || ! -f "capturas/$n.cid" ]]; then
    echo "AVISO: falta capturas/$n.scap ou capturas/$n.cid"; return; fi
  local cid; cid=$(cat "capturas/$n.cid")
  # Excludes runc's PARENT process, which never runs with the Seccomp filter applied.
  local filtro="container.id=$cid and not proc.name contains \"runc:[0\""
  sudo sysdig -r "capturas/$n.scap" -p "%evt.type" "$filtro" | awk '!s[$0]++' | sort > "capturas/$n.syscalls.txt"
  echo "Eventos distintos (sem runc PARENT): $(wc -l < "capturas/$n.syscalls.txt")"
  python3 scripts/gerar_perfil_dinamico.py "capturas/$n.syscalls.txt" "perfis/dinamico/$n.seccomp.json"
}

etapa_dinamico() {
  local n="$1"; configurar "$n"
  local cnt="dyn-$n"
  echo "---- [dinâmico] $n ($IMAGEM)"
  puxar "$IMAGEM"
  docker rm -f "$cnt" >/dev/null 2>&1 || true

  sudo sysdig --modern-bpf -w "capturas/$n.scap" "container.id!=host" &
  local pid_sysdig=$!
  sleep 5

  local t0=$SECONDS
  docker run -d --name "$cnt" --security-opt seccomp=unconfined $OPCOES "$IMAGEM" >/dev/null
  docker inspect -f '{{.Id}}' "$cnt" | cut -c1-12 > "capturas/$n.cid"
  sleep "$ESPERA"

  # Training: repeat the workload until DURACAO_TREINO seconds have elapsed
  local cmd="${TREINO//ALVO/$cnt}" fim=$((SECONDS + DURACAO_TREINO)) execucoes=0 falhas=0 t_treino=$SECONDS
  : > "resultados/treino_$n.log"
  while (( SECONDS < fim )); do
    if ! bash -c "$cmd" >> "resultados/treino_$n.log" 2>&1; then falhas=$((falhas + 1)); fi
    execucoes=$((execucoes + 1))
  done
  echo "Treino: $((SECONDS - t_treino)) s, $execucoes execuções, $falhas com erro"
  if (( falhas > 0 )); then echo "AVISO: houve erros no treino de $n (ver resultados/treino_$n.log)"; fi

  docker stop "$cnt" >/dev/null
  sleep 2
  sudo pkill -INT -x sysdig || true
  wait "$pid_sysdig" 2>/dev/null || true
  docker rm "$cnt" >/dev/null
  echo "$(agora),$n,dinamico,$((SECONDS - t0))" >> resultados/tempos.csv

  extrair "$n"
}

# ---------------------------------------------------------------------
#  OVERHEAD: no Seccomp / Docker default / static / dynamic
#  Usage: REPS=10 scripts/executar.sh overhead
#  Images: OVERHEAD_IMAGENS (default "nginx redis tomcat"). The four conditions
#  run in random order in each repetition, each in a new container.
# ---------------------------------------------------------------------
etapa_overhead() {
  local n="$1"; configurar "$n"
  local reps="${REPS:-10}" rep cond cnt res arranque
  local HTTPD REDISI porta caminho
  HTTPD=$(img_fixa httpd); REDISI=$(img_fixa redis)
  case "$n" in nginx) porta=80; caminho=/ ;; tomcat) porta=8080; caminho=/ ;; esac
  for rep in $(seq 1 "$reps"); do
    for cond in $(printf '%s\n' sem padrao estatico dinamico | shuf); do
      cnt="o-$n-$cond"
      local SEC=()
      case "$cond" in
        sem) SEC=(--security-opt seccomp=unconfined) ;;
        padrao) SEC=() ;;
        *) SEC=(--security-opt seccomp="perfis/$cond/$n.seccomp.json") ;;
      esac
      docker rm -f "$cnt" >/dev/null 2>&1 || true
      docker run -d --name "$cnt" $OPCOES "${SEC[@]}" "$IMAGEM" >/dev/null 2>&1 || true
      sleep "$ESPERA"
      arranque=$(docker inspect -f '{{.State.Status}}' "$cnt" 2>/dev/null || echo "nao criado")
      if [[ "$arranque" != running ]]; then
        echo "$(agora),$n,$cond,$rep,estado,$arranque" >> resultados/overhead.csv
        printf "  %-8s rep=%-2s %-9s NAO ARRANCOU (%s)\n" "$n" "$rep" "$cond" "$arranque"
        docker rm -f "$cnt" >/dev/null 2>&1 || true; continue
      fi
      if [[ "$n" == redis ]]; then
        docker run --rm --network container:"$cnt" "$REDISI" redis-benchmark -h 127.0.0.1 -t set,get -n 20000 -q >/dev/null 2>&1 || true
        res=$(docker run --rm --network container:"$cnt" "$REDISI" redis-benchmark -h 127.0.0.1 -t set,get -c 50 -n 200000 --csv 2>/dev/null \
              | awk -F, '$1 !~ /test/ {gsub(/"/,"",$1); gsub(/"/,"",$2); print $1","$2}')
        while IFS=, read -r metrica valor; do
          [[ -n "$metrica" ]] && echo "$(agora),$n,$cond,$rep,${metrica}_rps,$valor" >> resultados/overhead.csv
        done <<< "$res"
        printf "  %-8s rep=%-2s %-9s %s\n" "$n" "$rep" "$cond" "$(echo $res | tr '\n' ' ')"
      else
        docker run --rm --network container:"$cnt" "$HTTPD" ab -n 2000 -c 50 "http://127.0.0.1:$porta$caminho" >/dev/null 2>&1 || true
        res=$(docker run --rm --network container:"$cnt" "$HTTPD" ab -n 30000 -c 50 "http://127.0.0.1:$porta$caminho" 2>/dev/null \
              | awk '/^Requests per second/ {print $4}')
        echo "$(agora),$n,$cond,$rep,http_rps,${res:-NA}" >> resultados/overhead.csv
        printf "  %-8s rep=%-2s %-9s %s req/s\n" "$n" "$rep" "$cond" "${res:-NA}"
      fi
      docker rm -f "$cnt" >/dev/null 2>&1 || true
    done
  done
}

# ---------------------------------------------------------------------
#  VALIDATION: each image under each profile + TEST workload
#  Functional = the container starts, the test workload succeeds and the
#  container is still running at the end. Lines with EPERM in the container
#  logs are also counted (informative only).
# ---------------------------------------------------------------------
etapa_validacao() {
  local n="$1"; configurar "$n"
  local metodo
  for metodo in ${METODOS:-estatico dinamico}; do
    local perfil="perfis/$metodo/$n.seccomp.json" cnt="t-$n-$metodo"
    local arranque teste_exit="-" final="-" eperm=0 resultado
    if [[ "$metodo" != padrao && ! -f "$perfil" ]]; then
      echo "$(agora),$n,$metodo,sem perfil,-,-,-,SEM PERFIL" >> resultados/validacao.csv; continue; fi
    docker rm -f "$cnt" >/dev/null 2>&1 || true
    local SEC=(); if [[ "$metodo" != padrao ]]; then SEC=(--security-opt seccomp="$perfil"); fi
    docker run -d --name "$cnt" $OPCOES "${SEC[@]}" "$IMAGEM" >/dev/null 2>&1 || true
    sleep "$ESPERA"
    arranque=$(docker inspect -f '{{.State.Status}}' "$cnt" 2>/dev/null || echo "nao criado")

    if [[ "$arranque" == running ]]; then
      if bash -c "${TESTE//ALVO/$cnt}" > "resultados/teste_${metodo}_$n.log" 2>&1; then teste_exit=0; else teste_exit=$?; fi
      sleep 2
      final=$(docker inspect -f '{{.State.Status}}' "$cnt" 2>/dev/null || echo "nao criado")
    fi
    docker logs "$cnt" > "resultados/validacao_${metodo}_$n.log" 2>&1 || true
    eperm=$(grep -ciE "operation not permitted|EPERM" "resultados/validacao_${metodo}_$n.log" || true)
    docker rm -f "$cnt" >/dev/null 2>&1 || true

    if [[ "$arranque" == running && "$teste_exit" == 0 && "$final" == running ]]; then resultado=OK; else resultado=FALHA; fi
    printf "  %-10s %-9s arranque=%-8s teste=%-3s final=%-8s eperm=%-3s -> %s\n" \
      "$n" "$metodo" "$arranque" "$teste_exit" "$final" "$eperm" "$resultado"
    echo "$(agora),$n,$metodo,$arranque,$teste_exit,$final,$eperm,$resultado" >> resultados/validacao.csv
  done
}

# ---------------------------------------------------------------------
#  ARRANQUE: start-up only, each image under each profile (not used for the results)
# ---------------------------------------------------------------------
etapa_arranque() {
  local n="$1"; configurar "$n"
  local metodo
  for metodo in estatico dinamico; do
    local perfil="perfis/$metodo/$n.seccomp.json" cnt="t-$n-$metodo" estado
    if [[ ! -f "$perfil" ]]; then
      echo "$(agora),$n,$metodo,sem perfil" >> resultados/arranque.csv; continue; fi
    docker rm -f "$cnt" >/dev/null 2>&1 || true
    docker run -d --name "$cnt" $OPCOES --security-opt seccomp="$perfil" "$IMAGEM" >/dev/null 2>&1 || true
    sleep "$ESPERA"
    estado=$(docker inspect -f '{{.State.Status}} (exit {{.State.ExitCode}})' "$cnt" 2>/dev/null || echo "não criado")
    docker logs "$cnt" > "resultados/arranque_${metodo}_$n.log" 2>&1 || true
    docker rm -f "$cnt" >/dev/null 2>&1 || true
    printf "  %-10s %-9s %s\n" "$n" "$metodo" "$estado"
    echo "$(agora),$n,$metodo,$estado" >> resultados/arranque.csv
  done
}

# ---------------------------------------------------------------------
#  CARGAS: checks that TRAINING and TEST work in a container WITHOUT
#  Seccomp. Used to configure each image; not part of the experiment.
# ---------------------------------------------------------------------
etapa_cargas() {
  local n="$1"; configurar "$n"
  local cnt="c-$n" estado r_treino r_teste
  echo "---- [cargas] $n ($IMAGEM)"
  puxar "$IMAGEM"
  docker rm -f "$cnt" >/dev/null 2>&1 || true
  docker run -d --name "$cnt" --security-opt seccomp=unconfined $OPCOES "$IMAGEM" >/dev/null
  sleep "$ESPERA"
  estado=$(docker inspect -f '{{.State.Status}}' "$cnt" 2>/dev/null || echo "nao criado")
  if [[ "$estado" != running ]]; then
    echo "  arranque: $estado -> o container não ficou a correr"
    docker logs "$cnt" 2>&1 | tail -5 | sed 's/^/  | /'
    docker rm -f "$cnt" >/dev/null 2>&1 || true; return; fi
  if bash -c "${TREINO//ALVO/$cnt}" > "resultados/cargas_treino_$n.log" 2>&1; then r_treino=OK; else r_treino="FALHA (exit $?)"; fi
  if bash -c "${TESTE//ALVO/$cnt}"  > "resultados/cargas_teste_$n.log"  2>&1; then r_teste=OK;  else r_teste="FALHA (exit $?)"; fi
  estado=$(docker inspect -f '{{.State.Status}}' "$cnt" 2>/dev/null || echo "nao criado")
  echo "  treino: $r_treino | teste: $r_teste | estado no fim: $estado"
  for f in treino teste; do
    echo "  -- últimas linhas da carga de $f:"; tail -4 "resultados/cargas_${f}_$n.log" | sed 's/^/  | /'
  done
  docker rm -f "$cnt" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------
#  ANALYSIS
# ---------------------------------------------------------------------
etapa_analise() {
  echo "---- Syscalls bloqueadas: estáticos"; python3 scripts/contar_bloqueadas.py perfis/estatico
  echo "---- Syscalls bloqueadas: dinâmicos"; python3 scripts/contar_bloqueadas.py perfis/dinamico
  echo "---- Comparação";                     python3 scripts/comparar_perfis.py
  if [[ -s resultados/validacao.csv ]]; then
    echo "---- Validação (últimas execuções)"
    column -s, -t < resultados/validacao.csv | tail -n 20
  fi
}

# ---------------------------------------------------------------------
#  MAIN
# ---------------------------------------------------------------------
ETAPA="${1:-}"
if [[ $# -gt 0 ]]; then shift; fi
LISTA=("$@")
if [[ ${#LISTA[@]} -eq 0 ]]; then LISTA=("${IMAGENS[@]}"); fi
if [[ "$ETAPA" != fixar ]]; then for n in "${LISTA[@]}"; do configurar "$n"; done; fi   # validates the image names (except for fixar)

mkdir -p capturas perfis/estatico perfis/dinamico resultados
[[ -f resultados/tempos.csv ]]    || echo "data,imagem,metodo,segundos" > resultados/tempos.csv
[[ -f resultados/arranque.csv ]]  || echo "data,imagem,metodo,estado"   > resultados/arranque.csv
[[ -f resultados/validacao.csv ]] || echo "data,imagem,metodo,arranque,teste_exit,estado_final,linhas_eperm,resultado" > resultados/validacao.csv
[[ -f resultados/overhead.csv ]]  || echo "data,imagem,condicao,rep,metrica,valor" > resultados/overhead.csv

LOG="resultados/execucao_$(date +%Y%m%d_%H%M%S)_${ETAPA:-ajuda}.log"
exec > >(tee -a "$LOG") 2>&1
echo "== $(agora) | Etapa: ${ETAPA:-?} | Imagens: ${LISTA[*]} | Treino: ${DURACAO_TREINO}s | Log: $LOG"

case "$ETAPA" in
  fixar|estatico|dinamico|reextrair|validacao|arranque|cargas|analise|overhead|tudo) ;;
  *) sed -n '2,22p' "$0"; exit 1 ;;
esac
case "$ETAPA" in
  estatico|dinamico|reextrair|tudo) sudo -v ;;
esac
if [[ ! -s "$LOCK" && "$ETAPA" != fixar ]]; then
  echo "AVISO: $LOCK não existe; as imagens não têm versão fixa. Corram primeiro: scripts/executar.sh fixar"
fi
case "$ETAPA" in
  estatico|dinamico|validacao|arranque|cargas|tudo) construir_locais ;;
esac
case "$ETAPA" in
  dinamico|validacao|cargas|overhead|tudo) for c in "${CLIENTES[@]}"; do docker pull -q "$(img_fixa "$c")" >/dev/null; done ;;
esac

case "$ETAPA" in
  fixar)     etapa_fixar "${LISTA[@]}" ;;
  estatico)  limpar_cache_confine; for n in "${LISTA[@]}"; do etapa_estatico "$n"; done ;;
  dinamico)  for n in "${LISTA[@]}"; do etapa_dinamico "$n"; done ;;
  reextrair) for n in "${LISTA[@]}"; do echo "---- [reextrair] $n"; extrair "$n"; done ;;
  overhead) echo "---- Overhead de execução"; for n in ${OVERHEAD_IMAGENS:-nginx redis tomcat}; do etapa_overhead "$n"; done ;;
  validacao) echo "---- Validação com a carga de teste"; for n in "${LISTA[@]}"; do etapa_validacao "$n"; done ;;
  arranque)  echo "---- Teste de arranque"; for n in "${LISTA[@]}"; do etapa_arranque "$n"; done ;;
  cargas)    for n in "${LISTA[@]}"; do etapa_cargas "$n"; done ;;
  analise)   etapa_analise ;;
  tudo)
    limpar_cache_confine
    for n in "${LISTA[@]}"; do etapa_estatico "$n"; done
    for n in "${LISTA[@]}"; do etapa_dinamico "$n"; done
    echo "---- Validação com a carga de teste"; for n in "${LISTA[@]}"; do etapa_validacao "$n"; done
    etapa_analise ;;
esac
echo "== $(agora) | Concluído. Log: $LOG"