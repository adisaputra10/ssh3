#!/bin/sh
# Biaya pencatatan sesi: agent tanpa log vs dengan log, lewat relay yang sama. Butuh Docker dan Go.
set -e
export MSYS_NO_PATHCONV=1
W=$(mktemp -d)
command -v cygpath >/dev/null && W=$(cygpath -m "$W")
NET=ssh3log
cleanup() { docker rm -f $NET-srv $NET-cli >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$W/ssh3" ./cmd/ssh3
docker network create $NET >/dev/null
docker build -q -t $NET-img - >/dev/null <<'DOCKER'
FROM alpine:3.22
RUN apk add --no-cache iproute2 coreutils
DOCKER
for r in srv cli; do
  docker run -d --name $NET-$r --network $NET --network-alias $r --cap-add NET_ADMIN -v "$W:/w" $NET-img sleep 3600 >/dev/null
done
docker exec $NET-srv sh -c '
  cd /w && chmod 755 ssh3 && for k in key host1 host2; do ./ssh3 keygen -f $k >/dev/null; done && cp key.pub auth &&
  (./ssh3 relay --listen 0.0.0.0:4433 --authority srv:4433 --cert-out relay.pem --allow-any-agent --log-dir /tmp/logs >/tmp/relay.log 2>&1 &) && sleep 1 &&
  (./ssh3 agent --relay srv:4433 --relay-ca relay.pem --name tanpalog --host-key host1 --authorized-keys auth >/tmp/a1.log 2>&1 &) &&
  (./ssh3 agent --relay srv:4433 --relay-ca relay.pem --name denganlog --host-key host2 --authorized-keys auth --log-to-relay >/tmp/a2.log 2>&1 &) &&
  sleep 2 && grep -q terdaftar /tmp/a1.log && grep -q terdaftar /tmp/a2.log'
cat > "$W/run.sh" <<'CLIENT'
label=$1; n=$2; mb=$3; lines=$4
cd /w
now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }
for node in tanpalog denganlog; do
  c="./ssh3 connect -i key --accept-new --pins /tmp/pins.json --relay srv:4433 --relay-ca relay.pem $node"
  $c true </dev/null >/dev/null 2>&1 || echo "gagal connect $node"
  : >/tmp/lat; i=0
  while [ $i -lt $n ]; do s=$(now); $c true </dev/null >/dev/null 2>&1; e=$(now); ms $s $e >>/tmp/lat; i=$((i+1)); done
  echo "$label $node connect_median_ms $(sort -n /tmp/lat | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')"
  for run in 1 2 3; do
    s=$(now); got=$($c "head -c $((mb*1000000)) /dev/zero" </dev/null 2>/dev/null | wc -c); e=$(now)
    echo "$label $node download_MBps $(awk -v b=$got -v t=$(ms $s $e) 'BEGIN{printf "%.2f", b/1000/t}') bytes=$got"
    s=$(now); echo "seq 1 $lines; exit" | timeout 200 ./ssh3 connect -tt -i key --accept-new --pins /tmp/pins.json --relay srv:4433 --relay-ca relay.pem $node >/tmp/shell.out 2>/dev/null; e=$(now)
    echo "$label $node shell_ms $(ms $s $e) lines_seen=$(tr -d '\r' </tmp/shell.out | grep -c -E '^[0-9]+$')/$lines"
  done
done
CLIENT
tr -d '\r' < "$W/run.sh" > "$W/r.sh"
for net in "lan 0" "wan50 25"; do
  set -- $net
  for r in srv cli; do
    docker exec $NET-$r tc qdisc del dev eth0 root >/dev/null 2>&1 || true
    [ "$2" = 0 ] || docker exec $NET-$r tc qdisc add dev eth0 root netem delay ${2}ms limit 20000
  done
  for lines in 2000 100000; do
    docker exec $NET-srv sh -c 'for f in /tmp/logs/denganlog/*.log; do [ ! -f "$f" ] || : >"$f"; done'
    docker exec $NET-cli sh /w/r.sh "$1-$lines" 10 30 $lines
    sleep 3
    echo "$1-$lines LOG baris_angka=$(docker exec $NET-srv sh -c 'grep -c -E "screen: [0-9]+$" /tmp/logs/denganlog/*.log') diharapkan=$((lines * 3)) catatan_hilang='$(docker exec $NET-srv sh -c 'grep -o "[0-9]* catatan hilang" /tmp/logs/denganlog/*.log | awk "{s+=\$1} END {print s+0}"')' ukuran_kb=$(docker exec $NET-srv sh -c 'du -k /tmp/logs/denganlog | cut -f1')"
  done
done
