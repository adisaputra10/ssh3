#!/bin/sh
# Pembanding SSH2 untuk bench/log.sh: beban yang sama, langsung dan lewat jump host (-J, setara
# relay). Butuh Docker.
set -e
export MSYS_NO_PATHCONV=1
W=$(mktemp -d)
command -v cygpath >/dev/null && W=$(cygpath -m "$W")
NET=ssh3log2
cleanup() { docker rm -f $NET-srv $NET-cli >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create $NET >/dev/null
docker build -q -t $NET-img - >/dev/null <<'DOCKER'
FROM alpine:3.22
RUN apk add --no-cache openssh iproute2 coreutils
DOCKER
for r in srv cli; do
  docker run -d --name $NET-$r --network $NET --network-alias $r --cap-add NET_ADMIN -v "$W:/w" $NET-img sleep 3600 >/dev/null
done
docker exec $NET-srv sh -c '
  cd /w && ssh-keygen -q -t ed25519 -N "" -f ed && mkdir -p /root/.ssh && cp ed.pub /root/.ssh/authorized_keys && chmod 700 /root/.ssh &&
  sed -i "s/^root:!/root:*/" /etc/shadow && ssh-keygen -A >/dev/null && sed -i "s/^AllowTcpForwarding no/AllowTcpForwarding yes/" /etc/ssh/sshd_config && /usr/sbin/sshd'
cat >"$W/run.sh" <<'CLIENT'
label=$1; n=$2; mb=$3; lines=$4
mkdir -p /root/.ssh && cp /w/ed /root/.ssh/id_ed25519 && chmod 600 /root/.ssh/id_ed25519
printf 'Host *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n' >/root/.ssh/config
now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }
for mode in ssh2 ssh2-jump; do
  c="ssh root@srv"; [ $mode = ssh2-jump ] && c="ssh -J root@srv root@localhost"
  $c true </dev/null >/dev/null 2>&1 || echo "gagal connect $mode"
  : >/tmp/lat; i=0
  while [ $i -lt $n ]; do s=$(now); $c true </dev/null >/dev/null 2>&1; e=$(now); ms $s $e >>/tmp/lat; i=$((i+1)); done
  echo "$label $mode connect_median_ms $(sort -n /tmp/lat | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')"
  for run in 1 2 3; do
    s=$(now); got=$($c "head -c $((mb*1000000)) /dev/zero" </dev/null 2>/dev/null | wc -c); e=$(now)
    echo "$label $mode download_MBps $(awk -v b=$got -v t=$(ms $s $e) 'BEGIN{printf "%.2f", b/1000/t}') bytes=$got"
    s=$(now); echo "seq 1 $lines; exit" | timeout 200 $c -tt >/tmp/shell.out 2>/dev/null; e=$(now)
    echo "$label $mode shell_ms $(ms $s $e) lines_seen=$(tr -d '\r' </tmp/shell.out | grep -c -E '^[0-9]+$')/$lines"
  done
done
CLIENT
tr -d '\r' <"$W/run.sh" >"$W/r.sh"
for net in "lan 0" "wan50 25"; do
  set -- $net
  for r in srv cli; do
    docker exec $NET-$r tc qdisc del dev eth0 root >/dev/null 2>&1 || true
    [ "$2" = 0 ] || docker exec $NET-$r tc qdisc add dev eth0 root netem delay ${2}ms limit 20000
  done
  for lines in 2000 100000; do
    docker exec $NET-cli sh /w/r.sh "$1-$lines" 10 30 $lines
  done
done
