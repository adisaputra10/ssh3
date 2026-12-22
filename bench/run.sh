#!/bin/sh
# Lab perbandingan SSH2 (OpenSSH) vs SSH3 dengan netem. Butuh Docker dan Go. Jalankan dari akar repo.
set -e
export MSYS_NO_PATHCONV=1
W=$(mktemp -d)
command -v cygpath >/dev/null && W=$(cygpath -m "$W")
NET=ssh3bench
cleanup() { docker rm -f $NET-srv $NET-cli >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$W/ssh3" ./cmd/ssh3
tr -d '\r' < bench/lab.sh > "$W/lab.sh"
docker network create $NET >/dev/null
docker build -q -t $NET-img - >/dev/null <<'DOCKER'
FROM alpine:3.22
RUN apk add --no-cache openssh iproute2 time coreutils
DOCKER
for r in srv cli; do
  docker run -d --name $NET-$r --network $NET --network-alias $r --cap-add NET_ADMIN -v "$W:/w" $NET-img sleep 3600 >/dev/null
done
docker exec $NET-srv sh -c '
  cd /w && chmod 755 ssh3 lab.sh &&
  ssh-keygen -q -t ed25519 -N "" -f ed && ./ssh3 keygen -f key >/dev/null && ./ssh3 keygen -f host >/dev/null && ./ssh3 id host > hostid &&
  mkdir -p /root/.ssh && cp ed.pub /root/.ssh/authorized_keys && chmod 700 /root/.ssh &&
  sed -i "s/^root:!/root:*/" /etc/shadow && ssh-keygen -A >/dev/null && /usr/sbin/sshd &&
  cp key.pub auth && (./ssh3 server --listen 0.0.0.0:2200 --host-key host --authorized-keys auth >/tmp/srv.log 2>&1 &)'
docker exec $NET-cli sh -c 'chmod 600 /w/ed; ssh -V 2>&1; head -c 20000000 /dev/urandom > /w/blob'
sleep 2
run() { # label delay loss iterasi MB ulangan
  for r in srv cli; do
    docker exec $NET-$r tc qdisc del dev eth0 root >/dev/null 2>&1 || true
    if [ "$2" != 0 ]; then docker exec $NET-$r tc qdisc add dev eth0 root netem delay ${2}ms loss ${3}% limit 20000; fi
  done
  docker exec $NET-cli /w/lab.sh "$1" "$4" "$5" "${6:-1}"
}
# ITER (koneksi) dan REPS (transfer) bisa diatur: ITER=100 REPS=100 LOSS_REPS=20 sh bench/run.sh
run lan    0  0 "${ITER:-20}" 200 "${REPS:-1}"
run wan50  25 0 "${ITER:-10}" 30  "${REPS:-1}"
run loss1  25 1 "${LOSS_ITER:-${ITER:-10}}" 10 "${LOSS_REPS:-${REPS:-1}}"
echo "server_rss_MB $(docker exec $NET-srv sh -c 'for p in $(pgrep -o -f /usr/sbin/sshd) $(pidof ssh3); do awk -v n="$(cat /proc/$p/comm)" "/VmRSS/ {printf \"%s=%.1f \", n, \$2/1024}" /proc/$p/status; done')"
