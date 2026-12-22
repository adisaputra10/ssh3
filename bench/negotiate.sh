#!/bin/sh
# Adaptive negotiation in a Docker lab where UDP is really dropped (iptables), run from the repo root.
# Usage: N=50 sh bench/negotiate.sh      One line per sample: SCENARIO MODE connect_ms VALUE OK
#   D-udp-open     race QUIC vs TCP, both reachable, host not pinned      -> SSH3.5 wins
#   D-udp-dropped  race, UDP silently dropped, host not pinned           -> TCP wins (SSH2)
#   E-pinned-drop  host pinned as SSH3.5, UDP dropped                    -> refused, no silent downgrade
#   C-default      `ssh3 user@host`, host known as SSH3.5, UDP dropped   -> warning, then SSH2
set -e
export MSYS_NO_PATHCONV=1
N=${N:-50}
W=$(mktemp -d); command -v cygpath >/dev/null && W=$(cygpath -m "$W")
NET=ssh3neg
cleanup() { docker rm -f $NET-srv $NET-cli >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$W/ssh3" ./cmd/ssh3
tr -d '\r' < bench/neg-client.sh > "$W/neg-client.sh"
docker network create $NET >/dev/null
docker build -q -t $NET-img - >/dev/null <<'DOCKER'
FROM alpine:3.22
RUN apk add --no-cache openssh iproute2 iptables coreutils
DOCKER
for r in srv cli; do
  docker run -d --name $NET-$r --network $NET --network-alias $r --cap-add NET_ADMIN -v "$W:/w" $NET-img sleep 7200 >/dev/null
done
docker exec $NET-srv sh -c '
  cd /w && chmod 755 ssh3 neg-client.sh &&
  ssh-keygen -q -t ed25519 -N "" -f ed && ./ssh3 keygen -f key >/dev/null && ./ssh3 keygen -f host >/dev/null && ./ssh3 keygen -f host22 >/dev/null &&
  ./ssh3 id host > hostid && ./ssh3 id host22 > hostid22 &&
  mkdir -p /root/.ssh && cp ed.pub /root/.ssh/authorized_keys && chmod 700 /root/.ssh &&
  sed -i "s/^root:!/root:*/" /etc/shadow && ssh-keygen -A >/dev/null && /usr/sbin/sshd &&
  cat key.pub ed.pub > auth2 && cp key.pub auth1 &&
  (./ssh3 server --listen 0.0.0.0:2222 --host-key host --authorized-keys auth2 >/tmp/srv2222.log 2>&1 &) &&
  (./ssh3 server --listen 0.0.0.0:22 --host-key host22 --authorized-keys auth1 >/tmp/srv22.log 2>&1 &)'
sleep 2
KEY=$(docker exec $NET-srv sh -c 'grep "SSH2 host key:" /tmp/srv2222.log | sed "s/.*SSH2 host key: //"')
echo "[srv]:2222 $KEY" > "$W/kh"
docker exec $NET-cli sh -c 'chmod 600 /w/ed; mkdir -p /root/.ssh /root/.config/ssh3 && cp /w/ed /root/.ssh/id_ed25519 && cp /w/key /root/.config/ssh3/id && cp /w/key.pub /root/.config/ssh3/id.pub'
block()   { docker exec $NET-srv sh -c 'iptables -I INPUT -p udp --dport 2222 -j DROP; iptables -I INPUT -p udp --dport 22 -j DROP'; }
unblock() { docker exec $NET-srv sh -c 'iptables -F INPUT'; }
cli() { docker exec -e NEG_DEBUG=${NEG_DEBUG:-} $NET-cli /w/neg-client.sh "$@"; }

unblock; cli prep-default                      # pins srv:22 as SSH3.5 for the default path
unblock; cli udp-open "$N"
block;   cli udp-dropped "$N"
block;   cli pinned-drop "$N"
block;   cli default-drop "$N"
