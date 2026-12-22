#!/bin/sh
# Runs inside the client container (see bench/negotiate.sh). Usage: neg-client.sh PHASE [N]
phase=$1; n=${2:-1}
ID=$(cat /w/hostid)
now() { date +%s%N; }
RACE="/w/ssh3 connect -v -i /w/key --ssh2-key /w/ed --known-hosts /w/kh --host-id $ID"

# sample SCENARIO MODE EXPECT(ssh35|ssh2|refused|warn2) COMMAND...
sample() {
  scen=$1; mode=$2; want=$3; shift 3
  s=$(now); "$@" true </dev/null >/dev/null 2>/tmp/err; code=$?; e=$(now)
  case $want in
    ssh35|ssh2) got=$(grep -o 'protocol=ssh[0-9]*' /tmp/err | head -1 | cut -d= -f2); [ "$code" = 0 ] && [ "$got" = "$want" ] && ok=1 || ok=0 ;;
    refused)    if grep -q 'downgrade to SSH2 is refused' /tmp/err && [ "$code" != 0 ]; then ok=1; else ok=0; fi ;;
    warn2)      if grep -q WARNING /tmp/err && grep -q 'protocol=ssh2' /tmp/err && [ "$code" = 0 ]; then ok=1; else ok=0; fi ;;
  esac
  echo "$scen $mode connect_ms $(( (e - s) / 1000000 )) $ok"
  [ "$ok" = 0 ] && [ -n "$NEG_DEBUG" ] && sed "s/^/  ERR($scen $mode exit=$code): /" /tmp/err >&2
  return 0
}

case $phase in
  prep-default) # pin srv:22 as SSH3.5 through the default path, once
    /w/ssh3 --accept-new root@srv true </dev/null >/dev/null 2>&1; /w/ssh3 -v root@srv true </dev/null 2>&1 | grep -o 'protocol=ssh[0-9]*' | head -1 >&2 ;;
  udp-open)
    for _ in $(seq "$n"); do
      rm -f /tmp/p; sample D-udp-open adaptive ssh35 $RACE --pins /tmp/p root@srv:2222
      rm -f /tmp/p; sample D-udp-open forced-3 ssh35 $RACE -3 --pins /tmp/p root@srv:2222
      rm -f /tmp/p; sample D-udp-open forced-2 ssh2 $RACE -2 --pins /tmp/p root@srv:2222
    done ;;
  udp-dropped)
    for _ in $(seq "$n"); do
      rm -f /tmp/p; sample D-udp-dropped adaptive ssh2 $RACE --pins /tmp/p root@srv:2222
      rm -f /tmp/p; sample D-udp-dropped forced-2 ssh2 $RACE -2 --pins /tmp/p root@srv:2222
    done ;;
  pinned-drop)
    for _ in $(seq "$n"); do
      printf '{"srv:2222":{"proto":"ssh35","device_id":"%s"}}' "$ID" > /tmp/p
      sample E-pinned-drop adaptive refused $RACE --pins /tmp/p root@srv:2222
    done ;;
  default-drop)
    for _ in $(seq "$n"); do
      sample C-default adaptive warn2 /w/ssh3 -v --accept-new root@srv
      sample C-default forced-2 ssh2 /w/ssh3 -v -2 --accept-new root@srv
    done ;;
esac
