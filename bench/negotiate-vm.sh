#!/bin/bash
# Adaptive negotiation against real VMs, from Git Bash. Usage: bench/negotiate-vm.sh SSH3_HOST SSH2ONLY_HOST [N]
#   A: HOST answers SSH3.5 and SSH2     -> adaptive vs forced -3 vs forced -2
#   B: HOST answers SSH2 only           -> adaptive (probe, then fall back) vs forced -2
# One line per sample: SCENARIO MODE connect_ms VALUE OK   (OK=1 when the right protocol was used and exit was 0)
BOTH=$1; ONLY2=$2; n=${3:-50}
S3="$HOME/.local/bin/ssh3.exe"
now() { date +%s%N; }

# sample SCENARIO MODE EXPECTED_PROTO ARGS...
sample() {
  scen=$1; mode=$2; want=$3; shift 3
  s=$(now); "$@" true < /dev/null > /dev/null 2> /tmp/neg.err; code=$?; e=$(now)
  got=$(grep -o 'protocol=ssh[0-9]*' /tmp/neg.err | head -1 | cut -d= -f2)
  [ "$code" = 0 ] && [ "$got" = "$want" ] && ok=1 || ok=0
  echo "$scen $mode connect_ms $(( (e - s) / 1000000 )) $ok"
}

for i in $($S3 version > /dev/null 2>&1; seq 2); do # warm-up
  $S3 root@$BOTH true < /dev/null > /dev/null 2>&1; $S3 root@$ONLY2 true < /dev/null > /dev/null 2>&1
done
for _ in $(seq "$n"); do
  sample netA adaptive ssh35 $S3 -v root@$BOTH
  sample netA forced-3 ssh35 $S3 -v -3 root@$BOTH
  sample netA forced-2 ssh2  $S3 -v -2 root@$BOTH
  sample netB adaptive ssh2  $S3 -v root@$ONLY2
  sample netB forced-2 ssh2  $S3 -v -2 root@$ONLY2
done
