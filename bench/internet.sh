#!/bin/bash
# Perbandingan lewat internet dari Git Bash: ssh.exe (SSH2, TCP 22) vs ssh3 langsung (UDP 22) vs ssh3 lewat relay.
# Pemakaian: bench/internet.sh HOST NODE [ITERASI] [MB] [ULANGAN]
# Tiap sampel satu baris: internet MODE METRIK NILAI OK. Mode bergantian tiap putaran (adil terhadap waktu).
HOST=$1; NODE=$2; n=${3:-15}; mb=${4:-20}; reps=${5:-3}
bytes=$((mb * 1000000))
declare -A CMD=(
  [SSH2]="/c/Windows/System32/OpenSSH/ssh.exe -o BatchMode=yes -o LogLevel=ERROR root@$HOST"
  [SSH3]="$HOME/.local/bin/ssh3.exe $HOST"
  [SSH3-relay]="$HOME/.local/bin/ssh3.exe $NODE"
)
MODES="SSH2 SSH3 SSH3-relay"
now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }

for m in $MODES; do ${CMD[$m]} true < /dev/null > /dev/null 2>&1; done # pemanasan

for i in $(seq "$n"); do
  for m in $MODES; do
    s=$(now); if ${CMD[$m]} true < /dev/null > /dev/null 2>&1; then ok=1; else ok=0; fi; e=$(now)
    echo "internet $m connect_ms $(ms "$s" "$e") $ok"
  done
done

for run in $(seq "$reps"); do
  for m in $MODES; do
    s=$(now); got=$(timeout 300 ${CMD[$m]} "head -c $bytes /dev/urandom" < /dev/null 2> /dev/null | wc -c); e=$(now)
    [ "$got" = "$bytes" ] && ok=1 || ok=0
    echo "internet $m download_MBps $(awk -v b="$got" -v t="$(ms "$s" "$e")" 'BEGIN {printf "%.2f", b/1000/t}') $ok"
    s=$(now); got=$(head -c $bytes /dev/urandom | timeout 300 ${CMD[$m]} "wc -c" 2> /dev/null | tr -d '\r '); e=$(now)
    [ "${got:-0}" = "$bytes" ] && ok=1 || ok=0
    echo "internet $m upload_MBps $(awk -v b="${got:-0}" -v t="$(ms "$s" "$e")" 'BEGIN {printf "%.2f", b/1000/t}') $ok"
  done
done
