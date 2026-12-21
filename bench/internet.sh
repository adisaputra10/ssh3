#!/bin/bash
# Perbandingan lewat internet dari Git Bash: ssh.exe (SSH2, TCP 22) vs ssh3 (SSH3, UDP 22).
# Pemakaian: bench/internet.sh HOST NODE [ITERASI] [MB]
HOST=$1; NODE=$2; n=${3:-15}; mb=${4:-20}
bytes=$((mb * 1000000))
SSH2="/c/Windows/System32/OpenSSH/ssh.exe -o BatchMode=yes -o LogLevel=ERROR root@$HOST"
SSH3="$HOME/.local/bin/ssh3.exe $HOST"
RELAY="$HOME/.local/bin/ssh3.exe $NODE"

now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }

latency() { # label perintah
  : > lat.tmp
  $2 true < /dev/null > /dev/null 2>&1
  for _ in $(seq "$n"); do
    s=$(now); $2 true < /dev/null > /dev/null 2>&1 || echo "gagal $1"; e=$(now)
    ms "$s" "$e" >> lat.tmp
  done
  echo "$1 connect_median_ms $(sort -n lat.tmp | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')"
  echo "$1 connect_p95_ms $(sort -n lat.tmp | awk '{a[NR]=$1} END {i=int(NR*0.95+0.999); print a[i]}')"
  rm -f lat.tmp
}

transfer() { # label perintah
  for run in 1 2 3; do
    s=$(now); got=$(timeout 300 $2 "head -c $bytes /dev/urandom" < /dev/null 2> /dev/null | wc -c); e=$(now)
    echo "$1 download_MBps $(awk -v b="$got" -v t="$(ms "$s" "$e")" 'BEGIN {printf "%.2f", b/1000/t}') bytes=$got/$bytes run=$run"
    s=$(now); got=$(head -c $bytes /dev/urandom | timeout 300 $2 "wc -c" 2> /dev/null | tr -d '\r '); e=$(now)
    echo "$1 upload_MBps $(awk -v b="${got:-0}" -v t="$(ms "$s" "$e")" 'BEGIN {printf "%.2f", b/1000/t}') bytes=${got:-0}/$bytes run=$run"
  done
}

latency SSH2 "$SSH2"
latency SSH3 "$SSH3"
latency SSH3-relay "$RELAY"
transfer SSH2 "$SSH2"
transfer SSH3 "$SSH3"
transfer SSH3-relay "$RELAY"
