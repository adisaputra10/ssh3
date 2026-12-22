#!/bin/sh
# Dijalankan di container klien. Pemakaian: lab.sh LABEL ITERASI MB [ULANGAN]
# Tiap sampel dicetak satu baris: LABEL PROTOKOL METRIK NILAI OK (OK=1 sah, 0 gagal/rusak).
# Koneksi dan transfer bergantian SSH2/SSH3 tiap putaran, supaya beban komputer tersebar adil.
# Server: host "srv" dengan sshd (TCP 22) dan ssh3 (UDP 2200).
label=$1; n=$2; mb=$3; reps=${4:-1}
bytes=$((mb * 1000000))
ID=$(cat /w/hostid)
SSH2="ssh -i /w/ed -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@srv"
SSH3="/w/ssh3 connect -i /w/key --host-id $ID --pins /tmp/pins.json srv:2200"

now() { date +%s%N; }
ms() { echo $(( ($2 - $1) / 1000000 )); }
netbytes() { awk -F'[: ]+' '/eth0/ {print $3 + $11}' /proc/net/dev; }
cmd() { if [ "$1" = SSH2 ]; then echo "$SSH2"; else echo "$SSH3"; fi; }

for p in SSH2 SSH3; do $(cmd $p) true </dev/null >/dev/null 2>&1; done # pemanasan

i=0
while [ $i -lt $n ]; do
  for p in SSH2 SSH3; do
    c=$(cmd $p)
    s=$(now); if $c true </dev/null >/dev/null 2>&1; then ok=1; else ok=0; fi; e=$(now)
    echo "$label $p connect_ms $(ms $s $e) $ok"
  done
  i=$((i + 1))
done

for p in SSH2 SSH3; do # data di jaringan per koneksi
  c=$(cmd $p); b0=$(netbytes)
  for _ in 1 2 3 4 5 6 7 8 9 10; do $c true </dev/null >/dev/null 2>&1; done
  echo "$label $p connect_wire_kb $(( ($(netbytes) - b0) / 10 / 1024 )) 1"
done

r=0
while [ $r -lt $reps ]; do
  for p in SSH2 SSH3; do
    c=$(cmd $p)
    s=$(now); got=$(timeout 300 $c "head -c $bytes /dev/zero" </dev/null 2>/dev/null | wc -c); e=$(now)
    [ "$got" = "$bytes" ] && ok=1 || ok=0
    echo "$label $p download_MBps $(awk -v b=$got -v t=$(ms $s $e) 'BEGIN {printf "%.2f", b/1000/t}') $ok"
    s=$(now); got=$(head -c $bytes /dev/zero | timeout 300 $c "wc -c" 2>/dev/null); e=$(now)
    [ "${got:-0}" = "$bytes" ] && ok=1 || ok=0
    echo "$label $p upload_MBps $(awk -v b=${got:-0} -v t=$(ms $s $e) 'BEGIN {printf "%.2f", b/1000/t}') $ok"
  done
  r=$((r + 1))
done

for p in SSH2 SSH3; do
  c=$(cmd $p)
  want=$(sha256sum < /w/blob); got=$(timeout 300 $c "cat /w/blob" </dev/null 2>/dev/null | sha256sum)
  [ "$want" = "$got" ] && ok=1 || ok=0
  echo "$label $p integrity_20MB $ok $ok"
  /usr/bin/time -f "%M" -o /tmp/rss $c "head -c $bytes /dev/zero" </dev/null >/dev/null 2>&1
  echo "$label $p client_peak_rss_MB $(( $(tail -1 /tmp/rss) / 1024 )) 1"
done
