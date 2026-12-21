#!/bin/sh
# Dijalankan di container klien. Pemakaian: lab.sh LABEL ITERASI MB
# Server: host "srv" dengan sshd (TCP 22) dan ssh3 (UDP 2200).
label=$1; n=$2; mb=$3
bytes=$((mb * 1000000))
ID=$(cat /w/hostid)
SSH2="ssh -i /w/ed -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@srv"
SSH3="/w/ssh3 connect -i /w/key --host-id $ID --pins /tmp/pins.json srv:2200"

now() { date +%s%N; }
ms() { echo $(( ($2 - $1) / 1000000 )); }
netbytes() { awk -F'[: ]+' '/eth0/ {print $3 + $11}' /proc/net/dev; }

for p in SSH2 SSH3; do
  eval "c=\$$p"
  : > /tmp/lat
  $c true </dev/null >/dev/null 2>&1
  b0=$(netbytes)
  i=0
  while [ $i -lt $n ]; do
    s=$(now); $c true </dev/null >/dev/null 2>&1 || echo "gagal connect $p" >&2; e=$(now)
    ms $s $e >> /tmp/lat; i=$((i + 1))
  done
  b1=$(netbytes)
  med=$(sort -n /tmp/lat | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')
  p95=$(sort -n /tmp/lat | awk '{a[NR]=$1} END {i=int(NR*0.95+0.999); print a[i]}')
  echo "$label $p connect_median_ms $med"
  echo "$label $p connect_p95_ms $p95"
  echo "$label $p connect_wire_kb $(( (b1 - b0) / n / 1024 ))"

  s=$(now); got=$(timeout 300 $c "head -c $bytes /dev/zero" </dev/null 2>/dev/null | wc -c); e=$(now)
  echo "$label $p download_MBps $(awk -v b=$got -v t=$(ms $s $e) 'BEGIN {printf "%.2f", b/1000/t}') bytes=$got/$bytes"
  s=$(now); got=$(head -c $bytes /dev/zero | timeout 300 $c "wc -c" 2>/dev/null); e=$(now)
  echo "$label $p upload_MBps $(awk -v b=${got:-0} -v t=$(ms $s $e) 'BEGIN {printf "%.2f", b/1000/t}') bytes=${got:-0}/$bytes"
  want=$(sha256sum < /w/blob); got=$(timeout 300 $c "cat /w/blob" </dev/null 2>/dev/null | sha256sum)
  [ "$want" = "$got" ] && ok=utuh || ok=RUSAK
  echo "$label $p integrity_20MB $ok"
  /usr/bin/time -f "%M" -o /tmp/rss $c "head -c $bytes /dev/zero" </dev/null >/dev/null 2>&1
  echo "$label $p client_peak_rss_MB $(( $(tail -1 /tmp/rss) / 1024 ))"
done
