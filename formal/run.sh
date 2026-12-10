#!/bin/sh
# Runs every variant of the handshake model (formal/axis_hs3.pvm, D005) in parallel with cpp
# preprocessing and prints each result next to its expectation.
# Usage: formal/run.sh [proverif binary] [extra cpp flags, e.g. -DMINIMAL]
PV=${1:-proverif}; EXTRA=$2
cd "$(dirname "$0")" && mkdir -p out
V="base|
fs|-DFS
dh_hndl|-DDH_HNDL
kem_broken|-DKEM_BROKEN
psk|-DPSK
dh_broken_psk|-DDH_BROKEN -DPSK
dh_broken|-DDH_BROKEN
both_hndl|-DDH_HNDL -DKEM_BROKEN
biscuit_leak|-DFS -DBISCUIT_LEAK
fs_early|-DFS -DEARLY_DATA
auth_q1|-DAUTH -DNO_SECRECY -DQ=1
auth_q2|-DAUTH -DNO_SECRECY -DQ=2
auth_q3|-DAUTH -DNO_SECRECY -DQ=3
auth_q4|-DAUTH -DNO_SECRECY -DQ=4
auth_psk_dh_broken_q1|-DAUTH -DNO_SECRECY -DDH_BROKEN -DPSK -DQ=1
auth_psk_dh_broken_q2|-DAUTH -DNO_SECRECY -DDH_BROKEN -DPSK -DQ=2"
rm -f out/*.done
while IFS='|' read name flags; do # (not a pipeline: the jobs must belong to this shell for wait)
  cpp -P -undef $flags $EXTRA axis_hs3.pvm > out/$name.pv && (timeout 3600 $PV out/$name.pv > out/$name.log 2>&1; echo done > out/$name.done) &
done <<EOF2
$V
EOF2
wait
echo "$V" | while IFS='|' read name flags; do
  printf "== %-20s %s\n" "$name" "$flags"; grep -E "^RESULT" out/$name.log | sed 's/^RESULT /   /'; [ -s out/$name.log ] && grep -q "^RESULT" out/$name.log || echo "   (no result: timeout or error) $(tail -1 out/$name.log | cut -c1-80)"
done
