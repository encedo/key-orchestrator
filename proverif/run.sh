#!/usr/bin/env bash
# run.sh - every KO1 scenario through ProVerif, each result checked against what it
# must be. Exit 1 on any mismatch, including a negative control that stops finding
# its attack. KO1-CRYPTO.md, section 11, explains each line.
#
#   ./proverif/run.sh                 # needs `proverif` on PATH, or
#   PROVERIF=/path/to/proverif ./proverif/run.sh
#   ./proverif/run.sh ko1-pair        # one scenario
#
# Tested with ProVerif 2.05.
set -uo pipefail
cd "$(dirname "$0")"
PV=${PROVERIF:-proverif}

# file | expected RESULT values, in query order | what it shows
SCENARIOS=(
  "ko1-sanity|false false false|every seat can accept (reachability)"
  "ko1-outsider|true true true true true true|service + network + a foreign module: K secret, agreement"
  "ko1-insider|false false|DEV-537 on FW 1.3: seat 1 takes K out"
  "ko1-insider-f4|true true|DEV-537 fixed: seat 1 cannot"
  "ko1-insider-leaf|true true|FW 1.3, seat 3 (no working key on its path) cannot"
  "ko1-pair|false|DEV-536: seats 1+2 substitute node 1-2"
  "ko1-pair-f1|true|DEV-536 and DEV-537 fixed: they cannot"
  "ko1-pq|true true true|X448 broken after the ceremony: K rests on ML-KEM"
  "ko1-pq-control|false false false|control: the same without the PQ layer"
  "ko1-fingerprint-control|false|control: nobody compares the words"
)

only=${1:-}
fail=0
for s in "${SCENARIOS[@]}"; do
  IFS='|' read -r f want what <<<"$s"
  [ -n "$only" ] && [ "$only" != "$f" ] && continue
  t0=$(date +%s)
  got=$($PV -lib ko1 "$f.pv" 2>&1 | sed -E -n 's/^RESULT .* is (true|false)\.$/\1/p' | tr '\n' ' ' | sed 's/ $//')
  dt=$(( $(date +%s) - t0 ))
  if [ "$got" = "$want" ]; then echo "[ok]   $f (${dt}s): $got  - $what"
  else echo "[fail] $f (${dt}s): got '$got', want '$want'  - $what"; fail=1; fi
done
exit $fail
