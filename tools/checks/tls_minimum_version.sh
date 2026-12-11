#!/usr/bin/env bash
set -uo pipefail
command -v openssl >/dev/null 2>&1 || { echo "INCONCLUSIVE: openssl not on PATH"; exit 2; }
list=evidence/endpoints.txt
[ -f "$list" ] || { echo "INCONCLUSIVE: no $list — nothing declared in scope"; exit 2; }
fail=0; checked=0
while read -r host; do
  [ -z "$host" ] && continue
  case "$host" in \#*) continue ;; esac
  checked=$((checked+1))
  if echo | timeout 15 openssl s_client -connect "$host:443" -tls1_1 >/dev/null 2>&1; then
    echo "FAIL: $host accepted TLS 1.1"; fail=1; continue
  fi
  if echo | timeout 15 openssl s_client -connect "$host:443" -tls1_2 >/dev/null 2>&1; then
    echo "ok: $host refuses TLS 1.1, completes TLS 1.2+"
  else
    echo "FAIL: $host did not complete a TLS 1.2+ handshake"; fail=1
  fi
done < "$list"
[ "$checked" -eq 0 ] && { echo "INCONCLUSIVE: endpoint list empty"; exit 2; }
[ "$fail" -eq 1 ] && exit 1
echo "PASS: $checked endpoint(s) negotiate TLS 1.2 or higher"
