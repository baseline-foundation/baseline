#!/usr/bin/env bash
# Reachability first. An endpoint this workspace cannot reach has told us nothing about
# its TLS configuration, and reporting that as a failed handshake is a false finding —
# the mirror image of a false pass, and just as damaging to the record.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v openssl >/dev/null 2>&1 || { echo "INCONCLUSIVE: openssl not on PATH"; exit 2; }

list=evidence/endpoints.txt
[ -f "$list" ] || { echo "INCONCLUSIVE: no $list — no endpoints declared in scope"; exit 2; }

fail=0; passed=0; unreachable=0

# Output is captured first and searched with a here-string. Piping into grep -q under
# pipefail is a race: grep stops at its first match, the writer can then die of SIGPIPE,
# and the pipeline reports failure for a line that was found (ShellCheck SC2337). Until
# 0.8.2 that could read a completed TLS 1.1 handshake as refused: a false pass.
reachable() {   # TCP and a TLS hello got through, whatever version was negotiated
  local out
  out=$(echo | timeout 15 openssl s_client -connect "$1:443" 2>&1 || true)
  grep -q 'CONNECTED(' <<< "$out"
}

while read -r host; do
  [ -z "$host" ] && continue
  case "$host" in \#*) continue ;; esac

  if ! reachable "$host"; then
    echo "INCONCLUSIVE: $host could not be reached from this workspace — no TLS conclusion"
    echo "  (network egress may be restricted here; run this check from a host that can"
    echo "   reach the endpoint, or record the result by attestation)"
    unreachable=$((unreachable+1))
    continue
  fi

  # Each old version is really offered. OpenSSL 3 will not offer TLS 1.1 or 1.0 at its
  # default security level: it stops with "no protocols available" before sending
  # anything, which reads like a server that refused. The probe lowers the client's level,
  # and a client that still cannot offer the version is reported as unable to probe. The
  # unprobeable patterns are exact: a refused handshake prints "Secure Renegotiation IS
  # NOT supported", which a looser "not supported" read as unprobeable (until 0.26.0 the
  # check could therefore never pass on OpenSSL 3).
  verdict=""
  for v in tls1_1:1.1 tls1:1.0; do
    flag=${v%%:*}; name=${v##*:}
    old=$(echo | timeout 15 openssl s_client -connect "$host:443" "-$flag" -cipher 'DEFAULT@SECLEVEL=0' 2>&1 || true)
    if grep -qiE 'unknown option|unrecognized option|option not supported|no protocols available|no ciphers? (match|available)' <<< "$old"; then
      verdict="unprobeable:$name"; break
    fi
    if grep -q 'Cipher is' <<< "$old" && ! grep -qi 'Cipher is (NONE)' <<< "$old"; then
      verdict="accepted:$name"; break
    fi
  done
  case "$verdict" in
    unprobeable:*)
      echo "INCONCLUSIVE: $host — this openssl build cannot offer TLS ${verdict#*:}, so a refusal"
      echo "  cannot be distinguished from an unsupported probe"
      unreachable=$((unreachable+1)); continue ;;
    accepted:*)
      echo "FAIL: $host completed a TLS ${verdict#*:} handshake"
      fail=1; continue ;;
  esac

  ok=""
  for flag in tls1_2 tls1_3; do
    new=$(echo | timeout 15 openssl s_client -connect "$host:443" "-$flag" 2>&1 || true)
    if grep -q 'Cipher is' <<< "$new" && ! grep -qi 'Cipher is (NONE)' <<< "$new"; then ok=$flag; break; fi
  done
  if [ -n "$ok" ]; then
    echo "ok: $host refuses TLS 1.0 and 1.1 and completes TLS 1.2 or higher"
    passed=$((passed+1))
  else
    echo "FAIL: $host is reachable but completed no TLS 1.2 or 1.3 handshake"
    fail=1
  fi
done < "$list"

[ "$fail" -eq 1 ] && exit 1
if [ "$passed" -eq 0 ]; then
  echo "INCONCLUSIVE: no endpoint could be tested ($unreachable unreachable or unprobeable)"
  exit 2
fi
if [ "$unreachable" -gt 0 ]; then
  echo "INCONCLUSIVE: $passed endpoint(s) negotiate TLS 1.2 or higher, but $unreachable"
  echo "could not be reached — a partial result is not a pass for the control"
  exit 2
fi
echo "PASS: $passed endpoint(s) refuse TLS 1.0 and 1.1 and negotiate TLS 1.2 or higher"
