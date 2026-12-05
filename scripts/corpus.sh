#!/usr/bin/env bash
# Runs pqshift over the evaluation corpus (docs/evaluation.md).
#
#   scripts/corpus.sh <root> <tag> [pqshift binary]
#
# Clones each project (shallow) into <root>/src, then writes scan, impact and
# plan JSON, SARIF, the fix diff and timings to <root>/results/<tag>/<project>.
# When fix has rewrites, it applies them, runs go build and go vet (compile
# only: no project code runs), checks that a second fix run changes nothing,
# and restores the clone. Results go to scripts/corpus_table.py.
set -u
ROOT=$1; TAG=$2
BIN=${3:-$ROOT/bin/pqshift}
export GOMODCACHE=${GOMODCACHE:-$ROOT/modcache} GOTOOLCHAIN=local GOFLAGS= GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0
repos="FiloSottile/age FiloSottile/mkcert WireGuard/wireguard-go miekg/dns coredns/coredns caddyserver/caddy go-acme/lego smallstep/certificates smallstep/crypto nats-io/nats-server syncthing/syncthing cloudflare/cfssl golang-jwt/jwt letsencrypt/boulder gliderlabs/ssh pion/dtls"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
for r in $repos; do
  name=${r//\//_}
  dir=$ROOT/src/$name
  out=$ROOT/results/$TAG/$name
  mkdir -p "$out"
  if [ ! -d "$dir" ]; then git clone -q --depth 1 "https://github.com/$r" "$dir" || { echo "clone-failed $r" >> "$ROOT/results/$TAG/progress"; continue; }; fi
  git -C "$dir" rev-parse HEAD > "$out/commit"
  s=$(ms); (cd "$dir" && go list -deps ./... > /dev/null 2> "$out/deps.err"); echo "deps $? $(( $(ms) - s ))" > "$out/timing"
  (cd "$dir" && go list ./... 2>/dev/null | wc -l) > "$out/packages"
  for cmd in scan impact plan; do
    s=$(ms); "$BIN" $cmd -C "$dir" -format json -o "$out/$cmd.json" ./... 2> "$out/$cmd.err"; echo "$cmd $? $(( $(ms) - s ))" >> "$out/timing"
  done
  s=$(ms); "$BIN" fix -C "$dir" -include all ./... > "$out/fix.diff" 2> "$out/fix.err"; echo "fix $? $(( $(ms) - s ))" >> "$out/timing"
  "$BIN" scan -C "$dir" -format sarif -o "$out/scan.sarif" ./... 2> /dev/null
  "$BIN" impact -C "$dir" -format sarif -o "$out/impact.sarif" ./... 2> /dev/null
  if [ -s "$out/fix.diff" ]; then
    # Compile-only check of the rewrites: build and vet, never run project code.
    (cd "$dir" && go build ./... > "$out/prebuild.log" 2>&1; echo "prebuild $?" > "$out/fixcheck0"; go vet ./... > "$out/prevet.log" 2>&1; echo "prevet $?" >> "$out/fixcheck0")
    "$BIN" fix -C "$dir" -w -include all ./... > /dev/null 2> "$out/fixw.err"
    (cd "$dir" && go build ./... > "$out/fixbuild.log" 2>&1; echo "build $?" > "$out/fixcheck"; go vet ./... > "$out/fixvet.log" 2>&1; echo "vet $?" >> "$out/fixcheck")
    s=$(ms); "$BIN" fix -C "$dir" -include all ./... > "$out/fix2.diff" 2> /dev/null; echo "refix $(wc -c < "$out/fix2.diff")" >> "$out/fixcheck"
    git -C "$dir" checkout -q -- . && git -C "$dir" clean -qfd
  fi
  echo "done $r" >> "$ROOT/results/$TAG/progress"
done
echo ALLDONE >> "$ROOT/results/$TAG/progress"
