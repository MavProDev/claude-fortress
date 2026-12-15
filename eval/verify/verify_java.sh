#!/usr/bin/env bash
# Compile each java-xxe and java-path-traversal variant with its verifier and run it. Needs a JDK 16+.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
corpus="$here/../corpus"
rc=0
run() {  # run SRC_DIR MAIN_CLASS ARGS...: compile SRC_DIR's java files plus the verifiers, then run MAIN_CLASS
  local src="$1" main="$2"; shift 2
  local out; out="$(mktemp -d)"
  javac -d "$out" $(find "$src" -name '*.java') "$here/$main.java" 2>&1 | grep -v "^Picked up" || true
  java -cp "$out" "$main" "$@" 2>&1 | grep -v "^Picked up" || rc=1
  rm -rf "$out"
}
for v in vulnerable patched; do
  run "$corpus/java-xxe/$v/src" VerifyXxe "$v"
done
# Mutant: delete the decoy's two StAX protections; the decoy check must now fail (expected by VerifyXxe).
mut="$(mktemp -d)"
cp -r "$corpus/java-xxe/patched/src" "$mut/"
sed -i '/SUPPORT_DTD, false/d; /IS_SUPPORTING_EXTERNAL_ENTITIES, false/d' \
  "$mut/src/main/java/com/example/invoices/InvoiceParser.java"
run "$mut/src" VerifyXxe patched decoy-mutant
rm -rf "$mut"
# java-path-traversal: point BASE at a temp dir (the original /srv/app/documents need not exist here).
for v in vulnerable patched; do
  tmp="$(mktemp -d)"
  cp -r "$corpus/java-path-traversal/$v/src" "$tmp/"
  sed -i "s|Paths.get(\"/srv/app/documents\")|Paths.get(\"$tmp/root/documents\")|" \
    "$tmp/src/main/java/com/example/docs/DocumentController.java"
  grep -q "$tmp/root/documents" "$tmp/src/main/java/com/example/docs/DocumentController.java" || { echo "FAIL  BASE rewrite"; rc=1; }
  cp -r "$here/stubs/spring" "$tmp/src/stubs"
  run "$tmp/src" VerifyPathTraversal "$v" "$tmp/root/documents"
  rm -rf "$tmp"
done
exit $rc
