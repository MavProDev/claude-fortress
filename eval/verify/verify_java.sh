#!/usr/bin/env bash
# Compile each java-xxe variant with the verifier and run it. Needs a JDK (16+ for records).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
rc=0
for v in vulnerable patched; do
  out="$(mktemp -d)"
  javac -d "$out" $(find "$here/../corpus/java-xxe/$v/src" -name '*.java') "$here/VerifyXxe.java" 2>/dev/null
  java -cp "$out" VerifyXxe "$v" 2>/dev/null || rc=1
  rm -rf "$out"
done
exit $rc
