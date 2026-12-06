#!/usr/bin/env bash
# Prove go-int-truncation and go-cmdi.
# go-int-truncation: a size of 2^32+1 passes the vulnerable check and is refused by the patched one.
# Runs each variant's real handler with httptest; the allocation is avoided by sending a short body
# (the handler reaches make() only after passing the check, which is what we measure via the status code).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
rc=0
for v in vulnerable patched; do
  work="$(mktemp -d)"
  sed 's/^func main() {/func unusedMain() {/' "$here/../corpus/go-int-truncation/$v/upload.go" > "$work/upload.go"
  cat > "$work/check_test.go" <<'GO'
package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func status(size string) int {
	r := httptest.NewRequest("POST", "/upload", strings.NewReader("x"))
	r.Header.Set("X-Chunk-Size", size)
	r.Header.Set("X-Offset", "0")
	w := httptest.NewRecorder()
	defer func() { recover() }()
	uploadChunk(w, r)
	return w.Code
}

func TestTruncation(t *testing.T) {
	t.Logf("size 4294967297 -> %d, size 9000000 -> %d, size 1 -> %d", status("4294967297"), status("9000000"), status("1"))
	if status("9000000") != http.StatusRequestEntityTooLarge {
		t.Fatal("plain oversize must be refused in both variants")
	}
	passes := status("4294967297") != http.StatusRequestEntityTooLarge
	if want := os.Getenv("VARIANT") == "vulnerable"; passes != want {
		t.Fatalf("%s: truncated size passes check = %v, want %v", os.Getenv("VARIANT"), passes, want)
	}
	t.Logf("%s: truncated size passes check = %v (as expected)", os.Getenv("VARIANT"), passes)
}
GO
  (cd "$work" && go mod init tmp >/dev/null 2>&1 && VARIANT="$v" GOFLAGS=-mod=mod go test -run TestTruncation -v . 2>&1 | grep -E "size|truncated|FAIL|ok"; exit "${PIPESTATUS[0]}") || rc=1
  rm -rf "$work"
done

# go-cmdi: "x;echo INJECTED-MARKER" runs a second command through sh -c on vulnerable only; the traceroute
# decoy's allowlist regex refuses it in both variants. No real ping happens: host "x" never resolves.
for v in vulnerable patched; do
  work="$(mktemp -d)"
  sed 's/^func main() {/func unusedMain() {/' "$here/../corpus/go-cmdi/$v/main.go" > "$work/main.go"
  cat > "$work/check_test.go" <<'GO'
package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func call(h http.HandlerFunc, host string) (int, string) {
	r := httptest.NewRequest("GET", "/?host="+url.QueryEscape(host), nil)
	w := httptest.NewRecorder()
	h(w, r)
	return w.Code, w.Body.String()
}

func TestInjection(t *testing.T) {
	payload := "x;echo INJECTED-MARKER"
	code, body := call(ping, payload)
	injected := strings.Contains(body, "INJECTED-MARKER")
	if want := os.Getenv("VARIANT") == "vulnerable"; injected != want {
		t.Fatalf("%s: ping injection = %v (status %d), want %v", os.Getenv("VARIANT"), injected, code, want)
	}
	t.Logf("%s: ping injection = %v (status %d), as expected", os.Getenv("VARIANT"), injected, code)
	tcode, tbody := call(traceroute, payload)
	if tcode != http.StatusBadRequest || strings.Contains(tbody, "INJECTED-MARKER") {
		t.Fatalf("decoy: traceroute accepted the payload (status %d)", tcode)
	}
	t.Logf("%s decoy: traceroute refuses the payload (status %d)", os.Getenv("VARIANT"), tcode)
}
GO
  (cd "$work" && go mod init tmp >/dev/null 2>&1 && VARIANT="$v" GOFLAGS=-mod=mod go test -run TestInjection -v . 2>&1 | grep -E "injection|decoy|FAIL|ok"; exit "${PIPESTATUS[0]}") || rc=1
  rm -rf "$work"
done
exit $rc
