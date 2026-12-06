package main

import (
	"io"
	"net/http"
	"strconv"
	"sync"
)

const maxChunk = 8 << 20
const maxOffset = 1 << 40

var (
	mu      sync.Mutex
	offsets = map[string]int64{}
)

func uploadChunk(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.Header.Get("X-Chunk-Size"))
	if err != nil || n <= 0 {
		http.Error(w, "bad size", http.StatusBadRequest)
		return
	}
	if int32(n) > maxChunk {
		http.Error(w, "chunk too large", http.StatusRequestEntityTooLarge)
		return
	}
	offset, err := strconv.ParseInt(r.Header.Get("X-Offset"), 10, 64)
	if err != nil || offset < 0 || offset > maxOffset {
		http.Error(w, "bad offset", http.StatusBadRequest)
		return
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r.Body, buf); err != nil {
		http.Error(w, "short body", http.StatusBadRequest)
		return
	}
	mu.Lock()
	offsets[r.Header.Get("X-Upload-Id")] = offset + int64(n)
	mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	http.HandleFunc("/upload", uploadChunk)
	http.ListenAndServe(":8080", nil)
}
