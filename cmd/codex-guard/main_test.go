package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"
)

func startBackend(t *testing.T, data string) (<-chan endpoint, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r, w := io.Pipe()
	lines, done := make(chan endpoint, 4), make(chan error, 1)
	go func() { done <- run(ctx, w, data, "gate.js", "127.0.0.1:0", ""); w.Close() }()
	go func() {
		for scan := bufio.NewScanner(r); scan.Scan(); {
			var e endpoint
			if json.Unmarshal(scan.Bytes(), &e) == nil {
				lines <- e
			}
		}
	}()
	t.Cleanup(cancel)
	return lines, cancel, done
}

func nextEndpoint(t *testing.T, lines <-chan endpoint, done <-chan error) endpoint {
	t.Helper()
	select {
	case e := <-lines:
		return e
	case err := <-done:
		t.Fatal("backend stopped", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no backend announced")
	}
	return endpoint{}
}

func TestSecondProcessSharesTheBackendAndTakesOver(t *testing.T) {
	t.Setenv("MAGPIE_ACCOUNT_QUALITY_MAGPIE_DIR", t.TempDir())
	data := t.TempDir()
	first, stopFirst, firstDone := startBackend(t, data)
	a := nextEndpoint(t, first, firstDone)
	if info, err := os.Stat(endpointPath(data)); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("backend address is not private", err)
	}
	second, stopSecond, secondDone := startBackend(t, data)
	if b := nextEndpoint(t, second, secondDone); b.Origin != a.Origin || b.Control != a.Control {
		t.Fatal("second process did not use the running backend")
	}
	stopFirst()
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	b := nextEndpoint(t, second, secondDone)
	if b.Control == a.Control {
		t.Fatal("second process did not take over")
	}
	if live, ok := readEndpoint(context.Background(), data); !ok || live.Control != b.Control {
		t.Fatal("address of the new backend is missing")
	}
	stopSecond()
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(endpointPath(data)); !os.IsNotExist(err) {
		t.Fatal("address left behind", err)
	}
}
