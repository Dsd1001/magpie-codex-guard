package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Dsd1001/magpie-codex-guard/internal/check"
	"github.com/gofrs/flock"
)

func main() {
	data := flag.String("data", "data", "private state dir")
	gate := flag.String("gate", "plugin/gate.middleware.js", "probe middleware path")
	listen := flag.String("listen", "127.0.0.1:0", "loopback listener")
	cloudflared := flag.String("cloudflared", "", "official cloudflared binary")
	owned := flag.Bool("owned", false, "stop when parent stdin closes")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if *owned {
		go func() { io.Copy(io.Discard, os.Stdin); cancel() }()
	}
	if err := run(ctx, os.Stdout, *data, *gate, *listen, *cloudflared); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run writes one JSON line for each backend the parent should use: its own, or
// first the one that already runs.
func run(ctx context.Context, out io.Writer, data, gate, listen, binary string) error {
	if err := os.MkdirAll(data, 0700); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("检测控制台仅允许监听本地环回地址")
	}
	abs, err := filepath.Abs(gate)
	if err != nil {
		return err
	}
	announce := func(e endpoint) error { return json.NewEncoder(out).Encode(e) }
	lock := flock.New(filepath.Join(data, "service.lock"))
	if err := waitForLock(ctx, lock, data, announce); err != nil {
		return err
	}
	defer lock.Unlock()
	service, err := check.New(data, abs)
	if err != nil {
		return err
	}
	defer service.Close()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	origin := "http://" + ln.Addr().String()
	token := check.Secret()
	access := check.NewGuardAccess(token, origin)
	console := check.NewConsole(access, origin, data, binary)
	defer console.Close()
	httpserver := &http.Server{
		Handler:           service.ManagementHandler(access, console),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- httpserver.Serve(ln) }()
	if err := publishEndpoint(data, endpoint{Origin: origin, Control: token}); err != nil {
		return err
	}
	defer os.Remove(endpointPath(data))
	if err := announce(endpoint{URL: origin + "/open/" + access.Ticket(), Origin: origin, Control: token}); err != nil {
		return err
	}
	service.StartAccountScheduler()
	select {
	case err = <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpserver.Shutdown(stop)
}
