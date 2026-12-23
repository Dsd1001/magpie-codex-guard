package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Dsd1001/magpie-codex-guard/internal/check"
	"github.com/gofrs/flock"
)

// endpoint is what a plugin host needs to open a console on a backend.
type endpoint struct {
	URL     string `json:"url,omitempty"`
	Origin  string `json:"origin"`
	Control string `json:"control"`
}

// The running backend leaves its loopback address and control token in the
// private data directory, readable by the same user as the state database.
func endpointPath(data string) string { return filepath.Join(data, "backend.json") }

func publishEndpoint(data string, e endpoint) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return check.AtomicWrite(endpointPath(data), b)
}

func readEndpoint(ctx context.Context, data string) (endpoint, bool) {
	var e endpoint
	info, err := os.Lstat(endpointPath(data))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return e, false
	}
	b, err := os.ReadFile(endpointPath(data))
	if err != nil || json.Unmarshal(b, &e) != nil || e.Control == "" {
		return e, false
	}
	u, err := url.Parse(e.Origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return e, false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.Origin+"/api/state", nil)
	if err != nil {
		return e, false
	}
	req.Header.Set("Authorization", "Bearer "+e.Control)
	client := &http.Client{Transport: &http.Transport{}} // loopback: never a proxy
	defer client.CloseIdleConnections()
	res, err := client.Do(req)
	if err != nil {
		return e, false
	}
	res.Body.Close()
	return e, res.StatusCode == http.StatusOK
}

// waitForLock serves a second Magpie process of the same user: only one backend
// may manage an account directory, so it announces the running one and takes
// over when that one stops.
func waitForLock(ctx context.Context, lock *flock.Flock, data string, announce func(endpoint) error) error {
	announced := false
	for deadline := time.Now().Add(8 * time.Second); ; {
		if ok, err := lock.TryLock(); err != nil || ok {
			return err
		}
		if !announced {
			if e, ok := readEndpoint(ctx, data); ok {
				if err := announce(e); err != nil {
					return err
				}
				announced = true
			} else if time.Now().After(deadline) {
				return errors.New("检测后台已经运行，但无法连接；请关闭其他 Magpie 后重试")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}
