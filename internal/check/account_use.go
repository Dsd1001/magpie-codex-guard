package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// errAccountUseUnknown means Magpie answered without telling which accounts
// are in use. Every account is then checked, as if none were turned off.
var errAccountUseUnknown = errors.New("无法从 Magpie 读取账号启用状态")

// codexAccountsOff returns the Codex account IDs the user turned off in Magpie.
// logins.json cannot answer this alone: the account Codex itself is signed in
// to is in use without being marked so.
func codexAccountsOff(ctx context.Context, c Config) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gatewayV1(c.GatewayURL)+"/magpie/accounts?provider=codex", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.GatewayKey)
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w（HTTP %d）", errAccountUseUnknown, resp.StatusCode)
	}
	var list struct {
		Data []struct {
			Provider string `json:"provider"`
			Kind     string `json:"kind"`
			ID       string `json:"id"`
			On       *bool  `json:"on"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&list); err != nil {
		return nil, errAccountUseUnknown
	}
	off := map[string]bool{}
	for _, a := range list.Data {
		if a.Provider == "codex" && a.Kind == "account" && a.On != nil && !*a.On {
			off[strings.ToLower(a.ID)] = true
		}
	}
	return off, nil
}

// syncAccountUse pauses automatic checks of accounts turned off in Magpie.
// Holds and counters stay as they are; an account turned on again is due now.
func (s *Service) syncAccountUse(ctx context.Context) error {
	s.mu.Lock()
	cfg, err := s.resolveProbeConfigLocked("", "")
	s.mu.Unlock()
	if err != nil {
		return nil // no checks run without a probe key either
	}
	off, err := codexAccountsOff(ctx, cfg)
	if err != nil && !errors.Is(err, errAccountUseUnknown) {
		return nil // unreachable gateway: keep what was last known
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accountUseError = ""
	if err != nil {
		s.accountUseError = err.Error()
	}
	undo := []func(){}
	for _, t := range s.state.AccountTargets {
		if t == nil || modelProvider(t.Model) != "codex" || t.TurnedOff == off[strings.ToLower(t.Account)] {
			continue
		}
		before := *t
		undo = append(undo, func() { *t = before })
		t.TurnedOff = !t.TurnedOff
		if t.TurnedOff {
			continue
		}
		t.NextCheckAt = time.Time{}
		if hold, held := s.state.Holds[t.Account]; held {
			undo = append(undo, func() { s.state.Holds[hold.Account] = hold })
			due := hold
			due.NextCheckAt = time.Time{}
			s.state.Holds[t.Account] = due
		}
	}
	if len(undo) == 0 {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		for _, f := range undo {
			f()
		}
		return err
	}
	return nil
}
