package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAccountsTurnedOffInMagpieAreNotChecked(t *testing.T) {
	s, _ := emergencyFixture(t)
	defer s.Close()
	status, body := 200, ""
	probed := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/magpie/accounts" {
			probed <- r.Header.Get("X-Magpie-Account")
			http.Error(w, "", 500)
			return
		}
		if r.URL.Query().Get("provider") != "codex" || r.Header.Get("Authorization") != "Bearer PROBE_SECRET_LONG_ENOUGH" {
			t.Errorf("unexpected request %s", r.URL)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	s.state.Config.GatewayURL = srv.URL
	s.state.Route.ScheduleEnabled = true
	later := time.Now().Add(time.Hour)
	a := s.state.AccountTargets[accountTargetID("aaa", "codex/gpt-6.1-sol")]
	b := s.state.AccountTargets[accountTargetID("bbb", "codex/gpt-6.1-sol")]
	a.ConsecutiveFails = 1 // would be checked first
	hold(s, "bbb")
	held := s.state.Holds["bbb"]
	held.NextCheckAt = later
	s.state.Holds["bbb"] = held
	list := func(onA, onB string) string {
		return `{"data":[{"provider":"codex","kind":"account","id":"AAA","on":` + onA + `},
		 {"provider":"codex","kind":"account","id":"bbb","on":` + onB + `},
		 {"provider":"other","kind":"key","id":"aaa","on":false}]}`
	}
	sync := func() {
		t.Helper()
		if err := s.syncAccountUse(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	body = list("false", "false")
	sync()
	if !a.TurnedOff || !b.TurnedOff || a.ConsecutiveFails != 1 || len(s.state.Holds) != 1 {
		t.Fatalf("not paused as is: %+v %+v", a, b)
	}
	if err := s.ScheduleOneAccount(later.Add(time.Hour)); err != nil || s.accountProbeActive {
		t.Fatalf("an account turned off was checked: %v", err)
	}

	// Turned on again: due at once, still quarantined.
	a.NextCheckAt = later
	body = list("true", "true")
	sync()
	if a.TurnedOff || b.TurnedOff || !a.NextCheckAt.IsZero() {
		t.Fatalf("not resumed: %+v %+v", a, b)
	}
	if h, ok := s.state.Holds["bbb"]; !ok || !h.NextCheckAt.IsZero() {
		t.Fatalf("hold %+v %v", h, ok)
	}
	if err := s.ScheduleOneAccount(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-probed:
		if got == "" {
			t.Fatal("the check was not pinned to an account")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no check after the account was turned on")
	}
	s.wg.Wait()

	// An unreachable gateway keeps what was known; an answer that does not
	// tell must not leave an account unchecked.
	body = list("false", "true")
	sync()
	url := s.state.Config.GatewayURL
	s.state.Config.GatewayURL = "http://127.0.0.1:1"
	sync()
	if !a.TurnedOff {
		t.Fatal("unreachable gateway resumed the checks")
	}
	s.state.Config.GatewayURL = url
	for _, code := range []int{403, 404} {
		body, status = list("false", "true"), 200
		sync()
		status = code
		sync()
		if a.TurnedOff || s.accountUseError == "" {
			t.Fatalf("HTTP %d: %+v %q", code, a, s.accountUseError)
		}
	}
	status, body = 200, list("true", "true")
	if sync(); s.accountUseError != "" {
		t.Fatal("stale warning")
	}
}
