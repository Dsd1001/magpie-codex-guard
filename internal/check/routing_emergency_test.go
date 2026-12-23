package check

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func emergencyFixture(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("MAGPIE_ACCOUNT_QUALITY_MAGPIE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "logins.json"), []byte(`[
  {"id":"aaa","agent":"codex","user":"a@example.com"},
  {"id":"bbb","agent":"codex","user":"b@example.com"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "caller-keys.json")
	b := []byte(`[
  {"id":"probe","name":"Probe","secret":"PROBE_SECRET_LONG_ENOUGH","accounts":[],"off":false},
  {"id":"production","name":"Business","secret":"PRODUCTION_SECRET_LONG_ENOUGH","accounts":[],"off":false},
  {"id":"restricted","name":"Restricted","secret":"RESTRICTED_SECRET_LONG_ENOUGH","accounts":["codex/aaa"],"off":false},
  {"id":"alreadyoff","name":"Already off","secret":"ANOTHER_SECRET_LONG_ENOUGH","accounts":[],"off":true}
 ]`)
	if err := os.WriteFile(keysPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(t.TempDir(), filepath.Join(t.TempDir(), "middleware.js"))
	if err != nil {
		t.Fatal(err)
	}
	s.state.Config = Config{GatewayURL: "http://127.0.0.1:3333", GatewayKey: "PROBE_SECRET_LONG_ENOUGH", DailyLimit: 100}
	s.state.Route = RoutingState{ProbeKeyID: "probe", AutoApply: true, ExpectedCodexCount: 2}
	s.state.AccountTargets[accountTargetID("aaa", "codex/gpt-6.1-sol")] = &AccountTarget{Account: "aaa", Model: "codex/gpt-6.1-sol", Enabled: true, State: PhaseHealthy}
	s.state.AccountTargets[accountTargetID("bbb", "codex/gpt-6.1-sol")] = &AccountTarget{Account: "bbb", Model: "codex/gpt-6.1-sol", Enabled: true, State: PhaseHealthy}
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	return s, keysPath
}
func decodeKeyStates(t *testing.T, path string) map[string]privateGatewayKey {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ks []privateGatewayKey
	if err := json.Unmarshal(raw, &ks); err != nil {
		t.Fatal(err)
	}
	out := map[string]privateGatewayKey{}
	for _, k := range ks {
		out[k.ID] = k
	}
	return out
}
func TestHeldAccountsAreExcludedWithoutDisablingKeys(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	s.state.Holds["aaa"] = QuarantineHold{Account: "aaa", Risk: "low"}
	plan, err := s.ApplyRouting(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Quarantined) != 1 {
		t.Fatal(plan.Quarantined)
	}
	keys := decodeKeyStates(t, path)
	if keys["production"].Off {
		t.Fatal("unrestricted key should remain enabled while healthy bbb exists")
	}
	if !reflect.DeepEqual(keys["production"].Accounts, []string{"codex/!aaa"}) {
		t.Fatalf("scope: %v", keys["production"].Accounts)
	}
	if keys["restricted"].Off || !reflect.DeepEqual(keys["restricted"].Accounts, []string{"codex/aaa", "codex/!aaa"}) {
		t.Fatal("an account the administrator did not pick was opened, or the held one stayed usable")
	}
	if keys["probe"].Off {
		t.Fatal("probe key was disabled")
	}
	if !keys["alreadyoff"].Off {
		t.Fatal("existing disabled key was enabled")
	}

	// Now everyone is isolated. Keys stay on for their other providers, and
	// every held account is excluded.
	s.state.Holds["bbb"] = QuarantineHold{Account: "bbb", Risk: "high"}
	plan, err = s.ApplyRouting(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Quarantined) != 2 {
		t.Fatal(plan.Quarantined)
	}
	keys = decodeKeyStates(t, path)
	for _, id := range []string{"production", "restricted"} {
		for _, account := range []string{"aaa", "bbb"} {
			if keys[id].Off || keyAllowsAccount(keys[id].Accounts, "codex", account) {
				t.Fatalf("key %s was disabled or still reaches held %s: %+v", id, account, keys[id])
			}
		}
	}
	if !keys["alreadyoff"].Off || len(keys["alreadyoff"].Accounts) != 0 {
		t.Fatal("administrator-disabled key was changed")
	}
	if keys["probe"].Off {
		t.Fatal("probe key must remain operational")
	}
	if !s.state.Route.Quarantined["aaa"] || !s.state.Route.Quarantined["bbb"] {
		t.Fatal("quarantine journal not committed")
	}

	// Resolve one hold: restore enabled status for a key with a healthy
	// Codex account while continuing to exclude the other one.
	delete(s.state.Holds, "bbb")
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	keys = decodeKeyStates(t, path)
	if keys["production"].Off {
		t.Fatal("business key not reenabled after recovery")
	}
	if !reflect.DeepEqual(keys["production"].Accounts, []string{"codex/!aaa"}) {
		t.Fatalf("unhealthy account got routed %v", keys["production"].Accounts)
	}
	if keys["restricted"].Off || !reflect.DeepEqual(keys["restricted"].Accounts, []string{"codex/aaa", "codex/!aaa"}) {
		t.Fatal("administrator pick was not kept beside the exclusion")
	}
	if !keys["alreadyoff"].Off {
		t.Fatal("originally disabled key got incorrectly enabled")
	}

	delete(s.state.Holds, "aaa")
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	keys = decodeKeyStates(t, path)
	if keys["production"].Off || len(keys["production"].Accounts) != 0 {
		t.Fatal("production baseline not restored")
	}
	if keys["restricted"].Off || !reflect.DeepEqual(keys["restricted"].Accounts, []string{"codex/aaa"}) {
		t.Fatal("restricted baseline not restored")
	}
	if !keys["alreadyoff"].Off {
		t.Fatal("preexisting off status changed during recovery")
	}
	if keys["probe"].Off {
		t.Fatal("probe key changed")
	}
}
func TestExternalOffEditIsPreservedWithoutStoppingSync(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	s.state.Holds["aaa"] = QuarantineHold{Account: "aaa", Risk: "low"}
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	keys := decodeKeyStates(t, path)
	if keys["production"].Off {
		t.Fatal("initial production should be on")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var docs []map[string]any
	if err := json.Unmarshal(raw, &docs); err != nil {
		t.Fatal(err)
	}
	for i := range docs {
		if docs[i]["id"] == "production" {
			docs[i]["off"] = true
		}
	}
	edited, _ := json.Marshal(docs)
	if err := os.WriteFile(path, edited, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !decodeKeyStates(t, path)["production"].Off {
		t.Fatal("administrator-disabled key was enabled")
	}

}
func TestResetDoesNotClearEmergencyRouteRestrictions(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	s.state.Holds["aaa"] = QuarantineHold{Account: "aaa", Risk: "low"}
	s.state.Holds["bbb"] = QuarantineHold{Account: "bbb", Risk: "high"}
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyRouting(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	keys := decodeKeyStates(t, path)
	if keyAllowsAccount(keys["production"].Accounts, "codex", "aaa") || keyAllowsAccount(keys["restricted"].Accounts, "codex", "aaa") {
		t.Fatal("reset released an account before a new sync")
	}
	if !keys["alreadyoff"].Off {
		t.Fatal("restore illegally enabled a previously disabled key")
	}
	if len(s.state.Holds) != 0 || !s.state.Route.AutoApply || !s.state.Route.AwaitingDetection {
		t.Fatalf("reset did not preserve controller settings: %d holds", len(s.state.Holds))
	}
}

// Three ordinary objective failures isolate immediately, without spending
// a fourth request on a separate fingerprint review.
func TestOrdinaryThreeFailuresIsolateWithoutFingerprintRequest(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	var calls atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Magpie-Account") != "a@example.com" {
			t.Errorf("unpinned call: %s", r.Header.Get("X-Magpie-Account"))
		}
		calls.Add(1)
		var payload struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if len(payload.Messages) > 0 && strings.Contains(payload.Messages[0].Content, "1 到 355") {
			http.Error(w, "quota", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"50 inches"},"finish_reason":"stop"}],"usage":{"total_tokens":80}}`))
	}))
	defer gateway.Close()
	s.state.Config.GatewayURL = gateway.URL
	fake := &fakeFingerprint{verdict: "mismatch"}
	s.fingerprint = fake
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.TriggerAccount("aaa", "codex/gpt-6.1-sol", "milk", false); err != nil {
			t.Fatal(err)
		}
		s.wg.Wait()
	}
	hold, ok := s.state.Holds["aaa"]
	if !ok || hold.Risk != "isolated" || hold.Prompt != "milk" {
		t.Fatalf("ordinary objective failures should create unified hold: %+v", hold)
	}
	if got := time.Until(hold.NextCheckAt); got < 5*time.Hour || got > 7*time.Hour {
		t.Fatalf("first retry should be 6h: %s", got)
	}
	if fake.call.Load() != 0 {
		t.Fatalf("unexpected standalone fingerprint review: %d", fake.call.Load())
	}
	if calls.Load() != 3 {
		t.Fatalf("expected exactly 3 objective requests, got %d", calls.Load())
	}
	day := time.Now().UTC().Format("2006-01-02")
	if s.state.Spent[day] != 3 {
		t.Fatalf("daily budget incorrectly charged %d", s.state.Spent[day])
	}
	keys := decodeKeyStates(t, path)
	if keys["production"].Off || !reflect.DeepEqual(keys["production"].Accounts, []string{"codex/!aaa"}) {
		t.Fatalf("ordinary isolation did not exclude quarantined account: %+v", keys["production"])
	}
}
