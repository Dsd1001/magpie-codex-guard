package check

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func hold(s *Service, ids ...string) {
	s.state.Holds = map[string]QuarantineHold{}
	for _, id := range ids {
		s.state.Holds[id] = QuarantineHold{Account: id, Model: "codex/gpt-6.1-sol"}
	}
}

func syncRoute(t *testing.T, s *Service) {
	t.Helper()
	if _, err := s.ApplyRouting(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

func setKeyFields(t *testing.T, path, id string, fields map[string]any) {
	t.Helper()
	updateGatewayFixture(t, path, func(rows []map[string]any) {
		for _, row := range rows {
			if row["id"] == id {
				for name, value := range fields {
					row[name] = value
				}
			}
		}
	})
}

func accountsOf(t *testing.T, path, id string) []string {
	t.Helper()
	return decodeKeyStates(t, path)[id].Accounts
}

func writeAccountGroups(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "account-groups.json"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

// Naming an account in an unrestricted key makes Magpie refuse all other
// providers; adding one to a restricted key gives it Codex.
func TestSyncNeverPicksAccountsForAKey(t *testing.T) {
	for _, scope := range [][]string{nil, {"mockai/0123456789"}, {"@g1"}, {"!@g1"}, {"codex/!bbb"}, {"office/codex/aaa"}} {
		s, path := emergencyFixture(t)
		setKeyFields(t, path, "production", map[string]any{"accounts": scope})
		before, _ := os.ReadFile(path)
		syncRoute(t, s)
		if after, _ := os.ReadFile(path); string(before) != string(after) {
			t.Fatalf("%v: sync without a quarantine changed the keys", scope)
		}
		hold(s, "aaa")
		syncRoute(t, s)
		if got := accountsOf(t, path, "production"); !slices.Equal(got, append(slices.Clone(scope), "codex/!aaa")) {
			t.Fatalf("%v: got %v", scope, got)
		}
		hold(s)
		syncRoute(t, s)
		if got := accountsOf(t, path, "production"); !slices.Equal(got, scope) {
			t.Fatalf("%v: recovery left %v", scope, got)
		}
		s.Close()
	}
}

func TestAdministratorExclusionSurvivesQuarantineAndRecovery(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	setKeyFields(t, path, "production", map[string]any{"accounts": []string{"codex/!aaa"}})
	for _, ids := range [][]string{{"aaa", "bbb"}, {}} {
		hold(s, ids...)
		syncRoute(t, s)
	}
	if got := accountsOf(t, path, "production"); !slices.Equal(got, []string{"codex/!aaa"}) {
		t.Fatal("administrator exclusion lost", got)
	}
}

func TestInterruptedReleaseStillRemovesGuardExclusion(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	hold(s, "aaa")
	syncRoute(t, s)
	hold(s)
	held, _ := os.ReadFile(path)
	// Reproduce the journal of a release that stopped before the key file
	// was replaced: it owns the old and the new exclusions.
	dir := filepath.Dir(path)
	codex, _, keys, err := readRouterInputs(dir)
	if err != nil {
		t.Fatal(err)
	}
	preview, _, err := makeRoutingPreview(s.state, keys, codex)
	if err != nil {
		t.Fatal(err)
	}
	next := map[string][]string{}
	for _, plan := range preview.Keys {
		next[plan.KeyID] = plan.Excluded
	}
	s.state.Route.Exclusions = mergedScopes(s.state.Route.Exclusions, next)
	s.state.Route.Pending = true
	if now, _ := os.ReadFile(path); string(now) != string(held) {
		t.Fatal("setup changed the keys")
	}
	syncRoute(t, s)
	if got := accountsOf(t, path, "production"); len(got) != 0 {
		t.Fatal("Guard's own exclusion became permanent", got)
	}
}

func TestKeyGroupCopiesOfGuardExclusionsAreReleased(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	for _, id := range []string{"probe", "production", "restricted"} {
		setKeyFields(t, path, id, map[string]any{"group": "team", "accounts": []string{}})
	}
	hold(s, "aaa")
	syncRoute(t, s)
	// Magpie copies account settings to every key of the group, the probe too.
	setKeyFields(t, path, "probe", map[string]any{"accounts": []string{"codex/!aaa"}})
	syncRoute(t, s)
	if got := accountsOf(t, path, "probe"); len(got) != 0 {
		t.Fatal("probe key cannot check the held account for recovery", got)
	}
	hold(s)
	syncRoute(t, s)
	for _, id := range []string{"production", "restricted"} {
		if got := accountsOf(t, path, id); len(got) != 0 {
			t.Fatal("exclusion not released", id, got)
		}
	}
}

func TestRosterWrittenByOlderVersionStaysCompleteUntilEdited(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	// alpha.36 with aaa held: it named the only healthy account.
	setKeyFields(t, path, "production", map[string]any{"accounts": []string{"codex/bbb"}})
	s.state.Route.Expected = map[string][]string{"production": {"codex/bbb"}, "probe": {}}
	hold(s, "aaa")
	syncRoute(t, s)
	if got := accountsOf(t, path, "production"); !slices.Equal(got, []string{"codex/bbb", "codex/aaa", "codex/!aaa"}) {
		t.Fatal(got)
	}
	hold(s)
	swapCodexLoginFile(t, path, false, true)
	syncRoute(t, s)
	if got := accountsOf(t, path, "production"); !slices.Equal(got, []string{"codex/bbb", "codex/aaa", "codex/ccdd112233445566"}) {
		t.Fatal("recovered or new account is missing", got)
	}
	setKeyFields(t, path, "production", map[string]any{"accounts": []string{}})
	syncRoute(t, s)
	if got := accountsOf(t, path, "production"); len(got) != 0 {
		t.Fatal("administrator reset was undone", got)
	}
}

func TestKeyDisabledByOlderVersionIsEnabledWithoutHeldAccounts(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	setKeyFields(t, path, "production", map[string]any{"off": true})
	s.state.Route.Expected = map[string][]string{"production": {}}
	s.state.Route.ExpectedOff = map[string]bool{"production": true}
	s.state.Route.BaselineOff = map[string]bool{"production": false}
	hold(s, "aaa", "bbb")
	syncRoute(t, s)
	key := decodeKeyStates(t, path)["production"]
	// The picks keep the key on Codex: its original limits are unknown.
	if key.Off || !slices.Equal(key.Accounts, []string{"codex/aaa", "codex/bbb", "codex/!aaa", "codex/!bbb"}) {
		t.Fatalf("%+v", key)
	}
	if key = decodeKeyStates(t, path)["alreadyoff"]; !key.Off || len(key.Accounts) != 0 {
		t.Fatalf("administrator-disabled key changed: %+v", key)
	}
}

func TestProbeKeyUnderstandsExclusionsAndAccountGroups(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	writeAccountGroups(t, path, `[{"id":"g1","name":"Team","accounts":["codex/aaa"]},{"id":"empty","accounts":[]}]`)
	for _, c := range []struct {
		accounts []string
		aaa, bbb bool
	}{
		{nil, true, true},
		{[]string{"codex/!aaa"}, false, true},
		{[]string{"codex/aaa", "codex/!aaa"}, false, false},
		{[]string{"@g1"}, true, false},
		{[]string{"!@g1"}, false, true},
		{[]string{"@empty"}, false, false},
		{[]string{"@gone"}, false, false},
		{[]string{"mockai/0123456789"}, false, false},
		{[]string{"mockai/!0123456789"}, true, true},
	} {
		setKeyFields(t, path, "probe", map[string]any{"accounts": c.accounts})
		for id, want := range map[string]bool{"aaa": c.aaa, "bbb": c.bbb} {
			s.mu.Lock()
			_, err := s.resolveProbeConfigLocked(id, "codex/gpt-6.1-sol")
			s.mu.Unlock()
			if (err == nil) != want || err != nil && !isConnectionError(err) {
				t.Fatalf("%v %s: want %v, got %v", c.accounts, id, want, err)
			}
		}
	}
}

func TestOldMagpieIsRefusedBeforeAnExclusionIsWritten(t *testing.T) {
	for output, old := range map[string]bool{
		"magpie v0.1.3503": true, "magpie v0.1.3504": false, "magpie v0.1.7158": false,
		"magpie v0.0.9999": true, "magpie v0.2.0": false, "magpie v1.0.0": false, "magpie dev": false, "": false,
	} {
		if magpieVersionTooOld(output) != old {
			t.Fatal(output)
		}
	}
	s, path := emergencyFixture(t)
	defer s.Close()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "magpie"), []byte("#!/bin/sh\necho magpie v0.1.1207\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	hold(s, "aaa")
	before, _ := os.ReadFile(path)
	_, err := s.ApplyRouting(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "v0.1.3504") {
		t.Fatal("old Magpie accepted", err)
	}
	if after, _ := os.ReadFile(path); string(before) != string(after) || !s.magpieVersionChecked.Equal(time.Time{}) {
		t.Fatal("keys changed on an unsupported Magpie")
	}
}
