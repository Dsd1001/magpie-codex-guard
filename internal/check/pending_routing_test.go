package check

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

const pendingTestModel = "codex/gpt-6.1-sol"

func TestEnablingRoutingBeforeFirstDetectionKeepsKeysOpen(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	s.state.Route = RoutingState{}
	for _, target := range s.state.AccountTargets {
		target.State = "unverified"
	}
	if err := s.ConfigureController(context.Background(), "probe", 0, true, false, ""); err != nil {
		t.Fatal(err)
	}
	key := decodeKeyStates(t, path)["production"]
	if key.Off || !slices.Equal(key.Accounts, []string{"codex/aaa", "codex/bbb"}) {
		t.Fatalf("undetected accounts were blocked: off=%v accounts=%v", key.Off, key.Accounts)
	}
}

func TestAddingModelKeepsAccountsRoutedUntilQuarantined(t *testing.T) {
	s, path := emergencyFixture(t)
	defer s.Close()
	const second = "codex/gpt-6.2-sol"
	if n, err := s.DiscoverAccountTargets(second); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if _, err := s.applyAutomaticRouting(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := decodeKeyStates(t, path)["production"]
	if key.Off || !slices.Equal(key.Accounts, []string{"codex/aaa", "codex/bbb"}) {
		t.Fatalf("new model blocked accounts: off=%v accounts=%v", key.Off, key.Accounts)
	}
	s.applyDetectionVerdictLocked(s.state.AccountTargets[accountTargetID("aaa", second)], "failed", FingerprintPromptID, time.Now())
	if _, err := s.applyAutomaticRouting(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := decodeKeyStates(t, path)["production"].Accounts; !slices.Equal(got, []string{"codex/bbb"}) {
		t.Fatal("quarantine did not exclude the account", got)
	}
}

func TestRemovedTargetIsNotReenrolledAutomatically(t *testing.T) {
	s, _ := emergencyFixture(t)
	id := accountTargetID("aaa", pendingTestModel)
	if err := s.DeleteAccountTarget("aaa", pendingTestModel); err != nil {
		t.Fatal(err)
	}
	dir := s.dir
	s.Close()
	s, err := New(dir, "gate.js")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.SyncLiveAccountTargets(); err != nil {
		t.Fatal(err)
	}
	if s.state.AccountTargets[id] != nil {
		t.Fatal("removed target came back")
	}
	if err := s.SetAccountTarget("aaa", pendingTestModel, true); err != nil {
		t.Fatal(err)
	}
	if s.state.AccountTargets[id] == nil || s.state.RemovedTargets[id] {
		t.Fatal("explicit enrollment did not lift the removal")
	}
	if err := s.DeleteAccountTarget("aaa", pendingTestModel); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DiscoverAccountTargets(pendingTestModel); err != nil || n != 1 || s.state.RemovedTargets[id] {
		t.Fatal("bulk enrollment did not lift the removal", n, err)
	}
}

func TestObservationModeRetiresStaleErrors(t *testing.T) {
	s, _ := emergencyFixture(t)
	defer s.Close()
	s.state.Route.AutoApply = false
	s.noteSchedulerError(errors.New("临时错误"))
	s.schedulerTick(time.Now())
	if got := s.state.Route.LastError; got != "" {
		t.Fatal("clean tick kept a stale scheduler error", got)
	}
	s.noteProbeErrorLocked("连接故障")
	s.schedulerTick(time.Now())
	if s.state.Route.LastError == "" {
		t.Fatal("tick hid an unresolved probe error")
	}
	// A real probe that reaches the gateway must retire it.
	fixture, _, done := fingerprintBankFixture(t)
	defer done()
	fixture.noteProbeErrorLocked("连接故障")
	for _, target := range fixture.state.AccountTargets {
		if err := fixture.TriggerAutomaticFingerprint(target.Account, target.Model); err != nil {
			t.Fatal(err)
		}
		break
	}
	fixture.wg.Wait()
	if got := fixture.state.Route.LastError; got != "" {
		t.Fatal("successful probe kept a stale error", got)
	}
}
