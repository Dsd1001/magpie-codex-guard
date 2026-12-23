package check

import "time"

// The scoring, three-failure threshold, isolation timers and two-pass recovery
// remain in policy.go. This adapter only separates connection faults and keeps
// the durable routing decision independent of a transient UI state.
func (s *Service) applyDetectionVerdictLocked(target *AccountTarget, verdict, prompt string, now time.Time) bool {
	if modelProvider(target.Model) != "codex" {
		return false // legacy API observations must not quarantine other providers
	}
	if verdict == "connection_error" {
		target.State = "connection_error"
		target.NextCheckAt = now.Add(s.timingForTargetLocked(target).unavailable())
		return false
	}
	hold, held := s.state.Holds[target.Account]
	var holdPtr *QuarantineHold
	if held {
		holdPtr = &hold
	}
	timing := s.timingForTargetLocked(target)
	first, release := objectiveTransitionWithTiming(target, holdPtr, verdict, prompt, now, timing)
	if first {
		newHold := startHoldWithTiming(*target, now, timing)
		if verdict == "http_401" || verdict == "http_404" {
			newHold.Cause = verdict
		}
		s.state.Holds[target.Account] = newHold
	} else if release {
		delete(s.state.Holds, target.Account)
	} else if held {
		s.state.Holds[target.Account] = hold
	}
	valid := verdict == "passed" || verdict == "failed" || verdict == "http_401" || verdict == "http_404" || first || release
	if valid {
		s.state.Route.AwaitingDetection = false
	}
	return valid
}

// Only a hold created by a detection verdict removes an account from production.
// Pending, unavailable, unmonitored and newly added logins keep serving.
func accountRouteEligible(state State, account string) bool {
	_, held := state.Holds[account]
	return !held
}

// Connection errors reported by a probe stay visible until a later probe gets
// through. Scheduler errors are cleared by the next clean scheduler tick.
func (s *Service) noteProbeErrorLocked(message string) {
	s.state.Route.LastError = message
	s.state.Route.LastErrorFromProbe = true
}

func (s *Service) clearProbeErrorLocked() {
	if s.state.Route.LastErrorFromProbe {
		s.state.Route.LastError = ""
		s.state.Route.LastErrorFromProbe = false
	}
}
