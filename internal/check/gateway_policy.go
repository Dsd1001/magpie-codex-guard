package check

import (
	"errors"
	"slices"
	"strings"
)

type PlannedKeyScope struct {
	KeyID          string   `json:"key_id"`
	Before         []string `json:"before"`
	After          []string `json:"after"`
	Changed        bool     `json:"changed"`
	IsProbe        bool     `json:"is_probe"`
	OffBefore      bool     `json:"off_before"`
	OffAfter       bool     `json:"off_after"`
	ModelsBefore   []string `json:"models_before,omitempty"`
	ModelsAfter    []string `json:"models_after,omitempty"`
	ModelsBaseline []string `json:"-"`
	// Excluded are the accounts Guard itself keeps out of this key.
	Excluded []string `json:"excluded,omitempty"`
	// LegacyRoster: an earlier Guard replaced this key's account picks with a
	// full list. What the administrator had picked is unknown.
	LegacyRoster bool `json:"legacy_roster,omitempty"`
}

// planQuarantinedAccounts keeps held accounts out of a key with Magpie's own
// "codex/!<id>" entries and leaves every other entry alone: naming the healthy
// accounts instead would take all other providers away from an unrestricted key
// and give Codex to a restricted one. owned are the exclusions Guard added
// before; only those are ever removed, never an administrator's.
func planQuarantinedAccounts(accounts, held, owned []string) (after, nowOwned []string) {
	var present []string
	for _, ref := range accounts {
		id, ok := codexExclusion(ref)
		if ok && containsFold(owned, id) && !containsFold(held, id) {
			continue
		}
		if ok {
			present = append(present, id)
		}
		after = append(after, ref)
	}
	for _, id := range held {
		if !containsFold(present, id) {
			after = append(after, excludedCodexRef(id))
			nowOwned = append(nowOwned, id)
		} else if containsFold(owned, id) {
			nowOwned = append(nowOwned, id)
		}
	}
	return after, nowOwned
}

func codexPicks(accounts []string) []string {
	var out []string
	for _, ref := range accounts {
		if id, ok := codexPick(ref); ok {
			out = append(out, strings.ToLower(id))
		}
	}
	slices.Sort(out)
	return out
}

// legacyRosterKey reports whether the key still has the account list an earlier
// Guard wrote. Emptying it could open providers the administrator never allowed,
// so it is kept complete until the administrator edits the picks.
func legacyRosterKey(route RoutingState, key privateGatewayKey) bool {
	expected, known := route.Expected[key.ID]
	if !known {
		return false
	}
	if route.ExclusionScopes {
		return route.LegacyRosters[key.ID] && (slices.Equal(codexPicks(key.Accounts), codexPicks(expected)) ||
			route.Pending && slices.Equal(codexPicks(key.Accounts), codexPicks(route.Previous[key.ID])))
	}
	blocked := route.ExpectedOff[key.ID] && !route.BaselineOff[key.ID] ||
		!slices.Equal(route.ModelBaselines[key.ID], route.ModelExpected[key.ID])
	return slices.Equal(key.Accounts, expected) && (blocked || len(codexPicks(expected)) > 0)
}

// ownedExclusions also covers a key that got Guard's entries from another key:
// Magpie copies account settings between the keys of one key group.
func ownedExclusions(route RoutingState, keys []privateGatewayKey, key privateGatewayKey) []string {
	owned := slices.Clone(route.Exclusions[key.ID])
	if key.Group == "" {
		return owned
	}
	for _, other := range keys {
		if other.ID == key.ID || other.Group != key.Group {
			continue
		}
		for _, id := range route.Exclusions[other.ID] {
			if !containsFold(owned, id) {
				owned = append(owned, id)
			}
		}
	}
	return owned
}

// planKeyScopes plans every key from the live roster and durable decisions.
// The probe key, disabled keys and keys without any Codex model never gain an
// exclusion.
func planKeyScopes(state State, keys []privateGatewayKey, known, excluded []string) ([]PlannedKeyScope, error) {
	route := state.Route
	if strings.TrimSpace(route.ProbeKeyID) == "" {
		return nil, errors.New("请选择专用检测 Key")
	}
	for i, id := range known {
		if ValidateAccount(id) != nil || strings.Contains(id, "/") || strings.HasPrefix(id, accountExcludeMark) || containsFold(known[:i], id) {
			return nil, errors.New("账号 ID 格式无效或重复")
		}
	}
	seen, probeSeen := map[string]bool{}, false
	out := make([]PlannedKeyScope, 0, len(keys))
	for _, k := range keys {
		if k.ID == "" || seen[k.ID] {
			return nil, errors.New("Gateway Key ID 为空或重复")
		}
		seen[k.ID] = true
		base := modelBaselineForKey(route, k)
		plan := PlannedKeyScope{KeyID: k.ID, IsProbe: k.ID == route.ProbeKeyID,
			Before: slices.Clone(k.Accounts), After: slices.Clone(k.Accounts), OffBefore: k.Off, OffAfter: k.Off,
			ModelsBefore: slices.Clone(k.Models), ModelsAfter: slices.Clone(k.Models), ModelsBaseline: slices.Clone(base)}
		owned := ownedExclusions(route, keys, k)
		switch {
		case plan.IsProbe:
			probeSeen = true
			plan.ModelsBaseline = slices.Clone(k.Models)
			plan.After, plan.Excluded = planQuarantinedAccounts(k.Accounts, nil, owned)
		case administratorKeyOff(route, k):
			plan.Excluded = owned
			plan.LegacyRoster = legacyRosterKey(route, k)
		case !modelScopesMayUseCodex(base):
			plan.After, plan.Excluded = planQuarantinedAccounts(k.Accounts, nil, owned)
		default:
			held := slices.Clone(excluded)
			for _, id := range owned {
				// A held account that signed out stays out if it returns.
				if _, still := state.Holds[id]; still && !containsFold(held, id) {
					held = append(held, id)
				}
			}
			accounts := slices.Clone(k.Accounts)
			if plan.LegacyRoster = legacyRosterKey(route, k); plan.LegacyRoster {
				picks := codexPicks(accounts)
				for _, id := range known {
					if !containsFold(picks, id) {
						accounts = append(accounts, "codex/"+id)
					}
				}
			}
			plan.After, plan.Excluded = planQuarantinedAccounts(accounts, held, owned)
			// Earlier versions disabled the key or removed its Codex models.
			plan.OffAfter, plan.ModelsAfter = false, slices.Clone(base)
		}
		plan.Changed = !slices.Equal(k.Accounts, plan.After) || !slices.Equal(k.Models, plan.ModelsAfter) || k.Off != plan.OffAfter
		out = append(out, plan)
	}
	if !probeSeen {
		return nil, errors.New("所选专用检测 Key 不存在")
	}
	return out, nil
}
