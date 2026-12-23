package check

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// These helpers follow the account and model rules of Magpie's caller keys:
//
//	codex/<id>    the key may use this account, and of codex no unnamed one
//	codex/!<id>   the key may use every account but this one; it always wins
//	@<g>, !@<g>   the same for the accounts of an account group
//
// A key that picks an account and lists no model may only use the models of
// the picked providers. An exclusion picks nothing, so it never narrows models.
const accountExcludeMark = "!"
const accountGroupMark = "@"

func excludedCodexRef(id string) string { return "codex/" + accountExcludeMark + id }

func splitAccountRef(ref string) (provider, account string, excluded bool) {
	ref = strings.TrimSpace(ref)
	i := strings.LastIndex(ref, "/")
	if i < 0 {
		return "", ref, false
	}
	account, excluded = strings.CutPrefix(ref[i+1:], accountExcludeMark)
	return ref[:i], account, excluded
}

// codexExclusion returns the account ID of a "codex/!<id>" entry.
func codexExclusion(ref string) (string, bool) {
	provider, account, excluded := splitAccountRef(ref)
	return account, excluded && account != "" && strings.EqualFold(provider, "codex")
}

func codexPick(ref string) (string, bool) {
	provider, account, excluded := splitAccountRef(ref)
	return account, !excluded && account != "" && strings.EqualFold(provider, "codex")
}

func containsFold(list []string, value string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(v, value) })
}

// expandAccountGroups puts the accounts of each named group in its place. An
// unreadable, missing or empty group is an error: Magpie then holds the key to
// nothing.
func expandAccountGroups(dir string, accounts []string) ([]string, error) {
	var groups []struct {
		ID       string   `json:"id"`
		Accounts []string `json:"accounts"`
	}
	loaded := false
	var out []string
	for _, entry := range accounts {
		rest, excluded := strings.CutPrefix(strings.TrimSpace(entry), accountExcludeMark)
		id, isGroup := strings.CutPrefix(rest, accountGroupMark)
		if !isGroup || strings.Contains(id, "/") {
			out = append(out, entry)
			continue
		}
		if !loaded {
			b, err := os.ReadFile(filepath.Join(dir, "account-groups.json"))
			if err != nil || len(b) > 4*1024*1024 || json.Unmarshal(b, &groups) != nil {
				return nil, errors.New("无法读取 Magpie 账号组配置")
			}
			loaded = true
		}
		found := false
		for _, group := range groups {
			if !strings.EqualFold(group.ID, id) {
				continue
			}
			found = excluded || len(group.Accounts) > 0
			for _, member := range group.Accounts {
				if excluded {
					provider, account, _ := splitAccountRef(member)
					member = provider + "/" + accountExcludeMark + account
				}
				out = append(out, member)
			}
			break
		}
		if !found {
			return nil, errors.New("Key 引用的 Magpie 账号组不存在或为空")
		}
	}
	return out, nil
}

// keyAllowsAccount expects a list without account groups.
func keyAllowsAccount(accounts []string, provider, account string) bool {
	named, used := false, false
	for _, ref := range accounts {
		p, id, excluded := splitAccountRef(ref)
		if !strings.EqualFold(p, provider) {
			continue
		}
		same := strings.EqualFold(id, account)
		if excluded {
			if same {
				return false
			}
			continue
		}
		named = true
		used = used || same
	}
	// Magpie scopes account picks per provider. An absent provider is unrestricted.
	return used || !named
}

func modelRegexp(scope string) (*regexp.Regexp, bool) {
	if len(scope) < 3 || !strings.EqualFold(scope[:3], "re:") {
		return nil, false
	}
	expression := strings.TrimSpace(scope[3:])
	if expression == "" {
		return nil, true
	}
	re, err := regexp.Compile("(?i)" + expression)
	if err != nil {
		return nil, true
	}
	return re, true
}

func keyAllowsModel(models []string, model string) bool {
	if len(models) == 0 {
		return true
	}
	for _, scope := range models {
		if re, isRegexp := modelRegexp(scope); isRegexp {
			_, name, _ := strings.Cut(model, "/")
			if re != nil && (re.MatchString(model) || re.MatchString(name)) {
				return true
			}
			continue
		}
		parts := strings.Split(scope, "*")
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		if regexp.MustCompile("(?is)^" + strings.Join(parts, ".*") + "$").MatchString(model) {
			return true
		}
	}
	return false
}

// keyModelScopes adds what the account picks mean for the models a key may use.
func keyModelScopes(models, accounts []string) []string {
	picks := false
	out := slices.Clone(models)
	for _, ref := range accounts {
		provider, _, excluded := splitAccountRef(ref)
		if excluded {
			continue
		}
		picks = true
		if provider == "" || slices.Equal(models, []string{"-"}) {
			continue
		}
		narrowed := slices.ContainsFunc(models, func(scope string) bool {
			if _, isRegexp := modelRegexp(scope); isRegexp {
				return true
			}
			i := strings.LastIndex(scope, "/")
			return i > 0 && (strings.Contains(scope[:i], "*") ||
				strings.HasPrefix(strings.ToLower(scope), strings.ToLower(provider)+"/"))
		})
		if !narrowed && !containsFold(out, provider+"/*") {
			out = append(out, provider+"/*")
		}
	}
	if picks && len(out) == 0 {
		return []string{"/"} // no model at all
	}
	return out
}

// minimumMagpiePatch is v0.1.3504, the first release that reads "codex/!<id>".
// An older one takes the entry for an unknown account and refuses the key all
// Codex traffic, so quarantining one account would stop every other one too.
const minimumMagpiePatch = 3504

var magpieVersionPattern = regexp.MustCompile(`\bv(\d+)\.(\d+)\.(\d+)\b`)

// A development build or missing CLI has no comparable version and is accepted.
func magpieVersionTooOld(output string) bool {
	m := magpieVersionPattern.FindStringSubmatch(output)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	if major != 0 {
		return false
	}
	return minor < 1 || minor == 1 && patch < minimumMagpiePatch
}

func magpieCLIVersion(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var stdout limitedCatalogOutput
	cmd := exec.CommandContext(ctx, "magpie", "--version")
	cmd.Stdout = &stdout
	if cmd.Run() != nil {
		return ""
	}
	return stdout.String()
}

// checkMagpieVersion must not hold s.mu: it may start the Magpie CLI.
func (s *Service) checkMagpieVersion(ctx context.Context) error {
	s.mu.Lock()
	skip := len(s.state.Holds) == 0 || time.Since(s.magpieVersionChecked) < time.Hour
	s.mu.Unlock()
	if skip {
		return nil
	}
	if magpieVersionTooOld(magpieCLIVersion(ctx)) {
		return errors.New("Magpie 版本过旧，不支持排除单个账号；请升级到 v0.1." + strconv.Itoa(minimumMagpiePatch) + " 或更高版本后再同步")
	}
	s.mu.Lock()
	s.magpieVersionChecked = time.Now()
	s.mu.Unlock()
	return nil
}
