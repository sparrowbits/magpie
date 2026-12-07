package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/yetone/magpie/internal/lazyre"
	"github.com/yetone/magpie/internal/provider"
)

// T3 Code's other usage provider, for the cards its Add hub can't read.
// Usage providers → Add HTTP source takes the address of a GET whose reply
// is {version: 1, accounts: [{id, label, providerInstanceId?, windows: [{id,
// kind, label, usedPercent, resetsAt?}]}]} (its HttpQuotaResponse), and
// shows each account's windows under Usage → Limits, and on the thread
// details card of the provider instance an account names. The management
// reads (cliproxy_mgmt.go) list the Codex, Claude and Grok subscriptions
// alone, the three T3 Code's hub reader knows; a plan (a GLM Coding Plan
// key's) and a subscription of any other kind are left out of them. This
// answers with those cards, so between the two sources T3 Code is told
// each account once.
//
// An account is a card as last read (provider.CachedCards, what
// /v1/magpie/quotas?kept=1 tells), each account once, with the windows of
// it that are a share used (mgmtWindows); an account with none is left
// out. Nothing here asks a vendor. Admission is the management reads'
// (mgmtAdmit): a gateway key from this computer too, a read-only one
// enough. ?provider= asks for one provider's cards alone. ?instance= is
// the T3 Code instance the accounts told are bound to, by the id it has
// in T3 Code's settings (a built-in driver's default instance is named
// for its driver, "magpie"; one the user added is named as they named
// it, a ZCode instance's "zcode"): a thread of it shows the windows.
// The shape is T3 Code's at 48e8db406 (packages/contracts/src/
// providerUsageLimits.ts, apps/server/src/usage/UsageLimitSources.ts).
const t3QuotaSourcePattern = "GET /v1/magpie/quotas/t3"

// t3InstanceID is a T3 Code provider instance's id, its slugSchema: a
// letter, then letters, digits, - or _, 64 at most.
var t3InstanceID = lazyre.New(`^[a-zA-Z][a-zA-Z0-9_-]*$`)

// t3QuotaSource answers the cards Add hub leaves out, in the shape of T3
// Code's HTTP quota source.
func (s *Server) t3QuotaSource(w http.ResponseWriter, r *http.Request) {
	scope, ok := mgmtAdmit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	instance := strings.TrimSpace(q.Get("instance"))
	// an id T3 Code couldn't decode would fail its whole reading of the source
	if instance != "" && (len(instance) > 64 || !t3InstanceID.MatchString(instance)) {
		mgmtError(w, http.StatusBadRequest, "instance must be a T3 Code provider instance's id: a letter, then letters, digits, - or _, 64 at most")
		return
	}
	now := time.Now()
	accounts := []map[string]any{}
	for _, card := range t3Cards(scope, strings.TrimSpace(q.Get("provider")), now) {
		windows := t3Windows(card, now)
		if len(windows) == 0 {
			continue
		}
		a := map[string]any{"id": t3AccountID(card), "label": t3Label(card), "windows": windows}
		if instance != "" {
			a["providerInstanceId"] = instance
		}
		accounts = append(accounts, a)
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": 1, "accounts": accounts})
}

// t3Cards are the cards the HTTP quota source tells: the cards Add hub
// doesn't list (mgmtLists), each account once by provider, user and the
// magpie a remote card is from, as mgmtAccounts tells one; provider id's
// alone when id isn't "".
func t3Cards(scope *quotaScope, id string, now time.Time) []provider.SubscriptionQuota {
	out := []provider.SubscriptionQuota{}
	seen := map[string]bool{}
	for _, q := range scope.cards(mgmtCards(now)) {
		if !t3Provider(q.Provider, id) || mgmtLists(q) {
			continue
		}
		key := mgmtAccountKey(q)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, q)
	}
	return out
}

// t3Provider says a card is provider id's: as magpie names it, or, a
// remote card's ("<computer>/<id>"), by the vendor's id alone.
func t3Provider(provider, id string) bool {
	return id == "" || provider == id || strings.HasSuffix(provider, "/"+id)
}

// t3AccountID stands for a card's account as an auth file's id does: its
// provider and a hash of the account, which tells nothing else of it, and
// is the same from one reading to the next.
func t3AccountID(q provider.SubscriptionQuota) string {
	sum := sha256.Sum256([]byte(mgmtAccountKey(q)))
	return strings.TrimSpace(q.Provider) + "-" + hex.EncodeToString(sum[:8])
}

// t3Label names a card as the Usage page and `magpie quota` do: its
// provider, its plan and its account, each as the card has it.
func t3Label(q provider.SubscriptionQuota) string {
	account := strings.TrimSpace(q.Alias)
	if account == "" {
		account = strings.TrimSpace(q.User)
	}
	name := strings.TrimSpace(q.Name)
	if name == "" {
		name = q.Provider
	}
	parts := []string{name, strings.TrimSpace(q.Plan), account}
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), " · ")
}

// t3Windows are q's windows as T3 Code shows one. They are the shares used
// mgmtWindows tells, but an unlimited one, one not read since it started
// again (NotReadSince: its Used is no reading), one with no name or no
// finite share and one whose reset has passed since the card was read are
// left out, as the quota history leaves them out: what that one holds now
// hasn't been read, and `magpie quota` says so where it can, never a
// figure of before the reset. An id is the name's, a second of one name
// with a number, as T3 Code keys a window by it; a kind is by how long the
// window runs.
func t3Windows(q provider.SubscriptionQuota, now time.Time) []map[string]any {
	out := []map[string]any{}
	named := map[string]int{}
	for i, w := range mgmtWindows(q) {
		reset := mgmtReset(w, now)
		if w.Unlimited || w.NotReadSince != nil || strings.TrimSpace(w.Name) == "" || math.IsNaN(w.Used) || math.IsInf(w.Used, 0) || reset != nil && !reset.After(now) {
			continue
		}
		id := t3Slug(w.Name)
		if id == "" {
			id = fmt.Sprintf("window-%d", i)
		}
		if named[id]++; named[id] > 1 {
			id = fmt.Sprintf("%s-%d", id, named[id])
		}
		window := map[string]any{
			"id": id, "kind": t3Kind(provider.WindowSpan(w)), "label": w.Name,
			"usedPercent": math.Max(0, math.Min(100, w.Used)),
		}
		if reset != nil {
			window["resetsAt"] = mgmtISO(reset)
		}
		out = append(out, window)
	}
	return out
}

// t3Kind is a window's kind, by which T3 Code orders them: a session's is
// one that runs no longer than a day, a week's 6 to 8 days, a month's 28
// at least; any other, one of no length known too, is "other".
func t3Kind(span time.Duration) string {
	day := 24 * time.Hour
	switch {
	case span > 0 && span <= day:
		return "session"
	case span >= 6*day && span <= 8*day:
		return "weekly"
	case span >= 28*day:
		return "monthly"
	}
	return "other"
}

// t3Slug is s as an id: lower case, a run of any other characters one "-",
// none at either end.
func t3Slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			continue
		}
		dash = true
	}
	return b.String()
}
