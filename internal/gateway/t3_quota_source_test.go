package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/provider"
)

// T3 Code's Usage providers → Add HTTP source reads the cards its Add hub
// can't (GLM Coding Plan and the other plans, subscriptions of other
// kinds) from GET /v1/magpie/quotas/t3, in the shape it decodes
// (HttpQuotaResponse). The reader below is T3 Code's own
// (apps/server/src/usage/UsageLimitSources.ts readSource, kind "http";
// packages/contracts/src/providerUsageLimits.ts; and
// apps/web/src/components/chat/ThreadDetailsUsage.logic.ts
// resolveThreadHttpQuotas, at 48e8db406).

// t3Fixture is mgmtFixture's cache and, before its cards, what Add hub
// leaves out: a GLM Coding Plan key's card, two keys of that plan named
// alike (one's card twice), a remote magpie's, a Kimi account whose windows
// are of every kind a reader could get wrong, a reading every window of
// which has reset since, a plan never read and a key's balance.
func t3Fixture(t *testing.T, now time.Time) {
	t.Helper()
	mgmtFixture(t, now)
	at := func(d time.Duration) *time.Time { x := now.Add(d).Truncate(time.Second); return &x }
	base := mgmtCards
	more := []provider.SubscriptionQuota{
		{Provider: "zhipu", Name: "Zhipu GLM", Plan: "max", Kind: "plan", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 9, ResetsAt: at(4*time.Hour + 29*time.Minute), Span: 5 * time.Hour},
			{Name: "7 days", Used: 60, ResetsAt: at(72 * time.Hour), Span: 7 * 24 * time.Hour},
		}},
		// two keys of that plan named alike: two accounts, the first spent past its window
		{Provider: "zhipu", Name: "Zhipu GLM", Plan: "lite", User: "work key", Key: "fp-work-1", Kind: "plan", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 140, ResetsAt: at(time.Hour), Span: 5 * time.Hour},
		}},
		{Provider: "zhipu", Name: "Zhipu GLM", Plan: "lite", User: "work key", Key: "fp-work-2", Kind: "plan", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 20, ResetsAt: at(time.Hour), Span: 5 * time.Hour},
		}},
		// the first key's card again, an older reading: told once
		{Provider: "zhipu", Name: "Zhipu GLM", Plan: "lite", User: "work key", Key: "fp-work-1", Kind: "plan", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 120, ResetsAt: at(time.Hour), Span: 5 * time.Hour},
		}},
		// a remote magpie's card of the first account, as CachedCards names
		// one (remote_quotas.go): by "<computer>/<provider>", "<Name> · <computer>"
		{Provider: "mac-mini/zhipu", Name: "Zhipu GLM · mac-mini", Plan: "max", Kind: "plan", From: "mac-mini", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 1, ResetsAt: at(time.Hour), Span: 5 * time.Hour},
		}},
		{Provider: "kimi", Name: "Kimi", User: "k2@example.com", Kind: "subscription", Alias: "Work", Windows: []provider.QuotaWindow{
			// read before its reset, and not since: nothing is known of the window now
			{Name: "5 hours", Used: 30, ResetsAt: at(-time.Minute), Span: 5 * time.Hour},
			{Name: "Weekly", Used: 50, ResetsAt: at(48 * time.Hour)},
			{Name: "Weekly", Used: 70, ResetsAt: at(48 * time.Hour), Model: "k2.5"},
			{Name: "Credits", Used: 5, ResetsAt: at(240 * time.Hour)},
			{Name: "Extra credits", Used: 90, ResetsAt: at(96 * time.Hour), Aside: true},
			{Name: "Gift to claim", Text: true},
			{Name: "5 hours", Used: 0, ResetsAt: at(time.Hour), Span: 5 * time.Hour, Unlimited: true},
			{Name: "7 days", NotReadSince: at(-time.Hour)},
			{Name: " ", Used: 20},
			{Name: "No reading", Used: math.NaN()},
		}},
		// a reading whose every window has reset since: nothing is known of the account, so it isn't told
		{Provider: "zhipu", Name: "Zhipu GLM", Plan: "pro", User: "yesterday's reading", Kind: "plan", Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 3, ResetsAt: at(-time.Hour), Span: 5 * time.Hour},
		}},
		{Provider: "zhipu", Name: "Zhipu GLM", User: "old key", Kind: "plan", Error: "401 invalid api key: sk-bad", Windows: []provider.QuotaWindow{}},
		{Provider: "deepseek", Name: "DeepSeek", Kind: "balance", Balance: "$12.40"},
	}
	mgmtCards = func(now time.Time) []provider.SubscriptionQuota { return append(slices.Clone(more), base(now)...) }
	t.Cleanup(func() { mgmtCards = base })
}

// A request with no gateway key is told nothing, from wherever it comes:
// this computer, or a page or app the gateway lets in on loopback without
// a key (Origin null, an app's scheme, a *.localhost or rebound page), or
// another machine.
func TestT3QuotaSourceNeedsAKey(t *testing.T) {
	fresh(t)
	t.Setenv("MAGPIE_ADDR", "")
	t3Fixture(t, time.Now())
	sent := mgmtVendors(t)
	_, secrets := newCaller(t, "T3")
	c := mgmtClient{t, lanGuard(New().Handler())}
	refused := []struct {
		why                        string
		from, host, origin, secret string
	}{
		{"this computer, no key", mgmtLoop, mgmtGW, "", ""},
		{"a sandboxed frame (Origin null), no key", mgmtLoop, mgmtGW, "null", ""},
		{"an app's scheme, no key", mgmtLoop, mgmtGW, "tauri://localhost", ""},
		{"a *.localhost page, no key", mgmtLoop, mgmtGW, "http://evil.localhost:8080", ""},
		{"a rebound page (its own Host), no key", mgmtLoop, "evil.example:3425", "", ""},
		{"a foreign page, no key", mgmtLoop, mgmtGW, "https://evil.example", ""},
		{"a foreign page with the key", mgmtLoop, mgmtGW, "https://evil.example", secrets[0]},
		{"another machine, no key", mgmtLAN, mgmtGW, "", ""},
		{"another machine, a wrong key", mgmtLAN, mgmtGW, "", "sk-magpie-wrong"},
		{"this computer, a wrong key", mgmtLoop, mgmtGW, "", "sk-magpie-wrong"},
	}
	for _, r := range refused {
		for _, query := range []string{"", "?provider=zhipu", "?instance=zcode"} {
			code, body := c.do("GET", "/v1/magpie/quotas/t3"+query, r.from, r.host, r.origin, r.secret, "")
			if code < 400 || code == http.StatusNotFound || strings.Contains(body, "example.com") || strings.Contains(body, "usedPercent") {
				t.Errorf("%s, %s: %d %s", r.why, query, code, body)
			}
		}
	}
	// no key from this computer: 401, which T3 Code shows as its source's one error
	if code, body := c.do("GET", "/v1/magpie/quotas/t3", mgmtLoop, mgmtGW, "", "", ""); code != http.StatusUnauthorized || !strings.Contains(body, `"missing management key"`) {
		t.Fatalf("no key: %d %s", code, body)
	}
	if len(*sent) > 0 {
		t.Fatalf("a vendor was asked: %v", *sent)
	}
}

// A read-only key, the one a usage reader is given, reads the source from
// this computer and, while magpie is shared, from another. A key held to a
// budget is told no quotas unless its owner lets it, and then only those of
// what it may use. Another method or spelling, and an instance id T3 Code
// couldn't decode, are refused.
func TestT3QuotaSourceReadOnlyKey(t *testing.T) {
	fresh(t)
	t.Setenv("MAGPIE_ADDR", "")
	now := time.Now()
	t3Fixture(t, now)
	sent := mgmtVendors(t)
	keys, secrets := newCaller(t, "T3", "Full", "Held", "Held, quotas on")
	if _, err := access.Update("access-key", access.Change{Key: keys[0].ID, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys[2:] {
		if _, err := access.Update("limit-key", access.Change{Key: k.ID, Limit: &access.Limit{Period: "day", Tokens: 1_000_000}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := access.Update("quotas-key", access.Change{Key: keys[3].ID, Quotas: true}); err != nil {
		t.Fatal(err)
	}
	c := mgmtClient{t, lanGuard(New().Handler())}
	ro, full := secrets[0], secrets[1]
	for _, from := range []string{mgmtLoop, mgmtLAN} {
		for _, k := range []struct{ name, secret string }{{"a read-only key", ro}, {"a full key", full}} {
			code, body := c.do("GET", "/v1/magpie/quotas/t3", from, mgmtGW, "", k.secret, "")
			if accounts, err := t3AccountsOf(body); code != 200 || err != nil || len(accounts) != 6 {
				t.Errorf("%s with %s: %d accounts %d (%v) %s", from, k.name, code, len(accounts), err, body)
			}
		}
	}
	// an account never read has no window to tell, so its card (whose error may hold a secret) isn't told at all
	if _, body := c.do("GET", "/v1/magpie/quotas/t3", mgmtLoop, mgmtGW, "", ro, ""); strings.Contains(body, "sk-bad") || strings.Contains(body, "invalid api key") {
		t.Errorf("a card never read is told: %s", body)
	}
	if code, body := c.do("GET", "/v1/magpie/quotas/t3", mgmtLAN, mgmtGW, "", secrets[2], ""); code != http.StatusForbidden || !strings.Contains(body, provider.KeyHeldCode) {
		t.Errorf("held key: %d %s", code, body)
	}
	// none of these providers is in the catalog, so a held key with quotas on is told none of their cards
	if code, body := c.do("GET", "/v1/magpie/quotas/t3", mgmtLAN, mgmtGW, "", secrets[3], ""); code != 200 {
		t.Errorf("held key with quotas on: %d %s", code, body)
	} else if accounts, err := t3AccountsOf(body); err != nil || len(accounts) != 0 {
		t.Errorf("held key with quotas on is told %+v (%v)", accounts, err)
	}
	for _, x := range []struct{ method, path string }{
		{"POST", "/v1/magpie/quotas/t3"},
		{"PUT", "/v1/magpie/quotas/t3?instance=zcode"},
		{"GET", "/v1/magpie/quotas/t3/"},
		{"GET", "/v1/magpie/quotas/T3"},
	} {
		if code, body := c.do(x.method, x.path, mgmtLAN, mgmtGW, "", full, ""); code != http.StatusMethodNotAllowed && code != http.StatusNotFound || strings.Contains(body, "usedPercent") {
			t.Errorf("%s %s: %d %s", x.method, x.path, code, body)
		}
	}
	// ProviderInstanceId is T3 Code's slug: a letter, then letters, digits, - or _, 64 at most
	long := strings.Repeat("b", 64)
	for instance, bound := range map[string]string{
		"zcode": "zcode", "Zcode-1_x": "Zcode-1_x", "a" + long[:63]: "a" + long[:63], "%20zcode%20": "zcode",
		"1zcode": "", "zcode.x": "", "zcode%20x": "", "a" + long: "",
	} {
		code, body := c.do("GET", "/v1/magpie/quotas/t3?instance="+instance, mgmtLAN, mgmtGW, "", ro, "")
		if bound == "" {
			if code != http.StatusBadRequest || !strings.Contains(body, `"instance must be a T3 Code provider instance's id`) {
				t.Errorf("instance %q: %d %s, want 400", instance, code, body)
			}
			continue
		}
		accounts, err := t3AccountsOf(body)
		if code != 200 || err != nil {
			t.Errorf("instance %q: %d %s", instance, code, body)
			continue
		}
		for _, a := range accounts {
			if a["providerInstanceId"] != bound {
				t.Errorf("instance %q: %s bound to %v", instance, a["label"], a["providerInstanceId"])
			}
		}
	}
	if len(*sent) > 0 {
		t.Fatalf("a vendor was asked: %v", *sent)
	}
}

// t3AccountsOf decodes a reply's accounts, as JSON, without checking them.
func t3AccountsOf(body string) ([]map[string]any, error) {
	var top struct {
		Accounts []map[string]any `json:"accounts"`
	}
	err := json.Unmarshal([]byte(body), &top)
	return top.Accounts, err
}

// T3 Code, reading the gateway as an HTTP quota source, sees the cards its
// Add hub leaves out, each account once and each as magpie last read it,
// and nothing of what that hub already tells; ?provider= asks for one
// provider's, ?instance= binds them to one of its instances.
func TestT3QuotaSourceReadByT3Code(t *testing.T) {
	fresh(t)
	t.Setenv("MAGPIE_ADDR", "")
	now := time.Now()
	t3Fixture(t, now)
	sent := mgmtVendors(t)
	keys, secrets := newCaller(t, "T3")
	if _, err := access.Update("access-key", access.Change{Key: keys[0].ID, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(lanGuard(New().Handler()))
	defer srv.Close()
	url := srv.URL + "/v1/magpie/quotas/t3"

	// with no token T3 Code is told the source's one error
	if _, err := t3ReadQuotaSource(url, "", now); err == nil || err.Error() != "Could not read the HTTP quota source. (HTTP 401)" {
		t.Errorf("no token: %v", err)
	}
	accounts, err := t3ReadQuotaSource(url, secrets[0], now)
	if err != nil {
		t.Fatal(err)
	}
	iso := func(d time.Duration) string { return now.Add(d).Truncate(time.Second).UTC().Format(time.RFC3339) }
	want := []t3QuotaAccount{
		{label: "Zhipu GLM · max", windows: []t3QuotaWindow{
			{id: "5-hours", kind: "session", label: "5 hours", usedPercent: 9, resetsAt: iso(4*time.Hour + 29*time.Minute)},
			{id: "7-days", kind: "weekly", label: "7 days", usedPercent: 60, resetsAt: iso(72 * time.Hour)},
		}},
		{label: "Zhipu GLM · lite · work key", windows: []t3QuotaWindow{
			{id: "5-hours", kind: "session", label: "5 hours", usedPercent: 100, resetsAt: iso(time.Hour)},
		}},
		// the other key of that name, under its own id
		{label: "Zhipu GLM · lite · work key", windows: []t3QuotaWindow{
			{id: "5-hours", kind: "session", label: "5 hours", usedPercent: 20, resetsAt: iso(time.Hour)},
		}},
		{label: "Zhipu GLM · mac-mini · max", windows: []t3QuotaWindow{
			{id: "5-hours", kind: "session", label: "5 hours", usedPercent: 1, resetsAt: iso(time.Hour)},
		}},
		{label: "Kimi · Work", windows: []t3QuotaWindow{
			{id: "weekly", kind: "weekly", label: "Weekly", usedPercent: 50, resetsAt: iso(48 * time.Hour)},
			{id: "weekly-2", kind: "weekly", label: "Weekly", usedPercent: 70, resetsAt: iso(48 * time.Hour)},
			{id: "credits", kind: "other", label: "Credits", usedPercent: 5, resetsAt: iso(240 * time.Hour)},
		}},
		{label: "Kimi · k@example.com", windows: []t3QuotaWindow{
			{id: "7-days", kind: "weekly", label: "7 days", usedPercent: 10},
		}},
	}
	withoutIDs := func(as []t3QuotaAccount) []t3QuotaAccount {
		out := slices.Clone(as)
		for i := range out {
			out[i].id = ""
		}
		return out
	}
	if !t3SameAccounts(withoutIDs(accounts), want) {
		t.Fatalf("accounts:\n got %+v\nwant %+v", withoutIDs(accounts), want)
	}
	// an account's id tells its provider and nothing else, and is the same from one reading to the next;
	// T3 Code keys an account by its id and a window by its own (UsageLimitsPooled.tsx), so neither repeats
	ids := map[string]bool{}
	for _, a := range accounts {
		if !regexp.MustCompile(`^(kimi|mac-mini/zhipu|zhipu)-[0-9a-f]{16}$`).MatchString(a.id) || ids[a.id] {
			t.Errorf("account %s: id %q", a.label, a.id)
		}
		ids[a.id] = true
		windows := map[string]bool{}
		for _, w := range a.windows {
			if windows[w.id] {
				t.Errorf("%s: window id %q twice", a.label, w.id)
			}
			windows[w.id] = true
		}
	}
	again, err := t3ReadQuotaSource(url, secrets[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if !t3SameAccounts(accounts, again) {
		t.Errorf("a second reading tells %+v, the first %+v", again, accounts)
	}
	// the two sources tell each account once: nobody Add hub lists is told here
	hub, _, err := t3ReadHub(srv.URL+"/management.html", secrets[0])
	if err != nil {
		t.Fatal(err)
	}
	var hubAccounts []string
	for _, a := range hub {
		hubAccounts = append(hubAccounts, a.email)
		if a.email != "" {
			for _, told := range accounts {
				if strings.Contains(told.label, a.email) {
					t.Errorf("%s is told here and by Add hub", a.email)
				}
			}
		}
	}
	if !slices.Equal(hubAccounts, []string{"me@example.com", "c@example.com", "g@example.com", "broken@example.com"}) {
		t.Errorf("Add hub's accounts %v", hubAccounts)
	}

	// one provider's cards alone, a remote card's by the vendor's id
	zhipu, err := t3ReadQuotaSource(url+"?provider=zhipu", secrets[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if !t3SameAccounts(withoutIDs(zhipu), want[:4]) {
		t.Errorf("?provider=zhipu tells %+v", withoutIDs(zhipu))
	}
	if remote, err := t3ReadQuotaSource(url+"?provider=mac-mini%2Fzhipu", secrets[0], now); err != nil || len(remote) != 1 {
		t.Errorf("?provider=mac-mini/zhipu tells %+v, %v", remote, err)
	}
	if none, err := t3ReadQuotaSource(url+"?provider=codex", secrets[0], now); err != nil || len(none) != 0 {
		t.Errorf("?provider=codex, whose every card Add hub lists or has no window: %+v %v", none, err)
	}

	// bound to an instance, a thread of it shows every window; another instance's shows none
	bound, err := t3ReadQuotaSource(url+"?provider=zhipu&instance=zcode", secrets[0], now)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range bound {
		if a.instance != "zcode" {
			t.Errorf("%s: bound to %q", a.label, a.instance)
		}
	}
	if got := t3ThreadQuotas("zcode", bound); len(got) != 5 {
		t.Errorf("zcode's card shows %d windows: %+v", len(got), got)
	}
	if got := t3ThreadQuotas("magpie", bound); len(got) != 0 {
		t.Errorf("magpie's card shows %+v", got)
	}
	if got := t3ThreadQuotas("zcode", accounts); len(got) != 0 {
		t.Errorf("unbound accounts on zcode's card: %+v", got)
	}
	// binding names the instance on each account and changes nothing else
	wantBound := slices.Clone(want[:4])
	for i := range wantBound {
		wantBound[i].instance = "zcode"
	}
	if !t3SameAccounts(withoutIDs(bound), wantBound) {
		t.Errorf("binding changes the cards: %+v", bound)
	}

	// T3 Code's bar: a window spent past its whole shows nothing left
	for i, left := range map[int]int{1: 0, 2: 80, 5: 90} {
		if got := t3Remaining(accounts[i].windows[0]); got != left {
			t.Errorf("%s: %d left, want %d", accounts[i].label, got, left)
		}
	}
	if len(*sent) > 0 {
		t.Fatalf("a vendor was asked: %v", *sent)
	}
}

// The gateway's own listener (ListenAndServe, what `magpie serve` and the
// app run) answers the source as the handler does above: T3 Code's reader
// is given the port it bound.
func TestT3QuotaSourceServed(t *testing.T) {
	fresh(t)
	t.Setenv("MAGPIE_ADDR", "127.0.0.1:0") // never where a magpie runs
	now := time.Now()
	t3Fixture(t, now)
	keys, secrets := newCaller(t, "T3")
	if _, err := access.Update("access-key", access.Change{Key: keys[0].ID, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	s := New()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()
	// the listener is set before the HTTP server serves on it: ask until it answers
	var accounts []t3QuotaAccount
	var err error
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		s.lnMu.Lock()
		ln := s.ln
		s.lnMu.Unlock()
		if ln != nil {
			if accounts, err = t3ReadQuotaSource("http://"+ln.Addr().String()+"/v1/magpie/quotas/t3?provider=zhipu", secrets[0], now); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway's listener never answered: %v", err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 4 || accounts[0].label != "Zhipu GLM · max" || len(accounts[0].windows) != 2 || accounts[3].label != "Zhipu GLM · mac-mini · max" {
		t.Errorf("through the listener: %+v", accounts)
	}
}

// t3SameAccounts says two readings tell the same accounts, window by window.
func t3SameAccounts(a, b []t3QuotaAccount) bool {
	return slices.EqualFunc(a, b, func(x, y t3QuotaAccount) bool {
		return x.id == y.id && x.label == y.label && x.instance == y.instance && slices.Equal(x.windows, y.windows)
	})
}

// What follows is T3 Code's reading of an HTTP quota source, in Go.

type t3QuotaWindow struct {
	id, kind, label string
	usedPercent     float64
	resetsAt        string
}

type t3QuotaAccount struct {
	id, label, instance string
	windows             []t3QuotaWindow
}

// t3ReadQuotaSource is UsageLimitSources.ts readSource of an "http" source:
// a GET of url with the source's token as a bearer when it has one, a 2xx
// alone (a redirect fails), 10 seconds at most, at most 1 MiB, decoded as
// HttpQuotaResponse. Its own transport: mgmtVendors stops the default one.
func t3ReadQuotaSource(url, token string, now time.Time) ([]t3QuotaAccount, error) {
	r, _ := http.NewRequest("GET", url, nil)
	r.Header.Set("Accept", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("Could not read the HTTP quota source. (HTTP %d)", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, fmt.Errorf("HTTP quota response exceeds 1 MiB")
	}
	var raw any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	top, err := t3Schema(raw, map[string]string{"version": "number", "accounts": "array"})
	if err != nil {
		return nil, err
	}
	if top["version"] != float64(1) {
		return nil, fmt.Errorf("version %v, not Literal(1)", top["version"])
	}
	var out []t3QuotaAccount
	for _, x := range top["accounts"].([]any) {
		a, err := t3Schema(x, map[string]string{"id": "string", "label": "string", "providerInstanceId": "?string", "windows": "array"})
		if err != nil {
			return nil, fmt.Errorf("account: %w", err)
		}
		acct := t3QuotaAccount{id: a["id"].(string), label: a["label"].(string)}
		if strings.TrimSpace(acct.id) == "" || strings.TrimSpace(acct.label) == "" {
			return nil, fmt.Errorf("account %q %q: a blank id or label", acct.id, acct.label)
		}
		if instance, ok := a["providerInstanceId"]; ok {
			// ProviderInstanceId is slugSchema
			if acct.instance = instance.(string); len(acct.instance) > 64 || !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`).MatchString(acct.instance) {
				return nil, fmt.Errorf("account %s: providerInstanceId %q", acct.id, acct.instance)
			}
		}
		for _, y := range a["windows"].([]any) {
			w, err := t3Schema(y, map[string]string{"id": "string", "kind": "string", "label": "string", "usedPercent": "number", "resetsAt": "?string"})
			if err != nil {
				return nil, fmt.Errorf("window: %w", err)
			}
			win := t3QuotaWindow{id: w["id"].(string), kind: w["kind"].(string), label: w["label"].(string), usedPercent: w["usedPercent"].(float64)}
			if strings.TrimSpace(win.id) == "" || strings.TrimSpace(win.label) == "" {
				return nil, fmt.Errorf("window %q %q: a blank id or label", win.id, win.label)
			}
			if !slices.Contains([]string{"session", "weekly", "monthly", "other"}, win.kind) {
				return nil, fmt.Errorf("window %s: kind %q", win.id, win.kind)
			}
			if win.usedPercent < 0 || win.usedPercent > 100 {
				return nil, fmt.Errorf("window %s: usedPercent %v", win.id, win.usedPercent)
			}
			if at, ok := w["resetsAt"]; ok {
				if win.resetsAt = at.(string); win.resetsAt == "" {
					return nil, fmt.Errorf("window %s: resetsAt is blank", win.id)
				}
				// Date.parse, then resetCountdown: a reset that has passed reads "resets now" until the source is read again
				t, err := time.Parse(time.RFC3339, win.resetsAt)
				if err != nil {
					return nil, fmt.Errorf("window %s: resetsAt %q", win.id, win.resetsAt)
				}
				if !t.After(now) {
					return nil, fmt.Errorf("window %s: resetsAt %s has passed", win.id, win.resetsAt)
				}
			}
			acct.windows = append(acct.windows, win)
		}
		out = append(out, acct)
	}
	return out, nil
}

// t3ThreadQuotas is ThreadDetailsUsage.logic.ts resolveThreadHttpQuotas: the
// windows of the accounts bound to the instance.
func t3ThreadQuotas(instance string, accounts []t3QuotaAccount) []t3QuotaWindow {
	var out []t3QuotaWindow
	for _, a := range accounts {
		if a.instance == instance {
			out = append(out, a.windows...)
		}
	}
	return out
}

// t3Remaining is usageLimits.ts remainingPercent: what the bar says is left.
func t3Remaining(w t3QuotaWindow) int {
	return int(math.Round(100 - math.Max(0, math.Min(100, w.usedPercent))))
}
