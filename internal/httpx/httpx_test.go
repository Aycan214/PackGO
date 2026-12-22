package httpx

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fake func(*http.Request) (int, string, http.Header)

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body, h := f(r)
	if h == nil {
		h = http.Header{}
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestCache(t *testing.T) {
	var n atomic.Int32
	dir := t.TempDir()
	c := New(Options{Dir: dir, Transport: fake(func(*http.Request) (int, string, http.Header) { n.Add(1); return 200, "hello", nil })})
	req := Request{URL: "https://registry.npmjs.org/x", TTL: time.Hour, Reduce: func(b []byte) ([]byte, error) { return b[:4], nil }}
	for range 3 {
		if data, err := c.Do(t.Context(), req); err != nil || string(data) != "hell" {
			t.Fatalf("%q %v", data, err)
		}
	}
	if n.Load() != 1 {
		t.Errorf("%d requests, want 1", n.Load())
	}
	c.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if c.Do(t.Context(), req); n.Load() != 2 {
		t.Error("an old answer was used")
	}
	off := New(Options{Dir: dir, Offline: true, Transport: fake(func(*http.Request) (int, string, http.Header) { t.Error("asked offline"); return 500, "", nil })})
	off.now = func() time.Time { return time.Now().Add(1000 * time.Hour) }
	if data, err := off.Do(t.Context(), req); err != nil || string(data) != "hell" {
		t.Errorf("offline: %q %v", data, err)
	}
	if _, err := off.Do(t.Context(), Request{URL: "https://registry.npmjs.org/y"}); !errors.Is(err, ErrOffline) {
		t.Errorf("err = %v", err)
	}
}

func TestRefuses(t *testing.T) {
	c := New(Options{Dir: t.TempDir(), Transport: fake(func(r *http.Request) (int, string, http.Header) {
		if r.URL.Host != "api.osv.dev" {
			t.Errorf("contacted %s", r.URL)
		}
		return 302, "", http.Header{"Location": {"https://evil.example/x"}}
	})})
	for _, u := range []string{"https://evil.example/", "http://api.osv.dev/", "https://api.osv.dev/redirect", "file:///etc/passwd"} {
		if _, err := c.Do(t.Context(), Request{URL: u}); err == nil {
			t.Errorf("%s was accepted", u)
		}
	}
}

func TestRetriesAndLimits(t *testing.T) {
	n := 0
	c := New(Options{Dir: t.TempDir(), Transport: fake(func(*http.Request) (int, string, http.Header) {
		if n++; n < 3 {
			return 503, "", nil
		}
		return 200, strings.Repeat("x", 100), nil
	})})
	c.pause = time.Millisecond
	if _, err := c.Do(t.Context(), Request{URL: "https://api.osv.dev/a"}); err != nil || n != 3 {
		t.Errorf("%d tries, %v", n, err)
	}
	if _, err := c.Do(t.Context(), Request{URL: "https://api.osv.dev/b", Max: 10}); err == nil {
		t.Error("the size limit is not respected")
	}
	c = New(Options{Dir: t.TempDir(), Transport: fake(func(*http.Request) (int, string, http.Header) { n++; return 404, "", nil })})
	n = 0
	for range 2 {
		if _, err := c.Do(t.Context(), Request{URL: "https://api.osv.dev/c", TTL: time.Hour}); !errors.Is(err, ErrNotFound) {
			t.Error(err)
		}
	}
	if n != 1 {
		t.Errorf("a missing page was asked for %d times", n)
	}
}

// A service that can't be reached must not cost minutes, once for each of a
// thousand packages.
func TestGivesUp(t *testing.T) {
	n, up := 0, false
	c := New(Options{Dir: t.TempDir(), Transport: fake(func(*http.Request) (int, string, http.Header) {
		if n++; up {
			return 200, "{}", nil
		}
		return 503, "", nil
	})})
	c.pause = time.Microsecond
	ask := func(host string) error {
		_, err := c.Do(t.Context(), Request{URL: "https://" + host + "/" + strconv.Itoa(n)})
		return err
	}
	for range 100 {
		if ask("api.osv.dev") == nil {
			t.Fatal("no error")
		}
	}
	if n != giveUp*4 {
		t.Errorf("%d tries, want %d", n, giveUp*4)
	}
	if up = true; ask("api.deps.dev") != nil {
		t.Error("the other services still answer")
	}
	if ask("api.osv.dev") == nil {
		t.Error("asked again")
	}
}

// Without the header, a question about a module that doesn't exist can take a
// minute and puts its name into a public index.
func TestGoProxyFetchesNothing(t *testing.T) {
	var with, without bool
	c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
		if r.URL.Host == "proxy.golang.org" {
			with = r.Header.Get("Disable-Module-Fetch") == "true"
		} else {
			without = r.Header.Get("Disable-Module-Fetch") == ""
		}
		return 200, "", nil
	})})
	for _, u := range []string{"https://proxy.golang.org/example.com/m/v2/@latest", "https://registry.npmjs.org/x"} {
		if _, err := c.Do(t.Context(), Request{URL: u}); err != nil {
			t.Fatal(err)
		}
	}
	if !with || !without {
		t.Error("the header belongs on requests to the Go proxy, and only there")
	}
}

// A service that only adds detail must not hold up the scan.
func TestPatience(t *testing.T) {
	c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
		<-r.Context().Done()
		return 503, "", nil
	})})
	began := time.Now()
	_, err := c.Do(t.Context(), Request{URL: "https://api.first.org/x", Patience: 50 * time.Millisecond})
	if err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("got %v after %s", err, time.Since(began))
	}
	if s := c.Stats(); len(s) != 1 || s[0].Err == nil {
		t.Errorf("the failure is not in the statistics: %+v", s)
	}
}

// Now and then a service answers one question after ten seconds that it
// usually answers after one. Asking again is faster, but must stay rare.
func TestSecondTry(t *testing.T) {
	var n atomic.Int32
	stuck := func(int32) bool { return false }
	c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
		if stuck(n.Add(1)) {
			<-r.Context().Done()
			return 503, "", nil
		}
		return 200, "{}", nil
	})})
	ask := func(i int) error {
		_, err := c.Do(t.Context(), Request{URL: "https://api.osv.dev/" + strconv.Itoa(i), Hurry: 20 * time.Millisecond, Patience: 300 * time.Millisecond})
		return err
	}
	stuck = func(i int32) bool { return i == 1 }
	began := time.Now()
	if err := ask(0); err != nil || n.Load() != 2 || time.Since(began) > 250*time.Millisecond {
		t.Errorf("%d requests, %v after %s", n.Load(), err, time.Since(began))
	}
	for i := range 10 {
		if err := ask(i); err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 12 {
		t.Errorf("%d requests for eleven questions, only one of which got stuck", n.Load())
	}
	// If everything is slow, then it is the connection, and more questions
	// would make it worse.
	n.Store(0)
	stuck = func(int32) bool { return true }
	for i := range 4 {
		_ = ask(100 + i)
	}
	if n.Load() > 6 {
		t.Errorf("%d requests for four questions over a slow line", n.Load())
	}
}

// Two parts of a scan that want to know the same get one answer.
func TestSameQuestionOnce(t *testing.T) {
	var n atomic.Int32
	c := New(Options{Dir: "off", Transport: fake(func(*http.Request) (int, string, http.Header) {
		n.Add(1)
		time.Sleep(30 * time.Millisecond)
		return 200, `{"a": 1}`, nil
	})})
	err := Each(t.Context(), 20, func(i int) error {
		var x struct{ A int }
		if err := c.GetJSON(t.Context(), Request{URL: "https://registry.npmjs.org/x"}, &x); err != nil || x.A != 1 {
			t.Errorf("%+v %v", x, err)
		}
		return nil
	})
	if err != nil || n.Load() != 1 {
		t.Errorf("%d requests, %v", n.Load(), err)
	}
}

// A service that says it has too much to do gets a rest from all questions,
// not only from the one it refused.
func TestBacksOff(t *testing.T) {
	var early atomic.Int32
	var refused atomic.Int64
	c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
		if refused.CompareAndSwap(0, time.Now().UnixNano()) {
			return 429, "", nil
		}
		time.Sleep(time.Millisecond)
		if at := refused.Load(); time.Now().UnixNano()-at < int64(60*time.Millisecond) {
			early.Add(1)
		}
		return 200, "{}", nil
	})})
	c.pause = 100 * time.Millisecond
	if _, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/first", Patience: time.Second}); err != nil {
		t.Fatal(err)
	}
	refused.Store(0)
	go func() { _, _ = c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/refused"}) }()
	for refused.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(5 * time.Millisecond) // until the answer has been read
	if err := Each(t.Context(), 50, func(i int) error {
		_, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/" + strconv.Itoa(i)})
		return err
	}); err != nil {
		t.Error(err)
	}
	if n := early.Load(); n > 0 {
		t.Errorf("%d questions while the service wanted to be left alone", n)
	}
	began := time.Now()
	if _, err := c.Do(t.Context(), Request{URL: "https://api.deps.dev/x"}); err != nil || time.Since(began) > 50*time.Millisecond {
		t.Error("another service had to wait as well")
	}
}

// A service that wants to be left alone for minutes isn't asked again, and
// nobody waits for it. What it still answers goes on.
func TestLongRefusal(t *testing.T) {
	var refused atomic.Int32
	c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
		if strings.HasSuffix(r.URL.Path, "/latest") {
			refused.Add(1)
			return 429, "", http.Header{"Retry-After": {"366"}}
		}
		return 200, "{}", nil
	})})
	ask := func(what, kind string) error {
		_, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/" + what, Kind: kind})
		return err
	}
	began := time.Now()
	if err := ask("first/latest", "newest"); err == nil || !strings.Contains(err.Error(), "Too Many Requests") || !strings.Contains(err.Error(), "7 minutes") {
		t.Errorf("error %v", err)
	}
	for i := range 40 {
		if err := ask(strconv.Itoa(i)+"/latest", "newest"); err == nil || !strings.Contains(err.Error(), "Too Many Requests") {
			t.Fatalf("error %v", err)
		}
	}
	if n := refused.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	if err := ask("other/1.0.0", ""); err != nil {
		t.Errorf("the rest isn't answered any more: %v", err)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	if s := c.Stats(); len(s) != 1 || s[0].Err == nil {
		t.Errorf("the report wouldn't mention it: %+v", s)
	}
}

// What a service refuses for minutes is also not asked by the next run, or by
// one that runs at the same time, as long as they share a cache.
func TestRefusalIsShared(t *testing.T) {
	var asked atomic.Int32
	dir := t.TempDir()
	client := func() *Client {
		return New(Options{Dir: dir, Transport: fake(func(r *http.Request) (int, string, http.Header) {
			if strings.HasSuffix(r.URL.Path, "/latest") {
				asked.Add(1)
				return 429, "", http.Header{"Retry-After": {"60"}}
			}
			return 200, "{}", nil
		})})
	}
	before := client() // it was there first
	latest := Request{URL: "https://registry.npmjs.org/a/latest", Kind: "newest"}
	if _, err := client().Do(t.Context(), latest); err == nil {
		t.Fatal("no error")
	}
	for _, c := range []*Client{before, client()} {
		_, err := c.Do(t.Context(), latest)
		if err == nil || !strings.Contains(err.Error(), "npm registry: answered Too Many Requests") || !strings.Contains(err.Error(), "a minute") {
			t.Errorf("error %v", err)
		}
		if _, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/a/1.0.0"}); err != nil {
			t.Errorf("other questions aren't put any more: %v", err)
		}
		if s := c.Stats(); len(s) != 1 || s[0].Err == nil {
			t.Errorf("the report wouldn't mention it: %+v", s)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	c := client()
	c.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, _ = c.Do(t.Context(), latest); asked.Load() != 2 {
		t.Error("never asked again")
	}
}

// Short breaks are granted, but not one after the other for ever.
func TestRestsOnlySoLong(t *testing.T) {
	c := New(Options{Dir: "off", Transport: fake(func(*http.Request) (int, string, http.Header) {
		return 429, "", http.Header{"Retry-After": {"1"}}
	})})
	c.patient = 1500 * time.Millisecond
	began := time.Now()
	_ = Each(t.Context(), 100, func(i int) error {
		_, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/" + strconv.Itoa(i)})
		if err == nil {
			t.Error("no error")
		}
		return nil
	})
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}

// After a service had too much to do, it is asked more slowly.
func TestSlowsDown(t *testing.T) {
	var n atomic.Int32
	var mu sync.Mutex
	var at []time.Time
	c := New(Options{Dir: "off", Transport: fake(func(*http.Request) (int, string, http.Header) {
		if n.Add(1) == 20 {
			return 429, "", nil
		}
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		return 200, "{}", nil
	})})
	c.pause = 200 * time.Millisecond
	if err := Each(t.Context(), 120, func(i int) error {
		_, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/" + strconv.Itoa(i)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	late := slices.DeleteFunc(at, func(x time.Time) bool { return x.Sub(at[0]) < 150*time.Millisecond })
	if len(late) == 0 {
		t.Skip("everything was asked before the refusal")
	}
	if d := late[len(late)-1].Sub(late[0]); d < time.Duration(len(late)-1)*slower/4 {
		t.Errorf("%d questions within %s after the refusal", len(late), d)
	}
}

// Only the beginning of a large document.
func TestFirst(t *testing.T) {
	for _, honored := range []bool{true, false} {
		c := New(Options{Dir: "off", Transport: fake(func(r *http.Request) (int, string, http.Header) {
			if r.Header.Get("Range") != "bytes=0-9" {
				t.Errorf("Range %q", r.Header.Get("Range"))
			}
			if honored {
				return 206, "0123456789", nil
			}
			return 200, "0123456789abcdef", nil
		})})
		if data, err := c.Do(t.Context(), Request{URL: "https://registry.npmjs.org/a", First: 10}); err != nil || string(data) != "0123456789" {
			t.Errorf("%q, %v", data, err)
		}
	}
}
