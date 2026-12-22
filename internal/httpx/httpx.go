// Package httpx is the only way PackGO talks to the network. It reaches a
// fixed list of public services over HTTPS, limits how much and how fast it
// asks, and keeps answers in a cache on disk.
package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	// Small container images such as node:slim have no root certificates.
	// These are Mozilla's, and only used if the system has none.
	_ "golang.org/x/crypto/x509roots/fallback"

	"github.com/Aycan214/packgo/internal/version"
)

var (
	// ErrOffline: the answer is not in the cache and --offline is set.
	ErrOffline = errors.New("not available offline")
	// ErrNotFound: the service doesn't know what was asked for.
	ErrNotFound = errors.New("not found")

	errRedirect = errors.New("refused a redirect to another server")
)

// hosts are the services PackGO may talk to. Anything else, also after a
// redirect, is refused.
var hosts = map[string]string{
	"api.osv.dev":               "OSV",
	"api.deps.dev":              "deps.dev",
	"registry.npmjs.org":        "npm registry",
	"api.npmjs.org":             "npm downloads",
	"proxy.golang.org":          "Go module proxy",
	"raw.githubusercontent.com": "CISA KEV",
	"www.cisa.gov":              "CISA KEV",
	"api.first.org":             "EPSS",
}

// Stat counts what one service was asked.
type Stat struct {
	Name, Host       string
	Requests, Cached int
	Err              error
}

// Client fetches with a cache.
type Client struct {
	offline bool
	dir     string // "" for no cache
	http    *http.Client
	slots   map[string]chan struct{} // by host
	now     func() time.Time
	pause   time.Duration // before the second try
	patient time.Duration // the longest break that a service gets

	mu    sync.Mutex
	stats map[string]*Stat
	// failed counts the requests to a host that failed in a row. A service
	// that can't be reached is not worth waiting for a thousand times.
	failed map[string]int
	// quiet is until when a host wants to be left alone, rested how long it
	// was so far.
	quiet  map[string]time.Time
	rested map[string]time.Duration
	// gap is the time between two questions to a host that had too much to do,
	// and next when it gets the next one.
	gap  map[string]time.Duration
	next map[string]time.Time
	// refused has the questions that a host doesn't want for a while.
	refused map[string]refused
	// again counts the questions that were put a second time, by host.
	again map[string]int
	// open are the questions that wait for an answer, by cache key.
	open map[string]*question
}

// question is one that several callers may wait for.
type question struct {
	done chan struct{}
	data []byte
	err  error
}

const giveUp = 5

// Options configure a Client.
type Options struct {
	Offline bool
	// Dir is the cache folder; "" picks PACKGO_CACHE_DIR or the user's cache
	// folder, and "off" keeps nothing.
	Dir string
	// Transport replaces the network in tests.
	Transport http.RoundTripper
}

const parallel = 128

// atOnce limits the open requests to one service. The npm registry serves
// every install in the world, and some package managers ask it more at once.
func atOnce(host string) int {
	if host == "registry.npmjs.org" {
		return parallel
	}
	return parallel / 4
}

// New creates a client.
func New(o Options) *Client {
	dir := o.Dir
	if dir == "" {
		dir = os.Getenv("PACKGO_CACHE_DIR")
	}
	if dir == "off" {
		dir = ""
	} else if dir == "" {
		if d, err := os.UserCacheDir(); err == nil {
			dir = filepath.Join(d, "packgo")
		}
	}
	if dir != "" {
		dir = filepath.Join(dir, "v1")
	}
	rt := o.Transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.MaxIdleConnsPerHost, t.MaxConnsPerHost = parallel, parallel
		t.ResponseHeaderTimeout = 12 * time.Second
		t.TLSHandshakeTimeout = 6 * time.Second
		rt = t
	}
	c := &Client{offline: o.Offline, dir: dir, slots: map[string]chan struct{}{}, now: time.Now, pause: 300 * time.Millisecond, patient: 20 * time.Second, stats: map[string]*Stat{}, failed: map[string]int{}, again: map[string]int{}, quiet: map[string]time.Time{}, rested: map[string]time.Duration{}, gap: map[string]time.Duration{}, next: map[string]time.Time{}, refused: map[string]refused{}, open: map[string]*question{}}
	for host := range hosts {
		c.slots[host] = make(chan struct{}, atOnce(host))
	}
	c.http = &http.Client{Transport: rt, Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host || len(via) > 3 {
			return errRedirect
		}
		return nil
	}}
	c.prune()
	return c
}

// Offline reports whether the client may only use its cache.
func (c *Client) Offline() bool { return c.offline }

// Stats returns what was asked, by service.
func (c *Client) Stats() []Stat {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Stat
	for _, s := range c.stats {
		out = append(out, *s)
	}
	return out
}

func (c *Client) count(host string, f func(*Stat)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats[host]
	if s == nil {
		s = &Stat{Name: hosts[host], Host: host}
		c.stats[host] = s
	}
	f(s)
}

// Request is one question to a service.
type Request struct {
	URL  string
	Body []byte // a POST if set
	// Tag is part of the cache key, for an answer whose version is known
	// beforehand.
	Tag    string
	Accept string
	// TTL is how long an answer may be reused.
	TTL time.Duration
	// Patience is the most time to spend on it, all tries together, if the
	// result is worth less than the wait. 0 is no limit of its own.
	Patience time.Duration
	// Hurry is how long an answer usually takes at the most. After that the
	// question is put a second time, and the first answer counts.
	Hurry time.Duration
	// Kind names a sort of question that a service may refuse apart from the
	// others.
	Kind string
	// Max limits the size of the answer.
	Max int64
	// First asks only for so many bytes from the beginning of the answer.
	First int64
	// Reduce turns a large answer into the part that is worth keeping.
	Reduce func([]byte) ([]byte, error)
}

type entry struct {
	Time   time.Time `json:"time"`
	Status int       `json:"status"`
}

// Do answers a request from the cache or the network.
func (c *Client) Do(ctx context.Context, r Request) ([]byte, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || hosts[u.Host] == "" {
		return nil, fmt.Errorf("refused to contact %s", u.Host)
	}
	key := c.key(r)
	old, status, at, cached := c.load(key)
	if cached && (c.offline || c.now().Sub(at) < r.TTL) {
		c.count(u.Host, func(s *Stat) { s.Cached++ })
		if status == http.StatusNotFound {
			return nil, ErrNotFound
		}
		return old, nil
	}
	if c.offline {
		return nil, ErrOffline
	}
	c.mu.Lock()
	q := c.open[key]
	if q != nil {
		c.mu.Unlock()
		select {
		case <-q.done:
			return q.data, q.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	q = &question{done: make(chan struct{})}
	c.open[key] = q
	c.mu.Unlock()
	q.data, q.err = c.ask(ctx, r, u, key)
	c.mu.Lock()
	delete(c.open, key)
	c.mu.Unlock()
	close(q.done)
	return q.data, q.err
}

// ask puts a question to the service and keeps the answer.
func (c *Client) ask(ctx context.Context, r Request, u *url.URL, key string) ([]byte, error) {
	select {
	case c.slots[u.Host] <- struct{}{}:
		defer func() { <-c.slots[u.Host] }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := c.refusal(r); err != nil {
		err = fmt.Errorf("%s: %w", hosts[u.Host], err)
		c.count(u.Host, func(s *Stat) { s.Err = err })
		return nil, err
	}
	var before error
	c.count(u.Host, func(s *Stat) {
		if c.failed[u.Host] >= giveUp {
			before = s.Err
		} else {
			s.Requests++
		}
	})
	if before != nil {
		return nil, before
	}
	mine, cancel := ctx, func() {}
	if r.Patience > 0 {
		mine, cancel = context.WithTimeout(ctx, r.Patience)
	}
	data, err := c.fetch(mine, r)
	cancel()
	if ctx.Err() == nil && !errors.As(err, new(refused)) {
		c.count(u.Host, func(*Stat) {
			if c.failed[u.Host]++; err == nil || errors.Is(err, ErrNotFound) {
				c.failed[u.Host] = 0
				if c.gap[u.Host] -= c.gap[u.Host] / 64; c.gap[u.Host] < slower/10 {
					c.gap[u.Host] = 0 // it copes again
				}
			}
		})
	}
	switch {
	case errors.Is(err, ErrNotFound):
		c.store(key, nil, http.StatusNotFound)
		return nil, err
	case err != nil:
		err = fmt.Errorf("%s: %w", hosts[u.Host], err)
		if ctx.Err() == nil {
			c.count(u.Host, func(s *Stat) { s.Err = err })
		}
		return nil, err
	}
	if r.Reduce != nil {
		if data, err = r.Reduce(data); err != nil {
			return nil, fmt.Errorf("%s: unexpected answer: %w", hosts[u.Host], err)
		}
	}
	c.store(key, data, http.StatusOK)
	return data, nil
}

// GetJSON fetches and decodes.
func (c *Client) GetJSON(ctx context.Context, r Request, out any) error {
	data, err := c.Do(ctx, r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected answer from %s: %w", r.URL, err)
	}
	return nil
}

func (c *Client) fetch(ctx context.Context, r Request) ([]byte, error) {
	const tries = 4
	for try := 1; ; try++ {
		if err := c.rest(ctx, r); err != nil {
			return nil, err
		}
		data, wait, err := c.hurry(ctx, r)
		if err == nil || errors.Is(err, ErrNotFound) || wait < 0 || try == tries {
			return data, err
		}
		if wait == 0 {
			wait = c.pause << (2 * (try - 1))
		}
		if errors.As(err, new(busy)) {
			if wait > c.patient || !c.leave(r.URL, wait) {
				return nil, c.refuse(r, wait, err)
			}
		}
		select {
		case <-time.After(min(wait, c.patient)):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// refused is the error of a service that wants to be left alone for longer.
type refused struct {
	error
	until time.Time
}

// refuse makes sure that nobody puts this sort of question again for now,
// also not another run with the same cache.
func (c *Client) refuse(r Request, wait time.Duration, err error) error {
	wait = min(max(wait, time.Minute), time.Hour)
	minutes := "a minute"
	if n := int((wait + time.Minute - 1) / time.Minute); n > 1 {
		minutes = strconv.Itoa(n) + " minutes"
	}
	x := refused{fmt.Errorf("%w and wants no more questions of this kind for %s", err, minutes), c.now().Add(wait)}
	c.mu.Lock()
	c.refused[hostOf(r.URL)+" "+r.Kind] = x
	c.mu.Unlock()
	c.write(c.sign(r), entry{Time: x.until, Status: http.StatusTooManyRequests}, []byte(x.Error()))
	return x
}

// sign is where the cache says that a service refuses a sort of question.
func (c *Client) sign(r Request) string {
	return c.key(Request{URL: "https://" + hostOf(r.URL), Tag: "refused " + r.Kind})
}

func (c *Client) refusal(r Request) error {
	at := hostOf(r.URL) + " " + r.Kind
	c.mu.Lock()
	x, ok := c.refused[at]
	c.mu.Unlock()
	if !ok && c.dir != "" {
		text, _, until, found := c.load(c.sign(r))
		if !found {
			return nil
		}
		x = refused{errors.New(string(text)), until}
	}
	if left := x.until.Sub(c.now()); left <= 0 || left > time.Hour {
		return nil
	}
	return x
}

// busy is the error of a service that has too much to do.
type busy struct{ error }

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Host
}

// slower is the least time between two questions to a service that had too
// much to do.
const slower = 10 * time.Millisecond

// leave keeps all questions from a service for a while, and makes them come
// more slowly after that. It reports false if the service had enough breaks.
func (c *Client) leave(address string, wait time.Duration) bool {
	host := hostOf(address)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	from := c.quiet[host]
	if from.Before(now) { // the first to hear of this break
		from = now
		c.gap[host] = min(max(slower, 2*c.gap[host]), 10*slower)
	}
	if until := now.Add(wait); until.After(from) {
		if c.rested[host]+until.Sub(from) > c.patient {
			return false
		}
		c.rested[host] += until.Sub(from)
		c.quiet[host] = until
	}
	return true
}

// rest waits as long as a service wants to be left alone, and then for its
// turn. Somebody else can hear of a refusal in the meantime.
func (c *Client) rest(ctx context.Context, r Request) error {
	host := hostOf(r.URL)
	for {
		if err := c.refusal(r); err != nil {
			return err
		}
		c.mu.Lock()
		now := time.Now()
		at := c.quiet[host]
		if gap := c.gap[host]; !at.After(now) && gap > 0 {
			if at = c.next[host]; !at.After(now) {
				c.next[host] = now.Add(gap)
			}
		}
		c.mu.Unlock()
		if !at.After(now) {
			return nil
		}
		select {
		case <-time.After(at.Sub(now)):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// mayRepeat reports whether a host can be asked the same once more. Only few
// questions get stuck. If many do, the connection is slow or the service has
// too much to do, and more questions make that worse.
func (c *Client) mayRepeat(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats[host]
	if c.failed[host] > 0 || s == nil || c.again[host] >= 2+s.Requests/20 {
		return false
	}
	c.again[host]++
	s.Requests++
	return true
}

// hurry makes one attempt, or two at the same time if the first takes long.
func (c *Client) hurry(ctx context.Context, r Request) ([]byte, time.Duration, error) {
	if r.Hurry == 0 {
		return c.once(ctx, r)
	}
	type answer struct {
		data []byte
		wait time.Duration
		err  error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	got := make(chan answer, 2)
	try := func() {
		var a answer
		a.data, a.wait, a.err = c.once(ctx, r)
		got <- a
	}
	go try()
	late := time.NewTimer(r.Hurry)
	defer late.Stop()
	open := 1
	for {
		select {
		case a := <-got:
			if open--; a.err == nil || errors.Is(a.err, ErrNotFound) || open == 0 {
				return a.data, a.wait, a.err
			}
		case <-late.C:
			if c.mayRepeat(hostOf(r.URL)) {
				open++
				go try()
			}
		}
	}
}

// once makes one attempt. wait is how long to wait before the next one: 0
// for the usual pause, -1 if trying again is no use.
func (c *Client) once(ctx context.Context, r Request) (data []byte, wait time.Duration, err error) {
	method, body := http.MethodGet, io.Reader(nil)
	if r.Body != nil {
		method, body = http.MethodPost, bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		return nil, -1, err
	}
	req.Header.Set("User-Agent", "packgo/"+version.String())
	if req.URL.Host == "proxy.golang.org" {
		// Only what the proxy knows already. Asked about a module it has never
		// seen, it would look for its repository first, which can take minutes,
		// and then make the module public in its index.
		req.Header.Set("Disable-Module-Fetch", "true")
	}
	if r.Accept != "" {
		req.Header.Set("Accept", r.Accept)
	}
	if r.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.First > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", r.First-1))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which holds package names
		}
		var cert *tls.CertificateVerificationError
		if errors.Is(err, errRedirect) || errors.As(err, &cert) {
			return nil, -1, err // the same the next time
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	switch s := resp.StatusCode; {
	case s == http.StatusOK || s == http.StatusPartialContent && r.First > 0:
	case s == http.StatusNotFound || s == http.StatusGone:
		return nil, -1, ErrNotFound
	case s == http.StatusTooManyRequests || s >= 500:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if err = fmt.Errorf("answered %s", resp.Status); s == http.StatusTooManyRequests || s == http.StatusServiceUnavailable {
			err = busy{err}
		}
		return nil, time.Duration(secs) * time.Second, err
	default:
		return nil, -1, fmt.Errorf("answered %s", resp.Status)
	}
	if r.First > 0 {
		if data, err = io.ReadAll(io.LimitReader(resp.Body, r.First)); err != nil {
			return nil, 0, err
		}
		return data, 0, nil
	}
	limit := r.Max
	if limit == 0 {
		limit = 16 << 20
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) > limit {
		return nil, -1, fmt.Errorf("the answer is larger than %d MB", limit>>20)
	}
	return data, 0, nil
}

func (c *Client) key(r Request) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00", r.URL, r.Accept, r.Tag, r.Reduce != nil)
	h.Write(r.Body)
	return hex.EncodeToString(h.Sum(nil)[:20])
}

func (c *Client) file(key string) string { return filepath.Join(c.dir, key[:2], key[2:]) }

func (c *Client) load(key string) (data []byte, status int, at time.Time, ok bool) {
	if c.dir == "" {
		return nil, 0, at, false
	}
	raw, err := os.ReadFile(c.file(key))
	if err != nil {
		return nil, 0, at, false
	}
	head, body, found := bytes.Cut(raw, []byte("\n"))
	var e entry
	if !found || json.Unmarshal(head, &e) != nil {
		return nil, 0, at, false
	}
	return body, e.Status, e.Time, true
}

// store writes to the cache. A cache that can't be written only costs time.
func (c *Client) store(key string, data []byte, status int) {
	c.write(key, entry{c.now(), status}, data)
}

func (c *Client) write(key string, e entry, data []byte) {
	if c.dir == "" {
		return
	}
	head, _ := json.Marshal(e)
	name := c.file(key)
	tmp, err := os.CreateTemp(filepath.Dir(name), "tmp-")
	if errors.Is(err, fs.ErrNotExist) && os.MkdirAll(filepath.Dir(name), 0o700) == nil {
		tmp, err = os.CreateTemp(filepath.Dir(name), "tmp-")
	}
	if err != nil {
		return
	}
	_, err = tmp.Write(append(append(head, '\n'), data...))
	if err2 := tmp.Close(); err != nil || err2 != nil || os.Rename(tmp.Name(), name) != nil {
		os.Remove(tmp.Name())
	}
}

const keep = 30 * 24 * time.Hour

// prune deletes old answers, at most once a day.
func (c *Client) prune() {
	if c.dir == "" {
		return
	}
	mark := filepath.Join(c.dir, "pruned")
	if info, err := os.Stat(mark); err == nil && time.Since(info.ModTime()) < 24*time.Hour {
		return
	}
	if os.MkdirAll(c.dir, 0o700) != nil || os.WriteFile(mark, nil, 0o600) != nil {
		return
	}
	_ = filepath.WalkDir(c.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == mark {
			return nil
		}
		if info, err := d.Info(); err == nil && time.Since(info.ModTime()) > keep {
			os.Remove(p)
		}
		return nil
	})
}

// Each runs f for every index with a few workers and returns the first error.
// The client's own limit decides how many requests run at once.
func Each(ctx context.Context, n int, f func(i int) error) error {
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
		next  = make(chan int)
	)
	for range min(parallel, n) {
		wg.Go(func() {
			for i := range next {
				if err := f(i); err != nil {
					once.Do(func() { first = err })
				}
			}
		})
	}
	for i := range n {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	if first == nil {
		first = ctx.Err()
	}
	return first
}
