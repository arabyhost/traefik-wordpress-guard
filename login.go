package traefik_wordpress_guard

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxAddresses bounds the memory a flood from many addresses can take.
const maxAddresses = 20000

// login lets a sign-in through and counts it. The attempt is counted before
// WordPress answers, so a thousand attempts at the same moment are counted too,
// and it is given back when WordPress signs the visitor in.
//
// Only that one attempt is given back. Clearing the whole count would let an
// attacker with an account of their own start again after every guess.
func (g *Guard) login(rw http.ResponseWriter, req *http.Request) {
	client := g.client(req)
	if g.loginAllow.contain(client) {
		g.next.ServeHTTP(rw, req)
		return
	}

	key := network(client)
	wait := g.logins.take(key, g.now())
	if wait > 0 {
		g.report(req, "too many failed sign-ins")
		if !g.config.ReportOnly {
			tooMany(rw, req, wait)
			return
		}
	}

	watch := &watcher{ResponseWriter: rw}
	g.next.ServeHTTP(watch, req)
	if wait == 0 && watch.welcomed() {
		g.logins.giveBack(key)
	}
}

func tooMany(rw http.ResponseWriter, req *http.Request, wait time.Duration) {
	seconds := int((wait + time.Second - 1) / time.Second)
	minutes := (seconds + 59) / 60
	text := fmt.Sprintf("Too many failed sign-ins. Try again in %d min.\n", minutes)
	if strings.HasPrefix(strings.ToLower(req.Header.Get("Accept-Language")), "ar") {
		text = "محاولات دخول كثيرة لم تنجح. حاول مرة أخرى بعد " + arabicMinutes(minutes) + ".\n"
	}
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Retry-After", strconv.Itoa(seconds))
	rw.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(rw, text)
}

func arabicMinutes(minutes int) string {
	switch {
	case minutes == 1:
		return "دقيقة"
	case minutes == 2:
		return "دقيقتين"
	case minutes <= 10:
		return strconv.Itoa(minutes) + " دقائق"
	}
	return strconv.Itoa(minutes) + " دقيقة"
}

// watcher sees whether WordPress set the cookie of a signed-in visitor.
type watcher struct {
	http.ResponseWriter
	signedIn bool
	seen     bool
}

func (w *watcher) look() {
	if w.seen {
		return
	}
	w.seen = true
	for _, cookie := range w.Header().Values("Set-Cookie") {
		name, value, _ := strings.Cut(cookie, "=")
		value, _, _ = strings.Cut(value, ";")
		// Signing out sends the same cookie with an empty value.
		if strings.HasPrefix(name, "wordpress_logged_in_") && strings.Trim(value, " +%20") != "" {
			w.signedIn = true
		}
	}
}

func (w *watcher) WriteHeader(status int) {
	if status >= http.StatusOK {
		w.look()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *watcher) Write(content []byte) (int, error) {
	w.look()
	return w.ResponseWriter.Write(content)
}

func (w *watcher) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *watcher) welcomed() bool {
	w.look()
	return w.signedIn
}

// attempts counts by address in a fixed window.
type attempts struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	counts map[string]*count
	swept  time.Time
}

type count struct {
	used int
	ends time.Time
}

func newAttempts(limit int, window time.Duration) *attempts {
	return &attempts{limit: limit, window: window, counts: map[string]*count{}}
}

// take uses one attempt. It returns how long to wait when none is left.
func (a *attempts) take(key string, now time.Time) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()

	entry, found := a.counts[key]
	if !found || !now.Before(entry.ends) {
		if !found && len(a.counts) >= maxAddresses {
			a.makeRoom(now)
		}
		a.counts[key] = &count{used: 1, ends: now.Add(a.window)}
		return 0
	}
	if entry.used >= a.limit {
		return entry.ends.Sub(now)
	}
	entry.used++
	return 0
}

func (a *attempts) giveBack(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if entry, found := a.counts[key]; found && entry.used > 0 {
		entry.used--
	}
}

// makeRoom drops the counts that ended, at most every ten seconds because it
// reads them all. When the table is still full, any one entry makes room.
func (a *attempts) makeRoom(now time.Time) {
	if now.Sub(a.swept) >= 10*time.Second {
		a.swept = now
		for key, entry := range a.counts {
			if !now.Before(entry.ends) {
				delete(a.counts, key)
			}
		}
	}
	if len(a.counts) < maxAddresses {
		return
	}
	for key := range a.counts {
		delete(a.counts, key)
		return
	}
}
