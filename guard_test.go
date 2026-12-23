package traefik_wordpress_guard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// site answers like WordPress: the password "right" signs the visitor in.
type site struct {
	mu    sync.Mutex
	calls int
}

func (s *site) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	if req.Method == http.MethodPost && req.FormValue("pwd") == "right" {
		rw.Header().Add("Set-Cookie", "wordpress_test_cookie=1; path=/")
		rw.Header().Add("Set-Cookie", "wordpress_logged_in_abc=sara%7C1798000000%7Cx; path=/; HttpOnly")
		rw.WriteHeader(http.StatusFound)
		return
	}
	if req.FormValue("action") == "logout" {
		rw.Header().Add("Set-Cookie", "wordpress_logged_in_abc=+; path=/")
	}
	_, _ = rw.Write([]byte("page"))
}

func build(t *testing.T, change func(*Config)) (*site, *Guard) {
	t.Helper()
	config := CreateConfig()
	if change != nil {
		change(config)
	}
	next := &site{}
	handler, err := New(context.Background(), next, config, "test")
	if err != nil {
		t.Fatal(err)
	}
	return next, handler.(*Guard)
}

func ask(handler http.Handler, method, target, from string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if from != "" {
		req.RemoteAddr = from
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRequests(t *testing.T) {
	signed := map[string]string{"Cookie": "a=b; wordpress_logged_in_0123=sara%7C1"}
	app := map[string]string{"Authorization": "Basic c2FyYTp4"}
	cases := []struct {
		target  string
		headers map[string]string
		status  int
	}{
		// The old remote interface.
		{"/xmlrpc.php", nil, 403},
		{"//xmlrpc.php", nil, 403},
		{"/blog/xmlrpc.php?rsd", nil, 403},
		{"/XMLRPC.PHP", nil, 403},
		{"/xmlrpc.php/x", nil, 403},
		{"/a/../xmlrpc.php", nil, 403},
		{"/%78mlrpc.php", nil, 403},
		{"/how-to-close-xmlrpc-php/", nil, 200},

		// PHP where only pictures belong.
		{"/wp-content/uploads/2026/12/shell.php", nil, 403},
		{"/wp-content/uploads/a.PhP/b.jpg", nil, 403},
		{"/shop/wp-content/uploads/x.phtml", nil, 403},
		{"/wp-content/uploads/2026/12/photo.jpg", nil, 200},
		{"/wp-content/uploads/2026/12/php-guide.pdf", nil, 200},
		{"/wp-content/plugins/woocommerce/file.php", nil, 200},
		{"/wp-admin/admin-ajax.php", nil, 200},

		// Private files.
		{"/.env", nil, 403},
		{"/app/.env.production", nil, 403},
		{"/.git/config", nil, 403},
		{"/.htaccess", nil, 403},
		{"/.user.ini", nil, 403},
		{"/.wp-config.php.swp", nil, 403},
		{"/wp-config.php", nil, 403},
		{"/wp-config.php.bak", nil, 403},
		{"/wp-config.php~", nil, 403},
		{"/wp-config.old", nil, 403},
		{"/wp-content/debug.log", nil, 403},
		{"/backup.sql", nil, 403},
		{"/site.sql.gz", nil, 403},
		{"/.well-known/acme-challenge/token", nil, 200},
		{"/.well-known/.env", nil, 403},
		{"/wp-config-explained/", nil, 200},
		{"/wp-config-explained.html", nil, 200},
		{"/learn-sql/", nil, 200},

		// Lists of usernames.
		{"/?author=1", nil, 403},
		{"/?author[]=1", nil, 403},
		{"/?author%5B0%5D=2", nil, 403},
		{"/wp-json/wp/v2/users", nil, 403},
		{"/wp-json/wp/v2/users/1", nil, 403},
		{"/index.php/wp-json/wp/v2/users/", nil, 403},
		{"/?rest_route=/wp/v2/users", nil, 403},
		{"/?rest_route=/wp/v2//users/1", nil, 403},
		{"/wp-json/wp/v2/users", signed, 200},
		{"/wp-json/wp/v2/users", app, 200},
		{"/?author=1", signed, 200},
		{"/wp-admin/edit.php?author=1", nil, 200},
		{"/?author=sara", nil, 200},
		{"/wp-json/wp/v2/posts", nil, 200},
		{"/wp-json/wc/v3/products", nil, 200},

		// Ordinary pages.
		{"/", nil, 200},
		{"/wp-login.php", nil, 200},
		{"/%D8%A7%D9%84%D8%B9%D8%B1%D9%88%D8%B6/", nil, 200},
	}
	_, guard := build(t, nil)
	_, watching := build(t, func(c *Config) { c.ReportOnly = true })
	_, off := build(t, func(c *Config) {
		c.BlockXMLRPC, c.BlockUploadsPHP, c.BlockPrivateFiles, c.BlockUserLists = false, false, false, false
	})
	for _, c := range cases {
		if rec := ask(guard, http.MethodGet, c.target, "", c.headers); rec.Code != c.status {
			t.Errorf("%s: %d, want %d", c.target, rec.Code, c.status)
		}
		for _, open := range []*Guard{watching, off} {
			if rec := ask(open, http.MethodGet, c.target, "", c.headers); rec.Code != 200 {
				t.Errorf("%s was refused with the rules off", c.target)
			}
		}
	}
}

func TestAllowedXMLRPC(t *testing.T) {
	_, guard := build(t, func(c *Config) { c.XMLRPCAllow = []string{"192.0.2.0/24", "2001:db8::1"} })
	for from, status := range map[string]int{
		"192.0.2.9:4000": 200, "[2001:db8::1]:4000": 200, "198.51.100.1:4000": 403, "[2001:db8::2]:4000": 403,
	} {
		if rec := ask(guard, http.MethodPost, "/xmlrpc.php", from, nil); rec.Code != status {
			t.Errorf("%s: %d, want %d", from, rec.Code, status)
		}
	}
}

func try(guard http.Handler, from, password string) int {
	return ask(guard, http.MethodPost, "/wp-login.php?pwd="+password, from, nil).Code
}

func TestLoginLimit(t *testing.T) {
	now := time.Unix(1798000000, 0)
	next, guard := build(t, func(c *Config) { c.LoginAttempts = 3 })
	guard.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if code := try(guard, "192.0.2.1:1", "wrong"); code != 200 {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	now = now.Add(4 * time.Minute)
	rec := ask(guard, http.MethodPost, "/wp-login.php?pwd=right", "192.0.2.1:9", nil)
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "360" || !strings.Contains(rec.Body.String(), "6 min") {
		t.Fatalf("got %d, %q, %q", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if next.calls != 3 {
		t.Fatalf("WordPress was asked %d times", next.calls)
	}
	rec = ask(guard, http.MethodPost, "/wp-login.php", "192.0.2.1:9", map[string]string{"Accept-Language": "ar-EG,ar;q=0.9"})
	if !strings.Contains(rec.Body.String(), "بعد 6 دقائق") {
		t.Fatalf("got %q", rec.Body.String())
	}
	if code := try(guard, "192.0.2.2:1", "wrong"); code != 200 {
		t.Fatal("another address was stopped")
	}
	if rec := ask(guard, http.MethodGet, "/wp-login.php", "192.0.2.1:1", nil); rec.Code != 200 {
		t.Fatal("opening the page was stopped")
	}
	now = now.Add(7 * time.Minute)
	if code := try(guard, "192.0.2.1:1", "wrong"); code != 200 {
		t.Fatal("the count did not start again")
	}
}

func TestRightPasswordIsNotCounted(t *testing.T) {
	_, guard := build(t, func(c *Config) { c.LoginAttempts = 3 })
	for i := 0; i < 10; i++ {
		if code := try(guard, "192.0.2.1:1", "right"); code != 302 {
			t.Fatalf("sign-in %d: %d", i+1, code)
		}
	}
}

// Someone with an account of their own must not clear their wrong guesses with it.
func TestOwnAccountDoesNotClearTheCount(t *testing.T) {
	_, guard := build(t, func(c *Config) { c.LoginAttempts = 4 })
	passed := 0
	for i := 0; i < 20; i++ {
		if try(guard, "192.0.2.1:1", "wrong") == 200 {
			passed++
		}
		try(guard, "192.0.2.1:1", "right")
	}
	if passed != 4 {
		t.Fatalf("%d guesses passed, want 4", passed)
	}
}

func TestSigningOutAndLostPasswordAreCounted(t *testing.T) {
	_, guard := build(t, func(c *Config) { c.LoginAttempts = 2 })
	for i, want := range []int{200, 200, 429} {
		if rec := ask(guard, http.MethodPost, "/wp-login.php?action=logout", "192.0.2.1:1", nil); rec.Code != want {
			t.Fatalf("request %d: %d, want %d", i+1, rec.Code, want)
		}
	}
}

func TestManyAtTheSameMoment(t *testing.T) {
	next, guard := build(t, func(c *Config) { c.LoginAttempts = 5 })
	var group sync.WaitGroup
	for i := 0; i < 200; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			try(guard, "192.0.2.1:1", "wrong")
		}()
	}
	group.Wait()
	if next.calls != 5 {
		t.Fatalf("WordPress was asked %d times, want 5", next.calls)
	}
}

func TestLoginSettings(t *testing.T) {
	_, guard := build(t, func(c *Config) {
		c.LoginAttempts = 1
		c.LoginAllow = []string{"192.0.2.7"}
		c.ExtraLoginPaths = []string{"/my-account/"}
	})
	for i := 0; i < 5; i++ {
		if code := try(guard, "192.0.2.7:1", "wrong"); code != 200 {
			t.Fatal("an allowed address was stopped")
		}
	}
	for i, want := range []int{200, 429} {
		if rec := ask(guard, http.MethodPost, "/en/my-account/", "192.0.2.8:1", nil); rec.Code != want {
			t.Fatalf("my-account, request %d: %d", i+1, rec.Code)
		}
	}

	next, guard := build(t, func(c *Config) { c.LoginAttempts = 0; c.LoginWindow = "" })
	for i := 0; i < 30; i++ {
		try(guard, "192.0.2.1:1", "wrong")
	}
	if next.calls != 30 {
		t.Fatal("0 did not turn the limit off")
	}

	next, guard = build(t, func(c *Config) { c.LoginAttempts = 1; c.ReportOnly = true })
	for i := 0; i < 3; i++ {
		try(guard, "192.0.2.1:1", "wrong")
	}
	if next.calls != 3 {
		t.Fatal("reportOnly refused a request")
	}
}

func TestVisitorAddress(t *testing.T) {
	_, plain := build(t, nil)
	_, behind := build(t, func(c *Config) { c.TrustedProxies = []string{"10.0.0.0/8", "2001:db8:1::/48"} })
	cases := []struct {
		guard                 *Guard
		from, forwarded, want string
	}{
		{plain, "192.0.2.1:5", "", "192.0.2.1"},
		{plain, "192.0.2.1:5", "198.51.100.1", "192.0.2.1"},
		{behind, "192.0.2.1:5", "198.51.100.1", "192.0.2.1"},
		{behind, "10.0.0.2:5", "198.51.100.1", "198.51.100.1"},
		{behind, "10.0.0.2:5", "203.0.113.9, 198.51.100.1", "198.51.100.1"},
		{behind, "10.0.0.2:5", "203.0.113.9, 198.51.100.1, 10.0.0.3", "198.51.100.1"},
		{behind, "10.0.0.2:5", "198.51.100.1, not an address", "10.0.0.2"},
		{behind, "10.0.0.2:5", "", "10.0.0.2"},
		{behind, "[2001:db8:1::5]:5", "2001:db8:9::1", "2001:db8:9::1"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.from
		if c.forwarded != "" {
			req.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := c.guard.client(req); got != c.want {
			t.Errorf("%s, %q: %s, want %s", c.from, c.forwarded, got, c.want)
		}
	}
	if network("2001:db8::1:2:3:4") != network("2001:db8::9") || network("192.0.2.1") == network("192.0.2.2") {
		t.Error("IPv6 visitors count by /64, IPv4 visitors by address")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	now := time.Unix(1798000000, 0)
	a := newAttempts(3, time.Minute)
	for i := 0; i < maxAddresses+500; i++ {
		a.take(strconv.Itoa(i), now)
	}
	if len(a.counts) > maxAddresses {
		t.Fatalf("%d addresses kept", len(a.counts))
	}
	a.take("after", now.Add(2*time.Minute))
	if len(a.counts) != 1 {
		t.Fatalf("%d ended counts kept", len(a.counts)-1)
	}
}

func TestBadConfiguration(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"range":    func(c *Config) { c.XMLRPCAllow = []string{"192.0.2.0/33"} },
		"address":  func(c *Config) { c.LoginAllow = []string{"office"} },
		"proxy":    func(c *Config) { c.TrustedProxies = []string{"cloudflare"} },
		"attempts": func(c *Config) { c.LoginAttempts = -1 },
		"window":   func(c *Config) { c.LoginWindow = "ten minutes" },
		"short":    func(c *Config) { c.LoginWindow = "10ms" },
		"page":     func(c *Config) { c.ExtraLoginPaths = []string{"/"} },
	} {
		config := CreateConfig()
		change(config)
		if _, err := New(context.Background(), &site{}, config, "test"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func BenchmarkPage(b *testing.B) {
	guard, _ := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), CreateConfig(), "test")
	req := httptest.NewRequest(http.MethodGet, "/shop/some-product/?color=blue", nil)
	for i := 0; i < b.N; i++ {
		guard.ServeHTTP(httptest.NewRecorder(), req)
	}
}
