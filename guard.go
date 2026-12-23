// Package traefik_wordpress_guard stops the requests that bots send to every
// WordPress site before they reach PHP.
package traefik_wordpress_guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

// Config is the plugin configuration.
type Config struct {
	// BlockXMLRPC closes xmlrpc.php, the old remote interface.
	BlockXMLRPC bool `json:"blockXmlrpc,omitempty"`
	// XMLRPCAllow are addresses or ranges that may still use xmlrpc.php.
	XMLRPCAllow []string `json:"xmlrpcAllow,omitempty"`
	// BlockUploadsPHP refuses PHP files inside wp-content/uploads.
	BlockUploadsPHP bool `json:"blockUploadsPhp,omitempty"`
	// BlockPrivateFiles refuses files that are never meant for visitors.
	BlockPrivateFiles bool `json:"blockPrivateFiles,omitempty"`
	// BlockUserLists refuses the requests that list usernames to signed-out visitors.
	BlockUserLists bool `json:"blockUserLists,omitempty"`
	// LoginAttempts is how many failed sign-ins one address may make in LoginWindow. 0 turns the limit off.
	LoginAttempts int `json:"loginAttempts,omitempty"`
	// LoginWindow is the time after which the count starts again, such as "10m".
	LoginWindow string `json:"loginWindow,omitempty"`
	// ExtraLoginPaths are other sign-in pages to count beside wp-login.php, such as "my-account" in WooCommerce.
	ExtraLoginPaths []string `json:"extraLoginPaths,omitempty"`
	// LoginAllow are addresses or ranges without a sign-in limit.
	LoginAllow []string `json:"loginAllow,omitempty"`
	// TrustedProxies are the proxies in front of Traefik whose X-Forwarded-For is believed.
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// ReportOnly lets every request pass and writes what would have been refused to the log.
	ReportOnly bool `json:"reportOnly,omitempty"`
	// Log writes each refused request to the log.
	Log bool `json:"log,omitempty"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		BlockXMLRPC:       true,
		BlockUploadsPHP:   true,
		BlockPrivateFiles: true,
		BlockUserLists:    true,
		LoginAttempts:     10,
		LoginWindow:       "10m",
	}
}

// Guard is the middleware.
type Guard struct {
	next        http.Handler
	name        string
	config      Config
	xmlrpcAllow ranges
	loginAllow  ranges
	proxies     ranges
	loginPaths  [][]string
	logins      *attempts
	now         func() time.Time
}

// New creates the middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	g := &Guard{next: next, name: name, config: *config, now: time.Now}

	var err error
	if g.xmlrpcAllow, err = parseRanges("xmlrpcAllow", config.XMLRPCAllow); err != nil {
		return nil, err
	}
	if g.loginAllow, err = parseRanges("loginAllow", config.LoginAllow); err != nil {
		return nil, err
	}
	if g.proxies, err = parseRanges("trustedProxies", config.TrustedProxies); err != nil {
		return nil, err
	}

	if config.LoginAttempts < 0 {
		return nil, errors.New("loginAttempts must be 0 or more")
	}
	if config.LoginAttempts > 0 {
		window, err := time.ParseDuration(config.LoginWindow)
		if err != nil || window < time.Second {
			return nil, fmt.Errorf("loginWindow must be a time such as 10m, not %q", config.LoginWindow)
		}
		g.logins = newAttempts(config.LoginAttempts, window)
		g.loginPaths = [][]string{{"wp-login.php"}}
		for _, extra := range config.ExtraLoginPaths {
			parts := segments(extra)
			if len(parts) == 0 {
				return nil, fmt.Errorf("extraLoginPaths: %q is not a page", extra)
			}
			g.loginPaths = append(g.loginPaths, parts)
		}
	}
	return g, nil
}

func (g *Guard) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	parts := segments(req.URL.Path)

	if reason := g.forbidden(req, parts); reason != "" {
		g.report(req, reason)
		if !g.config.ReportOnly {
			http.Error(rw, "Forbidden", http.StatusForbidden)
			return
		}
	}

	if g.logins != nil && req.Method == http.MethodPost && g.isLogin(parts) {
		g.login(rw, req)
		return
	}
	g.next.ServeHTTP(rw, req)
}

func (g *Guard) isLogin(parts []string) bool {
	for _, page := range g.loginPaths {
		for i := 0; i+len(page) <= len(parts); i++ {
			if strings.Join(parts[i:i+len(page)], "/") == strings.Join(page, "/") {
				return true
			}
		}
	}
	return false
}

// forbidden gives the reason a request is refused, or nothing.
func (g *Guard) forbidden(req *http.Request, parts []string) string {
	if g.config.BlockXMLRPC && has(parts, "xmlrpc.php") && !g.xmlrpcAllow.contain(g.client(req)) {
		return "xmlrpc.php"
	}
	if g.config.BlockUploadsPHP && phpInUploads(parts) {
		return "PHP file in uploads"
	}
	if g.config.BlockPrivateFiles && private(parts) {
		return "private file"
	}
	if g.config.BlockUserLists && listsUsers(req, parts) {
		return "list of users"
	}
	return ""
}

// segments reads a path the way a web server does: "//" and "/./" are nothing,
// ".." goes up, and the case of the letters does not matter.
func segments(target string) []string {
	target = strings.ReplaceAll(target, "\\", "/")
	target = strings.Trim(path.Clean("/"+target), "/")
	if target == "" {
		return nil
	}
	parts := strings.Split(strings.ToLower(target), "/")
	for i, part := range parts {
		parts[i] = strings.TrimRight(part, " .\x00")
	}
	return parts
}

// has looks at every part, because PHP also runs xmlrpc.php for /xmlrpc.php/anything.
func has(parts []string, name string) bool {
	for _, part := range parts {
		if part == name {
			return true
		}
	}
	return false
}

func phpInUploads(parts []string) bool {
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] != "wp-content" || parts[i+1] != "uploads" {
			continue
		}
		for _, part := range parts[i+2:] {
			if runsAsPHP(part) {
				return true
			}
		}
	}
	return false
}

func runsAsPHP(name string) bool {
	switch path.Ext(name) {
	case ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phps", ".phar":
		return true
	}
	return false
}

func private(parts []string) bool {
	for i, part := range parts {
		// .env, .git, .htaccess, .user.ini, .wp-config.php.swp … but .well-known is public by design.
		if strings.HasPrefix(part, ".") && !(i == 0 && part == ".well-known") {
			return true
		}
		if configCopy(part) {
			return true
		}
	}
	if len(parts) == 0 {
		return false
	}

	last := parts[len(parts)-1]
	if last == "debug.log" && has(parts, "wp-content") {
		return true
	}
	for _, end := range []string{".sql", ".sql.gz", ".sql.zip", ".sql.bz2", ".sql.xz", ".sql.tar.gz"} {
		if strings.HasSuffix(last, end) {
			return true
		}
	}
	return false
}

// configCopy finds wp-config.php and every copy of it: wp-config.php.bak,
// wp-config.old, wp-config.php~. A post named "wp-config-explained" is not one.
func configCopy(name string) bool {
	if !strings.HasPrefix(name, "wp-config") || strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".htm") {
		return false
	}
	return strings.ContainsAny(name, ".~")
}

func listsUsers(req *http.Request, parts []string) bool {
	query := req.URL.Query()

	rest := ""
	for i, part := range parts {
		if part == "wp-json" {
			rest = strings.Join(parts[i+1:], "/")
			break
		}
	}
	if route := query.Get("rest_route"); route != "" {
		rest = strings.Join(segments(route), "/")
	}
	users := rest == "wp/v2/users" || strings.HasPrefix(rest, "wp/v2/users/")

	author := false
	if !has(parts, "wp-admin") {
		for _, value := range authors(query) {
			author = author || isNumber(value)
		}
	}
	return (users || author) && !signedIn(req)
}

// authors collects ?author=1 and ?author[]=1, which PHP reads as the same field.
func authors(query url.Values) []string {
	var values []string
	for name, list := range query {
		if name == "author" || strings.HasPrefix(name, "author[") {
			values = append(values, list...)
		}
	}
	return values
}

func isNumber(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	for _, letter := range value {
		if letter < '0' || letter > '9' {
			return false
		}
	}
	return true
}

// signedIn only decides whether WordPress itself is asked. It is not a proof:
// WordPress checks the cookie or the application password after this.
func signedIn(req *http.Request) bool {
	if req.Header.Get("Authorization") != "" {
		return true
	}
	for _, cookie := range req.Cookies() {
		if strings.HasPrefix(cookie.Name, "wordpress_logged_in_") {
			return true
		}
	}
	return false
}

func (g *Guard) report(req *http.Request, reason string) {
	if !g.config.Log && !g.config.ReportOnly {
		return
	}
	word := "refused"
	if g.config.ReportOnly {
		word = "would refuse"
	}
	_, _ = os.Stdout.WriteString(fmt.Sprintf("[%s] %s %s %q from %s: %s\n", g.name, word, req.Method, req.URL.Path, g.client(req), reason))
}
