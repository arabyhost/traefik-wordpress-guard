package traefik_wordpress_guard

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

type ranges []*net.IPNet

func parseRanges(field string, values []string) (ranges, error) {
	var list ranges
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		text := value
		if ip := net.ParseIP(value); ip != nil {
			text = value + "/128"
			if ip.To4() != nil {
				text = ip.To4().String() + "/32"
			}
		}
		_, block, err := net.ParseCIDR(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an address or a range", field, value)
		}
		list = append(list, block)
	}
	return list, nil
}

func (r ranges) contain(address string) bool {
	ip := net.ParseIP(address)
	if ip == nil {
		return false
	}
	for _, block := range r {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

// client gives the visitor's address. X-Forwarded-For is read only when the
// request came from a trusted proxy, and from the right: the left side is
// whatever the visitor wrote.
func (g *Guard) client(req *http.Request) string {
	address := req.RemoteAddr
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	if len(g.proxies) == 0 || !g.proxies.contain(address) {
		return address
	}

	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if net.ParseIP(hop) == nil {
			break
		}
		address = hop
		if !g.proxies.contain(hop) {
			break
		}
	}
	return address
}

// network is what the count belongs to: an IPv4 address, or the /64 an IPv6
// visitor has to themselves.
func network(address string) string {
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() != nil {
		return address
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}
