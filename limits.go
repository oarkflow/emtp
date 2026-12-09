package emtp

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// RateLimits are fixed-window ingress quotas (requests per minute). Zero fields
// use defaults. A bounded map never evicts a live window to admit a new attacker.
type RateLimits struct{ HelloPerIP, RecordPerIP, HelloGlobal, RecordGlobal, MaxClients int }
type quota struct {
	minute        int64
	hello, record int
}
type limiter struct {
	mu      sync.Mutex
	cfg     RateLimits
	global  quota
	clients map[netip.Addr]quota
}

func newLimiter(c RateLimits) (*limiter, error) {
	vals := []*int{&c.HelloPerIP, &c.RecordPerIP, &c.HelloGlobal, &c.RecordGlobal, &c.MaxClients}
	defaults := []int{60, 600, 1200, 12000, 16384}
	for i, p := range vals {
		if *p == 0 {
			*p = defaults[i]
		}
		if *p < 1 || *p > 1000000 {
			return nil, errors.New("rate limit out of range")
		}
	}
	return &limiter{cfg: c, clients: make(map[netip.Addr]quota)}, nil
}
func (l *limiter) allow(ip netip.Addr, hello bool, now time.Time) bool {
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	minute := now.Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.global.minute != minute {
		l.global = quota{minute: minute}
		clear(l.clients)
	}
	q, ok := l.clients[ip]
	if !ok && len(l.clients) >= l.cfg.MaxClients {
		return false
	}
	if hello {
		if l.global.hello >= l.cfg.HelloGlobal || q.hello >= l.cfg.HelloPerIP {
			return false
		}
		l.global.hello++
		q.hello++
	} else {
		if l.global.record >= l.cfg.RecordGlobal || q.record >= l.cfg.RecordPerIP {
			return false
		}
		l.global.record++
		q.record++
	}
	q.minute = minute
	l.clients[ip] = q
	return true
}
