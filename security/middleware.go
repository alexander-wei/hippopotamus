// Package security provides reusable request protection for Gin routes.
package security

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

const maxTrackedClients = 10000

// Config controls the per-client-IP request and authentication-failure limits.
type Config struct {
	RequestsPerSecond float64
	Burst             int
	MaxFailedAttempts int
	FailureWindow     time.Duration
	LockoutDuration   time.Duration
}

// DefaultConfig allows five immediate requests, then one request per second.
// An IP is locked out for 15 minutes after more than five failed requests
// within a 15-minute window.
func DefaultConfig() Config {
	return Config{
		RequestsPerSecond: 1,
		Burst:             5,
		MaxFailedAttempts: 5,
		FailureWindow:     15 * time.Minute,
		LockoutDuration:   15 * time.Minute,
	}
}

type clientState struct {
	limiter    *rate.Limiter
	failures   []time.Time
	lockedTill time.Time
	lastSeen   time.Time
}

// Protection tracks independent rate and failure limits by client IP.
type Protection struct {
	mu          sync.Mutex
	config      Config
	clients     map[string]*clientState
	nextCleanup time.Time
}

// NewProtection returns middleware state using config values, filling omitted
// values from DefaultConfig.
func NewProtection(config Config) *Protection {
	defaults := DefaultConfig()
	if config.RequestsPerSecond <= 0 {
		config.RequestsPerSecond = defaults.RequestsPerSecond
	}
	if config.Burst <= 0 {
		config.Burst = defaults.Burst
	}
	if config.MaxFailedAttempts <= 0 {
		config.MaxFailedAttempts = defaults.MaxFailedAttempts
	}
	if config.FailureWindow <= 0 {
		config.FailureWindow = defaults.FailureWindow
	}
	if config.LockoutDuration <= 0 {
		config.LockoutDuration = defaults.LockoutDuration
	}
	return &Protection{config: config, clients: make(map[string]*clientState)}
}

// Middleware rate-limits requests and rejects IPs locked out by repeated 401
// responses. Successful 2xx responses clear that IP's failure history.
func (p *Protection) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		if !p.allow(clientIP, time.Now()) {
			c.AbortWithStatus(http.StatusTooManyRequests)
			return
		}

		c.Next()
		switch status := c.Writer.Status(); {
		case status == http.StatusUnauthorized:
			p.recordFailure(clientIP, time.Now())
		case status >= http.StatusOK && status < http.StatusMultipleChoices:
			p.clearFailures(clientIP, time.Now())
		}
	}
}

func (p *Protection) allow(clientIP string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanup(now)

	state := p.clients[clientIP]
	if state == nil {
		if len(p.clients) >= maxTrackedClients {
			return false
		}
		state = &clientState{limiter: rate.NewLimiter(rate.Limit(p.config.RequestsPerSecond), p.config.Burst)}
		p.clients[clientIP] = state
	}
	state.lastSeen = now
	if state.lockedTill.After(now) {
		return false
	}
	if !state.lockedTill.IsZero() {
		state.lockedTill = time.Time{}
		state.failures = nil
	}
	return state.limiter.Allow()
}

func (p *Protection) recordFailure(clientIP string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	state := p.clients[clientIP]
	if state == nil {
		return
	}
	cutoff := now.Add(-p.config.FailureWindow)
	kept := state.failures[:0]
	for _, failure := range state.failures {
		if failure.After(cutoff) {
			kept = append(kept, failure)
		}
	}
	state.failures = append(kept, now)
	state.lastSeen = now
	if len(state.failures) > p.config.MaxFailedAttempts {
		state.lockedTill = now.Add(p.config.LockoutDuration)
	}
}

func (p *Protection) clearFailures(clientIP string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state := p.clients[clientIP]; state != nil {
		state.failures = nil
		state.lastSeen = now
	}
}

func (p *Protection) cleanup(now time.Time) {
	if now.Before(p.nextCleanup) {
		return
	}
	retention := p.config.FailureWindow
	if p.config.LockoutDuration > retention {
		retention = p.config.LockoutDuration
	}
	cutoff := now.Add(-retention)
	for clientIP, state := range p.clients {
		if state.lastSeen.Before(cutoff) && !state.lockedTill.After(now) {
			delete(p.clients, clientIP)
		}
	}
	p.nextCleanup = now.Add(time.Minute)
}
