// Package security provides reusable request protection for Gin routes.
package security

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

const maxTrackedKeys = 10000

// Config controls request and authentication-failure limits for each key.
type Config struct {
	RequestsPerSecond float64
	Burst             int
	MaxFailedAttempts int
	FailureWindow     time.Duration
	LockoutDuration   time.Duration
}

// DefaultConfig allows five immediate requests, then one request per second.
// A key is locked out for 15 minutes after more than five failed requests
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

type keyState struct {
	limiter    *rate.Limiter
	failures   []time.Time
	lockedTill time.Time
	lastSeen   time.Time
}

// Protection tracks independent rate and failure limits by key.
type Protection struct {
	mu          sync.Mutex
	config      Config
	states      map[string]*keyState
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
	return &Protection{config: config, states: make(map[string]*keyState)}
}

// Middleware rate-limits by client IP and rejects IPs locked out by repeated
// 401 responses. Successful 2xx responses clear that IP's failure history.
func (p *Protection) Middleware() gin.HandlerFunc {
	return p.MiddlewareWithKey(func(c *gin.Context) string {
		return "ip:" + c.ClientIP()
	})
}

// MiddlewareWithKey rate-limits and tracks failures under the caller-selected
// identity key (for example, a client IP or stable target/session ID, never a
// submitted secret). Successful 2xx responses clear that key's failure
// history. Callers sharing one Protection should namespace their keys.
func (p *Protection) MiddlewareWithKey(keyForRequest func(*gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := keyForRequest(c)
		if key == "" {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		if !p.allow(key, time.Now()) {
			c.AbortWithStatus(http.StatusTooManyRequests)
			return
		}

		c.Next()
		switch status := c.Writer.Status(); {
		case status == http.StatusUnauthorized:
			p.recordFailure(key, time.Now())
		case status >= http.StatusOK && status < http.StatusMultipleChoices:
			p.clearFailures(key, time.Now())
		}
	}
}

func (p *Protection) allow(key string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanup(now)

	state := p.states[key]
	if state == nil {
		if len(p.states) >= maxTrackedKeys {
			return false
		}
		state = &keyState{limiter: rate.NewLimiter(rate.Limit(p.config.RequestsPerSecond), p.config.Burst)}
		p.states[key] = state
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

func (p *Protection) recordFailure(key string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	state := p.states[key]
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

func (p *Protection) clearFailures(key string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state := p.states[key]; state != nil {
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
	for key, state := range p.states {
		if state.lastSeen.Before(cutoff) && !state.lockedTill.After(now) {
			delete(p.states, key)
		}
	}
	p.nextCleanup = now.Add(time.Minute)
}
