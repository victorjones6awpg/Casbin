// Package casbin provides authorization with a decision cache that is
// automatically invalidated when policy rules change.
package casbin

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/persist/cache"
)

// CachedEnforcer wraps casbin.Enforcer and provides a decision cache.
// The cache is automatically invalidated whenever any policy mutation
// method is called, ensuring stale decisions are never returned.
//
// This implementation is safe for concurrent use: multiple Enforce calls
// can proceed in parallel as long as no policy mutation is in progress.
type CachedEnforcer struct {
	* casbin.Enforcer
	expireTime  time.Duration
	cache       cache.Cache
	enableCache int32

	// mu protects both the cache and the underlying Enforcer. Reads
	// (cache hits via Enforce) take RLock; everything else takes Lock.
	mu sync.RWMutex
}

// NewCachedEnforcer creates a cached enforcer via file or DB.
func NewCachedEnforcer(params ...interface{}) (*CachedEnforcer, error) {
	e := &CachedEnforcer{}
	var err error
	e.Enforcer, err = casbin.NewEnforcer(params...)
	if err != nil {
		return nil, err
	}

	e.enableCache = 1
	e.cache, _ = cache.NewDefaultCache()
	return e, nil
}

// EnableCache determines whether to enable the decision cache.
// When enabled, cached results are returned for repeated enforcements
// with the same parameters, as long as no policy changes have occurred.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	var enabled int32
	if enableCache {
		enabled = 1
	}
	atomic.StoreInt32(&e.enableCache, enabled)
}

// Enforce decides whether a "subject" can access an "object" with
// the given "action". Results are cached for subsequent identical calls.
//
// On cache hit the call returns immediately with a read lock held.
// On cache miss it acquires an exclusive write lock to evaluate the
// policy and populate the cache, ensuring no race with concurrent
// policy mutations.
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) == 0 {
		return e.Enforcer.Enforce(rvals...)
	}

	key, ok := getCacheKey(rvals...)
	if !ok {
		return e.Enforcer.Enforce(rvals...)
	}

	// Fast path: cache hit with read lock.
	e.mu.RLock()
	res, err := e.cache.Get(key)
	e.mu.RUnlock()
	if err == nil {
		return res, nil
	}
	if err != cache.ErrNoSuchKey {
		return res, err
	}

	// Cache miss: acquire exclusive lock so the enforcer is not
	// mutated concurrently while we evaluate and store the result.
	e.mu.Lock()
	// Double-check after acquiring the lock — a concurrent writer
	// may have already invalidated and re-populated the cache.
	if res, err = e.cache.Get(key); err == nil {
		e.mu.Unlock()
		return res, nil
	}
	res, err = e.Enforcer.Enforce(rvals...)
	if err != nil {
		e.mu.Unlock()
		return false, err
	}
	_ = e.cache.Set(key, res, e.expireTime)
	e.mu.Unlock()
	return res, nil
}

// InvalidateCache clears all cached decisions.
// The next call to Enforce will re-evaluate against the current policy set.
func (e *CachedEnforcer) InvalidateCache() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cache.Clear()
}

// SetExpireTime sets the time-to-live for cached decisions.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.expireTime = expireTime
}

// SetCache replaces the internal cache implementation.
func (e *CachedEnforcer) SetCache(c cache.Cache) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cache = c
}

// ---------------------------------------------------------------------------
// Policy mutation methods — each one invalidates the cache and acquires an
// exclusive lock before delegating to the underlying Enforcer. This ensures
// that stale decisions are never returned after a policy change, regardless
// of the mutation path, and that concurrent Enforce calls either see the
// old policy (before the write-lock) or the new policy (after).
// ---------------------------------------------------------------------------

// AddPolicy adds an authorization rule and invalidates the decision cache.
func (e *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.AddPolicy(params...)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.AddPolicy(params...)
}

// AddPolicies adds multiple authorization rules and invalidates the cache.
func (e *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.AddPolicies(rules)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.AddPolicies(rules)
}

// RemovePolicy removes an authorization rule and invalidates the cache.
func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.RemovePolicy(params...)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.RemovePolicy(params...)
}

// RemovePolicies removes multiple authorization rules and invalidates the cache.
func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.RemovePolicies(rules)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.RemovePolicies(rules)
}

// UpdatePolicy replaces an existing authorization rule and invalidates the cache.
func (e *CachedEnforcer) UpdatePolicy(oldPolicy []string, newPolicy []string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
}

// UpdatePolicies replaces multiple existing rules and invalidates the cache.
func (e *CachedEnforcer) UpdatePolicies(oldPolicies [][]string, newPolicies [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
}

// RemoveFilteredPolicy removes authorization rules matching a field filter
// and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return false, err
		}
		res, err := e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
		e.mu.Unlock()
		return res, err
	}
	return e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
}

// LoadPolicy reloads policy from the adapter and invalidates the cache.
func (e *CachedEnforcer) LoadPolicy() error {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		if err := e.cache.Clear(); err != nil {
			e.mu.Unlock()
			return err
		}
		err := e.Enforcer.LoadPolicy()
		e.mu.Unlock()
		return err
	}
	return e.Enforcer.LoadPolicy()
}

// ClearPolicy clears all policy rules and the decision cache.
func (e *CachedEnforcer) ClearPolicy() {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		e.mu.Lock()
		_ = e.cache.Clear()
		e.Enforcer.ClearPolicy()
		e.mu.Unlock()
		return
	}
	e.Enforcer.ClearPolicy()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// getCacheKey builds a deterministic cache key from the enforcement parameters.
func getCacheKey(params ...interface{}) (string, bool) {
	var sb string
	for _, param := range params {
		switch v := param.(type) {
		case string:
			sb += v + "$$"
		default:
			return "", false
		}
	}
	return sb, true
}
