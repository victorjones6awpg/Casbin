package main

import "sync"

// Enforcer is a mock of the standard Enforcer
type Enforcer struct {
	enableCache bool
}

// AddPolicy adds a policy rule
func (e *Enforcer) AddPolicy() {
}

// RemovePolicy removes a policy rule
func (e *Enforcer) RemovePolicy() {
}

// UpdatePolicy updates a policy rule
func (e *Enforcer) UpdatePolicy() {
}

// CachedEnforcer wraps the standard Enforcer with caching
type CachedEnforcer struct {
	*Enforcer
	m     sync.RWMutex
	cache map[string]bool
}

// NewCachedEnforcer creates a new CachedEnforcer
func NewCachedEnforcer() *CachedEnforcer {
	return &CachedEnforcer{
		Enforcer: &Enforcer{},
		cache:    make(map[string]bool),
	}
}

// InvalidateCache clears the decision cache
func (e *CachedEnforcer) InvalidateCache() {
	e.m.Lock()
	defer e.m.Unlock()
	e.cache = make(map[string]bool)
}

// Enforce evaluates a request and caches the result
func (e *CachedEnforcer) Enforce(request string, defaultDecision bool) bool {
	e.m.RLock()
	if decision, ok := e.cache[request]; ok {
		e.m.RUnlock()
		return decision
	}
	e.m.RUnlock()

	e.m.Lock()
	defer e.m.Unlock()
	// simulate evaluation
	e.cache[request] = defaultDecision
	return defaultDecision
}

// AddPolicy adds a policy rule and invalidates the cache
func (e *CachedEnforcer) AddPolicy() {
	e.Enforcer.AddPolicy()
	e.InvalidateCache()
}

// RemovePolicy removes a policy rule and invalidates the cache
func (e *CachedEnforcer) RemovePolicy() {
	e.Enforcer.RemovePolicy()
	e.InvalidateCache()
}

// UpdatePolicy updates a policy rule and invalidates the cache
func (e *CachedEnforcer) UpdatePolicy() {
	e.Enforcer.UpdatePolicy()
	e.InvalidateCache()
}