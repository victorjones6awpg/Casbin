package main

import (
	"sync"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/persist"
)

// CachedEnforcer wraps casbin.Enforcer to provide a cached authorization decision.
type CachedEnforcer struct {
	*casbin.Enforcer
	cache map[string]bool
	mu    sync.RWMutex
}

// NewCachedEnforcer creates a new CachedEnforcer.
func NewCachedEnforcer(e *casbin.Enforcer) *CachedEnforcer {
	return &CachedEnforcer{
		Enforcer: e,
		cache:    make(map[string]bool),
	}
}

// Enforce evaluates the policy and caches the result.
func (c *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	key := ""
	for _, val := range rvals {
		if s, ok := val.(string); ok {
			key += s + "|"
		}
	}

	c.mu.RLock()
	if res, ok := c.cache[key]; ok {
		c.mu.RUnlock()
		return res, nil
	}
	c.mu.RUnlock()

	res, err := c.Enforcer.Enforce(rvals...)
	if err != nil {
		return false, err
	}

	c.mu.Lock()
	c.cache[key] = res
	c.mu.Unlock()

	return res, nil
}

// InvalidateCache clears the cache.
func (c *CachedEnforcer) InvalidateCache() {
	c.mu.Lock()
	c.cache = make(map[string]bool)
	c.mu.Unlock()
}

// AddPolicy adds a policy and invalidates the cache.
func (c *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	res, err := c.Enforcer.AddPolicy(params...)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// AddPolicies adds policies and invalidates the cache.
func (c *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	res, err := c.Enforcer.AddPolicies(rules)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// RemovePolicy removes a policy and invalidates the cache.
func (c *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	res, err := c.Enforcer.RemovePolicy(params...)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// RemovePolicies removes policies and invalidates the cache.
func (c *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	res, err := c.Enforcer.RemovePolicies(rules)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// UpdatePolicy updates a policy and invalidates the cache.
func (c *CachedEnforcer) UpdatePolicy(oldPolicy []string, newPolicy []string) (bool, error) {
	res, err := c.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// UpdatePolicies updates policies and invalidates the cache.
func (c *CachedEnforcer) UpdatePolicies(oldPolicies [][]string, newPolicies [][]string) (bool, error) {
	res, err := c.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// RemoveFilteredPolicy removes filtered policies and invalidates the cache.
func (c *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	res, err := c.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
	if err == nil && res {
		c.InvalidateCache()
	}
	return res, err
}

// LoadPolicy reloads the policy from adapter and invalidates the cache.
func (c *CachedEnforcer) LoadPolicy() error {
	err := c.Enforcer.LoadPolicy()
	if err == nil {
		c.InvalidateCache()
	}
	return err
}

// SetWatcher sets a watcher and ensures cache is invalidated on updates.
func (c *CachedEnforcer) SetWatcher(watcher persist.Watcher) error {
	err := c.Enforcer.SetWatcher(watcher)
	if err == nil && watcher != nil {
		watcher.SetUpdateCallback(func(s string) {
			c.InvalidateCache()
		})
	}
	return err
}
