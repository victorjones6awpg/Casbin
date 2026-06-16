// Copyright 2018 The casbin Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package casbin

import (
	"sync"
	"time"

	"github.com/casbin/casbin/v2/persist"
)

// CachedEnforcer wraps Enforcer and provides decision caching.
type CachedEnforcer struct {
	*Enforcer
	expireTime  time.Duration
	cache       map[string]cachedDecision
	lock        sync.RWMutex
	enableCache bool
}

type cachedDecision struct {
	res       bool
	expiresAt time.Time
}

// NewCachedEnforcer creates a CachedEnforcer via file or DB.
func NewCachedEnforcer(params ...interface{}) (*CachedEnforcer, error) {
	e := &CachedEnforcer{}
	var err error
	e.Enforcer, err = NewEnforcer(params...)
	if err != nil {
		return nil, err
	}

	e.enableCache = true
	e.cache = make(map[string]cachedDecision)
	e.expireTime = 0
	return e, nil
}

// EnableCache determines whether to enable cache on Enforce(). When enableCache is enabled,
// cached result will be returned for Enforce() given the same inputs for the same policy until
// the policy is changed. Default value is true.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	e.lock.Lock()
	e.enableCache = enableCache
	e.lock.Unlock()
}

// SetExpireTime sets the expiration time for cache entries.
// A value of 0 means entries never expire.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.lock.Lock()
	e.expireTime = expireTime
	e.lock.Unlock()
}

// InvalidateCache clears all cached authorization decisions.
func (e *CachedEnforcer) InvalidateCache() {
	e.lock.Lock()
	e.cache = make(map[string]cachedDecision)
	e.lock.Unlock()
}

// Enforce decides whether a "subject" can access a "object" with the operation "action",
// input parameters are usually: (sub, obj, act).
// return judge result with reason
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if !e.enableCache {
		return e.Enforcer.Enforce(rvals...)
	}

	key := buildCacheKey(rvals...)

	e.lock.RLock()
	decision, ok := e.cache[key]
	e.lock.RUnlock()

	if ok {
		if e.expireTime == 0 || time.Now().Before(decision.expiresAt) {
			return decision.res, nil
		}
		// Entry expired, remove it
		e.lock.Lock()
		delete(e.cache, key)
		e.lock.Unlock()
	}

	res, err := e.Enforcer.Enforce(rvals...)
	if err != nil {
		return false, err
	}

	e.lock.Lock()
	var expiresAt time.Time
	if e.expireTime != 0 {
		expiresAt = time.Now().Add(e.expireTime)
	}
	e.cache[key] = cachedDecision{res: res, expiresAt: expiresAt}
	e.lock.Unlock()

	return res, nil
}

// EnforceWithContext calls Enforce with a context (retained for compatibility).
func (e *CachedEnforcer) EnforceWithContext(rvals ...interface{}) (bool, error) {
	return e.Enforce(rvals...)
}

// buildCacheKey creates a string key from the enforcement inputs.
func buildCacheKey(rvals ...interface{}) string {
	key := ""
	for i, rval := range rvals {
		if i > 0 {
			key += "$$"
		}
		key += toString(rval)
	}
	return key
}

func toString(v interface{}) string {
	if v == nil {
		return "<nil>"
	}
	switch val := v.(type) {
	case string:
		return val
	default:
		return fmt.Sprintf("%v", val)
	}
}

// ---- Policy mutation overrides that invalidate the cache ----

// LoadPolicy overrides Enforcer.LoadPolicy to invalidate cache after reload.
func (e *CachedEnforcer) LoadPolicy() error {
	err := e.Enforcer.LoadPolicy()
	if err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// LoadFilteredPolicy overrides Enforcer.LoadFilteredPolicy to invalidate cache.
func (e *CachedEnforcer) LoadFilteredPolicy(filter interface{}) error {
	err := e.Enforcer.LoadFilteredPolicy(filter)
	if err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// SavePolicy overrides Enforcer.SavePolicy to invalidate cache after save.
func (e *CachedEnforcer) SavePolicy() error {
	err := e.Enforcer.SavePolicy()
	if err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// AddPolicy overrides Enforcer.AddPolicy to invalidate cache.
func (e *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddPolicy(params...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// AddPolicies overrides Enforcer.AddPolicies to invalidate cache.
func (e *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddPolicies(rules)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemovePolicy overrides Enforcer.RemovePolicy to invalidate cache.
func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemovePolicy(params...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemovePolicies overrides Enforcer.RemovePolicies to invalidate cache.
func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemovePolicies(rules)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemoveFilteredPolicy overrides Enforcer.RemoveFilteredPolicy to invalidate cache.
func (e *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// UpdatePolicy overrides Enforcer.UpdatePolicy to invalidate cache.
func (e *CachedEnforcer) UpdatePolicy(oldPolicy []string, newPolicy []string) (bool, error) {
	result, err := e.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// UpdatePolicies overrides Enforcer.UpdatePolicies to invalidate cache.
func (e *CachedEnforcer) UpdatePolicies(oldPolices [][]string, newPolicies [][]string) (bool, error) {
	result, err := e.Enforcer.UpdatePolicies(oldPolices, newPolicies)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// AddGroupingPolicy overrides Enforcer.AddGroupingPolicy to invalidate cache.
func (e *CachedEnforcer) AddGroupingPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddGroupingPolicy(params...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// AddGroupingPolicies overrides Enforcer.AddGroupingPolicies to invalidate cache.
func (e *CachedEnforcer) AddGroupingPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddGroupingPolicies(rules)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemoveGroupingPolicy overrides Enforcer.RemoveGroupingPolicy to invalidate cache.
func (e *CachedEnforcer) RemoveGroupingPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemoveGroupingPolicy(params...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemoveGroupingPolicies overrides Enforcer.RemoveGroupingPolicies to invalidate cache.
func (e *CachedEnforcer) RemoveGroupingPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemoveGroupingPolicies(rules)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// RemoveFilteredGroupingPolicy overrides Enforcer.RemoveFilteredGroupingPolicy to invalidate cache.
func (e *CachedEnforcer) RemoveFilteredGroupingPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredGroupingPolicy(fieldIndex, fieldValues...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// UpdateGroupingPolicy overrides Enforcer.UpdateGroupingPolicy to invalidate cache.
func (e *CachedEnforcer) UpdateGroupingPolicy(oldRule []string, newRule []string) (bool, error) {
	result, err := e.Enforcer.UpdateGroupingPolicy(oldRule, newRule)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// UpdateGroupingPolicies overrides Enforcer.UpdateGroupingPolicies to invalidate cache.
func (e *CachedEnforcer) UpdateGroupingPolicies(oldRules [][]string, newRules [][]string) (bool, error) {
	result, err := e.Enforcer.UpdateGroupingPolicies(oldRules, newRules)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// SetWatcher overrides Enforcer.SetWatcher so that watcher-triggered updates
// also invalidate the cache.
func (e *CachedEnforcer) SetWatcher(watcher persist.Watcher) error {
	// Wrap the watcher callback to also invalidate our cache.
	watcher.SetUpdateCallback(func(string) {
		_ = e.Enforcer.LoadPolicy()
		e.InvalidateCache()
	})
	return e.Enforcer.SetWatcher(watcher)
}
