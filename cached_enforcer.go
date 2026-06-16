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

	"github.com/casbin/casbin/v2/util"
)

// CachedEnforcer wraps Enforcer and uses a cache to speed up enforcement.
type CachedEnforcer struct {
	*Enforcer
	expireTime  time.Duration
	cache       sync.Map
	enableCache bool
	locker      *sync.RWMutex
}

type CacheableParam struct {
	requestToKey func(params ...interface{}) (string, bool)
}

// NewCachedEnforcer creates a cached enforcer via file or DB.
func NewCachedEnforcer(params ...interface{}) (*CachedEnforcer, error) {
	e := &CachedEnforcer{}
	var err error
	e.Enforcer, err = NewEnforcer(params...)
	if err != nil {
		return nil, err
	}

	e.enableCache = true
	e.locker = new(sync.RWMutex)
	return e, nil
}

// SetExpireTime sets the expire time for a cache entry (default: no expiration).
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.expireTime = expireTime
}

// EnableCache toggles the enforcement cache. When disabled, every Enforce call
// goes directly to the underlying enforcer.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	e.locker.Lock()
	e.enableCache = enableCache
	e.locker.Unlock()
}

type cachedResult struct {
	res        bool
	err        error
	expireTime time.Time
}

// Enforce decides whether a "subject" can access a "object" with the operation
// "action", input parameters are usually: (sub, obj, act).
// return judge result with reason
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if !e.enableCache {
		return e.Enforcer.Enforce(rvals...)
	}

	key, ok := e.getKey(rvals...)
	if !ok {
		return e.Enforcer.Enforce(rvals...)
	}

	if val, err := e.getCachedResult(key); err == nil {
		return val, nil
	} else if err != util.ErrNoCache {
		return false, err
	}

	result, err := e.Enforcer.Enforce(rvals...)

	e.setCachedResult(key, result, err)
	return result, err
}

func (e *CachedEnforcer) getCachedResult(key string) (bool, error) {
	value, ok := e.cache.Load(key)
	if !ok {
		return false, util.ErrNoCache
	}

	cachedResult, ok := value.(cachedResult)
	if !ok {
		return false, util.ErrNoCache
	}

	if e.expireTime != 0 {
		if time.Now().After(cachedResult.expireTime) {
			e.cache.Delete(key)
			return false, util.ErrNoCache
		}
	}

	return cachedResult.res, cachedResult.err
}

func (e *CachedEnforcer) getKey(rvals ...interface{}) (string, bool) {
	key := ""
	for _, rval := range rvals {
		if val, ok := rval.(string); ok {
			key += val + "$$"
		} else {
			return "", false
		}
	}
	return key, true
}

func (e *CachedEnforcer) setCachedResult(key string, res bool, err error) {
	var cache cachedResult
	if e.expireTime != 0 {
		cache = cachedResult{
			res:        res,
			err:        err,
			expireTime: time.Now().Add(e.expireTime),
		}
	} else {
		cache = cachedResult{
			res: res,
			err: err,
		}
	}
	e.cache.Store(key, cache)
}

// InvalidateCache clears all cached decisions. It should be called after any
// policy mutation to avoid stale authorization decisions.
func (e *CachedEnforcer) InvalidateCache() {
	e.cache.Range(func(key, _ interface{}) bool {
		e.cache.Delete(key)
		return true
	})
}

// LoadPolicy reloads the policy from the storage adapter and invalidates the cache.
func (e *CachedEnforcer) LoadPolicy() error {
	err := e.Enforcer.LoadPolicy()
	if err == nil {
		e.InvalidateCache()
	}
	return err
}

// SavePolicy saves the current policy to the storage adapter and invalidates the cache.
func (e *CachedEnforcer) SavePolicy() error {
	err := e.Enforcer.SavePolicy()
	if err == nil {
		e.InvalidateCache()
	}
	return err
}

// AddPolicy adds an authorization rule to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddPolicy(params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddPolicies adds authorization rules to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddPolicies(rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemovePolicy removes an authorization rule from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemovePolicy(params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemovePolicies removes authorization rules from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemovePolicies(rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveFilteredPolicy removes an authorization rule from the current policy,
// field filters can be specified, and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddNamedPolicy adds an authorization rule to the current named policy and invalidates the cache.
func (e *CachedEnforcer) AddNamedPolicy(ptype string, params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddNamedPolicy(ptype, params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddNamedPolicies adds authorization rules to the current named policy and invalidates the cache.
func (e *CachedEnforcer) AddNamedPolicies(ptype string, rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddNamedPolicies(ptype, rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveNamedPolicy removes an authorization rule from the current named policy and invalidates the cache.
func (e *CachedEnforcer) RemoveNamedPolicy(ptype string, params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemoveNamedPolicy(ptype, params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveNamedPolicies removes authorization rules from the current named policy and invalidates the cache.
func (e *CachedEnforcer) RemoveNamedPolicies(ptype string, rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemoveNamedPolicies(ptype, rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveFilteredNamedPolicy removes an authorization rule from the current named policy,
// field filters can be specified, and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredNamedPolicy(ptype string, fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredNamedPolicy(ptype, fieldIndex, fieldValues...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddGroupingPolicy adds a role inheritance rule to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddGroupingPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddGroupingPolicy(params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddGroupingPolicies adds role inheritance rules to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddGroupingPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddGroupingPolicies(rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveGroupingPolicy removes a role inheritance rule from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemoveGroupingPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemoveGroupingPolicy(params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveGroupingPolicies removes role inheritance rules from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemoveGroupingPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemoveGroupingPolicies(rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveFilteredGroupingPolicy removes a role inheritance rule from the current policy,
// field filters can be specified, and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredGroupingPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredGroupingPolicy(fieldIndex, fieldValues...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddNamedGroupingPolicy adds a named role inheritance rule to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddNamedGroupingPolicy(ptype string, params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddNamedGroupingPolicy(ptype, params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// AddNamedGroupingPolicies adds named role inheritance rules to the current policy and invalidates the cache.
func (e *CachedEnforcer) AddNamedGroupingPolicies(ptype string, rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddNamedGroupingPolicies(ptype, rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveNamedGroupingPolicy removes a named role inheritance rule from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemoveNamedGroupingPolicy(ptype string, params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemoveNamedGroupingPolicy(ptype, params...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveNamedGroupingPolicies removes named role inheritance rules from the current policy and invalidates the cache.
func (e *CachedEnforcer) RemoveNamedGroupingPolicies(ptype string, rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemoveNamedGroupingPolicies(ptype, rules)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}

// RemoveFilteredNamedGroupingPolicy removes a named role inheritance rule from the current policy,
// field filters can be specified, and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredNamedGroupingPolicy(ptype string, fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredNamedGroupingPolicy(ptype, fieldIndex, fieldValues...)
	if err == nil {
		e.InvalidateCache()
	}
	return result, err
}
