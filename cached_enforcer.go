// Copyright 2021 The casbin Authors. All Rights Reserved.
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

// CachedEnforcer wraps Enforcer and provides per-request caching of
// authorization decisions.  Any policy-mutation method invalidates the
// entire cache so that stale decisions are never returned.
type CachedEnforcer struct {
	*Enforcer
	expireTime  time.Duration
	cache       map[string]cachedDecision
	cacheMutex  sync.RWMutex
	enableCache bool
}

type cachedDecision struct {
	res        bool
	expireTime time.Time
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
	e.cache = make(map[string]cachedDecision)
	e.expireTime = 0
	return e, nil
}

// EnableCache determines whether to enable cache on Enforce(). When enableCache is enabled,
// cached result will be returned for previous decisions with the same request.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	e.cacheMutex.Lock()
	e.enableCache = enableCache
	e.cacheMutex.Unlock()
}

// Enforce decides whether a "subject" can access a "object" with the operation "action",
// input parameters are usually: (sub, obj, act).
// return judge result with reason
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if !e.enableCache {
		return e.Enforcer.Enforce(rvals...)
	}

	key, ok := util.JoinSlice(",", rvals...)
	if !ok {
		return e.Enforcer.Enforce(rvals...)
	}

	e.cacheMutex.RLock()
	if res, ok := e.cache[key]; ok {
		if e.expireTime == 0 || res.expireTime.After(time.Now()) {
			e.cacheMutex.RUnlock()
			return res.res, nil
		}
	}
	e.cacheMutex.RUnlock()

	res, err := e.Enforcer.Enforce(rvals...)
	if err != nil {
		return false, err
	}

	e.cacheMutex.Lock()
	var expireTime time.Time
	if e.expireTime != 0 {
		expireTime = time.Now().Add(e.expireTime)
	}
	e.cache[key] = cachedDecision{res: res, expireTime: expireTime}
	e.cacheMutex.Unlock()

	return res, nil
}

// InvalidateCache clears all cached authorization decisions.
// It is automatically called after any policy mutation.
func (e *CachedEnforcer) InvalidateCache() {
	e.cacheMutex.Lock()
	e.cache = make(map[string]cachedDecision)
	e.cacheMutex.Unlock()
}

// SetExpireTime sets the expire time for cache.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.cacheMutex.Lock()
	e.expireTime = expireTime
	e.cacheMutex.Unlock()
}

// ---- Policy mutation methods — all invalidate the cache on success ----

// LoadPolicy reloads the policy from the adapter and invalidates the cache.
func (e *CachedEnforcer) LoadPolicy() error {
	if err := e.Enforcer.LoadPolicy(); err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// SavePolicy saves the current policy to the adapter.
// Cache is invalidated as a precaution.
func (e *CachedEnforcer) SavePolicy() error {
	if err := e.Enforcer.SavePolicy(); err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// AddPolicy adds an authorization rule to the current policy.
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

// AddPolicies adds authorization rules to the current policy.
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

// RemovePolicy removes an authorization rule from the current policy.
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

// RemovePolicies removes authorization rules from the current policy.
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

// RemoveFilteredPolicy removes an authorization rule from the current policy,
// field filters can be specified.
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

// UpdatePolicy updates an authorization rule from the current policy.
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

// UpdatePolicies updates authorization rules from the current policies.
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

// AddGroupingPolicy adds a role inheritance rule to the current policy.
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

// AddGroupingPolicies adds role inheritance rules to the current policy.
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

// RemoveGroupingPolicy removes a role inheritance rule from the current policy.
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

// RemoveGroupingPolicies removes role inheritance rules from the current policy.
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

// RemoveFilteredGroupingPolicy removes a role inheritance rule from the current
// policy, field filters can be specified.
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

// UpdateGroupingPolicy updates a role inheritance rule from the current policy.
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

// UpdateGroupingPolicies updates role inheritance rules from the current policy.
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
