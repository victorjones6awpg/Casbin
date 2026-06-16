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

// CachedEnforcer wraps Enforcer and uses a synchronized map as cache.
type CachedEnforcer struct {
	*Enforcer
	expireTime  time.Duration
	cache       map[string]cachedDecision
	enableCache bool
	m           sync.RWMutex
}

type cachedDecision struct {
	res     bool
	created time.Time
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

// EnableCache determines whether to enable cache on a new CachedEnforcer if enableCache is true.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	e.m.Lock()
	e.enableCache = enableCache
	e.m.Unlock()
}

// SetExpireTime sets the expire time for a CachedEnforcer.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.m.Lock()
	e.expireTime = expireTime
	e.m.Unlock()
}

// InvalidateCache clears all cached decisions. It is thread-safe.
func (e *CachedEnforcer) InvalidateCache() {
	e.m.Lock()
	defer e.m.Unlock()
	e.cache = make(map[string]cachedDecision)
}

// GetCache returns the internal cache map (read-only copy for inspection).
func (e *CachedEnforcer) GetCache() map[string]bool {
	e.m.RLock()
	defer e.m.RUnlock()
	result := make(map[string]bool, len(e.cache))
	for k, v := range e.cache {
		result[k] = v.res
	}
	return result
}

// Enforce decides whether a "subject" can access a "object" with the operation "action",
// input parameters are usually: (sub, obj, act).
// return judge result with reason
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if !e.enableCache {
		return e.Enforcer.Enforce(rvals...)
	}

	key, err := util.JoinSlice(",", rvals...)
	if err != nil {
		return e.Enforcer.Enforce(rvals...)
	}

	e.m.RLock()
	if d, ok := e.cache[key]; ok {
		if e.expireTime == 0 || time.Since(d.created) < e.expireTime {
			res := d.res
			e.m.RUnlock()
			return res, nil
		}
	}
	e.m.RUnlock()

	res, err := e.Enforcer.Enforce(rvals...)
	if err != nil {
		return res, err
	}

	e.m.Lock()
	e.cache[key] = cachedDecision{res: res, created: time.Now()}
	e.m.Unlock()

	return res, nil
}

// EnforceWithSyncing is an alias kept for compatibility.
func (e *CachedEnforcer) EnforceWithSyncing(rvals ...interface{}) (bool, error) {
	return e.Enforce(rvals...)
}

// ---------------------------------- Policy Mutation Overrides ----------------------------------
// Each method delegates to the underlying Enforcer then clears the cache.

// LoadPolicy reloads the policy from storage and invalidates the cache.
func (e *CachedEnforcer) LoadPolicy() error {
	if err := e.Enforcer.LoadPolicy(); err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// SavePolicy saves the current policy to storage (cache not affected, but kept consistent).
func (e *CachedEnforcer) SavePolicy() error {
	return e.Enforcer.SavePolicy()
}

// AddPolicy adds an authorization rule and invalidates the cache.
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

// AddPolicies adds authorization rules and invalidates the cache.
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

// RemovePolicy removes an authorization rule and invalidates the cache.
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

// RemovePolicies removes authorization rules and invalidates the cache.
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

// RemoveFilteredPolicy removes an authorization rule that matches the filter and invalidates the cache.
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

// UpdatePolicy updates an authorization rule and invalidates the cache.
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

// UpdatePolicies updates authorization rules and invalidates the cache.
func (e *CachedEnforcer) UpdatePolicies(oldPolicies [][]string, newPolicies [][]string) (bool, error) {
	result, err := e.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// AddRoleForUser adds a role for a user and invalidates the cache.
func (e *CachedEnforcer) AddRoleForUser(user string, role string, domain ...string) (bool, error) {
	result, err := e.Enforcer.AddRoleForUser(user, role, domain...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeleteRoleForUser removes a role for a user and invalidates the cache.
func (e *CachedEnforcer) DeleteRoleForUser(user string, role string, domain ...string) (bool, error) {
	result, err := e.Enforcer.DeleteRoleForUser(user, role, domain...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeleteRolesForUser removes all roles for a user and invalidates the cache.
func (e *CachedEnforcer) DeleteRolesForUser(user string, domain ...string) (bool, error) {
	result, err := e.Enforcer.DeleteRolesForUser(user, domain...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeleteUser removes a user and invalidates the cache.
func (e *CachedEnforcer) DeleteUser(user string) (bool, error) {
	result, err := e.Enforcer.DeleteUser(user)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeleteRole removes a role and invalidates the cache.
func (e *CachedEnforcer) DeleteRole(role string) (bool, error) {
	result, err := e.Enforcer.DeleteRole(role)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeletePermission removes a permission and invalidates the cache.
func (e *CachedEnforcer) DeletePermission(permission ...string) (bool, error) {
	result, err := e.Enforcer.DeletePermission(permission...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// AddPermissionForUser adds a permission for a user/role and invalidates the cache.
func (e *CachedEnforcer) AddPermissionForUser(user string, permission ...string) (bool, error) {
	result, err := e.Enforcer.AddPermissionForUser(user, permission...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeletePermissionForUser removes a permission for a user/role and invalidates the cache.
func (e *CachedEnforcer) DeletePermissionForUser(user string, permission ...string) (bool, error) {
	result, err := e.Enforcer.DeletePermissionForUser(user, permission...)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}

// DeletePermissionsForUser removes all permissions for a user/role and invalidates the cache.
func (e *CachedEnforcer) DeletePermissionsForUser(user string) (bool, error) {
	result, err := e.Enforcer.DeletePermissionsForUser(user)
	if err != nil {
		return result, err
	}
	if result {
		e.InvalidateCache()
	}
	return result, nil
}
