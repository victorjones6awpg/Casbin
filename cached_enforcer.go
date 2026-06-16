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

// CachedEnforcer wraps Enforcer and provides decision cache.
type CachedEnforcer struct {
	*Enforcer
	expireTime  time.Duration
	cache       sync.Map
	enableCache bool
	locker      *sync.RWMutex
}

type cacheEntry struct {
	result    bool
	expiresAt time.Time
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

// SetExpireTime sets the expire time for cache entries.
func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.expireTime = expireTime
}

// EnableCache determines whether to enable cache on Enforce(). When enableCache is enabled, cached result (true | false) will be returned for previous decisions.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	e.locker.Lock()
	e.enableCache = enableCache
	e.locker.Unlock()
}

// Enforce decides whether a "subject" can access a "object" with the operation "action", input parameters are usually: (sub, obj, act).
// return judge result with reason
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if !e.enableCache {
		return e.Enforcer.Enforce(rvals...)
	}

	key, err := util.JoinSlice(",", rvals...)
	if err != nil {
		return false, err
	}

	e.locker.RLock()
	enabled := e.enableCache
	e.locker.RUnlock()

	if !enabled {
		return e.Enforcer.Enforce(rvals...)
	}

	if entry, ok := e.cache.Load(key); ok {
		ce := entry.(cacheEntry)
		if e.expireTime == 0 || time.Now().Before(ce.expiresAt) {
			return ce.result, nil
		}
		// Entry expired, delete it
		e.cache.Delete(key)
	}

	result, err := e.Enforcer.Enforce(rvals...)
	if err != nil {
		return result, err
	}

	entry := cacheEntry{result: result}
	if e.expireTime != 0 {
		entry.expiresAt = time.Now().Add(e.expireTime)
	}
	e.cache.Store(key, entry)

	return result, nil
}

// InvalidateCache clears all cached decisions. This must be called after any
// policy modification to prevent stale authorization decisions.
func (e *CachedEnforcer) InvalidateCache() {
	e.cache.Range(func(key, _ interface{}) bool {
		e.cache.Delete(key)
		return true
	})
}

// LoadPolicy overrides Enforcer.LoadPolicy and invalidates the cache after loading.
func (e *CachedEnforcer) LoadPolicy() error {
	if err := e.Enforcer.LoadPolicy(); err != nil {
		return err
	}
	e.InvalidateCache()
	return nil
}

// AddPolicy overrides Enforcer.AddPolicy and invalidates the cache.
func (e *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.AddPolicy(params...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// AddPolicies overrides Enforcer.AddPolicies and invalidates the cache.
func (e *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.AddPolicies(rules)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// RemovePolicy overrides Enforcer.RemovePolicy and invalidates the cache.
func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	result, err := e.Enforcer.RemovePolicy(params...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// RemovePolicies overrides Enforcer.RemovePolicies and invalidates the cache.
func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	result, err := e.Enforcer.RemovePolicies(rules)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// RemoveFilteredPolicy overrides Enforcer.RemoveFilteredPolicy and invalidates the cache.
func (e *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	result, err := e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// UpdatePolicy overrides Enforcer.UpdatePolicy and invalidates the cache.
func (e *CachedEnforcer) UpdatePolicy(oldPolicy []string, newPolicy []string) (bool, error) {
	result, err := e.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// UpdatePolicies overrides Enforcer.UpdatePolicies and invalidates the cache.
func (e *CachedEnforcer) UpdatePolicies(oldPolicies [][]string, newPolicies [][]string) (bool, error) {
	result, err := e.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// AddRoleForUser overrides Enforcer.AddRoleForUser and invalidates the cache.
func (e *CachedEnforcer) AddRoleForUser(user string, role string, domain ...string) (bool, error) {
	result, err := e.Enforcer.AddRoleForUser(user, role, domain...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeleteRoleForUser overrides Enforcer.DeleteRoleForUser and invalidates the cache.
func (e *CachedEnforcer) DeleteRoleForUser(user string, role string, domain ...string) (bool, error) {
	result, err := e.Enforcer.DeleteRoleForUser(user, role, domain...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeleteRolesForUser overrides Enforcer.DeleteRolesForUser and invalidates the cache.
func (e *CachedEnforcer) DeleteRolesForUser(user string, domain ...string) (bool, error) {
	result, err := e.Enforcer.DeleteRolesForUser(user, domain...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeleteUser overrides Enforcer.DeleteUser and invalidates the cache.
func (e *CachedEnforcer) DeleteUser(user string) (bool, error) {
	result, err := e.Enforcer.DeleteUser(user)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeleteRole overrides Enforcer.DeleteRole and invalidates the cache.
func (e *CachedEnforcer) DeleteRole(role string) (bool, error) {
	result, err := e.Enforcer.DeleteRole(role)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeletePermission overrides Enforcer.DeletePermission and invalidates the cache.
func (e *CachedEnforcer) DeletePermission(permission ...string) (bool, error) {
	result, err := e.Enforcer.DeletePermission(permission...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// AddPermissionForUser overrides Enforcer.AddPermissionForUser and invalidates the cache.
func (e *CachedEnforcer) AddPermissionForUser(user string, permission ...string) (bool, error) {
	result, err := e.Enforcer.AddPermissionForUser(user, permission...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeletePermissionForUser overrides Enforcer.DeletePermissionForUser and invalidates the cache.
func (e *CachedEnforcer) DeletePermissionForUser(user string, permission ...string) (bool, error) {
	result, err := e.Enforcer.DeletePermissionForUser(user, permission...)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}

// DeletePermissionsForUser overrides Enforcer.DeletePermissionsForUser and invalidates the cache.
func (e *CachedEnforcer) DeletePermissionsForUser(user string) (bool, error) {
	result, err := e.Enforcer.DeletePermissionsForUser(user)
	if err != nil {
		return result, err
	}
	e.InvalidateCache()
	return result, nil
}
