package main

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/persist"
	"github.com/casbin/casbin/v2/persist/cache"
)

// CachedEnforcer wraps Enforcer and provides decision cache.
type CachedEnforcer struct {
	*casbin.Enforcer
	expireTime  time.Duration
	cache       cache.Cache
	enableCache int32
	locker      *sync.RWMutex
}

type CacheableParam interface {
	GetCacheKey() string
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
	e.locker = new(sync.RWMutex)
	return e, nil
}

// EnableCache determines whether to enable cache on Enforce(). When enableCache is enabled, cached result (true | false) will be returned for previous decisions.
func (e *CachedEnforcer) EnableCache(enableCache bool) {
	var enabled int32
	if enableCache {
		enabled = 1
	}
	atomic.StoreInt32(&e.enableCache, enabled)
}

// Enforce decides whether a "subject" can access a "object" with the operation "action", input parameters are usually: (sub, obj, act).
// if rvals is not string , ignore the cache.
func (e *CachedEnforcer) Enforce(rvals ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) == 0 {
		e.locker.RLock()
		defer e.locker.RUnlock()
		return e.Enforcer.Enforce(rvals...)
	}

	key, ok := e.getKey(rvals...)
	if !ok {
		e.locker.RLock()
		defer e.locker.RUnlock()
		return e.Enforcer.Enforce(rvals...)
	}

	if res, err := e.getCachedResult(key); err == nil {
		return res, nil
	} else if err != cache.ErrNoSuchKey {
		return res, err
	}

	e.locker.RLock()
	res, err := e.Enforcer.Enforce(rvals...)
	e.locker.RUnlock()
	if err != nil {
		return false, err
	}

	err = e.setCachedResult(key, res, e.expireTime)
	return res, err
}

func (e *CachedEnforcer) LoadPolicy() error {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.LoadPolicy()
}

func (e *CachedEnforcer) AddPolicy(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.AddPolicy(params...)
}

func (e *CachedEnforcer) AddPolicies(rules [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.AddPolicies(rules)
}

func (e *CachedEnforcer) RemovePolicy(params ...interface{}) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.RemovePolicy(params...)
}

func (e *CachedEnforcer) RemovePolicies(rules [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.RemovePolicies(rules)
}

func (e *CachedEnforcer) UpdatePolicy(oldPolicy []string, newPolicy []string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.UpdatePolicy(oldPolicy, newPolicy)
}

func (e *CachedEnforcer) UpdatePolicies(oldPolicies [][]string, newPolicies [][]string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.UpdatePolicies(oldPolicies, newPolicies)
}

func (e *CachedEnforcer) RemoveFilteredPolicy(fieldIndex int, fieldValues ...string) (bool, error) {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return false, err
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.Enforcer.RemoveFilteredPolicy(fieldIndex, fieldValues...)
}

// SetWatcher sets the watcher and wraps the callback to invalidate cache.
func (e *CachedEnforcer) SetWatcher(watcher persist.Watcher) error {
	if err := e.Enforcer.SetWatcher(watcher); err != nil {
		return err
	}
	return watcher.SetUpdateCallback(func(string) {
		_ = e.InvalidateCache()
		_ = e.LoadPolicy()
	})
}

func (e *CachedEnforcer) getCachedResult(key string) (res bool, err error) {
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.cache.Get(key)
}

func (e *CachedEnforcer) SetExpireTime(expireTime time.Duration) {
	e.expireTime = expireTime
}

func (e *CachedEnforcer) SetCache(c cache.Cache) {
	e.cache = c
}

func (e *CachedEnforcer) setCachedResult(key string, res bool, extra ...interface{}) error {
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.cache.Set(key, res, extra...)
}

func (e *CachedEnforcer) getKey(params ...interface{}) (string, bool) {
	return GetCacheKey(params...)
}

// InvalidateCache deletes all the existing cached decisions.
func (e *CachedEnforcer) InvalidateCache() error {
	e.locker.Lock()
	defer e.locker.Unlock()
	return e.cache.Clear()
}

func GetCacheKey(params ...interface{}) (string, bool) {
	key := strings.Builder{}
	for _, param := range params {
		switch typedParam := param.(type) {
		case string:
			key.WriteString(typedParam)
		case CacheableParam:
			key.WriteString(typedParam.GetCacheKey())
		default:
			return "", false
		}
		key.WriteString("$$")
	}
	return key.String(), true
}

// ClearPolicy clears all policy.
func (e *CachedEnforcer) ClearPolicy() {
	if atomic.LoadInt32(&e.enableCache) != 0 {
		if err := e.InvalidateCache(); err != nil {
			return
		}
	}
	e.locker.Lock()
	defer e.locker.Unlock()
	e.Enforcer.ClearPolicy()
}
