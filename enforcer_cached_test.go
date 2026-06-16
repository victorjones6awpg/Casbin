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
	"testing"
	"time"
)

func newCachedEnforcer(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer failed: %v", err)
	}
	return e
}

func TestCachedEnforcer_BasicAllow(t *testing.T) {
	e := newCachedEnforcer(t)

	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected alice to be allowed to read data1")
	}
}

func TestCachedEnforcer_BasicDeny(t *testing.T) {
	e := newCachedEnforcer(t)

	ok, err := e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected alice to be denied write on data1")
	}
}

func TestCachedEnforcer_CacheHit(t *testing.T) {
	e := newCachedEnforcer(t)

	// First call — populates cache.
	ok1, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	// Second call — should return cached value.
	ok2, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	if ok1 != ok2 {
		t.Errorf("cache returned different result: first=%v second=%v", ok1, ok2)
	}
}

// TestCachedEnforcer_InvalidationOnAddPolicy verifies that after AddPolicy the
// cache no longer serves the stale decision.
func TestCachedEnforcer_InvalidationOnAddPolicy(t *testing.T) {
	e := newCachedEnforcer(t)

	// Populate cache: alice cannot write data1.
	ok, err := e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("pre-condition failed: alice should not be able to write data1")
	}

	// Add a policy that grants alice write on data1.
	added, err := e.AddPolicy("alice", "data1", "write")
	if err != nil {
		t.Fatalf("AddPolicy failed: %v", err)
	}
	if !added {
		t.Fatal("expected policy to be added")
	}

	// Cache should have been invalidated; enforce again.
	ok, err = e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Error("expected alice to be allowed to write data1 after AddPolicy, but got stale cached denial")
	}
}

// TestCachedEnforcer_InvalidationOnRemovePolicy verifies that after RemovePolicy
// the cache is cleared.
func TestCachedEnforcer_InvalidationOnRemovePolicy(t *testing.T) {
	e := newCachedEnforcer(t)

	// Populate cache: alice can read data1.
	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("pre-condition failed: alice should be able to read data1")
	}

	// Remove the policy.
	removed, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy failed: %v", err)
	}
	if !removed {
		t.Fatal("expected policy to be removed")
	}

	// Cache should have been invalidated.
	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected alice to be denied read on data1 after RemovePolicy, but got stale cached allow")
	}
}

// TestCachedEnforcer_InvalidationOnRemoveFilteredPolicy verifies cache is
// cleared after RemoveFilteredPolicy.
func TestCachedEnforcer_InvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e := newCachedEnforcer(t)

	// Populate cache.
	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("pre-condition failed")
	}

	// Remove all alice policies.
	removed, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy failed: %v", err)
	}
	if !removed {
		t.Fatal("expected policies to be removed")
	}

	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected denial after RemoveFilteredPolicy, but cache was not invalidated")
	}
}

// TestCachedEnforcer_InvalidationOnLoadPolicy verifies cache is cleared after
// LoadPolicy.
func TestCachedEnforcer_InvalidationOnLoadPolicy(t *testing.T) {
	e := newCachedEnforcer(t)

	// Populate cache.
	_, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	// Manually insert a stale entry.
	e.lock.Lock()
	e.cache["stale$$key"] = cachedDecision{res: true}
	e.lock.Unlock()

	// LoadPolicy should clear the cache.
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}

	e.lock.RLock()
	cacheLen := len(e.cache)
	e.lock.RUnlock()

	if cacheLen != 0 {
		t.Errorf("expected cache to be empty after LoadPolicy, got %d entries", cacheLen)
	}
}

// TestCachedEnforcer_ExpireTime verifies that expired cache entries are not served.
func TestCachedEnforcer_ExpireTime(t *testing.T) {
	e := newCachedEnforcer(t)
	e.SetExpireTime(50 * time.Millisecond)

	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("pre-condition: alice should be allowed")
	}

	// Remove the policy while the cache entry is still present.
	_, err = e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	// Re-add stale cache entry manually to simulate expiry scenario.
	e.lock.Lock()
	e.cache[buildCacheKey("alice", "data1", "read")] = cachedDecision{
		res:       true,
		expiresAt: time.Now().Add(-1 * time.Second), // already expired
	}
	e.lock.Unlock()

	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("expected expired cache entry to be ignored and fresh denial returned")
	}
}

// TestCachedEnforcer_DisableCache verifies that when cache is disabled,
// every call hits the enforcer directly.
func TestCachedEnforcer_DisableCache(t *testing.T) {
	e := newCachedEnforcer(t)
	e.EnableCache(false)

	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("alice should be allowed with cache disabled")
	}

	// Nothing should be in the cache.
	e.lock.RLock()
	cacheLen := len(e.cache)
	e.lock.RUnlock()
	if cacheLen != 0 {
		t.Errorf("expected empty cache when caching disabled, got %d", cacheLen)
	}
}

// TestCachedEnforcer_InvalidateCache verifies manual cache invalidation works.
func TestCachedEnforcer_InvalidateCache(t *testing.T) {
	e := newCachedEnforcer(t)

	// Populate cache.
	_, _ = e.Enforce("alice", "data1", "read")

	e.lock.RLock()
	before := len(e.cache)
	e.lock.RUnlock()

	if before == 0 {
		t.Fatal("expected cache to have entries before invalidation")
	}

	e.InvalidateCache()

	e.lock.RLock()
	after := len(e.cache)
	e.lock.RUnlock()

	if after != 0 {
		t.Errorf("expected empty cache after InvalidateCache, got %d", after)
	}
}

// TestCachedEnforcer_ConcurrentEnforce verifies concurrent access doesn't cause
// data races or panics.
func TestCachedEnforcer_ConcurrentEnforce(t *testing.T) {
	e := newCachedEnforcer(t)

	done := make(chan struct{})
	for i := 0; i < 50; i++ {
		go func() {
			_, _ = e.Enforce("alice", "data1", "read")
			done <- struct{}{}
		}()
	}
	for i := 0; i < 50; i++ {
		<-done
	}
}
