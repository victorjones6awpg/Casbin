// Copyright 2024 The casbin Authors. All Rights Reserved.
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
	"testing"
	"time"
)

// newTestCachedEnforcer creates a CachedEnforcer using the basic model and empty policy for testing.
func newTestCachedEnforcer(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}
	e.SetExpireTime(10 * time.Minute)
	e.EnableCache(true)
	return e
}

// newTestCachedEnforcerEmpty creates a CachedEnforcer with an empty in-memory policy.
func newTestCachedEnforcerEmpty(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer (no policy): %v", err)
	}
	e.SetExpireTime(10 * time.Minute)
	e.EnableCache(true)
	return e
}

// TestCacheInvalidationOnAddPolicy verifies that after AddPolicy the cache is
// invalidated so a previously-false decision becomes true.
func TestCacheInvalidationOnAddPolicy(t *testing.T) {
	e := newTestCachedEnforcerEmpty(t)

	// First enforce — no policy exists, must be false and gets cached.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if result {
		t.Fatal("Expected false before policy is added, got true")
	}

	// Add the permitting policy.
	ok, err := e.AddPolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("AddPolicy error: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false")
	}

	// After add, cache must be invalidated — enforce must now return true.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after AddPolicy: %v", err)
	}
	if !result {
		t.Fatal("Expected true after AddPolicy, got false (stale cache?)")
	}
}

// TestCacheInvalidationOnRemovePolicy verifies that after RemovePolicy the cache
// is invalidated so a previously-true decision becomes false.
func TestCacheInvalidationOnRemovePolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// examples/basic_policy.csv contains: p, alice, data1, read
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true for existing policy, got false")
	}

	// Remove the policy — cache must be invalidated.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy error: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false")
	}

	// Enforce again — must now return false.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after RemovePolicy: %v", err)
	}
	if result {
		t.Fatal("Expected false after RemovePolicy, got true (stale cache?)")
	}
}

// TestCacheInvalidationOnAddPolicies verifies that AddPolicies (batch) also
// invalidates the cache.
func TestCacheInvalidationOnAddPolicies(t *testing.T) {
	e := newTestCachedEnforcerEmpty(t)

	result, err := e.Enforce("bob", "data2", "write")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if result {
		t.Fatal("Expected false before policies are added")
	}

	rules := [][]string{
		{"bob", "data2", "write"},
		{"bob", "data2", "read"},
	}
	ok, err := e.AddPolicies(rules)
	if err != nil {
		t.Fatalf("AddPolicies error: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	result, err = e.Enforce("bob", "data2", "write")
	if err != nil {
		t.Fatalf("Enforce error after AddPolicies: %v", err)
	}
	if !result {
		t.Fatal("Expected true after AddPolicies, got false (stale cache?)")
	}
}

// TestCacheInvalidationOnRemovePolicies verifies that RemovePolicies (batch)
// invalidates the cache.
func TestCacheInvalidationOnRemovePolicies(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime the cache.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true before removal")
	}

	rules := [][]string{{"alice", "data1", "read"}}
	ok, err := e.RemovePolicies(rules)
	if err != nil {
		t.Fatalf("RemovePolicies error: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicies returned false")
	}

	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after RemovePolicies: %v", err)
	}
	if result {
		t.Fatal("Expected false after RemovePolicies, got true (stale cache?)")
	}
}

// TestCacheInvalidationOnUpdatePolicy verifies that UpdatePolicy invalidates
// the cache so old decisions are not served.
func TestCacheInvalidationOnUpdatePolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// alice/data1/read is in basic_policy.csv — prime the cache.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true before update")
	}

	// Update the rule: alice/data1/read -> alice/data1/write
	ok, err := e.UpdatePolicy([]string{"alice", "data1", "read"}, []string{"alice", "data1", "write"})
	if err != nil {
		t.Fatalf("UpdatePolicy error: %v", err)
	}
	if !ok {
		t.Fatal("UpdatePolicy returned false")
	}

	// The old rule must no longer be valid.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after UpdatePolicy (old rule): %v", err)
	}
	if result {
		t.Fatal("Expected false for old rule after UpdatePolicy, got true (stale cache?)")
	}

	// The new rule must be valid.
	result, err = e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatalf("Enforce error after UpdatePolicy (new rule): %v", err)
	}
	if !result {
		t.Fatal("Expected true for new rule after UpdatePolicy, got false")
	}
}

// TestCacheInvalidationOnRemoveFilteredPolicy verifies that RemoveFilteredPolicy
// invalidates the cache.
func TestCacheInvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e := newTestCachedEnforcerEmpty(t)

	// Add several policies for alice.
	rules := [][]string{
		{"alice", "data1", "read"},
		{"alice", "data1", "write"},
		{"alice", "data2", "read"},
	}
	ok, err := e.AddPolicies(rules)
	if err != nil {
		t.Fatalf("AddPolicies error: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	// Prime the cache.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true before RemoveFilteredPolicy")
	}

	// Remove all rules where subject == alice and resource == data1.
	ok, err = e.RemoveFilteredPolicy(0, "alice", "data1")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy error: %v", err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false")
	}

	// data1 rules must no longer match.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after RemoveFilteredPolicy: %v", err)
	}
	if result {
		t.Fatal("Expected false after RemoveFilteredPolicy, got true (stale cache?)")
	}

	// data2 rule must still match.
	result, err = e.Enforce("alice", "data2", "read")
	if err != nil {
		t.Fatalf("Enforce error for data2 after RemoveFilteredPolicy: %v", err)
	}
	if !result {
		t.Fatal("Expected true for data2 rule after RemoveFilteredPolicy, got false")
	}
}

// TestCacheInvalidationOnLoadPolicy verifies that LoadPolicy clears the cache
// so decisions reflect the reloaded policy set.
func TestCacheInvalidationOnLoadPolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime the cache with a known-true result.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true for existing policy")
	}

	// Reload policies from the same adapter — should not fail and cache must be cleared.
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy error: %v", err)
	}

	// After reload the cached map must have been cleared; enforce must still work correctly.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after LoadPolicy: %v", err)
	}
	if !result {
		t.Fatal("Expected true after LoadPolicy (policy unchanged), got false")
	}
}

// TestCacheInvalidationThreadSafety verifies that concurrent Enforce reads and
// policy-write operations do not produce race conditions.
func TestCacheInvalidationThreadSafety(t *testing.T) {
	e := newTestCachedEnforcerEmpty(t)

	const goroutines = 20
	const iterations = 100

	var wg sync.WaitGroup

	// Writers: repeatedly add then remove a policy.
	for i := 0; i < goroutines/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_, _ = e.AddPolicy("alice", "data1", "read")
				_, _ = e.RemovePolicy("alice", "data1", "read")
			}
		}()
	}

	// Readers: repeatedly enforce — we don't care about the specific result,
	// only that there are no panics or data races.
	for i := 0; i < goroutines/2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_, _ = e.Enforce("alice", "data1", "read")
			}
		}()
	}

	wg.Wait()
}

// TestCacheInvalidationNoUnnecessaryOverhead verifies that the cache is actually
// used on repeated reads when no policy change has occurred (i.e., enabling the
// cache does not break correctness on read-heavy workloads).
func TestCacheInvalidationNoUnnecessaryOverhead(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Make the same enforce call multiple times — all must be consistent and true.
	for i := 0; i < 10; i++ {
		result, err := e.Enforce("alice", "data1", "read")
		if err != nil {
			t.Fatalf("Enforce error on iteration %d: %v", i, err)
		}
		if !result {
			t.Fatalf("Expected true on iteration %d, got false", i)
		}
	}

	// Now a request that must always be false.
	for i := 0; i < 10; i++ {
		result, err := e.Enforce("alice", "data1", "write")
		if err != nil {
			t.Fatalf("Enforce error on iteration %d: %v", i, err)
		}
		if result {
			t.Fatalf("Expected false on iteration %d, got true", i)
		}
	}
}

// TestInvalidateCacheMethod verifies that calling InvalidateCache() directly
// forces the next Enforce to re-evaluate from the policy store.
func TestInvalidateCacheMethod(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime the cache.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true on first enforce")
	}

	// Manually invalidate the cache.
	e.InvalidateCache()

	// Enforce must still work correctly after manual invalidation.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after InvalidateCache: %v", err)
	}
	if !result {
		t.Fatal("Expected true after InvalidateCache (policy unchanged), got false")
	}
}

// TestCacheInvalidationOnUpdatePolicies verifies that UpdatePolicies (batch)
// invalidates the cache.
func TestCacheInvalidationOnUpdatePolicies(t *testing.T) {
	e := newTestCachedEnforcerEmpty(t)

	// Seed some policies.
	initial := [][]string{
		{"alice", "data1", "read"},
		{"alice", "data2", "read"},
	}
	ok, err := e.AddPolicies(initial)
	if err != nil {
		t.Fatalf("AddPolicies error: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	// Prime the cache.
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Fatal("Expected true before UpdatePolicies")
	}

	// Batch update: replace both rules.
	updated := [][]string{
		{"alice", "data1", "write"},
		{"alice", "data2", "write"},
	}
	ok, err = e.UpdatePolicies(initial, updated)
	if err != nil {
		t.Fatalf("UpdatePolicies error: %v", err)
	}
	if !ok {
		t.Fatal("UpdatePolicies returned false")
	}

	// Old rules must no longer match.
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error after UpdatePolicies (old rule): %v", err)
	}
	if result {
		t.Fatal("Expected false for old rule after UpdatePolicies, got true (stale cache?)")
	}

	// New rules must match.
	result, err = e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatalf("Enforce error after UpdatePolicies (new rule): %v", err)
	}
	if !result {
		t.Fatal("Expected true for new rule after UpdatePolicies, got false")
	}
}
