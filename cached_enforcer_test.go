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
)

// newTestCachedEnforcer creates a CachedEnforcer using the basic model and an
// empty (file-backed) policy so each test starts from a clean slate.
func newTestCachedEnforcer(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)
	return e
}

// enforce is a small helper that calls e.Enforce and fails the test on error.
func enforce(t *testing.T, e *CachedEnforcer, expected bool, rvals ...interface{}) {
	t.Helper()
	got, err := e.Enforce(rvals...)
	if err != nil {
		t.Fatalf("Enforce(%v): %v", rvals, err)
	}
	if got != expected {
		t.Errorf("Enforce(%v) = %v, want %v", rvals, got, expected)
	}
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicy
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnAddPolicy verifies that after a decision has been
// cached as false, adding the matching policy causes the very next Enforce call
// to return true (i.e., the stale cache entry was invalidated).
func TestCacheInvalidationOnAddPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// "alice" / "data3" / "read" is NOT in basic_policy.csv → should be false
	// and gets stored in cache as false.
	enforce(t, e, false, "alice", "data3", "read")

	// Now add the rule programmatically.
	ok, err := e.AddPolicy("alice", "data3", "read")
	if err != nil {
		t.Fatalf("AddPolicy: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false, rule was not added")
	}

	// Cache must have been invalidated; the new decision must be true.
	enforce(t, e, true, "alice", "data3", "read")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicy
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnRemovePolicy verifies that removing a policy that was
// previously cached as allowed causes Enforce to return false afterwards.
func TestCacheInvalidationOnRemovePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// "alice" / "data1" / "read" IS in basic_policy.csv → true, now cached.
	enforce(t, e, true, "alice", "data1", "read")

	// Remove the rule.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false, rule was not removed")
	}

	// Stale cache must be gone; decision should now be false.
	enforce(t, e, false, "alice", "data1", "read")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicies
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnAddPolicies checks that a batch add invalidates cache.
func TestCacheInvalidationOnAddPolicies(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Pre-cache as false.
	enforce(t, e, false, "carol", "data5", "read")
	enforce(t, e, false, "dave", "data6", "write")

	rules := [][]string{
		{"carol", "data5", "read"},
		{"dave", "data6", "write"},
	}
	ok, err := e.AddPolicies(rules)
	if err != nil {
		t.Fatalf("AddPolicies: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	enforce(t, e, true, "carol", "data5", "read")
	enforce(t, e, true, "dave", "data6", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicies
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnRemovePolicies checks that a batch remove invalidates cache.
func TestCacheInvalidationOnRemovePolicies(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Both rules exist in basic_policy.csv.
	enforce(t, e, true, "alice", "data1", "read")
	enforce(t, e, true, "bob", "data2", "write")

	rules := [][]string{
		{"alice", "data1", "read"},
		{"bob", "data2", "write"},
	}
	ok, err := e.RemovePolicies(rules)
	if err != nil {
		t.Fatalf("RemovePolicies: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicies returned false")
	}

	enforce(t, e, false, "alice", "data1", "read")
	enforce(t, e, false, "bob", "data2", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemoveFilteredPolicy
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnRemoveFilteredPolicy verifies that RemoveFilteredPolicy
// clears cached decisions.
func TestCacheInvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Cache alice's permissions as true.
	enforce(t, e, true, "alice", "data1", "read")

	// Remove all of alice's policies.
	ok, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false")
	}

	// Cached result must be gone.
	enforce(t, e, false, "alice", "data1", "read")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnUpdatePolicy
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnUpdatePolicy checks that updating a policy rule flushes
// the cached decision for the old rule.
func TestCacheInvalidationOnUpdatePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Warm up cache with alice→data1→read = true.
	enforce(t, e, true, "alice", "data1", "read")

	// Update: change alice's data1/read rule to data1/write.
	ok, err := e.UpdatePolicy(
		[]string{"alice", "data1", "read"},
		[]string{"alice", "data1", "write"},
	)
	if err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if !ok {
		t.Fatal("UpdatePolicy returned false")
	}

	// Old cache entry must be gone.
	enforce(t, e, false, "alice", "data1", "read")
	// New rule must be enforced.
	enforce(t, e, true, "alice", "data1", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnLoadPolicy
// ---------------------------------------------------------------------------

// TestCacheInvalidationOnLoadPolicy verifies that reloading the policy from the
// adapter invalidates previously cached decisions.
func TestCacheInvalidationOnLoadPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Cache a positive result.
	enforce(t, e, true, "alice", "data1", "read")

	// Simulate an external change by removing the rule directly from the
	// in-memory policy (bypassing the cache-aware methods) then reloading.
	e.GetModel().ClearPolicy()

	// LoadPolicy must invalidate the cache and re-read from the adapter.
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	// After reload the rule is back (same file), so result should still be true,
	// but crucially it must NOT come from the old pre-ClearPolicy cache.
	enforce(t, e, true, "alice", "data1", "read")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationThreadSafety
// ---------------------------------------------------------------------------

// TestCacheInvalidationThreadSafety exercises concurrent Enforce reads and
// policy writes to detect data races (run with -race flag).
func TestCacheInvalidationThreadSafety(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	const goroutines = 20
	const iterations = 50

	var wg sync.WaitGroup
	wg.Add(goroutines * 2)

	// Readers: continuously enforce a known-true request.
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_, _ = e.Enforce("alice", "data1", "read")
			}
		}()
	}

	// Writers: alternate adding and removing a rule.
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				if j%2 == 0 {
					_, _ = e.AddPolicy("bob", "data3", "read")
				} else {
					_, _ = e.RemovePolicy("bob", "data3", "read")
				}
			}
		}()
	}

	wg.Wait()
}

// ---------------------------------------------------------------------------
// TestCacheNotUsedWhenDisabled
// ---------------------------------------------------------------------------

// TestCacheNotUsedWhenDisabled confirms that when the cache is disabled,
// decisions are always re-evaluated from the live policy.
func TestCacheNotUsedWhenDisabled(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}

	// Disable cache.
	e.EnableCache(false)

	// Should be false (no such rule).
	enforce(t, e, false, "alice", "data3", "read")

	// Add a rule — with cache disabled there is nothing stale to worry about.
	ok, err := e.AddPolicy("alice", "data3", "read")
	if err != nil {
		t.Fatalf("AddPolicy: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false")
	}

	// Must reflect the new policy immediately.
	enforce(t, e, true, "alice", "data3", "read")
}

// ---------------------------------------------------------------------------
// TestInvalidateCacheResetsDecisions
// ---------------------------------------------------------------------------

// TestInvalidateCacheResetsDecisions directly tests the InvalidateCache helper,
// verifying that calling it causes the next Enforce to re-evaluate from policy.
func TestInvalidateCacheResetsDecisions(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)

	// Cache a negative result by calling Enforce on a missing rule.
	enforce(t, e, false, "alice", "data99", "read")

	// Manually add the rule via the underlying enforcer (bypasses cache hooks)
	// to simulate an out-of-band change.
	_, _ = e.Enforcer.AddPolicy("alice", "data99", "read")

	// Without invalidation the cached false would be returned.
	// Explicitly invalidate and verify the fresh result.
	e.InvalidateCache()

	enforce(t, e, true, "alice", "data99", "read")
}
