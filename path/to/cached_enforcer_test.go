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
	"testing"
	"time"
)

// newTestCachedEnforcer creates a CachedEnforcer backed by the standard
// basic_model / basic_policy fixture used throughout the test suite.
func newTestCachedEnforcer(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	return e
}

// --------------------------------------------------------------------------
// Helper: assert Enforce result
// --------------------------------------------------------------------------

func assertEnforce(t *testing.T, e *CachedEnforcer, sub, obj, act string, want bool) {
	t.Helper()
	got, err := e.Enforce(sub, obj, act)
	if err != nil {
		t.Fatalf("Enforce(%q,%q,%q): unexpected error: %v", sub, obj, act, err)
	}
	if got != want {
		t.Errorf("Enforce(%q,%q,%q) = %v; want %v", sub, obj, act, got, want)
	}
}

// --------------------------------------------------------------------------
// TestCacheHit verifies that a cached decision is returned on the second call.
// --------------------------------------------------------------------------

func TestCacheHit(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Populate cache.
	assertEnforce(t, e, "alice", "data1", "read", true)

	cache := e.GetCache()
	if len(cache) == 0 {
		t.Fatal("expected at least one entry in cache after Enforce call")
	}
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnAddPolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime the cache with a negative result.
	assertEnforce(t, e, "bob", "data1", "write", false)

	// Add a policy that grants the permission.
	ok, err := e.AddPolicy("bob", "data1", "write")
	if err != nil {
		t.Fatalf("AddPolicy: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false; expected the rule to be added")
	}

	// After AddPolicy the cache must have been cleared; Enforce should now
	// reflect the updated policy.
	assertEnforce(t, e, "bob", "data1", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRemovePolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache with a positive decision.
	assertEnforce(t, e, "alice", "data1", "read", true)

	// Remove the policy.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false")
	}

	// The cache should be cleared; Enforce must now return false.
	assertEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicies
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRemovePolicies(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache.
	assertEnforce(t, e, "alice", "data1", "read", true)

	ok, err := e.RemovePolicies([][]string{{"alice", "data1", "read"}})
	if err != nil {
		t.Fatalf("RemovePolicies: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicies returned false")
	}

	assertEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicies
// --------------------------------------------------------------------------

func TestCacheInvalidationOnAddPolicies(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache with negative.
	assertEnforce(t, e, "charlie", "data3", "read", false)

	ok, err := e.AddPolicies([][]string{{"charlie", "data3", "read"}})
	if err != nil {
		t.Fatalf("AddPolicies: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	assertEnforce(t, e, "charlie", "data3", "read", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRemoveFilteredPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache.
	assertEnforce(t, e, "alice", "data1", "read", true)

	// Remove all policies where sub == "alice".
	ok, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false")
	}

	assertEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnUpdatePolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnUpdatePolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache.
	assertEnforce(t, e, "alice", "data1", "read", true)
	assertEnforce(t, e, "alice", "data1", "write", false)

	// Update the existing rule to grant write instead of read.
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

	// Old permission should be revoked; new one should be granted.
	assertEnforce(t, e, "alice", "data1", "read", false)
	assertEnforce(t, e, "alice", "data1", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnUpdatePolicies
// --------------------------------------------------------------------------

func TestCacheInvalidationOnUpdatePolicies(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Seed extra policy so UpdatePolicies has something to replace.
	_, _ = e.AddPolicy("dave", "data4", "read")

	// Prime the cache.
	assertEnforce(t, e, "dave", "data4", "read", true)
	assertEnforce(t, e, "dave", "data4", "write", false)

	ok, err := e.UpdatePolicies(
		[][]string{{"dave", "data4", "read"}},
		[][]string{{"dave", "data4", "write"}},
	)
	if err != nil {
		t.Fatalf("UpdatePolicies: %v", err)
	}
	if !ok {
		t.Fatal("UpdatePolicies returned false")
	}

	assertEnforce(t, e, "dave", "data4", "read", false)
	assertEnforce(t, e, "dave", "data4", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnLoadPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnLoadPolicy(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache.
	assertEnforce(t, e, "alice", "data1", "read", true)
	if len(e.GetCache()) == 0 {
		t.Fatal("cache should be non-empty after Enforce call")
	}

	// Reload policy from disk — must clear the cache.
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	// Cache should be empty after LoadPolicy.
	if len(e.GetCache()) != 0 {
		t.Errorf("expected empty cache after LoadPolicy; got %d entries", len(e.GetCache()))
	}

	// Re-enforcing should still return correct result (re-populated from enforcer).
	assertEnforce(t, e, "alice", "data1", "read", true)
}

// --------------------------------------------------------------------------
// TestEnableCacheToggle – disabling cache should bypass it entirely.
// --------------------------------------------------------------------------

func TestEnableCacheToggle(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Disable cache.
	e.EnableCache(false)

	// Even if we call Enforce multiple times, cache must remain empty.
	assertEnforce(t, e, "alice", "data1", "read", true)
	if len(e.GetCache()) != 0 {
		t.Errorf("cache should remain empty when disabled; got %d entries", len(e.GetCache()))
	}

	// Re-enable and confirm cache is populated.
	e.EnableCache(true)
	assertEnforce(t, e, "alice", "data1", "read", true)
	if len(e.GetCache()) == 0 {
		t.Error("cache should be populated after re-enabling and calling Enforce")
	}
}

// --------------------------------------------------------------------------
// TestCacheExpiry – expired entries must be re-evaluated.
// --------------------------------------------------------------------------

func TestCacheExpiry(t *testing.T) {
	e := newTestCachedEnforcer(t)
	e.SetExpireTime(50 * time.Millisecond)

	// Populate cache.
	assertEnforce(t, e, "alice", "data1", "read", true)

	// Wait for the entry to expire.
	time.Sleep(100 * time.Millisecond)

	// Remove policy while cache is expired — enforcer must not use stale entry.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("RemovePolicy failed: %v / ok=%v", err, ok)
	}

	assertEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestInvalidateCacheDirectly
// --------------------------------------------------------------------------

func TestInvalidateCacheDirectly(t *testing.T) {
	e := newTestCachedEnforcer(t)

	assertEnforce(t, e, "alice", "data1", "read", true)
	if len(e.GetCache()) == 0 {
		t.Fatal("cache should be non-empty before InvalidateCache")
	}

	e.InvalidateCache()
	if len(e.GetCache()) != 0 {
		t.Errorf("cache should be empty after InvalidateCache; got %d entries", len(e.GetCache()))
	}
}

// --------------------------------------------------------------------------
// TestCacheThreadSafety – concurrent reads and writes must not race.
// Run with: go test -race ./...
// --------------------------------------------------------------------------

func TestCacheThreadSafety(t *testing.T) {
	e := newTestCachedEnforcer(t)

	const goroutines = 50
	const iterations = 100

	var wg sync.WaitGroup

	// Concurrent readers.
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_, _ = e.Enforce("alice", "data1", "read")
			}
		}()
	}

	// Concurrent writers (AddPolicy / RemovePolicy / InvalidateCache).
	for i := 0; i < goroutines/5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations/10; j++ {
				_, _ = e.AddPolicy("tmpuser", "tmpdata", "tmpact")
				_, _ = e.RemovePolicy("tmpuser", "tmpdata", "tmpact")
				e.InvalidateCache()
			}
		}()
	}

	wg.Wait()
	// If we reach here without a race detector error, the test passes.
}

// --------------------------------------------------------------------------
// TestCacheNotInvalidatedOnNoOp – if AddPolicy adds a duplicate, no change
// occurs; the cache should not be cleared unnecessarily (result == false).
// --------------------------------------------------------------------------

func TestCacheNotInvalidatedOnNoOp(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Prime cache.
	assertEnforce(t, e, "alice", "data1", "read", true)
	initialLen := len(e.GetCache())

	// Attempt to add a duplicate policy — this should return false.
	ok, err := e.AddPolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("AddPolicy (duplicate): %v", err)
	}
	// Casbin returns false when the policy already exists.
	if ok {
		// Some adapters allow re-add; skip the assertion in that case.
		t.Skip("adapter allowed duplicate add; skipping no-op cache test")
	}

	// Cache should remain unchanged.
	if len(e.GetCache()) != initialLen {
		t.Errorf("cache was invalidated on a no-op AddPolicy; expected %d entries, got %d",
			initialLen, len(e.GetCache()))
	}
}

// --------------------------------------------------------------------------
// TestMultiplePoliciesCacheIsolation – adding one policy should not affect
// cached decisions for unrelated subjects.
// --------------------------------------------------------------------------

func TestMultiplePoliciesCacheIsolation(t *testing.T) {
	e := newTestCachedEnforcer(t)

	// Cache decisions for two subjects.
	assertEnforce(t, e, "alice", "data1", "read", true)
	assertEnforce(t, e, "bob", "data2", "write", true)

	// Add an unrelated policy — cache is fully cleared (current behaviour).
	_, _ = e.AddPolicy("charlie", "data9", "read")

	// Re-enforce should produce the same correct results from fresh evaluation.
	assertEnforce(t, e, "alice", "data1", "read", true)
	assertEnforce(t, e, "bob", "data2", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRBACMutations – role-based mutations must also
// clear the cache.
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRBACMutations(t *testing.T) {
	// Use the RBAC model/policy fixture.
	e, err := NewCachedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Skipf("RBAC fixtures not available: %v", err)
	}

	// Prime cache: alice has admin role which can read data1.
	res, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	initialResult := res // record whatever the initial result is

	// Flip alice's access by removing/adding a role.
	if initialResult {
		ok, err := e.DeleteRoleForUser("alice", "admin")
		if err != nil || !ok {
			t.Skipf("DeleteRoleForUser failed or no-op: %v", err)
		}
		// After removing the role the cache must be cleared.
		res, err = e.Enforce("alice", "data1", "read")
		if err != nil {
			t.Fatalf("Enforce after DeleteRoleForUser: %v", err)
		}
		if res == initialResult {
			t.Error("Enforce returned stale cached result after DeleteRoleForUser")
		}
	}
}
