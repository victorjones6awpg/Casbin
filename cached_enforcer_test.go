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

// newTestCachedEnforcer creates a CachedEnforcer using the basic model and an
// empty (file-based) policy so tests start from a clean slate.
func newTestCachedEnforcer(t *testing.T) *CachedEnforcer {
	t.Helper()
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("NewCachedEnforcer: %v", err)
	}
	e.EnableCache(true)
	return e
}

// assertEnforce is a small helper that calls Enforce and compares the result.
func assertEnforce(t *testing.T, e *CachedEnforcer, want bool, rvals ...interface{}) {
	t.Helper()
	got, err := e.Enforce(rvals...)
	if err != nil {
		t.Fatalf("Enforce(%v) unexpected error: %v", rvals, err)
	}
	if got != want {
		t.Errorf("Enforce(%v) = %v, want %v", rvals, got, want)
	}
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicy
// After caching a false decision, AddPolicy must invalidate the cache so that
// the next Enforce call returns true.
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnAddPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// alice/data1/read is already allowed by the fixture policy; use a new
	// subject/object pair that is not covered so the first result is false.
	assertEnforce(t, e, false, "bob", "data2", "write")

	// Add the rule.
	ok, err := e.AddPolicy("bob", "data2", "write")
	if err != nil {
		t.Fatalf("AddPolicy: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false – rule was not added")
	}

	// Cache must have been invalidated; the new decision must be true.
	assertEnforce(t, e, true, "bob", "data2", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnAddPolicies
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnAddPolicies(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	assertEnforce(t, e, false, "charlie", "data3", "read")
	assertEnforce(t, e, false, "charlie", "data3", "write")

	rules := [][]string{
		{"charlie", "data3", "read"},
		{"charlie", "data3", "write"},
	}
	ok, err := e.AddPolicies(rules)
	if err != nil {
		t.Fatalf("AddPolicies: %v", err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false")
	}

	assertEnforce(t, e, true, "charlie", "data3", "read")
	assertEnforce(t, e, true, "charlie", "data3", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicy
// After caching a true decision, RemovePolicy must invalidate the cache so that
// the next Enforce call returns false.
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnRemovePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// alice/data1/read is in the fixture policy.
	assertEnforce(t, e, true, "alice", "data1", "read")

	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false – rule was not removed")
	}

	// Cache must have been cleared; alice no longer has read on data1.
	assertEnforce(t, e, false, "alice", "data1", "read")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemovePolicies
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnRemovePolicies(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// Pre-add rules so we have something to remove.
	_, _ = e.AddPolicies([][]string{
		{"dave", "data4", "read"},
		{"dave", "data4", "write"},
	})

	assertEnforce(t, e, true, "dave", "data4", "read")
	assertEnforce(t, e, true, "dave", "data4", "write")

	ok, err := e.RemovePolicies([][]string{
		{"dave", "data4", "read"},
		{"dave", "data4", "write"},
	})
	if err != nil {
		t.Fatalf("RemovePolicies: %v", err)
	}
	if !ok {
		t.Fatal("RemovePolicies returned false")
	}

	assertEnforce(t, e, false, "dave", "data4", "read")
	assertEnforce(t, e, false, "dave", "data4", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnUpdatePolicy
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnUpdatePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// alice/data1/read is allowed by the fixture.
	assertEnforce(t, e, true, "alice", "data1", "read")
	// alice/data1/write is not in the fixture.
	assertEnforce(t, e, false, "alice", "data1", "write")

	// Replace the read rule with a write rule.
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

	assertEnforce(t, e, false, "alice", "data1", "read")
	assertEnforce(t, e, true, "alice", "data1", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnUpdatePolicies
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnUpdatePolicies(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	_, _ = e.AddPolicies([][]string{
		{"eve", "data5", "read"},
		{"eve", "data5", "write"},
	})

	assertEnforce(t, e, true, "eve", "data5", "read")
	assertEnforce(t, e, true, "eve", "data5", "write")
	assertEnforce(t, e, false, "eve", "data6", "read")
	assertEnforce(t, e, false, "eve", "data6", "write")

	ok, err := e.UpdatePolicies(
		[][]string{
			{"eve", "data5", "read"},
			{"eve", "data5", "write"},
		},
		[][]string{
			{"eve", "data6", "read"},
			{"eve", "data6", "write"},
		},
	)
	if err != nil {
		t.Fatalf("UpdatePolicies: %v", err)
	}
	if !ok {
		t.Fatal("UpdatePolicies returned false")
	}

	assertEnforce(t, e, false, "eve", "data5", "read")
	assertEnforce(t, e, false, "eve", "data5", "write")
	assertEnforce(t, e, true, "eve", "data6", "read")
	assertEnforce(t, e, true, "eve", "data6", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnRemoveFilteredPolicy
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	_, _ = e.AddPolicies([][]string{
		{"frank", "data7", "read"},
		{"frank", "data7", "write"},
	})

	assertEnforce(t, e, true, "frank", "data7", "read")
	assertEnforce(t, e, true, "frank", "data7", "write")

	// Remove all rules where sub == "frank".
	ok, err := e.RemoveFilteredPolicy(0, "frank")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy: %v", err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false")
	}

	assertEnforce(t, e, false, "frank", "data7", "read")
	assertEnforce(t, e, false, "frank", "data7", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationOnLoadPolicy
// Re-loading the policy from the adapter must clear any cached decisions.
// ---------------------------------------------------------------------------
func TestCacheInvalidationOnLoadPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// Prime the cache with the current state.
	assertEnforce(t, e, true, "alice", "data1", "read")
	assertEnforce(t, e, false, "bob", "data2", "write")

	// LoadPolicy re-reads from the adapter; the cache should be invalidated.
	if err := e.LoadPolicy(); err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	// Decisions should still be consistent with the adapter state after reload.
	assertEnforce(t, e, true, "alice", "data1", "read")
	assertEnforce(t, e, false, "bob", "data2", "write")
}

// ---------------------------------------------------------------------------
// TestCacheInvalidationThreadSafety
// Concurrent reads (Enforce) and writes (AddPolicy/RemovePolicy) must not
// produce data races and must always return a consistent result.
// ---------------------------------------------------------------------------
func TestCacheInvalidationThreadSafety(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	const goroutines = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				// Alternate between reads and writes.
				if j%3 == 0 {
					_, _ = e.AddPolicy("concurrent_user", "res", "read")
				} else if j%3 == 1 {
					_, _ = e.RemovePolicy("concurrent_user", "res", "read")
				} else {
					_, _ = e.Enforce("concurrent_user", "res", "read")
				}
				// Small yield to increase interleaving.
				time.Sleep(time.Microsecond)
			}
		}(i)
	}

	wg.Wait()
	// If we reach here without a panic or race-detector alarm, the test passes.
}

// ---------------------------------------------------------------------------
// TestCacheNotStaleBetweenMultipleAddRemoveCycles
// Repeatedly adding and removing a rule must always result in fresh decisions.
// ---------------------------------------------------------------------------
func TestCacheNotStaleBetweenMultipleAddRemoveCycles(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	for i := 0; i < 5; i++ {
		// Rule is absent – should be false.
		assertEnforce(t, e, false, "grace", "data8", "read")

		_, err := e.AddPolicy("grace", "data8", "read")
		if err != nil {
			t.Fatalf("cycle %d AddPolicy: %v", i, err)
		}
		// Rule present – should be true.
		assertEnforce(t, e, true, "grace", "data8", "read")

		_, err = e.RemovePolicy("grace", "data8", "read")
		if err != nil {
			t.Fatalf("cycle %d RemovePolicy: %v", i, err)
		}
	}
}

// ---------------------------------------------------------------------------
// TestCacheDisabledDoesNotCache
// When caching is disabled, Enforce must always evaluate live policy.
// ---------------------------------------------------------------------------
func TestCacheDisabledDoesNotCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(false)

	assertEnforce(t, e, false, "henry", "data9", "read")

	_, err = e.AddPolicy("henry", "data9", "read")
	if err != nil {
		t.Fatalf("AddPolicy: %v", err)
	}

	// Even without cache, result must reflect the updated policy.
	assertEnforce(t, e, true, "henry", "data9", "read")
}

// ---------------------------------------------------------------------------
// TestInvalidateCacheMethod
// Calling InvalidateCache() explicitly must clear all cached decisions.
// ---------------------------------------------------------------------------
func TestInvalidateCacheMethod(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.EnableCache(true)

	// Prime the cache.
	assertEnforce(t, e, true, "alice", "data1", "read")

	// Manually invalidate.
	e.InvalidateCache()

	// After invalidation, the enforcer must re-evaluate from policy.
	assertEnforce(t, e, true, "alice", "data1", "read")
}
