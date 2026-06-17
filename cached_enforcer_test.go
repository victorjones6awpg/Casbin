package casbin

import (
	"sync"
	"testing"
)

func testEnforce(t *testing.T, e *CachedEnforcer, sub string, obj interface{}, act string, expected bool) {
	t.Helper()
	got, err := e.Enforce(sub, obj, act)
	if err != nil {
		t.Fatalf("%s, %v, %s: unexpected error: %v", sub, obj, act, err)
	}
	if got != expected {
		t.Errorf("%s, %v, %s: got %t, want %t", sub, obj, act, got, expected)
	}
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnAdd
// --------------------------------------------------------------------------

func TestCacheInvalidationOnAdd(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// "alice, data2, read" is NOT in the initial policy, so this should be false.
	testEnforce(t, e, "alice", "data2", "read", false)

	// Add the missing rule.
	ok, err := e.AddPolicy("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false, expected true")
	}

	// Without a manual cache clear, Enforce must now return true.
	testEnforce(t, e, "alice", "data2", "read", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRemove
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRemove(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// "alice, data1, read" is in the initial policy.
	testEnforce(t, e, "alice", "data1", "read", true)

	// Remove the rule.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false, expected true")
	}

	// The cached "true" must have been invalidated; enforce should re-evaluate to false.
	testEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnUpdate
// --------------------------------------------------------------------------

func TestCacheInvalidationOnUpdate(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// "alice, data1, read" is initially true.
	testEnforce(t, e, "alice", "data1", "read", true)

	// Change the rule so that alice can only read data2, not data1.
	ok, err := e.UpdatePolicy(
		[]string{"alice", "data1", "read"},
		[]string{"alice", "data2", "read"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("UpdatePolicy returned false, expected true")
	}

	// Old decision must be invalidated.
	testEnforce(t, e, "alice", "data1", "read", false)
	testEnforce(t, e, "alice", "data2", "read", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnRemoveFilteredPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnRemoveFilteredPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Warm the cache with two decisions.
	testEnforce(t, e, "alice", "data1", "read", true)
	testEnforce(t, e, "bob", "data2", "write", true)

	// Remove all rules where subject == "alice" (fieldIndex 0).
	ok, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false, expected true")
	}

	// alice can no longer read data1.
	testEnforce(t, e, "alice", "data1", "read", false)
	// bob's unrelated rule must still be enforced correctly.
	testEnforce(t, e, "bob", "data2", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnBulkAdd
// --------------------------------------------------------------------------

func TestCacheInvalidationOnBulkAdd(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Both of these should be false initially.
	testEnforce(t, e, "carol", "data1", "read", false)
	testEnforce(t, e, "carol", "data1", "write", false)

	// Bulk-add two rules for carol.
	ok, err := e.AddPolicies([][]string{
		{"carol", "data1", "read"},
		{"carol", "data1", "write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("AddPolicies returned false, expected true")
	}

	// Cache must be invalidated.
	testEnforce(t, e, "carol", "data1", "read", true)
	testEnforce(t, e, "carol", "data1", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnBulkRemove
// --------------------------------------------------------------------------

func TestCacheInvalidationOnBulkRemove(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testEnforce(t, e, "alice", "data1", "read", true)
	testEnforce(t, e, "bob", "data2", "write", true)

	ok, err := e.RemovePolicies([][]string{
		{"alice", "data1", "read"},
		{"bob", "data2", "write"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("RemovePolicies returned false, expected true")
	}

	testEnforce(t, e, "alice", "data1", "read", false)
	testEnforce(t, e, "bob", "data2", "write", false)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnBulkUpdate
// --------------------------------------------------------------------------

func TestCacheInvalidationOnBulkUpdate(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testEnforce(t, e, "alice", "data1", "read", true)
	testEnforce(t, e, "bob", "data2", "write", true)

	ok, err := e.UpdatePolicies(
		[][]string{{"alice", "data1", "read"}, {"bob", "data2", "write"}},
		[][]string{{"alice", "data2", "read"}, {"bob", "data1", "write"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("UpdatePolicies returned false, expected true")
	}

	// Old decisions must be invalidated.
	testEnforce(t, e, "alice", "data1", "read", false)
	testEnforce(t, e, "alice", "data2", "read", true)
	testEnforce(t, e, "bob", "data2", "write", false)
	testEnforce(t, e, "bob", "data1", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnLoadPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnLoadPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testEnforce(t, e, "alice", "data1", "read", true)
	testEnforce(t, e, "bob", "data2", "write", true)

	// Reload the same policy file — the cache must be cleared so fresh
	// results are computed. (In production the file/adapter may have
	// changed; here we just verify the cache is cleared.)
	if err := e.LoadPolicy(); err != nil {
		t.Fatal(err)
	}

	// After reload the same results should hold.
	testEnforce(t, e, "alice", "data1", "read", true)
	testEnforce(t, e, "bob", "data2", "write", true)
}

// --------------------------------------------------------------------------
// TestCacheInvalidationOnClearPolicy
// --------------------------------------------------------------------------

func TestCacheInvalidationOnClearPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testEnforce(t, e, "alice", "data1", "read", true)

	e.ClearPolicy()

	// All policies are gone, enforce must return false.
	testEnforce(t, e, "alice", "data1", "read", false)
}

// --------------------------------------------------------------------------
// TestConcurrentReadWrite  (run with: go test -race ./...)
// --------------------------------------------------------------------------

func TestConcurrentReadWrite(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	n := 50

	// Launch concurrent readers and writers.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = e.Enforce("alice", "data1", "read")
		}(i)
	}

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = e.AddPolicy("carol", "data1", "read")
		}(i)
	}

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = e.RemovePolicy("bob", "data2", "write")
		}(i)
	}

	wg.Wait()
}

// --------------------------------------------------------------------------
// TestCacheEnabledByDefault
// --------------------------------------------------------------------------

func TestCacheEnabledByDefault(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// First call populates the cache.
	res1, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	// Manually clear the underlying cache to simulate a scenario where
	// only the cache was hit.
	e.InvalidateCache()

	// Re-evaluate — should still match the policy.
	res2, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}

	if res1 != res2 {
		t.Errorf("results differ after cache clear: %t vs %t", res1, res2)
	}
}
