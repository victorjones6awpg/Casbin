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
	"testing"
	"time"
)

func testCachedEnforce(t *testing.T, e *CachedEnforcer, sub, obj, act string, res bool) {
	t.Helper()
	result, err := e.Enforce(sub, obj, act)
	if err != nil {
		t.Fatalf("Enforce(%s, %s, %s) returned error: %v", sub, obj, act, err)
	}
	if result != res {
		t.Errorf("Enforce(%s, %s, %s) = %v, want %v", sub, obj, act, result, res)
	}
}

func TestCachedEnforcer_Basic(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testCachedEnforce(t, e, "alice", "data1", "read", true)
	testCachedEnforce(t, e, "alice", "data1", "write", false)
	testCachedEnforce(t, e, "bob", "data2", "write", true)
}

// TestCachedEnforcer_InvalidateOnAddPolicy verifies that adding a policy
// clears the cache so that the new rule is reflected immediately.
func TestCachedEnforcer_InvalidateOnAddPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Prime the cache — alice cannot write data1.
	testCachedEnforce(t, e, "alice", "data1", "write", false)

	// Add a rule that allows alice to write data1.
	ok, err := e.AddPolicy("alice", "data1", "write")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("AddPolicy returned false")
	}

	// Cache must have been invalidated — the new decision must be true.
	testCachedEnforce(t, e, "alice", "data1", "write", true)
}

// TestCachedEnforcer_InvalidateOnRemovePolicy verifies that removing a policy
// clears the cache so that the removal is reflected immediately.
func TestCachedEnforcer_InvalidateOnRemovePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Prime the cache — alice can read data1.
	testCachedEnforce(t, e, "alice", "data1", "read", true)

	// Remove that rule.
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("RemovePolicy returned false")
	}

	// Cache must have been invalidated — the new decision must be false.
	testCachedEnforce(t, e, "alice", "data1", "read", false)
}

// TestCachedEnforcer_InvalidateOnUpdatePolicy verifies that updating a policy
// clears the cache.
func TestCachedEnforcer_InvalidateOnUpdatePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Prime the cache.
	testCachedEnforce(t, e, "alice", "data1", "read", true)
	testCachedEnforce(t, e, "alice", "data2", "read", false)

	// Update alice's rule from data1 to data2.
	ok, err := e.UpdatePolicy([]string{"alice", "data1", "read"}, []string{"alice", "data2", "read"})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("UpdatePolicy returned false")
	}

	// Old access must now be denied, new access must be allowed.
	testCachedEnforce(t, e, "alice", "data1", "read", false)
	testCachedEnforce(t, e, "alice", "data2", "read", true)
}

// TestCachedEnforcer_InvalidateOnRemoveFilteredPolicy verifies that
// RemoveFilteredPolicy clears the cache.
func TestCachedEnforcer_InvalidateOnRemoveFilteredPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// Prime the cache.
	testCachedEnforce(t, e, "alice", "data1", "read", true)

	ok, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("RemoveFilteredPolicy returned false")
	}

	testCachedEnforce(t, e, "alice", "data1", "read", false)
}

// TestCachedEnforcer_InvalidateCache checks that InvalidateCache works
// directly and that Enforce re-evaluates afterwards.
func TestCachedEnforcer_InvalidateCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	testCachedEnforce(t, e, "alice", "data1", "read", true)

	// Manually invalidate and make sure we can still get correct results.
	e.InvalidateCache()

	testCachedEnforce(t, e, "alice", "data1", "read", true)
}

// TestCachedEnforcer_CacheExpiry verifies that expired entries are not served.
func TestCachedEnforcer_CacheExpiry(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	e.SetExpireTime(50 * time.Millisecond)

	testCachedEnforce(t, e, "alice", "data1", "read", true)

	// Wait for the cache entry to expire.
	time.Sleep(100 * time.Millisecond)

	// The entry has expired; it should be re-evaluated and still correct.
	testCachedEnforce(t, e, "alice", "data1", "read", true)
}

// TestCachedEnforcer_DisableCache verifies that when caching is disabled
// every call goes directly to the enforcer.
func TestCachedEnforcer_DisableCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	e.EnableCache(false)

	testCachedEnforce(t, e, "alice", "data1", "read", true)
	testCachedEnforce(t, e, "alice", "data1", "write", false)
}
