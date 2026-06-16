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

func TestCachedEnforcer(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Initial enforcement should return true for alice/data1/read
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1")
	}

	// Result should be cached - calling again should return the same result
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected cached result to be true for alice/data1/read")
	}
}

func TestCachedEnforcerCacheInvalidationOnRemovePolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Enforce to populate cache
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1")
	}

	// Remove the policy
	ok, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatalf("RemovePolicy error: %v", err)
	}
	if !ok {
		t.Error("Expected policy to be removed")
	}

	// After removing the policy, cache should be invalidated and enforcement should return false
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if result {
		t.Error("Expected alice NOT to be able to read data1 after policy removal (stale cache bug)")
	}
}

func TestCachedEnforcerCacheInvalidationOnAddPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// alice can't write data1 initially
	result, err := e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if result {
		t.Error("Expected alice NOT to be able to write data1 initially")
	}

	// Add a policy granting alice write access
	ok, err := e.AddPolicy("alice", "data1", "write")
	if err != nil {
		t.Fatalf("AddPolicy error: %v", err)
	}
	if !ok {
		t.Error("Expected policy to be added")
	}

	// After adding the policy, cache should be invalidated
	result, err = e.Enforce("alice", "data1", "write")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to write data1 after adding policy (stale cache bug)")
	}
}

func TestCachedEnforcerCacheInvalidationOnLoadPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Populate cache
	_, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}

	// Load policy should invalidate cache
	err = e.LoadPolicy()
	if err != nil {
		t.Fatalf("LoadPolicy error: %v", err)
	}

	// Enforcement should still work correctly after LoadPolicy
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1 after reload")
	}
}

func TestCachedEnforcerDisableCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	e.EnableCache(false)

	// Even without cache, enforcement should work correctly
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1 (no cache)")
	}
}

func TestCachedEnforcerExpireTime(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Set very short expire time
	e.SetExpireTime(50 * time.Millisecond)

	// Populate cache
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected true on first enforce")
	}

	// Wait for cache to expire
	time.Sleep(100 * time.Millisecond)

	// Should re-evaluate from policy (not from expired cache)
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected true after cache expiry (policy still exists)")
	}
}

func TestCachedEnforcerInvalidateCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Populate cache
	_, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}

	// Manually invalidate cache
	e.InvalidateCache()

	// Should still work correctly after manual invalidation
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1 after manual cache invalidation")
	}
}

func TestCachedEnforcerRemoveFilteredPolicy(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatalf("Failed to create CachedEnforcer: %v", err)
	}

	// Cache the result
	result, err := e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if !result {
		t.Error("Expected alice to be able to read data1")
	}

	// Remove all alice's policies via filtered removal
	ok, err := e.RemoveFilteredPolicy(0, "alice")
	if err != nil {
		t.Fatalf("RemoveFilteredPolicy error: %v", err)
	}
	if !ok {
		t.Error("Expected policies to be removed")
	}

	// Cache should be invalidated
	result, err = e.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatalf("Enforce error: %v", err)
	}
	if result {
		t.Error("Expected alice NOT to be able to read data1 after all policies removed (stale cache bug)")
	}
}
