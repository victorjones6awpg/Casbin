package main

import (
	"sync"
	"testing"
)

func TestCacheInvalidationOnAdd(t *testing.T) {
	e := NewCachedEnforcer()
	
	// Enforce should cache false
	res := e.Enforce("request1", false)
	if res != false {
		t.Errorf("Expected false, got %v", res)
	}

	// AddPolicy should invalidate cache
	e.AddPolicy()
	
	// Enforce should return true now (simulated)
	res2 := e.Enforce("request1", true)
	if res2 != true {
		t.Errorf("Expected true, got %v", res2)
	}
}

func TestCacheInvalidationOnRemove(t *testing.T) {
	e := NewCachedEnforcer()
	
	// Enforce should cache true
	res := e.Enforce("request2", true)
	if res != true {
		t.Errorf("Expected true, got %v", res)
	}

	// RemovePolicy should invalidate cache
	e.RemovePolicy()
	
	// Enforce should return false now
	res2 := e.Enforce("request2", false)
	if res2 != false {
		t.Errorf("Expected false, got %v", res2)
	}
}

func TestCacheInvalidationOnUpdate(t *testing.T) {
	e := NewCachedEnforcer()
	
	res := e.Enforce("request3", false)
	if res != false {
		t.Errorf("Expected false, got %v", res)
	}

	// UpdatePolicy should invalidate cache
	e.UpdatePolicy()
	
	res2 := e.Enforce("request3", true)
	if res2 != true {
		t.Errorf("Expected true, got %v", res2)
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	e := NewCachedEnforcer()
	var wg sync.WaitGroup

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.Enforce("request", true)
		}()
	}

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.AddPolicy()
			e.RemovePolicy()
		}()
	}

	wg.Wait()
}