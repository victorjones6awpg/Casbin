package main

import (
	"testing"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
)

func newTestEnforcer() *casbin.Enforcer {
	m, _ := model.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
`)
	e, _ := casbin.NewEnforcer(m)
	return e
}

func TestCacheInvalidationOnAdd(t *testing.T) {
	ce := NewCachedEnforcer(newTestEnforcer())
	
	if res, _ := ce.Enforce("alice", "data1", "read"); res {
		t.Error("Expected false")
	}

	ce.AddPolicy("alice", "data1", "read")

	if res, _ := ce.Enforce("alice", "data1", "read"); !res {
		t.Error("Expected true after AddPolicy")
	}
}

func TestCacheInvalidationOnRemove(t *testing.T) {
	ce := NewCachedEnforcer(newTestEnforcer())
	ce.AddPolicy("alice", "data1", "read")
	
	if res, _ := ce.Enforce("alice", "data1", "read"); !res {
		t.Error("Expected true")
	}

	ce.RemovePolicy("alice", "data1", "read")

	if res, _ := ce.Enforce("alice", "data1", "read"); res {
		t.Error("Expected false after RemovePolicy")
	}
}

func TestCacheInvalidationOnUpdate(t *testing.T) {
	ce := NewCachedEnforcer(newTestEnforcer())
	ce.AddPolicy("alice", "data1", "read")
	
	if res, _ := ce.Enforce("alice", "data1", "read"); !res {
		t.Error("Expected true")
	}

	ce.UpdatePolicy([]string{"alice", "data1", "read"}, []string{"alice", "data1", "write"})

	if res, _ := ce.Enforce("alice", "data1", "read"); res {
		t.Error("Expected false after UpdatePolicy")
	}
	if res, _ := ce.Enforce("alice", "data1", "write"); !res {
		t.Error("Expected true after UpdatePolicy")
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	ce := NewCachedEnforcer(newTestEnforcer())

	done := make(chan bool)
	go func() {
		for i := 0; i < 1000; i++ {
			ce.Enforce("alice", "data1", "read")
		}
		done <- true
	}()

	go func() {
		for i := 0; i < 1000; i++ {
			if i%2 == 0 {
				ce.AddPolicy("alice", "data1", "read")
			} else {
				ce.RemovePolicy("alice", "data1", "read")
			}
		}
		done <- true
	}()

	<-done
	<-done
}
