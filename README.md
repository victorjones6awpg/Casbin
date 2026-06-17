# Casbin CachedEnforcer

This repository provides a `CachedEnforcer` for [casbin/casbin](https://github.com/casbin/casbin) that automatically invalidates cached authorization decisions whenever policy rules change.

## The Problem

The standard Casbin `Enforcer` evaluates every `Enforce()` call against the current policy set, which can become expensive for high-throughput systems. While `CachedEnforcer` exists to memoize decisions, it does not reliably clear its cache when policies are modified through methods like `AddPolicy`, `UpdatePolicy`, or `RemoveFilteredPolicy`. This leads to stale authorization decisions being returned long after the underlying policy has changed.

## The Fix

This implementation overrides every policy mutation method to:

1. Clear the decision cache before applying the change
2. Hold an exclusive write lock so that no concurrent `Enforce()` call can read stale data
3. Delegate to the standard Casbin enforcer

Concurrent `Enforce()` calls that hit the cache proceed in parallel under a read lock. On cache miss, they escalate to a write lock, re-check the cache, and populate it only if still missing.

## Supported Methods

Every policy mutation path is covered:

| Method | Cache Invalidation |
|--------|-------------------|
| `AddPolicy` | Full clear |
| `AddPolicies` | Full clear |
| `RemovePolicy` | Full clear |
| `RemovePolicies` | Full clear |
| `UpdatePolicy` | Full clear |
| `UpdatePolicies` | Full clear |
| `RemoveFilteredPolicy` | Full clear |
| `LoadPolicy` | Full clear |
| `ClearPolicy` | Full clear |

## Usage

```go
import "github.com/victorjones6awpg/Casbin"

e, _ := casbin.NewCachedEnforcer("model.conf", "policy.csv")

// First call evaluates and caches the result.
ok, _ := e.Enforce("alice", "data1", "read")

// Policy change automatically clears the cache.
e.AddPolicy("alice", "data1", "write")

// Next Enforce re-evaluates against the updated policy.
ok, _ = e.Enforce("alice", "data1", "write") // true
```

## Tests

```bash
go test -race -v -count=1 ./...
```
