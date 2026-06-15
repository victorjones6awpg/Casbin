package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// DummyWatcher for testing watcher invalidation
type DummyWatcher struct {
	callback func(string)
}

func (w *DummyWatcher) SetUpdateCallback(cb func(string)) error {
	w.callback = cb
	return nil
}

func (w *DummyWatcher) Update() error {
	if w.callback != nil {
		w.callback("")
	}
	return nil
}

func (w *DummyWatcher) Close() {}

func TestCacheInvalidationOnAdd(t *testing.T) {
	e, err := NewCachedEnforcer("model.conf", "policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// alice can read data1 (true)
	// bob cannot read data1 (false, cached)
	ok, err := e.Enforce("bob", "data1", "read")
	if err != nil || ok {
		t.Fatalf("expected false, got %v, err: %v", ok, err)
	}

	// Add policy for bob
	added, err := e.AddPolicy("bob", "data1", "read")
	if err != nil || !added {
		t.Fatalf("failed to add policy, err: %v", err)
	}

	// Enforce again; cache should be invalidated so bob gets true
	ok, err = e.Enforce("bob", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("expected true, got %v, err: %v", ok, err)
	}
}

func TestCacheInvalidationOnRemove(t *testing.T) {
	e, err := NewCachedEnforcer("model.conf", "policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// alice can read data1 (true, cached)
	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("expected true, got %v, err: %v", ok, err)
	}

	// Remove policy for alice
	removed, err := e.RemovePolicy("alice", "data1", "read")
	if err != nil || !removed {
		t.Fatalf("failed to remove policy, err: %v", err)
	}

	// Enforce again; cache should be invalidated so alice gets false
	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil || ok {
		t.Fatalf("expected false, got %v, err: %v", ok, err)
	}
}

func TestCacheInvalidationOnUpdate(t *testing.T) {
	e, err := NewCachedEnforcer("model.conf", "policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	// alice can read data1 (true, cached)
	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("expected true, got %v, err: %v", ok, err)
	}

	// Update policy for alice to data2
	updated, err := e.UpdatePolicy([]string{"alice", "data1", "read"}, []string{"alice", "data2", "read"})
	if err != nil || !updated {
		t.Fatalf("failed to update policy, err: %v", err)
	}

	// Enforce alice on data1; should be false now
	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil || ok {
		t.Fatalf("expected false for data1, got %v, err: %v", ok, err)
	}

	// Enforce alice on data2; should be true
	ok, err = e.Enforce("alice", "data2", "read")
	if err != nil || !ok {
		t.Fatalf("expected true for data2, got %v, err: %v", ok, err)
	}
}

func TestWatcherCacheInvalidation(t *testing.T) {
	// 建立一個測試用的臨時 csv，因為 watcher 回調會呼叫 LoadPolicy() 重新從實體檔案載入。
	// 如果我們直接在記憶體中用 RemovePolicy，呼叫 LoadPolicy() 時會被 policy.csv 覆蓋回來！
	// 所以我們必須在 test 裡面動態讀寫一個臨時的 csv 檔。
	tmpCSV := "policy_tmp.csv"
	content := []byte("p, alice, data1, read\n")
	if err := os.WriteFile(tmpCSV, content, 0666); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpCSV)

	e, err := NewCachedEnforcer("model.conf", tmpCSV)
	if err != nil {
		t.Fatal(err)
	}

	w := &DummyWatcher{}
	err = e.SetWatcher(w)
	if err != nil {
		t.Fatal(err)
	}

	// alice can read data1 (true, cached)
	ok, err := e.Enforce("alice", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("expected true, got %v, err: %v", ok, err)
	}

	// 在背後直接修改該臨時 csv 檔案（模擬外部節點修改了資料庫/檔案），移除 alice
	if err := os.WriteFile(tmpCSV, []byte(""), 0666); err != nil {
		t.Fatal(err)
	}

	// 此時尚未觸發 Watcher，因為 cache 的關係，應該依然回傳 true (cached)
	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil || !ok {
		t.Fatalf("expected cached true, got %v", ok)
	}

	// 現在觸發 Watcher，這會呼叫 InvalidateCache() 並 LoadPolicy() (加載了被我們清空的 csv)
	err = w.Update()
	if err != nil {
		t.Fatal(err)
	}

	// 再次驗證，此時 cache 被清空且重新 Load 了，alice 應該回傳 false
	ok, err = e.Enforce("alice", "data1", "read")
	if err != nil || ok {
		t.Fatalf("expected false after watcher update, got %v", ok)
	}
}

func TestConcurrentReadWrite(t *testing.T) {
	e, err := NewCachedEnforcer("model.conf", "policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// concurrent readers
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = e.Enforce("alice", "data1", "read")
					_, _ = e.Enforce("bob", "data1", "read")
				}
			}
		}()
	}

	// concurrent writers
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				sub := fmt.Sprintf("user_%d_%d", id, j)
				_, _ = e.AddPolicy(sub, "data1", "read")
				_, _ = e.RemovePolicy(sub, "data1", "read")
				_, _ = e.UpdatePolicy([]string{"alice", "data1", "read"}, []string{"alice", "data1", "read"})
				_ = e.LoadPolicy()
			}
		}(i)
	}

	// run for a bit
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}
