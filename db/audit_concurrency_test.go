// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestLogAuditConcurrentHandlesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	d1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d1.Close()
	d2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			if err := d1.LogAudit("u", "127.0.0.1:1", "POST", "/a", "test", strconv.Itoa(n)); err != nil {
				t.Errorf("d1 LogAudit: %v", err)
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			if err := d2.LogAudit("u", "127.0.0.1:2", "POST", "/b", "test", strconv.Itoa(n+100)); err != nil {
				t.Errorf("d2 LogAudit: %v", err)
			}
		}(i)
	}
	wg.Wait()
	n, err := d1.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if n != 20 {
		t.Fatalf("entries = %d, want 20", n)
	}
}
