// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package engine

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestCertIndexShardedLayout verifies the R5 fix: the certificate index has
// independently locked shards, routing is deterministic, and keys spread over
// all shards while global count/resident-byte accounting stays exact.
func TestCertIndexShardedLayout(t *testing.T) {
	if certIndexShards != 16 {
		t.Fatalf("certIndexShards = %d, want 16", certIndexShards)
	}
	idx := NewCertIndex()
	for i, sh := range idx.shards {
		if sh == nil || sh.byKey == nil || sh.byIssuer == nil || sh.bySPKI == nil ||
			sh.byAgent == nil || sh.byUid == nil || sh.byCAcn == nil || sh.windows == nil {
			t.Fatalf("shard %d is not initialized", i)
		}
	}

	seen := map[int]bool{}
	for i := 0; i < 512; i++ {
		ca := fmt.Sprintf("ca-%d", i%7)
		serial := fmt.Sprintf("%040X", i)
		s1 := shardForCertKey(ca, serial)
		s2 := shardForCertKey(ca, serial)
		if s1 != s2 {
			t.Fatalf("routing for %s/%s is not deterministic: %d vs %d", ca, serial, s1, s2)
		}
		if s1 < 0 || s1 >= certIndexShards {
			t.Fatalf("shard index %d out of range", s1)
		}
		seen[s1] = true
	}
	if len(seen) < 8 {
		t.Fatalf("keys spread across only %d shards, want broad distribution", len(seen))
	}

	const total = 2000
	for i := 0; i < total; i++ {
		r := makeCert(int64(i+1), fmt.Sprintf("shard-%d.example.com", i), time.Time{})
		r.CAName = fmt.Sprintf("ca-%d", i%7)
		idx.put(r)
	}
	if idx.Len() != total {
		t.Fatalf("Len = %d, want %d", idx.Len(), total)
	}
	inShards := 0
	for _, sh := range idx.shards {
		inShards += len(sh.byKey)
	}
	if inShards != total {
		t.Fatalf("sum of shard maps = %d, want %d", inShards, total)
	}
	if idx.ResidentBytes() <= 0 {
		t.Fatal("ResidentBytes must be positive")
	}
}

// TestCertIndexShardedConcurrentPuts exercises concurrent inserts and lookups
// across shards (run under -race in CI).
func TestCertIndexShardedConcurrentPuts(t *testing.T) {
	idx := NewCertIndex()
	const (
		workers   = 8
		perWorker = 400
	)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				serial := int64(w*perWorker + i + 1)
				r := makeCert(serial, fmt.Sprintf("conc-%d.example.com", serial), time.Time{})
				idx.put(r)
				if got, ok := idx.get(r.CAName, r.SerialNumber); !ok || got != r {
					t.Errorf("lookup after concurrent put failed for %s", r.SerialNumber)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if idx.Len() != workers*perWorker {
		t.Fatalf("Len = %d, want %d", idx.Len(), workers*perWorker)
	}
}
