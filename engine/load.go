// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package engine

import (
	"sync"

	"github.com/varwof/engine/db"
)

// loadPageSize is the batch size for paginated startup rebuilds (certs and AIC
// extensions). Paginating caps peak memory during load instead of materializing
// every row of the full table at once.
const loadPageSize = 1000

// loadWorkers is the per-page parallelism for certificate-index population.
// Each CertIndex shard has its own lock, so ingesting a page into the 16
// shards concurrently reduces startup wall time without changing memory
// semantics (R7).
const loadWorkers = 4

// loadProgressEvery logs a startup rebuild progress line every N certs.
const loadProgressEvery = 100000

// putCertPage populates the sharded certificate index for one backend page.
// Small pages run inline; larger pages split across loadWorkers goroutines.
func (e *Engine) putCertPage(certs []*db.CertRecord) {
	if len(certs) < 256 || loadWorkers <= 1 {
		for _, c := range certs {
			e.certIdx.put(c)
		}
		return
	}
	workers := loadWorkers
	if workers > len(certs) {
		workers = len(certs)
	}
	chunk := (len(certs) + workers - 1) / workers
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		start := w * chunk
		if start >= len(certs) {
			break
		}
		end := start + chunk
		if end > len(certs) {
			end = len(certs)
		}
		wg.Add(1)
		go func(part []*db.CertRecord) {
			defer wg.Done()
			for _, c := range part {
				e.certIdx.put(c)
			}
		}(certs[start:end])
	}
	wg.Wait()
}

// load performs a full in-memory rebuild from the backend database. Memory is
// authoritative after this returns; any later drift converges through idempotent
// backend writes or a future restart.
func (e *Engine) load() error {
	offset := 0
	nextProgress := loadProgressEvery
	var revoked []*db.CertRecord
	for {
		certs, err := e.DB().ListAllCertsPage(loadPageSize, offset)
		if err != nil {
			return err
		}
		e.putCertPage(certs)
		for _, c := range certs {
			if c.Status == "R" {
				revoked = append(revoked, c)
			}
		}
		offset += len(certs)
		if offset >= nextProgress {
			e.opts.Logger.Info("engine: rebuild progress", "certs_loaded", offset)
			nextProgress += loadProgressEvery
		}
		if len(certs) < loadPageSize {
			break
		}
	}
	// Build each CA's revoked-CRL window in one sort+insert pass instead of
	// O(n^2) per-record order-slice insertion at startup.
	e.revoked.putAll(revoked)

	nonces, err := e.DB().ListNonces()
	if err != nil {
		return err
	}
	for _, n := range nonces {
		e.nonces.load(n.Nonce, n.Used, n.Created.Add(e.opts.NonceTTL))
	}

	daNonces, err := e.DB().ListDANonces()
	if err != nil {
		return err
	}
	for _, n := range daNonces {
		// DA nonces are "used" the moment they are stored (spent to mint an
		// AIC); presence in the set is the replay-protection signal.
		e.daNonces.load(n.Nonce, true, n.Created.Add(e.opts.NonceTTL))
	}

	subCas, err := e.DB().ListSubCAs("")
	if err != nil {
		return err
	}
	for _, s := range subCas {
		e.subCas.put(s)
	}

	anchors, err := e.DB().ListTrustAnchors(nil)
	if err != nil {
		return err
	}
	for _, a := range anchors {
		e.trust.put(a)
	}

	users, err := e.DB().ListRBACUsers()
	if err != nil {
		return err
	}
	for i := range users {
		e.users.put(&users[i])
	}

	// Paginate the token rebuild so a large API-token store cannot exhaust
	// memory during startup (finding 17).
	offset = 0
	for {
		tokens, err := e.DB().ListAllTokenHashesPage(loadPageSize, offset)
		if err != nil {
			return err
		}
		for i := range tokens {
			e.tokens.put(tokens[i])
		}
		if len(tokens) < loadPageSize {
			break
		}
		offset += len(tokens)
	}

	offset = 0
	for {
		aics, err := e.DB().ListAICExtensions("", loadPageSize, offset)
		if err != nil {
			return err
		}
		for _, a := range aics {
			e.aic.put(a)
		}
		if len(aics) < loadPageSize {
			break
		}
		offset += len(aics)
	}

	e.loaded.Store(true)
	return nil
}
