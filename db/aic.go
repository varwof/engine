// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type AICExtension struct {
	ID                 int64   `json:"id,omitempty"`
	CAName             string  `json:"ca_name"`
	SerialNumber       string  `json:"serial_number"`
	AgentID            string  `json:"agent_id"`
	PrincipalUID       string  `json:"principal_uid"`
	CapabilitiesJSON   string  `json:"capabilities_json"`
	DelegationAuthJSON *string `json:"delegation_auth_json,omitempty"`
	AICJSON            string  `json:"aic_json"`
	PQCMetadataJSON    string  `json:"pqc_metadata_json,omitempty"`
	CreatedAt          string  `json:"created_at,omitempty"`
}

const aicColumns = `ca_name, serial_number, agent_id, principal_uid, capabilities_json, delegation_auth_json, aic_json, pqc_metadata_json, created_at`

func (d *DB) InsertAICExtension(a *AICExtension) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := d.Exec(d.Rebind(`
		INSERT INTO aic_extensions (ca_name, serial_number, agent_id, principal_uid, capabilities_json, delegation_auth_json, aic_json, pqc_metadata_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		a.CAName, a.SerialNumber, a.AgentID, a.PrincipalUID, a.CapabilitiesJSON, a.DelegationAuthJSON, a.AICJSON, a.PQCMetadataJSON, now)
	return err
}

// aicRowCols is the number of columns per AIC extension row in a bulk INSERT
// (matches aicColumns).
const aicRowCols = 9

// BulkInsertAICExtensions bulk-inserts AIC extension rows and returns the
// number of rows inserted. It mirrors InsertAICExtension's plain INSERT
// semantics (no implicit deduplication) while amortizing round-trips across
// multi-row statements.
func (d *DB) BulkInsertAICExtensions(aics []*AICExtension) (int, error) {
	return d.BulkInsertAICExtensionsCtx(context.Background(), aics)
}

// BulkInsertAICExtensionsCtx is the context-aware variant of
// BulkInsertAICExtensions. The write pipeline passes a bounded context so a
// hung backend connection surfaces as an error instead of wedging the flush.
func (d *DB) BulkInsertAICExtensionsCtx(ctx context.Context, aics []*AICExtension) (int, error) {
	for i, a := range aics {
		if a == nil {
			return 0, fmt.Errorf("bulk_insert_aic_extensions: nil entry at %d", i)
		}
	}
	chunkSize := aicChunkSize(d.dialect)
	if chunkSize <= 0 {
		chunkSize = maxSQLVars / aicRowCols
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var total int
	for len(aics) > 0 {
		size := chunkSize
		if size > len(aics) {
			size = len(aics)
		}
		n, err := d.bulkInsertAICChunkCtx(ctx, aics[:size], now)
		if err != nil {
			return total + n, err
		}
		total += n
		aics = aics[size:]
	}
	return total, nil
}

// aicChunkSize returns the maximum AIC rows per bulk INSERT statement for a
// dialect. SQLite is bound by its 999-parameter-per-query limit; PG and MySQL
// follow the same 500-row chunking used for certificates.
func aicChunkSize(d Dialect) int {
	switch d.DriverName() {
	case "pgx", "mysql":
		return 500
	default: // sqlite
		return maxSQLVars / aicRowCols
	}
}

func (d *DB) bulkInsertAICChunkCtx(ctx context.Context, aics []*AICExtension, now string) (int, error) {
	if len(aics) == 0 {
		return 0, nil
	}
	n := len(aics)
	args := make([]any, 0, n*aicRowCols)
	for _, a := range aics {
		args = append(args,
			a.CAName, a.SerialNumber, a.AgentID, a.PrincipalUID,
			a.CapabilitiesJSON, a.DelegationAuthJSON, a.AICJSON,
			a.PQCMetadataJSON, now,
		)
	}
	query := d.bulkInsertAICSQL(n)
	res, err := d.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	affected, _ := res.RowsAffected()
	return int(affected), nil
}

// bulkInsertAICSQL builds the multi-row INSERT statement for n AIC rows.
func (d *DB) bulkInsertAICSQL(n int) string {
	if n < 1 {
		return ""
	}
	var query strings.Builder
	query.Grow(100 + aicRowCols*3*n)
	query.WriteString("INSERT INTO aic_extensions (" + aicColumns + ") VALUES ")
	for i := 0; i < n; i++ {
		if i > 0 {
			query.WriteByte(',')
		}
		query.WriteByte('(')
		for j := 0; j < aicRowCols; j++ {
			if j > 0 {
				query.WriteByte(',')
			}
			query.WriteString(d.dialect.Placeholder(i*aicRowCols + j))
		}
		query.WriteByte(')')
	}
	return query.String()
}

func (d *DB) GetAICExtensionByCert(caName, serial string) (*AICExtension, error) {
	row := d.QueryRow(d.Rebind(`
		SELECT id, `+aicColumns+` FROM aic_extensions WHERE ca_name=? AND serial_number=?`),
		caName, serial)
	return scanAICExtension(row)
}

func (d *DB) ListAICExtensions(caName string, limit, offset int) ([]*AICExtension, error) {
	var clauses []string
	var args []any
	if caName != "" {
		clauses = append(clauses, "ca_name = ?")
		args = append(args, caName)
	}
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, ` + aicColumns + ` FROM aic_extensions`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}
	query += ` ORDER BY created_at DESC`
	query = d.Rebind(query + ` LIMIT ? OFFSET ?`)
	args = append(args, limit, offset)

	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list aic extensions: %w", err)
	}
	defer rows.Close()

	var results []*AICExtension
	for rows.Next() {
		a, err := scanAICExtension(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, a)
	}
	return results, rows.Err()
}

type aicPQCMetadata struct {
	DASignatureAlgorithm string `json:"da_signature_algorithm"`
	PQCPolicy            string `json:"pqc_policy"`
}

func aicMatchesPQC(a *AICExtension, pqcPolicy, daAlg string) bool {
	if a == nil {
		return false
	}
	if pqcPolicy == "" && daAlg == "" {
		return true
	}
	var meta aicPQCMetadata
	if strings.TrimSpace(a.PQCMetadataJSON) == "" ||
		json.Unmarshal([]byte(a.PQCMetadataJSON), &meta) != nil {
		return false
	}
	if pqcPolicy != "" && meta.PQCPolicy != pqcPolicy {
		return false
	}
	if daAlg != "" && meta.DASignatureAlgorithm != daAlg {
		return false
	}
	return true
}

// ListAICExtensionsFiltered lists AIC extensions with optional PQC metadata
// filters and returns the full filtered total for pagination.
func (d *DB) ListAICExtensionsFiltered(caName, pqcPolicy, daAlg string, limit, offset int) ([]*AICExtension, int, error) {
	if pqcPolicy == "" && daAlg == "" {
		list, err := d.ListAICExtensions(caName, limit, offset)
		if err != nil {
			return nil, 0, err
		}
		total, err := d.CountAICExtensions(caName)
		if err != nil {
			return nil, 0, err
		}
		return list, total, nil
	}
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	query := `SELECT id, ` + aicColumns + ` FROM aic_extensions`
	var args []any
	if caName != "" {
		query += ` WHERE ca_name = ?`
		args = append(args, caName)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := d.Query(d.Rebind(query), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list aic extensions: %w", err)
	}
	defer rows.Close()
	var all []*AICExtension
	for rows.Next() {
		a, err := scanAICExtension(rows)
		if err != nil {
			return nil, 0, err
		}
		if aicMatchesPQC(a, pqcPolicy, daAlg) {
			all = append(all, a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	total := len(all)
	if offset >= total {
		return []*AICExtension{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

func (d *DB) SearchAICByAgentID(agentID string, limit, offset int) ([]*AICExtension, error) {
	if limit <= 0 {
		limit = 100
	}
	query := d.Rebind(`SELECT id, ` + aicColumns + ` FROM aic_extensions WHERE agent_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`)
	rows, err := d.Query(query, agentID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("search aic by agent: %w", err)
	}
	defer rows.Close()

	var results []*AICExtension
	for rows.Next() {
		a, err := scanAICExtension(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, a)
	}
	return results, rows.Err()
}

func (d *DB) SearchAICByPrincipalUID(principalUID string, limit, offset int) ([]*AICExtension, error) {
	if limit <= 0 {
		limit = 100
	}
	query := d.Rebind(`SELECT id, ` + aicColumns + ` FROM aic_extensions WHERE principal_uid = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`)
	rows, err := d.Query(query, principalUID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("search aic by principal: %w", err)
	}
	defer rows.Close()

	var results []*AICExtension
	for rows.Next() {
		a, err := scanAICExtension(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, a)
	}
	return results, rows.Err()
}

func (d *DB) SearchAICByCapability(schemeID string, limit, offset int) ([]*AICExtension, error) {
	if limit <= 0 {
		limit = 100
	}
	query := d.Rebind(`SELECT id, ` + aicColumns + ` FROM aic_extensions WHERE capabilities_json LIKE ? ORDER BY created_at DESC LIMIT ? OFFSET ?`)
	rows, err := d.Query(query, `%`+EscapeLike(schemeID)+`%`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("search aic by capability: %w", err)
	}
	defer rows.Close()

	var results []*AICExtension
	for rows.Next() {
		a, err := scanAICExtension(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, a)
	}
	return results, rows.Err()
}

func (d *DB) DeleteAICExtension(caName, serial string) error {
	_, err := d.Exec(d.Rebind(`DELETE FROM aic_extensions WHERE ca_name=? AND serial_number=?`), caName, serial)
	return err
}

func (d *DB) UpdateAICExtension(a *AICExtension) error {
	_, err := d.Exec(d.Rebind(`
		UPDATE aic_extensions SET agent_id=?, principal_uid=?, capabilities_json=?, delegation_auth_json=?, aic_json=?, pqc_metadata_json=?
		WHERE ca_name=? AND serial_number=?`),
		a.AgentID, a.PrincipalUID, a.CapabilitiesJSON, a.DelegationAuthJSON, a.AICJSON, a.PQCMetadataJSON, a.CAName, a.SerialNumber)
	return err
}

func (d *DB) CountAICExtensions(caName string) (int, error) {
	query := `SELECT COUNT(*) FROM aic_extensions`
	var args []any
	if caName != "" {
		query += ` WHERE ca_name = ?`
		args = append(args, caName)
	}
	var count int
	err := d.QueryRow(d.Rebind(query), args...).Scan(&count)
	return count, err
}

func (d *DB) BackfillAICExtensionsFromRefs(refs []AICBackfillRef) (int, error) {
	var missing []*AICExtension
	for _, r := range refs {
		existing, err := d.GetAICExtensionByCert(r.CAName, r.Serial)
		if err == nil && existing != nil {
			continue
		}
		missing = append(missing, &AICExtension{
			CAName:             r.CAName,
			SerialNumber:       r.Serial,
			AgentID:            r.AgentID,
			PrincipalUID:       r.PrincipalUID,
			CapabilitiesJSON:   r.CapabilitiesJSON,
			DelegationAuthJSON: r.DelegationAuthJSON,
			AICJSON:            r.AICJSON,
		})
	}
	if len(missing) == 0 {
		return 0, nil
	}
	n, err := d.BulkInsertAICExtensions(missing)
	if err != nil {
		return n, fmt.Errorf("insert backfill AIC extensions: %w", err)
	}
	return n, nil
}

type AICBackfillRef struct {
	CAName             string
	Serial             string
	AgentID            string
	PrincipalUID       string
	CapabilitiesJSON   string
	DelegationAuthJSON *string
	AICJSON            string
}

func (d *DB) ListValidAICCertRefs() ([]struct {
	CAName, Serial string
	CertDER        []byte
}, error) {
	rows, err := d.Query(`SELECT ca_name, serial_number, cert_der FROM certificates WHERE profile_used = 'agent-proxy' AND status = 'V'`)
	if err != nil {
		return nil, fmt.Errorf("query aic certs: %w", err)
	}
	defer rows.Close()
	var results []struct {
		CAName, Serial string
		CertDER        []byte
	}
	for rows.Next() {
		var r struct {
			CAName, Serial string
			CertDER        []byte
		}
		if err := rows.Scan(&r.CAName, &r.Serial, &r.CertDER); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		results = append(results, r)
	}
	return results, rows.Err()
}

func scanAICExtension(row scannable) (*AICExtension, error) {
	a := &AICExtension{}
	var daJSON, pqcJSON sql.NullString
	if err := row.Scan(&a.ID, &a.CAName, &a.SerialNumber, &a.AgentID, &a.PrincipalUID, &a.CapabilitiesJSON, &daJSON, &a.AICJSON, &pqcJSON, &a.CreatedAt); err != nil {
		return nil, err
	}
	if daJSON.Valid {
		a.DelegationAuthJSON = &daJSON.String
	}
	if pqcJSON.Valid {
		a.PQCMetadataJSON = pqcJSON.String
	}
	return a, nil
}
