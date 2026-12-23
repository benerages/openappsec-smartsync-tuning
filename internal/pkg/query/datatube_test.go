// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package query

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net/url"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	fogerrors "openappsec.io/errors"
)

type config map[string]string

func (c config) GetString(key string) (string, error)      { return c[key], nil }
func (c config) IsSet(key string) bool                     { return c[key] != "" }
func (c config) GetDuration(string) (time.Duration, error) { return time.Minute, nil }

// queries are the names of themselves
type queries struct{ GenQueries }

func (queries) GetGeneralStatsQuery(string) string { return "stats" }
func (queries) GetElapsedTime(string) string       { return "elapsed" }
func (queries) GetTotalRequests(string) string     { return "total" }
func (queries) GetNumOfRequests(string) string     { return "number" }
func (queries) ParseError(error) fogerrors.Class   { return fogerrors.ClassInternal }

// database is a driver whose queries give these rows, or an error if there are none for the query
type database struct {
	columns []string
	rows    map[string][]driver.Value
	opened  atomic.Value
}

func (d *database) Open(dsn string) (driver.Conn, error) {
	d.opened.Store(dsn)
	return connection{d}, nil
}

type connection struct{ *database }

func (connection) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (connection) Close() error                        { return nil }
func (connection) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }
func (c connection) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	row, ok := c.rows[query]
	if !ok {
		return nil, errors.New("the query failed")
	}
	return &result{c.columns, row}, nil
}

type result struct {
	columns []string
	row     []driver.Value
}

func (r *result) Columns() []string { return r.columns }
func (r *result) Close() error      { return nil }
func (r *result) Next(out []driver.Value) error {
	if r.row == nil {
		return io.EOF
	}
	copy(out, r.row)
	r.row = nil
	return nil
}

func newAdapter(t *testing.T, d *database, password string) *Adapter {
	t.Helper()
	a, err := NewAdapter(context.Background(), config{confKeyQueryDBHost: "db", confKeyQueryDBPort: "5432",
		confKeyQueryDBUser: "user", confKeyQueryDBPass: password, confKeyQueryDBSSLMode: "disable"}, queries{}, d)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestStatisticsReportFailedQueries(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1)) // so that several results are ready at once
	for _, failing := range []string{"stats", "elapsed", "total"} {
		rows := map[string][]driver.Value{"stats": nil, "elapsed": nil, "total": nil}
		delete(rows, failing)
		a := newAdapter(t, &database{rows: rows}, "x")
		missed := 0
		for range 2000 {
			if _, err := a.GeneralLogQuery(context.Background(), "T"); err == nil {
				missed++
			}
		}
		if missed > 0 {
			t.Errorf("%v: %v of 2000 errors are missed", failing, missed)
		}
	}
}

func TestAnyPassword(t *testing.T) {
	for _, password := range []string{"simple", "50%off", "a@b:c/d?e#f", "with space", "ü%40"} {
		d := &database{}
		_ = newAdapter(t, d, password).db.Ping()
		dsn, err := url.Parse(d.opened.Load().(string))
		if err != nil {
			t.Errorf("%q: %v", password, err)
			continue
		}
		if got, _ := dsn.User.Password(); got != password || dsn.Host != "db:5432" || dsn.Query().Get("sslmode") != "disable" {
			t.Errorf("%q: password %q, host %q, %q", password, got, dsn.Host, dsn.RawQuery)
		}
	}
}

func TestOneConnectionToCreateTheDatabase(t *testing.T) {
	a := newAdapter(t, &database{}, "x")
	if err := a.rootDB.Ping(); err != nil {
		t.Fatal(err)
	}
	if stats := a.rootDB.Stats(); stats.MaxOpenConnections != 1 || stats.OpenConnections != 0 {
		t.Errorf("%+v", stats)
	}
}

func TestNumberOfRequests(t *testing.T) {
	d := &database{columns: []string{"tenant_id", "number_of_requests"}, rows: map[string][]driver.Value{"number": {"", int64(7)}}}
	if got, err := newAdapter(t, d, "x").GetNumOfRequests(context.Background(), "T"); err != nil || got != 7 {
		t.Errorf("%v, %v", got, err)
	}
	d.rows["number"][1] = nil // the sum of no rows
	if _, err := newAdapter(t, d, "x").GetNumOfRequests(context.Background(), "T"); !fogerrors.IsClass(err, fogerrors.ClassNotFound) {
		t.Errorf("without requests: %v", err)
	}
}
