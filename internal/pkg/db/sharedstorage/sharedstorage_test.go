// Part of the fork of benerages, under the Apache License, Version 2.0, see LICENSE

package sharedstorage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openappsec.io/smartsync-tuning/models"
)

type config string

func (c config) GetString(string) (string, error) { return string(c), nil }

func TestReportAssetReturnsTheErrorOfTheStorage(t *testing.T) {
	for status, wantError := range map[int]bool{http.StatusOK: false, http.StatusInternalServerError: true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("{}"))
				return
			}
			w.WriteHeader(status)
		}))
		a, err := NewAdapter(config(strings.TrimPrefix(server.URL, "http://")))
		if err != nil {
			t.Fatal(err)
		}
		err = a.ReportAsset(context.Background(), models.ReportTuning, "T", "A", []models.TuneEvent{})
		if (err != nil) != wantError {
			t.Errorf("status %v: error %v", status, err)
		}
		server.Close()
	}
}
