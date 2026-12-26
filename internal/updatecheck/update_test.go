package updatecheck

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckUpdateAvailableAndCurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing User-Agent")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v0.3.0","html_url":"https://github.com/edragon12/snuglai-scan/releases/tag/v0.3.0"}`))
	}))
	defer srv.Close()

	got, err := Check("0.2.10", srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if !got.UpdateAvail || got.Latest != "0.3.0" {
		t.Fatalf("%+v", got)
	}
	out := Format(got)
	for _, want := range []string{"Update available", BrewUpgrade, ReleasesPage} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	notice := Notice(got)
	for _, want := range []string{"Update available: v0.3.0 (current: v0.2.10)", BrewUpgrade, "Releases"} {
		if !strings.Contains(notice, want) {
			t.Errorf("notice missing %q: %s", want, notice)
		}
	}

	got, err = Check("0.3.0", srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if got.UpdateAvail {
		t.Fatal("same version should be up to date")
	}
	if Notice(got) != "" {
		t.Fatal("up-to-date result should have an empty notice")
	}
	if !strings.Contains(Format(got), "up to date") {
		t.Fatal(Format(got))
	}
}

func TestCheckNewerLocalAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v0.2.10"}`))
	}))
	defer srv.Close()
	got, err := Check("0.3.0", srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if got.UpdateAvail {
		t.Fatal("newer local build should not claim an update")
	}

	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer missing.Close()
	if _, err := Check("0.3.0", missing.URL, missing.Client()); err == nil {
		t.Fatal("404 should error")
	}
}
