//go:build integration

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
	"github.com/ferriskey/ferriskey-go/internal/localenv"
)

func TestBackend(t *testing.T) {
	admin, err := localenv.Admin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	realm := fmt.Sprintf("backend-%d", time.Now().UnixNano())
	if _, err := admin.Realms.Create(t.Context(), ferriskey.NewRealm{Name: realm}); err != nil {
		t.Fatal(err)
	}
	credentials, err := localenv.CreateServiceAccount(t.Context(), admin, realm)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ferriskey.New(ferriskey.Config{URL: localenv.URL, Credentials: credentials})
	if err != nil {
		t.Fatal(err)
	}
	backend := newHandler(client.Realm(realm).Users)

	call := func(method, path, body string, status int) string {
		t.Helper()
		recorder := httptest.NewRecorder()
		backend.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body)))
		if recorder.Code != status {
			t.Fatalf("%s %s = %d %s, want %d", method, path, recorder.Code, recorder.Body, status)
		}
		return recorder.Body.String()
	}

	const alice = `{"username":"alice","email":"alice@example.com"}`
	var created userOutput
	if err := json.Unmarshal([]byte(call(http.MethodPost, "/users", alice, http.StatusCreated)), &created); err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, "/users", alice, http.StatusConflict)
	call(http.MethodPost, "/users", `{`, http.StatusBadRequest)
	call(http.MethodPost, "/users", `{}`, http.StatusBadRequest)
	if found := call(http.MethodGet, "/users?search=ali", "", http.StatusOK); !strings.Contains(found, created.ID) {
		t.Fatalf("search = %s", found)
	}
	call(http.MethodPost, "/users/"+created.ID+"/disable", "", http.StatusOK)
	read := call(http.MethodGet, "/users/"+created.ID, "", http.StatusOK)
	if !strings.Contains(read, `"enabled":false`) || !strings.Contains(read, "alice@example.com") {
		t.Fatalf("read = %s", read)
	}
	call(http.MethodDelete, "/users/"+created.ID, "", http.StatusNoContent)
	call(http.MethodGet, "/users/"+created.ID, "", http.StatusNotFound)
}
