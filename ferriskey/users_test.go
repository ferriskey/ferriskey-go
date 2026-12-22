package ferriskey_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

const aliceBody = `{"data":{"id":"u1","username":"alice","firstname":"Alice","lastname":null,"email":"alice@example.com",
"email_verified":true,"enabled":false,"required_actions":["configure_otp"],"created_at":"2026-12-22T03:30:37.640505Z",
"updated_at":"2026-12-22T03:30:37.640505Z","locked_until":null,"realm":{"id":"r1"}}}`

func answering(bodies ...string) *fakeServer {
	return &fakeServer{api: func(attempt int, _ recorded) (*http.Response, error) {
		return reply(200, bodies[min(attempt, len(bodies))-1]), nil
	}}
}

func users(t *testing.T, server *fakeServer) *ferriskey.UsersService {
	t.Helper()
	return newClient(t, server, service).Realm("acme").Users
}

func TestUsersCreate(t *testing.T) {
	server := answering(aliceBody)
	user, err := users(t, server).Create(t.Context(), ferriskey.NewUser{Username: "alice", Email: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 22, 3, 30, 37, 640505000, time.UTC)
	want := ferriskey.User{
		ID: "u1", Username: "alice", FirstName: "Alice", Email: "alice@example.com", EmailVerified: true,
		RequiredActions: []ferriskey.RequiredAction{ferriskey.ConfigureOTP}, CreatedAt: created, UpdatedAt: created,
	}
	if !reflect.DeepEqual(user, want) {
		t.Fatalf("user = %+v", user)
	}
	call := server.calls[0]
	if call.method != http.MethodPost || call.url.Path != "/realms/acme/users" || call.body != `{"username":"alice","email":"alice@example.com"}` {
		t.Fatalf("call = %+v", call)
	}
}

func TestUsersCreateReportsDuplicatesAsConflicts(t *testing.T) {
	server := &fakeServer{api: func(int, recorded) (*http.Response, error) {
		return reply(400, `{"code":"E_BAD_REQUEST","reason":"username_already_exists","message":"exists"}`), nil
	}}
	_, err := users(t, server).Create(t.Context(), ferriskey.NewUser{Username: "alice"})
	if !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

func TestUsersUpdateKeepsUntouchedFields(t *testing.T) {
	server := answering(aliceBody, `{"data":{"id":"u1","username":"alice","lastname":"Martin","required_actions":[]}}`)
	user, err := users(t, server).Update(t.Context(), "u1", func(update *ferriskey.UserUpdate) {
		update.LastName = "Martin"
	})
	if err != nil {
		t.Fatal(err)
	}
	if server.calls[0].method != http.MethodGet || server.calls[1].method != http.MethodPut || server.calls[1].url.Path != "/realms/acme/users/u1" {
		t.Fatalf("calls = %+v", server.calls)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(server.calls[1].body), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"firstname": "Alice", "lastname": "Martin", "email": "alice@example.com", "email_verified": true, "enabled": false,
	}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("body = %v", body)
	}
	if !reflect.DeepEqual(user.RequiredActions, []ferriskey.RequiredAction{ferriskey.ConfigureOTP}) {
		t.Fatalf("required actions = %v", user.RequiredActions)
	}
}

func TestUsersUpdateRequiredActions(t *testing.T) {
	cases := map[string]struct {
		change func(*ferriskey.UserUpdate)
		body   string
	}{
		"replaced in place": {func(u *ferriskey.UserUpdate) { u.RequiredActions[0] = ferriskey.UpdatePassword }, `"required_actions":["update_password"]`},
		"cleared":           {func(u *ferriskey.UserUpdate) { u.RequiredActions = nil }, `"required_actions":[]`},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := answering(aliceBody)
			if _, err := users(t, server).Update(t.Context(), "u1", test.change); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(server.calls[1].body, test.body) {
				t.Fatalf("body = %s", server.calls[1].body)
			}
		})
	}
}

func TestUsersUpdateDoesNotWriteWhenTheReadFails(t *testing.T) {
	server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(404, `{}`), nil }}
	_, err := users(t, server).Update(t.Context(), "u1", func(*ferriskey.UserUpdate) { t.Error("change was called") })
	if !errors.Is(err, ferriskey.ErrNotFound) || len(server.calls) != 1 {
		t.Fatalf("err = %v, calls = %d", err, len(server.calls))
	}
}

func TestUsersList(t *testing.T) {
	server := answering(`{"data":[{"id":"u1"}],"metadata":{"page":2,"limit":5,"total":6,"total_pages":2}}`)
	filter := ferriskey.UserFilter{Search: "ali", Username: "a", Email: "@example.com", RoleID: "r1", Status: ferriskey.Disabled}
	page, err := users(t, server).List(t.Context(), filter, ferriskey.PageRequest{Number: 2, Size: 5})
	if err != nil {
		t.Fatal(err)
	}
	if page.Number != 2 || page.Size != 5 || page.Total != 6 || page.TotalPages != 2 || len(page.Items) != 1 || page.Items[0].ID != "u1" {
		t.Fatalf("page = %+v", page)
	}
	want := "email=%40example.com&enabled=false&limit=5&page=2&role_id=r1&search=ali&username=a"
	if got := server.calls[0].url.RawQuery; got != want {
		t.Fatalf("query = %s", got)
	}
}

func TestUsersListDefaultsAreLeftToTheServer(t *testing.T) {
	server := answering(`{"data":[],"metadata":{}}`)
	if _, err := users(t, server).List(t.Context(), ferriskey.UserFilter{}, ferriskey.PageRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := server.calls[0].url.RawQuery; got != "" {
		t.Fatalf("query = %s", got)
	}
}

func pagedUsers(failingPage int) *fakeServer {
	return &fakeServer{api: func(attempt int, r recorded) (*http.Response, error) {
		if attempt == failingPage {
			return reply(403, `{}`), nil
		}
		page := r.url.Query().Get("page")
		return reply(200, fmt.Sprintf(`{"data":[{"id":"%s-a"},{"id":"%s-b"}],"metadata":{"page":%s,"total_pages":3}}`, page, page, page)), nil
	}}
}

func TestUsersAll(t *testing.T) {
	t.Run("walks every page", func(t *testing.T) {
		server := pagedUsers(0)
		var ids []string
		for user, err := range users(t, server).All(t.Context(), ferriskey.UserFilter{Search: "a"}) {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, user.ID)
		}
		if got := strings.Join(ids, " "); got != "1-a 1-b 2-a 2-b 3-a 3-b" || len(server.calls) != 3 {
			t.Fatalf("ids = %s, calls = %d", got, len(server.calls))
		}
		if got := server.calls[1].url.RawQuery; got != "limit=100&order=asc&order_by=created_at&page=2&search=a" {
			t.Fatalf("query = %s", got)
		}
	})
	t.Run("stops with the loop", func(t *testing.T) {
		server := pagedUsers(0)
		for range users(t, server).All(t.Context(), ferriskey.UserFilter{}) {
			break
		}
		if len(server.calls) != 1 {
			t.Fatalf("calls = %d", len(server.calls))
		}
	})
	t.Run("yields a failure once", func(t *testing.T) {
		server := pagedUsers(2)
		var failures, found int
		for _, err := range users(t, server).All(t.Context(), ferriskey.UserFilter{}) {
			if err != nil {
				failures++
				if !errors.Is(err, ferriskey.ErrForbidden) {
					t.Fatalf("err = %v", err)
				}
				continue
			}
			found++
		}
		if failures != 1 || found != 2 {
			t.Fatalf("failures = %d, found = %d", failures, found)
		}
	})
}

func TestUsersActions(t *testing.T) {
	cases := map[string]struct {
		run  func(*ferriskey.UsersService) error
		want string
	}{
		"delete":             {func(u *ferriskey.UsersService) error { return u.Delete(t.Context(), "u1") }, "DELETE /realms/acme/users/u1 "},
		"unlock":             {func(u *ferriskey.UsersService) error { return u.Unlock(t.Context(), "u1") }, "POST /realms/acme/users/u1/unlock "},
		"set password":       {func(u *ferriskey.UsersService) error { return u.SetPassword(t.Context(), "u1", "pw") }, `PUT /realms/acme/users/u1/reset-password {"credential_type":"password","temporary":false,"value":"pw"}`},
		"temporary password": {func(u *ferriskey.UsersService) error { return u.SetTemporaryPassword(t.Context(), "u1", "pw") }, `PUT /realms/acme/users/u1/reset-password {"credential_type":"password","temporary":true,"value":"pw"}`},
		"assign role":        {func(u *ferriskey.UsersService) error { return u.AssignRole(t.Context(), "u1", "r1") }, "POST /realms/acme/users/u1/roles/r1 "},
		"unassign role":      {func(u *ferriskey.UsersService) error { return u.UnassignRole(t.Context(), "u1", "r1") }, "DELETE /realms/acme/users/u1/roles/r1 "},
		"set attributes": {func(u *ferriskey.UsersService) error {
			return u.SetAttributes(t.Context(), "u1", map[string]string{"team": "core"})
		}, `PUT /realms/acme/users/u1/attributes {"attributes":{"team":"core"}}`},
		"delete attribute": {func(u *ferriskey.UsersService) error { return u.DeleteAttribute(t.Context(), "u1", "a/b") }, "DELETE /realms/acme/users/u1/attributes/a%2Fb "},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(204, ``), nil }}
			if err := test.run(users(t, server)); err != nil {
				t.Fatal(err)
			}
			call := server.calls[0]
			if got := call.method + " " + call.url.EscapedPath() + " " + call.body; got != test.want {
				t.Fatalf("got  %s\nwant %s", got, test.want)
			}
		})
	}
}

func TestUsersRolesAndAttributes(t *testing.T) {
	roles, err := users(t, answering(`{"data":[{"id":"r1","name":"reader","description":null,"permissions":["view_users"],"client_id":null}]}`)).Roles(t.Context(), "u1")
	if err != nil || len(roles) != 1 || roles[0].Name != "reader" || roles[0].Permissions[0] != "view_users" {
		t.Fatalf("roles = %+v, err = %v", roles, err)
	}
	attributes, err := users(t, answering(`{"data":[{"key":"team","value":"core"},{"key":"site","value":"paris"}]}`)).Attributes(t.Context(), "u1")
	if err != nil || !reflect.DeepEqual(attributes, map[string]string{"team": "core", "site": "paris"}) {
		t.Fatalf("attributes = %v, err = %v", attributes, err)
	}
}

func TestInvalidRealmNameNeverReachesTheServer(t *testing.T) {
	server := &fakeServer{}
	if _, err := newClient(t, server, service).Realm("..").Users.Get(t.Context(), "u1"); err == nil || len(server.calls) != 0 {
		t.Fatalf("err = %v, calls = %d", err, len(server.calls))
	}
}
