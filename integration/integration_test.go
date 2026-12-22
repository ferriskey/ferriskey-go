//go:build integration

package integration_test

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ferriskey/ferriskey-go/api"
	"github.com/ferriskey/ferriskey-go/ferriskey"
	"github.com/ferriskey/ferriskey-go/internal/localenv"
)

func setup(t *testing.T) (*ferriskey.Client, string) {
	t.Helper()
	admin, err := localenv.Admin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	realm := fmt.Sprintf("realm-%d", time.Now().UnixNano())
	if _, err := admin.Realms.Create(t.Context(), ferriskey.NewRealm{Name: realm}); err != nil {
		t.Fatal(err)
	}
	return admin, realm
}

func TestRealmThroughDo(t *testing.T) {
	admin, name := setup(t)
	request := ferriskey.Request{Method: http.MethodGet, Path: []string{"realms", name}}
	var realm api.Realm
	if err := admin.Do(t.Context(), request, &realm); err != nil || realm.Name != name {
		t.Fatalf("realm = %+v, err = %v", realm, err)
	}
	if err := admin.Realms.Delete(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(t.Context(), request, nil); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientCredentials(t *testing.T) {
	admin, realm := setup(t)
	credentials, err := localenv.CreateServiceAccount(t.Context(), admin, realm)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(credentials ferriskey.ClientCredentials) *ferriskey.Client {
		client, err := ferriskey.New(ferriskey.Config{URL: localenv.URL, Credentials: credentials})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	if _, err := connect(credentials).Realm(realm).Users.List(t.Context(), ferriskey.UserFilter{}, ferriskey.PageRequest{}); err != nil {
		t.Fatal(err)
	}
	credentials.ClientSecret = "wrong"
	if _, err := connect(credentials).Token(t.Context()); !errors.Is(err, ferriskey.ErrAuthentication) {
		t.Fatalf("err = %v", err)
	}
}

func TestUserLifecycle(t *testing.T) {
	admin, realm := setup(t)
	users := admin.Realm(realm).Users
	ctx := t.Context()

	created, err := users.Create(ctx, ferriskey.NewUser{
		Username: "alice", FirstName: "Alice", Email: "alice@example.com", EmailVerified: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !created.Enabled || !created.EmailVerified || created.FirstName != "Alice" || created.CreatedAt.IsZero() {
		t.Fatalf("created = %+v", created)
	}
	if _, err := users.Create(ctx, ferriskey.NewUser{Username: "alice"}); !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}

	steps := []func(*ferriskey.UserUpdate){
		func(u *ferriskey.UserUpdate) {
			u.Enabled = false
			u.RequiredActions = []ferriskey.RequiredAction{ferriskey.VerifyEmail}
		},
		func(u *ferriskey.UserUpdate) { u.LastName = "Martin" },
		func(u *ferriskey.UserUpdate) { u.Email = "" },
		func(u *ferriskey.UserUpdate) { u.RequiredActions = nil },
	}
	want := ferriskey.UserUpdate{FirstName: "Alice", Email: "alice@example.com", EmailVerified: true, Enabled: true}
	for i, step := range steps {
		step(&want)
		updated, err := users.Update(ctx, created.ID, step)
		if err != nil {
			t.Fatal(err)
		}
		read, err := users.Get(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []ferriskey.User{updated, read} {
			editable := ferriskey.UserUpdate{
				FirstName: got.FirstName, LastName: got.LastName, Email: got.Email,
				EmailVerified: got.EmailVerified, Enabled: got.Enabled,
				RequiredActions: append([]ferriskey.RequiredAction(nil), got.RequiredActions...),
			}
			if !reflect.DeepEqual(editable, want) {
				t.Fatalf("step %d: got %+v, want %+v", i, editable, want)
			}
		}
	}

	if err := errors.Join(
		users.SetPassword(ctx, created.ID, "Str0ng-pass!word"),
		users.SetTemporaryPassword(ctx, created.ID, "Str0ng-pass!word2"),
		users.Unlock(ctx, created.ID),
		users.SetAttributes(ctx, created.ID, map[string]string{"team": "core", "site": "paris"}),
		users.DeleteAttribute(ctx, created.ID, "site"),
	); err != nil {
		t.Fatal(err)
	}
	attributes, err := users.Attributes(ctx, created.ID)
	if err != nil || !reflect.DeepEqual(attributes, map[string]string{"team": "core"}) {
		t.Fatalf("attributes = %v, err = %v", attributes, err)
	}

	if err := users.Delete(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Get(ctx, created.ID); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestUserRolesAndSearch(t *testing.T) {
	admin, realm := setup(t)
	users := admin.Realm(realm).Users
	ctx := t.Context()

	role, err := admin.Realm(realm).Roles.Create(ctx, ferriskey.NewRole{Name: "reader", Permissions: []ferriskey.Permission{ferriskey.ViewUsers}})
	if err != nil {
		t.Fatal(err)
	}
	var expected []string
	for i := range 105 {
		user, err := users.Create(ctx, ferriskey.NewUser{Username: fmt.Sprintf("user-%03d", i)})
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, user.ID)
	}
	var walked []string
	for user, err := range users.All(ctx, ferriskey.UserFilter{Search: "user-"}) {
		if err != nil {
			t.Fatal(err)
		}
		walked = append(walked, user.ID)
	}
	slices.Sort(expected)
	slices.Sort(walked)
	if !slices.Equal(expected, walked) {
		t.Fatalf("walked %d users, want %d", len(walked), len(expected))
	}

	first := expected[0]
	if err := users.AssignRole(ctx, first, role.ID); err != nil {
		t.Fatal(err)
	}
	if roles, err := users.Roles(ctx, first); err != nil || len(roles) != 1 || roles[0].Name != "reader" {
		t.Fatalf("roles = %+v, err = %v", roles, err)
	}
	page, err := users.List(ctx, ferriskey.UserFilter{RoleID: role.ID, Status: ferriskey.Enabled}, ferriskey.PageRequest{Size: 10})
	if err != nil || page.Total != 1 || page.Items[0].ID != first {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	if err := users.UnassignRole(ctx, first, role.ID); err != nil {
		t.Fatal(err)
	}
	if page, err := users.List(ctx, ferriskey.UserFilter{Status: ferriskey.Disabled}, ferriskey.PageRequest{}); err != nil || page.Total != 0 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}
