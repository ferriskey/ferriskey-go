//go:build integration

package integration_test

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
	"github.com/ferriskey/ferriskey-go/internal/localenv"
)

var everyPermission = []ferriskey.Permission{
	ferriskey.CreateClient, ferriskey.DeleteUsers, ferriskey.EvaluateAuthorization, ferriskey.ManageAuthorization,
	ferriskey.ManageClientScopes, ferriskey.ManageClients, ferriskey.ManageEmailTemplates, ferriskey.ManageEvents,
	ferriskey.ManageIdentityProviders, ferriskey.ManageOrganizations, ferriskey.ManageRealm, ferriskey.ManageRoles,
	ferriskey.ManageUsers, ferriskey.ManageWebhooks, ferriskey.QueryClientScopes, ferriskey.QueryClients,
	ferriskey.QueryGroups, ferriskey.QueryRealms, ferriskey.QueryUsers, ferriskey.QueryWebhooks,
	ferriskey.ViewAuthorization, ferriskey.ViewClientScopes, ferriskey.ViewClients, ferriskey.ViewEmailTemplates,
	ferriskey.ViewEvents, ferriskey.ViewIdentityProviders, ferriskey.ViewOrganizations, ferriskey.ViewRealm,
	ferriskey.ViewRoles, ferriskey.ViewUsers, ferriskey.ViewWebhooks,
}

func TestRealms(t *testing.T) {
	admin, name := setup(t)
	ctx := t.Context()

	if _, err := admin.Realms.Create(ctx, ferriskey.NewRealm{Name: name}); !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	for _, displayName := range []string{"Acme", ""} {
		updated, err := admin.Realms.Update(ctx, name, func(u *ferriskey.RealmUpdate) { u.DisplayName = displayName })
		if err != nil || updated.DisplayName != displayName || updated.Name != name {
			t.Fatalf("updated = %+v, err = %v", updated, err)
		}
	}
	var found []string
	for realm, err := range admin.Realms.All(ctx, ferriskey.RealmFilter{Name: name}) {
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, realm.Name)
	}
	if !slices.Equal(found, []string{name}) {
		t.Fatalf("found = %v", found)
	}

	want, err := admin.Realms.Settings(ctx, name)
	if err != nil || want.AccessTokenLifetime == 0 || len(want.LoginAliases) == 0 {
		t.Fatalf("settings = %+v, err = %v", want, err)
	}
	steps := []func(*ferriskey.RealmSettings){
		func(s *ferriskey.RealmSettings) {
			s.AccessTokenLifetime = 120
			s.RequireMFA = true
			s.WebhookRetryMaxAttempts = 3
			s.ACRLevels = map[string]int{"gold": 2}
			s.AllowedResources = []string{"https://api.example.com/"}
		},
		func(s *ferriskey.RealmSettings) { s.SupportedLocales = []string{"en", "fr"} },
		func(s *ferriskey.RealmSettings) {
			s.WebhookRetryMaxAttempts = 0
			s.ACRLevels = nil
			s.AllowedResources = nil
		},
	}
	for i, step := range steps {
		step(&want)
		updated, err := admin.Realms.UpdateSettings(ctx, name, step)
		if err != nil {
			t.Fatal(err)
		}
		read, err := admin.Realms.Settings(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []ferriskey.RealmSettings{updated, read} {
			if len(got.ACRLevels) == 0 {
				got.ACRLevels = nil
			}
			if len(got.AllowedResources) == 0 {
				got.AllowedResources = nil
			}
			expected := want
			if len(expected.AllowedResources) == 0 {
				expected.AllowedResources = nil
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("step %d:\ngot  %+v\nwant %+v", i, got, expected)
			}
		}
	}
	if err := admin.Realms.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Realms.Get(ctx, name); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestRoles(t *testing.T) {
	admin, realm := setup(t)
	roles := admin.Realm(realm).Roles
	ctx := t.Context()

	created, err := roles.Create(ctx, ferriskey.NewRole{Name: "reader", Description: "Reads", Permissions: everyPermission})
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(slices.Values(created.Permissions))
	if !slices.Equal(got, slices.Sorted(slices.Values(everyPermission))) {
		t.Fatalf("permissions = %v", got)
	}

	want := ferriskey.RoleUpdate{Name: "reader", Description: "Reads"}
	for i, step := range []func(*ferriskey.RoleUpdate){
		func(u *ferriskey.RoleUpdate) { u.RequireMFA = true },
		func(u *ferriskey.RoleUpdate) { u.Name = "viewer" },
		func(u *ferriskey.RoleUpdate) { u.Description = "" },
	} {
		step(&want)
		if _, err := roles.Update(ctx, created.ID, step); err != nil {
			t.Fatal(err)
		}
		read, err := roles.Get(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := (ferriskey.RoleUpdate{Name: read.Name, Description: read.Description, RequireMFA: read.RequireMFA}); got != want {
			t.Fatalf("step %d: got %+v, want %+v", i, got, want)
		}
	}
	for _, permissions := range [][]ferriskey.Permission{{ferriskey.ViewUsers}, nil} {
		if role, err := roles.SetPermissions(ctx, created.ID, permissions...); err != nil || !slices.Equal(role.Permissions, permissions) {
			t.Fatalf("role = %+v, err = %v", role, err)
		}
	}

	page, err := roles.List(ctx, ferriskey.RoleFilter{Name: "viewer", Scope: ferriskey.RealmRoles}, ferriskey.PageRequest{})
	if err != nil || page.Total != 1 || page.Items[0].ID != created.ID {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	if err := roles.Delete(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := roles.Get(ctx, created.ID); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func editable(c ferriskey.OAuthClient) ferriskey.OAuthClientUpdate {
	return ferriskey.OAuthClientUpdate{
		ClientID: c.ClientID, Name: c.Name, Enabled: c.Enabled, DirectAccessGrantsEnabled: c.DirectAccessGrantsEnabled,
		DeviceCodeGrantEnabled: c.DeviceCodeGrantEnabled, TokenExchangeEnabled: c.TokenExchangeEnabled,
		ConsentRequired: c.ConsentRequired, RequirePKCE: c.RequirePKCE,
		RequirePushedAuthorizationRequests: c.RequirePushedAuthorizationRequests,
		TokenEndpointAuthMethod:            c.TokenEndpointAuthMethod, JWKS: c.JWKS, JWKSURI: c.JWKSURI,
		BackchannelLogoutURI: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
		AccessTokenLifetime: c.AccessTokenLifetime, RefreshTokenLifetime: c.RefreshTokenLifetime,
		IDTokenLifetime: c.IDTokenLifetime, TemporaryTokenLifetime: c.TemporaryTokenLifetime,
	}
}

func TestClients(t *testing.T) {
	admin, realm := setup(t)
	clients := admin.Realm(realm).Clients
	ctx := t.Context()

	created, err := clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "web", Name: "Web"})
	if err != nil {
		t.Fatal(err)
	}
	if created.Secret == "" || !created.Enabled || !created.RequirePKCE || created.Type != ferriskey.ConfidentialClient || created.Protocol != ferriskey.OpenIDConnect {
		t.Fatalf("created = %+v", created.OAuthClient)
	}
	if _, err := clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "web", Name: "Web"}); !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	public, err := clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "spa", Name: "Spa", Type: ferriskey.PublicClient})
	if err != nil || public.Secret != "" || public.Type != ferriskey.PublicClient || public.TokenEndpointAuthMethod != "none" {
		t.Fatalf("public = %+v, err = %v", public.OAuthClient, err)
	}

	want := editable(created.OAuthClient)
	for i, step := range []func(*ferriskey.OAuthClientUpdate){
		func(u *ferriskey.OAuthClientUpdate) {
			u.AccessTokenLifetime = 60
			u.RefreshTokenLifetime = 600
			u.BackchannelLogoutURI = "https://app.example.com/logout"
		},
		func(u *ferriskey.OAuthClientUpdate) { u.Name = "Website"; u.Enabled = false },
		func(u *ferriskey.OAuthClientUpdate) { u.AccessTokenLifetime = 0; u.BackchannelLogoutURI = "" },
	} {
		step(&want)
		updated, err := clients.Update(ctx, created.ID, step)
		if err != nil {
			t.Fatal(err)
		}
		read, err := clients.Get(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []ferriskey.OAuthClient{updated, read} {
			if !reflect.DeepEqual(editable(got), want) {
				t.Fatalf("step %d:\ngot  %+v\nwant %+v", i, editable(got), want)
			}
		}
	}

	filter := ferriskey.OAuthClientFilter{ClientID: "web", Type: ferriskey.ConfidentialClient, Status: ferriskey.Disabled}
	if page, err := clients.List(ctx, filter, ferriskey.PageRequest{}); err != nil || page.Total != 1 || page.Items[0].ID != created.ID {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	role, err := clients.CreateRole(ctx, created.ID, ferriskey.NewRole{Name: "editor"})
	if err != nil || role.ClientID != created.ID {
		t.Fatalf("role = %+v, err = %v", role, err)
	}
	if roles, err := clients.Roles(ctx, created.ID); err != nil || len(roles) != 1 || roles[0].ID != role.ID {
		t.Fatalf("roles = %+v, err = %v", roles, err)
	}
	if err := clients.Delete(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := clients.Get(ctx, created.ID); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientSecrets(t *testing.T) {
	admin, realm := setup(t)
	clients := admin.Realm(realm).Clients
	ctx := t.Context()

	created, err := clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "svc", Name: "svc", ServiceAccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	accepted := func(secret string) error {
		client, err := ferriskey.New(ferriskey.Config{URL: localenv.URL, Credentials: ferriskey.ClientCredentials{
			Realm: realm, ClientID: "svc", ClientSecret: secret,
		}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Token(ctx)
		return err
	}
	rotated, err := clients.RotateSecret(ctx, created.ID, time.Hour)
	if err != nil || rotated.Value == created.Secret || time.Until(rotated.PreviousExpiresAt) < 50*time.Minute {
		t.Fatalf("rotated = %+v, err = %v", rotated, err)
	}
	current, err := clients.Secret(ctx, created.ID)
	if err != nil || current.Value != rotated.Value || !current.PreviousExpiresAt.Equal(rotated.PreviousExpiresAt) {
		t.Fatalf("current = %+v, err = %v", current, err)
	}
	if err := errors.Join(accepted(created.Secret), accepted(rotated.Value)); err != nil {
		t.Fatal(err)
	}
	if err := clients.RevokePreviousSecret(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if err := accepted(created.Secret); !errors.Is(err, ferriskey.ErrAuthentication) {
		t.Fatalf("err = %v", err)
	}
	last, err := clients.RotateSecret(ctx, created.ID, 0)
	if err != nil || !last.PreviousExpiresAt.IsZero() {
		t.Fatalf("last = %+v, err = %v", last, err)
	}
	if err := accepted(rotated.Value); !errors.Is(err, ferriskey.ErrAuthentication) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientURIs(t *testing.T) {
	admin, realm := setup(t)
	clients := admin.Realm(realm).Clients
	ctx := t.Context()
	client, err := clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "web", Name: "Web"})
	if err != nil {
		t.Fatal(err)
	}

	type uris struct {
		add        func(string) (ferriskey.RedirectURI, error)
		list       func() ([]ferriskey.RedirectURI, error)
		setEnabled func(string, bool) error
		remove     func(string) error
	}
	id := client.ID
	for name, u := range map[string]uris{
		"redirect": {
			func(v string) (ferriskey.RedirectURI, error) { return clients.AddRedirectURI(ctx, id, v) },
			func() ([]ferriskey.RedirectURI, error) { return clients.RedirectURIs(ctx, id) },
			func(uri string, on bool) error { return clients.SetRedirectURIEnabled(ctx, id, uri, on) },
			func(uri string) error { return clients.RemoveRedirectURI(ctx, id, uri) },
		},
		"post logout": {
			func(v string) (ferriskey.RedirectURI, error) { return clients.AddPostLogoutRedirectURI(ctx, id, v) },
			func() ([]ferriskey.RedirectURI, error) { return clients.PostLogoutRedirectURIs(ctx, id) },
			func(uri string, on bool) error { return clients.SetPostLogoutRedirectURIEnabled(ctx, id, uri, on) },
			func(uri string) error { return clients.RemovePostLogoutRedirectURI(ctx, id, uri) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			added, err := u.add("https://app.example.com/callback")
			if err != nil || !added.Enabled {
				t.Fatalf("added = %+v, err = %v", added, err)
			}
			if err := u.setEnabled(added.ID, false); err != nil {
				t.Fatal(err)
			}
			if found, err := u.list(); err != nil || len(found) != 1 || found[0].Enabled || found[0].Value != added.Value {
				t.Fatalf("found = %+v, err = %v", found, err)
			}
			if err := u.remove(added.ID); err != nil {
				t.Fatal(err)
			}
			if found, err := u.list(); err != nil || len(found) != 0 {
				t.Fatalf("found = %+v, err = %v", found, err)
			}
		})
	}

	origin, err := clients.AddWebOrigin(ctx, id, "https://app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if found, err := clients.WebOrigins(ctx, id); err != nil || len(found) != 1 || found[0] != origin {
		t.Fatalf("found = %+v, err = %v", found, err)
	}
	if err := clients.RemoveWebOrigin(ctx, id, origin.ID); err != nil {
		t.Fatal(err)
	}
}

func TestOrganizations(t *testing.T) {
	admin, name := setup(t)
	realm := admin.Realm(name)
	organizations := realm.Organizations
	ctx := t.Context()

	created, err := organizations.Create(ctx, ferriskey.NewOrganization{Name: "Acme", Alias: "acme", Domain: "acme.example", Description: "First"})
	if err != nil || !created.Enabled {
		t.Fatalf("created = %+v, err = %v", created, err)
	}
	if _, err := organizations.Create(ctx, ferriskey.NewOrganization{Name: "Acme", Alias: "acme"}); !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	user, err := realm.Users.Create(ctx, ferriskey.NewUser{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	role, err := realm.Roles.Create(ctx, ferriskey.NewRole{Name: "owner"})
	if err != nil {
		t.Fatal(err)
	}

	id := created.ID
	member, err := organizations.AddMember(ctx, id, user.ID)
	if err != nil || member.UserID != user.ID || member.OrganizationID != id {
		t.Fatalf("member = %+v, err = %v", member, err)
	}
	if _, err := organizations.AddMember(ctx, id, user.ID); !errors.Is(err, ferriskey.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	for found, err := range organizations.AllMembers(ctx, id, ferriskey.MemberFilter{Username: "alice"}) {
		if err != nil || found != member {
			t.Fatalf("found = %+v, err = %v", found, err)
		}
	}
	if page, err := organizations.ListMembers(ctx, id, ferriskey.MemberFilter{Status: ferriskey.Disabled}, ferriskey.PageRequest{}); err != nil || page.Total != 0 {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	if err := organizations.AssignMemberRole(ctx, id, user.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if roles, err := organizations.MemberRoles(ctx, id, user.ID); err != nil || len(roles) != 1 || roles[0].ID != role.ID {
		t.Fatalf("roles = %+v, err = %v", roles, err)
	}
	if err := errors.Join(
		organizations.UnassignMemberRole(ctx, id, user.ID, role.ID),
		organizations.RemoveMember(ctx, id, user.ID),
		organizations.SetAttribute(ctx, id, "plan", "free"),
		organizations.SetAttribute(ctx, id, "plan", "pro"),
		organizations.SetAttribute(ctx, id, "site", "paris"),
		organizations.DeleteAttribute(ctx, id, "site"),
	); err != nil {
		t.Fatal(err)
	}
	if attributes, err := organizations.Attributes(ctx, id); err != nil || !reflect.DeepEqual(attributes, map[string]string{"plan": "pro"}) {
		t.Fatalf("attributes = %v, err = %v", attributes, err)
	}

	want := created
	want.Enabled, want.Description = false, ""
	if _, err := organizations.Update(ctx, id, func(u *ferriskey.OrganizationUpdate) { u.Enabled, u.Description = false, "" }); err != nil {
		t.Fatal(err)
	}
	read, err := organizations.Get(ctx, id)
	want.UpdatedAt = read.UpdatedAt
	if err != nil || read != want {
		t.Fatalf("read = %+v, err = %v", read, err)
	}
	page, err := organizations.List(ctx, ferriskey.OrganizationFilter{Alias: "acme", Status: ferriskey.Disabled}, ferriskey.PageRequest{})
	if err != nil || page.Total != 1 || page.Items[0].ID != id {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
	if err := organizations.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := organizations.Get(ctx, id); !errors.Is(err, ferriskey.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}
