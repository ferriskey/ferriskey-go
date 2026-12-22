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

const (
	roleBody = `{"data":{"id":"r1","name":"reader","description":"Reads","permissions":["view_users"],"client_id":null,"require_mfa":false}}`

	oauthClientBody = `{"data":{"id":"c1","client_id":"web","name":"Web","enabled":true,"client_type":"confidential","secret":"***",
"require_pkce":true,"token_endpoint_auth_method":"client_secret_basic","jwks":null,"jwks_uri":null,"backchannel_logout_uri":"https://a.example/out",
"access_token_lifetime":60,"refresh_token_lifetime":null,"id_token_lifetime":null,"temporary_token_lifetime":null}}`

	organizationBody = `{"id":"o1","name":"Acme","alias":"acme","description":"First","domain":"acme.example","redirect_url":null,"enabled":false}`

	settingsBody = `{"id":"m1","name":"acme","display_name":"Acme","settings":{"access_token_lifetime":300,"require_mfa":false,"default_locale":"en",
"login_aliases":["username"],"allowed_resources":["https://api.example.com/"],"acr_loa_map":{"gold":2},"webhook_retry_max_attempts":3,"magic_link_template_id":null,"unknown":1}}`
)

func TestUpdatesSendWhatChangedAndWhatTheServerWouldErase(t *testing.T) {
	cases := map[string]struct {
		current string
		run     func(*ferriskey.Client) error
		want    string
	}{
		"role flag keeps the description": {roleBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.Update(t.Context(), "r1", func(u *ferriskey.RoleUpdate) { u.RequireMFA = true })
			return err
		}, `PUT /realms/acme/roles/r1 {"description":"Reads","require_mfa":true}`},
		"role description is cleared": {roleBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.Update(t.Context(), "r1", func(u *ferriskey.RoleUpdate) { u.Description = "" })
			return err
		}, `PUT /realms/acme/roles/r1 {"description":null}`},
		"client name keeps the lifetimes": {oauthClientBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Clients.Update(t.Context(), "c1", func(u *ferriskey.OAuthClientUpdate) { u.Name = "Site" })
			return err
		}, `PATCH /realms/acme/clients/c1 {"access_token_lifetime":60,"name":"Site"}`},
		"client values are cleared": {oauthClientBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Clients.Update(t.Context(), "c1", func(u *ferriskey.OAuthClientUpdate) {
				u.AccessTokenLifetime, u.BackchannelLogoutURI = 0, ""
			})
			return err
		}, `PATCH /realms/acme/clients/c1 {"access_token_lifetime":null,"backchannel_logout_uri":null}`},
		"client keys are set": {oauthClientBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Clients.Update(t.Context(), "c1", func(u *ferriskey.OAuthClientUpdate) {
				u.JWKS = map[string]any{"keys": []any{}}
			})
			return err
		}, `PATCH /realms/acme/clients/c1 {"access_token_lifetime":60,"jwks":{"keys":[]}}`},
		"organization": {organizationBody, func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Organizations.Update(t.Context(), "o1", func(u *ferriskey.OrganizationUpdate) {
				u.Name, u.Description = "Acme 2", ""
			})
			return err
		}, `PUT /realms/acme/organizations/o1 {"description":"","name":"Acme 2"}`},
		"realm keeps its display name": {settingsBody, func(c *ferriskey.Client) error {
			_, err := c.Realms.Update(t.Context(), "acme", func(*ferriskey.RealmUpdate) {})
			return err
		}, `PUT /realms/acme {"name":"acme","display_name":"Acme"}`},
		"realm display name is cleared": {settingsBody, func(c *ferriskey.Client) error {
			_, err := c.Realms.Update(t.Context(), "acme", func(u *ferriskey.RealmUpdate) { u.DisplayName = "" })
			return err
		}, `PUT /realms/acme {"name":"acme"}`},
		"one realm setting": {settingsBody, func(c *ferriskey.Client) error {
			_, err := c.Realms.UpdateSettings(t.Context(), "acme", func(s *ferriskey.RealmSettings) { s.AccessTokenLifetime = 60 })
			return err
		}, `PUT /realms/acme/settings {"access_token_lifetime":60}`},
		"realm settings are cleared": {settingsBody, func(c *ferriskey.Client) error {
			_, err := c.Realms.UpdateSettings(t.Context(), "acme", func(s *ferriskey.RealmSettings) {
				s.AllowedResources, s.ACRLevels, s.WebhookRetryMaxAttempts = nil, nil, 0
			})
			return err
		}, `PUT /realms/acme/settings {"acr_loa_map":{},"allowed_resources":[],"webhook_retry_max_attempts":null}`},
		"collections changed in place": {settingsBody, func(c *ferriskey.Client) error {
			_, err := c.Realms.UpdateSettings(t.Context(), "acme", func(s *ferriskey.RealmSettings) {
				s.LoginAliases[0] = "email"
				s.ACRLevels["gold"] = 1
			})
			return err
		}, `PUT /realms/acme/settings {"acr_loa_map":{"gold":1},"login_aliases":["email"]}`},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := answering(test.current)
			if err := test.run(newClient(t, server, service)); err != nil {
				t.Fatal(err)
			}
			if len(server.calls) != 2 || server.calls[0].method != http.MethodGet {
				t.Fatalf("calls = %+v", server.calls)
			}
			if got := line(server.calls[1]); got != test.want {
				t.Fatalf("got  %s\nwant %s", got, test.want)
			}
		})
	}
}

func TestUpdatesDoNotWriteWhenTheReadFails(t *testing.T) {
	for name, run := range map[string]func(*ferriskey.Client) error{
		"role": func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.Update(t.Context(), "r1", func(*ferriskey.RoleUpdate) { t.Error("change was called") })
			return err
		},
		"realm": func(c *ferriskey.Client) error {
			_, err := c.Realms.Update(t.Context(), "acme", func(*ferriskey.RealmUpdate) { t.Error("change was called") })
			return err
		},
		"settings": func(c *ferriskey.Client) error {
			_, err := c.Realms.UpdateSettings(t.Context(), "acme", func(*ferriskey.RealmSettings) { t.Error("change was called") })
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(404, `{}`), nil }}
			if err := run(newClient(t, server, service)); !errors.Is(err, ferriskey.ErrNotFound) || len(server.calls) != 1 {
				t.Fatalf("err = %v, calls = %d", err, len(server.calls))
			}
		})
	}
}

func TestMissingRealmSettingsAreAnError(t *testing.T) {
	server := answering(`{"id":"m1","name":"acme","settings":null}`)
	if _, err := newClient(t, server, service).Realms.Settings(t.Context(), "acme"); err == nil {
		t.Fatal("no error")
	}
	if _, err := newClient(t, server, service).Realms.UpdateSettings(t.Context(), "acme", func(*ferriskey.RealmSettings) {}); err == nil || len(server.calls) != 2 {
		t.Fatalf("err = %v, calls = %d", err, len(server.calls))
	}
}

func line(r recorded) string {
	target := r.url.EscapedPath()
	if r.url.RawQuery != "" {
		target += "?" + r.url.RawQuery
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", r.method, target, r.body))
}

func TestAdministrationRequests(t *testing.T) {
	ctx := t.Context()
	cases := map[string]func(*ferriskey.Client) error{
		`POST /realms {"name":"acme"}`: func(c *ferriskey.Client) error {
			_, err := c.Realms.Create(ctx, ferriskey.NewRealm{Name: "acme"})
			return err
		},
		`GET /realms/master/users/@me/realms?display_name=d&limit=5&name=n&page=2&search=s`: func(c *ferriskey.Client) error {
			_, err := c.Realms.List(ctx, ferriskey.RealmFilter{Search: "s", Name: "n", DisplayName: "d"}, ferriskey.PageRequest{Number: 2, Size: 5})
			return err
		},
		`DELETE /realms/acme`: func(c *ferriskey.Client) error { return c.Realms.Delete(ctx, "acme") },
		`POST /realms/acme/roles {"name":"reader","permissions":[]}`: func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.Create(ctx, ferriskey.NewRole{Name: "reader"})
			return err
		},
		`GET /realms/acme/roles?client_id=c1&name=n&scope=client&search=s`: func(c *ferriskey.Client) error {
			filter := ferriskey.RoleFilter{Search: "s", Name: "n", ClientID: "c1", Scope: ferriskey.ClientRoles}
			_, err := c.Realm("acme").Roles.List(ctx, filter, ferriskey.PageRequest{})
			return err
		},
		`PATCH /realms/acme/roles/r1/permissions {"permissions":["view_users"]}`: func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.SetPermissions(ctx, "r1", ferriskey.ViewUsers)
			return err
		},
		`PATCH /realms/acme/roles/r2/permissions {"permissions":[]}`: func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Roles.SetPermissions(ctx, "r2")
			return err
		},
		`DELETE /realms/acme/roles/r1`: func(c *ferriskey.Client) error { return c.Realm("acme").Roles.Delete(ctx, "r1") },
		`GET /realms/acme/clients?client_id_exact=web&client_type=public&enabled=true&name=n&protocol=saml&search=s`: func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Clients.List(ctx, ferriskey.OAuthClientFilter{
				Search: "s", Name: "n", ClientID: "web", Type: ferriskey.PublicClient, Protocol: ferriskey.SAML, Status: ferriskey.Enabled,
			}, ferriskey.PageRequest{})
			return err
		},
		`POST /realms/acme/clients/c1/client-secret/rotate {"grace_period_secs":2}`: func(c *ferriskey.Client) error {
			_, err := c.Realm("acme").Clients.RotateSecret(ctx, "c1", 1500*time.Millisecond)
			return err
		},
		`GET /realms/acme/organizations?alias=a&domain=d&enabled=false&name=n&search=s`: func(c *ferriskey.Client) error {
			filter := ferriskey.OrganizationFilter{Search: "s", Name: "n", Alias: "a", Domain: "d", Status: ferriskey.Disabled}
			_, err := c.Realm("acme").Organizations.List(ctx, filter, ferriskey.PageRequest{})
			return err
		},
		`GET /realms/acme/organizations/o1/members?email=e&enabled=true&search=s&username=u`: func(c *ferriskey.Client) error {
			filter := ferriskey.MemberFilter{Search: "s", Username: "u", Email: "e", Status: ferriskey.Enabled}
			_, err := c.Realm("acme").Organizations.ListMembers(ctx, "o1", filter, ferriskey.PageRequest{})
			return err
		},
		`PUT /realms/acme/organizations/o1/attributes/a%2Fb {"value":"v"}`: func(c *ferriskey.Client) error {
			return c.Realm("acme").Organizations.SetAttribute(ctx, "o1", "a/b", "v")
		},
	}
	for want, run := range cases {
		t.Run(want, func(t *testing.T) {
			server := answering(`{"data":null}`)
			if err := run(newClient(t, server, service)); err != nil {
				t.Fatal(err)
			}
			if got := line(server.calls[0]); got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

func TestClientsCreate(t *testing.T) {
	cases := map[string]struct {
		client ferriskey.NewOAuthClient
		want   map[string]any
	}{
		"confidential by default": {
			ferriskey.NewOAuthClient{ClientID: "web", Name: "Web", ServiceAccountEnabled: true},
			map[string]any{"client_type": "confidential", "public_client": false, "service_account_enabled": true},
		},
		"public": {
			ferriskey.NewOAuthClient{ClientID: "web", Name: "Web", Type: ferriskey.PublicClient, Protocol: ferriskey.OpenIDConnect},
			map[string]any{"client_type": "public", "public_client": true, "protocol": "openid-connect"},
		},
		"private key": {
			ferriskey.NewOAuthClient{ClientID: "web", Name: "Web", TokenEndpointAuthMethod: "private_key_jwt", JWKS: map[string]any{"keys": []any{}}, JWKSURI: "https://a.example/jwks"},
			map[string]any{
				"client_type": "confidential", "public_client": false, "token_endpoint_auth_method": "private_key_jwt",
				"jwks": map[string]any{"keys": []any{}}, "jwks_uri": "https://a.example/jwks",
			},
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := answering(`{"id":"c1","client_id":"web","secret":"***","client_secret":"s3cr3t-value"}`)
			created, err := newClient(t, server, service).Realm("acme").Clients.Create(t.Context(), test.client)
			if err != nil || created.ID != "c1" || created.Secret != "s3cr3t-value" {
				t.Fatalf("created = %+v, err = %v", created, err)
			}
			want := map[string]any{
				"client_id": "web", "name": "Web", "enabled": true, "service_account_enabled": false, "direct_access_grants_enabled": false,
				"oauth_device_code_grant_enabled": false, "token_exchange_enabled": false, "consent_required": false,
			}
			for key, value := range test.want {
				want[key] = value
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(server.calls[0].body), &body); err != nil || !reflect.DeepEqual(body, want) {
				t.Fatalf("body = %v, err = %v", body, err)
			}
		})
	}
}

func TestClientSecretsAreNotPrinted(t *testing.T) {
	const secret = "s3cr3t-value"
	for _, value := range []any{
		ferriskey.CreatedOAuthClient{Secret: secret},
		ferriskey.ClientSecret{Value: secret},
	} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if printed := fmt.Sprintf("%v %+v %#v %s", value, value, value, encoded); strings.Contains(printed, secret) {
			t.Fatalf("printed = %s", printed)
		}
	}
}
