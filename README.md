# FerrisKey Go SDK

Go client for [FerrisKey](https://github.com/ferriskey/ferriskey). Tested against FerrisKey 0.12.1. Requires Go 1.25.

Available today: authentication, retries, typed errors, and administration of realms, users, roles, clients and organizations.
JWT verification and AuthZEN are not there yet. See [the spec](docs/specs/0001-sdk.md).

## Usage

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

func main() {
	ctx := context.Background()
	client, err := ferriskey.New(ferriskey.Config{
		URL: "https://auth.example.com",
		Credentials: ferriskey.ClientCredentials{
			Realm:        "acme",
			ClientID:     "my-backend",
			ClientSecret: os.Getenv("FERRISKEY_CLIENT_SECRET"),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	users := client.Realm("acme").Users

	alice, err := users.Create(ctx, ferriskey.NewUser{Username: "alice", Email: "alice@example.com"})
	if errors.Is(err, ferriskey.ErrConflict) {
		log.Fatal("alice already exists")
	}
	if err != nil {
		log.Fatal(err)
	}

	alice, err = users.Update(ctx, alice.ID, func(update *ferriskey.UserUpdate) {
		update.LastName = "Martin"
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(alice.LastName)

	for user, err := range users.All(ctx, ferriskey.UserFilter{Search: "ali"}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(user.ID, user.Username)
	}
}
```

Create the client once and share it between your handlers. The library prints and logs nothing.

[examples/backend](examples/backend) is a complete `net/http` backend. `make example` runs it with a local FerrisKey on `http://127.0.0.1:18080`. Its endpoints do not authenticate their callers, so do not deploy it as is.

A backend that manages users needs a service account whose role has the `manage_users` and `view_users` permissions in its realm.

## Administration

`client.Realms` manages realms. `client.Realm(name)` gives access to what a realm contains.

| Service | Covers |
|---|---|
| `client.Realms` | Realms and their settings |
| `client.Realm(name).Users` | Users, passwords, roles, attributes |
| `client.Realm(name).Roles` | Roles and their permissions |
| `client.Realm(name).Clients` | OAuth clients, secrets, redirect URIs, web origins, client roles |
| `client.Realm(name).Organizations` | Organizations, members, member roles, attributes |

```go
acme := client.Realm("acme")

role, err := acme.Roles.Create(ctx, ferriskey.NewRole{
	Name:        "user-reader",
	Permissions: []ferriskey.Permission{ferriskey.ViewUsers},
})

web, err := acme.Clients.Create(ctx, ferriskey.NewOAuthClient{ClientID: "web", Name: "Website"})
_, err = acme.Clients.AddRedirectURI(ctx, web.ID, "https://app.example.com/callback")

_, err = acme.Clients.Update(ctx, web.ID, func(update *ferriskey.OAuthClientUpdate) {
	update.AccessTokenLifetime = 600
})

_, err = client.Realms.UpdateSettings(ctx, "acme", func(settings *ferriskey.RealmSettings) {
	settings.RequireMFA = true
})
```

Every `Update` reads the current state, applies your change, then writes. A field you do not touch keeps its value, and an empty value clears the field. Two concurrent updates of the same resource can overwrite each other.

Every `List` returns one page and the total. Every `All` walks all the pages, 100 items per request.

## Users

- `Update` writes every field back, because the FerrisKey endpoint replaces the whole user: a field left out is erased, and a disabled user is enabled again.
- Collect the IDs first if you delete users found with `All`, otherwise the pages shift and some users are skipped.
- `User.ClientID` is set for the user behind a service account.
- FerrisKey 0.12.1 answers 500 when a role is assigned twice, or unassigned when it was not assigned.

## Realms

- `List` and `All` return the realms that the authenticated account can access, not every realm of the server.
- A realm cannot be renamed through the SDK. In FerrisKey 0.12.1 the administrator loses access to a realm that was renamed.
- `RealmSettings` leaves out `seawatch_pseudo_key`, which the server never returns.

## Roles

- FerrisKey 0.12.1 ignores unknown permissions without an error. Use the constants, such as `ferriskey.ViewUsers`.
- FerrisKey 0.12.1 answers 500 when the role name already exists, so `ErrConflict` does not match.

## Clients

- `Create` returns the secret in `Secret`. `Clients.Secret` reads it again later. Printing or JSON-encoding these values never shows the secret.
- A new client is confidential, enabled and requires PKCE. Set `Type` to `ferriskey.PublicClient` for a browser or mobile application.
- `RotateSecret` keeps the previous secret valid during the grace period you give, 30 days at most. With `0` it stops working at once.
- A token lifetime of `0` means that the client uses the lifetime of its realm.
- `OAuthClientFilter.ClientID` matches the exact `client_id`.
- Adding the same redirect URI twice creates two entries.

## Organizations

- Aliases are unique in a realm. Domains are not.
- Adding a member to a disabled organization is refused with a 400.
- FerrisKey 0.12.1 answers 500 when a role is assigned twice to a member.
- Groups have no dedicated method yet.

## Other endpoints

`Client.Do` reaches every endpoint that has no dedicated method yet. The `api` package has the matching models.

```go
var scopes []api.ClientScope
err := client.Do(ctx, ferriskey.Request{
	Method: http.MethodGet,
	Path:   []string{"realms", "acme", "clients", clientID, "client-scopes"},
}, &scopes)
```

## Configuration

| Field | Default | Meaning |
|---|---|---|
| `URL` | required | Address of FerrisKey, with its root path if it has one |
| `Credentials` | required | `ClientCredentials`, or `Password` for the bootstrap admin account |
| `HTTPClient` | 60 s timeout | Set it for a private CA, a proxy or tracing |
| `UserAgent` | `ferriskey-go` | |
| `MaxRetries` | 3 | `ferriskey.NoRetries` disables retries |

## Behavior

- A client is safe for concurrent use. Tokens are cached and renewed before they expire.
- 429 is retried for every method. 5xx and connection errors are retried except for POST and PATCH.
- `Retry-After` is honored up to 30 seconds. Above that the call fails at once and `Error.RetryAfter` holds the delay.
- Redirects are not followed. Set `URL` to the final address.

## Errors

| Check | Meaning |
|---|---|
| `errors.Is(err, ferriskey.ErrAuthentication)` | FerrisKey refused the credentials |
| `errors.Is(err, ferriskey.ErrNotFound)` | The resource does not exist. Never caused by refused credentials |
| `errors.Is(err, ferriskey.ErrConflict)` | The resource already exists |
| `ErrUnauthorized`, `ErrForbidden` | 401, 403 |
| `errors.As(err, &apiErr)` with `*ferriskey.Error` | Status, code, reason, message and invalid fields |

## Layout

| Path | Content |
|---|---|
| `ferriskey/` | The client |
| `api/` | OpenAPI document and generated models |
| `examples/` | Runnable programs |
| `integration/` | Tests against a real FerrisKey |
| `internal/localenv/` | Setup of the local FerrisKey used by the tests and the example |

## Development

```sh
make check
make test-integration
make spec generate
```

`make test-integration` starts FerrisKey and PostgreSQL with Docker on port 33399, then stops them.
