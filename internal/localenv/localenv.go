package localenv

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

const (
	URL      = "http://127.0.0.1:33399"
	clientID = "backend"
)

func Admin(ctx context.Context) (*ferriskey.Client, error) {
	client, err := ferriskey.New(ferriskey.Config{
		URL: URL,
		Credentials: ferriskey.Password{
			Realm: "master", ClientID: "admin-cli", Username: "admin", Password: "integration-only",
		},
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		_, err := client.Token(ctx)
		if err == nil {
			return client, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("FerrisKey is not ready: %w", err)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func CreateServiceAccount(ctx context.Context, admin *ferriskey.Client, name string) (ferriskey.ClientCredentials, error) {
	realm := admin.Realm(name)
	client, err := realm.Clients.Create(ctx, ferriskey.NewOAuthClient{
		ClientID: clientID, Name: clientID, ServiceAccountEnabled: true,
	})
	if err != nil {
		return ferriskey.ClientCredentials{}, err
	}
	role, err := realm.Roles.Create(ctx, ferriskey.NewRole{
		Name: "user-manager", Permissions: []ferriskey.Permission{ferriskey.ManageUsers, ferriskey.ViewUsers},
	})
	if err != nil {
		return ferriskey.ClientCredentials{}, err
	}
	for user, err := range realm.Users.All(ctx, ferriskey.UserFilter{}) {
		if err != nil {
			return ferriskey.ClientCredentials{}, err
		}
		if user.ClientID == client.ID {
			credentials := ferriskey.ClientCredentials{Realm: name, ClientID: clientID, ClientSecret: client.Secret}
			return credentials, realm.Users.AssignRole(ctx, user.ID, role.ID)
		}
	}
	return ferriskey.ClientCredentials{}, errors.New("the service account user was not found")
}
