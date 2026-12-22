package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
	"github.com/ferriskey/ferriskey-go/internal/localenv"
)

func main() {
	ctx := context.Background()
	admin, err := localenv.Admin(ctx)
	if err != nil {
		log.Fatal(err)
	}
	realm := fmt.Sprintf("demo-%d", time.Now().Unix())
	if _, err := admin.Realms.Create(ctx, ferriskey.NewRealm{Name: realm}); err != nil {
		log.Fatal(err)
	}
	credentials, err := localenv.CreateServiceAccount(ctx, admin, realm)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("export FERRISKEY_URL='%s' FERRISKEY_REALM='%s' FERRISKEY_CLIENT_ID='%s' FERRISKEY_CLIENT_SECRET='%s'\n",
		localenv.URL, credentials.Realm, credentials.ClientID, credentials.ClientSecret)
}
