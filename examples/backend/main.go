package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

const address = "127.0.0.1:18080"

func main() {
	if err := run(); err != nil {
		slog.Error("backend stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	realm := os.Getenv("FERRISKEY_REALM")
	client, err := ferriskey.New(ferriskey.Config{
		URL: os.Getenv("FERRISKEY_URL"),
		Credentials: ferriskey.ClientCredentials{
			Realm:        realm,
			ClientID:     os.Getenv("FERRISKEY_CLIENT_ID"),
			ClientSecret: os.Getenv("FERRISKEY_CLIENT_SECRET"),
		},
	})
	if err != nil {
		return err
	}

	server := &http.Server{
		Addr:              address,
		Handler:           newHandler(client.Realm(realm).Users),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	slog.Info("backend listening", "address", address)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
