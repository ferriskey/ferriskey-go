package ferriskey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const expiryMargin = 30 * time.Second

type cachedToken struct {
	value     string
	expiresAt time.Time
}

func newCachedToken(value string, seconds int64) cachedToken {
	lifetime := time.Duration(seconds) * time.Second
	return cachedToken{value: value, expiresAt: time.Now().Add(lifetime - min(expiryMargin, lifetime/2))}
}

func (t cachedToken) valid() bool {
	return t.value != "" && time.Now().Before(t.expiresAt)
}

type tokenSource struct {
	transport   *transport
	endpoint    string
	credentials Credentials
	lock        chan struct{}
	access      cachedToken
	refresh     cachedToken
}

func newTokenSource(transport *transport, base *url.URL, credentials Credentials) *tokenSource {
	return &tokenSource{
		transport:   transport,
		endpoint:    base.JoinPath("realms", url.PathEscape(credentials.realm()), "protocol", "openid-connect", "token").String(),
		credentials: credentials,
		lock:        make(chan struct{}, 1),
	}
}

func (s *tokenSource) token(ctx context.Context, rejected string) (string, error) {
	select {
	case s.lock <- struct{}{}:
		defer func() { <-s.lock }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	if s.access.valid() && s.access.value != rejected {
		return s.access.value, nil
	}
	if s.refresh.valid() {
		if values := s.credentials.refresh(s.refresh.value); values != nil {
			err := s.exchange(ctx, values)
			if err == nil {
				return s.access.value, nil
			}
			if !errors.Is(err, ErrAuthentication) {
				return "", err
			}
		}
	}
	if err := s.exchange(ctx, s.credentials.grant()); err != nil {
		return "", err
	}
	return s.access.value, nil
}

func (s *tokenSource) exchange(ctx context.Context, values url.Values) error {
	answer, err := s.transport.send(ctx, call{
		method:     http.MethodPost,
		url:        s.endpoint,
		header:     http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		body:       []byte(values.Encode()),
		idempotent: true,
	})
	if err != nil {
		return fmt.Errorf("ferriskey: requesting a token: %w", err)
	}
	if answer.status != http.StatusOK {
		failure := newError(answer)
		if refusesCredentials(answer.status) {
			return &AuthenticationError{Realm: s.credentials.realm(), Cause: failure}
		}
		return fmt.Errorf("ferriskey: requesting a token: %w", failure)
	}

	var body struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int64  `json:"expires_in"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresIn int64  `json:"refresh_expires_in"`
	}
	if err := json.Unmarshal(answer.body, &body); err != nil {
		return fmt.Errorf("ferriskey: decoding the token answer: %w", err)
	}
	if body.AccessToken == "" || body.ExpiresIn <= 0 {
		return errors.New("ferriskey: the token answer has no usable access token")
	}
	s.access = newCachedToken(body.AccessToken, body.ExpiresIn)
	s.refresh = newCachedToken(body.RefreshToken, body.RefreshExpiresIn)
	return nil
}

func refusesCredentials(status int) bool {
	return status >= 400 && status < 500 && status != http.StatusTooManyRequests
}
