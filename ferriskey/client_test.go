package ferriskey_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

const tokenPath = "/realms/master/protocol/openid-connect/token"

var (
	errConnection = errors.New("connection reset")

	service = ferriskey.ClientCredentials{Realm: "master", ClientID: "svc", ClientSecret: "s3cret"}
	admin   = ferriskey.Password{Realm: "master", ClientID: "admin-cli", Username: "admin", Password: "hunter2"}
	getRole = ferriskey.Request{Method: http.MethodGet, Path: []string{"realms", "master", "roles", "1"}}
)

type recorded struct {
	method string
	url    *url.URL
	header http.Header
	body   string
}

func (r recorded) form() url.Values {
	values, _ := url.ParseQuery(r.body)
	return values
}

type fakeServer struct {
	mu     sync.Mutex
	tokens []recorded
	calls  []recorded
	token  func(attempt int, r recorded) (*http.Response, error)
	api    func(attempt int, r recorded) (*http.Response, error)
}

func (s *fakeServer) RoundTrip(request *http.Request) (*http.Response, error) {
	entry := recorded{method: request.Method, url: request.URL, header: request.Header}
	if request.Body != nil {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		entry.body = string(body)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.HasSuffix(request.URL.Path, tokenPath) {
		s.tokens = append(s.tokens, entry)
		if s.token != nil {
			return s.token(len(s.tokens), entry)
		}
		return reply(200, fmt.Sprintf(`{"access_token":"access-%d","refresh_token":"refresh-%d","expires_in":300,"refresh_expires_in":3600}`, len(s.tokens), len(s.tokens))), nil
	}
	s.calls = append(s.calls, entry)
	if s.api != nil {
		return s.api(len(s.calls), entry)
	}
	return reply(200, `{}`), nil
}

func reply(status int, body string, headers ...string) *http.Response {
	header := http.Header{}
	for i := 0; i < len(headers); i += 2 {
		header.Set(headers[i], headers[i+1])
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func newClient(t *testing.T, server *fakeServer, credentials ferriskey.Credentials) *ferriskey.Client {
	t.Helper()
	client, err := ferriskey.New(ferriskey.Config{
		URL:         "https://auth.example.com",
		Credentials: credentials,
		HTTPClient:  &http.Client{Transport: server},
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := map[string]ferriskey.Config{
		"no url":            {Credentials: service},
		"relative url":      {URL: "auth.example.com", Credentials: service},
		"other scheme":      {URL: "ftp://auth.example.com", Credentials: service},
		"userinfo":          {URL: "https://a:b@auth.example.com", Credentials: service},
		"query":             {URL: "https://auth.example.com?x=1", Credentials: service},
		"no credentials":    {URL: "https://auth.example.com"},
		"no realm":          {URL: "https://auth.example.com", Credentials: ferriskey.ClientCredentials{ClientID: "a", ClientSecret: "b"}},
		"dotted realm":      {URL: "https://auth.example.com", Credentials: ferriskey.ClientCredentials{Realm: "..", ClientID: "a", ClientSecret: "b"}},
		"no client secret":  {URL: "https://auth.example.com", Credentials: ferriskey.ClientCredentials{Realm: "master", ClientID: "a"}},
		"no username":       {URL: "https://auth.example.com", Credentials: ferriskey.Password{Realm: "master", ClientID: "a", Password: "b"}},
		"password no value": {URL: "https://auth.example.com", Credentials: ferriskey.Password{Realm: "master", ClientID: "a", Username: "b"}},
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ferriskey.New(config); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestInvalidURLErrorHidesUserinfo(t *testing.T) {
	for _, address := range []string{"https://a:hunter2@auth.example.com", "https://a:hunter2@auth.example.com:port"} {
		_, err := ferriskey.New(ferriskey.Config{URL: address, Credentials: service})
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("error = %v", err)
		}
	}
}

func TestDoSendsAuthenticatedJSON(t *testing.T) {
	server := &fakeServer{api: func(int, recorded) (*http.Response, error) {
		return reply(201, `{"name":"acme"}`), nil
	}}
	client := newClient(t, server, service)

	var out struct{ Name string }
	err := client.Do(t.Context(), ferriskey.Request{
		Method: http.MethodPost,
		Path:   []string{"realms"},
		Query:  url.Values{"limit": {"5"}},
		Body:   map[string]string{"name": "acme"},
	}, &out)
	if err != nil {
		t.Fatal(err)
	}

	call := server.calls[0]
	if out.Name != "acme" || call.body != `{"name":"acme"}` || call.url.String() != "https://auth.example.com/realms?limit=5" {
		t.Fatalf("out = %+v, call = %+v", out, call)
	}
	if call.header.Get("Authorization") != "Bearer access-1" || call.header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", call.header)
	}
	form := server.tokens[0].form()
	if form.Get("grant_type") != "client_credentials" || form.Get("client_id") != "svc" || form.Get("client_secret") != "s3cret" {
		t.Fatalf("token form = %v", form)
	}
	if got := server.tokens[0].header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("token content type = %q", got)
	}
}

func TestDoKeepsRootPathAndEscapesSegments(t *testing.T) {
	server := &fakeServer{}
	client, err := ferriskey.New(ferriskey.Config{
		URL:         "https://example.com/iam/",
		Credentials: service,
		HTTPClient:  &http.Client{Transport: server},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Do(t.Context(), ferriskey.Request{Method: http.MethodGet, Path: []string{"realms", "a/b?c", "users"}}, nil); err != nil {
		t.Fatal(err)
	}
	if got := server.calls[0].url.String(); got != "https://example.com/iam/realms/a%2Fb%3Fc/users" {
		t.Fatalf("url = %s", got)
	}
	if got := server.tokens[0].url.Path; got != "/iam"+tokenPath {
		t.Fatalf("token path = %s", got)
	}
}

func TestDoRefusesUnsafeSegments(t *testing.T) {
	for _, path := range [][]string{nil, {"realms", ""}, {"realms", "."}, {"realms", "..", "x"}} {
		server := &fakeServer{}
		client := newClient(t, server, service)
		if err := client.Do(t.Context(), ferriskey.Request{Method: http.MethodDelete, Path: path}, nil); err == nil {
			t.Fatalf("path %q was accepted", path)
		}
		if len(server.calls)+len(server.tokens) != 0 {
			t.Fatalf("path %q reached the server", path)
		}
	}
}

func TestDoRejectsUnusableSuccessBodies(t *testing.T) {
	for _, body := range []string{"", "<html>"} {
		server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(200, body), nil }}
		var out map[string]any
		if err := newClient(t, server, service).Do(t.Context(), getRole, &out); err == nil {
			t.Fatalf("body %q was accepted", body)
		}
	}
}

func TestConcurrentCallsShareOneToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeServer{}
		client := newClient(t, server, service)
		var group sync.WaitGroup
		for range 50 {
			group.Go(func() {
				if err := client.Do(t.Context(), getRole, nil); err != nil {
					t.Error(err)
				}
			})
		}
		group.Wait()
		if len(server.tokens) != 1 || len(server.calls) != 50 {
			t.Fatalf("tokens = %d, calls = %d", len(server.tokens), len(server.calls))
		}
	})
}

func TestTokenRenewal(t *testing.T) {
	cases := map[string]struct {
		credentials ferriskey.Credentials
		wait        time.Duration
		grants      []string
	}{
		"still valid":              {service, 4 * time.Minute, []string{"client_credentials"}},
		"renewed before expiry":    {service, 4*time.Minute + 45*time.Second, []string{"client_credentials", "client_credentials"}},
		"client credentials renew": {service, 5 * time.Minute, []string{"client_credentials", "client_credentials"}},
		"password refreshes":       {admin, 5 * time.Minute, []string{"password", "refresh_token"}},
		"refresh token expired":    {admin, 2 * time.Hour, []string{"password", "password"}},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeServer{}
				client := newClient(t, server, test.credentials)
				for i := range 2 {
					if i > 0 {
						time.Sleep(test.wait)
					}
					if err := client.Do(t.Context(), getRole, nil); err != nil {
						t.Fatal(err)
					}
				}
				var grants []string
				for _, call := range server.tokens {
					grants = append(grants, call.form().Get("grant_type"))
				}
				if fmt.Sprint(grants) != fmt.Sprint(test.grants) {
					t.Fatalf("grants = %v, want %v", grants, test.grants)
				}
			})
		})
	}
}

func TestRefusedRefreshFallsBackToPassword(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeServer{}
		server.token = func(_ int, r recorded) (*http.Response, error) {
			if r.form().Get("grant_type") == "refresh_token" {
				if r.form().Get("client_id") != "admin-cli" || r.form().Get("refresh_token") != "refresh" {
					t.Errorf("refresh form = %v", r.form())
				}
				return reply(400, `{"error":"invalid_grant"}`), nil
			}
			return reply(200, `{"access_token":"access","refresh_token":"refresh","expires_in":300,"refresh_expires_in":3600}`), nil
		}
		client := newClient(t, server, admin)
		for range 2 {
			if _, err := client.Token(t.Context()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Minute)
		}
		if len(server.tokens) != 3 || server.tokens[2].form().Get("grant_type") != "password" {
			t.Fatalf("token calls = %d", len(server.tokens))
		}
	})
}

func TestShortLivedTokenIsReused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeServer{token: func(int, recorded) (*http.Response, error) {
			return reply(200, `{"access_token":"access","expires_in":20}`), nil
		}}
		client := newClient(t, server, service)
		for range 3 {
			if _, err := client.Token(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if len(server.tokens) != 1 {
			t.Fatalf("token calls = %d", len(server.tokens))
		}
	})
}

func TestUnauthorizedRenewsTheTokenOnce(t *testing.T) {
	t.Run("replay succeeds", func(t *testing.T) {
		server := &fakeServer{api: func(_ int, r recorded) (*http.Response, error) {
			if r.header.Get("Authorization") == "Bearer access-1" {
				return reply(401, `{}`), nil
			}
			return reply(200, `{}`), nil
		}}
		request := ferriskey.Request{Method: http.MethodPost, Path: []string{"realms"}, Body: map[string]string{"name": "acme"}}
		if err := newClient(t, server, service).Do(t.Context(), request, nil); err != nil {
			t.Fatal(err)
		}
		if len(server.calls) != 2 || server.calls[1].body != `{"name":"acme"}` {
			t.Fatalf("calls = %+v", server.calls)
		}
	})
	t.Run("second refusal is returned", func(t *testing.T) {
		server := &fakeServer{api: func(int, recorded) (*http.Response, error) {
			return reply(401, `{"code":"E_UNAUTHORIZED","message":"no"}`), nil
		}}
		err := newClient(t, server, service).Do(t.Context(), getRole, nil)
		if !errors.Is(err, ferriskey.ErrUnauthorized) || len(server.calls) != 2 || len(server.tokens) != 2 {
			t.Fatalf("err = %v, calls = %d, tokens = %d", err, len(server.calls), len(server.tokens))
		}
	})
}

func TestRetryPolicy(t *testing.T) {
	cases := []struct {
		method string
		status int
		calls  int
	}{
		{http.MethodGet, 503, 4},
		{http.MethodPut, 500, 4},
		{http.MethodDelete, 502, 4},
		{http.MethodPost, 503, 1},
		{http.MethodPatch, 500, 1},
		{http.MethodPost, 429, 4},
		{http.MethodGet, 429, 4},
		{http.MethodGet, 501, 1},
		{http.MethodGet, 400, 1},
		{http.MethodGet, 0, 4},
		{http.MethodPost, 0, 1},
	}
	for _, test := range cases {
		t.Run(fmt.Sprintf("%s %d", test.method, test.status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeServer{api: func(int, recorded) (*http.Response, error) {
					if test.status == 0 {
						return nil, errConnection
					}
					return reply(test.status, `{}`), nil
				}}
				err := newClient(t, server, service).Do(t.Context(), ferriskey.Request{Method: test.method, Path: []string{"realms"}}, nil)
				var apiErr *ferriskey.Error
				if test.status == 0 && !errors.Is(err, errConnection) || test.status != 0 && (!errors.As(err, &apiErr) || apiErr.StatusCode != test.status) {
					t.Fatalf("err = %v", err)
				}
				if len(server.calls) != test.calls {
					t.Fatalf("calls = %d, want %d", len(server.calls), test.calls)
				}
			})
		})
	}
}

func TestRetriesCanBeDisabled(t *testing.T) {
	server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(503, ``), nil }}
	client, err := ferriskey.New(ferriskey.Config{
		URL:         "https://auth.example.com",
		Credentials: service,
		HTTPClient:  &http.Client{Transport: server},
		MaxRetries:  ferriskey.NoRetries,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Do(t.Context(), getRole, nil); err == nil || len(server.calls) != 1 {
		t.Fatalf("err = %v, calls = %d", err, len(server.calls))
	}
}

func TestRetryAfter(t *testing.T) {
	cases := map[string]struct {
		header  string
		elapsed time.Duration
		calls   int
		after   time.Duration
	}{
		"seconds honored": {"20", 20 * time.Second, 2, 0},
		"date honored":    {"date", 10 * time.Second, 2, 0},
		"too long":        {"60", 0, 1, time.Minute},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				header := test.header
				if header == "date" {
					header = time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)
				}
				server := &fakeServer{api: func(attempt int, _ recorded) (*http.Response, error) {
					if attempt == 1 {
						return reply(429, `{}`, "Retry-After", header), nil
					}
					return reply(200, `{}`), nil
				}}
				start := time.Now()
				err := newClient(t, server, service).Do(t.Context(), getRole, nil)
				if got := time.Since(start); got != test.elapsed || len(server.calls) != test.calls {
					t.Fatalf("elapsed = %s, calls = %d", got, len(server.calls))
				}
				var apiErr *ferriskey.Error
				if test.after == 0 && err != nil || test.after != 0 && (!errors.As(err, &apiErr) || apiErr.RetryAfter != test.after) {
					t.Fatalf("err = %v", err)
				}
			})
		})
	}
}

func TestCancellation(t *testing.T) {
	t.Run("while waiting for a retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			server := &fakeServer{api: func(int, recorded) (*http.Response, error) {
				return reply(503, `{}`, "Retry-After", "20"), nil
			}}
			client := newClient(t, server, service)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			start := time.Now()
			err := client.Do(ctx, getRole, nil)
			var apiErr *ferriskey.Error
			if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &apiErr) || time.Since(start) != time.Second {
				t.Fatalf("err = %v after %s", err, time.Since(start))
			}
		})
	})
	t.Run("while another call holds the token exchange", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			client := newClientWithTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				<-release
				return reply(200, `{"access_token":"access","expires_in":300}`), nil
			}))
			var group sync.WaitGroup
			group.Go(func() {
				if _, err := client.Token(context.Background()); err != nil {
					t.Error(err)
				}
			})
			synctest.Wait()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if _, err := client.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v", err)
			}
			close(release)
			group.Wait()
		})
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func newClientWithTransport(t *testing.T, transport http.RoundTripper) *ferriskey.Client {
	t.Helper()
	client, err := ferriskey.New(ferriskey.Config{
		URL:         "https://auth.example.com",
		Credentials: service,
		HTTPClient:  &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestRefusedTokenExchange(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		code   string
	}{
		"oauth body":       {401, `{"error":"invalid_client","error_description":"Client authentication failed."}`, "invalid_client"},
		"client not found": {404, `{"code":"E_NOT_FOUND","status":404,"reason":"client_not_found","message":"Client not found"}`, "E_NOT_FOUND"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{token: func(int, recorded) (*http.Response, error) { return reply(test.status, test.body), nil }}
			err := newClient(t, server, service).Do(t.Context(), getRole, nil)
			if !errors.Is(err, ferriskey.ErrAuthentication) {
				t.Fatalf("err = %v", err)
			}
			var apiErr *ferriskey.Error
			if errors.Is(err, ferriskey.ErrNotFound) || errors.Is(err, ferriskey.ErrUnauthorized) || errors.As(err, &apiErr) {
				t.Fatalf("a refused token exchange looks like an API answer: %v", err)
			}
			var authErr *ferriskey.AuthenticationError
			if !errors.As(err, &authErr) || authErr.Realm != "master" || authErr.Cause.Code != test.code {
				t.Fatalf("err = %#v", err)
			}
			if len(server.tokens) != 1 || len(server.calls) != 0 {
				t.Fatalf("tokens = %d, calls = %d", len(server.tokens), len(server.calls))
			}
		})
	}
}

func TestTokenExchangeRetriesOverload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeServer{token: func(attempt int, _ recorded) (*http.Response, error) {
			if attempt == 1 {
				return reply(503, `{"error":"temporarily_unavailable"}`, "Retry-After", "1"), nil
			}
			return reply(200, `{"access_token":"access","expires_in":300}`), nil
		}}
		if _, err := newClient(t, server, service).Token(t.Context()); err != nil || len(server.tokens) != 2 {
			t.Fatalf("err = %v, tokens = %d", err, len(server.tokens))
		}
	})
}

func TestUnavailableTokenEndpointIsNotARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &fakeServer{token: func(attempt int, _ recorded) (*http.Response, error) {
			if attempt == 1 {
				return reply(200, `{"access_token":"access","refresh_token":"refresh","expires_in":300,"refresh_expires_in":3600}`), nil
			}
			return reply(503, `{"error":"temporarily_unavailable"}`), nil
		}}
		client := newClient(t, server, admin)
		if _, err := client.Token(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Minute)
		_, err := client.Token(t.Context())
		var apiErr *ferriskey.Error
		if errors.Is(err, ferriskey.ErrAuthentication) || !errors.As(err, &apiErr) || apiErr.StatusCode != 503 {
			t.Fatalf("err = %v", err)
		}
		if last := server.tokens[len(server.tokens)-1]; last.form().Get("grant_type") != "refresh_token" {
			t.Fatal("the password was sent again although the refresh token was not refused")
		}
	})
}

func TestThrottledTokenExchangeCarriesTheDelay(t *testing.T) {
	server := &fakeServer{token: func(int, recorded) (*http.Response, error) {
		return reply(429, `{"error":"temporarily_unavailable"}`, "Retry-After", "60"), nil
	}}
	_, err := newClient(t, server, service).Token(t.Context())
	var apiErr *ferriskey.Error
	if errors.Is(err, ferriskey.ErrAuthentication) || !errors.As(err, &apiErr) || apiErr.RetryAfter != time.Minute || len(server.tokens) != 1 {
		t.Fatalf("err = %v, tokens = %d", err, len(server.tokens))
	}
}

func TestTokenExchangeRejectsUnusableAnswers(t *testing.T) {
	for _, body := range []string{``, `<html>`, `{}`, `{"access_token":"a"}`} {
		server := &fakeServer{token: func(int, recorded) (*http.Response, error) { return reply(200, body), nil }}
		if token, err := newClient(t, server, service).Token(t.Context()); err == nil {
			t.Fatalf("body %q gave token %q", body, token)
		}
	}
}

func TestErrorBodies(t *testing.T) {
	cases := map[string]struct {
		status   int
		body     string
		sentinel error
		want     ferriskey.Error
		text     string
	}{
		"api": {
			404, `{"code":"E_NOT_FOUND","status":404,"reason":"realm_not_found","message":"Realm not found"}`, ferriskey.ErrNotFound,
			ferriskey.Error{StatusCode: 404, Code: "E_NOT_FOUND", Reason: "realm_not_found", Message: "Realm not found"},
			"ferriskey: 404 E_NOT_FOUND: Realm not found",
		},
		"validation": {
			422, `{"errors":[{"field":"name","code":"length","message":"too short"}]}`, nil,
			ferriskey.Error{StatusCode: 422, Message: "Unprocessable Entity", Fields: []ferriskey.FieldError{{Field: "name", Code: "length", Message: "too short"}}},
			"ferriskey: 422: Unprocessable Entity (name: too short)",
		},
		"oauth": {
			403, `{"error":"access_denied","error_description":"no"}`, ferriskey.ErrForbidden,
			ferriskey.Error{StatusCode: 403, Code: "access_denied", Message: "no"},
			"ferriskey: 403 access_denied: no",
		},
		"not json": {
			409, `<html>`, ferriskey.ErrConflict,
			ferriskey.Error{StatusCode: 409, Message: "Conflict"},
			"ferriskey: 409: Conflict",
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			server := &fakeServer{api: func(int, recorded) (*http.Response, error) { return reply(test.status, test.body), nil }}
			err := newClient(t, server, service).Do(t.Context(), getRole, nil)
			var apiErr *ferriskey.Error
			if !errors.As(err, &apiErr) || fmt.Sprintf("%+v", *apiErr) != fmt.Sprintf("%+v", test.want) {
				t.Fatalf("err = %+v, want %+v", apiErr, test.want)
			}
			if err.Error() != test.text {
				t.Fatalf("text = %q", err)
			}
			if test.sentinel != nil && !errors.Is(err, test.sentinel) {
				t.Fatalf("%v does not match %v", err, test.sentinel)
			}
		})
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	redirect := func(int, recorded) (*http.Response, error) {
		return reply(307, ``, "Location", "https://evil.example.com/steal"), nil
	}
	t.Run("api", func(t *testing.T) {
		server := &fakeServer{api: redirect}
		err := newClient(t, server, service).Do(t.Context(), getRole, nil)
		var apiErr *ferriskey.Error
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 307 || len(server.calls) != 1 {
			t.Fatalf("err = %v, calls = %d", err, len(server.calls))
		}
	})
	t.Run("token", func(t *testing.T) {
		server := &fakeServer{token: redirect}
		if _, err := newClient(t, server, service).Token(t.Context()); err == nil || len(server.calls) != 0 {
			t.Fatalf("err = %v, calls = %d", err, len(server.calls))
		}
	})
}

func TestCredentialsNeverPrintSecrets(t *testing.T) {
	password := admin
	password.ClientSecret = "s3cret"
	for _, credentials := range []ferriskey.Credentials{service, password} {
		config := ferriskey.Config{URL: "https://auth.example.com", Credentials: credentials}
		encoded, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			fmt.Sprint(credentials), fmt.Sprintf("%+v", credentials), fmt.Sprintf("%#v", credentials),
			fmt.Sprintf("%+v", config), fmt.Sprintf("%#v", config), string(encoded),
		} {
			if strings.Contains(text, "s3cret") || strings.Contains(text, "hunter2") {
				t.Fatalf("secret printed: %s", text)
			}
		}
	}
}
