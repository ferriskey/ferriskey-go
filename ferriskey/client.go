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

const (
	NoRetries = -1

	defaultMaxRetries = 3
	defaultTimeout    = 60 * time.Second
	defaultUserAgent  = "ferriskey-go"
)

type Config struct {
	URL         string
	Credentials Credentials
	HTTPClient  *http.Client `json:"-"`
	UserAgent   string
	MaxRetries  int
}

type Client struct {
	Realms *RealmsService

	base      *url.URL
	transport *transport
	tokens    *tokenSource
}

type Request struct {
	Method string
	Path   []string
	Query  url.Values
	Body   any
}

func New(config Config) (*Client, error) {
	base, err := parseBaseURL(config.URL)
	if err != nil {
		return nil, fmt.Errorf("ferriskey: invalid Config.URL: %w", err)
	}
	if config.Credentials == nil {
		return nil, errors.New("ferriskey: Config.Credentials is required")
	}
	if err := config.Credentials.validate(); err != nil {
		return nil, fmt.Errorf("ferriskey: invalid Config.Credentials: %w", err)
	}

	transport := &transport{
		http:       withoutRedirects(config.HTTPClient),
		userAgent:  firstNonEmpty(config.UserAgent, defaultUserAgent),
		maxRetries: config.MaxRetries,
	}
	if config.MaxRetries == 0 {
		transport.maxRetries = defaultMaxRetries
	}
	client := &Client{
		base:      base,
		transport: transport,
		tokens:    newTokenSource(transport, base, config.Credentials),
	}
	realms := resource{client: client, path: []string{"realms"}}
	client.Realms = &RealmsService{
		resource:   realms,
		accessible: realms.at(config.Credentials.realm(), "users", "@me", "realms"),
	}
	return client, nil
}

func (c *Client) Token(ctx context.Context) (string, error) {
	return c.tokens.token(ctx, "")
}

func (c *Client) Do(ctx context.Context, request Request, out any) error {
	call, err := c.newCall(request)
	if err != nil {
		return err
	}

	token, err := c.tokens.token(ctx, "")
	if err != nil {
		return err
	}
	answer, err := c.transport.send(ctx, call.authorized(token))
	if err == nil && answer.status == http.StatusUnauthorized {
		if token, err = c.tokens.token(ctx, token); err != nil {
			return err
		}
		answer, err = c.transport.send(ctx, call.authorized(token))
	}
	if err != nil {
		return err
	}

	if answer.status < 200 || answer.status > 299 {
		return newError(answer)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer.body, out); err != nil {
		return fmt.Errorf("ferriskey: decoding the answer of %s %s: %w", call.method, call.url, err)
	}
	return nil
}

func (c *Client) newCall(request Request) (call, error) {
	if len(request.Path) == 0 {
		return call{}, errors.New("ferriskey: Request.Path is empty")
	}
	segments := make([]string, len(request.Path))
	for i, segment := range request.Path {
		if err := validateSegment("path segment", segment); err != nil {
			return call{}, fmt.Errorf("ferriskey: invalid Request.Path: %w", err)
		}
		segments[i] = url.PathEscape(segment)
	}
	target := c.base.JoinPath(segments...)
	target.RawQuery = request.Query.Encode()

	built := call{
		method:     request.Method,
		url:        target.String(),
		header:     http.Header{},
		idempotent: idempotent(request.Method),
	}
	if request.Body != nil {
		body, err := json.Marshal(request.Body)
		if err != nil {
			return call{}, fmt.Errorf("ferriskey: encoding the request body: %w", err)
		}
		built.body = body
		built.header.Set("Content-Type", "application/json")
	}
	return built, nil
}

func (c call) authorized(token string) call {
	c.header = c.header.Clone()
	c.header.Set("Authorization", "Bearer "+token)
	return c
}

func parseBaseURL(address string) (*url.URL, error) {
	base, err := url.Parse(address)
	switch {
	case err != nil:
		return nil, errors.New("it cannot be parsed")
	case base.Scheme != "https" && base.Scheme != "http" || base.Host == "":
		return nil, errors.New("it must be an absolute http or https URL")
	case base.User != nil || base.RawQuery != "" || base.Fragment != "":
		return nil, errors.New("it must not contain credentials, a query or a fragment")
	}
	return base, nil
}

func validateSegment(name, value string) error {
	if value == "" || value == "." || value == ".." {
		return fmt.Errorf("%s %q is not allowed", name, value)
	}
	return nil
}

func withoutRedirects(client *http.Client) *http.Client {
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copied
}
