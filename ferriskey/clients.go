package ferriskey

import (
	"context"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"time"
)

type ClientType string

const (
	ConfidentialClient ClientType = "confidential"
	PublicClient       ClientType = "public"
	SystemClient       ClientType = "system"
)

type ClientProtocol string

const (
	OpenIDConnect ClientProtocol = "openid-connect"
	SAML          ClientProtocol = "saml"
)

type OAuthClient struct {
	ID                                 string         `json:"id"`
	ClientID                           string         `json:"client_id"`
	Name                               string         `json:"name"`
	Type                               ClientType     `json:"client_type"`
	Protocol                           ClientProtocol `json:"protocol"`
	Enabled                            bool           `json:"enabled"`
	ServiceAccountEnabled              bool           `json:"service_account_enabled"`
	DirectAccessGrantsEnabled          bool           `json:"direct_access_grants_enabled"`
	DeviceCodeGrantEnabled             bool           `json:"oauth_device_code_grant_enabled"`
	TokenExchangeEnabled               bool           `json:"token_exchange_enabled"`
	ConsentRequired                    bool           `json:"consent_required"`
	RequirePKCE                        bool           `json:"require_pkce"`
	RequirePushedAuthorizationRequests bool           `json:"require_pushed_authorization_requests"`
	TokenEndpointAuthMethod            string         `json:"token_endpoint_auth_method"`
	JWKS                               map[string]any `json:"jwks"`
	JWKSURI                            string         `json:"jwks_uri"`
	BackchannelLogoutURI               string         `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired   bool           `json:"backchannel_logout_session_required"`
	AccessTokenLifetime                Seconds        `json:"access_token_lifetime"`
	RefreshTokenLifetime               Seconds        `json:"refresh_token_lifetime"`
	IDTokenLifetime                    Seconds        `json:"id_token_lifetime"`
	TemporaryTokenLifetime             Seconds        `json:"temporary_token_lifetime"`
	CreatedAt                          time.Time      `json:"created_at"`
	UpdatedAt                          time.Time      `json:"updated_at"`
}

type CreatedOAuthClient struct {
	OAuthClient
	Secret string `json:"-"`
}

type NewOAuthClient struct {
	ClientID                  string
	Name                      string
	Type                      ClientType
	Protocol                  ClientProtocol
	ServiceAccountEnabled     bool
	DirectAccessGrantsEnabled bool
	DeviceCodeGrantEnabled    bool
	TokenExchangeEnabled      bool
	ConsentRequired           bool
	TokenEndpointAuthMethod   string
	JWKS                      map[string]any
	JWKSURI                   string
}

type OAuthClientUpdate struct {
	ClientID                           string         `json:"client_id"`
	Name                               string         `json:"name"`
	Enabled                            bool           `json:"enabled"`
	DirectAccessGrantsEnabled          bool           `json:"direct_access_grants_enabled"`
	DeviceCodeGrantEnabled             bool           `json:"oauth_device_code_grant_enabled"`
	TokenExchangeEnabled               bool           `json:"token_exchange_enabled"`
	ConsentRequired                    bool           `json:"consent_required"`
	RequirePKCE                        bool           `json:"require_pkce"`
	RequirePushedAuthorizationRequests bool           `json:"require_pushed_authorization_requests"`
	TokenEndpointAuthMethod            string         `json:"token_endpoint_auth_method"`
	JWKS                               map[string]any `json:"jwks,omitempty"`
	JWKSURI                            string         `json:"jwks_uri,omitempty"`
	BackchannelLogoutURI               string         `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired   bool           `json:"backchannel_logout_session_required"`
	AccessTokenLifetime                Seconds        `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime               Seconds        `json:"refresh_token_lifetime,omitempty"`
	IDTokenLifetime                    Seconds        `json:"id_token_lifetime,omitempty"`
	TemporaryTokenLifetime             Seconds        `json:"temporary_token_lifetime,omitempty"`
}

type OAuthClientFilter struct {
	Search   string
	Name     string
	ClientID string
	Type     ClientType
	Protocol ClientProtocol
	Status   Status
}

type ClientSecret struct {
	Value             string `json:"-"`
	PreviousExpiresAt time.Time
}

type RedirectURI struct {
	ID        string    `json:"id"`
	Value     string    `json:"value"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type WebOrigin struct {
	ID        string    `json:"id"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ClientsService struct {
	resource resource
}

func (s *ClientsService) Create(ctx context.Context, client NewOAuthClient) (CreatedOAuthClient, error) {
	created, err := fetch[struct {
		OAuthClient
		Secret string `json:"client_secret"`
	}](ctx, s.resource, http.MethodPost, client.body())
	return CreatedOAuthClient{OAuthClient: created.OAuthClient, Secret: created.Secret}, err
}

func (s *ClientsService) Get(ctx context.Context, id string) (OAuthClient, error) {
	return fetch[OAuthClient](ctx, s.resource, http.MethodGet, nil, id)
}

func (s *ClientsService) List(ctx context.Context, filter OAuthClientFilter, page PageRequest) (Page[OAuthClient], error) {
	query := filter.query()
	page.apply(query)
	return list[OAuthClient](ctx, s.resource, query)
}

func (s *ClientsService) All(ctx context.Context, filter OAuthClientFilter) iter.Seq2[OAuthClient, error] {
	return all[OAuthClient](ctx, s.resource, filter.query())
}

func (s *ClientsService) Update(ctx context.Context, id string, change func(*OAuthClientUpdate)) (OAuthClient, error) {
	return update[OAuthClient](ctx, s.resource.at(id), http.MethodPatch, change,
		"access_token_lifetime", "refresh_token_lifetime", "id_token_lifetime", "temporary_token_lifetime")
}

func (s *ClientsService) Delete(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id)
}

func (s *ClientsService) Secret(ctx context.Context, id string) (ClientSecret, error) {
	return s.secret(ctx, http.MethodGet, nil, id, "client-secret")
}

func (s *ClientsService) RotateSecret(ctx context.Context, id string, gracePeriod time.Duration) (ClientSecret, error) {
	seconds := int64((gracePeriod + time.Second - 1) / time.Second)
	return s.secret(ctx, http.MethodPost, map[string]int64{"grace_period_secs": seconds}, id, "client-secret", "rotate")
}

func (s *ClientsService) RevokePreviousSecret(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "client-secret", "previous")
}

func (s *ClientsService) secret(ctx context.Context, method string, body any, segments ...string) (ClientSecret, error) {
	out, err := fetch[struct {
		Value    string `json:"client_secret"`
		Previous struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"previous_secret"`
		PreviousExpiresAt time.Time `json:"previous_secret_expires_at"`
	}](ctx, s.resource, method, body, segments...)
	secret := ClientSecret{Value: out.Value, PreviousExpiresAt: out.PreviousExpiresAt}
	if secret.PreviousExpiresAt.IsZero() {
		secret.PreviousExpiresAt = out.Previous.ExpiresAt
	}
	return secret, err
}

func (s *ClientsService) Roles(ctx context.Context, id string) ([]Role, error) {
	return fetch[[]Role](ctx, s.resource, http.MethodGet, nil, id, "roles")
}

func (s *ClientsService) CreateRole(ctx context.Context, id string, role NewRole) (Role, error) {
	return fetch[Role](ctx, s.resource, http.MethodPost, role.body(), id, "roles")
}

func (s *ClientsService) RedirectURIs(ctx context.Context, id string) ([]RedirectURI, error) {
	return fetch[[]RedirectURI](ctx, s.resource, http.MethodGet, nil, id, "redirects")
}

func (s *ClientsService) AddRedirectURI(ctx context.Context, id, uri string) (RedirectURI, error) {
	return fetch[RedirectURI](ctx, s.resource, http.MethodPost, enabledURI(uri), id, "redirects")
}

func (s *ClientsService) SetRedirectURIEnabled(ctx context.Context, id, uriID string, enabled bool) error {
	return s.resource.run(ctx, http.MethodPut, map[string]bool{"enabled": enabled}, id, "redirects", uriID)
}

func (s *ClientsService) RemoveRedirectURI(ctx context.Context, id, uriID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "redirects", uriID)
}

func (s *ClientsService) PostLogoutRedirectURIs(ctx context.Context, id string) ([]RedirectURI, error) {
	return fetch[[]RedirectURI](ctx, s.resource, http.MethodGet, nil, id, "post-logout-redirects")
}

func (s *ClientsService) AddPostLogoutRedirectURI(ctx context.Context, id, uri string) (RedirectURI, error) {
	return fetch[RedirectURI](ctx, s.resource, http.MethodPost, enabledURI(uri), id, "post-logout-redirects")
}

func (s *ClientsService) SetPostLogoutRedirectURIEnabled(ctx context.Context, id, uriID string, enabled bool) error {
	return s.resource.run(ctx, http.MethodPut, map[string]bool{"enabled": enabled}, id, "post-logout-redirects", uriID)
}

func (s *ClientsService) RemovePostLogoutRedirectURI(ctx context.Context, id, uriID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "post-logout-redirects", uriID)
}

func (s *ClientsService) WebOrigins(ctx context.Context, id string) ([]WebOrigin, error) {
	return fetch[[]WebOrigin](ctx, s.resource, http.MethodGet, nil, id, "web-origins")
}

func (s *ClientsService) AddWebOrigin(ctx context.Context, id, origin string) (WebOrigin, error) {
	return fetch[WebOrigin](ctx, s.resource, http.MethodPost, map[string]string{"value": origin}, id, "web-origins")
}

func (s *ClientsService) RemoveWebOrigin(ctx context.Context, id, originID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "web-origins", originID)
}

func (c CreatedOAuthClient) String() string {
	return fmt.Sprintf("CreatedOAuthClient{ID: %q, ClientID: %q}", c.ID, c.ClientID)
}

func (c CreatedOAuthClient) GoString() string { return c.String() }

func (s ClientSecret) String() string {
	return fmt.Sprintf("ClientSecret{PreviousExpiresAt: %s}", s.PreviousExpiresAt.Format(time.RFC3339))
}

func (s ClientSecret) GoString() string { return s.String() }

func (c NewOAuthClient) body() map[string]any {
	kind := c.Type
	if kind == "" {
		kind = ConfidentialClient
	}
	body := map[string]any{
		"client_id":                       c.ClientID,
		"name":                            c.Name,
		"client_type":                     kind,
		"public_client":                   kind == PublicClient,
		"enabled":                         true,
		"service_account_enabled":         c.ServiceAccountEnabled,
		"direct_access_grants_enabled":    c.DirectAccessGrantsEnabled,
		"oauth_device_code_grant_enabled": c.DeviceCodeGrantEnabled,
		"token_exchange_enabled":          c.TokenExchangeEnabled,
		"consent_required":                c.ConsentRequired,
	}
	optional := map[string]string{
		"protocol":                   string(c.Protocol),
		"token_endpoint_auth_method": c.TokenEndpointAuthMethod,
		"jwks_uri":                   c.JWKSURI,
	}
	for key, value := range optional {
		if value != "" {
			body[key] = value
		}
	}
	if len(c.JWKS) > 0 {
		body["jwks"] = c.JWKS
	}
	return body
}

func (f OAuthClientFilter) query() url.Values {
	return form("search", f.Search, "name", f.Name, "client_id_exact", f.ClientID,
		"client_type", string(f.Type), "protocol", string(f.Protocol), "enabled", f.Status.query())
}

func enabledURI(uri string) map[string]any {
	return map[string]any{"value": uri, "enabled": true}
}
