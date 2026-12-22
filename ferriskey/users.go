package ferriskey

import (
	"context"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"time"
)

type RequiredAction string

const (
	ConfigureOTP     RequiredAction = "configure_otp"
	ConfigurePasskey RequiredAction = "configure_passkey"
	UpdatePassword   RequiredAction = "update_password"
	VerifyEmail      RequiredAction = "verify_email"
)

type User struct {
	ID              string           `json:"id"`
	Username        string           `json:"username"`
	FirstName       string           `json:"firstname"`
	LastName        string           `json:"lastname"`
	Email           string           `json:"email"`
	EmailVerified   bool             `json:"email_verified"`
	Enabled         bool             `json:"enabled"`
	Locale          string           `json:"locale"`
	ClientID        string           `json:"client_id"`
	RequiredActions []RequiredAction `json:"required_actions"`
	LockedUntil     time.Time        `json:"locked_until"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

type NewUser struct {
	ID            string `json:"id,omitempty"`
	Username      string `json:"username"`
	FirstName     string `json:"firstname,omitempty"`
	LastName      string `json:"lastname,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
}

type UserUpdate struct {
	FirstName       string
	LastName        string
	Email           string
	EmailVerified   bool
	Enabled         bool
	RequiredActions []RequiredAction
}

type UserFilter struct {
	Search   string
	Username string
	Email    string
	RoleID   string
	Status   Status
}

type UsersService struct {
	resource resource
}

func (s *UsersService) Create(ctx context.Context, user NewUser) (User, error) {
	return fetch[User](ctx, s.resource, http.MethodPost, user)
}

func (s *UsersService) Get(ctx context.Context, id string) (User, error) {
	return fetch[User](ctx, s.resource, http.MethodGet, nil, id)
}

func (s *UsersService) List(ctx context.Context, filter UserFilter, page PageRequest) (Page[User], error) {
	query := filter.query()
	page.apply(query)
	return list[User](ctx, s.resource, query)
}

func (s *UsersService) All(ctx context.Context, filter UserFilter) iter.Seq2[User, error] {
	return all[User](ctx, s.resource, filter.query())
}

func (s *UsersService) Update(ctx context.Context, id string, change func(*UserUpdate)) (User, error) {
	current, err := s.Get(ctx, id)
	if err != nil {
		return User{}, err
	}
	update := UserUpdate{
		FirstName:       current.FirstName,
		LastName:        current.LastName,
		Email:           current.Email,
		EmailVerified:   current.EmailVerified,
		Enabled:         current.Enabled,
		RequiredActions: slices.Clone(current.RequiredActions),
	}
	change(&update)

	updated, err := fetch[User](ctx, s.resource, http.MethodPut, update.body(current.RequiredActions), id)
	if err != nil {
		return User{}, err
	}
	updated.RequiredActions = update.RequiredActions
	return updated, nil
}

func (s *UsersService) Delete(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id)
}

func (s *UsersService) Unlock(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodPost, nil, id, "unlock")
}

func (s *UsersService) SetPassword(ctx context.Context, id, password string) error {
	return s.setPassword(ctx, id, password, false)
}

func (s *UsersService) SetTemporaryPassword(ctx context.Context, id, password string) error {
	return s.setPassword(ctx, id, password, true)
}

func (s *UsersService) setPassword(ctx context.Context, id, password string, temporary bool) error {
	body := map[string]any{"credential_type": "password", "value": password, "temporary": temporary}
	return s.resource.run(ctx, http.MethodPut, body, id, "reset-password")
}

func (s *UsersService) Roles(ctx context.Context, id string) ([]Role, error) {
	return fetch[[]Role](ctx, s.resource, http.MethodGet, nil, id, "roles")
}

func (s *UsersService) AssignRole(ctx context.Context, id, roleID string) error {
	return s.resource.run(ctx, http.MethodPost, nil, id, "roles", roleID)
}

func (s *UsersService) UnassignRole(ctx context.Context, id, roleID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "roles", roleID)
}

func (s *UsersService) Attributes(ctx context.Context, id string) (map[string]string, error) {
	return attributes(ctx, s.resource.at(id))
}

func (s *UsersService) SetAttributes(ctx context.Context, id string, attributes map[string]string) error {
	return s.resource.run(ctx, http.MethodPut, map[string]any{"attributes": attributes}, id, "attributes")
}

func (s *UsersService) DeleteAttribute(ctx context.Context, id, key string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "attributes", key)
}

func (f UserFilter) query() url.Values {
	return form("search", f.Search, "username", f.Username, "email", f.Email, "role_id", f.RoleID, "enabled", f.Status.query())
}

func (u UserUpdate) body(currentActions []RequiredAction) map[string]any {
	body := map[string]any{"email_verified": u.EmailVerified, "enabled": u.Enabled}
	for key, value := range map[string]string{"firstname": u.FirstName, "lastname": u.LastName, "email": u.Email} {
		if value != "" {
			body[key] = value
		}
	}
	if !slices.Equal(u.RequiredActions, currentActions) {
		body["required_actions"] = append([]RequiredAction{}, u.RequiredActions...)
	}
	return body
}
