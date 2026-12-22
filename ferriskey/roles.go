package ferriskey

import (
	"context"
	"iter"
	"net/http"
	"net/url"
	"time"
)

type RoleScope string

const (
	AnyRoles    RoleScope = ""
	RealmRoles  RoleScope = "realm"
	ClientRoles RoleScope = "client"
)

type Role struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
	ClientID    string       `json:"client_id"`
	RequireMFA  bool         `json:"require_mfa"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

type NewRole struct {
	Name        string
	Description string
	Permissions []Permission
}

type RoleUpdate struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	RequireMFA  bool   `json:"require_mfa"`
}

type RoleFilter struct {
	Search   string
	Name     string
	ClientID string
	Scope    RoleScope
}

type RolesService struct {
	resource resource
}

func (s *RolesService) Create(ctx context.Context, role NewRole) (Role, error) {
	return fetch[Role](ctx, s.resource, http.MethodPost, role.body())
}

func (s *RolesService) Get(ctx context.Context, id string) (Role, error) {
	return fetch[Role](ctx, s.resource, http.MethodGet, nil, id)
}

func (s *RolesService) List(ctx context.Context, filter RoleFilter, page PageRequest) (Page[Role], error) {
	query := filter.query()
	page.apply(query)
	return list[Role](ctx, s.resource, query)
}

func (s *RolesService) All(ctx context.Context, filter RoleFilter) iter.Seq2[Role, error] {
	return all[Role](ctx, s.resource, filter.query())
}

func (s *RolesService) Update(ctx context.Context, id string, change func(*RoleUpdate)) (Role, error) {
	return update[Role](ctx, s.resource.at(id), http.MethodPut, change, "description")
}

func (s *RolesService) SetPermissions(ctx context.Context, id string, permissions ...Permission) (Role, error) {
	return fetch[Role](ctx, s.resource, http.MethodPatch, map[string]any{"permissions": append([]Permission{}, permissions...)}, id, "permissions")
}

func (s *RolesService) Delete(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id)
}

func (r NewRole) body() map[string]any {
	body := map[string]any{"name": r.Name, "permissions": append([]Permission{}, r.Permissions...)}
	if r.Description != "" {
		body["description"] = r.Description
	}
	return body
}

func (f RoleFilter) query() url.Values {
	return form("search", f.Search, "name", f.Name, "client_id", f.ClientID, "scope", string(f.Scope))
}
