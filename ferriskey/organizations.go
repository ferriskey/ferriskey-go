package ferriskey

import (
	"context"
	"iter"
	"net/http"
	"net/url"
	"time"
)

type Organization struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Alias       string    `json:"alias"`
	Description string    `json:"description"`
	Domain      string    `json:"domain"`
	RedirectURL string    `json:"redirect_url"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type NewOrganization struct {
	Name        string `json:"name"`
	Alias       string `json:"alias"`
	Description string `json:"description,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RedirectURL string `json:"redirect_url,omitempty"`
}

type OrganizationUpdate struct {
	Name        string `json:"name"`
	Alias       string `json:"alias"`
	Description string `json:"description"`
	Domain      string `json:"domain"`
	RedirectURL string `json:"redirect_url"`
	Enabled     bool   `json:"enabled"`
}

type OrganizationFilter struct {
	Search string
	Name   string
	Alias  string
	Domain string
	Status Status
}

type Member struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	UserID         string    `json:"user_id"`
	CreatedAt      time.Time `json:"created_at"`
}

type MemberFilter struct {
	Search   string
	Username string
	Email    string
	Status   Status
}

type OrganizationsService struct {
	resource resource
}

func (s *OrganizationsService) Create(ctx context.Context, organization NewOrganization) (Organization, error) {
	return fetch[Organization](ctx, s.resource, http.MethodPost, organization)
}

func (s *OrganizationsService) Get(ctx context.Context, id string) (Organization, error) {
	return fetch[Organization](ctx, s.resource, http.MethodGet, nil, id)
}

func (s *OrganizationsService) List(ctx context.Context, filter OrganizationFilter, page PageRequest) (Page[Organization], error) {
	query := filter.query()
	page.apply(query)
	return list[Organization](ctx, s.resource, query)
}

func (s *OrganizationsService) All(ctx context.Context, filter OrganizationFilter) iter.Seq2[Organization, error] {
	return all[Organization](ctx, s.resource, filter.query())
}

func (s *OrganizationsService) Update(ctx context.Context, id string, change func(*OrganizationUpdate)) (Organization, error) {
	return update[Organization](ctx, s.resource.at(id), http.MethodPut, change)
}

func (s *OrganizationsService) Delete(ctx context.Context, id string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id)
}

func (s *OrganizationsService) Attributes(ctx context.Context, id string) (map[string]string, error) {
	return attributes(ctx, s.resource.at(id))
}

func (s *OrganizationsService) SetAttribute(ctx context.Context, id, key, value string) error {
	return s.resource.run(ctx, http.MethodPut, map[string]string{"value": value}, id, "attributes", key)
}

func (s *OrganizationsService) DeleteAttribute(ctx context.Context, id, key string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "attributes", key)
}

func (s *OrganizationsService) AddMember(ctx context.Context, id, userID string) (Member, error) {
	return fetch[Member](ctx, s.resource, http.MethodPost, map[string]string{"user_id": userID}, id, "members")
}

func (s *OrganizationsService) RemoveMember(ctx context.Context, id, userID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "members", userID)
}

func (s *OrganizationsService) ListMembers(ctx context.Context, id string, filter MemberFilter, page PageRequest) (Page[Member], error) {
	query := filter.query()
	page.apply(query)
	return list[Member](ctx, s.resource.at(id, "members"), query)
}

func (s *OrganizationsService) AllMembers(ctx context.Context, id string, filter MemberFilter) iter.Seq2[Member, error] {
	return all[Member](ctx, s.resource.at(id, "members"), filter.query())
}

func (s *OrganizationsService) MemberRoles(ctx context.Context, id, userID string) ([]Role, error) {
	return fetch[[]Role](ctx, s.resource, http.MethodGet, nil, id, "members", userID, "roles")
}

func (s *OrganizationsService) AssignMemberRole(ctx context.Context, id, userID, roleID string) error {
	return s.resource.run(ctx, http.MethodPost, map[string]string{"role_id": roleID}, id, "members", userID, "roles")
}

func (s *OrganizationsService) UnassignMemberRole(ctx context.Context, id, userID, roleID string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, id, "members", userID, "roles", roleID)
}

func (f OrganizationFilter) query() url.Values {
	return form("search", f.Search, "name", f.Name, "alias", f.Alias, "domain", f.Domain, "enabled", f.Status.query())
}

func (f MemberFilter) query() url.Values {
	return form("search", f.Search, "username", f.Username, "email", f.Email, "enabled", f.Status.query())
}
