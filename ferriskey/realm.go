package ferriskey

import (
	"context"
	"encoding/json"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"slices"
)

type RealmClient struct {
	Users         *UsersService
	Roles         *RolesService
	Clients       *ClientsService
	Organizations *OrganizationsService
}

type resource struct {
	client *Client
	path   []string
}

type envelope[T any] struct {
	value T
}

func (c *Client) Realm(name string) *RealmClient {
	realm := resource{client: c, path: []string{"realms", name}}
	return &RealmClient{
		Users:         &UsersService{realm.at("users")},
		Roles:         &RolesService{realm.at("roles")},
		Clients:       &ClientsService{realm.at("clients")},
		Organizations: &OrganizationsService{realm.at("organizations")},
	}
}

func (r resource) at(segments ...string) resource {
	r.path = slices.Concat(r.path, segments)
	return r
}

func (r resource) request(method string, body any, segments ...string) Request {
	return Request{Method: method, Path: r.at(segments...).path, Body: body}
}

func (r resource) run(ctx context.Context, method string, body any, segments ...string) error {
	return r.client.Do(ctx, r.request(method, body, segments...), nil)
}

func (e *envelope[T]) UnmarshalJSON(body []byte) error {
	var wrapped struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &wrapped) == nil && wrapped.Data != nil {
		body = wrapped.Data
	}
	return json.Unmarshal(body, &e.value)
}

func fetch[T any](ctx context.Context, r resource, method string, body any, segments ...string) (T, error) {
	var out envelope[T]
	err := r.client.Do(ctx, r.request(method, body, segments...), &out)
	return out.value, err
}

func all[T any](ctx context.Context, r resource, filter url.Values) iter.Seq2[T, error] {
	return walk(func(page PageRequest) (Page[T], error) {
		query := maps.Clone(filter)
		query.Set("order_by", "created_at")
		query.Set("order", "asc")
		page.apply(query)
		return list[T](ctx, r, query)
	})
}

func list[T any](ctx context.Context, r resource, query url.Values) (Page[T], error) {
	request := r.request(http.MethodGet, nil)
	request.Query = query
	var out struct {
		Data     []T `json:"data"`
		Metadata struct {
			Page       int `json:"page"`
			Limit      int `json:"limit"`
			Total      int `json:"total"`
			TotalPages int `json:"total_pages"`
		} `json:"metadata"`
	}
	if err := r.client.Do(ctx, request, &out); err != nil {
		return Page[T]{}, err
	}
	return Page[T]{
		Items:      out.Data,
		Number:     out.Metadata.Page,
		Size:       out.Metadata.Limit,
		Total:      out.Metadata.Total,
		TotalPages: out.Metadata.TotalPages,
	}, nil
}

func attributes(ctx context.Context, r resource) (map[string]string, error) {
	entries, err := fetch[[]struct{ Key, Value string }](ctx, r, http.MethodGet, nil, "attributes")
	if err != nil {
		return nil, err
	}
	found := make(map[string]string, len(entries))
	for _, entry := range entries {
		found[entry.Key] = entry.Value
	}
	return found, nil
}
