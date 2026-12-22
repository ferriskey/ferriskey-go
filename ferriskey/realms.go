package ferriskey

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/url"
	"time"
)

type Realm struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type NewRealm struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
}

type RealmUpdate struct {
	DisplayName string
}

type RealmFilter struct {
	Search      string
	Name        string
	DisplayName string
}

type RealmsService struct {
	resource   resource
	accessible resource
}

func (s *RealmsService) Create(ctx context.Context, realm NewRealm) (Realm, error) {
	return fetch[Realm](ctx, s.resource, http.MethodPost, realm)
}

func (s *RealmsService) Get(ctx context.Context, name string) (Realm, error) {
	return fetch[Realm](ctx, s.resource, http.MethodGet, nil, name)
}

func (s *RealmsService) List(ctx context.Context, filter RealmFilter, page PageRequest) (Page[Realm], error) {
	query := filter.query()
	page.apply(query)
	return list[Realm](ctx, s.accessible, query)
}

func (s *RealmsService) All(ctx context.Context, filter RealmFilter) iter.Seq2[Realm, error] {
	return all[Realm](ctx, s.accessible, filter.query())
}

func (s *RealmsService) Update(ctx context.Context, name string, change func(*RealmUpdate)) (Realm, error) {
	current, err := s.Get(ctx, name)
	if err != nil {
		return Realm{}, err
	}
	update := RealmUpdate{DisplayName: current.DisplayName}
	change(&update)
	return fetch[Realm](ctx, s.resource, http.MethodPut, NewRealm{Name: current.Name, DisplayName: update.DisplayName}, name)
}

func (s *RealmsService) Delete(ctx context.Context, name string) error {
	return s.resource.run(ctx, http.MethodDelete, nil, name)
}

func (s *RealmsService) Settings(ctx context.Context, name string) (RealmSettings, error) {
	current, err := s.settings(ctx, http.MethodGet, nil, name)
	if err != nil {
		return RealmSettings{}, err
	}
	var settings RealmSettings
	return settings, json.Unmarshal(current, &settings)
}

func (s *RealmsService) UpdateSettings(ctx context.Context, name string, change func(*RealmSettings)) (RealmSettings, error) {
	current, err := s.settings(ctx, http.MethodGet, nil, name)
	if err != nil {
		return RealmSettings{}, err
	}
	body, err := changes(current, change)
	if err != nil {
		return RealmSettings{}, err
	}
	updated, err := s.settings(ctx, http.MethodPut, body, name, "settings")
	if err != nil {
		return RealmSettings{}, err
	}
	var settings RealmSettings
	return settings, json.Unmarshal(updated, &settings)
}

func (s *RealmsService) settings(ctx context.Context, method string, body any, segments ...string) (json.RawMessage, error) {
	realm, err := fetch[struct {
		Settings json.RawMessage `json:"settings"`
	}](ctx, s.resource, method, body, segments...)
	if err != nil {
		return nil, err
	}
	if len(realm.Settings) == 0 || string(realm.Settings) == "null" {
		return nil, errors.New("ferriskey: the answer holds no realm settings")
	}
	return realm.Settings, nil
}

func (f RealmFilter) query() url.Values {
	return form("search", f.Search, "name", f.Name, "display_name", f.DisplayName)
}
