package ferriskey

import (
	"errors"
	"fmt"
	"net/url"
)

type Credentials interface {
	validate() error
	realm() string
	grant() url.Values
	refresh(token string) url.Values
}

type ClientCredentials struct {
	Realm        string
	ClientID     string
	ClientSecret string `json:"-"`
	Scope        string
}

type Password struct {
	Realm        string
	ClientID     string
	ClientSecret string `json:"-"`
	Username     string
	Password     string `json:"-"`
	Scope        string
}

func (c ClientCredentials) validate() error {
	return errors.Join(
		validateSegment("Realm", c.Realm),
		required("ClientID", c.ClientID),
		required("ClientSecret", c.ClientSecret),
	)
}

func (c ClientCredentials) realm() string { return c.Realm }

func (c ClientCredentials) grant() url.Values {
	return form(
		"grant_type", "client_credentials",
		"client_id", c.ClientID,
		"client_secret", c.ClientSecret,
		"scope", c.Scope,
	)
}

func (c ClientCredentials) refresh(string) url.Values { return nil }

func (c ClientCredentials) String() string {
	return fmt.Sprintf("ClientCredentials{Realm: %q, ClientID: %q}", c.Realm, c.ClientID)
}

func (c ClientCredentials) GoString() string { return c.String() }

func (p Password) validate() error {
	return errors.Join(
		validateSegment("Realm", p.Realm),
		required("ClientID", p.ClientID),
		required("Username", p.Username),
		required("Password", p.Password),
	)
}

func (p Password) realm() string { return p.Realm }

func (p Password) grant() url.Values {
	return form(
		"grant_type", "password",
		"client_id", p.ClientID,
		"client_secret", p.ClientSecret,
		"username", p.Username,
		"password", p.Password,
		"scope", p.Scope,
	)
}

func (p Password) refresh(token string) url.Values {
	return form(
		"grant_type", "refresh_token",
		"client_id", p.ClientID,
		"client_secret", p.ClientSecret,
		"refresh_token", token,
	)
}

func (p Password) String() string {
	return fmt.Sprintf("Password{Realm: %q, ClientID: %q, Username: %q}", p.Realm, p.ClientID, p.Username)
}

func (p Password) GoString() string { return p.String() }

func form(pairs ...string) url.Values {
	values := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			values.Set(pairs[i], pairs[i+1])
		}
	}
	return values
}

func required(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}
