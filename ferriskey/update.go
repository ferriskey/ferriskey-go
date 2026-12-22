package ferriskey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

func update[T, U any](ctx context.Context, r resource, method string, change func(*U), always ...string) (T, error) {
	var none T
	current, err := fetch[json.RawMessage](ctx, r, http.MethodGet, nil)
	if err != nil {
		return none, err
	}
	body, err := changes(current, change, always...)
	if err != nil {
		return none, err
	}
	return fetch[T](ctx, r, method, body)
}

func changes[U any](current json.RawMessage, change func(*U), always ...string) (map[string]json.RawMessage, error) {
	var before, after U
	if err := errors.Join(json.Unmarshal(current, &before), json.Unmarshal(current, &after)); err != nil {
		return nil, fmt.Errorf("ferriskey: decoding the current state: %w", err)
	}
	change(&after)

	old, err := fields(before)
	if err != nil {
		return nil, err
	}
	next, err := fields(after)
	if err != nil {
		return nil, err
	}
	changed := map[string]json.RawMessage{}
	for key, value := range next {
		if string(value) == "null" {
			value = emptied(old[key])
		}
		if slices.Contains(always, key) || !bytes.Equal(value, old[key]) {
			changed[key] = value
		}
	}
	for key := range old {
		if _, kept := next[key]; !kept {
			changed[key] = json.RawMessage("null")
		}
	}
	return changed, nil
}

func fields(value any) (map[string]json.RawMessage, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("ferriskey: encoding the update: %w", err)
	}
	var decoded map[string]json.RawMessage
	return decoded, json.Unmarshal(encoded, &decoded)
}

func emptied(collection json.RawMessage) json.RawMessage {
	switch {
	case bytes.HasPrefix(collection, []byte("[")):
		return json.RawMessage("[]")
	case bytes.HasPrefix(collection, []byte("{")):
		return json.RawMessage("{}")
	default:
		return json.RawMessage("null")
	}
}
