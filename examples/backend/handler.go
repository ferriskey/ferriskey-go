package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/ferriskey/ferriskey-go/ferriskey"
)

type handler struct {
	users *ferriskey.UsersService
}

type userInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

type userOutput struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Enabled  bool   `json:"enabled"`
}

func newHandler(users *ferriskey.UsersService) http.Handler {
	h := handler{users: users}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /users", h.create)
	mux.HandleFunc("GET /users", h.search)
	mux.HandleFunc("GET /users/{id}", h.get)
	mux.HandleFunc("POST /users/{id}/disable", h.disable)
	mux.HandleFunc("DELETE /users/{id}", h.delete)
	return mux
}

func (h handler) create(w http.ResponseWriter, r *http.Request) {
	var input userInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&input); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	user, err := h.users.Create(r.Context(), ferriskey.NewUser{Username: input.Username, Email: input.Email})
	respond(w, r, http.StatusCreated, toOutput(user), err)
}

func (h handler) search(w http.ResponseWriter, r *http.Request) {
	filter := ferriskey.UserFilter{Search: r.URL.Query().Get("search")}
	page, err := h.users.List(r.Context(), filter, ferriskey.PageRequest{Size: 50})
	found := make([]userOutput, len(page.Items))
	for i, user := range page.Items {
		found[i] = toOutput(user)
	}
	respond(w, r, http.StatusOK, found, err)
}

func (h handler) get(w http.ResponseWriter, r *http.Request) {
	user, err := h.users.Get(r.Context(), r.PathValue("id"))
	respond(w, r, http.StatusOK, toOutput(user), err)
}

func (h handler) disable(w http.ResponseWriter, r *http.Request) {
	user, err := h.users.Update(r.Context(), r.PathValue("id"), func(update *ferriskey.UserUpdate) {
		update.Enabled = false
	})
	respond(w, r, http.StatusOK, toOutput(user), err)
}

func (h handler) delete(w http.ResponseWriter, r *http.Request) {
	err := h.users.Delete(r.Context(), r.PathValue("id"))
	respond(w, r, http.StatusNoContent, nil, err)
}

func toOutput(user ferriskey.User) userOutput {
	return userOutput{ID: user.ID, Username: user.Username, Email: user.Email, Enabled: user.Enabled}
}

func respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		respondError(w, r, err)
		return
	}
	if body == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.ErrorContext(r.Context(), "writing the response", "error", err)
	}
}

func respondError(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *ferriskey.Error
	switch {
	case errors.Is(err, ferriskey.ErrNotFound):
		http.Error(w, "user not found", http.StatusNotFound)
	case errors.Is(err, ferriskey.ErrConflict):
		http.Error(w, "user already exists", http.StatusConflict)
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusUnprocessableEntity):
		http.Error(w, "invalid user", http.StatusBadRequest)
	default:
		slog.ErrorContext(r.Context(), "calling FerrisKey", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
