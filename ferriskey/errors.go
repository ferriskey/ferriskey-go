package ferriskey

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var (
	ErrAuthentication = errors.New("ferriskey: authentication failed")
	ErrUnauthorized   = errors.New("ferriskey: unauthorized")
	ErrForbidden      = errors.New("ferriskey: forbidden")
	ErrNotFound       = errors.New("ferriskey: not found")
	ErrConflict       = errors.New("ferriskey: conflict")
)

type Error struct {
	StatusCode int
	Code       string
	Reason     string
	Message    string
	Fields     []FieldError
	RetryAfter time.Duration
}

type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type AuthenticationError struct {
	Realm string
	Cause *Error
}

func (e *Error) Error() string {
	var text strings.Builder
	fmt.Fprintf(&text, "ferriskey: %d", e.StatusCode)
	if e.Code != "" {
		text.WriteString(" " + e.Code)
	}
	text.WriteString(": " + e.Message)
	if len(e.Fields) > 0 {
		fields := make([]string, len(e.Fields))
		for i, field := range e.Fields {
			fields[i] = field.Field + ": " + field.Message
		}
		text.WriteString(" (" + strings.Join(fields, "; ") + ")")
	}
	return text.String()
}

func (e *Error) Is(target error) bool {
	if strings.HasSuffix(e.Reason, "already_exists") {
		return target == ErrConflict
	}
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return target == ErrUnauthorized
	case http.StatusForbidden:
		return target == ErrForbidden
	case http.StatusNotFound:
		return target == ErrNotFound
	case http.StatusConflict:
		return target == ErrConflict
	default:
		return false
	}
}

func (e *AuthenticationError) Error() string {
	return fmt.Sprintf("ferriskey: authentication against realm %q failed: %s", e.Realm, strings.TrimPrefix(e.Cause.Error(), "ferriskey: "))
}

func (e *AuthenticationError) Is(target error) bool { return target == ErrAuthentication }

func newError(answer *answer) *Error {
	var body struct {
		Code             string       `json:"code"`
		Reason           string       `json:"reason"`
		Message          string       `json:"message"`
		Errors           []FieldError `json:"errors"`
		OAuthError       string       `json:"error"`
		OAuthDescription string       `json:"error_description"`
	}
	failure := &Error{StatusCode: answer.status, RetryAfter: answer.retryAfter}
	if json.Unmarshal(answer.body, &body) == nil {
		failure.Code = firstNonEmpty(body.Code, body.OAuthError)
		failure.Reason = body.Reason
		failure.Message = firstNonEmpty(body.Message, body.OAuthDescription)
		failure.Fields = body.Errors
	}
	failure.Message = firstNonEmpty(failure.Message, http.StatusText(answer.status), "unknown error")
	return failure
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
