package ferriskey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

const (
	firstBackoff = 500 * time.Millisecond
	maxBackoff   = 30 * time.Second
)

type call struct {
	method     string
	url        string
	header     http.Header
	body       []byte
	idempotent bool
}

type answer struct {
	status     int
	body       []byte
	retryAfter time.Duration
}

type transport struct {
	http       *http.Client
	userAgent  string
	maxRetries int
}

func (t *transport) send(ctx context.Context, call call) (*answer, error) {
	for attempt := 0; ; attempt++ {
		answer, err := t.attempt(ctx, call)
		if ctx.Err() != nil && err != nil {
			return nil, err
		}

		var retryAfter time.Duration
		failure := err
		switch {
		case err == nil && !retryable(call, answer.status):
			return answer, nil
		case err == nil:
			retryAfter = answer.retryAfter
			failure = newError(answer)
		case !call.idempotent:
			return nil, err
		}
		if attempt >= t.maxRetries || retryAfter > maxBackoff {
			return answer, err
		}
		if waitErr := wait(ctx, max(backoff(attempt), retryAfter)); waitErr != nil {
			return nil, errors.Join(waitErr, failure)
		}
	}
}

func (t *transport) attempt(ctx context.Context, call call) (*answer, error) {
	request, err := http.NewRequestWithContext(ctx, call.method, call.url, bytes.NewReader(call.body))
	if err != nil {
		return nil, fmt.Errorf("ferriskey: building request: %w", err)
	}
	request.Header = call.header.Clone()
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", t.userAgent)

	response, err := t.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("ferriskey: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("ferriskey: reading the answer of %s %s: %w", call.method, call.url, err)
	}
	return &answer{
		status:     response.StatusCode,
		body:       body,
		retryAfter: parseRetryAfter(response.Header.Get("Retry-After")),
	}, nil
}

func retryable(call call, status int) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	return call.idempotent && status >= 500 && status != http.StatusNotImplemented
}

func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func parseRetryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 31); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(time.Until(date), 0)
	}
	return 0
}

func backoff(attempt int) time.Duration {
	delay := maxBackoff
	if attempt < 6 {
		delay = min(firstBackoff<<attempt, maxBackoff)
	}
	return delay/2 + rand.N(delay/2)
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
