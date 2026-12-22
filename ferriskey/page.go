package ferriskey

import (
	"iter"
	"net/url"
	"strconv"
)

const maxPageSize = 100

type Status int

const (
	AnyStatus Status = iota
	Enabled
	Disabled
)

type Page[T any] struct {
	Items      []T
	Number     int
	Size       int
	Total      int
	TotalPages int
}

type PageRequest struct {
	Number int
	Size   int
}

func (s Status) query() string {
	switch s {
	case Enabled:
		return "true"
	case Disabled:
		return "false"
	default:
		return ""
	}
}

func (p PageRequest) apply(query url.Values) {
	if p.Number != 0 {
		query.Set("page", strconv.Itoa(p.Number))
	}
	if p.Size != 0 {
		query.Set("limit", strconv.Itoa(p.Size))
	}
}

func walk[T any](fetch func(PageRequest) (Page[T], error)) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for number := 1; ; number++ {
			page, err := fetch(PageRequest{Number: number, Size: maxPageSize})
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range page.Items {
				if !yield(item, nil) {
					return
				}
			}
			if len(page.Items) == 0 || number >= page.TotalPages {
				return
			}
		}
	}
}
