package web

import (
	"net/http"
	"slices"
)

// Routes is a ServeMux that keeps the patterns it registered: the tests take
// the addresses of a role from it, not from a list of their own.
type Routes struct {
	*http.ServeMux
	patterns []string
}

// NewRoutes returns a mux without a route.
func NewRoutes() *Routes { return &Routes{ServeMux: http.NewServeMux()} }

// Handle registers a handler for a pattern.
func (m *Routes) Handle(pattern string, handler http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, handler)
}

// HandleFunc registers a function for a pattern.
func (m *Routes) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, handler)
}

// Patterns lists the routes as registered ("GET /users").
func (m *Routes) Patterns() []string { return slices.Clone(m.patterns) }
