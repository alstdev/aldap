package webapi

// This file: what of the outgoing connections of the web containers is
// limited (SPEC §43.5), as each of them tells with its calls.

import (
	"sort"
	"sync"

	"aldap/internal/api"
	"aldap/internal/egress"
)

// egressStates keeps the last state each web client told, in memory only.
type egressStates struct {
	mu sync.Mutex
	m  map[string]string // name of the web client
}

// note keeps the state a call told; a word that is no state is dropped.
func (e *egressStates) note(client, state string) {
	if !egress.State(state).Valid() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil {
		e.m = map[string]string{}
	}
	e.m[client] = state
}

// WebContainers lists the web clients of the configuration in force that
// called since the start of the core, by role and name.
func (s *Server) WebContainers() []api.WebContainer {
	st := s.state.Load()
	if st == nil {
		return nil
	}
	s.egress.mu.Lock()
	defer s.egress.mu.Unlock()
	var out []api.WebContainer
	for i := range st.clients {
		if state := s.egress.m[st.clients[i].name]; state != "" {
			out = append(out, api.WebContainer{Name: st.clients[i].name, App: st.clients[i].role, Egress: state})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].App < out[j].App || out[i].App == out[j].App && out[i].Name < out[j].Name
	})
	return out
}
