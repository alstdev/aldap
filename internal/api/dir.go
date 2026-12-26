package api

// This file: the own directory of server.mode = standalone (SPEC §25,
// §29.2): organizational units, users and groups under /v1/dir.

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"aldap/internal/directory"
)

// Scopes of the own directory (SPEC §29.2).
const (
	ScopeDirRead  = "dir:read"
	ScopeDirWrite = "dir:write"
)

// ErrNotStandalone reports a request for the own directory in another mode.
var ErrNotStandalone = errors.New("the own directory needs server.mode = standalone")

// Directory is the own directory (server.mode = standalone). Its errors
// are the sentinels of package directory.
type Directory interface {
	OUs() ([]directory.OU, error)
	OU(id string) (directory.OU, error)
	CreateOU(in directory.OUInput, by string) (directory.OU, error)
	UpdateOU(id string, in directory.OUInput, by string) (directory.OU, error)
	DeleteOU(id string, version *int64, by string) error
	Users(q directory.Query) ([]directory.User, int, error)
	User(id string) (directory.User, error)
	CreateUser(in directory.UserInput, by string) (directory.User, error)
	UpdateUser(id string, in directory.UserInput, by string) (directory.User, error)
	Groups(q directory.Query) ([]directory.Group, int, error)
	Group(id string) (directory.Group, error)
	CreateGroup(in directory.GroupInput, by string) (directory.Group, error)
	UpdateGroup(id string, in directory.GroupInput, by string) (directory.Group, error)
	Fields(kind string) ([]directory.Field, error)
	Field(name string) (directory.Field, error)
	CreateField(in directory.FieldInput, by string) (directory.Field, error)
	UpdateField(name string, in directory.FieldInput, by string) (directory.Field, error)
	DeleteField(name string, confirm *int, by string) (directory.Field, error)
	RestoreField(name, by string) (directory.Field, error)
	DeleteUser(id string, version *int64, by string) (directory.User, error)
	RestoreUser(id, by string) (directory.User, error)
	DeleteGroup(id string, version *int64, by string) (directory.Group, error)
	RestoreGroup(id, by string) (directory.Group, error)
	Bulk(in directory.BulkInput, by string) (directory.BulkResult, error)
	// Guarded is the directory for a caller below the role admin: it
	// refuses a change of who has a role of the console.
	Guarded(who directory.Caller) *directory.Guarded
}

// DirList is one page of a list of the own directory.
type DirList[T any] struct {
	Items []T `json:"items"`
	// Total counts every entry the query selects, not only this page.
	Total int `json:"total"`
}

// fieldError is the error body of a refused field: Field names it.
type fieldError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Field string `json:"field"`
}

// dirError maps the errors of the own directory to HTTP answers. The
// messages carry no value of a field.
func dirError(w http.ResponseWriter, err error) {
	var code string
	status := http.StatusConflict
	switch {
	case errors.Is(err, directory.ErrNotFound):
		code, status = "not_found", http.StatusNotFound
	case errors.Is(err, directory.ErrLowNumber):
		code, status = "low_number", http.StatusBadRequest
	case errors.Is(err, directory.ErrInvalid):
		code, status = "invalid", http.StatusBadRequest
	case errors.Is(err, directory.ErrExists):
		code = "exists"
	case errors.Is(err, directory.ErrNotEmpty):
		code = "not_empty"
	case errors.Is(err, directory.ErrCycle):
		code = "cycle"
	case errors.Is(err, directory.ErrChanged):
		code = "changed"
	case errors.Is(err, directory.ErrConflict):
		code = "conflict"
	case errors.Is(err, directory.ErrDeleted):
		code = "deleted"
	case errors.Is(err, directory.ErrNotDeleted):
		code = "not_deleted"
	case errors.Is(err, directory.ErrInUse):
		code = "in_use"
	case errors.Is(err, directory.ErrRole):
		code, status = "role_protected", http.StatusForbidden
	case errors.Is(err, directory.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
		return
	default:
		backendError(w, err)
		return
	}
	var fe *directory.FieldError
	if errors.As(err, &fe) {
		writeJSON(w, status, fieldError{Error: err.Error(), Code: code, Field: fe.Field})
		return
	}
	writeError(w, status, code, err.Error())
}

// dir returns the own directory or answers 404. A token without the scope
// admin does not change who has a role of the console (SPEC §21.1).
func (s *Server) dir(w http.ResponseWriter, c *call) (Directory, bool) {
	if s.o.Directory == nil {
		writeError(w, http.StatusNotFound, "not_standalone", ErrNotStandalone.Error())
		return nil, false
	}
	if !c.admin {
		return s.o.Directory.Guarded(directory.Caller{IP: c.ip}), true
	}
	return s.o.Directory, true
}

// changedEntry is the answer to a change for a token without dir:read:
// which entry it is, and the version for the next change. A definition of
// a custom field has a name in place of an id.
type changedEntry struct {
	ID      string `json:"id,omitempty"`
	DN      string `json:"dn,omitempty"`
	Name    string `json:"name,omitempty"`
	Version int64  `json:"version"`
}

// answerChange answers a change of the own directory. The whole entry goes
// to a caller that may read it as well, the card of a user once its view is
// in the log of actions with personal data. The change is done by then: a
// view that cannot be recorded leaves the short answer.
func (s *Server) answerChange(w http.ResponseWriter, r *http.Request, c *call, status int, entry any) {
	var short changedEntry
	reads := c.readsDir
	switch e := entry.(type) {
	case directory.OU:
		short = changedEntry{ID: e.ID, DN: e.DN, Version: e.Version}
	case directory.Group:
		short = changedEntry{ID: e.ID, DN: e.DN, Version: e.Version}
	case directory.Field:
		short = changedEntry{Name: e.Name, Version: e.Version}
	case directory.User:
		short = changedEntry{ID: e.ID, DN: e.DN, Version: e.Version}
		if reads && s.o.Vault != nil {
			if err := s.o.Vault.CardViewed(r.Context(), e.ID); err != nil {
				s.log.Warn("the card of a changed user is not in the answer: its view cannot be recorded", "err", err)
				reads = false
			}
		}
	default:
		reads = false
	}
	if reads {
		writeJSON(w, status, entry)
		return
	}
	writeJSON(w, status, short)
}

// decodeChange reads the body of a PATCH; one that names no field to
// change is refused: it is no change, so it answers nothing.
func decodeChange(w http.ResponseWriter, r *http.Request, in interface{ Empty() bool }) bool {
	if !decodeJSON(w, r, in, false) {
		return false
	}
	if in.Empty() {
		writeError(w, http.StatusBadRequest, "bad_request", "the body names no field to change")
		return false
	}
	return true
}

// maxIDLen bounds the {id} path value: an entryUUID has 36 characters.
const maxIDLen = 64

func idParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "id is the entryUUID of the entry")
		return "", false
	}
	return id, true
}

// maxQueryText bounds the text parameters of a list.
const maxQueryText = 256

// markedParam maps ?deleted= of a list: false (the default) keeps the
// entries that are not marked for deletion, true the marked ones, any
// both.
var markedParam = map[string]directory.Marked{"": directory.Unmarked, "false": directory.Unmarked,
	"true": directory.OnlyMarked, "any": directory.AnyMarked}

// dirQuery reads q, the exact name (uid or cn), parent, deleted, limit and
// offset. parent with an empty value selects the root.
func dirQuery(w http.ResponseWriter, r *http.Request, name string) (directory.Query, bool) {
	v := r.URL.Query()
	q := directory.Query{Text: v.Get("q"), Name: v.Get(name)}
	m, ok := markedParam[v.Get("deleted")]
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "deleted must be false, true or any")
		return q, false
	}
	q.Marked = m
	if v.Has("parent") {
		p := v.Get("parent")
		q.Parent = &p
	}
	if len(q.Text) > maxQueryText || len(q.Name) > maxQueryText || (q.Parent != nil && len(*q.Parent) > maxIDLen) {
		writeError(w, http.StatusBadRequest, "bad_request", "a parameter of the query is too long")
		return q, false
	}
	for _, p := range []struct {
		name string
		to   *int
		max  int
	}{{"limit", &q.Limit, directory.MaxLimit}, {"offset", &q.Offset, math.MaxInt32}} {
		s := v.Get(p.name)
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > p.max {
			writeError(w, http.StatusBadRequest, "bad_request", p.name+" must be a number from 0 to "+strconv.Itoa(p.max))
			return q, false
		}
		*p.to = n
	}
	return q, true
}

// versionParam reads ?version= of a delete (absent = any version).
func versionParam(w http.ResponseWriter, r *http.Request) (*int64, bool) {
	s := r.URL.Query().Get("version")
	if s == "" {
		return nil, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "version must be a positive number")
		return nil, false
	}
	return &n, true
}

func (s *Server) handleDirOUs(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	out, err := d.OUs()
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DirList[directory.OU]{Items: nonNil(out), Total: len(out)})
}

func (s *Server) handleDirOU(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	o, err := d.OU(id)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (s *Server) handleDirOUCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	var in directory.OUInput
	if !decodeJSON(w, r, &in, false) {
		return
	}
	o, err := d.CreateOU(in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusCreated, o)
}

func (s *Server) handleDirOUUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in directory.OUInput
	if !decodeChange(w, r, &in) {
		return
	}
	o, err := d.UpdateOU(id, in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, o)
}

func (s *Server) handleDirOUDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	v, ok := versionParam(w, r)
	if !ok {
		return
	}
	if err := d.DeleteOU(id, v, c.token); err != nil {
		dirError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDirUsers(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	q, ok := dirQuery(w, r, "uid")
	if !ok {
		return
	}
	out, total, err := d.Users(q)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DirList[directory.User]{Items: nonNil(out), Total: total})
}

func (s *Server) handleDirUser(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	u, err := d.User(id)
	if err != nil {
		dirError(w, err)
		return
	}
	if s.o.Vault != nil {
		if err := s.o.Vault.CardViewed(r.Context(), u.ID); err != nil {
			vaultError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleDirUserCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	var in directory.UserInput
	if !decodeJSON(w, r, &in, false) {
		return
	}
	u, err := d.CreateUser(in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusCreated, u)
}

func (s *Server) handleDirUserUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in directory.UserInput
	if !decodeChange(w, r, &in) {
		return
	}
	u, err := d.UpdateUser(id, in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, u)
}

func (s *Server) handleDirGroups(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	q, ok := dirQuery(w, r, "cn")
	if !ok {
		return
	}
	out, total, err := d.Groups(q)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DirList[directory.Group]{Items: nonNil(out), Total: total})
}

func (s *Server) handleDirGroup(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	g, err := d.Group(id)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleDirGroupCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	var in directory.GroupInput
	if !decodeJSON(w, r, &in, false) {
		return
	}
	g, err := d.CreateGroup(in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusCreated, g)
}

func (s *Server) handleDirGroupUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in directory.GroupInput
	if !decodeChange(w, r, &in) {
		return
	}
	g, err := d.UpdateGroup(id, in, c.token)
	if err != nil {
		dirError(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, g)
}

// isDirScope reports the scopes of the own directory.
func isDirScope(scope string) bool { return strings.HasPrefix(scope, "dir:") }
