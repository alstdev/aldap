package api

// This file: the custom fields of the own directory (SPEC §25.5, §29.2)
// under /v1/dir/fields.

import (
	"errors"
	"net/http"
	"strconv"

	"aldap/internal/directory"
)

// confirmError is the answer to a change that needs a confirmation: Count
// is the number of entries it affects, to be sent back as confirm.
type confirmError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// maxFieldName bounds the {name} path value: a field name has at most 64
// characters.
const maxFieldName = 64

func fieldParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if name == "" || len(name) > maxFieldName {
		writeError(w, http.StatusBadRequest, "bad_request", "name is the name of the field")
		return "", false
	}
	return name, true
}

// confirmParam reads ?confirm= of a delete (absent = none).
func confirmParam(w http.ResponseWriter, r *http.Request) (*int, bool) {
	s := r.URL.Query().Get("confirm")
	if s == "" {
		return nil, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "confirm must be the number of entries the answer named")
		return nil, false
	}
	return &n, true
}

// fieldError maps the errors of the custom fields: a needed confirmation
// answers 409 with the count; the rest as the other calls of /v1/dir.
func fieldErr(w http.ResponseWriter, err error) {
	var ce *directory.ConfirmError
	if errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, confirmError{Error: err.Error(), Code: "confirm", Count: ce.Count})
		return
	}
	dirError(w, err)
}

func (s *Server) handleDirFields(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "" && kind != directory.KindUser && kind != directory.KindGroup {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be user or group")
		return
	}
	out, err := d.Fields(kind)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DirList[directory.Field]{Items: nonNil(out), Total: len(out)})
}

func (s *Server) handleDirField(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	name, ok := fieldParam(w, r)
	if !ok {
		return
	}
	f, err := d.Field(name)
	if err != nil {
		dirError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleDirFieldCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	var in directory.FieldInput
	if !decodeJSON(w, r, &in, false) {
		return
	}
	f, err := d.CreateField(in, c.token)
	if err != nil {
		fieldErr(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusCreated, f)
}

func (s *Server) handleDirFieldUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	name, ok := fieldParam(w, r)
	if !ok {
		return
	}
	var in directory.FieldInput
	if !decodeChange(w, r, &in) {
		return
	}
	f, err := d.UpdateField(name, in, c.token)
	if err != nil {
		fieldErr(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, f)
}

func (s *Server) handleDirFieldDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	name, ok := fieldParam(w, r)
	if !ok {
		return
	}
	n, ok := confirmParam(w, r)
	if !ok {
		return
	}
	f, err := d.DeleteField(name, n, c.token)
	if err != nil {
		fieldErr(w, err)
		return
	}
	if f.Deleted == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, f)
}

func (s *Server) handleDirFieldRestore(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.dir(w, c)
	if !ok {
		return
	}
	name, ok := fieldParam(w, r)
	if !ok {
		return
	}
	f, err := d.RestoreField(name, c.token)
	if err != nil {
		fieldErr(w, err)
		return
	}
	s.answerChange(w, r, c, http.StatusOK, f)
}
