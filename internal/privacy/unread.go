package privacy

// This file: who has access and has not read the version of the notice in
// force (SPEC §47.7). Nothing is closed to them: the user page shows the
// notice after the sign-in.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"aldap/internal/store"
)

// Reader is a person with access who can read the notice.
type Reader struct {
	// Key is the account key; it stays in the core.
	Key string `json:"-"`
	// Account is the login name, Name the name shown.
	Account string `json:"account"`
	Name    string `json:"name,omitempty"`
}

// readers returns the account keys whose people read version n.
func (s *Service) readers(n int) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.st.ForEach(store.BucketNoticeAcks, func(key string, raw []byte) error {
		var r ackRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("privacy: acknowledgements: %w", store.ErrCorrupted)
		}
		if slices.ContainsFunc(r.Acks, func(a Ack) bool { return a.Version == n }) {
			out[key] = true
		}
		return nil
	})
	return out, err
}

// Unread returns those of people who have not read the version in force,
// by login name; nobody before the first version.
func (s *Service) Unread(people []Reader) ([]Reader, error) {
	cur, err := s.current()
	if err != nil || cur == nil {
		return nil, err
	}
	read, err := s.readers(cur.N)
	if err != nil {
		return nil, err
	}
	out := make([]Reader, 0, len(people))
	for _, p := range people {
		if !read[p.Key] {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Reader) int {
		if c := strings.Compare(strings.ToLower(a.Account), strings.ToLower(b.Account)); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, nil
}

// UnreadCSV exports the people who have not read the version in force as
// CSV: login name and name. It returns the number of rows. Everyone in it
// gets an entry of the log of actions with personal data, with the actor of
// ctx.
func (s *Service) UnreadCSV(ctx context.Context, people []Reader) ([]byte, int, error) {
	if _, err := s.Current(); err != nil {
		return nil, 0, err
	}
	list, err := s.Unread(people)
	if err != nil {
		return nil, 0, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	rows := [][]string{{"account", "name"}}
	for _, p := range list {
		rows = append(rows, []string{csvText(p.Account), csvText(p.Name)})
	}
	if err := w.WriteAll(rows); err != nil {
		return nil, 0, err
	}
	actor := ActorOf(ctx)
	for _, p := range list {
		if err := s.plog.Record(p.Key, LogEntry{Action: ActExport, What: []string{ExportUnread}, By: actor.By, Role: actor.Role, Purpose: PurposeRecords}); err != nil {
			return nil, 0, fmt.Errorf("privacy: log of the export: %w", err)
		}
	}
	return buf.Bytes(), len(list), nil
}

// csvText writes a value that starts like a formula as text, so a
// spreadsheet does not run it.
func csvText(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
