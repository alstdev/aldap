package events

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestStage38f_RecordBounded: a record takes at most 64 KiB, in memory and as
// a line, whatever its producer put into it, and says when it was cut.
func TestStage38f_RecordBounded(t *testing.T) {
	list := func(n, size int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%d%s", i, strings.Repeat("щ", size/2))
		}
		return out
	}
	anyList := make([]any, 5000)
	for i := range anyList {
		anyList[i] = map[string]any{"name": strings.Repeat("x", 200)}
	}
	type own struct{ Text string }
	many := map[string]any{}
	for i := range 5000 {
		many[fmt.Sprint("key", i)] = strings.Repeat("x", 100)
	}
	for name, tt := range map[string]struct {
		e    Event
		kept []string // fields that stay in part
	}{
		"a long text":          {Event{Data: map[string]any{"base": strings.Repeat("x", 1<<20), "scope": "sub"}}, []string{"base", "scope"}},
		"a long name":          {Event{Account: strings.Repeat("щ", 1<<19), Reason: strings.Repeat("x", 1<<19)}, nil},
		"two long lists":       {Event{Data: map[string]any{"a": list(64, 8192), "b": list(64, 8192), "scope": "sub"}}, []string{"a", "b", "scope"}},
		"a list of many":       {Event{Data: map[string]any{"a": list(100000, 10)}}, []string{"a"}},
		"lists inside a map":   {Event{Data: map[string]any{"m": map[string]any{"a": list(3000, 100)}}}, []string{"m"}},
		"a list of any values": {Event{Data: map[string]any{"a": anyList}}, []string{"a"}},
		"escaped letters":      {Event{Data: map[string]any{"a": strings.Repeat("\x01", 30000), "b": strings.Repeat("\xff", 30000), "c": strings.Repeat("<", 30000), "d": strings.Repeat("\u2028", 30000)}}, []string{"a", "b", "c", "d"}},
		"quotes":               {Event{Data: map[string]any{"a": strings.Repeat(`"\`, 20000)}}, []string{"a"}},
		"a type of its own":    {Event{Data: map[string]any{"a": own{strings.Repeat("x", 1<<20)}, "scope": "sub"}}, nil},
		"too many fields":      {Event{Data: many}, nil},
	} {
		tt.e.Event = Search
		sent := maps.Clone(tt.e.Data)
		var first string
		l, ok := sent["a"].([]string)
		if ok {
			first = l[0]
		}
		r := NewBus(Options{Host: "h"}).Wrap(tt.e)
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > maxRecordBytes || r.size > maxRecordBytes || r.size < len(b) {
			t.Errorf("%s: a line of %d bytes, a size of %d", name, len(b), r.size)
		}
		if !r.Truncated || !strings.Contains(string(b), `"truncated":true`) {
			t.Errorf("%s: not said to be cut", name)
		}
		for _, k := range tt.kept {
			if v, ok := r.Data[k]; !ok || fmt.Sprint(v) == "" || fmt.Sprint(v) == "[]" {
				t.Errorf("%s: nothing is left of %s", name, k)
			}
		}
		if len(tt.kept) == 0 && len(r.Data) != 0 {
			t.Errorf("%s: %d fields are left", name, len(r.Data))
		}
		if !utf8.ValidString(r.Account) {
			t.Errorf("%s: a letter is cut in two", name)
		}
		if ok && l[0] != first {
			t.Errorf("%s: the value of the producer changed", name)
		}
	}
	small := Event{Event: Search, Account: "alice.adams", Data: map[string]any{"base": strings.Repeat("x", 8192), "attrs": []string{"cn", "mail"}, "n": 3, "ok": true, "none": nil, "f": 1.5}}
	if r := NewBus(Options{Host: "h"}).Wrap(small); r.Truncated || len(r.Data["base"].(string)) != 8192 {
		t.Errorf("an ordinary record is cut: %+v", r.Truncated)
	}
}

// TestStage38f_RingBounded: the ring keeps buffer_size ordinary records; long
// ones push out more than one each, and a reader sees the newest in order.
func TestStage38f_RingBounded(t *testing.T) {
	const limit = 3000
	check := func(b *Bus, when string, last uint64, atLeast, atMost int) {
		t.Helper()
		got, sum := b.Last(limit*2), 0
		for i, r := range got {
			sum += r.size
			if want := last - uint64(len(got)-1-i); r.Seq != want {
				t.Fatalf("%s: record %d is %d, want %d", when, i, r.Seq, want)
			}
		}
		if len(got) < atLeast || len(got) > atMost {
			t.Errorf("%s: %d records", when, len(got))
		}
		if sum != b.bytes || sum > ringRoom(b.limit) {
			t.Errorf("%s: %d bytes, counted %d, room for %d", when, sum, b.bytes, ringRoom(b.limit))
		}
		n := 0
		b.Each(last-uint64(len(got)), func(Record) bool { n++; return true })
		if n != len(got) || len(b.Since(last-5, limit)) != 5 {
			t.Errorf("%s: %d of %d read", when, n, len(got))
		}
	}
	b := NewBus(Options{Host: "h", BufferSize: limit})
	seq := uint64(0)
	emit := func(n int, data map[string]any) {
		for range n {
			b.Emit(Event{Event: Search, Data: data})
			seq++
		}
	}
	ordinary := map[string]any{"base": "ou=users,dc=example,dc=org", "attrs_requested": []string{"cn", "mail", "memberOf"}, "filter_norm": "(&(objectClass=*)(cn=?))"}
	long := map[string]any{"base": strings.Repeat("x", 60000)}
	check(b, "a fresh ring", func() uint64 { emit(10, ordinary); return seq }(), 10, 10)
	emit(limit*2, ordinary)
	check(b, "ordinary records", seq, limit, limit)
	emit(500, long)
	check(b, "long records", seq, 90, 110)
	emit(limit*2, ordinary)
	check(b, "ordinary records again", seq, limit, limit)
	emit(500, long)
	b.resize(limit / 3)
	check(b, "a smaller ring", seq, 30, 40)
	b.resize(limit)
	emit(limit*2, ordinary)
	check(b, "a larger ring", seq, limit, limit)
	if room := ringRoom(100000); room > 256<<20 {
		t.Errorf("the default ring may take %d MiB", room>>20)
	}
}
