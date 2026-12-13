package migrate

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseLDIF(t *testing.T) {
	data := "\xef\xbb\xbfversion: 1\r\n" +
		"# a comment\r\n" +
		"#  continued\r\n" +
		"dn: ou=people,\r\n" +
		" dc=example,dc=org\r\n" +
		"objectClass: organizationalUnit\r\n" +
		"ou: people\r\n" +
		"\r\n" +
		"\r\n" +
		"dn:: dWlkPWl2YW4sb3U9cGVvcGxlLGRjPWV4YW1wbGUsZGM9b3Jn\n" +
		"changetype: add\n" +
		"objectClass: inetOrgPerson\n" +
		"uid: ivan\n" +
		"cn;lang-uk:: 0IbQstCw0L0=\n" +
		"CN: Ivan\n" +
		"description: one\n" +
		"  two\n" +
		"objectGUID:: L/UJjsfoUc+mI4iSBZEa4w==\n"
	recs, err := ParseLDIF([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records: %d", len(recs))
	}
	if recs[0].DN != "ou=people,dc=example,dc=org" || recs[0].Line != 4 || recs[0].First("ou") != "people" {
		t.Errorf("first: %+v", recs[0])
	}
	r := recs[1]
	if r.DN != "uid=ivan,ou=people,dc=example,dc=org" || r.Line != 10 {
		t.Errorf("second: %q %d", r.DN, r.Line)
	}
	if got := r.Values("cn"); !slices.Equal(got, []string{"Іван", "Ivan"}) {
		t.Errorf("cn: %q", got)
	}
	if r.First("description") != "one two" {
		t.Errorf("description: %q", r.First("description"))
	}
	if r.written("cn") != "cn" || !r.Has("OBJECTGUID") || len(r.First("objectGUID")) != 16 {
		t.Errorf("names: %q %v", r.written("cn"), r.Has("objectguid"))
	}
	if sourceID(r) != "8e09f52f-e8c7-cf51-a623-889205911ae3" {
		t.Errorf("source: %q", sourceID(r))
	}
	if r.Values("missing") != nil || r.First("missing") != "" {
		t.Error("a missing attribute has values")
	}
}

func TestParseLDIF_Refusals(t *testing.T) {
	const secret = "S3CR3T-value"
	tests := []struct {
		name, data string
		line       int
	}{
		{"attribute before dn", "uid: x\n", 1},
		{"continued first line", " x\n", 1},
		{"two DNs", "dn: dc=org\ndn: dc=net\n", 2},
		{"change record", "dn: dc=org\nchangetype: modify\n", 2},
		{"delete", "dn: dc=org\nchangetype: delete\n", 2},
		{"control", "dn: dc=org\ncontrol: 1.2.3 true\n", 2},
		{"value by address", "dn: dc=org\njpegPhoto:< file:///etc/passwd\n", 2},
		{"bad base64", "dn: dc=org\ndescription:: " + secret + "!\n", 2},
		{"not UTF-8", "dn: dc=org\ndescription: \xff" + secret + "\n", 2},
		{"bad DN", "dn: " + secret + "\n", 1},
		{"empty DN", "dn:\n", 1},
		{"version later", "dn: dc=org\n\nversion: 1\n", 3},
		{"version 2", "version: 2\n", 1},
		{"no colon", "dn: dc=org\n" + secret + "\n", 2},
		{"bad name", "dn: dc=org\na b: " + secret + "\n", 2},
		{"DN not UTF-8", "dn:: /w==\n", 1},
		{"bad change type", "dn: dc=org\nchangetype: " + secret + "!\n", 2},
	}
	for _, tt := range tests {
		_, err := ParseLDIF([]byte(tt.data))
		var pe *ParseError
		if !errors.As(err, &pe) || !errors.Is(err, ErrFormat) || pe.Line != tt.line {
			t.Errorf("%s: %v, want line %d", tt.name, err, tt.line)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error carries the value: %v", tt.name, err)
		}
	}
	if _, err := ParseLDIF([]byte("dn: dc=org\n" + strings.Repeat("x", maxValue+1) + ":: \n")); err == nil {
		t.Error("a long name is taken")
	}
	big := "dn: dc=org\ndescription: " + strings.Repeat("x", maxValue+1) + "\n"
	if _, err := ParseLDIF([]byte(big)); err == nil {
		t.Error("a long value is taken")
	}
	recs, err := ParseLDIF([]byte(""))
	if err != nil || len(recs) != 0 {
		t.Errorf("empty file: %v %v", recs, err)
	}
}

func TestParseCSV(t *testing.T) {
	data := "\xef\xbb\xbfuid,sn,telephoneNumber,unit,groups\n" +
		"ivan,Melnyk,\"+380 44 000 0001; +380 44 000 0002\",people/sales,\"sales;all\"\n" +
		",,,,\n" +
		"\"olena\",\"Koval, Jr\",,,\n"
	recs, err := ParseCSV([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Line != 2 || recs[1].Line != 4 {
		t.Fatalf("records: %d", len(recs))
	}
	if recs[0].First("uid") != "ivan" || recs[0].First("unit") != "people/sales" || recs[1].First("sn") != "Koval, Jr" || recs[1].Has("unit") {
		t.Errorf("values: %+v %+v", recs[0], recs[1])
	}
	if got := splitList(recs[0].First("telephoneNumber")); !slices.Equal(got, []string{"+380 44 000 0001", "+380 44 000 0002"}) {
		t.Errorf("list: %q", got)
	}
	semi, err := ParseCSV([]byte("uid;sn;mail\nivan;Melnyk;ivan@example.org\n"))
	if err != nil || len(semi) != 1 || semi[0].First("mail") != "ivan@example.org" {
		t.Fatalf("semicolons: %v %v", semi, err)
	}
}

func TestParseCSV_Refusals(t *testing.T) {
	const secret = "S3CR3T-value"
	tests := []struct {
		name, data string
		line       int
	}{
		{"empty", "", 1},
		{"empty name", "uid,,sn\n", 1},
		{"bad name", "uid,a b\n", 1},
		{"twice", "uid,UID\n", 1},
		{"cells", "uid,sn\nivan," + secret + ",x\n", 2},
		{"quote", "uid,sn\nivan,\"" + secret + "\n", 2},
		{"bare quote", "uid,sn\nivan,a\"" + secret + "\n", 2},
		{"not UTF-8", "uid,sn\n\xff" + secret + ",x\n", 1},
	}
	for _, tt := range tests {
		_, err := ParseCSV([]byte(tt.data))
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Line != tt.line {
			t.Errorf("%s: %v, want line %d", tt.name, err, tt.line)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error carries the value: %v", tt.name, err)
		}
	}
	if _, err := Parse([]byte("x"), "xml"); !errors.Is(err, ErrFormat) {
		t.Errorf("format: %v", err)
	}
}

func FuzzParseLDIF(f *testing.F) {
	f.Add([]byte("version: 1\ndn: uid=a,dc=org\nobjectClass: person\nuid: a\n description\n"))
	f.Add([]byte("dn:: dWlkPWE=\nmember: cn=x\n\n# c\n x\ndn: cn=b\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, err := ParseLDIF(data)
		if err != nil {
			var pe *ParseError
			if !errors.As(err, &pe) || pe.Line < 1 {
				t.Fatalf("not a ParseError: %v", err)
			}
			return
		}
		for _, r := range recs {
			if strings.TrimSpace(r.DN) == "" || canon(r.DN) == "" {
				t.Fatalf("a record without a DN: %+v", r)
			}
		}
	})
}

func FuzzParseCSV(f *testing.F) {
	f.Add([]byte("uid,sn,groups\na,b,\"x;y\"\n"))
	f.Add([]byte("uid;sn\n\"a\";\"b\"\"c\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, err := ParseCSV(data)
		if err != nil {
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("not a ParseError: %v", err)
			}
			return
		}
		for _, r := range recs {
			if r.Line < 2 || len(r.names()) == 0 {
				t.Fatalf("record: %+v", r)
			}
		}
	})
}
