package vault

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestShaCrypt_Vectors checks SHA-crypt against values computed with
// OpenSSL («openssl passwd -5|-6 -salt <salt>»), an implementation of the
// same specification; the inputs are those of the test vectors of the
// specification.
func TestShaCrypt_Vectors(t *testing.T) {
	long := "a very much longer text to encrypt.  This one even stretches over morethan one line."
	tests := []struct{ password, hash string }{
		{"Hello world!", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"},
		{"Hello world!", "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA"},
		{"This is just a test", "$5$rounds=5000$toolongsaltstrin$Un/5jzAHMgOGZ5.mWJpuVolil07guHPvOW8mGRcvxa5"},
		{long, "$5$rounds=1400$anotherlongsalts$Rx.j8H.h8HjEDGomFU8bDkXm3XIUnzyxf12oP84Bnq1"},
		{"we have a short salt string but not a short password", "$5$rounds=77777$short$JiO1O3ZpDAxGJeaDIuqCoEFysAe1mZNJRs3pw0KQRd/"},
		{"a short string", "$5$rounds=123456$asaltof16chars..$gP3VQ/6X7UUEW3HkBn2w1/Ptq2jxPyzV/cZKmF/wJvD"},
		{"the minimum number is still observed", "$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC"},
		{"Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"This is just a test", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
		{long, "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"},
		{"we have a short salt string but not a short password", "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"},
		{"a short string", "$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"},
		{"the minimum number is still observed", "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."},
	}
	for _, tt := range tests {
		scheme, l, err := parseImported("{CRYPT}" + tt.hash)
		if err != nil || scheme != "{CRYPT}" {
			t.Fatalf("%s: %q %v", tt.hash, scheme, err)
		}
		if !l.verify([]byte(tt.password)) {
			t.Errorf("%s: the password does not match", tt.hash)
		}
		if l.verify([]byte(tt.password + "x")) {
			t.Errorf("%s: a wrong password matches", tt.hash)
		}
	}
}

// Imported hashes of «correct horse battery staple» computed with Python:
// hashlib (salt 01…08), argon2-cffi and bcrypt.
const (
	importPW     = "correct horse battery staple"
	sshaValue    = "{SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA=="
	ssha256Value = "{SSHA256}4RCdQtRBvAvQSR9Gtkm3fc5bhSO2sZxjW2Uv2CPwYi0BAgMEBQYHCA=="
	ssha512Value = "{SSHA512}9QOuSDxe9+D0dhP3GFPQWt1WqPLlQlBwU4cBiWk0uEDH8459LOk0bJSJZg9anfuRApOaZ8mJrg5NgSXJLikPewECAwQFBgcI"
	argon2idVal  = "{ARGON2}$argon2id$v=19$m=1024,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Jl9aMRiFdmA52uqiivDqYVot6fVz3erNUlWPoxyg46A"
	argon2iVal   = "{ARGON2}$argon2i$v=19$m=1024,t=2,p=2$c29tZXNhbHRzb21lc2FsdA$DuB8wY9Ia/ds4JJy+2yQafR5TpYfqVJJmUZr7Jbc4Ro"
	bcryptValue  = "{CRYPT}$2b$05$2K1vQWgJ2RWKFB.WPwT/V.a0zyjXkI5FKAfJP/B9DhZR6PLOCT5OC"
)

func TestImportedScheme(t *testing.T) {
	bcryptY := strings.Replace(bcryptValue, "$2b$", "$2y$", 1)
	bcryptA := strings.Replace(bcryptValue, "$2b$", "$2a$", 1)
	tests := []struct {
		value, scheme string
		err           error
		verifies      bool
	}{
		{sshaValue, "{SSHA}", nil, true},
		{"{ssha}" + sshaValue[6:], "{SSHA}", nil, true},
		{ssha256Value, "{SSHA256}", nil, true},
		{ssha512Value, "{SSHA512}", nil, true},
		{argon2idVal, "{ARGON2}", nil, true},
		{argon2iVal, "{ARGON2}", nil, true},
		{bcryptValue, "{CRYPT}", nil, true},
		{bcryptY, "{CRYPT}", nil, true},
		{bcryptA, "{CRYPT}", nil, true},
		{"{CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", "{CRYPT}", nil, false},
		{importPW, SchemePlain, ErrWeakHash, false},
		{"", SchemePlain, ErrWeakHash, false},
		{"$6$saltstring$svn8", SchemePlain, ErrWeakHash, false},
		{"{MD5}nMKuihunqT2jm0b8EBnEgQ==", "{MD5}", ErrWeakHash, false},
		{"{SMD5}nMKuihunqT2jm0b8EBnEgQECAwQ=", "{SMD5}", ErrWeakHash, false},
		{"{SHA}q/eq1kOINtvlJqojGr3i0O73TUI=", "{SHA}", ErrWeakHash, false},
		{"{SHA512}x", "{SHA512}", ErrWeakHash, false},
		{"{CLEARTEXT}" + importPW, "{CLEARTEXT}", ErrWeakHash, false},
		{"{SSHA}q/eq1kOINtvlJqojGr3i0O73TUI=", "{SSHA}", ErrWeakHash, false},
		{"{CRYPT}$1$saltsalt$qjXMvbEw8oaL.CzflDugX/", "{CRYPT}", ErrWeakHash, false},
		{"{CRYPT}abJnggxhB/yWI", "{CRYPT}", ErrWeakHash, false},
		{"{PBKDF2-SHA256}10000$abc$def", "{PBKDF2-SHA256}", ErrUnknownHash, false},
		{"{SSHA}not base64!", "{SSHA}", ErrUnknownHash, false},
		{"{SSHA}" + strings.Repeat("A", 200), "{SSHA}", ErrUnknownHash, false},
		{"{}", SchemeOther, ErrUnknownHash, false},
		{"{a b}x", SchemeOther, ErrUnknownHash, false},
		{"{" + strings.Repeat("A", 40) + "}x", SchemeOther, ErrUnknownHash, false},
		{"{ARGON2}$argon2d$v=19$m=1024,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Jl9aMRiFdmA52uqiivDqYVot6fVz3erNUlWPoxyg46A", "{ARGON2}", ErrUnknownHash, false},
		{"{ARGON2}$argon2id$v=16$m=1024,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Jl9aMRiFdmA52uqiivDqYVot6fVz3erNUlWPoxyg46A", "{ARGON2}", ErrUnknownHash, false},
		{"{ARGON2}$argon2id$v=19$m=99999999,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Jl9aMRiFdmA52uqiivDqYVot6fVz3erNUlWPoxyg46A", "{ARGON2}", ErrHashCost, false},
		{"{ARGON2}$argon2id$v=19$m=1024,t=2,p=1$c29t$Jl9aMRiFdmA52uqiivDqYVot6fVz3erNUlWPoxyg46A", "{ARGON2}", ErrUnknownHash, false},
		{strings.Replace(bcryptValue, "$05$", "$15$", 1), "{CRYPT}", ErrHashCost, false},
		{strings.Replace(bcryptValue, "$05$", "$03$", 1), "{CRYPT}", ErrUnknownHash, false},
		{bcryptValue[:50], "{CRYPT}", ErrUnknownHash, false},
		{"{CRYPT}$6$rounds=2000000$salt$" + strings.Repeat("a", 86), "{CRYPT}", ErrHashCost, false},
		{"{CRYPT}$6$rounds=x$salt$" + strings.Repeat("a", 86), "{CRYPT}", ErrUnknownHash, false},
		{"{CRYPT}$6$rounds=0100$salt$" + strings.Repeat("a", 86), "{CRYPT}", ErrUnknownHash, false},
		{"{CRYPT}$6$salt$" + strings.Repeat("a", 85), "{CRYPT}", ErrUnknownHash, false},
		{"{CRYPT}$5$saltsaltsaltsaltsalt$" + strings.Repeat("a", 43), "{CRYPT}", ErrUnknownHash, false},
		{"{CRYPT}$5$salt$" + strings.Repeat("!", 43), "{CRYPT}", ErrUnknownHash, false},
	}
	for _, tt := range tests {
		scheme, l, err := parseImported(tt.value)
		if scheme != tt.scheme || !errors.Is(err, tt.err) {
			t.Errorf("%.40q: %q %v, want %q %v", tt.value, scheme, err, tt.scheme, tt.err)
			continue
		}
		if err != nil && tt.value != "" && strings.Contains(err.Error(), tt.value) {
			t.Errorf("the error carries the value: %v", err)
		}
		if tt.verifies && (!l.verify([]byte(importPW)) || l.verify([]byte(importPW+"!"))) {
			t.Errorf("%.40q does not verify", tt.value)
		}
	}
}

func TestImportHash_ReplacedAtSignIn(t *testing.T) {
	ctx := context.Background()
	for _, value := range []string{sshaValue, ssha256Value, ssha512Value, argon2idVal, argon2iVal, bcryptValue} {
		f := newFixture(t, everyKind)
		changed, err := f.v.ImportHash(alice, value)
		if err != nil || !changed {
			t.Fatalf("ImportHash: %v %v", changed, err)
		}
		if changed, err := f.v.ImportHash(alice, value); err != nil || changed {
			t.Fatalf("the same value again: %v %v", changed, err)
		}
		if has, _ := f.v.Has(alice.Key); !has {
			t.Error("Has: an imported hash is a password")
		}
		if own, _ := f.v.HasOwn(alice.Key); own {
			t.Error("HasOwn: an imported hash is not an own password")
		}
		if f.v.DummyCost(8) != 0 {
			t.Fatal("a placeholder hash before the check")
		}
		if out, err := f.v.Check(ctx, alice.Key, []byte(importPW+"!")); out != Wrong || err != nil {
			t.Fatalf("wrong password: %v %v", out, err)
		}
		if f.v.DummyCost(8) == 0 {
			t.Error("a wrong password for an imported hash costs no own hash computation")
		}
		if out, err := f.v.Check(ctx, alice.Key, []byte(importPW)); out != OK || err != nil {
			t.Fatalf("right password: %v %v", out, err)
		}
		r, err := f.v.password(alice.Key)
		if err != nil || r.Imported || !strings.HasPrefix(r.Hash, "$argon2id$") || r.Names != nil || r.Via != ViaImport {
			t.Fatalf("after the sign-in: %v %+v", err, r)
		}
		if own, _ := f.v.HasOwn(alice.Key); !own {
			t.Error("HasOwn after the replacement")
		}
		// «correct horse battery staple» has no capital letter and no digit.
		if must, _ := f.v.MustChange(alice.Key); !must {
			t.Error("a password that breaks the policy is not marked")
		}
		if out, err := f.v.Check(ctx, alice.Key, []byte(importPW)); out != OK || err != nil {
			t.Fatalf("after the replacement: %v %v", out, err)
		}
		if changed, err := f.v.ImportHash(alice, value); !errors.Is(err, ErrHasPassword) || changed {
			t.Fatalf("an import over an own password: %v %v", changed, err)
		}
		if evs := f.ev.take(); len(evs) != 0 {
			t.Errorf("events: %+v", evs)
		}
	}
}

func TestImportHash_PolicyAndHistory(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	// A good password, kept as SHA-crypt: no mark after the sign-in.
	good := "{CRYPT}$6$rounds=5000$x$" + shaCrypt(true, []byte(goodPW), []byte("x"), 5000)
	if _, err := f.v.ImportHash(bob, good); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(ctx, bob.Key, []byte(goodPW)); out != OK || err != nil {
		t.Fatalf("Check: %v %v", out, err)
	}
	if must, _ := f.v.MustChange(bob.Key); must {
		t.Error("a good password is marked")
	}
	// A password with the account name is marked.
	named := "Alice.adams-Battery-9"
	if _, err := f.v.ImportHash(alice, "{CRYPT}$5$y$"+shaCrypt(false, []byte(named), []byte("y"), 5000)); err != nil {
		t.Fatal(err)
	}
	// The imported hash counts for the history before the first sign-in.
	var pe *PolicyError
	if err := f.v.SetPassword(ctx, alice, []byte(named), ViaChange); !errors.As(err, &pe) {
		t.Fatalf("the same password over an imported hash: %v", err)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(named)); out != OK {
		t.Fatal("Check")
	}
	if must, _ := f.v.MustChange(alice.Key); !must {
		t.Error("a password with the account name is not marked")
	}
	// A new password clears the mark.
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); err != nil {
		t.Fatal(err)
	}
	if must, _ := f.v.MustChange(alice.Key); must {
		t.Error("the mark stays after a new password")
	}
	// A new imported value replaces the one before the first sign-in.
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol"}
	if _, err := f.v.ImportHash(carol, sshaValue); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.v.ImportHash(carol, bcryptValue); err != nil || !changed {
		t.Fatalf("a new value: %v %v", changed, err)
	}
	for _, v := range []string{importPW, "{MD5}nMKuihunqT2jm0b8EBnEgQ=="} {
		if _, err := f.v.ImportHash(carol, v); !errors.Is(err, ErrWeakHash) {
			t.Errorf("weak value: %v", err)
		}
	}
	if _, err := f.v.ImportHash(Account{}, sshaValue); err == nil {
		t.Error("no key")
	}
	if must, err := f.v.MustChange("0000000000000000000000000000000d"); must || err != nil {
		t.Errorf("MustChange of an account without a password: %v %v", must, err)
	}
	if own, err := f.v.HasOwn("0000000000000000000000000000000d"); own || err != nil {
		t.Errorf("HasOwn of an account without a password: %v %v", own, err)
	}
}

func TestImportHash_Damaged(t *testing.T) {
	f := newFixture(t)
	if err := f.v.putPassword(alice.Key, &passwordRecord{Hash: "{SSHA}!!", Imported: true}); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(context.Background(), alice.Key, []byte(importPW)); out != Wrong || err == nil {
		t.Fatalf("damaged record: %v %v", out, err)
	}
}

func FuzzImportedScheme(f *testing.F) {
	for _, v := range []string{sshaValue, ssha512Value, argon2idVal, bcryptValue, "{CRYPT}$6$rounds=5000$x$" + strings.Repeat("a", 86), "{MD5}x", importPW, "{"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		scheme, l, err := parseImported(v)
		if scheme == "" {
			t.Fatal("no scheme name")
		}
		if err != nil && v != "" && len(v) > 8 && strings.Contains(err.Error(), v) {
			t.Fatal("the error carries the value")
		}
		if err == nil && l.kind == 0 {
			t.Fatal("accepted without a kind")
		}
	})
}
