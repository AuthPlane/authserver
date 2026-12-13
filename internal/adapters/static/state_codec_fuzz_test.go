package static_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/ports/output"
)

// A2: the round-trip target runs without the old '|' skip and asserts byte
// equality on every structural field. Inputs Encode must refuse (an empty
// verifier, nonce or browser nonce, or a non-positive issued-at) must be refused,
// never sealed.
func FuzzStateCodec_A2_Roundtrip(f *testing.F) {
	codec := static.NewStateCodec(static.NewStateCodecConfigProvider([]byte("fuzz-key-32-bytes-pad-pad-padxxxx")))

	f.Add("/dashboard", "n1", "v1", "b1", int64(1700000000))
	f.Add("/", "", "", "", int64(0))
	f.Add("/path?q=1&r=2", "abc-def", "verifier", "browser", int64(1))
	f.Add("a|b|c|d|e", "|", "|", "|", int64(1700000000))
	f.Add("%\n\r\x00\xff", "n\xff", "v\xfe", "b\x80", int64(1)<<50)
	f.Add("", "n", "v", "b", int64(1700000000))
	f.Add("/", "n", "v", "b", int64(-1))

	f.Fuzz(func(t *testing.T, redirect, nonce, verifier, browser string, ts int64) {
		// Keep time.Unix(ts, 0) away from its internal overflow; the range
		// still covers every year the product can meet and far beyond.
		ts %= int64(1) << 55
		s := output.State{
			Redirect:     redirect,
			Nonce:        nonce,
			Verifier:     verifier,
			BrowserNonce: browser,
			IssuedAt:     time.Unix(ts, 0).UTC(),
		}
		wire, err := codec.Encode(context.Background(), s)
		if nonce == "" || verifier == "" || browser == "" || ts <= 0 {
			if err == nil {
				t.Fatalf("Encode accepted a state Decode must refuse: %+v -> %q", s, wire)
			}
			return
		}
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, err := codec.Decode(context.Background(), wire)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got.Redirect != redirect || got.Nonce != nonce || got.Verifier != verifier || got.BrowserNonce != browser {
			t.Errorf("roundtrip mismatch:\nin =%q\nout=%q", s, got)
		}
		if got.IssuedAt.Unix() != ts {
			t.Errorf("issued-at = %d, want %d", got.IssuedAt.Unix(), ts)
		}
		if got.Extra != nil {
			t.Errorf("Extra = %v, want nil", got.Extra)
		}
	})
}

// A4: Decode never panics and never returns a nil error for input it did not
// produce. The seeds are produced states (accepted), then their near
// neighbors, the old signed-only form and junk (refused). The 60 s local run
// is `go test -fuzz=FuzzStateCodec_A4_Decode -fuzztime=60s ./internal/adapters/static/`.
func FuzzStateCodec_A4_Decode(f *testing.F) {
	key := []byte("fuzz-key-32-bytes-pad-pad-padxxxx")
	codec := static.NewStateCodec(static.NewStateCodecConfigProvider(key))
	// Fixed nonces: every fuzz worker re-runs this setup and must build the
	// same set of produced wires as the coordinator (AM5).
	static.SetRandForTest(codec, bytes.NewReader(bytes.Repeat([]byte{7}, 1<<12)))

	produced := map[string]bool{}
	for i, s := range []output.State{
		a1State(),
		{Redirect: "", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(1, 0).UTC()},
		{Redirect: "a|b\xff\n", Nonce: "n|", Verifier: "v%", BrowserNonce: "b\x00", IssuedAt: time.Unix(1<<40, 0).UTC()},
	} {
		w, err := codec.Encode(context.Background(), s)
		if err != nil {
			f.Fatalf("seed %d: Encode: %v", i, err)
		}
		produced[string(w)] = true
		f.Add(w)
		f.Add(w[:len(w)-1])
		f.Add(append(append([]byte(nil), w...), 'A'))
	}
	for _, old := range goldenWireEncoded {
		f.Add([]byte(old))
	}
	f.Add([]byte(a1KnownAnswer)) // sealed under another key: refused here
	f.Add([]byte(""))
	f.Add([]byte("AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	f.Add([]byte("////"))
	f.Add([]byte("=="))

	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := codec.Decode(context.Background(), in)
		if err != nil {
			if !reflect.DeepEqual(got, output.State{}) {
				t.Fatalf("error %v returned alongside non-zero State %+v", err, got)
			}
			return
		}
		if !produced[string(in)] {
			t.Fatalf("Decode accepted %q, which this codec never produced (forgery or non-canonical encoding)", in)
		}
		if got.Verifier == "" || got.Nonce == "" || got.BrowserNonce == "" || got.IssuedAt.Unix() <= 0 {
			t.Fatalf("Decode returned an incomplete state without error: %+v", got)
		}
	})
}

// A4 (spec ambiguity, see the report): the same ciphertext spelled with
// different trailing bits in the last base64 character is a different input
// the codec did not produce. A strict decoder refuses it; a lenient
// base64.RawURLEncoding accepts it.
func TestStateCodec_A4_NonCanonicalBase64TrailingBitsRefused(t *testing.T) {
	c := codecFor(a1Key)
	wire, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	last := wire[len(wire)-1]
	idx := map[byte]int{}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := 0; i < len(alpha); i++ {
		idx[alpha[i]] = i
	}
	rem := len(wire) % 4 // 2 or 3 leaves unused low bits in the last character
	if rem == 0 || rem == 1 {
		t.Skip("wire length leaves no spare trailing bits")
	}
	spare := 4 // rem==2: low 4 bits unused; rem==3: low 2 bits unused
	if rem == 3 {
		spare = 2
	}
	tried := 0
	for v := 0; v < 1<<spare; v++ {
		alt := append([]byte(nil), wire...)
		alt[len(alt)-1] = alpha[idx[last]&^((1<<spare)-1)|v]
		if string(alt) == string(wire) {
			continue
		}
		if _, err := base64.RawURLEncoding.DecodeString(string(alt)); err != nil {
			continue // the stdlib already refuses it
		}
		tried++
		if _, err := c.Decode(context.Background(), alt); err == nil {
			t.Errorf("Decode accepted a non-canonical spelling of a produced state: %q", alt)
		}
	}
	if tried == 0 {
		t.Log("no non-canonical variant was constructible")
	}
}
