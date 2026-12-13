package static_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/ports/output"
)

// codecFor builds a StateCodec keyed with a fixed key, via the default provider.
func codecFor(key []byte) *static.StateCodec {
	return static.NewStateCodec(static.NewStateCodecConfigProvider(key))
}

// stubKeyProvider is a test StateCodecConfigProvider returning a fixed config or error.
type stubKeyProvider struct {
	cfg output.StateCodecConfig
	err error
}

func (s stubKeyProvider) Config(context.Context) (output.StateCodecConfig, error) {
	return s.cfg, s.err
}

// ---------------------------------------------------------------------------
// Independent reference sealer (written from R1/R2, not from the
// implementation): lets the tests build sealed inputs Encode would refuse to
// produce (empty fields, trailing bytes, other versions) and check Encode's
// layout without trusting the code under test.
// ---------------------------------------------------------------------------

const aeadLabel = "authplane oidc-state aead v1"

// refAEADKey is HMAC-SHA256(state key, label) per R1.
func refAEADKey(stateKey []byte) []byte {
	m := hmac.New(sha256.New, stateKey)
	m.Write([]byte(aeadLabel))
	return m.Sum(nil)
}

// refPayload is R2's byte-safe encoding: four uvarint-length-prefixed fields,
// then issued-at as a big-endian int64.
func refPayload(redirect, nonce, verifier, browser string, ts int64) []byte {
	var p []byte
	for _, f := range []string{redirect, nonce, verifier, browser} {
		p = binary.AppendUvarint(p, uint64(len(f)))
		p = append(p, f...)
	}
	return binary.BigEndian.AppendUint64(p, uint64(ts))
}

// refSealRaw seals payload under aeadKey with an explicit version byte on the
// wire and explicit AAD, returning the raw (pre-base64) wire bytes.
func refSealRaw(t *testing.T, aeadKey []byte, version byte, aad, nonce, payload []byte) []byte {
	t.Helper()
	blk, err := aes.NewCipher(aeadKey)
	if err != nil {
		t.Fatalf("ref cipher: %v", err)
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatalf("ref gcm: %v", err)
	}
	out := append([]byte{version}, nonce...)
	return g.Seal(out, nonce, payload, aad)
}

// refSeal is the happy-path sealer: version 0x02, AAD 0x02, derived key.
func refSeal(t *testing.T, stateKey []byte, nonce, payload []byte) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(refSealRaw(t, refAEADKey(stateKey), 0x02, []byte{0x02}, nonce, payload))
}

// refOpen opens raw wire bytes produced by Encode and returns the payload.
func refOpen(t *testing.T, stateKey []byte, raw []byte) []byte {
	t.Helper()
	if len(raw) < 1+12+16 {
		t.Fatalf("wire is %d bytes, shorter than version+nonce+tag", len(raw))
	}
	blk, _ := aes.NewCipher(refAEADKey(stateKey))
	g, _ := cipher.NewGCM(blk)
	pt, err := g.Open(nil, raw[1:13], raw[13:], []byte{0x02})
	if err != nil {
		t.Fatalf("reference open of Encode output failed (key label, AAD or layout wrong): %v", err)
	}
	return pt
}

func nonceBytes(start byte) []byte {
	n := make([]byte, 12)
	for i := range n {
		n[i] = start + byte(i)
	}
	return n
}

func mustDecodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("wire %q is not unpadded base64url: %v", s, err)
	}
	return b
}

func assertRefused(t *testing.T, c *static.StateCodec, wire, why string) {
	t.Helper()
	got, err := c.Decode(context.Background(), []byte(wire))
	if err == nil {
		t.Errorf("%s: Decode returned nil error, want an error", why)
	}
	if !reflect.DeepEqual(got, output.State{}) {
		t.Errorf("%s: Decode returned non-zero State %+v alongside the refusal", why, got)
	}
}

var (
	a1Key      = []byte("state-codec-test-key-do-not-use-in-production")
	a1Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // 43 chars
	a1Browser  = "fedcba9876543210fedcba9876543210"            // 32 hex
	a1Nonce    = "0123456789abcdef0123456789abcdef"            // 32 hex
	a1Redirect = "/dashboard?tab=1"
	a1TS       = int64(1700000000) // 10 digits
)

func a1State() output.State {
	return output.State{
		Redirect: a1Redirect, Nonce: a1Nonce, Verifier: a1Verifier,
		BrowserNonce: a1Browser, IssuedAt: time.Unix(a1TS, 0).UTC(),
	}
}

// ---------------------------------------------------------------------------
// A1
// ---------------------------------------------------------------------------

func TestStateCodec_A1_NoSecretsReadableInWire(t *testing.T) {
	if len(a1Verifier) != 43 || len(a1Browser) != 32 || len(a1Nonce) != 32 {
		t.Fatal("fixture lengths drifted from the A1 precondition")
	}
	c := codecFor(a1Key)
	wire, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	raw := mustDecodeB64(t, string(wire))
	for name, needle := range map[string]string{
		"verifier": a1Verifier, "browser nonce": a1Browser,
		"redirect": a1Redirect, "issued-at decimal": strconv.FormatInt(a1TS, 10),
	} {
		if strings.Contains(string(wire), needle) {
			t.Errorf("%s %q readable in wire text", name, needle)
		}
		if bytes.Contains(raw, []byte(needle)) {
			t.Errorf("%s %q readable in base64url-decoded wire bytes", name, needle)
		}
	}
	// The 8-byte big-endian issued-at must not sit in clear either.
	if bytes.Contains(raw, binary.BigEndian.AppendUint64(nil, uint64(a1TS))) {
		t.Error("binary issued-at readable in decoded wire bytes")
	}
}

func TestStateCodec_A1_LayoutIsVersionNonceCiphertext(t *testing.T) {
	c := codecFor(a1Key)
	static.SetRandForTest(c, bytes.NewReader(nonceBytes(0x40)))
	wire, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if strings.ContainsAny(string(wire), "=+/") {
		t.Errorf("wire %q must be unpadded base64url", wire)
	}
	raw := mustDecodeB64(t, string(wire))
	if raw[0] != 0x02 {
		t.Errorf("version byte = %#x, want 0x02", raw[0])
	}
	if !bytes.Equal(raw[1:13], nonceBytes(0x40)) {
		t.Errorf("bytes 1..12 = %x, want the 12 bytes drawn from the injected reader %x", raw[1:13], nonceBytes(0x40))
	}
	want := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	if got := refOpen(t, a1Key, raw); !bytes.Equal(got, want) {
		t.Errorf("sealed payload = %x, want %x (R2 layout)", got, want)
	}
	if len(raw) != 1+12+len(want)+16 {
		t.Errorf("wire is %d bytes, want version+nonce+payload+16-byte tag = %d", len(raw), 1+12+len(want)+16)
	}
}

func TestStateCodec_A1_NoncePrefixesDifferAcross1000Encodings(t *testing.T) {
	c := codecFor(a1Key) // default entropy source: crypto/rand
	seen := make(map[string]int, 1000)
	for i := 0; i < 1000; i++ {
		wire, err := c.Encode(context.Background(), a1State())
		if err != nil {
			t.Fatalf("Encode #%d: %v", i, err)
		}
		raw := mustDecodeB64(t, string(wire))
		p := string(raw[1:13])
		if j, dup := seen[p]; dup {
			t.Fatalf("encodings %d and %d share nonce prefix %x", j, i, p)
		}
		seen[p] = i
	}
}

func TestStateCodec_A1_EachEncodeDrawsAFreshTwelveBytes(t *testing.T) {
	c := codecFor(a1Key)
	stream := bytes.NewReader(append(nonceBytes(0x00), nonceBytes(0x80)...))
	static.SetRandForTest(c, stream)
	w1, err1 := c.Encode(context.Background(), a1State())
	w2, err2 := c.Encode(context.Background(), a1State())
	if err1 != nil || err2 != nil {
		t.Fatalf("Encode: %v / %v", err1, err2)
	}
	if got := mustDecodeB64(t, string(w1))[1:13]; !bytes.Equal(got, nonceBytes(0x00)) {
		t.Errorf("first nonce = %x, want %x", got, nonceBytes(0x00))
	}
	if got := mustDecodeB64(t, string(w2))[1:13]; !bytes.Equal(got, nonceBytes(0x80)) {
		t.Errorf("second nonce = %x, want %x (a reused or overlapping nonce breaks GCM)", got, nonceBytes(0x80))
	}
	if stream.Len() != 0 {
		t.Errorf("%d bytes left in the reader, want exactly 12 consumed per Encode", stream.Len())
	}
}

func TestStateCodec_A1_NonceReaderFailureFailsEncode(t *testing.T) {
	cases := map[string]io.Reader{
		"error reader":     iotest.ErrReader(errors.New("entropy boom")),
		"short reader":     bytes.NewReader(make([]byte, 5)),
		"exhausted reader": bytes.NewReader(nil),
		"data then error":  io.MultiReader(bytes.NewReader(make([]byte, 7)), iotest.ErrReader(errors.New("boom"))),
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			c := codecFor(a1Key)
			static.SetRandForTest(c, r)
			wire, err := c.Encode(context.Background(), a1State())
			if err == nil || len(wire) != 0 {
				t.Errorf("Encode = (%q, %v), want an error and no bytes when the nonce cannot be drawn in full", wire, err)
			}
		})
	}
}

func TestStateCodec_A1_OneByteAtATimeReaderStillYieldsFullNonce(t *testing.T) {
	c := codecFor(a1Key)
	static.SetRandForTest(c, iotest.OneByteReader(bytes.NewReader(nonceBytes(0x10))))
	wire, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v (a reader that returns short reads is legal; the nonce must be read in full)", err)
	}
	if got := mustDecodeB64(t, string(wire))[1:13]; !bytes.Equal(got, nonceBytes(0x10)) {
		t.Errorf("nonce = %x, want %x", got, nonceBytes(0x10))
	}
}

// a1KnownAnswer pins one wire value for a fixed key and nonce reader so the key
// label, the AAD and the layout cannot drift. It was computed by an independent
// reference sealer written from R1/R2.
const a1KnownAnswer = "AgABAgMEBQYHCAkKC5Vchr_vgL8OuM6wtvBLdH-HjiBB--W20DTK6fkmWm_fQ5iybyCd3V8WX99_LHA36GiAZTR6PTdu4hHdx9diGu5S1FqNg7nx6NnT5oCkxruRgTls8QVnupxGnlZGOGSbYM5BFQN0Obn3Chmu_220jL6Ssrn5fcp-pMYvqg4j7YcZ0PS4uHf-ObnehqgWq0EqRjJgyp7V0ys"

func TestStateCodec_A1_KnownAnswer(t *testing.T) {
	c := codecFor(a1Key)
	static.SetRandForTest(c, bytes.NewReader(nonceBytes(0x00)))
	got, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if string(got) != a1KnownAnswer {
		t.Errorf("known-answer wire drifted (key label, AAD or layout changed):\n want %s\n got  %s", a1KnownAnswer, got)
	}
	// The same vector must decode: this is the guard other copies of the codec
	// (api/public test helper) are checked against.
	st, err := c.Decode(context.Background(), []byte(a1KnownAnswer))
	if err != nil {
		t.Fatalf("Decode of the known answer: %v", err)
	}
	if !reflect.DeepEqual(st, a1State()) {
		t.Errorf("known answer decoded to %+v, want %+v", st, a1State())
	}
}

func TestStateCodec_A1_ConcurrentEncodeDecode(t *testing.T) {
	c := codecFor(a1Key)
	const workers, per = 32, 25
	var (
		mu     sync.Mutex
		nonces = map[string]bool{}
		wg     sync.WaitGroup
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				wire, err := c.Encode(context.Background(), a1State())
				if err != nil {
					t.Errorf("Encode: %v", err)
					return
				}
				got, err := c.Decode(context.Background(), wire)
				if err != nil || !reflect.DeepEqual(got, a1State()) {
					t.Errorf("Decode = (%+v, %v), want the encoded state", got, err)
					return
				}
				n := string(mustDecodeB64(t, string(wire))[1:13])
				mu.Lock()
				if nonces[n] {
					t.Errorf("duplicate nonce %x across concurrent Encode calls", n)
				}
				nonces[n] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(nonces) != workers*per {
		t.Errorf("%d distinct nonces, want %d", len(nonces), workers*per)
	}
}

// ---------------------------------------------------------------------------
// A2
// ---------------------------------------------------------------------------

func TestStateCodec_A2_RoundTripsByteUnsafeFields(t *testing.T) {
	c := codecFor([]byte("test-key-anything-non-empty"))
	in := output.State{
		Redirect:     "/a|b%2F%zz\nline2\r\n\x00tail \xff\xfe é世界 🙂 |||",
		Nonce:        "n|\n%\xff",
		Verifier:     "v\xff|%\né",
		BrowserNonce: "|b|\x00|",
		IssuedAt:     time.Date(12000, time.March, 4, 5, 6, 7, 0, time.UTC),
	}
	wire, err := c.Encode(context.Background(), in)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	out, err := c.Decode(context.Background(), wire)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if out.Redirect != in.Redirect || out.Nonce != in.Nonce || out.Verifier != in.Verifier ||
		out.BrowserNonce != in.BrowserNonce {
		t.Errorf("fields changed in the round trip:\n in=%q\nout=%q", in, out)
	}
	if !out.IssuedAt.Equal(in.IssuedAt) || out.IssuedAt.Unix() != in.IssuedAt.Unix() {
		t.Errorf("IssuedAt = %v, want %v (year 12000)", out.IssuedAt, in.IssuedAt)
	}
	if out.IssuedAt.Location() != time.UTC {
		t.Errorf("IssuedAt location = %v, want UTC", out.IssuedAt.Location())
	}
	if out.Extra != nil {
		t.Errorf("Extra = %v, want nil", out.Extra)
	}
}

func TestStateCodec_A2_LengthPrefixBoundaries(t *testing.T) {
	c := codecFor([]byte("test-key-anything-non-empty"))
	for _, n := range []int{0, 1, 127, 128, 129, 16383, 16384, 70000} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			big := strings.Repeat("\xff", n)
			// Redirect may be empty or any length; put the big value in each
			// field in turn so a prefix error cannot hide in one position.
			variants := []output.State{
				{Redirect: big, Nonce: "n", Verifier: "v", BrowserNonce: "b"},
			}
			if n > 0 {
				variants = append(variants,
					output.State{Redirect: "/", Nonce: big, Verifier: "v", BrowserNonce: "b"},
					output.State{Redirect: "/", Nonce: "n", Verifier: big, BrowserNonce: "b"},
					output.State{Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: big},
				)
			}
			for i, in := range variants {
				in.IssuedAt = time.Unix(1700000000, 0).UTC()
				wire, err := c.Encode(context.Background(), in)
				if err != nil {
					t.Fatalf("variant %d: Encode: %v", i, err)
				}
				out, err := c.Decode(context.Background(), wire)
				if err != nil {
					t.Fatalf("variant %d: Decode: %v", i, err)
				}
				if out.Redirect != in.Redirect || out.Nonce != in.Nonce || out.Verifier != in.Verifier || out.BrowserNonce != in.BrowserNonce {
					t.Errorf("variant %d: fields changed in the round trip", i)
				}
			}
		})
	}
}

func TestStateCodec_A2_IssuedAtRoundTripsAnyPositiveSecond(t *testing.T) {
	c := codecFor([]byte("test-key-anything-non-empty"))
	for _, sec := range []int64{1, 2, 255, 256, 1700000000, 1 << 32, 1 << 40, 1 << 55} {
		in := output.State{Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(sec, 0).UTC()}
		wire, err := c.Encode(context.Background(), in)
		if err != nil {
			t.Fatalf("Encode(%d): %v", sec, err)
		}
		out, err := c.Decode(context.Background(), wire)
		if err != nil || out.IssuedAt.Unix() != sec {
			t.Errorf("issued-at %d round-tripped to (%v, %v)", sec, out.IssuedAt.Unix(), err)
		}
	}
	// Sub-second precision is truncated, as before (R2: "UTC, truncated").
	in := output.State{Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(1700000000, 999_999_999).UTC()}
	wire, err := c.Encode(context.Background(), in)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	out, _ := c.Decode(context.Background(), wire)
	if out.IssuedAt.Unix() != 1700000000 || out.IssuedAt.Nanosecond() != 0 {
		t.Errorf("IssuedAt = %v, want truncated to whole second 1700000000", out.IssuedAt)
	}
	// A non-UTC zone encodes the same instant.
	in.IssuedAt = time.Unix(1700000000, 0).In(time.FixedZone("x", 5*3600))
	wire, _ = c.Encode(context.Background(), in)
	out, _ = c.Decode(context.Background(), wire)
	if out.IssuedAt.Unix() != 1700000000 {
		t.Errorf("IssuedAt from a +05:00 value = %v, want the same instant", out.IssuedAt)
	}
}

func TestStateCodec_A2_EncodeRefusesWhatDecodeRefuses(t *testing.T) {
	c := codecFor([]byte("test-key-anything-non-empty"))
	ok := time.Unix(1700000000, 0).UTC()
	cases := map[string]output.State{
		"empty verifier":      {Redirect: "/", Nonce: "n", Verifier: "", BrowserNonce: "b", IssuedAt: ok},
		"empty nonce":         {Redirect: "/", Nonce: "", Verifier: "v", BrowserNonce: "b", IssuedAt: ok},
		"empty browser nonce": {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "", IssuedAt: ok},
		"zero time.Time":      {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b"},
		"unix epoch":          {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(0, 0)},
		"negative":            {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(-1, 0)},
		"sub-second positive": {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: time.Unix(0, 999_999_999)}, // truncates to 0
	}
	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			wire, err := c.Encode(context.Background(), st)
			if err == nil {
				t.Errorf("Encode returned %q and nil error, want a refusal", wire)
			}
			if len(wire) != 0 {
				t.Errorf("Encode returned %d bytes alongside its error", len(wire))
			}
		})
	}
	// Empty redirect is allowed (the handler validates it, not the codec).
	if _, err := c.Encode(context.Background(), output.State{Nonce: "n", Verifier: "v", BrowserNonce: "b", IssuedAt: ok}); err != nil {
		t.Errorf("Encode with empty redirect: %v, want success", err)
	}
}

func TestStateCodec_A2_ExtraIsNotCarried(t *testing.T) {
	c := codecFor([]byte("test-key-anything-non-empty"))
	st := a1State()
	st.Extra = map[string]string{"any": "value"}
	wire, err := c.Encode(context.Background(), st)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if bytes.Contains(mustDecodeB64(t, string(wire)), []byte("value")) {
		t.Error("Extra leaked into the wire")
	}
	out, err := c.Decode(context.Background(), wire)
	if err != nil || out.Extra != nil {
		t.Errorf("Decode = (Extra=%v, %v), want Extra nil", out.Extra, err)
	}
}

func TestEncode_Decode_RoundTrip(t *testing.T) {
	codec := codecFor([]byte("test-key-anything-non-empty"))
	in := output.State{
		Redirect:     "/dashboard",
		Nonce:        "nonce-value",
		Verifier:     "verifier-value",
		BrowserNonce: "browser-nonce",
		IssuedAt:     time.Unix(1700000000, 0).UTC(),
	}
	wire, err := codec.Encode(context.Background(), in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	out, err := codec.Decode(context.Background(), wire)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Redirect != in.Redirect || out.Nonce != in.Nonce ||
		out.Verifier != in.Verifier || out.BrowserNonce != in.BrowserNonce ||
		!out.IssuedAt.Equal(in.IssuedAt) {
		t.Errorf("roundtrip mismatch:\n in=%+v\nout=%+v", in, out)
	}
	if out.Extra != nil {
		t.Errorf("expected Extra=nil from default codec, got %v", out.Extra)
	}
}

// ---------------------------------------------------------------------------
// A3
// ---------------------------------------------------------------------------

func a3Wire(t *testing.T) (c *static.StateCodec, wire string, raw []byte) {
	t.Helper()
	c = codecFor(a1Key)
	w, err := c.Encode(context.Background(), a1State())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return c, string(w), mustDecodeB64(t, string(w))
}

func TestStateCodec_A3_AnySingleByteFlipIsRefused(t *testing.T) {
	c, _, raw := a3Wire(t)
	for i := range raw {
		for _, mask := range []byte{0x01, 0x80, 0xff} {
			mut := append([]byte(nil), raw...)
			mut[i] ^= mask
			assertRefused(t, c, base64.RawURLEncoding.EncodeToString(mut),
				"byte "+strconv.Itoa(i)+" xor "+strconv.Itoa(int(mask)))
		}
	}
	// Control: the unmodified wire is accepted, so the refusals above are about the flip.
	if _, err := c.Decode(context.Background(), []byte(base64.RawURLEncoding.EncodeToString(raw))); err != nil {
		t.Fatalf("control Decode of the untouched wire: %v", err)
	}
}

func TestStateCodec_A3_VersionByteChangeIsRefused(t *testing.T) {
	c, _, raw := a3Wire(t)
	for _, v := range []byte{0x00, 0x01, 0x03, 0x7f, 0x80, 0xff} {
		mut := append([]byte(nil), raw...)
		mut[0] = v
		assertRefused(t, c, base64.RawURLEncoding.EncodeToString(mut), "version byte rewritten to "+strconv.Itoa(int(v)))
	}
	// A state honestly sealed as another version (AAD matches the wire byte) is
	// still refused: an unknown version is never parsed as a known form (X3).
	payload := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	for _, v := range []byte{0x00, 0x01, 0x03, 0xff} {
		w := base64.RawURLEncoding.EncodeToString(refSealRaw(t, refAEADKey(a1Key), v, []byte{v}, nonceBytes(1), payload))
		assertRefused(t, c, w, "validly sealed under version "+strconv.Itoa(int(v)))
	}
	// Wrong or missing AAD with the right version byte.
	for name, aad := range map[string][]byte{"aad 0x01": {0x01}, "no aad": nil, "aad 0x02 0x00": {0x02, 0x00}} {
		w := base64.RawURLEncoding.EncodeToString(refSealRaw(t, refAEADKey(a1Key), 0x02, aad, nonceBytes(1), payload))
		assertRefused(t, c, w, "sealed with "+name)
	}
}

func TestStateCodec_A3_TruncationIsRefused(t *testing.T) {
	c, _, raw := a3Wire(t)
	for n := 0; n < len(raw); n++ {
		assertRefused(t, c, base64.RawURLEncoding.EncodeToString(raw[:n]), "truncated to "+strconv.Itoa(n)+" bytes")
	}
	// Bytes appended after the tag are refused too.
	assertRefused(t, c, base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), raw...), 0x00)), "byte appended to the wire")
	// Exactly version+nonce+tag with an empty ciphertext body (the minimum length).
	assertRefused(t, c, base64.RawURLEncoding.EncodeToString(make([]byte, 29)), "29 zero bytes")
	assertRefused(t, c, base64.RawURLEncoding.EncodeToString(append([]byte{0x02}, make([]byte, 28)...)), "version 2 then 28 zero bytes")
}

func TestStateCodec_A3_ExtraByteInsideSealedPayloadIsRefused(t *testing.T) {
	c := codecFor(a1Key)
	good := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	// Control: the reference sealer's happy path decodes, so refusals below are about the payload.
	if _, err := c.Decode(context.Background(), []byte(refSeal(t, a1Key, nonceBytes(3), good))); err != nil {
		t.Fatalf("control: Decode of a reference-sealed valid state: %v", err)
	}
	for name, p := range map[string][]byte{
		"one trailing zero byte": append(append([]byte(nil), good...), 0x00),
		"eight trailing bytes":   append(append([]byte(nil), good...), make([]byte, 8)...),
		"a second state":         append(append([]byte(nil), good...), good...),
	} {
		assertRefused(t, c, refSeal(t, a1Key, nonceBytes(3), p), name)
	}
}

func TestStateCodec_A3_MalformedSealedPayloadIsRefused(t *testing.T) {
	c := codecFor(a1Key)
	good := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	overlong := binary.AppendUvarint(nil, 1<<40) // length far beyond the payload
	cases := map[string][]byte{
		"empty payload":                       nil,
		"issued-at cut to 7 bytes":            good[:len(good)-1],
		"issued-at missing":                   good[:len(good)-8],
		"cut inside the browser nonce":        good[:len(good)-8-5],
		"length prefix past the end":          append(append([]byte(nil), overlong...), 'x'),
		"uvarint never terminates":            bytes.Repeat([]byte{0xff}, 12),
		"length prefix then misaligned bytes": append([]byte{0x80, 0x00}, good[1:]...),
	}
	for name, p := range cases {
		assertRefused(t, c, refSeal(t, a1Key, nonceBytes(4), p), name)
	}
}

func TestStateCodec_A3_EmptyFieldsAndNonPositiveIssuedAtAreRefused(t *testing.T) {
	c := codecFor(a1Key)
	ts := a1TS
	cases := map[string][]byte{
		"empty verifier":      refPayload(a1Redirect, a1Nonce, "", a1Browser, ts),
		"empty nonce":         refPayload(a1Redirect, "", a1Verifier, a1Browser, ts),
		"empty browser nonce": refPayload(a1Redirect, a1Nonce, a1Verifier, "", ts),
		"all three empty":     refPayload(a1Redirect, "", "", "", ts),
		"zero issued-at":      refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, 0),
		"negative issued-at":  refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, -1),
		"min int64 issued-at": refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, -1<<63),
	}
	for name, p := range cases {
		assertRefused(t, c, refSeal(t, a1Key, nonceBytes(5), p), name)
	}
	// Control: empty redirect is a valid state.
	if _, err := c.Decode(context.Background(), []byte(refSeal(t, a1Key, nonceBytes(5), refPayload("", a1Nonce, a1Verifier, a1Browser, ts)))); err != nil {
		t.Errorf("control: empty redirect refused: %v", err)
	}
}

func TestStateCodec_A3_OtherKeyIsRefused(t *testing.T) {
	_, wire, _ := a3Wire(t)
	assertRefused(t, codecFor([]byte("another-key")), wire, "decoded under another key")
	assertRefused(t, codecFor(append(append([]byte(nil), a1Key...), 'x')), wire, "decoded under a key one byte longer")
}

func TestStateCodec_A3_SealedWithRawStateKeyIsRefused(t *testing.T) {
	// R1: the AEAD key is HMAC(state key, label), "a key used for nothing else".
	// A payload sealed with the state key itself (or with the HMAC of another
	// label) must not open.
	c := codecFor(a1Key)
	payload := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	rawKey := sha256.Sum256(a1Key) // a 32-byte key derived some other way
	for name, k := range map[string][]byte{
		"sha256(state key)": rawKey[:],
		"hmac other label": func() []byte {
			m := hmac.New(sha256.New, a1Key)
			m.Write([]byte("authplane oidc-state aead v2"))
			return m.Sum(nil)
		}(),
		"hmac of the label under the wrong key": func() []byte {
			m := hmac.New(sha256.New, []byte("x"))
			m.Write([]byte(aeadLabel))
			return m.Sum(nil)
		}(),
	} {
		w := base64.RawURLEncoding.EncodeToString(refSealRaw(t, k, 0x02, []byte{0x02}, nonceBytes(6), payload))
		assertRefused(t, c, w, "sealed under "+name)
	}
}

func TestStateCodec_A3_BadBase64AndEmptyInputAreRefused(t *testing.T) {
	c, wire, _ := a3Wire(t)
	cases := map[string]string{
		"empty":                  "",
		"not base64":             "not!valid!base64!",
		"padded":                 wire + strings.Repeat("=", (4-len(wire)%4)%4+4),
		"standard alphabet plus": strings.Replace(wire, "_", "/", 1) + "+",
		"whitespace suffix":      wire + " ",
		"newline suffix":         wire + "\n",
		"leading space":          " " + wire,
		"nul byte":               wire + "\x00",
		"single char":            "A",
	}
	for name, in := range cases {
		assertRefused(t, c, in, name)
	}
	if _, err := c.Decode(context.Background(), nil); err == nil {
		t.Error("Decode(nil) returned nil error")
	}
}

// Old signed-only form: every goldenWireEncoded literal (the pre-sealing
// output of the HMAC codec, signed with goldenKeyDefault) must be refused.
func TestStateCodec_A3_OldSignedOnlyFormIsRefused(t *testing.T) {
	if len(goldenWireEncoded) != len(goldenInputsDefault) || len(goldenWireEncoded) == 0 {
		t.Fatalf("goldenWireEncoded has %d entries, goldenInputsDefault %d", len(goldenWireEncoded), len(goldenInputsDefault))
	}
	c := codecFor(goldenKeyDefault)
	for i, old := range goldenWireEncoded {
		assertRefused(t, c, old, "old form golden["+strconv.Itoa(i)+"]")
	}
}

func TestStateCodec_A3_ErrorsLeakNoStateFields(t *testing.T) {
	// Nothing from a refused input is "returned or used": the error text must
	// not echo the (attacker-controlled) payload either.
	c := codecFor(goldenKeyDefault)
	_, err := c.Decode(context.Background(), []byte(goldenWireEncoded[0]))
	if err == nil {
		t.Fatal("old form accepted")
	}
	for _, leak := range []string{"dashboard", goldenWireEncoded[0]} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error %q echoes input content %q", err, leak)
		}
	}
}

func TestDecode_BadBase64_ReturnsError(t *testing.T) {
	codec := codecFor([]byte("test-key-anything-non-empty"))
	_, err := codec.Decode(context.Background(), []byte("not!valid!base64!"))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestStateCodec_ConfigError_Propagates(t *testing.T) {
	codec := static.NewStateCodec(stubKeyProvider{err: errKeyBoom})
	in := a1State()
	if _, err := codec.Encode(context.Background(), in); !errors.Is(err, errKeyBoom) {
		t.Fatalf("Encode: err = %v, want it to wrap the config error", err)
	}
	if _, err := codec.Decode(context.Background(), []byte(a1KnownAnswer)); !errors.Is(err, errKeyBoom) {
		t.Fatalf("Decode: err = %v, want it to wrap the config error", err)
	}
}

func TestStateCodec_EmptyKey_Errors(t *testing.T) {
	codec := static.NewStateCodec(stubKeyProvider{cfg: output.StateCodecConfig{Key: nil}})
	if _, err := codec.Encode(context.Background(), a1State()); err == nil {
		t.Fatal("Encode: expected empty-key error")
	}
	if _, err := codec.Decode(context.Background(), []byte(a1KnownAnswer)); err == nil {
		t.Fatal("Decode: expected empty-key error")
	}
}

var errKeyBoom = errors.New("key boom")

// goldenKeyDefault, goldenInputsDefault, hmacSHA256, base64URL are
// helpers used by the default-build test functions above. The same-named
// values in golden_gen_test.go are scoped to the regen build tag so the
// two files don't collide.
var goldenKeyDefault = []byte("state-codec-test-key-do-not-use-in-production")

type goldenInputDefault struct {
	redirect, nonce, verifier, browser string
	tsUnix                             int64
}

var goldenInputsDefault = []goldenInputDefault{
	{redirect: "/dashboard", nonce: "n1", verifier: "v1", browser: "b1", tsUnix: 1700000000},
	{redirect: "/", nonce: "n2", verifier: "v2", browser: "b2", tsUnix: 1700000060},
	{redirect: "/admin?x=1", nonce: "n3", verifier: "v3", browser: "b3", tsUnix: 1700000120},
	{redirect: "/path%20with%20space", nonce: "n4", verifier: "v4", browser: "b4", tsUnix: 1700000180},
	{redirect: "/x", nonce: "n5", verifier: "v5", browser: "b5", tsUnix: 1700000240},
}

// goldenWireEncoded holds the OLD signed-only wire form (pre-sealing). Since
// the sealed codec it is refused input for Decode (A3), never expected Encode output.
var goldenWireEncoded = []string{
	"L2Rhc2hib2FyZHxuMXx2MXxiMXwxNzAwMDAwMDAwfGhoNmh3Qks1TG9FZHBBMWk2cTI0Q2tGMWUzMkJvc01ISGZWQVJuYzR6X0E",
	"L3xuMnx2MnxiMnwxNzAwMDAwMDYwfDRWOWpUc25fcVZneHBDS2NIdXM4T25FZlVYV1ZIUVJzQzNVUWlUQVluUlE",
	"L2FkbWluP3g9MXxuM3x2M3xiM3wxNzAwMDAwMTIwfGRKblZhd2poX19aanRqSERaWldCWGl6clNPeTRCZW1UdVg2RzdfdVJXdzA",
	"L3BhdGglMjB3aXRoJTIwc3BhY2V8bjR8djR8YjR8MTcwMDAwMDE4MHw1X3JzMThSRVVldlczTmpRMlUzNTQzNXU5YVFVUTVzOFhGY19jMEZOQ3Vr",
	"L3h8bjV8djV8YjV8MTcwMDAwMDI0MHxHbnd3T1ROdEdqcjBOeHZodk85dlY2TGFWX281aE5Tb2VCU0RMVTEwWnFz",
}

func hmacSHA256(key, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return mac.Sum(nil)
}

func base64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

var _ = hmacSHA256
var _ = base64URL
