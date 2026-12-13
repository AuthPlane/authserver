// api/public/state_codec_test_helpers_test.go
//go:build integration

package public_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/ports/output"
)

// staticDCRModeForTest is an integration-test-local implementation of
// output.DCRModeProvider that returns fixed values for every call. It avoids
// importing internal/adapters/static from integration tests, which would
// violate Gate 0 (the one-way ratchet that forbids new internal/ imports in
// integration tests).
type staticDCRModeForTest struct {
	Mode              string
	ApprovedRedirects []string
}

func (p staticDCRModeForTest) Get(context.Context) (output.DCRMode, error) {
	return output.DCRMode{Mode: p.Mode, ApprovedRedirects: p.ApprovedRedirects}, nil
}

func (staticDCRModeForTest) Set(context.Context, output.DCRMode) error { return nil }

// staticStateCodecForTest mirrors static.StateCodec (AES-256-GCM sealed
// state) inline. Gate 0 forbids integration tests
// (//go:build integration) from importing internal/adapters/static, so this
// helper replicates the algorithm; TestStaticStateCodecForTest_DecodesKnownAnswer
// keeps the two in step. rand is the GCM nonce source; nil means crypto/rand.
type staticStateCodecForTest struct {
	key  []byte
	rand io.Reader
}

const (
	testStateVersion   byte = 0x02
	testStateAEADLabel      = "authplane oidc-state aead v1"
)

func newStateCodecForTest(key []byte) *staticStateCodecForTest {
	return &staticStateCodecForTest{key: append([]byte(nil), key...)}
}

func (c *staticStateCodecForTest) aead() (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(testStateAEADLabel))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (c *staticStateCodecForTest) Encode(_ context.Context, s output.State) ([]byte, error) {
	if s.Nonce == "" || s.Verifier == "" || s.BrowserNonce == "" || s.IssuedAt.Unix() <= 0 {
		return nil, errors.New("empty field or issued-at")
	}
	aead, err := c.aead()
	if err != nil {
		return nil, err
	}
	var payload []byte
	for _, f := range []string{s.Redirect, s.Nonce, s.Verifier, s.BrowserNonce} {
		payload = binary.AppendUvarint(payload, uint64(len(f)))
		payload = append(payload, f...)
	}
	payload = binary.BigEndian.AppendUint64(payload, uint64(s.IssuedAt.Unix())) //nolint:gosec // test helper; callers pass positive times
	out := make([]byte, 1+aead.NonceSize())
	out[0] = testStateVersion
	r := c.rand
	if r == nil {
		r = cryptorand.Reader
	}
	if _, err := io.ReadFull(r, out[1:]); err != nil {
		return nil, err
	}
	out = aead.Seal(out, out[1:], payload, []byte{testStateVersion})
	return []byte(base64.RawURLEncoding.EncodeToString(out)), nil
}

func (c *staticStateCodecForTest) Decode(_ context.Context, b []byte) (output.State, error) {
	aead, err := c.aead()
	if err != nil {
		return output.State{}, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b))
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != string(b) {
		return output.State{}, errors.New("bad base64url")
	}
	n := aead.NonceSize()
	if len(raw) < 1+n+aead.Overhead() || raw[0] != testStateVersion {
		return output.State{}, errors.New("bad version or length")
	}
	payload, err := aead.Open(nil, raw[1:1+n], raw[1+n:], []byte{testStateVersion})
	if err != nil {
		return output.State{}, fmt.Errorf("open: %w", err)
	}
	var fields [4]string
	for i := range fields {
		l, used := binary.Uvarint(payload)
		if used <= 0 || used != len(binary.AppendUvarint(nil, l)) || l > uint64(len(payload)-used) {
			return output.State{}, errors.New("bad payload")
		}
		payload = payload[used:]
		fields[i] = string(payload[:l])
		payload = payload[l:]
	}
	if len(payload) != 8 {
		return output.State{}, errors.New("bad issued-at")
	}
	ts := int64(binary.BigEndian.Uint64(payload)) //nolint:gosec // two's-complement read
	if ts <= 0 || fields[1] == "" || fields[2] == "" || fields[3] == "" {
		return output.State{}, errors.New("empty field or issued-at")
	}
	return output.State{
		Redirect:     fields[0],
		Nonce:        fields[1],
		Verifier:     fields[2],
		BrowserNonce: fields[3],
		IssuedAt:     time.Unix(ts, 0).UTC(),
	}, nil
}

// TestStaticStateCodecForTest_DecodesKnownAnswer guards against drift between
// this hand-rolled helper and the production static.StateCodec. Gate 0
// forbids importing internal/adapters/static here, so both are pinned to the
// same known-answer vector: a1KnownAnswer in
// internal/adapters/static/state_codec_test.go, sealed with a fixed key and
// the nonce bytes 0x00..0x0b. If the production format changes, that test
// fails; if this helper drifts from it, this one does.
func TestStaticStateCodecForTest_DecodesKnownAnswer(t *testing.T) {
	// key, state and wire mirror a1Key, a1State() and a1KnownAnswer.
	const (
		key  = "state-codec-test-key-do-not-use-in-production"
		wire = "AgABAgMEBQYHCAkKC5Vchr_vgL8OuM6wtvBLdH-HjiBB--W20DTK6fkmWm_fQ5iybyCd3V8WX99_LHA36GiAZTR6PTdu4hHdx9diGu5S1FqNg7nx6NnT5oCkxruRgTls8QVnupxGnlZGOGSbYM5BFQN0Obn3Chmu_220jL6Ssrn5fcp-pMYvqg4j7YcZ0PS4uHf-ObnehqgWq0EqRjJgyp7V0ys"
	)
	want := output.State{
		Redirect:     "/dashboard?tab=1",
		Nonce:        "0123456789abcdef0123456789abcdef",
		Verifier:     "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		BrowserNonce: "fedcba9876543210fedcba9876543210",
		IssuedAt:     time.Unix(1700000000, 0).UTC(),
	}
	codec := newStateCodecForTest([]byte(key))
	got, err := codec.Decode(context.Background(), []byte(wire))
	if err != nil {
		t.Fatalf("helper cannot decode the production known answer: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("known answer decoded to %+v, want %+v", got, want)
	}
	codec.rand = bytes.NewReader([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	enc, err := codec.Encode(context.Background(), want)
	if err != nil {
		t.Fatalf("helper encode: %v", err)
	}
	if string(enc) != wire {
		t.Errorf("helper wire drifted from the production known answer:\n want %s\n got  %s", wire, enc)
	}
}
