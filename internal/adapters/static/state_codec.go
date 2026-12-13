// internal/adapters/static/state_codec.go
package static

import (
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
	"time"

	"github.com/authplane/authserver/internal/ports/output"
)

// Compile-time conformance: StateCodec satisfies output.StateCodec.
var _ output.StateCodec = (*StateCodec)(nil)

const (
	// stateVersion is the wire version byte. It is also the AEAD's associated
	// data, so a payload sealed under another version never opens.
	stateVersion byte = 0x02
	// stateAEADLabel derives the AEAD key from the configured state key. The
	// derived key is used for nothing else.
	stateAEADLabel = "authplane oidc-state aead v1"
	stateNonceLen  = 12 // 96-bit GCM nonce
	stateTagLen    = 16 // GCM tag
	stateFields    = 4  // redirect, nonce, verifier, browser nonce
)

// errInvalidState is the single error Decode returns for any input it did
// not produce, so callers cannot tell why a state was refused.
var errInvalidState = errors.New("state codec: invalid state")

// StateCodec seals the upstream sign-in state with AES-256-GCM so
// that neither the PKCE verifier nor the browser-binding value is readable in
// the authorize or callback URL. The wire form is
//
//	base64url(0x02 || nonce(12) || GCM-Seal(key, nonce, payload, aad=0x02))
//
// with key = HMAC-SHA256(state key, "authplane oidc-state aead v1") and
//
//	payload = uvarint(len) redirect || uvarint(len) nonce ||
//	          uvarint(len) verifier || uvarint(len) browserNonce ||
//	          int64-big-endian(issuedAt Unix seconds)
//
// Every byte string round-trips exactly. state.Extra is ignored on Encode and
// always nil on Decode.
type StateCodec struct {
	config output.StateCodecConfigProvider
	// rand is the source of the per-call GCM nonce; nil means crypto/rand.
	rand io.Reader
}

// NewStateCodec returns a codec that resolves its key per call from config.
func NewStateCodec(config output.StateCodecConfigProvider) *StateCodec {
	return &StateCodec{config: config}
}

// Encode seals s. It refuses what Decode would refuse: an empty verifier,
// nonce or browser nonce, or an issued-at at or before the Unix epoch.
func (c *StateCodec) Encode(ctx context.Context, s output.State) ([]byte, error) {
	if err := checkState(s.Nonce, s.Verifier, s.BrowserNonce, s.IssuedAt.Unix()); err != nil {
		return nil, fmt.Errorf("state codec: encode: %w", err)
	}
	aead, err := c.aead(ctx)
	if err != nil {
		return nil, err
	}

	payload := make([]byte, 0, len(s.Redirect)+len(s.Nonce)+len(s.Verifier)+len(s.BrowserNonce)+4*binary.MaxVarintLen64+8)
	for _, f := range [stateFields]string{s.Redirect, s.Nonce, s.Verifier, s.BrowserNonce} {
		payload = binary.AppendUvarint(payload, uint64(len(f)))
		payload = append(payload, f...)
	}
	payload = binary.BigEndian.AppendUint64(payload, uint64(s.IssuedAt.Unix())) //nolint:gosec // G115: checkState refused a non-positive issued-at

	out := make([]byte, 1+stateNonceLen, 1+stateNonceLen+len(payload)+stateTagLen)
	out[0] = stateVersion
	r := c.rand
	if r == nil {
		r = cryptorand.Reader
	}
	if _, err := io.ReadFull(r, out[1:1+stateNonceLen]); err != nil {
		return nil, fmt.Errorf("state codec: nonce: %w", err)
	}
	out = aead.Seal(out, out[1:1+stateNonceLen], payload, []byte{stateVersion})

	wire := make([]byte, base64.RawURLEncoding.EncodedLen(len(out)))
	base64.RawURLEncoding.Encode(wire, out)
	return wire, nil
}

// Decode opens a state Encode produced. Any other input (bad or
// non-canonical base64url, another version, a short input, tampering, another
// key, a malformed payload, trailing bytes, empty fields, a non-positive
// issued-at, or the older signed-only form) is an error and a zero State.
func (c *StateCodec) Decode(ctx context.Context, b []byte) (output.State, error) {
	aead, err := c.aead(ctx)
	if err != nil {
		return output.State{}, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b))
	// The decoder skips \r and \n even in strict mode; re-encoding rejects
	// them and any other non-canonical spelling.
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != string(b) {
		return output.State{}, errInvalidState
	}
	if len(raw) < 1+stateNonceLen+stateTagLen || raw[0] != stateVersion {
		return output.State{}, errInvalidState
	}
	payload, err := aead.Open(nil, raw[1:1+stateNonceLen], raw[1+stateNonceLen:], []byte{stateVersion})
	if err != nil {
		return output.State{}, errInvalidState
	}

	var fields [stateFields]string
	rest := payload
	for i := range fields {
		n, used := binary.Uvarint(rest)
		if used <= 0 || used != len(binary.AppendUvarint(nil, n)) { // overflow, truncated or non-minimal
			return output.State{}, errInvalidState
		}
		rest = rest[used:]
		if n > uint64(len(rest)) {
			return output.State{}, errInvalidState
		}
		fields[i] = string(rest[:n])
		rest = rest[n:]
	}
	if len(rest) != 8 {
		return output.State{}, errInvalidState
	}
	ts := int64(binary.BigEndian.Uint64(rest)) //nolint:gosec // G115: a two's-complement read; checkState refuses a non-positive value
	if err := checkState(fields[1], fields[2], fields[3], ts); err != nil {
		return output.State{}, errInvalidState
	}
	return output.State{
		Redirect:     fields[0],
		Nonce:        fields[1],
		Verifier:     fields[2],
		BrowserNonce: fields[3],
		IssuedAt:     time.Unix(ts, 0).UTC(),
	}, nil
}

func checkState(nonce, verifier, browserNonce string, issuedAt int64) error {
	switch {
	case nonce == "":
		return errors.New("empty nonce")
	case verifier == "":
		return errors.New("empty verifier")
	case browserNonce == "":
		return errors.New("empty browser nonce")
	case issuedAt <= 0:
		return errors.New("issued-at not after the Unix epoch")
	}
	return nil
}

// aead resolves the per-call state key, refusing an empty one, and derives
// the AES-256-GCM instance from it.
func (c *StateCodec) aead(ctx context.Context) (cipher.AEAD, error) {
	cfg, err := c.config.Config(ctx)
	if err != nil {
		return nil, fmt.Errorf("state codec: resolve config: %w", err)
	}
	if len(cfg.Key) == 0 {
		return nil, fmt.Errorf("state codec: empty key")
	}
	mac := hmac.New(sha256.New, cfg.Key)
	mac.Write([]byte(stateAEADLabel))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("state codec: cipher: %w", err)
	}
	return cipher.NewGCM(block)
}
