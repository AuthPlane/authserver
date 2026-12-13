package static_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

// Adversarial probes of Decode (R3, abuse cases G4, G5, X3).
// Each builds a sealed input with the independent reference sealer, so the
// only thing under test is what Decode does after a successful open.

// G4/A3: a length prefix spelled non-minimally (0x81 0x00 for 1, etc.) is a
// second spelling of the same payload; Decode must refuse it.
func TestStateCodec_A3_Adv_NonMinimalUvarintRefused(t *testing.T) {
	c := codecFor(a1Key)
	var p []byte
	for i, f := range []string{a1Redirect, a1Nonce, a1Verifier, a1Browser} {
		if i == 2 { // verifier length (43) as a 2-byte non-minimal uvarint
			p = append(p, byte(len(f))|0x80, 0x00)
		} else {
			p = binary.AppendUvarint(p, uint64(len(f)))
		}
		p = append(p, f...)
	}
	p = binary.BigEndian.AppendUint64(p, uint64(a1TS))
	assertRefused(t, c, refSeal(t, a1Key, nonceBytes(40), p), "non-minimal uvarint for the verifier length")

	// Control: the minimal spelling of the same payload decodes.
	if _, err := c.Decode(context.Background(), []byte(refSeal(t, a1Key, nonceBytes(40), refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)))); err != nil {
		t.Fatalf("control: minimal payload refused: %v", err)
	}
}

// G4/A3: uvarint overflow (10th byte > 1) and lengths near 2^64 that would wrap
// an int conversion must be refused, never panic.
func TestStateCodec_A3_Adv_UvarintOverflowAndHugeLengthRefused(t *testing.T) {
	c := codecFor(a1Key)
	cases := map[string][]byte{
		"10-byte uvarint overflow":   append(bytes.Repeat([]byte{0xff}, 9), 0x02),
		"11-byte uvarint":            append(bytes.Repeat([]byte{0x80}, 10), 0x00),
		"length 2^64-1":              append(binary.AppendUvarint(nil, ^uint64(0)), bytes.Repeat([]byte{'x'}, 64)...),
		"length 2^63 (negative int)": append(binary.AppendUvarint(nil, 1<<63), bytes.Repeat([]byte{'x'}, 64)...),
		"length one past remaining": func() []byte {
			good := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
			p := binary.AppendUvarint(nil, uint64(len(good))) // claims to swallow everything plus one
			return append(p, good...)
		}(),
	}
	for name, p := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: Decode panicked: %v", name, r)
				}
			}()
			assertRefused(t, c, refSeal(t, a1Key, nonceBytes(41), p), name)
		}()
	}
}

// G4: a fifth field (repeat) appended before issued-at must not be absorbed.
func TestStateCodec_A3_Adv_RepeatedFieldRefused(t *testing.T) {
	c := codecFor(a1Key)
	var p []byte
	for _, f := range []string{a1Redirect, a1Nonce, a1Verifier, a1Browser, a1Browser} {
		p = binary.AppendUvarint(p, uint64(len(f)))
		p = append(p, f...)
	}
	p = binary.BigEndian.AppendUint64(p, uint64(a1TS))
	assertRefused(t, c, refSeal(t, a1Key, nonceBytes(42), p), "five length-prefixed fields")
}

// X3/A3: version byte and AAD swapped independently. Wire 0x02 sealed with
// AAD 0x01 (or no AAD), and wire 0x01 / 0x03 sealed with matching AAD, are all
// refused.
func TestStateCodec_A3_Adv_VersionAADSwapRefused(t *testing.T) {
	c := codecFor(a1Key)
	k := refAEADKey(a1Key)
	p := refPayload(a1Redirect, a1Nonce, a1Verifier, a1Browser, a1TS)
	cases := map[string][]byte{
		"wire 0x02, aad 0x01":   refSealRaw(t, k, 0x02, []byte{0x01}, nonceBytes(43), p),
		"wire 0x02, aad empty":  refSealRaw(t, k, 0x02, nil, nonceBytes(43), p),
		"wire 0x02, aad 0x0202": refSealRaw(t, k, 0x02, []byte{0x02, 0x02}, nonceBytes(43), p),
		"wire 0x01, aad 0x01":   refSealRaw(t, k, 0x01, []byte{0x01}, nonceBytes(43), p),
		"wire 0x03, aad 0x03":   refSealRaw(t, k, 0x03, []byte{0x03}, nonceBytes(43), p),
		"wire 0x01, aad 0x02":   refSealRaw(t, k, 0x01, []byte{0x02}, nonceBytes(43), p),
	}
	for name, raw := range cases {
		assertRefused(t, c, base64.RawURLEncoding.EncodeToString(raw), name)
	}
}

// AM2: base64 non-canonical spellings. The strict decoder skips CR/LF inside
// the text; the re-encode comparison must catch them anywhere, as well as the
// standard alphabet and padding.
func TestStateCodec_A4_Adv_NonCanonicalBase64Refused(t *testing.T) {
	c, wire, _ := a3Wire(t)
	mid := len(wire) / 2
	cases := map[string]string{
		"CR in middle":      wire[:mid] + "\r" + wire[mid:],
		"LF in middle":      wire[:mid] + "\n" + wire[mid:],
		"CRLF at start":     "\r\n" + wire,
		"std alphabet":      base64.StdEncoding.WithPadding(base64.NoPadding).EncodeToString(mustDecodeB64(t, wire)),
		"url padded":        base64.URLEncoding.EncodeToString(mustDecodeB64(t, wire)),
		"tab in middle":     wire[:mid] + "\t" + wire[mid:],
		"percent-escaped _": string(bytes.ReplaceAll([]byte(wire), []byte("_"), []byte("%5F"))),
	}
	for name, in := range cases {
		if in == wire {
			continue // the variant happened to be identical (no '_' or '/' present)
		}
		assertRefused(t, c, in, name)
	}
}

// A3: minimum-length wire (version + nonce + tag, empty ciphertext) under the
// right key opens to an empty payload and must be refused, as must every
// length below it.
func TestStateCodec_A3_Adv_ShortAndEmptyCiphertextRefused(t *testing.T) {
	c := codecFor(a1Key)
	full := refSealRaw(t, refAEADKey(a1Key), 0x02, []byte{0x02}, nonceBytes(44), nil) // 29 bytes, opens to ""
	if len(full) != 29 {
		t.Fatalf("expected 29 bytes, got %d", len(full))
	}
	for n := 0; n <= len(full); n++ {
		assertRefused(t, c, base64.RawURLEncoding.EncodeToString(full[:n]), "len "+string(rune('0'+n/10))+string(rune('0'+n%10)))
	}
}
