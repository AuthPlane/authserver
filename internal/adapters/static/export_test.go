package static

import "io"

// SetRandForTest replaces the entropy source Encode draws its 96-bit AEAD
// nonce from (R1). The implementer adds an unexported `rand io.Reader`
// field to StateCodec, defaulting to crypto/rand.Reader when unset, and this
// hook assigns it. There is deliberately no package-level variable.
func SetRandForTest(c *StateCodec, r io.Reader) { c.rand = r }
