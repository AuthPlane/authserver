// Package resource contains domain types for the unified Resource registry
// and its companion shapes.
package resource

// Scope is a permission advertised by a resource. Name is the scope string
// (e.g. "tools/query_database"); Description is the human-readable label
// shown on consent screens and in Protected Resource Metadata. Upstream is
// the wire-format scope at the upstream provider used only by Broker-backed
// resources; it is empty for Mint-backed resources.
type Scope struct {
	Name        string
	Description string
	Upstream    string
}

// UpstreamName is the scope string a Broker resource uses with its upstream
// provider: Upstream when set, otherwise Name, which is then already the
// upstream's own scope string. The connect request, the vend request and the
// AS's vend-time check against the user's grant all use it, so a scope is
// requested and checked under the same string.
func (s Scope) UpstreamName() string {
	if s.Upstream != "" {
		return s.Upstream
	}
	return s.Name
}
