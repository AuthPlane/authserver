package oidc

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/ports/output"
)

// Plain OAuth 2.0 upstream login (oidc.protocol: oauth2), for providers such
// as Facebook Login that issue no ID token: the code is exchanged at the
// configured token endpoint and the user is read from a JSON userinfo
// endpoint with the access token. No discovery document or JWKS is fetched.
//
// The access token is used for that one userinfo request and is never stored,
// logged, traced or placed in a URL.

const (
	protocolOAuth2 = "oauth2"

	authMethodPost = "client_secret_post"

	// maxUpstreamBody bounds the token and userinfo responses. A longer body
	// is refused, never truncated.
	maxUpstreamBody = 1 << 20
)

func isOAuth2(cfg output.OIDCConfig) bool { return cfg.Protocol == protocolOAuth2 }

// IssuerLabel is the display label for the upstream in logs and audit: the
// configured issuer, or under oauth2 with no issuer the scheme and host of the
// authorization endpoint.
func IssuerLabel(cfg output.OIDCConfig) string {
	if cfg.Issuer != "" || !isOAuth2(cfg) {
		return cfg.Issuer
	}
	u, err := url.Parse(cfg.AuthorizationEndpoint)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func claimName(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// authorizationURL builds the oauth2 authorization request: the configured
// endpoint keeps its own query, and the parameters AuthPlane sets replace any
// of the same name. No nonce, connector_id or groups scope is sent.
func authorizationURL(cfg output.OIDCConfig, state, codeChallenge string) (string, error) {
	u, err := url.Parse(cfg.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse oidc.authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", cfg.RedirectURI)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Del("scope")
	if len(cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	for _, k := range []string{"nonce", "connector_id"} {
		q.Del(k)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// exchangeOAuth2 exchanges the code at the token endpoint, then reads the user
// from the userinfo endpoint. Any id_token in the token response is ignored.
func (p *Provider) exchangeOAuth2(ctx context.Context, cfg output.OIDCConfig, code, codeVerifier string) (*output.OIDCTokenResult, error) {
	tok, err := p.exchangeCode(ctx, cfg.TokenEndpoint, cfg, code, codeVerifier)
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	info, err := p.userinfoRequest(ctx, cfg, tok.AccessToken)
	if err != nil {
		return nil, err
	}
	return &output.OIDCTokenResult{
		Subject: info.Subject,
		Email:   info.Email,
		Name:    info.Name,
		Issuer:  IssuerLabel(cfg),
	}, nil
}

// parseOAuth2TokenResponse checks an RFC 6749 §5.1 token response: one JSON
// object with a non-empty string access_token and token_type "bearer"
// (case-insensitive, §7.1).
func parseOAuth2TokenResponse(body []byte) (*tokenResponse, error) {
	members, err := decodeObject(body, "")
	if err != nil {
		return nil, fmt.Errorf("parse token response: %w", err)
	}
	var at, tt string
	if raw, ok := members["access_token"]; !ok || json.Unmarshal(raw, &at) != nil || at == "" {
		return nil, errors.New("token response has no usable access_token")
	}
	if raw, ok := members["token_type"]; !ok || json.Unmarshal(raw, &tt) != nil || !strings.EqualFold(tt, "bearer") {
		return nil, errors.New("token response token_type is not bearer")
	}
	return &tokenResponse{AccessToken: at}, nil
}

// userinfoRequest sends GET userinfo_endpoint with the access token as a
// Bearer header (plus appsecret_proof when configured) and maps the body.
func (p *Provider) userinfoRequest(ctx context.Context, cfg output.OIDCConfig, accessToken string) (*output.OIDCUserInfo, error) {
	ctx, span := p.tracer.Start(ctx, "OIDC.userinfo")
	defer span.End()

	fail := func(err error) (*output.OIDCUserInfo, error) {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	u, err := url.Parse(cfg.UserinfoEndpoint)
	if err != nil {
		return fail(errors.New("parse oidc.userinfo_endpoint"))
	}
	if cfg.UserinfoAppsecretProof {
		secret, serr := p.secretResolver.Resolve(ctx, output.GetSecretSourceForOIDC(cfg))
		if serr != nil || secret == "" {
			return fail(errors.New("resolve oidc client secret for appsecret_proof"))
		}
		q := u.Query()
		q.Set("appsecret_proof", AppsecretProof(secret, accessToken))
		u.RawQuery = q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return fail(errors.New("build userinfo request"))
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		p.logTransportError(ctx, "userinfo", err)
		return fail(errors.Join(domain.ErrOIDCUnavailable, fmt.Errorf("userinfo request: %w", redactURLError(err))))
	}
	defer func() { _ = resp.Body.Close() }()
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))

	if resp.StatusCode != http.StatusOK {
		p.logger.WarnContext(ctx, "OIDC userinfo endpoint error", "status", resp.StatusCode)
		statusErr := fmt.Errorf("userinfo returned status %d", resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return fail(errors.Join(domain.ErrOIDCUnavailable, statusErr))
		}
		return fail(statusErr)
	}
	body, err := readLimited(resp.Body)
	if err != nil {
		return fail(fmt.Errorf("read userinfo body: %w", err))
	}

	info, err := mapUserinfo(body, cfg)
	if err != nil {
		return fail(err)
	}
	return info, nil
}

// AppsecretProof is Facebook's appsecret_proof: lowercase hex of
// HMAC-SHA256(key = client secret, message = access token).
func AppsecretProof(clientSecret, accessToken string) string {
	m := hmac.New(sha256.New, []byte(clientSecret))
	m.Write([]byte(accessToken))
	return hex.EncodeToString(m.Sum(nil))
}

// mapUserinfo reads the identity from a userinfo body: exactly one JSON
// object, members matched by exact name, the subject member present once as a
// non-empty string or a digits-only number (kept as that digit string).
func mapUserinfo(body []byte, cfg output.OIDCConfig) (*output.OIDCUserInfo, error) {
	subjectMember := claimName(cfg.ClaimSubject, "sub")
	members, err := decodeObject(body, subjectMember)
	if err != nil {
		return nil, fmt.Errorf("parse userinfo response: %w", err)
	}
	sub, err := subjectValue(members[subjectMember])
	if err != nil {
		return nil, fmt.Errorf("userinfo member %q: %w", subjectMember, err)
	}
	return &output.OIDCUserInfo{
		Subject: sub,
		Email:   stringMember(members, claimName(cfg.ClaimEmail, "email"), maxEmailLen),
		Name:    stringMember(members, claimName(cfg.ClaimName, "name"), maxNameLen),
	}, nil
}

// decodeObject decodes body as exactly one JSON object (trailing data
// refused) into its top-level members. When unique is non-empty, a body in
// which that member name appears more than once (after unescaping) is refused.
func decodeObject(body []byte, unique string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	members := map[string]json.RawMessage{}
	seen := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, errors.New("malformed object")
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errors.New("malformed object")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errors.New("malformed object")
		}
		if unique != "" && key == unique {
			seen++
			if seen > 1 {
				return nil, fmt.Errorf("member %q appears more than once", unique)
			}
		}
		members[key] = v
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, errors.New("malformed object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the object")
	}
	return members, nil
}

// subjectValue accepts a non-empty JSON string (valid UTF-8, no replacement
// character after decoding) or a JSON number of decimal digits only.
func subjectValue(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", errors.New("missing")
	}
	switch {
	case raw[0] == '"':
		if !utf8.Valid(raw) {
			return "", errors.New("not valid UTF-8")
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", errors.New("not a string")
		}
		if s == "" {
			return "", errors.New("empty")
		}
		if strings.ContainsRune(s, utf8.RuneError) || hasControl(s) {
			return "", errors.New("holds an invalid character")
		}
		if len(s) > maxSubjectLen {
			return "", errors.New("longer than 255 bytes")
		}
		return s, nil
	case raw[0] >= '0' && raw[0] <= '9':
		for _, c := range raw {
			if c < '0' || c > '9' {
				return "", errors.New("number is not a whole non-negative integer")
			}
		}
		if len(raw) > maxSubjectLen {
			return "", errors.New("longer than 255 bytes")
		}
		return string(raw), nil
	default:
		return "", errors.New("not a string or an integer")
	}
}

// Bounds on what an upstream may assert. A subject past the limit or with a
// control character fails the sign-in; an email or name that breaks the
// bounds is ignored.
const (
	maxSubjectLen = 255
	maxEmailLen   = 320
	maxNameLen    = 256
)

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// stringMember returns the member when it is a JSON string within max bytes
// with no control or invalid character, and "" otherwise.
func stringMember(members map[string]json.RawMessage, name string, maxLen int) string {
	raw, ok := members[name]
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	if len(s) > maxLen || hasControl(s) || strings.ContainsRune(s, utf8.RuneError) {
		return ""
	}
	return s
}

// errBodyTooLarge marks a response body past maxUpstreamBody.
var errBodyTooLarge = errors.New("response body exceeds 1 MiB")

// readLimited reads at most maxUpstreamBody bytes and refuses a longer body
// with errBodyTooLarge. A read failure (the connection broke) is tagged
// domain.ErrOIDCUnavailable.
func readLimited(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxUpstreamBody+1))
	if err != nil {
		return nil, errors.Join(domain.ErrOIDCUnavailable, fmt.Errorf("read body: %w", redactURLError(err)))
	}
	if len(body) > maxUpstreamBody {
		return nil, errBodyTooLarge
	}
	return body, nil
}

// redactURLError drops the query from the URL a *url.Error carries, so a
// userinfo query (fields, appsecret_proof) never reaches logs or spans.
func redactURLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	clean := ue.URL
	if u, perr := url.Parse(ue.URL); perr == nil {
		u.RawQuery, u.Fragment = "", ""
		clean = u.String()
	} else if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = clean[:i]
	}
	return &url.Error{Op: ue.Op, URL: clean, Err: ue.Err}
}

// logTransportError logs a failed upstream request. A refusal by the SSRF
// guard says so, since it usually means the endpoint resolves to a private
// address.
func (p *Provider) logTransportError(ctx context.Context, call string, err error) {
	msg := redactURLError(err).Error()
	if strings.Contains(msg, "ssrf: blocked") {
		p.logger.ErrorContext(ctx, "OIDC upstream request refused: the endpoint resolves to a private or reserved address",
			"call", call, "error", msg)
		return
	}
	p.logger.ErrorContext(ctx, "OIDC upstream request failed", "call", call, "error", msg)
}
