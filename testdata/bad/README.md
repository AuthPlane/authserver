# Bad corpus for plain OAuth 2.0 upstream login

Each file is the valid mock response of the Facebook sign-in e2e test (token
response and Graph `/me` body) with one mutation, generated once from those
bodies, plus the duplicate-member, trailing-data and lone-surrogate cases. Every file must make the sign-in fail with 401, and every file except
`duplicate-*` (a schema cannot see a repeated member name) must fail its
schema in `testdata/schema/` (`e2e/scenarios/oidc_oauth2_test.go`).
