// Package webapi is the API of the core for the web containers (SPEC
// §20.2): the administrator panel and the user page reach the core only
// through it. The package authenticates the web containers by token, role
// and source network, creates and checks the sessions and their CSRF
// tokens, counts failed sign-ins apart from the LDAP limits, and asks for
// a fresh 2FA code before sensitive actions. The web containers keep no
// sessions and see neither the store nor the keys.
package webapi
