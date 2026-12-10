// Package web is the common part of the web containers (SPEC §20): the
// configuration of aldap-web, its HTTP server with the limits, the trust
// in reverse proxies, the security headers, the checks of Host and Origin
// and the cookies. The pages live in the packages below it: ui (styles,
// translations, the page frame), admin (the administrator panel) and
// portal (the user page). A web container reaches the service only
// through package core and holds no store and no keys.
package web
