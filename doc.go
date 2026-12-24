// Package alderson is a Caddy v2 HTTP middleware that integrates Caddy with
// aldersond, the self-hosted Alderson streaming security classifier.
//
// The module ID is http.handlers.alderson and the Caddyfile directive is
// "alderson". Shadow mode (the default) scores request telemetry
// asynchronously. Enforce mode calls aldersond's HTTP external authorization
// endpoint before the rest of the handler chain.
package alderson
