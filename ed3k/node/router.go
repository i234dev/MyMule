package node

import "errors"

// ErrRouterUnsupported reports Config.Router in a build that cannot be a
// conforming ROUTER: a ROUTER must store and check every version-1 record
// kind, extensions' included (§10.3, review K20), and kad/ stores only
// SOURCE, KEYWORD and NOTE. Build with the tag ed3k_router to try it anyway.
var ErrRouterUnsupported = errors.New("ed3k: ROUTER not supported by this build (needs every v1 record kind, §10.3)")

// routerAllowed is set by the ed3k_router build tag; tests may set it.
var routerAllowed = routerBuild
