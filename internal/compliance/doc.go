// Package compliance implements deterministic, server-side policy gates for
// Turkish commercial messaging. It deliberately keeps legal hard gates outside
// runtime feature flags: an unknown jurisdiction or unavailable consent source
// cannot silently become an allow decision.
package compliance
