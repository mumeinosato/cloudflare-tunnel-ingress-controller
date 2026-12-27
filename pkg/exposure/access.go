package exposure

// AccessRequirement declares that a hostname must be protected by Cloudflare Access.
//
// It is separate from Exposure on purpose: an ingress which could not be resolved to exposures
// (e.g. its service is missing) still requires its hostnames to stay protected.
type AccessRequirement struct {
	// Hostname is the domain name to protect, eg. hello.strrl.dev
	Hostname string
	// PolicyNames are the names of the reusable Access policies to attach, in order of precedence.
	PolicyNames []string
}
