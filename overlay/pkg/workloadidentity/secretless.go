// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"regexp"
	"strings"
)

var prefixPattern = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*-$`)

// NoSecret is a lock marker, never a password or a password hash. An empty
// field would make Harbor interpret the record as a legacy robot.
const NoSecret = "!federated-only"

// SecretlessCreation is checked with the short account name before Harbor adds
// the project and robot prefixes. Only project robots can use federation.
func (v *Verifier) SecretlessCreation(project bool, shortName string) bool {
	return project && v != nil && v.config.SecretlessPrefix != "" &&
		strings.HasPrefix(shortName, v.config.SecretlessPrefix)
}

// StaticBlocked covers both the configured name and the immutable account ID,
// so changes to Harbor's deployment-wide prefix cannot bypass a binding.
// A marker survives config changes and protects against later secret issuance.
func (v *Verifier) StaticBlocked(id int64, name, stored string) bool {
	return stored == NoSecret || v != nil && (v.blockedByID[id] || v.blockedByName[name])
}
