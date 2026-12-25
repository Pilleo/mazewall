package schema

import (
	"path"
	"strings"
)

const (
	// DefaultEphemeralPortMin marks the lower bound of dynamic ephemeral ports eligible for peer collapse.
	DefaultEphemeralPortMin uint16 = 32768
	// DefaultLoopbackEphemeralThreshold is the distinct ephemeral-port threshold per loopback peer.
	DefaultLoopbackEphemeralThreshold = 4
	// DefaultRemoteEphemeralThreshold is the distinct ephemeral-port threshold per remote peer.
	DefaultRemoteEphemeralThreshold = 16
)

var protectedPrefixes = []string{
	"/etc",
	"/proc/self",
	"/var/run/secrets",
	"/bin",
	"/usr/bin",
	"/sbin",
	"/usr/sbin",
	"/lib",
	"/usr/lib",
}

// IsProtectedPrefix reports whether cleanPath sits at or beneath a protected system/secret prefix.
func IsProtectedPrefix(p string) bool {
	cleaned := path.Clean(p)
	for _, prefix := range protectedPrefixes {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true
		}
	}
	return false
}

// CollapseDeepestDynamicSegment collapses the deepest non-wildcard segment of a normalized path
// outside protected prefixes into `*`. Returns false if the path is protected or already minimal.
func CollapseDeepestDynamicSegment(normPath string) (string, bool) {
	if normPath == "" || normPath == "/" || strings.HasPrefix(normPath, "relative:") {
		return normPath, false
	}
	cleaned := path.Clean(normPath)
	if IsProtectedPrefix(cleaned) {
		return cleaned, false
	}
	segs := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	if len(segs) <= 1 {
		return cleaned, false
	}
	for i := len(segs) - 1; i >= 1; i-- {
		if segs[i] != "*" && segs[i] != "" {
			segs[i] = "*"
			candidate := "/" + strings.Join(segs[:i+1], "/")
			if IsProtectedPrefix(candidate) {
				return cleaned, false
			}
			return candidate, true
		}
	}
	return cleaned, false
}
