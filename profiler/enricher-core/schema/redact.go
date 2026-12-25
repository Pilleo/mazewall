package schema

import "strings"

// RedactArgv masks credential values in opt-in execve argument lists.
func RedactArgv(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	redactNext := false
	for i, arg := range args {
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		low := strings.ToLower(arg)
		if strings.HasPrefix(low, "bearer ") {
			out[i] = "Bearer [REDACTED]"
			continue
		}
		if redactedURL, ok := redactURLCredentials(arg); ok {
			out[i] = redactedURL
			continue
		}
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			key := strings.ToLower(arg[:eq])
			if isSensitiveKey(key) {
				out[i] = arg[:eq+1] + "[REDACTED]"
				continue
			}
		}
		if strings.HasPrefix(arg, "-") && isSensitiveKey(low) {
			out[i] = arg
			redactNext = true
			continue
		}
		out[i] = arg
	}
	return out
}

func isSensitiveKey(key string) bool {
	for _, tok := range []string{"password", "passwd", "secret", "token", "apikey", "api_key", "api-key", "credential", "private_key", "pass"} {
		if strings.Contains(key, tok) {
			return true
		}
	}
	return false
}

func redactURLCredentials(arg string) (string, bool) {
	schemeIdx := strings.Index(arg, "://")
	if schemeIdx < 0 {
		return "", false
	}
	rest := arg[schemeIdx+3:]
	atIdx := strings.IndexByte(rest, '@')
	if atIdx <= 0 {
		return "", false
	}
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx >= 0 && atIdx > slashIdx {
		return "", false
	}
	creds := rest[:atIdx]
	colonIdx := strings.IndexByte(creds, ':')
	if colonIdx < 0 {
		return "", false
	}
	return arg[:schemeIdx+3] + creds[:colonIdx+1] + "[REDACTED]" + rest[atIdx:], true
}
