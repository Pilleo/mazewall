package aggregate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"io.mazewall/jvm-enricher/internal/otelwire"
	"io.mazewall/jvm-enricher/internal/schema"
)

const atFDCWD int32 = -100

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

var (
	uuidSegRe    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hexTokenRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{12,}\b`)
	longNumSegRe = regexp.MustCompile(`^[0-9]{5,}$`)
	proxyFrameRe = regexp.MustCompile(`jdk\.proxy\d+\.\$Proxy\d+`)
	lambdaRe     = regexp.MustCompile(`\$\$Lambda(?:\$\d+)?/0x[0-9a-fA-F]+`)
)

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

// NormalizePath normalizes volatile tokens outside protected prefixes while keeping
// non-AT_FDCWD relative paths explicitly marked `relative:`.
func NormalizePath(raw string, dirFD int32) string {
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		cleanedRel := strings.TrimPrefix(path.Clean("/"+raw), "/")
		cleanedRel = normalizeRelativeSegments(cleanedRel)
		if dirFD != atFDCWD {
			return "relative:" + cleanedRel
		}
		return cleanedRel
	}
	cleaned := path.Clean(raw)
	if IsProtectedPrefix(cleaned) {
		return cleaned
	}
	segs := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	if len(segs) >= 2 && segs[0] == "proc" && isAllDigits(segs[1]) {
		segs[1] = "<num>"
		if len(segs) >= 4 && segs[2] == "task" && isAllDigits(segs[3]) {
			segs[3] = "<num>"
		}
	}
	for i, seg := range segs {
		segs[i] = normalizeSegment(seg)
	}
	return "/" + strings.Join(segs, "/")
}

func normalizeRelativeSegments(rel string) string {
	if rel == "" {
		return ""
	}
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		segs[i] = normalizeSegment(seg)
	}
	return strings.Join(segs, "/")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeSegment(seg string) string {
	if seg == "" || seg == "." || seg == ".." || seg == "*" {
		return seg
	}
	if uuidSegRe.MatchString(seg) {
		seg = uuidSegRe.ReplaceAllString(seg, "<uuid>")
	}
	if longNumSegRe.MatchString(seg) {
		return "<num>"
	}
	if hexTokenRe.MatchString(seg) {
		seg = hexTokenRe.ReplaceAllString(seg, "<hex>")
	}
	return seg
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

// DecodeOpenFlags decodes Linux x86-64 O_* bitmasks into sorted canonical flag names.
func DecodeOpenFlags(flags uint64) []string {
	var out []string
	switch flags & 0x3 {
	case 0:
		out = append(out, "O_RDONLY")
	case 1:
		out = append(out, "O_WRONLY")
	case 2:
		out = append(out, "O_RDWR")
	}
	remaining := flags &^ uint64(0x3)
	bitFlags := []struct {
		mask uint64
		name string
	}{
		// Compound flags first so matching strips component bits cleanly.
		{0x410000, "O_TMPFILE"},
		{0x101000, "O_SYNC"},
		{0x40, "O_CREAT"},
		{0x80, "O_EXCL"},
		{0x100, "O_NOCTTY"},
		{0x200, "O_TRUNC"},
		{0x400, "O_APPEND"},
		{0x800, "O_NONBLOCK"},
		{0x1000, "O_DSYNC"},
		{0x2000, "O_ASYNC"},
		{0x4000, "O_DIRECT"},
		{0x8000, "O_LARGEFILE"},
		{0x10000, "O_DIRECTORY"},
		{0x20000, "O_NOFOLLOW"},
		{0x40000, "O_NOATIME"},
		{0x80000, "O_CLOEXEC"},
		{0x200000, "O_PATH"},
	}
	for _, bf := range bitFlags {
		if (remaining & bf.mask) == bf.mask {
			out = append(out, bf.name)
			remaining &^= bf.mask
		}
	}
	slices.Sort(out)
	return out
}

// NormalizeFrames collapses volatile dynamic proxy and lambda class names on JVM frames.
func NormalizeFrames(frames []schema.StackFrame) []schema.StackFrame {
	out := make([]schema.StackFrame, len(frames))
	for i, f := range frames {
		fn := proxyFrameRe.ReplaceAllString(f.FunctionName, "jdk.proxy.<Proxy>")
		fn = lambdaRe.ReplaceAllString(fn, "$$Lambda/<hex>")
		f.FunctionName = fn
		out[i] = f
	}
	return out
}

// NormalizedStackID computes a deterministic SHA-256 over proxy/lambda-normalized frames + JVM scope.
func NormalizedStackID(scope schema.JVMScope, frames []schema.StackFrame) (string, error) {
	return schema.CanonicalStackID(scope, NormalizeFrames(frames))
}

// BuildBehaviorKey derives class, canonical behavior_key, normalized path, and decoded open flags.
func BuildBehaviorKey(ev otelwire.Event) (class string, behaviorKey string, normPath string, openFlags []string) {
	switch ev.Kind {
	case otelwire.EventOpenat, otelwire.EventOpenat2:
		normPath = NormalizePath(ev.Path, ev.DirFD)
		openFlags = DecodeOpenFlags(ev.OpenFlags)
		return "open", fmt.Sprintf("open:%s:%s", normPath, strings.Join(openFlags, ",")), normPath, openFlags

	case otelwire.EventExec:
		if ev.FlagsBits&otelwire.FlagExecEmptyPath != 0 && ev.Path == "" {
			return "exec", "exec:<empty-fd>", "", nil
		}
		p := NormalizePath(ev.Path, ev.ExecDirFD)
		if len(ev.ExecArgs) == 0 && !ev.ExecArgsTruncated {
			return "exec", fmt.Sprintf("exec:%s", p), p, nil
		}
		joined := strings.Join(ev.ExecArgs, "\x00")
		if ev.ExecArgsTruncated {
			joined += "\x01truncated"
		}
		sum := sha256.Sum256([]byte(joined))
		fp := hex.EncodeToString(sum[:8])
		return "exec", fmt.Sprintf("exec:%s:argv=%s", p, fp), p, nil

	case otelwire.EventConnect, otelwire.EventBind:
		dir := "egress"
		if ev.Kind == otelwire.EventBind {
			dir = "ingress"
		}
		proto := ev.NetProto
		if proto == "" {
			proto = "unknown"
		}
		addr := ev.NetAddr
		if proto == "unix" {
			return "net", fmt.Sprintf("net:%s:unix:%s", dir, addr), "", nil
		}
		if ev.NetHasPort {
			return "net", fmt.Sprintf("net:%s:%s:%s:%d", dir, proto, addr, ev.NetPort), "", nil
		}
		return "net", fmt.Sprintf("net:%s:%s:%s", dir, proto, addr), "", nil

	default:
		return "other", fmt.Sprintf("other:%s", ev.Kind.String()), "", nil
	}
}
