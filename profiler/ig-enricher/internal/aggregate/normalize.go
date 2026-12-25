package aggregate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"io.mazewall/ig-enricher/internal/schema"
)

var (
	uuidSegRe    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hexTokenRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{12,}\b`)
	longNumSegRe = regexp.MustCompile(`^[0-9]{5,}$`)
	proxyFrameRe = regexp.MustCompile(`jdk\.proxy\d+\.\$Proxy\d+`)
	lambdaRe     = regexp.MustCompile(`\$\$Lambda(?:\$\d+)?/0x[0-9a-fA-F]+`)
)

// NormalizePath normalizes volatile tokens outside protected prefixes while keeping
// non-absolute paths explicitly marked `relative:`.
func NormalizePath(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		cleanedRel := path.Clean(raw)
		if cleanedRel == "" {
			return "relative:"
		}
		return "relative:" + normalizeRelativeSegments(cleanedRel)
	}
	cleaned := path.Clean(raw)
	if schema.IsProtectedPrefix(cleaned) {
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

// DecodeOpenFlags decodes Linux x86-64 O_* bitmasks into sorted canonical flag names.
func DecodeOpenFlags(flags uint64) []string {
	var out []string
	isOPath := (flags & 0x200000) != 0
	if !isOPath {
		switch flags & 0x3 {
		case 0:
			out = append(out, "O_RDONLY")
		case 1:
			out = append(out, "O_WRONLY")
		case 2:
			out = append(out, "O_RDWR")
		}
	}
	bits := []struct {
		mask uint64
		name string
	}{
		{0x40, "O_CREAT"},
		{0x80, "O_EXCL"},
		{0x100, "O_NOCTTY"},
		{0x200, "O_TRUNC"},
		{0x400, "O_APPEND"},
		{0x800, "O_NONBLOCK"},
		{0x1000, "O_DSYNC"},
		{0x4000, "O_DIRECT"},
		{0x10000, "O_DIRECTORY"},
		{0x20000, "O_NOFOLLOW"},
		{0x80000, "O_CLOEXEC"},
		{0x101000, "O_SYNC"},
		{0x200000, "O_PATH"},
		{0x400000, "O_TMPFILE"},
	}
	for _, b := range bits {
		if b.name == "O_SYNC" {
			if (flags & b.mask) == b.mask {
				out = append(out, b.name)
			}
			continue
		}
		if (flags & b.mask) != 0 {
			out = append(out, b.name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// NormalizedStackID returns a deterministic SHA-256 over frames with volatile proxy/lambda names folded.
func NormalizedStackID(scope schema.JVMScope, frames []schema.StackFrame) string {
	norm := make([]schema.StackFrame, len(frames))
	for i, f := range frames {
		f.FunctionName = lambdaRe.ReplaceAllString(f.FunctionName, "$$Lambda/0x<hex>")
		f.FunctionName = proxyFrameRe.ReplaceAllString(f.FunctionName, "jdk.proxy.<num>.$Proxy<num>")
		f.FunctionOffset = 0
		f.BCI = 0
		norm[i] = f
	}
	id, err := schema.CanonicalStackID(scope, norm)
	if err != nil {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", scope.Label, scope.JVMBuildID, scope.JVMSHA256, len(frames))))
		return hex.EncodeToString(h[:])
	}
	return id
}

// BehaviorClass maps a schema event kind to its quota bucket class.
func BehaviorClass(kind uint16) string {
	switch kind {
	case schema.EventOpenat, schema.EventOpenat2:
		return "open"
	case schema.EventUnlink, schema.EventRename, schema.EventMkdir:
		return "fs"
	case schema.EventConnect, schema.EventBind:
		return "net"
	case schema.EventExec:
		return "exec"
	default:
		return "other"
	}
}
