package igrunner

import (
	"strings"

	"io.mazewall/enricher-core/schema"
)

// NormalizeFrames converts Inspektor Gadget ustack frame symbols (which may be
// semicolon-separated or slice-encoded) into owned, typed StackFrame entries.
func NormalizeFrames(raw []string) []schema.StackFrame {
	out := make([]schema.StackFrame, 0, len(raw))
	for _, entry := range raw {
		name := strings.TrimSpace(entry)
		if name == "" || name == "[unknown]" || name == "unknown" {
			continue
		}
		out = append(out, schema.StackFrame{
			FrameType:    ClassifyFrameType(name),
			FunctionName: name,
		})
	}
	return out
}

// SplitUstackString parses IG's formatted user-stack string (";"-delimited or
// newline-delimited) into individual frame names.
func SplitUstackString(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	sep := ";"
	if !strings.Contains(s, ";") && strings.Contains(s, "\n") {
		sep = "\n"
	}
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ClassifyFrameType distinguishes Java/HotSpot frames from native C/C++/libc frames.
func ClassifyFrameType(symbol string) string {
	s := strings.TrimSpace(symbol)
	if s == "" {
		return "native"
	}
	// OTel HotSpot symbolizer emits demangled Java signatures such as:
	// "void com.example.App.main(java.lang.String[])" or "com/example/App.run".
	if strings.Contains(s, ".java") || strings.Contains(s, "$Lambda") || strings.Contains(s, "$Proxy") {
		return "hotspot"
	}
	// Strip leading return type token if present (e.g. "java.io.FileInputStream ...").
	head := s
	if idx := strings.IndexByte(head, '('); idx > 0 {
		head = head[:idx]
	}
	if sp := strings.LastIndexByte(head, ' '); sp >= 0 && sp+1 < len(head) {
		head = head[sp+1:]
	}
	// Reject native offset, ELF version tag, C++ namespace, hex address, and compiler-clone suffixes.
	if strings.Contains(s, "+0x") || strings.Contains(head, ".so") || strings.Contains(head, "@") ||
		strings.Contains(head, "::") || strings.HasPrefix(head, "0x") ||
		strings.HasSuffix(head, ".cold") || strings.Contains(head, ".part.") ||
		strings.Contains(head, ".isra.") || strings.Contains(head, ".constprop.") ||
		strings.Contains(head, ".lto_priv.") {
		return "native"
	}
	// Common HotSpot native/runtime/stub names should stay native.
	if strings.HasPrefix(head, "__") || strings.HasPrefix(head, "Java_") ||
		strings.HasPrefix(head, "JVM_") || strings.HasPrefix(head, "os::") ||
		strings.HasPrefix(head, "Interpreter") || strings.HasPrefix(head, "StubRoutines") ||
		strings.HasPrefix(head, "libc") || strings.HasPrefix(head, "libjvm") {
		return "native"
	}
	if strings.Contains(head, ".") && !strings.HasSuffix(head, ".c") {
		return "hotspot"
	}
	return "native"
}

// HasJavaFrame reports whether any normalized frame is classified as a Java/HotSpot frame.
func HasJavaFrame(frames []schema.StackFrame) bool {
	for i := range frames {
		if frames[i].FrameType == "hotspot" || frames[i].FrameType == "jvm" || frames[i].FrameType == "java" {
			return true
		}
	}
	return false
}

// FrameNames extracts plain function names for mw-ig-event.v1 NDJSON output.
func FrameNames(frames []schema.StackFrame) []string {
	out := make([]string, 0, len(frames))
	for i := range frames {
		out = append(out, frames[i].FunctionName)
	}
	return out
}
