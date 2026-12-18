package merge

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/schema"
)

const (
	// sbobPathOneToken is the SBOB 0.4.0 chapter 2.2/2.3 single-segment/single-argument token (U+22EF).
	sbobPathOneToken = "⋯"
	// sbobExecRunToken is the exact SBOB 0.4.0 chapter 2.3.5 multi-argument run-token (U+22EF U+22EF).
	sbobExecRunToken = "⋯⋯"
)

var linuxSyscallNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

type sbobRuntimeProfile struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Subject    string       `yaml:"subject"`
	Metadata   sbobMetadata `yaml:"metadata"`
	Spec       sbobSpec     `yaml:"spec"`
}

type sbobMetadata struct {
	Name        string            `yaml:"name"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type sbobSpec struct {
	Architectures []string       `yaml:"architectures,omitempty"`
	Syscalls      []string       `yaml:"syscalls,omitempty"`
	Opens         []sbobOpen     `yaml:"opens,omitempty"`
	Execs         []sbobExec     `yaml:"execs,omitempty"`
	Egress        []sbobNeighbor `yaml:"egress,omitempty"`
	Ingress       []sbobNeighbor `yaml:"ingress,omitempty"`
}

type sbobOpen struct {
	Path  string   `yaml:"path"`
	Flags []string `yaml:"flags,omitempty"`
}

type sbobExec struct {
	Path string   `yaml:"path"`
	Args []string `yaml:"args"`
}

type sbobNeighbor struct {
	Type        string     `yaml:"type"`
	Identifier  string     `yaml:"identifier"`
	IPAddresses []string   `yaml:"ipAddresses,omitempty"`
	DNSNames    []string   `yaml:"dnsNames,omitempty"`
	Ports       []sbobPort `yaml:"ports,omitempty"`
}

type sbobPort struct {
	Name     string  `yaml:"name,omitempty"`
	Protocol string  `yaml:"protocol,omitempty"`
	Port     *uint16 `yaml:"port,omitempty"`
}

// BuildSBOB040 emits a standalone SBOB 0.4.0 RuntimeProfile YAML document (`profiles.sbob/v1beta1`).
// Per docs/architecture/proposal-sbob-spec-interop.md:
// - lowercase Linux syscall names
// - path-only execs use `args: ["⋯⋯"]` (never empty or missing `args`)
// - NEVER emits `sbob/managed-by`
// - marks `sbob/completion: partial` and `sbob/status: incomplete`
func BuildSBOB040(name, subject string, workloads []WorkloadEnrichment) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		name = "jvm-runtime-observed"
	}
	if subject == "" {
		subject = "container"
	}
	if subject != "container" && subject != "host" {
		return nil, fmt.Errorf("invalid SBOB subject %q (expected \"container\" or \"host\")", subject)
	}

	syscallSet := make(map[string]bool)
	openMap := make(map[string]map[string]bool)
	execMap := make(map[string]sbobExec)

	type netKey struct {
		dir  string
		addr string
	}
	type netAccum struct {
		isIP  bool
		ports map[string]sbobPort
	}
	netMap := make(map[netKey]*netAccum)

	for _, w := range workloads {
		var allObs []schema.DeltaObservation
		for _, m := range w.MatchedObservations {
			allObs = append(allObs, m.Observation)
		}
		allObs = append(allObs, w.UnmatchedObservations...)

		for _, o := range allObs {
			if sc, ok := canonicalLinuxSyscall(o.Syscall); ok {
				syscallSet[sc] = true
			}
			switch o.Class {
			case "open":
				sbobPath, ok := toSBOBPath(o.Path)
				if !ok {
					continue
				}
				fset := openMap[sbobPath]
				if fset == nil {
					fset = make(map[string]bool)
					openMap[sbobPath] = fset
				}
				for _, fl := range o.OpenFlags {
					fset[fl] = true
				}
			case "exec":
				sbobPath, ok := toSBOBPath(o.Path)
				if !ok {
					continue
				}
				args := sbobExecArgs(o.ExecArgs, o.ExecArgsTruncated)
				dedupKey := sbobPath + "\x00" + strings.Join(args, "\x00")
				if _, exists := execMap[dedupKey]; !exists {
					execMap[dedupKey] = sbobExec{Path: sbobPath, Args: args}
				}
			case "net":
				if o.NetAddr == "" || o.NetProto == "unix" {
					continue
				}
				dir := "egress"
				if o.Syscall == "bind" {
					dir = "ingress"
				}
				nk := netKey{dir: dir, addr: o.NetAddr}
				na := netMap[nk]
				if na == nil {
					_, parseErr := netip.ParseAddr(o.NetAddr)
					na = &netAccum{
						isIP:  parseErr == nil,
						ports: make(map[string]sbobPort),
					}
					netMap[nk] = na
				}
				proto := strings.ToUpper(strings.TrimSpace(o.NetProto))
				if proto == "" || proto == "UNKNOWN" {
					proto = ""
				}
				if o.NetPort != nil {
					p := *o.NetPort
					portKey := fmt.Sprintf("%s:%d", proto, p)
					if proto == "" {
						na.ports[portKey] = sbobPort{
							Port: &p,
						}
					} else {
						na.ports[portKey] = sbobPort{
							Name:     fmt.Sprintf("%s-%d", proto, p),
							Protocol: proto,
							Port:     &p,
						}
					}
				} else if proto != "" {
					portKey := proto + ":*"
					na.ports[portKey] = sbobPort{
						Protocol: proto,
					}
				}
			}
		}
	}

	var syscalls []string
	for s := range syscallSet {
		syscalls = append(syscalls, s)
	}
	sort.Strings(syscalls)

	var opens []sbobOpen
	for p, fset := range openMap {
		var fl []string
		for f := range fset {
			fl = append(fl, f)
		}
		sort.Strings(fl)
		opens = append(opens, sbobOpen{Path: p, Flags: fl})
	}
	sort.Slice(opens, func(i, j int) bool { return opens[i].Path < opens[j].Path })

	var execs []sbobExec
	for _, ex := range execMap {
		execs = append(execs, ex)
	}
	sort.Slice(execs, func(i, j int) bool {
		if execs[i].Path != execs[j].Path {
			return execs[i].Path < execs[j].Path
		}
		if len(execs[i].Args) != len(execs[j].Args) {
			return len(execs[i].Args) < len(execs[j].Args)
		}
		return slices.Compare(execs[i].Args, execs[j].Args) < 0
	})

	var egress, ingress []sbobNeighbor
	for nk, na := range netMap {
		var ports []sbobPort
		for _, sp := range na.ports {
			ports = append(ports, sp)
		}
		sort.Slice(ports, func(i, j int) bool {
			pi, pj := ports[i].Port, ports[j].Port
			if (pi == nil) != (pj == nil) {
				return pi != nil
			}
			if pi != nil && *pi != *pj {
				return *pi < *pj
			}
			if ports[i].Protocol != ports[j].Protocol {
				return ports[i].Protocol < ports[j].Protocol
			}
			return cmp.Compare(ports[i].Name, ports[j].Name) < 0
		})

		sum := sha256.Sum256([]byte(nk.dir + ":" + nk.addr))
		ident := "peer-" + hex.EncodeToString(sum[:6])
		nb := sbobNeighbor{
			Type:       "external",
			Identifier: ident,
			Ports:      ports,
		}
		if na.isIP {
			nb.IPAddresses = []string{nk.addr}
		} else {
			nb.DNSNames = []string{nk.addr}
		}
		if nk.dir == "ingress" {
			ingress = append(ingress, nb)
		} else {
			egress = append(egress, nb)
		}
	}
	sort.Slice(egress, func(i, j int) bool { return egress[i].Identifier < egress[j].Identifier })
	sort.Slice(ingress, func(i, j int) bool { return ingress[i].Identifier < ingress[j].Identifier })

	doc := sbobRuntimeProfile{
		APIVersion: "profiles.sbob/v1beta1",
		Kind:       "RuntimeProfile",
		Subject:    subject,
		Metadata: sbobMetadata{
			Name: name,
			Labels: map[string]string{
				"sbob/subject-type": subject,
			},
			Annotations: map[string]string{
				"sbob/spec-version":                "0.4.0",
				"sbob/status":                      "incomplete",
				"sbob/completion":                  "partial",
				"mazewall.io/jvm-stack-enrichment": "jvm-stack-enrichment.v1.json",
			},
		},
		Spec: sbobSpec{
			Architectures: []string{"amd64"},
			Syscalls:      syscalls,
			Opens:         opens,
			Execs:         execs,
			Egress:        egress,
			Ingress:       ingress,
		},
	}

	return yaml.Marshal(doc)
}

func canonicalLinuxSyscall(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "proc_exec_notify":
		return "", false
	case "exec":
		return "execve", true
	}
	if strings.HasPrefix(s, "unknown(") || !linuxSyscallNameRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func toSBOBPath(normPath string) (string, bool) {
	if normPath == "" || strings.HasPrefix(normPath, "relative:") || strings.ContainsRune(normPath, '\x00') {
		return "", false
	}
	if !strings.HasPrefix(normPath, "/") {
		return "", false
	}
	cleaned := path.Clean(normPath)
	if cleaned == "/" {
		return "/", true
	}
	segs := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	outSegs := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		seg = strings.ReplaceAll(seg, "<uuid>", sbobPathOneToken)
		seg = strings.ReplaceAll(seg, "<num>", sbobPathOneToken)
		seg = strings.ReplaceAll(seg, "<hex>", sbobPathOneToken)
		for strings.Contains(seg, sbobExecRunToken) {
			seg = strings.ReplaceAll(seg, sbobExecRunToken, sbobPathOneToken)
		}
		outSegs = append(outSegs, seg)
	}
	return "/" + strings.Join(outSegs, "/"), true
}

func sbobExecArgs(raw []string, truncated bool) []string {
	if len(raw) == 0 {
		return []string{sbobExecRunToken}
	}
	out := slices.Clone(raw)
	for i, arg := range out {
		if strings.Contains(arg, "[REDACTED]") {
			out[i] = sbobPathOneToken
			continue
		}
		// A 127+ byte captured slot equals ExecArgvSlotSize-1 and may have hit the BPF slot cap.
		if truncated && len(arg) >= 127 {
			out[i] = sbobPathOneToken
			continue
		}
		if strings.Contains(arg, "/") && strings.Count(arg, sbobExecRunToken) >= 2 {
			return []string{sbobExecRunToken}
		}
	}
	if truncated && out[len(out)-1] != sbobExecRunToken {
		out = append(out, sbobExecRunToken)
	}
	return out
}
