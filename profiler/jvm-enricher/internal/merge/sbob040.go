package merge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/schema"
)

// sbobExecRunToken is the exact SBOB 0.4.0 chapter 2.3.5 multi-argument run-token (U+22EF U+22EF).
const sbobExecRunToken = "⋯⋯"

type sbobRuntimeProfile struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   sbobMetadata `yaml:"metadata"`
	Spec       sbobSpec     `yaml:"spec"`
}

type sbobMetadata struct {
	Name        string            `yaml:"name"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type sbobSpec struct {
	Syscalls []string      `yaml:"syscalls,omitempty"`
	Opens    []sbobOpen    `yaml:"opens,omitempty"`
	Execs    []sbobExec    `yaml:"execs,omitempty"`
	Egress   []sbobNeighbor `yaml:"egress,omitempty"`
	Ingress  []sbobNeighbor `yaml:"ingress,omitempty"`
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
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol,omitempty"`
	Port     uint16 `yaml:"port"`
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

	syscallSet := make(map[string]bool)
	openMap := make(map[string]map[string]bool)
	execMap := make(map[string][]string)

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
			if o.Syscall != "" {
				syscallSet[strings.ToLower(o.Syscall)] = true
			}
			switch o.Class {
			case "open":
				if o.Path == "" || strings.HasPrefix(o.Path, "relative:") {
					continue
				}
				fset := openMap[o.Path]
				if fset == nil {
					fset = make(map[string]bool)
					openMap[o.Path] = fset
				}
				for _, fl := range o.OpenFlags {
					fset[fl] = true
				}
			case "exec":
				if o.Path == "" || o.Path == "<empty-fd>" || strings.HasPrefix(o.Path, "relative:") {
					continue
				}
				args := o.ExecArgs
				if len(args) == 0 {
					args = []string{sbobExecRunToken}
				}
				if _, exists := execMap[o.Path]; !exists {
					execMap[o.Path] = slices.Clone(args)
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
				if o.NetPort != nil {
					proto := strings.ToUpper(o.NetProto)
					if proto == "" || proto == "UNKNOWN" {
						proto = ""
					}
					portName := fmt.Sprintf("PORT-%d", *o.NetPort)
					if proto != "" {
						portName = fmt.Sprintf("%s-%d", proto, *o.NetPort)
					}
					na.ports[portName] = sbobPort{
						Name:     portName,
						Protocol: proto,
						Port:     *o.NetPort,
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
	for p, args := range execMap {
		execs = append(execs, sbobExec{Path: p, Args: args})
	}
	sort.Slice(execs, func(i, j int) bool { return execs[i].Path < execs[j].Path })

	var egress, ingress []sbobNeighbor
	for nk, na := range netMap {
		var ports []sbobPort
		for _, sp := range na.ports {
			ports = append(ports, sp)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i].Name < ports[j].Name })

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
		Metadata: sbobMetadata{
			Name: name,
			Labels: map[string]string{
				"sbob/subject-type": subject,
			},
			Annotations: map[string]string{
				"sbob/spec-version":                    "0.4.0",
				"sbob/status":                          "incomplete",
				"sbob/completion":                      "partial",
				"mazewall.io/jvm-stack-enrichment":     "jvm-stack-enrichment.v1.json",
			},
		},
		Spec: sbobSpec{
			Syscalls: syscalls,
			Opens:    opens,
			Execs:    execs,
			Egress:   egress,
			Ingress:  ingress,
		},
	}

	return yaml.Marshal(doc)
}
