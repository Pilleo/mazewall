package merge

import (
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"io.mazewall/jvm-enricher/internal/schema"
)

// KubescapeProfile captures parsed ContainerProfile or ApplicationProfile behaviors.
type KubescapeProfile struct {
	APIVersion string                      `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                      `yaml:"kind" json:"kind"`
	Name       string                      `yaml:"name,omitempty" json:"name,omitempty"`
	Metadata   kubescapeMeta               `yaml:"metadata" json:"metadata"`
	Spec       kubescapeProfileSpec        `yaml:"spec" json:"spec"`
	Containers map[string]kubescapeContainer // normalized lookup by container name
}

type kubescapeMeta struct {
	Name            string            `yaml:"name" json:"name"`
	Namespace       string            `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	ResourceVersion string            `yaml:"resourceVersion,omitempty" json:"resourceVersion,omitempty"`
	Labels          map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Annotations     map[string]string `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

type kubescapeProfileSpec struct {
	Opens               []kubescapeOpen      `yaml:"opens,omitempty" json:"opens,omitempty"`
	Execs               []kubescapeExec      `yaml:"execs,omitempty" json:"execs,omitempty"`
	Syscalls            []string             `yaml:"syscalls,omitempty" json:"syscalls,omitempty"`
	Egress              []kubescapeNetRule   `yaml:"egress,omitempty" json:"egress,omitempty"`
	Ingress             []kubescapeNetRule   `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Containers          []kubescapeContainer `yaml:"containers,omitempty" json:"containers,omitempty"`
	InitContainers      []kubescapeContainer `yaml:"initContainers,omitempty" json:"initContainers,omitempty"`
	EphemeralContainers []kubescapeContainer `yaml:"ephemeralContainers,omitempty" json:"ephemeralContainers,omitempty"`
}

type kubescapeContainer struct {
	Name     string             `yaml:"name" json:"name"`
	Opens    []kubescapeOpen    `yaml:"opens,omitempty" json:"opens,omitempty"`
	Execs    []kubescapeExec    `yaml:"execs,omitempty" json:"execs,omitempty"`
	Syscalls []string           `yaml:"syscalls,omitempty" json:"syscalls,omitempty"`
	Egress   []kubescapeNetRule `yaml:"egress,omitempty" json:"egress,omitempty"`
	Ingress  []kubescapeNetRule `yaml:"ingress,omitempty" json:"ingress,omitempty"`
}

type kubescapeOpen struct {
	Path  string   `yaml:"path" json:"path"`
	Flags []string `yaml:"flags,omitempty" json:"flags,omitempty"`
}

type kubescapeExec struct {
	Path string   `yaml:"path" json:"path"`
	Args []string `yaml:"args,omitempty" json:"args,omitempty"`
}

// KubescapeNetworkNeighborhood captures parsed NetworkNeighborhood egress/ingress rules.
type KubescapeNetworkNeighborhood struct {
	APIVersion string                     `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                     `yaml:"kind" json:"kind"`
	Metadata   kubescapeMeta              `yaml:"metadata" json:"metadata"`
	Spec       kubescapeNetSpec           `yaml:"spec" json:"spec"`
	Containers map[string]kubescapeNetCtr // normalized lookup by container name
}

type kubescapeNetSpec struct {
	Egress              []kubescapeNetRule `yaml:"egress,omitempty" json:"egress,omitempty"`
	Ingress             []kubescapeNetRule `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Containers          []kubescapeNetCtr  `yaml:"containers,omitempty" json:"containers,omitempty"`
	InitContainers      []kubescapeNetCtr  `yaml:"initContainers,omitempty" json:"initContainers,omitempty"`
	EphemeralContainers []kubescapeNetCtr  `yaml:"ephemeralContainers,omitempty" json:"ephemeralContainers,omitempty"`
}

type kubescapeNetCtr struct {
	Name    string             `yaml:"name" json:"name"`
	Egress  []kubescapeNetRule `yaml:"egress,omitempty" json:"egress,omitempty"`
	Ingress []kubescapeNetRule `yaml:"ingress,omitempty" json:"ingress,omitempty"`
}

type kubescapeNetRule struct {
	Identifier        string             `yaml:"identifier,omitempty" json:"identifier,omitempty"`
	Type              string             `yaml:"type,omitempty" json:"type,omitempty"`
	IPAddress         string             `yaml:"ipAddress,omitempty" json:"ipAddress,omitempty"`
	IPAddresses       []string           `yaml:"ipAddresses,omitempty" json:"ipAddresses,omitempty"`
	DNSNames          []string           `yaml:"dnsNames,omitempty" json:"dnsNames,omitempty"`
	PodSelector       map[string]any     `yaml:"podSelector,omitempty" json:"podSelector,omitempty"`
	NamespaceSelector map[string]any     `yaml:"namespaceSelector,omitempty" json:"namespaceSelector,omitempty"`
	Ports             []kubescapeNetPort `yaml:"ports,omitempty" json:"ports,omitempty"`
}

type kubescapeNetPort struct {
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
	Protocol string `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Port     *int32 `yaml:"port,omitempty" json:"port,omitempty"`
}

// EnrichmentDocument is the idempotent joined output tying Java call stacks onto Kubescape targets.
type EnrichmentDocument struct {
	SchemaVersion          int                        `json:"schema_version" yaml:"schema_version"`
	PolicyEligibility      bool                       `json:"policy_eligibility" yaml:"policy_eligibility"`
	CoverageComplete       bool                       `json:"coverage_complete" yaml:"coverage_complete"`
	ProfileRef             string                     `json:"profile_ref,omitempty" yaml:"profile_ref,omitempty"`
	NetworkNeighborhoodRef string                     `json:"network_neighborhood_ref,omitempty" yaml:"network_neighborhood_ref,omitempty"`
	ProcessedDeltaFiles    []string                   `json:"processed_delta_files" yaml:"processed_delta_files"`
	UnpinnedRejections     []schema.UnpinnedRejection `json:"unpinned_rejections,omitempty" yaml:"unpinned_rejections,omitempty"`
	Workloads                []WorkloadEnrichment       `json:"workloads" yaml:"workloads"`
	SBOBProfilesEmitted      int                        `json:"-" yaml:"-"`
	KubescapeWorkloadsJoined int                        `json:"-" yaml:"-"`
}

// WorkloadEnrichment captures matched and unmatched JVM call-stack observations for one container partition.
type WorkloadEnrichment struct {
	PartitionKey          string                     `json:"partition_key" yaml:"partition_key"`
	Identity              WorkloadIdentity           `json:"identity" yaml:"identity"`
	PodUID                string                     `json:"pod_uid,omitempty" yaml:"pod_uid,omitempty"`
	ContainerID           string                     `json:"container_id,omitempty" yaml:"container_id,omitempty"`
	CgroupID              uint64                     `json:"cgroup_id" yaml:"cgroup_id"`
	JVMLabel              string                     `json:"jvm_label" yaml:"jvm_label"`
	JVMBuildID            string                     `json:"jvm_build_id" yaml:"jvm_build_id"`
	JVMSHA256             string                     `json:"jvm_sha256" yaml:"jvm_sha256"`
	KubescapeProfileRef   string                     `json:"kubescape_profile_ref,omitempty" yaml:"kubescape_profile_ref,omitempty"`
	KubescapeNetworkRef   string                     `json:"kubescape_network_ref,omitempty" yaml:"kubescape_network_ref,omitempty"`
	TruncatedCategories   []string                   `json:"truncated_categories,omitempty" yaml:"truncated_categories,omitempty"`
	QualityCounts         schema.QualityCounts       `json:"quality_counts" yaml:"quality_counts"`
	UnpinnedRejections    []schema.UnpinnedRejection `json:"unpinned_rejections,omitempty" yaml:"unpinned_rejections,omitempty"`
	MatchedObservations   []JoinedObservation        `json:"matched_observations" yaml:"matched_observations"`
	UnmatchedObservations []schema.DeltaObservation  `json:"unmatched_observations,omitempty" yaml:"unmatched_observations,omitempty"`
}

// JoinedObservation connects a deduplicated JVM stack observation to the matching Kubescape rule key.
type JoinedObservation struct {
	KubescapeSection string                  `json:"kubescape_section" yaml:"kubescape_section"`
	KubescapeTarget  string                  `json:"kubescape_target" yaml:"kubescape_target"`
	Observation      schema.DeltaObservation `json:"observation" yaml:"observation"`
}

// indexKubescapeProfile populates prof.Containers consistently for file and K8s API decoded profiles.
func indexKubescapeProfile(prof *KubescapeProfile) {
	if prof == nil {
		return
	}
	prof.Containers = make(map[string]kubescapeContainer)
	if len(prof.Spec.Opens) > 0 || len(prof.Spec.Execs) > 0 || len(prof.Spec.Syscalls) > 0 || len(prof.Spec.Egress) > 0 || len(prof.Spec.Ingress) > 0 {
		name := kubescapeTopLevelContainerName(prof.Metadata)
		prof.Containers[name] = kubescapeContainer{
			Name:     name,
			Opens:    prof.Spec.Opens,
			Execs:    prof.Spec.Execs,
			Syscalls: prof.Spec.Syscalls,
			Egress:   prof.Spec.Egress,
			Ingress:  prof.Spec.Ingress,
		}
	}
	for _, list := range [][]kubescapeContainer{prof.Spec.Containers, prof.Spec.InitContainers, prof.Spec.EphemeralContainers} {
		for _, c := range list {
			prof.Containers[c.Name] = c
		}
	}
}

// LoadKubescapeProfile parses a Kubescape ContainerProfile or ApplicationProfile YAML/JSON file.
func LoadKubescapeProfile(path string) (*KubescapeProfile, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read kubescape profile %s: %w", path, err)
	}
	var prof KubescapeProfile
	if err := yaml.Unmarshal(raw, &prof); err != nil {
		return nil, fmt.Errorf("parse kubescape profile %s: %w", path, err)
	}
	if prof.Kind != "ContainerProfile" && prof.Kind != "ApplicationProfile" {
		return nil, fmt.Errorf("unexpected Kubescape profile kind %q (expected ContainerProfile or ApplicationProfile)", prof.Kind)
	}
	indexKubescapeProfile(&prof)
	return &prof, nil
}

func kubescapeTopLevelContainerName(meta kubescapeMeta) string {
	if name := strings.TrimSpace(meta.Labels["kubescape.io/workload-container-name"]); name != "" {
		return name
	}
	if name := strings.TrimSpace(meta.Name); name != "" {
		return name
	}
	return "default"
}

// indexNetworkNeighborhood populates nn.Containers consistently for file and K8s API decoded neighborhoods.
func indexNetworkNeighborhood(nn *KubescapeNetworkNeighborhood) {
	if nn == nil {
		return
	}
	nn.Containers = make(map[string]kubescapeNetCtr)
	if len(nn.Spec.Egress) > 0 || len(nn.Spec.Ingress) > 0 {
		name := kubescapeTopLevelContainerName(nn.Metadata)
		nn.Containers[name] = kubescapeNetCtr{
			Name:    name,
			Egress:  nn.Spec.Egress,
			Ingress: nn.Spec.Ingress,
		}
	}
	for _, list := range [][]kubescapeNetCtr{nn.Spec.Containers, nn.Spec.InitContainers, nn.Spec.EphemeralContainers} {
		for _, c := range list {
			nn.Containers[c.Name] = c
		}
	}
}

// LoadNetworkNeighborhood parses a Kubescape NetworkNeighborhood or unified ContainerProfile YAML/JSON file.
func LoadNetworkNeighborhood(path string) (*KubescapeNetworkNeighborhood, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read kubescape network neighborhood %s: %w", path, err)
	}
	var nn KubescapeNetworkNeighborhood
	if err := yaml.Unmarshal(raw, &nn); err != nil {
		return nil, fmt.Errorf("parse kubescape network neighborhood %s: %w", path, err)
	}
	if nn.Kind != "NetworkNeighborhood" && nn.Kind != "ContainerProfile" {
		return nil, fmt.Errorf("unexpected Kubescape kind %q (expected NetworkNeighborhood or ContainerProfile)", nn.Kind)
	}
	indexNetworkNeighborhood(&nn)
	return &nn, nil
}

// JoinContainerObservations matches enricher delta observations against parsed Kubescape profiles,
// preserving unmatched observations rather than dropping them.
func JoinContainerObservations(
	containerName string,
	obs []schema.DeltaObservation,
	prof *KubescapeProfile,
	nn *KubescapeNetworkNeighborhood,
) (matched []JoinedObservation, unmatched []schema.DeltaObservation) {
	ctr := selectProfileContainer(prof, containerName)
	netCtr := selectNetContainer(nn, containerName)
	if netCtr == nil && ctr != nil && (len(ctr.Egress) > 0 || len(ctr.Ingress) > 0) {
		netCtr = &kubescapeNetCtr{
			Name:    ctr.Name,
			Egress:  ctr.Egress,
			Ingress: ctr.Ingress,
		}
	}

	for _, o := range obs {
		switch o.Class {
		case "open":
			if target, ok := matchKubescapeOpen(o, ctr); ok {
				matched = append(matched, JoinedObservation{
					KubescapeSection: "opens",
					KubescapeTarget:  target,
					Observation:      o,
				})
				continue
			}
		case "exec":
			if target, ok := matchKubescapeExec(o, ctr); ok {
				matched = append(matched, JoinedObservation{
					KubescapeSection: "execs",
					KubescapeTarget:  target,
					Observation:      o,
				})
				continue
			}
		case "net":
			if sec, target, ok := matchKubescapeNet(o, netCtr); ok {
				matched = append(matched, JoinedObservation{
					KubescapeSection: sec,
					KubescapeTarget:  target,
					Observation:      o,
				})
				continue
			}
		}
		unmatched = append(unmatched, o)
	}
	return matched, unmatched
}

func selectProfileContainer(prof *KubescapeProfile, containerName string) *kubescapeContainer {
	if prof == nil || len(prof.Containers) == 0 {
		return nil
	}
	if containerName != "" {
		if c, ok := prof.Containers[containerName]; ok {
			return &c
		}
		return nil
	}
	if len(prof.Containers) == 1 {
		for _, c := range prof.Containers {
			copyC := c
			return &copyC
		}
	}
	return nil
}

func selectNetContainer(nn *KubescapeNetworkNeighborhood, containerName string) *kubescapeNetCtr {
	if nn == nil || len(nn.Containers) == 0 {
		return nil
	}
	if containerName != "" {
		if c, ok := nn.Containers[containerName]; ok {
			return &c
		}
		return nil
	}
	if len(nn.Containers) == 1 {
		for _, c := range nn.Containers {
			copyC := c
			return &copyC
		}
	}
	return nil
}

func matchKubescapeOpen(obs schema.DeltaObservation, ctr *kubescapeContainer) (string, bool) {
	if ctr == nil || !strings.HasPrefix(obs.Path, "/") {
		return "", false
	}
	for _, ko := range ctr.Opens {
		if pathMatchesPattern(obs.Path, ko.Path) {
			if len(ko.Flags) == 0 || openFlagsCompatible(obs.OpenFlags, ko.Flags) {
				return ko.Path, true
			}
		}
	}
	return "", false
}

func pathMatchesPattern(obsPath, pattern string) bool {
	if !strings.HasPrefix(obsPath, "/") || !strings.HasPrefix(pattern, "/") {
		return false
	}
	obsClean := path.Clean(obsPath)
	patClean := path.Clean(pattern)
	if obsClean == patClean {
		return true
	}
	obsSegs := splitCleanAbsSegments(obsClean)
	patSegs := splitCleanAbsSegments(patClean)
	if len(patSegs) > 0 && patSegs[len(patSegs)-1] == "*" {
		if len(obsSegs) < len(patSegs) {
			return false
		}
		for i := 0; i < len(patSegs)-1; i++ {
			if !segmentMatchesPattern(obsSegs[i], patSegs[i]) {
				return false
			}
		}
		return true
	}
	if len(obsSegs) != len(patSegs) {
		return false
	}
	for i := range obsSegs {
		if !segmentMatchesPattern(obsSegs[i], patSegs[i]) {
			return false
		}
	}
	return true
}

func splitCleanAbsSegments(cleaned string) []string {
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

var (
	ksUUIDRe    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	ksHexRe     = regexp.MustCompile(`(?i)\b[0-9a-f]{12,}\b`)
	ksLongNumRe = regexp.MustCompile(`^[0-9]{5,}$`)
)

func segmentMatchesPattern(obsSeg, patSeg string) bool {
	if obsSeg == patSeg || patSeg == "*" || patSeg == sbobPathOneToken {
		return true
	}
	if strings.Contains(obsSeg, "<uuid>") || strings.Contains(obsSeg, "<num>") || strings.Contains(obsSeg, "<hex>") {
		if normalizeKubescapeSegmentForPlaceholders(patSeg, obsSeg) == obsSeg {
			return true
		}
	}
	if !strings.Contains(patSeg, sbobPathOneToken) {
		return false
	}
	parts := strings.Split(patSeg, sbobPathOneToken)
	if !strings.HasPrefix(obsSeg, parts[0]) || !strings.HasSuffix(obsSeg, parts[len(parts)-1]) {
		return false
	}
	pos := len(parts[0])
	endLimit := len(obsSeg) - len(parts[len(parts)-1])
	if pos > endLimit {
		return false
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(obsSeg[pos:endLimit], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}

func normalizeKubescapeSegmentForPlaceholders(patSeg, obsSeg string) string {
	if patSeg == "" || patSeg == "." || patSeg == ".." {
		return patSeg
	}
	s := patSeg
	if strings.Contains(obsSeg, "<uuid>") {
		s = ksUUIDRe.ReplaceAllString(s, "<uuid>")
	}
	if strings.Contains(obsSeg, "<num>") {
		if obsSeg == "<num>" && isASCIIAllDigits(s) {
			return "<num>"
		}
		if ksLongNumRe.MatchString(s) {
			return "<num>"
		}
	}
	if strings.Contains(obsSeg, "<hex>") {
		s = ksHexRe.ReplaceAllString(s, "<hex>")
	}
	return s
}

func isASCIIAllDigits(s string) bool {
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

type accessModeSet struct {
	rd, wr, rdwr, opath, accmode3, hasAny bool
}

func extractAccessModes(flags []string) accessModeSet {
	var m accessModeSet
	for _, f := range flags {
		switch f {
		case "O_RDONLY":
			m.rd = true
			m.hasAny = true
		case "O_WRONLY":
			m.wr = true
			m.hasAny = true
		case "O_RDWR":
			m.rdwr = true
			m.hasAny = true
		case "O_PATH":
			m.opath = true
			m.hasAny = true
		case "O_ACCMODE_3":
			m.accmode3 = true
			m.hasAny = true
		}
	}
	return m
}

func openFlagsCompatible(obsFlags, ruleFlags []string) bool {
	ruleAcc := extractAccessModes(ruleFlags)
	if !ruleAcc.hasAny {
		return flagsShareAny(obsFlags, ruleFlags)
	}
	obsAcc := extractAccessModes(obsFlags)
	if !obsAcc.hasAny {
		return false
	}
	if obsAcc.accmode3 && !ruleAcc.accmode3 {
		return false
	}
	if obsAcc.opath && !ruleAcc.opath {
		return false
	}
	if obsAcc.rd && !(ruleAcc.rd || ruleAcc.rdwr) {
		return false
	}
	if obsAcc.wr && !(ruleAcc.wr || ruleAcc.rdwr) {
		return false
	}
	if obsAcc.rdwr && !(ruleAcc.rdwr || (ruleAcc.rd && ruleAcc.wr)) {
		return false
	}
	return true
}

func flagsShareAny(have, want []string) bool {
	for _, h := range have {
		if slices.Contains(want, h) {
			return true
		}
	}
	return false
}

func matchKubescapeExec(obs schema.DeltaObservation, ctr *kubescapeContainer) (string, bool) {
	if ctr == nil || !strings.HasPrefix(obs.Path, "/") {
		return "", false
	}
	obsClean := path.Clean(obs.Path)
	for _, ke := range ctr.Execs {
		if path.Clean(ke.Path) == obsClean {
			return ke.Path, true
		}
	}
	for _, ke := range ctr.Execs {
		if len(ke.Args) > 0 && strings.HasPrefix(ke.Args[0], "/") && path.Clean(ke.Args[0]) == obsClean {
			return ke.Path, true
		}
	}
	return "", false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isClusterInternalAddr(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || cgnatPrefix.Contains(ip)
}

func collectRuleIPs(rule kubescapeNetRule) []string {
	var ips []string
	if rule.IPAddress != "" {
		ips = append(ips, rule.IPAddress)
	}
	for _, ip := range rule.IPAddresses {
		if ip != "" && !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	return ips
}

func matchKubescapeNet(obs schema.DeltaObservation, ctr *kubescapeNetCtr) (string, string, bool) {
	if ctr == nil {
		return "", "", false
	}
	isIngress := obs.Syscall == "bind"
	section := "egress"
	rules := ctr.Egress
	if isIngress {
		section = "ingress"
		rules = ctr.Ingress
	}

	protoUpper := strings.ToUpper(strings.TrimSpace(obs.NetProto))
	for _, rule := range rules {
		ruleIPs := collectRuleIPs(rule)
		if len(ruleIPs) > 0 {
			if obs.NetAddr == "" {
				continue
			}
			ipMatched := false
			for _, rip := range ruleIPs {
				if netIPMatches(obs.NetAddr, rip, isIngress) {
					ipMatched = true
					break
				}
			}
			if !ipMatched {
				continue
			}
		} else {
			isInternalRule := strings.EqualFold(rule.Type, "internal") || len(rule.PodSelector) > 0 || len(rule.NamespaceSelector) > 0
			if !isInternalRule || len(rule.DNSNames) > 0 || !isClusterInternalAddr(obs.NetAddr) {
				continue
			}
		}

		if obs.NetPort == nil {
			if len(ruleIPs) == 0 {
				continue
			}
			if len(rule.Ports) == 0 {
				return section, ruleKey(rule), true
			}
			for _, p := range rule.Ports {
				if !protocolMatches(protoUpper, p.Protocol) {
					continue
				}
				if p.Port == nil || (*p.Port >= 32768 && *p.Port <= 65535) {
					return section, ruleKey(rule), true
				}
			}
			continue
		}
		for _, p := range rule.Ports {
			if p.Port == nil || *p.Port < 0 || *p.Port > 65535 || uint16(*p.Port) != *obs.NetPort {
				continue
			}
			if !protocolMatches(protoUpper, p.Protocol) {
				continue
			}
			return section, ruleKey(rule), true
		}
	}
	return "", "", false
}

func protocolMatches(obsProtoUpper, ruleProto string) bool {
	if ruleProto == "" || obsProtoUpper == "" || obsProtoUpper == "UNKNOWN" {
		return true
	}
	return strings.EqualFold(ruleProto, obsProtoUpper)
}

func netIPMatches(obsAddr, ruleAddr string, isIngress bool) bool {
	if obsAddr == ruleAddr {
		return true
	}
	if isIngress && (obsAddr == "0.0.0.0" || obsAddr == "::" || ruleAddr == "0.0.0.0" || ruleAddr == "::") {
		return true
	}
	return false
}

func ruleKey(r kubescapeNetRule) string {
	if r.Identifier != "" {
		return r.Identifier
	}
	if r.IPAddress != "" {
		return r.IPAddress
	}
	if len(r.IPAddresses) > 0 && r.IPAddresses[0] != "" {
		return r.IPAddresses[0]
	}
	if len(r.DNSNames) > 0 {
		return r.DNSNames[0]
	}
	return "rule"
}
