package discovery

import (
	"regexp"
	"strings"
)

var (
	hex64Pattern = regexp.MustCompile(`[a-f0-9]{64}`)
	uuidPattern  = regexp.MustCompile(`[a-f0-9]{8}[-_][a-f0-9]{4}[-_][a-f0-9]{4}[-_][a-f0-9]{4}[-_][a-f0-9]{12}`)
)

// LocalContainerMeta captures container/pod identifiers parsed strictly from local cgroup v2 paths.
type LocalContainerMeta struct {
	CgroupID    uint64 `json:"cgroup_id"`
	CgroupPath  string `json:"cgroup_path"`
	PodUID      string `json:"pod_uid,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
}

// ParseCgroupContainerMeta parses systemd, cgroupfs, and Docker cgroup v2 paths locally
// without contacting containerd, Docker sockets, or Kubernetes APIs.
func ParseCgroupContainerMeta(cgroupPath string, cgroupID uint64) LocalContainerMeta {
	meta := LocalContainerMeta{
		CgroupID:   cgroupID,
		CgroupPath: cgroupPath,
	}
	if cgroupPath == "" || cgroupPath == "/" {
		return meta
	}

	segments := strings.Split(strings.Trim(cgroupPath, "/"), "/")
	for _, seg := range segments {
		switch {
		case strings.Contains(seg, "pod") && strings.Contains(seg, ".slice"):
			if m := uuidPattern.FindString(seg); m != "" {
				meta.PodUID = strings.ReplaceAll(m, "_", "-")
			}
		case strings.HasPrefix(seg, "pod"):
			if m := uuidPattern.FindString(strings.TrimPrefix(seg, "pod")); m != "" {
				meta.PodUID = strings.ReplaceAll(m, "_", "-")
			}
		case strings.HasPrefix(seg, "cri-containerd-"):
			if cid := hex64Pattern.FindString(seg); cid != "" {
				meta.ContainerID = cid
				meta.Runtime = "containerd"
			}
		case strings.HasPrefix(seg, "crio-"):
			if cid := hex64Pattern.FindString(seg); cid != "" {
				meta.ContainerID = cid
				meta.Runtime = "crio"
			}
		case strings.HasPrefix(seg, "docker-") && strings.HasSuffix(seg, ".scope"):
			if cid := hex64Pattern.FindString(seg); cid != "" {
				meta.ContainerID = cid
				meta.Runtime = "docker"
			}
		}
	}

	if meta.ContainerID == "" && len(segments) > 0 {
		last := segments[len(segments)-1]
		if cid := hex64Pattern.FindString(last); cid != "" {
			meta.ContainerID = cid
			if len(segments) >= 2 && segments[len(segments)-2] == "docker" {
				meta.Runtime = "docker"
			} else if meta.PodUID != "" {
				meta.Runtime = "cgroupfs"
			}
		}
	}

	return meta
}
