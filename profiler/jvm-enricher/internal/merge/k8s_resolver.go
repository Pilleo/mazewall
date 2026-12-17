package merge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// WorkloadIdentity identifies a Kubernetes/container workload without privileged host access.
type WorkloadIdentity struct {
	Namespace     string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	WorkloadKind  string `json:"workload_kind,omitempty" yaml:"workload_kind,omitempty"`
	WorkloadName  string `json:"workload_name,omitempty" yaml:"workload_name,omitempty"`
	PodName       string `json:"pod_name,omitempty" yaml:"pod_name,omitempty"`
	ContainerName string `json:"container_name,omitempty" yaml:"container_name,omitempty"`
	ImageDigest   string `json:"image_digest,omitempty" yaml:"image_digest,omitempty"`
}

// IdentityResolver resolves local pod_uid / container_id coordinates to WorkloadIdentity.
type IdentityResolver interface {
	Resolve(ctx context.Context, podUID, containerID string) (WorkloadIdentity, bool, error)
}

// StaticResolver looks up identities from a local `--container-map` JSON file.
type StaticResolver struct {
	byID map[string]WorkloadIdentity
}

// LoadStaticResolver loads a JSON mapping `id -> WorkloadIdentity` (keyed by container_id or pod_uid).
func LoadStaticResolver(path string) (*StaticResolver, error) {
	if path == "" {
		return &StaticResolver{byID: map[string]WorkloadIdentity{}}, nil
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read container-map %s: %w", path, err)
	}
	var m map[string]WorkloadIdentity
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode container-map %s: %w", path, err)
	}
	if m == nil {
		m = map[string]WorkloadIdentity{}
	}
	return &StaticResolver{byID: m}, nil
}

func (r *StaticResolver) Resolve(_ context.Context, podUID, containerID string) (WorkloadIdentity, bool, error) {
	if r == nil {
		return WorkloadIdentity{}, false, nil
	}
	for _, key := range []string{containerID, stripRuntimePrefix(containerID), podUID} {
		if key == "" {
			continue
		}
		if id, ok := r.byID[key]; ok {
			return id, true, nil
		}
	}
	return WorkloadIdentity{}, false, nil
}

// K8sHTTPResolver resolves Pod/ReplicaSet/imageDigest via pure stdlib HTTPS against the Kubernetes API.
type K8sHTTPResolver struct {
	baseURL string
	token   string
	client  *http.Client
}

// NewInClusterK8sResolver constructs an unprivileged read-only API client using pod ServiceAccount credentials.
func NewInClusterK8sResolver() (*K8sHTTPResolver, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT not set")
	}
	tokenBytes, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	caPEM, err := os.ReadFile(serviceAccountCAPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca: %w", err)
	}
	baseURL := "https://" + net.JoinHostPort(host, port)
	return NewK8sHTTPResolver(baseURL, strings.TrimSpace(string(tokenBytes)), caPEM)
}

// NewK8sHTTPResolver builds a TLS-verified Kubernetes API resolver (used directly in unit tests).
func NewK8sHTTPResolver(baseURL, bearerToken string, caPEM []byte) (*K8sHTTPResolver, error) {
	pool := x509.NewCertPool()
	if len(caPEM) > 0 && !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid Kubernetes CA PEM")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	return &K8sHTTPResolver{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   bearerToken,
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
		},
	}, nil
}

type k8sPodList struct {
	Items []k8sPod `json:"items"`
}

type k8sPod struct {
	Metadata struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		UID             string `json:"uid"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Status struct {
		ContainerStatuses []struct {
			Name        string `json:"name"`
			ContainerID string `json:"containerID"`
			ImageID     string `json:"imageID"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type k8sReplicaSet struct {
	Metadata struct {
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
}

// LoadPodIndex fetches all Pods once per merge pass and indexes by podUID and stripped containerID.
func (r *K8sHTTPResolver) LoadPodIndex(ctx context.Context) (*StaticResolver, error) {
	var pods k8sPodList
	if err := r.getJSON(ctx, "/api/v1/pods?limit=500", &pods); err != nil {
		return nil, err
	}
	rsOwners := make(map[string][2]string)
	byID := make(map[string]WorkloadIdentity, len(pods.Items)*2)
	for _, pod := range pods.Items {
		wkKind := "Pod"
		wkName := pod.Metadata.Name
		if len(pod.Metadata.OwnerReferences) > 0 {
			ref := pod.Metadata.OwnerReferences[0]
			wkKind = ref.Kind
			wkName = ref.Name
			if ref.Kind == "ReplicaSet" {
				key := pod.Metadata.Namespace + "/" + ref.Name
				owner, cached := rsOwners[key]
				if !cached {
					var rs k8sReplicaSet
					rsPath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/replicasets/%s", pod.Metadata.Namespace, ref.Name)
					if err := r.getJSON(ctx, rsPath, &rs); err == nil && len(rs.Metadata.OwnerReferences) > 0 {
						owner = [2]string{rs.Metadata.OwnerReferences[0].Kind, rs.Metadata.OwnerReferences[0].Name}
						cached = true
					}
					rsOwners[key] = owner
				}
				if cached && owner[1] != "" {
					wkKind, wkName = owner[0], owner[1]
				}
			}
		}

		for _, cs := range pod.Status.ContainerStatuses {
			cid := stripRuntimePrefix(cs.ContainerID)
			id := WorkloadIdentity{
				Namespace:     pod.Metadata.Namespace,
				WorkloadKind:  wkKind,
				WorkloadName:  wkName,
				PodName:       pod.Metadata.Name,
				ContainerName: cs.Name,
				ImageDigest:   extractImageDigest(cs.ImageID),
			}
			if cid != "" {
				byID[cid] = id
			}
			if pod.Metadata.UID != "" {
				if _, exists := byID[pod.Metadata.UID]; !exists {
					byID[pod.Metadata.UID] = id
				}
			}
		}
	}
	return &StaticResolver{byID: byID}, nil
}

func (r *K8sHTTPResolver) Resolve(ctx context.Context, podUID, containerID string) (WorkloadIdentity, bool, error) {
	idx, err := r.LoadPodIndex(ctx)
	if err != nil {
		return WorkloadIdentity{}, false, err
	}
	return idx.Resolve(ctx, podUID, containerID)
}

func (r *K8sHTTPResolver) getJSON(ctx context.Context, relPath string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.baseURL+relPath, nil)
	if err != nil {
		return err
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("k8s API %s returned %d: %s", relPath, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

func stripRuntimePrefix(cid string) string {
	for _, prefix := range []string{"containerd://", "cri-o://", "docker://"} {
		if stripped, ok := strings.CutPrefix(cid, prefix); ok {
			return stripped
		}
	}
	return cid
}

func extractImageDigest(imageID string) string {
	if idx := strings.Index(imageID, "sha256:"); idx >= 0 {
		return imageID[idx:]
	}
	return imageID
}
