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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	maxPodPages             = 200
)

// WorkloadIdentity identifies a Kubernetes/container workload without privileged host access.
type WorkloadIdentity struct {
	Namespace     string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	WorkloadKind  string `json:"workload_kind,omitempty" yaml:"workload_kind,omitempty"`
	WorkloadName  string `json:"workload_name,omitempty" yaml:"workload_name,omitempty"`
	PodName       string `json:"pod_name,omitempty" yaml:"pod_name,omitempty"`
	ContainerName string `json:"container_name,omitempty" yaml:"container_name,omitempty"`
	ImageDigest   string `json:"image_digest,omitempty" yaml:"image_digest,omitempty"`
	TemplateHash  string `json:"template_hash,omitempty" yaml:"template_hash,omitempty"`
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
	baseURL       string
	tokenProvider func() (string, error)
	nodeName      string
	client        *http.Client
}

// NewInClusterK8sResolver constructs an unprivileged read-only API client using pod ServiceAccount credentials.
func NewInClusterK8sResolver() (*K8sHTTPResolver, error) {
	return NewInClusterK8sResolverWithNode("")
}

// NewInClusterK8sResolverWithNode constructs an in-cluster client scoped optionally to spec.nodeName.
func NewInClusterK8sResolverWithNode(nodeName string) (*K8sHTTPResolver, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT not set")
	}
	baseURL := "https://" + net.JoinHostPort(host, port)
	return NewK8sHTTPResolverFromFiles(baseURL, serviceAccountTokenPath, serviceAccountCAPath, nodeName)
}

// NewK8sHTTPResolverFromFiles constructs a TLS-verified API client that re-reads tokenPath per request
// so rotated projected ServiceAccount tokens are automatically picked up without restarts.
func NewK8sHTTPResolverFromFiles(baseURL, tokenPath, caPath, nodeName string) (*K8sHTTPResolver, error) {
	cleanTokenPath := filepath.Clean(tokenPath)
	if _, err := os.ReadFile(cleanTokenPath); err != nil {
		return nil, fmt.Errorf("read serviceaccount token %s: %w", cleanTokenPath, err)
	}
	caPEM, err := os.ReadFile(filepath.Clean(caPath))
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca %s: %w", caPath, err)
	}
	res, err := newK8sHTTPResolverWithProvider(baseURL, caPEM, nodeName, func() (string, error) {
		raw, readErr := os.ReadFile(cleanTokenPath)
		if readErr != nil {
			return "", fmt.Errorf("read serviceaccount token %s: %w", cleanTokenPath, readErr)
		}
		return strings.TrimSpace(string(raw)), nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// NewK8sHTTPResolver builds a TLS-verified Kubernetes API resolver with a static bearer token (used directly in unit tests).
func NewK8sHTTPResolver(baseURL, bearerToken string, caPEM []byte) (*K8sHTTPResolver, error) {
	return newK8sHTTPResolverWithProvider(baseURL, caPEM, "", func() (string, error) {
		return bearerToken, nil
	})
}

func newK8sHTTPResolverWithProvider(baseURL string, caPEM []byte, nodeName string, tokenProvider func() (string, error)) (*K8sHTTPResolver, error) {
	pool := x509.NewCertPool()
	if len(caPEM) > 0 && !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid Kubernetes CA PEM")
	}
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	return &K8sHTTPResolver{
		baseURL:       strings.TrimRight(baseURL, "/"),
		tokenProvider: tokenProvider,
		nodeName:      strings.TrimSpace(nodeName),
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
		},
	}, nil
}

type k8sPodList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []k8sPod `json:"items"`
}

type k8sContainerStatus struct {
	Name        string `json:"name"`
	ContainerID string `json:"containerID"`
	ImageID     string `json:"imageID"`
	LastState   struct {
		Terminated *struct {
			ContainerID string `json:"containerID"`
		} `json:"terminated,omitempty"`
	} `json:"lastState,omitempty"`
}

type k8sOwnerRef struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller,omitempty"`
}

type k8sPod struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		UID             string            `json:"uid"`
		Labels          map[string]string `json:"labels,omitempty"`
		OwnerReferences []k8sOwnerRef     `json:"ownerReferences"`
	} `json:"metadata"`
	Status struct {
		ContainerStatuses          []k8sContainerStatus `json:"containerStatuses"`
		InitContainerStatuses      []k8sContainerStatus `json:"initContainerStatuses"`
		EphemeralContainerStatuses []k8sContainerStatus `json:"ephemeralContainerStatuses"`
	} `json:"status"`
}

type k8sReplicaSet struct {
	Metadata struct {
		OwnerReferences []k8sOwnerRef `json:"ownerReferences"`
	} `json:"metadata"`
}

func selectPrimaryOwner(refs []k8sOwnerRef) (k8sOwnerRef, bool) {
	if len(refs) == 0 {
		return k8sOwnerRef{}, false
	}
	for _, ref := range refs {
		if ref.Controller != nil && *ref.Controller {
			return ref, true
		}
	}
	return refs[0], true
}

// LoadPodIndex fetches Pods paginated (optionally node-scoped via fieldSelector) and indexes
// regular, init, and ephemeral container statuses by podUID (single-container pods only) and stripped containerID.
func (r *K8sHTTPResolver) LoadPodIndex(ctx context.Context) (*StaticResolver, error) {
	return r.LoadPodIndexForTargets(ctx, nil, nil)
}

// LoadPodIndexForTargets serves Pods from apiserver watch cache (resourceVersion=0) and resolves
// ReplicaSet owner references only for pods matching targetPodUIDs or targetContainerIDs (when non-nil).
func (r *K8sHTTPResolver) LoadPodIndexForTargets(ctx context.Context, targetPodUIDs, targetContainerIDs map[string]bool) (*StaticResolver, error) {
	rsOwners := make(map[string][2]string)
	byID := make(map[string]WorkloadIdentity)
	contToken := ""
	filterActive := targetPodUIDs != nil || targetContainerIDs != nil

	for page := 0; page < maxPodPages; page++ {
		q := url.Values{}
		q.Set("limit", "500")
		if r.nodeName != "" {
			q.Set("fieldSelector", "spec.nodeName="+r.nodeName)
		}
		if contToken != "" {
			q.Set("continue", contToken)
		} else {
			q.Set("resourceVersion", "0")
		}

		var pods k8sPodList
		if err := r.getJSON(ctx, "/api/v1/pods?"+q.Encode(), &pods); err != nil {
			return nil, err
		}
		for _, pod := range pods.Items {
			if filterActive && !podMatchesTargetFilter(pod, targetPodUIDs, targetContainerIDs) {
				continue
			}
			r.indexPod(ctx, pod, rsOwners, byID)
		}
		contToken = strings.TrimSpace(pods.Metadata.Continue)
		if contToken == "" {
			return &StaticResolver{byID: byID}, nil
		}
	}
	return nil, fmt.Errorf("k8s pod pagination exceeded %d pages", maxPodPages)
}

func podMatchesTargetFilter(pod k8sPod, targetPodUIDs, targetContainerIDs map[string]bool) bool {
	if targetPodUIDs != nil && pod.Metadata.UID != "" && targetPodUIDs[pod.Metadata.UID] {
		return true
	}
	if targetContainerIDs == nil {
		return false
	}
	for _, list := range [][]k8sContainerStatus{
		pod.Status.ContainerStatuses,
		pod.Status.InitContainerStatuses,
		pod.Status.EphemeralContainerStatuses,
	} {
		for _, cs := range list {
			if cid := stripRuntimePrefix(cs.ContainerID); cid != "" && targetContainerIDs[cid] {
				return true
			}
			if cs.LastState.Terminated != nil {
				if cid := stripRuntimePrefix(cs.LastState.Terminated.ContainerID); cid != "" && targetContainerIDs[cid] {
					return true
				}
			}
		}
	}
	return false
}

func extractPodTemplateHash(labels map[string]string) string {
	if h := strings.TrimSpace(labels["pod-template-hash"]); h != "" {
		return h
	}
	return strings.TrimSpace(labels["controller-revision-hash"])
}

func (r *K8sHTTPResolver) indexPod(ctx context.Context, pod k8sPod, rsOwners map[string][2]string, byID map[string]WorkloadIdentity) {
	wkKind := "Pod"
	wkName := pod.Metadata.Name
	if ref, ok := selectPrimaryOwner(pod.Metadata.OwnerReferences); ok {
		wkKind = ref.Kind
		wkName = ref.Name
		if ref.Kind == "ReplicaSet" {
			key := pod.Metadata.Namespace + "/" + ref.Name
			owner, cached := rsOwners[key]
			if !cached {
				var rs k8sReplicaSet
				rsPath := fmt.Sprintf(
					"/apis/apps/v1/namespaces/%s/replicasets/%s",
					url.PathEscape(pod.Metadata.Namespace),
					url.PathEscape(ref.Name),
				)
				if err := r.getJSON(ctx, rsPath, &rs); err == nil {
					if rsRef, hasRSOwner := selectPrimaryOwner(rs.Metadata.OwnerReferences); hasRSOwner {
						owner = [2]string{rsRef.Kind, rsRef.Name}
						cached = true
					}
				}
				rsOwners[key] = owner
			}
			if cached && owner[1] != "" {
				wkKind, wkName = owner[0], owner[1]
			}
		}
	}

	allStatuses := make([]k8sContainerStatus, 0, len(pod.Status.ContainerStatuses)+len(pod.Status.InitContainerStatuses)+len(pod.Status.EphemeralContainerStatuses))
	allStatuses = append(allStatuses, pod.Status.ContainerStatuses...)
	allStatuses = append(allStatuses, pod.Status.InitContainerStatuses...)
	allStatuses = append(allStatuses, pod.Status.EphemeralContainerStatuses...)

	tplHash := extractPodTemplateHash(pod.Metadata.Labels)
	for _, cs := range allStatuses {
		cid := stripRuntimePrefix(cs.ContainerID)
		id := WorkloadIdentity{
			Namespace:     pod.Metadata.Namespace,
			WorkloadKind:  wkKind,
			WorkloadName:  wkName,
			PodName:       pod.Metadata.Name,
			ContainerName: cs.Name,
			ImageDigest:   extractImageDigest(cs.ImageID),
			TemplateHash:  tplHash,
		}
		if cid != "" {
			byID[cid] = id
		}
		if cs.LastState.Terminated != nil {
			if termCID := stripRuntimePrefix(cs.LastState.Terminated.ContainerID); termCID != "" {
				if _, exists := byID[termCID]; !exists {
					byID[termCID] = id
				}
			}
		}
		if len(allStatuses) == 1 && pod.Metadata.UID != "" {
			if _, exists := byID[pod.Metadata.UID]; !exists {
				byID[pod.Metadata.UID] = id
			}
		}
	}
}

func (r *K8sHTTPResolver) Resolve(ctx context.Context, podUID, containerID string) (WorkloadIdentity, bool, error) {
	idx, err := r.LoadPodIndex(ctx)
	if err != nil {
		return WorkloadIdentity{}, false, err
	}
	return idx.Resolve(ctx, podUID, containerID)
}

type k8sHTTPError struct {
	StatusCode int
	Path       string
	Body       string
}

func (e *k8sHTTPError) Error() string {
	return fmt.Sprintf("k8s API %s returned %d: %s", e.Path, e.StatusCode, e.Body)
}

func isK8sHTTPStatus(err error, code int) bool {
	var he *k8sHTTPError
	return errors.As(err, &he) && he.StatusCode == code
}

func (r *K8sHTTPResolver) getJSON(ctx context.Context, relPath string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.baseURL+relPath, nil)
	if err != nil {
		return err
	}
	if r.tokenProvider != nil {
		tok, err := r.tokenProvider()
		if err != nil {
			return err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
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
		return &k8sHTTPError{
			StatusCode: resp.StatusCode,
			Path:       relPath,
			Body:       strings.TrimSpace(string(body)),
		}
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
