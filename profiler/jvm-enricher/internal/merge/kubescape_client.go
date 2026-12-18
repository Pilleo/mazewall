package merge

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type kubescapeWorkloadKey struct {
	Namespace     string
	WorkloadKind  string
	WorkloadName  string
	ContainerName string
	TemplateHash  string
}

func workloadKeyForIdentity(id WorkloadIdentity) kubescapeWorkloadKey {
	return kubescapeWorkloadKey{
		Namespace:     strings.TrimSpace(id.Namespace),
		WorkloadKind:  strings.ToLower(strings.TrimSpace(id.WorkloadKind)),
		WorkloadName:  strings.TrimSpace(id.WorkloadName),
		ContainerName: strings.TrimSpace(id.ContainerName),
		TemplateHash:  strings.TrimSpace(id.TemplateHash),
	}
}

// KubescapeWorkloadProfiles binds fetched Kubescape ContainerProfile / ApplicationProfile +
// NetworkNeighborhood objects to a resolved JVM workload identity.
type KubescapeWorkloadProfiles struct {
	Profile         *KubescapeProfile
	Network         *KubescapeNetworkNeighborhood
	ProfileRef      string
	NetworkRef      string
	ResourceVersion string
}

type kubescapeProfileList struct {
	Items []KubescapeProfile `json:"items"`
}

type kubescapeNetworkNeighborhoodList struct {
	Items []KubescapeNetworkNeighborhood `json:"items"`
}

func hasKubescapeProfileSpec(p *KubescapeProfile) bool {
	if p == nil {
		return false
	}
	return len(p.Spec.Opens) > 0 ||
		len(p.Spec.Execs) > 0 ||
		len(p.Spec.Syscalls) > 0 ||
		len(p.Spec.Egress) > 0 ||
		len(p.Spec.Ingress) > 0 ||
		len(p.Spec.Containers) > 0 ||
		len(p.Spec.InitContainers) > 0 ||
		len(p.Spec.EphemeralContainers) > 0
}

func hasKubescapeNetSpec(n *KubescapeNetworkNeighborhood) bool {
	if n == nil {
		return false
	}
	return len(n.Spec.Egress) > 0 ||
		len(n.Spec.Ingress) > 0 ||
		len(n.Spec.Containers) > 0 ||
		len(n.Spec.InitContainers) > 0 ||
		len(n.Spec.EphemeralContainers) > 0
}

func containerProfileToNetworkNeighborhood(prof *KubescapeProfile) *KubescapeNetworkNeighborhood {
	if prof == nil {
		return nil
	}
	nn := &KubescapeNetworkNeighborhood{
		APIVersion: prof.APIVersion,
		Kind:       prof.Kind,
		Metadata:   prof.Metadata,
		Spec: kubescapeNetSpec{
			Egress:  prof.Spec.Egress,
			Ingress: prof.Spec.Ingress,
		},
	}
	for _, c := range prof.Spec.Containers {
		nn.Spec.Containers = append(nn.Spec.Containers, kubescapeNetCtr{
			Name:    c.Name,
			Egress:  c.Egress,
			Ingress: c.Ingress,
		})
	}
	for _, c := range prof.Spec.InitContainers {
		nn.Spec.InitContainers = append(nn.Spec.InitContainers, kubescapeNetCtr{
			Name:    c.Name,
			Egress:  c.Egress,
			Ingress: c.Ingress,
		})
	}
	for _, c := range prof.Spec.EphemeralContainers {
		nn.Spec.EphemeralContainers = append(nn.Spec.EphemeralContainers, kubescapeNetCtr{
			Name:    c.Name,
			Egress:  c.Egress,
			Ingress: c.Ingress,
		})
	}
	indexNetworkNeighborhood(nn)
	return nn
}

func kubescapeWorkloadLabelsMatch(meta kubescapeMeta, id WorkloadIdentity) bool {
	if wk := strings.TrimSpace(meta.Labels["kubescape.io/workload-name"]); wk != "" && wk != id.WorkloadName {
		return false
	}
	if kind := strings.TrimSpace(meta.Labels["kubescape.io/workload-kind"]); kind != "" && id.WorkloadKind != "" && !strings.EqualFold(kind, id.WorkloadKind) {
		return false
	}
	return true
}

func scoreKubescapeCandidate(meta kubescapeMeta, templateHash string) int {
	score := 0
	if templateHash != "" && strings.TrimSpace(meta.Labels["kubescape.io/instance-template-hash"]) == templateHash {
		score += 4
	}
	status := strings.ToLower(strings.TrimSpace(meta.Annotations["kubescape.io/status"]))
	if status == "ready" || status == "completed" {
		score += 2
	}
	if strings.EqualFold(strings.TrimSpace(meta.Annotations["kubescape.io/completion"]), "complete") {
		score++
	}
	return score
}

func kubescapeResourceRef(kind, ns, name string, fallbackNS string) string {
	ns = strings.TrimSpace(ns)
	if ns == "" {
		ns = fallbackNS
	}
	return fmt.Sprintf("%s/%s/%s", kind, ns, name)
}

func selectBestKubescapeProfile(items []KubescapeProfile, defaultKind string, id WorkloadIdentity) (*KubescapeProfile, string) {
	var best *KubescapeProfile
	bestScore := -1
	bestName := ""
	for i := range items {
		cand := items[i]
		if !kubescapeWorkloadLabelsMatch(cand.Metadata, id) {
			continue
		}
		if cand.Kind == "" {
			cand.Kind = defaultKind
		}
		if hasKubescapeProfileSpec(&cand) {
			indexKubescapeProfile(&cand)
			if selectProfileContainer(&cand, id.ContainerName) == nil {
				continue
			}
		} else if lblCtr := strings.TrimSpace(cand.Metadata.Labels["kubescape.io/workload-container-name"]); lblCtr != "" && id.ContainerName != "" && lblCtr != id.ContainerName {
			continue
		}
		score := scoreKubescapeCandidate(cand.Metadata, id.TemplateHash)
		if best == nil || score > bestScore || (score == bestScore && cand.Metadata.Name < bestName) {
			cp := cand
			best = &cp
			bestScore = score
			bestName = cand.Metadata.Name
		}
	}
	if best == nil {
		return nil, ""
	}
	return best, kubescapeResourceRef(best.Kind, best.Metadata.Namespace, best.Metadata.Name, id.Namespace)
}

func selectBestNetworkNeighborhood(items []KubescapeNetworkNeighborhood, id WorkloadIdentity) (*KubescapeNetworkNeighborhood, string) {
	var best *KubescapeNetworkNeighborhood
	bestScore := -1
	bestName := ""
	for i := range items {
		cand := items[i]
		if !kubescapeWorkloadLabelsMatch(cand.Metadata, id) {
			continue
		}
		if cand.Kind == "" {
			cand.Kind = "NetworkNeighborhood"
		}
		if hasKubescapeNetSpec(&cand) {
			indexNetworkNeighborhood(&cand)
			if selectNetContainer(&cand, id.ContainerName) == nil {
				continue
			}
		} else if lblCtr := strings.TrimSpace(cand.Metadata.Labels["kubescape.io/workload-container-name"]); lblCtr != "" && id.ContainerName != "" && lblCtr != id.ContainerName {
			continue
		}
		score := scoreKubescapeCandidate(cand.Metadata, id.TemplateHash)
		if best == nil || score > bestScore || (score == bestScore && cand.Metadata.Name < bestName) {
			cp := cand
			best = &cp
			bestScore = score
			bestName = cand.Metadata.Name
		}
	}
	if best == nil {
		return nil, ""
	}
	return best, kubescapeResourceRef(best.Kind, best.Metadata.Namespace, best.Metadata.Name, id.Namespace)
}

func (r *K8sHTTPResolver) fetchOptionalKubescapeObject(ctx context.Context, relPath string, out any) (bool, error) {
	err := r.getJSON(ctx, relPath, out)
	if err == nil {
		return true, nil
	}
	if isK8sHTTPStatus(err, http.StatusNotFound) {
		return false, nil
	}
	return false, err
}

func (r *K8sHTTPResolver) hydrateProfile(
	ctx context.Context,
	base, resource, defaultKind string,
	cand *KubescapeProfile,
	id WorkloadIdentity,
) (*KubescapeProfile, bool, error) {
	if cand == nil {
		return nil, false, nil
	}
	full := *cand
	if !hasKubescapeProfileSpec(&full) {
		var fetched KubescapeProfile
		ok, err := r.fetchOptionalKubescapeObject(ctx, base+"/"+resource+"/"+url.PathEscape(cand.Metadata.Name), &fetched)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		full = fetched
	}
	if full.Kind == "" {
		full.Kind = defaultKind
	}
	indexKubescapeProfile(&full)
	if selectProfileContainer(&full, id.ContainerName) == nil {
		return nil, false, nil
	}
	return &full, true, nil
}

func (r *K8sHTTPResolver) hydrateNetworkNeighborhood(
	ctx context.Context,
	base string,
	cand *KubescapeNetworkNeighborhood,
	id WorkloadIdentity,
) (*KubescapeNetworkNeighborhood, bool, error) {
	if cand == nil {
		return nil, false, nil
	}
	full := *cand
	if !hasKubescapeNetSpec(&full) {
		var fetched KubescapeNetworkNeighborhood
		ok, err := r.fetchOptionalKubescapeObject(ctx, base+"/networkneighborhoods/"+url.PathEscape(cand.Metadata.Name), &fetched)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, false, nil
		}
		full = fetched
	}
	if full.Kind == "" {
		full.Kind = "NetworkNeighborhood"
	}
	indexNetworkNeighborhood(&full)
	if selectNetContainer(&full, id.ContainerName) == nil {
		return nil, false, nil
	}
	return &full, true, nil
}

func combinedKubescapeRV(profRV, nnRV string) string {
	switch {
	case profRV != "" && nnRV != "":
		return profRV + "+" + nnRV
	case profRV != "":
		return profRV
	default:
		return nnRV
	}
}

// FetchKubescapeProfilesForWorkloads queries Kubescape storage objects on demand strictly for
// resolved JVM workload (namespace, workload_name) pairs.
func (r *K8sHTTPResolver) FetchKubescapeProfilesForWorkloads(
	ctx context.Context,
	identities []WorkloadIdentity,
) (map[kubescapeWorkloadKey]KubescapeWorkloadProfiles, error) {
	return r.fetchKubescapeProfilesForWorkloads(ctx, identities, nil)
}

func (r *K8sHTTPResolver) fetchKubescapeProfilesForWorkloads(
	ctx context.Context,
	identities []WorkloadIdentity,
	prevCache map[kubescapeWorkloadKey]KubescapeWorkloadProfiles,
) (map[kubescapeWorkloadKey]KubescapeWorkloadProfiles, error) {
	out := make(map[kubescapeWorkloadKey]KubescapeWorkloadProfiles)
	if len(identities) == 0 {
		return out, nil
	}

	type queryScope struct {
		namespace    string
		workloadName string
	}
	byScope := make(map[queryScope][]WorkloadIdentity)
	seenKeys := make(map[kubescapeWorkloadKey]bool)
	var scopes []queryScope

	for _, id := range identities {
		if strings.TrimSpace(id.Namespace) == "" || strings.TrimSpace(id.WorkloadName) == "" {
			continue
		}
		wkKey := workloadKeyForIdentity(id)
		if seenKeys[wkKey] {
			continue
		}
		seenKeys[wkKey] = true
		sc := queryScope{namespace: id.Namespace, workloadName: id.WorkloadName}
		if _, exists := byScope[sc]; !exists {
			scopes = append(scopes, sc)
		}
		byScope[sc] = append(byScope[sc], id)
	}

	for _, sc := range scopes {
		q := url.Values{}
		q.Set("labelSelector", "kubescape.io/workload-name="+sc.workloadName)
		base := "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/" + url.PathEscape(sc.namespace)

		var cpList kubescapeProfileList
		if _, err := r.fetchOptionalKubescapeObject(ctx, base+"/containerprofiles?"+q.Encode(), &cpList); err != nil {
			return nil, fmt.Errorf("fetch kubescape ContainerProfiles for %s/%s: %w", sc.namespace, sc.workloadName, err)
		}

		var needFallback []WorkloadIdentity
		for _, id := range byScope[sc] {
			wkKey := workloadKeyForIdentity(id)
			cand, ref := selectBestKubescapeProfile(cpList.Items, "ContainerProfile", id)
			if cand == nil {
				needFallback = append(needFallback, id)
				continue
			}
			if prev, cached := prevCache[wkKey]; cached && prev.Profile != nil &&
				prev.ProfileRef == ref && prev.ResourceVersion != "" && prev.ResourceVersion == cand.Metadata.ResourceVersion {
				out[wkKey] = prev
				continue
			}
			prof, ok, err := r.hydrateProfile(ctx, base, "containerprofiles", "ContainerProfile", cand, id)
			if err != nil {
				return nil, fmt.Errorf("get kubescape ContainerProfile %s: %w", ref, err)
			}
			if !ok {
				needFallback = append(needFallback, id)
				continue
			}
			rv := prof.Metadata.ResourceVersion
			if rv == "" {
				rv = cand.Metadata.ResourceVersion
			}
			out[wkKey] = KubescapeWorkloadProfiles{
				Profile:         prof,
				Network:         containerProfileToNetworkNeighborhood(prof),
				ProfileRef:      ref,
				NetworkRef:      ref,
				ResourceVersion: rv,
			}
		}
		if len(needFallback) == 0 {
			continue
		}

		var apList kubescapeProfileList
		if _, err := r.fetchOptionalKubescapeObject(ctx, base+"/applicationprofiles?"+q.Encode(), &apList); err != nil {
			return nil, fmt.Errorf("fetch kubescape ApplicationProfiles for %s/%s: %w", sc.namespace, sc.workloadName, err)
		}

		var nnList kubescapeNetworkNeighborhoodList
		if _, err := r.fetchOptionalKubescapeObject(ctx, base+"/networkneighborhoods?"+q.Encode(), &nnList); err != nil {
			return nil, fmt.Errorf("fetch kubescape NetworkNeighborhoods for %s/%s: %w", sc.namespace, sc.workloadName, err)
		}

		for _, id := range needFallback {
			wkKey := workloadKeyForIdentity(id)
			apCand, profRef := selectBestKubescapeProfile(apList.Items, "ApplicationProfile", id)
			nnCand, nnRef := selectBestNetworkNeighborhood(nnList.Items, id)
			if apCand == nil && nnCand == nil {
				continue
			}

			var apRV, nnRV string
			if apCand != nil {
				apRV = apCand.Metadata.ResourceVersion
			}
			if nnCand != nil {
				nnRV = nnCand.Metadata.ResourceVersion
			}
			if prev, cached := prevCache[wkKey]; cached && prev.ProfileRef == profRef && prev.NetworkRef == nnRef &&
				prev.ResourceVersion != "" && prev.ResourceVersion == combinedKubescapeRV(apRV, nnRV) {
				out[wkKey] = prev
				continue
			}

			var prof *KubescapeProfile
			if apCand != nil {
				var ok bool
				var err error
				prof, ok, err = r.hydrateProfile(ctx, base, "applicationprofiles", "ApplicationProfile", apCand, id)
				if err != nil {
					return nil, fmt.Errorf("get kubescape ApplicationProfile %s: %w", profRef, err)
				}
				if !ok {
					profRef = ""
				} else if prof.Metadata.ResourceVersion != "" {
					apRV = prof.Metadata.ResourceVersion
				}
			}

			var nn *KubescapeNetworkNeighborhood
			if nnCand != nil {
				var ok bool
				var err error
				nn, ok, err = r.hydrateNetworkNeighborhood(ctx, base, nnCand, id)
				if err != nil {
					return nil, fmt.Errorf("get kubescape NetworkNeighborhood %s: %w", nnRef, err)
				}
				if !ok {
					nnRef = ""
				} else if nn.Metadata.ResourceVersion != "" {
					nnRV = nn.Metadata.ResourceVersion
				}
			}

			if prof == nil && nn == nil {
				continue
			}
			out[wkKey] = KubescapeWorkloadProfiles{
				Profile:         prof,
				Network:         nn,
				ProfileRef:      profRef,
				NetworkRef:      nnRef,
				ResourceVersion: combinedKubescapeRV(apRV, nnRV),
			}
		}
	}
	return out, nil
}
