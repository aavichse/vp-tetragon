// SPDX-License-Identifier: Apache-2.0
package tracingpolicy

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// CodePolicy shares Tetragon's lifecycle identity while keeping its
// artifact and selectors outside the Kubernetes TracingPolicy schema.
type CodePolicy struct {
	GenericTracingPolicy
	SHA256    string
	Selectors []CodePolicySelector
}

type CodePolicySelector struct {
	MatchBinaries []CodePolicyBinarySelector `json:"matchBinaries"`
}

type CodePolicyBinarySelector struct {
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

// AsCodePolicy preserves the original policy type across the gRPC domain wrapper.
func AsCodePolicy(tp TracingPolicy) (*CodePolicy, bool) {
	if wrapper, ok := tp.(interface{ Unwrap() TracingPolicy }); ok {
		tp = wrapper.Unwrap()
	}
	cp, ok := tp.(*CodePolicy)
	return cp, ok
}

var (
	codePolicyName   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	codePolicyDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func parseCodePolicy(data string) (TracingPolicy, error) {
	var doc struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			Artifact   string               `json:"artifact"`
			SHA256     string               `json:"sha256"`
			ABI        string               `json:"abi"`
			Mode       string               `json:"mode"`
			Selectors  []CodePolicySelector `json:"selectors"`
			Parameters struct {
				CollectStatistics bool `json:"collectStatistics"`
			} `json:"parameters"`
		} `json:"spec"`
	}
	// Decode exactly one document and use the same case-sensitive JSON
	// field names in builds with and without Kubernetes support.
	dec := yaml.NewDecoder(strings.NewReader(data))
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid CodePolicy: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("expected one CodePolicy document")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid CodePolicy: %w", err)
	}
	if err := json.Unmarshal(b, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid CodePolicy: %w", err)
	}
	if doc.APIVersion != "vp.example.org/v1alpha1" || doc.Kind != "CodePolicy" {
		return nil, fmt.Errorf("expected vp.example.org/v1alpha1 CodePolicy")
	}
	if !codePolicyName.MatchString(doc.Metadata.Name) {
		return nil, fmt.Errorf("CodePolicy metadata.name must be a DNS label")
	}
	s := doc.Spec
	if s.Artifact != "vp_demo.o" || s.ABI != "vp-demo-exec-v1" {
		return nil, fmt.Errorf("CodePolicy requires vp_demo.o with ABI vp-demo-exec-v1")
	}
	if !codePolicyDigest.MatchString(s.SHA256) {
		return nil, fmt.Errorf("CodePolicy spec.sha256 must be 64 lowercase hex digits")
	}
	if s.Mode != "Monitor" || !s.Parameters.CollectStatistics {
		return nil, fmt.Errorf("CodePolicy requires Monitor mode and collectStatistics: true")
	}
	return &CodePolicy{
		GenericTracingPolicy: GenericTracingPolicy{
			TypeMeta: TypeMeta{Kind: doc.Kind, APIVersion: doc.APIVersion},
			Metadata: ObjectMeta{Name: doc.Metadata.Name},
		},
		SHA256:    s.SHA256,
		Selectors: s.Selectors,
	}, nil
}
