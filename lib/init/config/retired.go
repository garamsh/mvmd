package config

import (
	"fmt"

	"go.yaml.in/yaml/v4"
)

// RetiredFields returns the path of each field in a naru.yaml that naru ADR 0114 retired and Parse
// refuses, in the order spec holds them: controlPlane when true, spec.node,
// spec.network.bridgeNetfilter and a service's keptPair. It returns none for a document that is
// not YAML of that shape.
func RetiredFields(data []byte) []string {
	var doc struct {
		Spec struct {
			ControlPlane any              `yaml:"controlPlane"`
			Node         any              `yaml:"node"`
			Network      map[string]any   `yaml:"network"`
			Services     []map[string]any `yaml:"services"`
		} `yaml:"spec"`
	}
	if err := yaml.Load(data, &doc); err != nil {
		return nil
	}
	var out []string
	if doc.Spec.ControlPlane == true {
		out = append(out, "spec.controlPlane")
	}
	if doc.Spec.Node != nil {
		out = append(out, "spec.node")
	}
	if _, ok := doc.Spec.Network["bridgeNetfilter"]; ok {
		out = append(out, "spec.network.bridgeNetfilter")
	}
	for i, s := range doc.Spec.Services {
		if s["controlPlane"] == true {
			out = append(out, fmt.Sprintf("spec.services[%d].controlPlane", i))
		}
		if _, ok := s["keptPair"]; ok {
			out = append(out, fmt.Sprintf("spec.services[%d].keptPair", i))
		}
	}
	return out
}
