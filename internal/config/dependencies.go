package config

import (
	"encoding/json"
	"fmt"
)

// DependencyCondition mirrors the Pkl string-literal union.
type DependencyCondition string

const (
	Started   DependencyCondition = "started"
	Healthy   DependencyCondition = "healthy"
	Completed DependencyCondition = "completed"
)

type DependencyPolicy struct {
	Optional  bool
	OnReplace string
}
type dependencyMetadata struct {
	conditions map[string]DependencyCondition
	policies   map[string]DependencyPolicy
}
type dependency struct {
	Required  *bool               `json:"required,omitempty"`
	OnReplace string              `json:"onReplace,omitempty"`
	Service   string              `json:"service"`
	Condition DependencyCondition `json:"condition"`
}

// Normalize only the service dependsOn union before the existing strict decoder.
// Job dependencies and all unrelated fields keep their existing validation.
func decodeDependencies(raw json.RawMessage) (json.RawMessage, map[string]dependencyMetadata, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, nil, err
	}
	var services map[string]json.RawMessage
	if v := obj["services"]; v == nil {
		return raw, nil, nil
	} else if err := json.Unmarshal(v, &services); err != nil {
		return nil, nil, err
	}
	out := map[string]dependencyMetadata{}
	for name, v := range services {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(v, &fields); err != nil {
			return nil, nil, err
		}
		deps := fields["dependsOn"]
		if deps == nil {
			continue
		}
		var items []json.RawMessage
		if err := json.Unmarshal(deps, &items); err != nil {
			return nil, nil, err
		}
		names := make([]string, 0, len(items))
		conditions := map[string]DependencyCondition{}
		var policies map[string]DependencyPolicy
		for _, item := range items {
			var s string
			if len(item) > 0 && item[0] == '"' {
				if err := json.Unmarshal(item, &s); err != nil {
					return nil, nil, err
				}
			} else {
				var d dependency
				if err := decodeStrict(item, &d); err != nil {
					return nil, nil, err
				}
				switch d.Condition {
				case Started, Healthy, Completed:
				default:
					return nil, nil, fmt.Errorf("invalid dependency condition for %q", name)
				}
				s = d.Service
				conditions[s] = d.Condition
				switch d.OnReplace {
				case "", "none":
					d.OnReplace = ""
				case "restart", "recreate":
				default:
					return nil, nil, fmt.Errorf("invalid dependency replacement policy for %q", name)
				}
				if (d.Required != nil && !*d.Required) || d.OnReplace != "" {
					if policies == nil {
						policies = map[string]DependencyPolicy{}
					}
					policies[s] = DependencyPolicy{Optional: d.Required != nil && !*d.Required, OnReplace: d.OnReplace}
				}
			}
			names = append(names, s)
		}
		if len(conditions) != 0 {
			seen := map[string]bool{}
			for _, n := range names {
				if n == "" || seen[n] {
					return nil, nil, fmt.Errorf("empty or duplicate dependency for %q", name)
				}
				seen[n] = true
			}
			fields["dependsOn"], _ = json.Marshal(names)
			services[name], _ = json.Marshal(fields)
			out[name] = dependencyMetadata{conditions, policies}
		}
	}
	if len(out) == 0 {
		return raw, nil, nil
	}
	obj["services"], _ = json.Marshal(services)
	b, err := json.Marshal(obj)
	return b, out, err
}

// MarshalJSON preserves conditions in the effective config shown to operators.
func (s Service) MarshalJSON() ([]byte, error) {
	type plain Service
	if len(s.Conditions) == 0 {
		return json.Marshal(plain(s))
	}
	items := make([]any, 0, len(s.DependsOn))
	for _, n := range s.DependsOn {
		if c, ok := s.Conditions[n]; ok {
			d := dependency{Service: n, Condition: c, OnReplace: s.Policies[n].OnReplace}
			if s.Policies[n].Optional {
				v := false
				d.Required = &v
			}
			items = append(items, d)
		} else {
			items = append(items, n)
		}
	}
	return json.Marshal(struct {
		plain
		Depends []any `json:"dependsOn"`
	}{plain(s), items})
}
