package config

import "testing"

func TestManagedNamespaceHardEdges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*DillConfig)
	}{
		{"missing owner", func(c *DillConfig) { delete(c.Services, "vpn") }},
		{"self", func(c *DillConfig) { c.Services["app"].NetworkOwner = "app" }},
		{"cycle", func(c *DillConfig) { c.Services["vpn"].DependsOn = []string{"app"} }},
		{"optional owner", func(c *DillConfig) { c.Services["app"].Policies = map[string]DependencyPolicy{"vpn": {Optional: true}} }},
		{"conflicting network", func(c *DillConfig) { c.Services["app"].NetworkMode = "host" }},
		{"owner shares host", func(c *DillConfig) { c.Services["vpn"].NetworkMode = "host" }},
		{"weaker propagation", func(c *DillConfig) {
			c.Services["app"].Policies = map[string]DependencyPolicy{"vpn": {OnReplace: "restart"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &DillConfig{Engine: "docker", Services: map[string]*Service{"app": {Image: "app", NetworkOwner: "vpn"}, "vpn": {Image: "vpn"}}}
			tc.mutate(c)
			if BindNetworkOwners(c) == nil && ValidateRuntime(c) == nil {
				t.Fatal("accepted conflicting namespace graph")
			}
		})
	}
	c := &DillConfig{Engine: "docker", Services: map[string]*Service{"app": {Image: "app", NetworkOwner: "vpn"}, "vpn": {Image: "vpn"}}}
	if err := BindNetworkOwners(c); err != nil {
		t.Fatal(err)
	}
	if err := BindNetworkOwners(c); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRuntime(c); err != nil {
		t.Fatal(err)
	}
	s := c.Services["app"]
	if len(s.DependsOn) != 1 || s.Policies["vpn"].OnReplace != "recreate" || s.Conditions["vpn"] != Started {
		t.Fatal("missing or duplicate hard edge")
	}
}
