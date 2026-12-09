package importer

import (
	"fmt"
	"path"
	"strings"

	"github.com/umayr/dill/internal/config"
	"gopkg.in/yaml.v3"
)

// parseExternalVolumes accepts only Compose declarations that identify an
// already-existing engine volume; no creation settings are permitted.
func parseExternalVolumes(n *yaml.Node) (map[string]config.VolumeDeclaration, error) {
	out := make(map[string]config.VolumeDeclaration)
	if n == nil {
		return out, nil
	}
	if n.Kind != yaml.MappingNode || len(n.Content)%2 != 0 {
		return nil, fmt.Errorf("invalid external volume declarations")
	}
	seen := map[string]bool{}
	for i := 0; i < len(n.Content); i += 2 {
		key, v := n.Content[i], n.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || !serviceName.MatchString(key.Value) {
			return nil, fmt.Errorf("invalid external volume declarations")
		}
		fields, err := mapping(v, "volume", "external", "name")
		if err != nil || len(fields) != 2 {
			return nil, fmt.Errorf("invalid external volume declarations")
		}
		external := fields["external"]
		if external == nil || external.Kind != yaml.ScalarNode || external.Tag != "!!bool" || external.Value != "true" {
			return nil, fmt.Errorf("invalid external volume declarations")
		}
		name, err := literal(fields["name"], "volume name")
		if err != nil || strings.TrimSpace(name) == "" || !serviceName.MatchString(name) || seen[name] {
			return nil, fmt.Errorf("invalid external volume declarations")
		}
		seen[name] = true
		out[key.Value] = config.VolumeDeclaration{Ownership: config.VolumeExternal, Name: name}
	}
	return out, nil
}

// parseExternalMount recognizes mounts referencing a declared external volume.
// false indicates a non-volume mount that should be handled by the bind parser.
func parseExternalMount(n *yaml.Node, declarations map[string]config.VolumeDeclaration) (mount, bool, error) {
	bad := func() (mount, bool, error) { return mount{}, false, fmt.Errorf("invalid external volume mount") }
	var source, target, mode string
	readOnly := false
	if n == nil {
		return bad()
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		if strings.Contains(n.Value, "$") {
			return bad()
		}
		parts := strings.Split(n.Value, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return bad()
		}
		source, target = parts[0], parts[1]
		if len(parts) == 3 {
			mode = parts[2]
			if mode == "" {
				return bad()
			}
		}
		if path.IsAbs(source) || strings.HasPrefix(source, ".") {
			return mount{}, false, nil
		}
	} else if n.Kind == yaml.MappingNode {
		if len(n.Content)%2 != 0 {
			return bad()
		}
		// Determine type before applying the volume-specific allowlist.
		typeNode := (*yaml.Node)(nil)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
				return bad()
			}
			if k.Value == "type" {
				typeNode = n.Content[i+1]
			}
		}
		if typeNode == nil {
			return mount{}, false, nil
		}
		t, err := literal(typeNode, "mount type")
		if err != nil {
			return bad()
		}
		if t != "volume" {
			return mount{}, false, nil
		}
		fields, err := mapping(n, "mount", "type", "source", "target", "read_only")
		if err != nil {
			return bad()
		}
		source, err = literal(fields["source"], "mount source")
		if err != nil {
			return bad()
		}
		target, err = literal(fields["target"], "mount target")
		if err != nil {
			return bad()
		}
		if fields["read_only"] != nil {
			r := fields["read_only"]
			if r.Kind != yaml.ScalarNode || r.Tag != "!!bool" || (r.Value != "true" && r.Value != "false") {
				return bad()
			}
			readOnly = r.Value == "true"
		}
	} else {
		return bad()
	}
	if source == "" || !serviceName.MatchString(source) {
		return bad()
	}
	decl, ok := declarations[source]
	if !ok || decl.Ownership != config.VolumeExternal {
		return bad()
	}
	if mode != "" {
		if mode != "ro" && mode != "rw" {
			return bad()
		}
		readOnly = mode == "ro"
	}
	if !path.IsAbs(target) || path.Clean(target) != target || strings.Contains(target, "\\") {
		return bad()
	}
	return mount{source: source, target: target, readOnly: readOnly}, true, nil
}
