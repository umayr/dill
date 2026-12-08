package importer

import (
	"strings"
	"testing"

	"github.com/umayr/dill/internal/config"
	"gopkg.in/yaml.v3"
)

func node(s string) *yaml.Node {
	var n yaml.Node
	_ = yaml.Unmarshal([]byte(s), &n)
	return n.Content[0]
}

func TestParseExternalVolumes(t *testing.T) {
	got, err := parseExternalVolumes(node("data: {external: true, name: engine-data}"))
	if err != nil {
		t.Fatal(err)
	}
	want := config.VolumeDeclaration{Ownership: config.VolumeExternal, Name: "engine-data"}
	if got["data"].Ownership != want.Ownership || got["data"].Name != want.Name {
		t.Fatalf("unexpected declaration: %#v", got)
	}
	for _, input := range []string{
		"data: {external: true}",
		"data: {external: false, name: engine-data}",
		"data: {external: 'true', name: engine-data}",
		"data: {external: true, name: 'bad/name'}",
		"data: {external: true, name: same}\nother: {external: true, name: same}",
		"data: {external: true, name: engine-data, driver: x}",
		"data: {external: true, name: $ENGINE}",
	} {
		out, err := parseExternalVolumes(node(input))
		if err == nil || out != nil {
			t.Fatalf("input accepted or partial output: %s", input)
		}
		if strings.Contains(err.Error(), "engine-data") || strings.Contains(err.Error(), "bad/name") {
			t.Fatalf("error leaked input: %v", err)
		}
	}
}

func TestParseExternalMount(t *testing.T) {
	d := map[string]config.VolumeDeclaration{"data": {Ownership: config.VolumeExternal, Name: "engine-data"}}
	for _, tc := range []struct {
		text, target string
		ro           bool
	}{{"data:/var/lib/data:ro", "/var/lib/data", true}, {"data:/var/lib/data:rw", "/var/lib/data", false}} {
		m, yes, err := parseExternalMount(node(tc.text), d)
		if err != nil || !yes || m.source != "data" || m.target != tc.target || m.readOnly != tc.ro {
			t.Fatalf("%s: %#v %v %v", tc.text, m, yes, err)
		}
	}
	m, yes, err := parseExternalMount(node("{type: volume, source: data, target: /data, read_only: true}"), d)
	if err != nil || !yes || !m.readOnly || m.target != "/data" {
		t.Fatalf("long form: %#v %v %v", m, yes, err)
	}
	for _, text := range []string{"unknown:/data", "data:relative", "data:/a/../b", "data:/data:z", "data:/data:ro:extra", `"data:/data:"`, "{type: volume, source: data, target: /data, volume: {nocopy: true}}", "{type: volume, source: data, target: /data, read_only: 'true'}", "data:/data:$MODE"} {
		out, handled, err := parseExternalMount(node(text), d)
		if err == nil || handled || out != (mount{}) {
			t.Fatalf("accepted invalid mount %q", text)
		}
	}
	_, handled, err := parseExternalMount(node("./host:/data"), d)
	if err != nil || handled {
		t.Fatalf("bind delegated: handled=%v err=%v", handled, err)
	}
	_, handled, err = parseExternalMount(node("/host:/data"), d)
	if err != nil || handled {
		t.Fatalf("absolute bind delegated: handled=%v err=%v", handled, err)
	}
}
