package coordination

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	dockertypes "github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
)

const pilotSocket = "/var/run/docker.sock"
const pilotImagePrefix = "docker.io/library/busybox@sha256:"

type localStopDockerFixture struct {
	Scope     localStopEnrollment
	ImageID   string
	StartedAt string
	Request   string
}

func localStopPilotDocker(ctx context.Context, daemon string) (*Target, *client.Client, error) {
	target, err := Qualify(ctx, Qualification{Layout: NativeDockerLayout, Socket: pilotSocket, DaemonID: daemon})
	if err != nil {
		return nil, nil, err
	}
	if !target.BrokerRootful() || target.NativeLinuxSocketDigest() == "" {
		_ = target.Close()
		return nil, nil, errLocalStopRoot
	}
	cli, err := client.NewClientWithOpts(client.WithHost(Endpoint), client.WithHTTPClient(target.Client()), client.WithAPIVersionNegotiation())
	if err != nil {
		_ = target.Close()
		return nil, nil, errLocalStopRoot
	}
	return target, cli, nil
}

func localStopPilotDockerOps(cli *client.Client, target *Target, f localStopDockerFixture) (
	func(context.Context) (localStopPilotView, error), func(context.Context, string) error,
) {
	e := f.Scope
	observe := func(ctx context.Context) (localStopPilotView, error) {
		var unavailable localStopPilotView
		info, err := cli.ContainerInspect(ctx, e.ContainerID)
		if err != nil || info.ContainerJSONBase == nil || info.Config == nil || info.State == nil || info.HostConfig == nil ||
			info.ID != e.ContainerID || info.Name != "/"+e.Container || info.Image != f.ImageID || len(info.Mounts) != 0 ||
			info.Config.Labels["dill.managed"] != "true" || info.Config.Labels["dill.stack"] != e.Stack || info.Config.Labels["dill.service"] != "web" ||
			info.HostConfig.Privileged || info.HostConfig.AutoRemove || info.HostConfig.NetworkMode != container.NetworkMode(e.Bridge) ||
			info.HostConfig.PidMode != "" || info.HostConfig.IpcMode.IsContainer() || info.RestartCount != 0 ||
			info.State.StartedAt != f.StartedAt || info.State.Paused || info.State.Restarting || info.State.Dead ||
			(info.State.Running && info.State.Status != "running") || (!info.State.Running && info.State.Status != "exited") {
			return unavailable, errLocalStopRoot
		}
		members, err := cli.ContainerList(ctx, container.ListOptions{All: true, Filters: filters.NewArgs(filters.Arg("label", "dill.stack="+e.Stack))})
		if err != nil || len(members) != 1 || members[0].ID != e.ContainerID {
			return unavailable, errLocalStopRoot
		}
		bridge, err := cli.NetworkInspect(ctx, e.BridgeID, dockertypes.NetworkInspectOptions{})
		if err != nil || bridge.ID != e.BridgeID || bridge.Name != e.Bridge || bridge.Driver != "bridge" || !bridge.Internal ||
			bridge.Labels["dill.managed"] != "true" || bridge.Labels["dill.stack"] != e.Stack {
			return unavailable, errLocalStopRoot
		}
		if info.State.Running && len(bridge.Containers) != 1 {
			return unavailable, errLocalStopRoot
		}
		for id := range bridge.Containers {
			if id != e.ContainerID {
				return unavailable, errLocalStopRoot
			}
		}
		return localStopPilotView{Target: target.Identity(), Scope: e, Running: info.State.Running}, nil
	}
	stop := func(ctx context.Context, id string) error {
		if id != e.ContainerID {
			return errLocalStopRoot
		}
		return stopLocalStopPilotDocker(ctx, target.Client(), id)
	}
	return observe, stop
}

// Test-only; the engine-specific environment must be supplied independently
// on the disposable host before this fixture will even connect to Docker.
func TestLocalStopPilotNativeDocker(t *testing.T) {
	if !allowNativeStopPilot(os.Getenv("DILL_TEST_NATIVE_STOP_PILOT"), os.Getenv("RUNNER_ENVIRONMENT"), os.Geteuid()) {
		t.Skip("requires explicit grant on a disposable rootful GitHub-hosted Linux runner")
	}
	for _, file := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Fatal("refusing a containerized or unverified runner")
		}
	}
	daemon := os.Getenv("DILL_TEST_NATIVE_STOP_DAEMON")
	targetIdentity, err := DockerIdentity(daemon)
	if err != nil {
		t.Fatal("missing independently enrolled native Docker identity")
	}
	image := os.Getenv("DILL_TEST_NATIVE_STOP_IMAGE")
	if digest, ok := strings.CutPrefix(image, pilotImagePrefix); !ok || !hexID(digest, 64) {
		t.Fatal("requires a preloaded immutable BusyBox image")
	}

	// The child never creates, restarts, removes, or discovers a new scope.
	runLocalStopTestWriter(25*time.Second, func(ctx context.Context, path, root string, checkpoint func(string) error) error {
		var f localStopDockerFixture
		if err := json.Unmarshal([]byte(os.Getenv("DILL_TEST_NATIVE_STOP_FIXTURE")), &f); err != nil || !localStopOperationID(f.Request) {
			return errLocalStopRoot
		}
		target, cli, err := localStopPilotDocker(ctx, daemon)
		if err != nil {
			return err
		}
		defer target.Close()
		if target.Identity() != targetIdentity {
			return errLocalStopRoot
		}
		observe, stop := localStopPilotDockerOps(cli, target, f)
		req := localStopSelection{ID: f.Request, Target: targetIdentity, Stack: f.Scope.Stack, Selection: localStopPilotSelection(targetIdentity, f.Scope)}
		return runLocalStopPilot(ctx, path, root, req, observe, stop, checkpoint)
	})
	if os.Getenv("DILL_TEST_NATIVE_STOP_FIXTURE") != "" {
		t.Fatal("unexpected native fixture data outside the child")
	}

	for _, crash := range []bool{false, true} {
		t.Run(fmt.Sprintf("loss=%t", crash), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			target, cli, err := localStopPilotDocker(ctx, daemon)
			if err != nil || target.Identity() != targetIdentity {
				t.Fatal("native fixture qualification failed", err)
			}
			// Keep the qualified parent connection through independent
			// inspection and cleanup. Never fall back to an ambient client.
			t.Cleanup(func() { _ = target.Close() })
			var nonce [8]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			stack := "dillstoppilot" + hex.EncodeToString(nonce[:])
			inspected, _, err := cli.ImageInspectWithRaw(ctx, image)
			if err != nil || !strings.HasPrefix(inspected.ID, "sha256:") || !hexID(inspected.ID[7:], 64) {
				t.Fatal("pinned fixture image not present; the test does not pull", err)
			}
			labels := map[string]string{"dill.managed": "true", "dill.stack": stack}
			bridge, err := cli.NetworkCreate(ctx, stack, dockertypes.NetworkCreate{Driver: "bridge", Internal: true, Labels: labels})
			if err != nil || !hexID(bridge.ID, 64) {
				t.Fatal("fixture bridge creation failed", err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cli.NetworkRemove(ctx, bridge.ID); err != nil {
					t.Error("could not clean up exact fixture bridge", err)
				}
			})
			create := func(name, mode string, owned bool) string {
				t.Helper()
				var cfgLabels map[string]string
				if owned {
					cfgLabels = map[string]string{"dill.managed": "true", "dill.stack": stack, "dill.service": "web"}
				}
				out, err := cli.ContainerCreate(ctx, &container.Config{Image: inspected.ID, Cmd: []string{"sleep", "180"}, Labels: cfgLabels},
					&container.HostConfig{NetworkMode: container.NetworkMode(mode)}, nil, nil, name)
				if err != nil || !hexID(out.ID, 64) {
					t.Fatal("fixture container creation failed", err)
				}
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					if err := cli.ContainerRemove(ctx, out.ID, container.RemoveOptions{Force: true}); err != nil {
						t.Error("could not clean up exact fixture container", err)
					}
				})
				if err := cli.ContainerStart(ctx, out.ID, container.StartOptions{}); err != nil {
					t.Fatal("fixture start failed", err)
				}
				return out.ID
			}
			started := func(id string) string {
				t.Helper()
				info, err := cli.ContainerInspect(ctx, id)
				if err != nil || info.ContainerJSONBase == nil || info.ID != id || info.State == nil || !info.State.Running || info.State.StartedAt == "" {
					t.Fatal("fixture identity or running state missing", err)
				}
				return info.State.StartedAt
			}
			e := localStopEnrollment{Stack: stack, Container: stack + "_web", Bridge: stack, BridgeID: bridge.ID}
			e.ContainerID = create(e.Container, stack, true)
			other := create(stack+"_sentinel", "none", false)
			otherStarted := started(other)
			f := localStopDockerFixture{Scope: e, ImageID: inspected.ID, StartedAt: started(e.ContainerID), Request: "op_" + strings.Repeat("1", 32)}
			path := filepath.Join(t.TempDir(), "ops")
			root, err := initLocalStopRoot(path, localStopProfile{Version: localStopRootVersion, Target: targetIdentity, Stacks: []localStopEnrollment{e}})
			if err != nil {
				t.Fatal(err)
			}
			req := localStopSelection{ID: f.Request, Target: targetIdentity, Stack: e.Stack, Selection: localStopPilotSelection(targetIdentity, e)}
			observe, stop := localStopPilotDockerOps(cli, target, f)
			original := localStopPilotView{Target: targetIdentity, Scope: e, Running: true}
			if got, err := observe(ctx); err != nil || got != original {
				t.Fatal("fixture did not qualify as exactly one owned service", err)
			}
			want := localStopOutcome{localStopTerminal, "succeeded", "complete"}
			var before map[string]string
			if crash {
				raw, _ := json.Marshal(f)
				killLocalStopTestWriter(t, ctx, "TestLocalStopPilotNativeDocker", "effect-observed-before-commit", path, root, func() {
					before = snapshotTestLocalStopRoot(t, path)
					original.Running = false
					if got, err := observe(ctx); err != nil || got != original || started(other) != otherStarted {
						t.Fatal("parent did not independently observe the exact Stop effect before SIGKILL", err)
					}
					if _, exists := before[commitName(req.ID, false)]; exists {
						t.Fatal("child already committed terminal evidence before the kill")
					}
				}, "DILL_TEST_NATIVE_STOP_PILOT=1", "RUNNER_ENVIRONMENT=github-hosted", "DILL_TEST_NATIVE_STOP_DAEMON="+daemon,
					"DILL_TEST_NATIVE_STOP_IMAGE="+image, "DILL_TEST_NATIVE_STOP_FIXTURE="+string(raw))
				want = localStopOutcome{localStopUnresolved, "unknown", "unknown"}
			} else {
				if err := runLocalStopPilot(ctx, path, root, req, observe, stop, nil); err != nil {
					t.Fatal("fixture Stop did not commit", err)
				}
				before = snapshotTestLocalStopRoot(t, path)
			}
			if got := inspectLocalStopOutcome(ctx, path, root, req); got != want {
				t.Fatalf("exact offline Stop outcome = %+v, want %+v", got, want)
			}
			// Check durable replay denial without sending another engine call.
			newRequest := req
			newRequest.ID = "op_" + strings.Repeat("2", 32)
			if persistLocalStopBinding(ctx, path, root, req) == nil ||
				(crash && persistLocalStopBinding(ctx, path, root, newRequest) == nil) ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("read or refused admission changed original evidence")
			}
			original.Running = false
			if got, err := observe(ctx); err != nil || got != original || started(other) != otherStarted {
				t.Fatal("inspection or denied admission changed fixture resources", err)
			}
			t.Logf("verified retained container, bridge and unrelated sentinel; exact offline outcome=%s", want.State)
		})
	}
}
