// Package metricsdocker is the native Linux Docker source for
// metricscollect. Every operation goes through the collector's call and byte
// budget over one Unix connection to the enrolled engine socket. It never
// retries or redials: losing that connection is a lost binding.
package metricsdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/umayr/dill/internal/metricscollect"
	"github.com/umayr/dill/internal/metricsmodel"
)

const (
	// MinOneShotAPI is the first Docker API version with one-shot stats, which
	// returns without waiting for a second collector tick.
	minOneShotMajor, minOneShotMinor = 1, 41

	maxInfoBytes  = 256 << 10
	maxListBytes  = 2 << 20
	maxStatsBytes = 256 << 10
)

var (
	fullID     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	apiVersion = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})$`)

	errEngine = errors.New("docker metrics source unavailable")
)

// Config selects the engine socket and, for tests, the procfs and peer
// credential lookup. The zero values for ProcRoot and PeerPID select the
// real ones.
type Config struct {
	Socket   string
	ProcRoot string
	PeerPID  func(*net.UnixConn) (int, error)
}

func (c Config) root() string {
	if c.ProcRoot == "" {
		return "/proc"
	}
	return c.ProcRoot
}

func (c Config) peer() func(*net.UnixConn) (int, error) {
	if c.PeerPID != nil {
		return c.PeerPID
	}
	return peerPID
}

// Probe dials the engine socket once and reports whether the daemon behind it
// is provably local to this agent (see Local). It performs no engine request.
func (c Config) Probe(ctx context.Context) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return errEngine
	}
	defer conn.Close()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return errEngine
	}
	return Local(c.root(), c.peer(), unix)
}

// Local proves that the process serving conn is dockerd in this agent's mount
// and PID namespaces, so this agent's procfs describes the daemon's host. It
// uses SO_PEERCRED, which names whichever process created the listening
// socket: a socket-activated daemon, a proxy such as socat or
// docker-socket-proxy, a rootless daemon, or a daemon in another namespace
// fails closed. Reading another account's /proc/<pid>/exe and ns links needs
// ptrace read permission (root or CAP_SYS_PTRACE); without it the check fails
// closed too.
func Local(procRoot string, peer func(*net.UnixConn) (int, error), conn *net.UnixConn) error {
	pid, err := peer(conn)
	if err != nil || pid <= 0 {
		return errors.New("daemon locality unproven")
	}
	exe, err := os.Readlink(fmt.Sprintf("%s/%d/exe", procRoot, pid))
	if err != nil || exe == "" || exe[0] != '/' || exe[strings.LastIndexByte(exe, '/')+1:] != "dockerd" {
		return errors.New("daemon locality unproven")
	}
	for _, ns := range []string{"mnt", "pid"} {
		theirs, err1 := os.Readlink(fmt.Sprintf("%s/%d/ns/%s", procRoot, pid, ns))
		ours, err2 := os.Readlink(fmt.Sprintf("%s/self/ns/%s", procRoot, ns))
		if err1 != nil || err2 != nil || !strings.HasPrefix(ours, ns+":[") || theirs != ours {
			return errors.New("daemon locality unproven")
		}
	}
	return nil
}

// Verify returns the collector's verifier. Each call dials its own single
// connection, checks the live daemon ID against enrollment, proves locality
// and (for API 1.41 and newer) enables one-shot sampling.
func (c Config) Verify() metricscollect.VerifyDaemon {
	return func(ctx context.Context, budget metricscollect.ReadBudget, expectedDaemonID string) (metricscollect.BoundSources, error) {
		b := &binding{cfg: c}
		var out metricscollect.BoundSources
		out.Release = b.release
		if expectedDaemonID == "" {
			return out, errEngine
		}
		b.transport = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if !b.dialed.CompareAndSwap(false, true) {
					return nil, metricscollect.ErrDaemonUnverified // never reconnect
				}
				conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
				if err == nil {
					b.setConn(conn)
				}
				return conn, err
			},
			MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, DisableCompression: true,
			MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: metricscollect.CallTimeout,
		}
		b.client = &http.Client{Transport: b.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

		var info struct {
			ID string `json:"ID"`
		}
		var version string
		err := budget.Do(func(ctx context.Context) error {
			header, err := b.get(ctx, budget, "/info", maxInfoBytes, &info)
			version = header.Get("Api-Version")
			return err
		})
		if err != nil {
			return out, err
		}
		if info.ID == "" {
			return out, errEngine
		}
		if info.ID != expectedDaemonID {
			return out, metricscollect.ErrDaemonUnverified
		}
		// Host data is trustworthy only for a daemon on this agent's host. Other
		// sources do not depend on locality.
		unix := b.unixConn()
		if unix != nil && Local(c.root(), c.peer(), unix) == nil {
			out.Host = metricscollect.NewHostMemorySource(true, func(context.Context) (io.ReadCloser, error) {
				return os.Open(c.root() + "/meminfo")
			})
		}
		out.Inventory = b.inventory
		if oneShot(version) {
			out.Memory, out.MemoryCallLimit = b.memory, 1
		}
		return out, nil
	}
}

func oneShot(header string) bool {
	m := apiVersion.FindStringSubmatch(header)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > minOneShotMajor || major == minOneShotMajor && minor >= minOneShotMinor
}

type binding struct {
	cfg       Config
	client    *http.Client
	transport *http.Transport
	dialed    atomic.Bool
	mu        sync.Mutex
	conn      net.Conn
}

func (b *binding) setConn(c net.Conn) { b.mu.Lock(); b.conn = c; b.mu.Unlock() }
func (b *binding) unixConn() *net.UnixConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	u, _ := b.conn.(*net.UnixConn)
	return u
}

func (b *binding) release() {
	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}
	b.mu.Lock()
	if b.conn != nil {
		_ = b.conn.Close()
	}
	b.mu.Unlock()
}

// get performs one GET inside an already admitted operation, decoding at most
// limit bytes of JSON metered against the shared byte budget. A body larger
// than limit, trailing data or a non-200 status is a failure.
func (b *binding) get(ctx context.Context, budget metricscollect.ReadBudget, path string, limit int64, into any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, errEngine
	}
	res, err := b.client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) && errors.Is(uerr.Err, metricscollect.ErrDaemonUnverified) {
			return nil, metricscollect.ErrDaemonUnverified
		}
		return nil, errEngine
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.Header, errEngine
	}
	if res.ContentLength > limit {
		return res.Header, errEngine
	}
	body, err := io.ReadAll(io.LimitReader(budget.Reader(res.Body), limit+1))
	if err != nil {
		return res.Header, err
	}
	if int64(len(body)) > limit || ctx.Err() != nil {
		return res.Header, errEngine
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if dec.Decode(into) != nil {
		return res.Header, errEngine
	}
	if _, err := dec.Token(); err != io.EOF {
		return res.Header, errEngine
	}
	return res.Header, nil
}

const listPath = "/containers/json?all=1&filters=%7B%22label%22%3A%5B%22dill.managed%3Dtrue%22%5D%7D"

type listRow struct {
	ID     string            `json:"Id"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

// inventory lists the containers the engine labels dill.managed=true. The
// population covered, and proven exhaustive, is exactly those containers.
// Identity is the full container ID; a restart that keeps the ID is the same
// identity. A container missing its stack or service label is not owned.
func (b *binding) inventory(ctx context.Context, budget metricscollect.ReadBudget, maxCandidates int) (metricscollect.Inventory, error) {
	var rows []listRow
	var observed time.Time
	err := budget.Do(func(ctx context.Context) error {
		if _, err := b.get(ctx, budget, listPath, maxListBytes, &rows); err != nil {
			return err
		}
		observed = time.Now()
		return nil
	})
	if err != nil {
		return metricscollect.Inventory{}, err
	}
	if len(rows) > maxCandidates {
		return metricscollect.Inventory{}, nil // not exhaustive; no truncation
	}
	list := metricscollect.Inventory{Exhaustive: true, SourceTime: metricsmodel.SourceTime{At: observed, Verified: true}}
	for _, row := range rows {
		if !fullID.MatchString(row.ID) {
			return metricscollect.Inventory{}, errEngine
		}
		id := metricsmodel.ContainerIdentity{ID: row.ID, Incarnation: row.ID}
		switch row.State {
		case "running":
			id.State = metricsmodel.StateRunning
		case "created", "exited", "dead":
			id.State = metricsmodel.StateStopped
		}
		id.Ownership = metricsmodel.OwnershipNotOwned
		if row.Labels["dill.managed"] == "true" && row.Labels["dill.stack"] != "" && row.Labels["dill.service"] != "" {
			id.Ownership = metricsmodel.OwnershipDill
		}
		list.Candidates = append(list.Candidates, id)
	}
	return list, nil
}

// memory takes one one-shot stats reading. The reply must echo the same
// container ID and its own read time proves its age.
func (b *binding) memory(ctx context.Context, budget metricscollect.ReadBudget, id metricsmodel.ContainerIdentity) (metricsmodel.ContainerMemoryObservation, error) {
	if !fullID.MatchString(id.ID) {
		return metricsmodel.ContainerMemoryObservation{}, errEngine
	}
	var stats struct {
		ID     string    `json:"id"`
		Read   time.Time `json:"read"`
		Memory struct {
			Usage *uint64 `json:"usage"`
		} `json:"memory_stats"`
	}
	err := budget.Do(func(ctx context.Context) error {
		_, err := b.get(ctx, budget, "/containers/"+id.ID+"/stats?stream=false&one-shot=true", maxStatsBytes, &stats)
		return err
	})
	if err != nil {
		return metricsmodel.ContainerMemoryObservation{}, err
	}
	out := metricsmodel.ContainerMemoryObservation{Identity: id, SourceTime: metricsmodel.SourceTime{At: stats.Read, Verified: !stats.Read.IsZero()}}
	out.Identity.ID = stats.ID // a mismatch is preserved for the collector to reject
	if stats.Memory.Usage != nil {
		out.UsageBytes = metricsmodel.UintReading{Value: *stats.Memory.Usage, Present: true}
	}
	return out, nil
}
