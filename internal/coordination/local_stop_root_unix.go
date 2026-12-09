//go:build linux || darwin

package coordination

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/sys/unix"
)

const (
	localStopRootVersion = "dill.local-stop-root/2"
	localStopKeyName     = "local-stop-v2.key"
	localStopProfileName = "local-stop-v2.json"
	localStopRootMaxFile = 4096
)

var (
	errLocalStopRoot   = errors.New("private local Stop root unavailable")
	localStopName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	localStopAdmission = sha256.Sum256([]byte("dill-local-stop-admission-v2"))
	// Keep this one empty lock entry so the old opener fails on a populated
	// root without identity.key, without even creating a bootstrap lock.
	localStopLegacyBootstrap = sha256.Sum256([]byte("dill-coordination-bootstrap-v1"))
)

type localStopEnrollment struct {
	Stack       string `json:"stack"`
	Container   string `json:"container"`
	ContainerID string `json:"containerId"`
	Bridge      string `json:"bridge"`
	BridgeID    string `json:"bridgeId"`
}

type localStopProfile struct {
	Version string                `json:"version"`
	Target  string                `json:"target"`
	Stacks  []localStopEnrollment `json:"stacks"`
}

func encodeLocalStopProfile(p localStopProfile) ([]byte, error) {
	if p.Version != localStopRootVersion || !hexID(p.Target, 64) || len(p.Stacks) < 1 || len(p.Stacks) > 2 {
		return nil, errLocalStopRoot
	}
	last := ""
	containers, bridges, ids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range p.Stacks {
		if !localStopName.MatchString(e.Stack) || !localStopName.MatchString(e.Container) || !localStopName.MatchString(e.Bridge) ||
			e.Stack <= last || containers[e.Container] || bridges[e.Bridge] || !hexID(e.ContainerID, 64) || !hexID(e.BridgeID, 64) ||
			e.ContainerID == e.BridgeID || ids[e.ContainerID] || ids[e.BridgeID] {
			return nil, errLocalStopRoot
		}
		last = e.Stack
		containers[e.Container], bridges[e.Bridge] = true, true
		ids[e.ContainerID], ids[e.BridgeID] = true, true
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > localStopRootMaxFile {
		return nil, errLocalStopRoot
	}
	return data, nil
}

func localStopLockFiles(s *State, p localStopProfile) []string {
	var files []string
	add := func(key [32]byte) { files = append(files, hex.EncodeToString(key[:])+".lock") }
	add(localStopAdmission)
	add(localStopLegacyBootstrap)
	for _, e := range p.Stacks {
		for _, key := range localStopScopeKeys(s, p.Target, e) {
			add(key)
		}
	}
	return files
}

func localStopScopeKeys(s *State, target string, e localStopEnrollment) [][32]byte {
	return keysFor(s, Record{Target: target, Stack: s.token("stack", e.Stack), Resources: []Resource{
		{Kind: "container", ID: s.token("resource:container", e.Container)},
		{Kind: "network", ID: s.token("resource:network", e.Bridge)},
	}})
}

func localStopRootBinding(s *State, data []byte) (string, error) {
	scope, err := s.NamedPreflightScope()
	if err != nil {
		return "", errLocalStopRoot
	}
	return "sha256:" + s.token(localStopRootVersion, scope+"\x00"+string(data)), nil
}

// initLocalStopRoot creates only a new root under an operator-owned parent.
// Never reinitializes or cleans up on uncertainty. No callers are wired yet.
func initLocalStopRoot(path string, profile localStopProfile) (string, error) {
	data, err := encodeLocalStopProfile(profile)
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "", errLocalStopRoot
	}
	parent, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", errLocalStopRoot
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return "", errLocalStopRoot
	}
	name := filepath.Base(path)
	if unix.Mkdirat(parent, name, 0700) != nil {
		return "", errLocalStopRoot
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", errLocalStopRoot
	}
	s := &State{dir: os.NewFile(uintptr(fd), "local Stop root"), key: make([]byte, 32)}
	defer s.Close()
	defer clear(s.key)
	if !privateLocalStopDir(fd) {
		return "", errLocalStopRoot
	}
	if _, err := rand.Read(s.key); err != nil || writeLocalStopInitFile(fd, localStopKeyName, s.key) != nil {
		return "", errLocalStopRoot
	}
	for _, name := range localStopLockFiles(s, profile) {
		if writeLocalStopInitFile(fd, name, nil) != nil {
			return "", errLocalStopRoot
		}
	}
	if writeLocalStopInitFile(fd, localStopProfileName, data) != nil || s.dir.Sync() != nil || unix.Fsync(parent) != nil {
		return "", errLocalStopRoot
	}
	return localStopRootBinding(s, data)
}

func privateLocalStopDir(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Uid == uint32(os.Geteuid()) && st.Mode&(unix.S_IFMT|07777) == unix.S_IFDIR|0700
}

func writeLocalStopInitFile(dir int, name string, data []byte) error {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errLocalStopRoot
	}
	f := os.NewFile(uintptr(fd), name)
	_, writeErr := f.Write(data)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	if closeErr := f.Close(); writeErr != nil || syncErr != nil || closeErr != nil {
		return errLocalStopRoot
	}
	return nil
}

func readLocalStopInitFile(dir int, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errLocalStopRoot
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&(unix.S_IFMT|07777) != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > limit {
		return nil, errLocalStopRoot
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errLocalStopRoot
	}
	return data, nil
}

// openLocalStopRoot pins and authenticates only the initialized metadata and
// existing locks. A caller must also check the directory's full allowlist.
func openLocalStopRoot(path, expectedBinding string) (*State, localStopProfile, map[string]bool, error) {
	var profile localStopProfile
	if !filepath.IsAbs(path) || len(expectedBinding) != 71 || expectedBinding[:7] != "sha256:" || !hexID(expectedBinding[7:], 64) {
		return nil, profile, nil, errLocalStopRoot
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, profile, nil, errLocalStopRoot
	}
	s := &State{dir: os.NewFile(uintptr(fd), "local Stop root")}
	opened := false
	defer func() {
		if !opened {
			closeLocalStopRoot(s)
		}
	}()
	if !privateLocalStopDir(fd) {
		return nil, profile, nil, errLocalStopRoot
	}
	s.key, err = readLocalStopInitFile(fd, localStopKeyName, 32)
	if err != nil || len(s.key) != 32 {
		return nil, profile, nil, errLocalStopRoot
	}
	data, err := readLocalStopInitFile(fd, localStopProfileName, localStopRootMaxFile)
	if err != nil || json.Unmarshal(data, &profile) != nil {
		return nil, localStopProfile{}, nil, errLocalStopRoot
	}
	canonical, err := encodeLocalStopProfile(profile)
	binding, bindingErr := localStopRootBinding(s, data)
	if err != nil || !bytes.Equal(data, canonical) || bindingErr != nil || binding != expectedBinding {
		return nil, localStopProfile{}, nil, errLocalStopRoot
	}
	allowed := map[string]bool{localStopKeyName: true, localStopProfileName: true}
	for _, lock := range localStopLockFiles(s, profile) {
		if _, err := readLocalStopInitFile(fd, lock, 0); err != nil {
			return nil, localStopProfile{}, nil, errLocalStopRoot
		}
		allowed[lock] = true
	}
	opened = true
	return s, profile, allowed, nil
}

func closeLocalStopRoot(s *State) {
	clear(s.key)
	_ = s.Close()
}

// inspectLocalStopRoot accepts only initialized, otherwise empty state.
func inspectLocalStopRoot(path, expectedBinding string) (localStopProfile, error) {
	s, profile, allowed, err := openLocalStopRoot(path, expectedBinding)
	if err != nil {
		return localStopProfile{}, err
	}
	defer closeLocalStopRoot(s)
	entries, err := s.dir.ReadDir(len(allowed) + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) != len(allowed) {
		return localStopProfile{}, errLocalStopRoot
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return localStopProfile{}, errLocalStopRoot
		}
	}
	return profile, nil
}
