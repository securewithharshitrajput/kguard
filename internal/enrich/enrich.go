// Package enrich adds human/context information to raw events: resolving the
// uid to a username, deriving container/K8s metadata from /proc/<pid>/cgroup,
// backfilling missing parent lineage from /proc, and hashing executables.
package enrich

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
)

const maxCacheEntries = 8192

type ctrMeta struct {
	id        string
	namespace string
	podName   string
}

type exeInfo struct {
	path     string
	verified bool
}

// Enricher fills in derived fields with bounded memory caches.
type Enricher struct {
	tree *proctree.Tree

	mu         sync.Mutex
	userByID   map[uint32]string
	hashByPath map[string]string
	ctrByPID   map[uint32]ctrMeta
	exeByPID   map[uint32]exeInfo

	// hostRoot is where Exe paths are resolved to check their identity: the host init's root, also
	// correct when kguard itself runs in a container with hostPID. Tests override it.
	hostRoot string

	// HashExecutables controls whether exec events get a SHA-256 of their
	// binary. Hashing touches disk, so it can be disabled for very hot hosts.
	HashExecutables bool
}

func New(tree *proctree.Tree) *Enricher {
	return &Enricher{
		tree:            tree,
		userByID:        make(map[uint32]string),
		hashByPath:      make(map[string]string),
		ctrByPID:        make(map[uint32]ctrMeta),
		exeByPID:        make(map[uint32]exeInfo),
		hostRoot:        "/proc/1/root",
		HashExecutables: true,
	}
}

// Apply mutates e in place with enrichment data.
func (en *Enricher) Apply(e *events.Event) {
	if e == nil {
		return
	}
	if e.Username == "" {
		e.Username = en.username(e.Uid)
	}
	if e.ParentComm == "" && e.Ppid > 0 {
		e.ParentComm = en.tree.ParentComm(e.Ppid)
		if e.ParentComm == "" {
			if comm := procComm(e.Ppid); comm != "" {
				en.tree.Add(e.Ppid, procPPID(e.Ppid), comm)
				e.ParentComm = comm
			}
		}
	}
	if len(e.Ancestry) == 0 {
		e.Ancestry = en.tree.Ancestry(e.Pid, 8)
	}
	if e.ContainerID == "" && e.Pid > 0 {
		meta := en.resolveContainer(e.Pid, e.Ppid)
		e.ContainerID = meta.id
		if e.Namespace == "" {
			e.Namespace = meta.namespace
		}
		if e.PodName == "" {
			e.PodName = meta.podName
		}
	}
	if e.ContainerID != "" && e.Namespace == "" && e.Pid > 0 {
		e.Namespace, e.PodName = k8sMetaFromProc(e.Pid)
	}

	if e.Kind == events.KindExec && e.Pid > 0 {
		en.mu.Lock()
		delete(en.exeByPID, e.Pid)
		en.mu.Unlock()
	}

	if e.Kind == events.KindExec && en.HashExecutables && e.Filename != "" && e.ExeSHA256 == "" {
		e.ExeSHA256 = en.hashFile(e.Filename)
	}

	if (e.Kind == events.KindUnlink || e.Kind == events.KindSocket) && e.Exe == "" && e.Pid > 0 {
		e.Exe, e.ExeVerified = en.exePath(e.Pid)
	}

	if e.Kind == events.KindExit && e.Pid > 0 {
		en.mu.Lock()
		delete(en.ctrByPID, e.Pid)
		delete(en.exeByPID, e.Pid)
		en.mu.Unlock()
	}
}

// sameFile reports whether a and b resolve (following symlinks, including the
// /proc/<pid>/exe magic link) to the same file: same device and inode.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fa, fb)
}

func (en *Enricher) exePath(pid uint32) (string, bool) {
	en.mu.Lock()
	if info, ok := en.exeByPID[pid]; ok {
		en.mu.Unlock()
		return info.path, info.verified
	}
	en.mu.Unlock()

	procExe := fmt.Sprintf("/proc/%d/exe", pid)
	target, err := os.Readlink(procExe)
	if err != nil || strings.HasSuffix(target, " (deleted)") {
		return "", false
	}

	verified := sameFile(procExe, filepath.Join(en.hostRoot, target))

	en.mu.Lock()
	if len(en.exeByPID) >= maxCacheEntries {
		en.exeByPID = make(map[uint32]exeInfo)
	}
	en.exeByPID[pid] = exeInfo{path: target, verified: verified}
	en.mu.Unlock()
	return target, verified
}

// resolveContainer looks up container/K8s metadata from cache, /proc/<pid>, or
// cached parent metadata so short-lived container binaries retain attribution
// even if they exit before userspace drains the ring buffer.
func (en *Enricher) resolveContainer(pid, ppid uint32) ctrMeta {
	en.mu.Lock()
	if m, ok := en.ctrByPID[pid]; ok {
		en.mu.Unlock()
		return m
	}
	parentMeta, hasParent := en.ctrByPID[ppid]
	en.mu.Unlock()

	var m ctrMeta
	if cid := containerID(pid); cid != "" {
		m.id = cid
		m.namespace, m.podName = k8sMetaFromProc(pid)
	} else if hasParent && parentMeta.id != "" {
		m = parentMeta
	}

	if m.id != "" {
		en.mu.Lock()
		if len(en.ctrByPID) >= maxCacheEntries {
			en.ctrByPID = make(map[uint32]ctrMeta)
		}
		en.ctrByPID[pid] = m
		en.mu.Unlock()
	}
	return m
}

func (en *Enricher) username(uid uint32) string {
	en.mu.Lock()
	if name, ok := en.userByID[uid]; ok {
		en.mu.Unlock()
		return name
	}
	en.mu.Unlock()

	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}

	en.mu.Lock()
	if len(en.userByID) >= maxCacheEntries {
		en.userByID = make(map[uint32]string)
	}
	en.userByID[uid] = name
	en.mu.Unlock()
	return name
}

func (en *Enricher) hashFile(path string) string {
	en.mu.Lock()
	if h, ok := en.hashByPath[path]; ok {
		en.mu.Unlock()
		return h
	}
	en.mu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 256<<20)); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))

	en.mu.Lock()
	if len(en.hashByPath) >= maxCacheEntries {
		en.hashByPath = make(map[string]string)
	}
	en.hashByPath[path] = sum
	en.mu.Unlock()
	return sum
}

var cgroupIDRe = regexp.MustCompile(`[0-9a-f]{64}`)

func containerID(pid uint32) string {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return ""
	}
	return containerIDFromCgroup(string(b))
}

func containerIDFromCgroup(content string) string {
	for _, line := range strings.Split(content, "\n") {
		for _, idx := range cgroupIDRe.FindAllStringIndex(line, -1) {
			if strings.HasSuffix(line[:idx[0]], "conmon-") {
				continue
			}
			return line[idx[0] : idx[0]+12]
		}
	}
	return ""
}

func procComm(pid uint32) string {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func procPPID(pid uint32) uint32 {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	s := string(b)
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 {
		return 0
	}
	v, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

func k8sMetaFromProc(pid uint32) (namespace, pod string) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/environ")
	if err != nil {
		return "", ""
	}
	for _, entry := range strings.Split(string(b), "\x00") {
		if strings.HasPrefix(entry, "POD_NAMESPACE=") {
			namespace = strings.TrimPrefix(entry, "POD_NAMESPACE=")
		} else if strings.HasPrefix(entry, "HOSTNAME=") && pod == "" {
			pod = strings.TrimPrefix(entry, "HOSTNAME=")
		} else if strings.HasPrefix(entry, "POD_NAME=") {
			pod = strings.TrimPrefix(entry, "POD_NAME=")
		}
	}
	return namespace, pod
}
