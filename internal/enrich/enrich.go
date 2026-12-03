// Package enrich adds human/context information to raw events: resolving the
// uid to a username, deriving container/K8s metadata from /proc/<pid>/cgroup,
// backfilling missing parent lineage from /proc, and hashing executables.
package enrich

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
)

const maxCacheEntries = 8192

// Enricher fills in derived fields with bounded memory caches.
type Enricher struct {
	tree *proctree.Tree

	mu         sync.Mutex
	userByID   map[uint32]string
	hashByPath map[string]string

	// HashExecutables controls whether exec events get a SHA-256 of their
	// binary. Hashing touches disk, so it can be disabled for very hot hosts.
	HashExecutables bool
}

func New(tree *proctree.Tree) *Enricher {
	return &Enricher{
		tree:            tree,
		userByID:        make(map[uint32]string),
		hashByPath:      make(map[string]string),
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
		e.ContainerID = containerID(e.Pid)
	}
	if e.ContainerID != "" && e.Namespace == "" && e.Pid > 0 {
		e.Namespace, e.PodName = k8sMetaFromProc(e.Pid)
	}

	if e.Kind == events.KindExec && en.HashExecutables && e.Filename != "" && e.ExeSHA256 == "" {
		e.ExeSHA256 = en.hashFile(e.Filename)
	}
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
	f, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m := cgroupIDRe.FindString(sc.Text()); m != "" {
			return m[:12]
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
