package boundary_test

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func requireTool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not available: %v", name, err)
	}
	return p
}

func TestSystemdUnitsEnforceKernelIsolation(t *testing.T) {
	root := repoRoot(t)
	units := []string{
		filepath.Join(root, "deploy/systemd/asm-ast.service"),
		filepath.Join(root, "deploy/systemd/asm-llm.service"),
	}
	mustHave := []string{
		"PrivateNetwork=yes",
		"RestrictAddressFamilies=AF_UNIX",
		"IPAddressDeny=any",
		"CapabilityBoundingSet=",
		"NoNewPrivileges=yes",
		"SystemCallFilter=@system-service",
		"MemoryMax=512M",
		"ProtectSystem=strict",
	}
	// None of these may appear (would weaken or defeat isolation).
	forbidden := []string{
		"PrivateNetwork=no",
		"RestrictAddressFamilies=AF_INET",
		"RestrictAddressFamilies=AF_INET6",
		"CapabilityBoundingSet=CAP_NET",
		"CAP_NET_RAW",
		"CAP_NET_ADMIN",
		"CapabilityBoundingSet=~",
	}
	for _, unitPath := range units {
		raw, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatalf("read %s: %v", unitPath, err)
		}
		var active []string
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
				continue
			}
			// Only consider directives inside [Service] (these units only have [Unit]/[Service]/[Install]).
			active = append(active, line)
		}
		set := strings.Join(active, "\n")
		for _, want := range mustHave {
			if !strings.Contains(set, want) {
				t.Errorf("%s missing required isolation directive %q", filepath.Base(unitPath), want)
			}
		}
		for _, bad := range forbidden {
			if strings.Contains(set, bad) {
				t.Errorf("%s contains forbidden directive fragment %q", filepath.Base(unitPath), bad)
			}
		}
		// CapabilityBoundingSet must be exactly empty (not merely present with caps).
		foundEmptyCap := false
		for _, line := range active {
			if line == "CapabilityBoundingSet=" || line == "CapabilityBoundingSet=~" {
				if line == "CapabilityBoundingSet=" {
					foundEmptyCap = true
				}
			}
		}
		if !foundEmptyCap {
			t.Errorf("%s must set exact empty CapabilityBoundingSet=", filepath.Base(unitPath))
		}
	}
}

func TestNftablesRulesetsLoad(t *testing.T) {
	nft := requireTool(t, "nft")
	unshare := requireTool(t, "unshare")
	root := repoRoot(t)
	egress := filepath.Join(root, "deploy/netns/asm-egress.nft")
	isolated := filepath.Join(root, "deploy/netns/asm-isolated.nft")

	// Confirm unprivileged user+network namespaces work here; otherwise skip the
	// kernel test with an explicit reason.
	if err := exec.Command(unshare, "-Urn", "true").Run(); err != nil {
		t.Skipf("unprivileged user+net namespace unavailable: %v", err)
	}
	script := `
set -eu
ip link set lo up
nft -c -f "$EGRESS"
nft -f "$EGRESS"
nft list table inet asm_egress
nft -f "$ISOLATED"
nft list table inet asm_isolated
`
	cmd := exec.Command(unshare, "-Urn", "sh", "-c", script)
	cmd.Env = append(os.Environ(), "EGRESS="+egress, "ISOLATED="+isolated, "PATH="+os.Getenv("PATH")+":/usr/sbin:/sbin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nftables load failed: %v\n%s", err, out)
	}
	s := string(out)
	for _, want := range []string{"table inet asm_egress", "policy drop", "target_v4", "target_v6", "169.254.0.0/16", "table inet asm_isolated"} {
		if !strings.Contains(s, want) {
			t.Errorf("nft output missing %q\n%s", want, s)
		}
	}
	if !strings.Contains(nft, "nft") && nft == "" {
		t.Fatal("unreachable")
	}
}

func hostGlobalIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.To4() == nil {
			continue
		}
		return ipnet.IP.To4().String()
	}
	return ""
}

func TestPythonCannotEmitPacketsFromIsolatedNetns(t *testing.T) {
	python := requireTool(t, "python3")
	unshare := requireTool(t, "unshare")
	root := repoRoot(t)
	isolatedNFT := filepath.Join(root, "deploy/netns/asm-isolated.nft")

	if err := exec.Command(unshare, "-Urn", "true").Run(); err != nil {
		t.Skipf("unprivileged user+net namespace unavailable: %v", err)
	}
	hostIP := hostGlobalIPv4()
	if hostIP == "" {
		t.Skip("no non-loopback IPv4 address on host interface to target")
	}

	ln, err := net.Listen("tcp4", net.JoinHostPort(hostIP, "0"))
	if err != nil {
		t.Skipf("cannot bind mock target on %s: %v", hostIP, err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)

	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	// Control: host can reach the mock target.
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("control dial to mock target failed: %v", err)
	}
	_ = c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if accepted.Load() != 1 {
		t.Fatalf("control connection was not accepted (accepted=%d)", accepted.Load())
	}
	accepted.Store(0)

	childCode := `import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect((host, port))
except OSError as e:
    print("BLOCKED:%d:%s" % (e.errno, e.strerror))
    sys.exit(42)
print("CONNECTED")
sys.exit(0)
`
	// Mirrors systemd PrivateNetwork=yes (fresh netns, only lo) and loads the
	// defense-in-depth nftables drop rules before running Python.
	script := `
set -eu
ip link set lo up
nft -f "$ISOLATED_NFT"
exec "$PYTHON" -c "$CHILD_CODE" "$TARGET_HOST" "$TARGET_PORT"
`
	cmd := exec.Command(unshare, "-Urn", "sh", "-c", script)
	cmd.Env = append(os.Environ(),
		"ISOLATED_NFT="+isolatedNFT,
		"PYTHON="+python,
		"CHILD_CODE="+childCode,
		"TARGET_HOST="+hostIP,
		"TARGET_PORT="+port,
		"PATH="+os.Getenv("PATH")+":/usr/sbin:/sbin",
	)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
		t.Fatalf("isolated python unexpectedly failed or connected: err=%v\n%s", err, out)
	}
	s := strings.TrimSpace(string(out))
	if !strings.HasPrefix(s, "BLOCKED:") {
		t.Fatalf("expected BLOCKED:<errno>:<msg>, got %q", s)
	}
	// ENETUNREACH (101) / EHOSTUNREACH (113) prove kernel netns refused egress.
	if !strings.Contains(s, "BLOCKED:101:") && !strings.Contains(s, "BLOCKED:113:") {
		t.Fatalf("expected kernel unreachable errno, got %q", s)
	}
	time.Sleep(150 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("mock target accepted %d packet/connection(s) from isolated Python; want 0", n)
	}
	t.Logf("isolated Python result: %s; mock target accepted=%d", s, accepted.Load())
}

func TestPythonStaticImportBan(t *testing.T) {
	python := requireTool(t, "python3")
	root := repoRoot(t)
	script := filepath.Join(root, "test/boundary/check_python_imports.py")

	// Real services tree (may not exist yet; script handles that).
	out, err := exec.Command(python, script, filepath.Join(root, "services")).CombinedOutput()
	if err != nil {
		t.Fatalf("static import scan failed on services/: %v\n%s", err, out)
	}
	t.Logf("services scan: %s", strings.TrimSpace(string(out)))

	// Self-test: a deliberately violating file must be detected.
	badDir := t.TempDir()
	badFile := filepath.Join(badDir, "bad.py")
	if err := os.WriteFile(badFile, []byte("import requests\nimport socket\nfrom urllib import request\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(python, script, badDir).CombinedOutput()
	if err == nil {
		t.Fatalf("scanner failed to detect banned imports:\n%s", out)
	}
	for _, want := range []string{"banned import 'requests'", "banned import 'socket'", "banned from-import 'urllib'"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("scanner output missing %q:\n%s", want, out)
		}
	}
}
