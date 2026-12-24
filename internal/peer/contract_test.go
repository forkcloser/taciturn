// The contract of package peer is its package comment, held to this
// process connecting to itself over a unix socket: the kernel answers for
// the peer's uid and pid, the framework for its path and signature. The
// tests need Security.framework and skip, saying so, in a build without
// it; in a build with it, an Identify that fails fails the test. One clause
// has no test: ErrForeign takes a peer running as another user, which a
// test run as one user has not.
package peer_test

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/forkcloser/taciturn/internal/peer"
)

// shortDir is a temporary directory with a short path: a socket path is
// bounded at 104 bytes, and a test's own TempDir carries the test's name.
func shortDir(t *testing.T) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "tc") //nolint:usetesting // sun_path is 104 bytes
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

// selfConnection is a connected pair over a temporary socket: the server
// side sees this process as its peer.
func selfConnection(t *testing.T) *net.UnixConn {
	t.Helper()

	path := filepath.Join(shortDir(t), "s")

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = client.Close() })

	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = server.Close() })

	return server
}

func identifySelf(t *testing.T) *peer.Identity {
	t.Helper()

	// Only a build without the framework may skip: where it is linked, a
	// peer that cannot be identified is the defect these tests exist for.
	identity, err := peer.Identify(selfConnection(t))
	if errors.Is(err, peer.ErrUnavailable) && !haveFramework {
		t.Skipf("peer identity unavailable here: %v", err)
	}

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(identity.Close)

	return identity
}

func TestIdentifySelf(t *testing.T) {
	t.Parallel()

	identity := identifySelf(t)

	if identity.PID != os.Getpid() {
		t.Fatalf("pid %d, want %d", identity.PID, os.Getpid())
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	want, err := filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}

	got, err := filepath.EvalSymlinks(identity.Path)
	if err != nil {
		t.Fatalf("path %q: %v", identity.Path, err)
	}

	if got != want {
		t.Fatalf("path %q, want %q", got, want)
	}

	// The test binary carries the linker's ad-hoc signature: valid, with
	// the file's name as its identifier, and a cdhash, the 20 bytes the
	// kernel keeps of the code directory's digest, in hex.
	if !identity.ValidSignature || identity.Identifier == "" {
		t.Fatalf("signature: %+v", identity)
	}

	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(identity.CDHash) {
		t.Fatalf("cdhash %q", identity.CDHash)
	}
}

// The main executable of an app bundle is known by its own path, inside the
// bundle, and not by the bundle's directory, which is what the framework's
// SecCodeCopyPath gives for it: a copy of this test binary, in a bundle made
// around it, connects and is identified.
func TestAPeerInABundleIsItsExecutable(t *testing.T) {
	t.Parallel()

	if !haveFramework {
		t.Skip("no Security.framework in this build")
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	binary, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	bundle := filepath.Join(root, "Peer.app")
	inside := filepath.Join(bundle, "Contents", "MacOS", "peer")

	const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>peer</string>
<key>CFBundleIdentifier</key><string>org.example.peer</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
`

	if err = os.MkdirAll(filepath.Dir(inside), 0o700); err != nil {
		t.Fatal(err)
	}

	if err = os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}

	if err = os.WriteFile(inside, binary, 0o700); err != nil {
		t.Fatal(err)
	}

	socket := filepath.Join(shortDir(t), "s")

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	// The child connects, then lives until its standard input closes: the
	// peer is a running process while it is identified.
	child := exec.CommandContext(t.Context(), inside, "-test.run=^TestHelperConnect$")

	child.Env = append(os.Environ(), "TACITURN_HELPER_SOCKET="+socket)

	hold, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err = child.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = hold.Close()
		_ = child.Wait()
	})

	if err = listener.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatalf("the child did not connect: %v", err)
	}

	t.Cleanup(func() { _ = server.Close() })

	identity, err := peer.Identify(server)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(identity.Close)

	if identity.PID != child.Process.Pid || identity.Path != inside {
		t.Fatalf("the peer is pid %d at %q, want pid %d at %q", identity.PID, identity.Path, child.Process.Pid, inside)
	}
}

// TestHelperConnect is the child of TestAPeerInABundleIsItsExecutable: it
// connects to the socket the environment names and stays until its standard
// input closes.
func TestHelperConnect(t *testing.T) {
	t.Parallel()

	socket := os.Getenv("TACITURN_HELPER_SOCKET")
	if socket == "" {
		t.Skip("not the child process")
	}

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestParentsAreAboveThePeer(t *testing.T) {
	t.Parallel()

	identity := identifySelf(t)

	if len(identity.Parents) == 0 || identity.Parents[0].PID != os.Getppid() {
		t.Fatalf("parents %+v, want the first to be %d", identity.Parents, os.Getppid())
	}

	if len(identity.Parents) > peer.MaxParents {
		t.Fatalf("%d parents", len(identity.Parents))
	}

	// The chain stops below launchd, pid 1, everyone's ancestor. A parent
	// is named by the path of its executable where the system gives it: the
	// nearest one, which started this process, always; one outside a
	// sandbox this process runs in, not.
	for i, parent := range identity.Parents {
		if parent.PID <= 1 || (parent.Path != "" && !filepath.IsAbs(parent.Path)) || (i == 0 && parent.Path == "") {
			t.Fatalf("parent %+v in %+v", parent, identity.Parents)
		}
	}
}

func TestSatisfies(t *testing.T) {
	t.Parallel()

	identity := identifySelf(t)

	// The identifier requirement holds for the ad-hoc signed test binary,
	// which is exactly why an identifier alone proves no origin.
	ok, err := identity.Satisfies(`identifier "` + identity.Identifier + `"`)
	if err != nil || !ok {
		t.Fatalf("own identifier: %v %v", ok, err)
	}

	ok, err = identity.Satisfies(`identifier "com.apple.ssh"`)
	if err != nil || ok {
		t.Fatalf("another identifier: %v %v", ok, err)
	}

	ok, err = identity.Satisfies("anchor apple")
	if err != nil || ok {
		t.Fatalf("anchor apple on an ad-hoc binary: %v %v", ok, err)
	}

	if _, err := identity.Satisfies("this is not a requirement ((("); !errors.Is(err, peer.ErrInvalid) {
		t.Fatalf("garbage requirement: %v", err)
	}

	if _, err := identity.Satisfies("anchor \xff apple"); !errors.Is(err, peer.ErrInvalid) {
		t.Fatalf("requirement that is not UTF-8: %v", err)
	}

	// Up to the NUL this is a requirement the peer satisfies; the whole of
	// it is what the policy holds, and that is no requirement.
	if _, err := identity.Satisfies(
		`identifier "` + identity.Identifier + "\"\x00 and anchor apple",
	); !errors.Is(err, peer.ErrInvalid) {
		t.Fatalf("requirement holding a NUL: %v", err)
	}

	identity.Close()
	identity.Close()

	if _, err := identity.Satisfies("anchor apple"); !errors.Is(err, peer.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

// ValidRequirement answers from the parser alone: what Satisfies would
// evaluate parses, what it reports ErrInvalid for does not.
func TestValidRequirement(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"anchor apple",
		`anchor apple and identifier "com.apple.ssh"`,
		`identifier "org.forkcloser.ssh" and cdhash H"0123456789abcdef0123456789abcdef01234567"`,
	} {
		if err := peer.ValidRequirement(text); err != nil {
			if errors.Is(err, peer.ErrUnavailable) {
				t.Skip("built without the framework")
			}

			t.Fatalf("%q: %v", text, err)
		}
	}

	for _, text := range []string{
		"", "this is not a requirement (((", `identifier`, "anchor apple and", "anchor \xff\xfe apple",
		"anchor apple\x00", "anchor apple\x00 and identifier",
	} {
		if err := peer.ValidRequirement(text); !errors.Is(err, peer.ErrInvalid) {
			t.Fatalf("%q: %v", text, err)
		}
	}
}
