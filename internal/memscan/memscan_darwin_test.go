//go:build darwin && cgo

package memscan_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/forkcloser/taciturn/internal/memscan"
)

// The size of the values these tests hide: a P-521 scalar's.
const valueSize = 66

const knowsEnv = "TACITURN_TEST_MEMSCAN_KNOWS"

// known is what the process that made a value says of it: enough to find
// it, and the value itself in two halves, neither of which is it.
type known struct {
	Salt    memscan.Salt     `json:"salt"`
	Targets []memscan.Target `json:"targets"`
	Mask    []byte           `json:"mask"`
	Masked  []byte           `json:"masked"`
}

// TestHelperKnows is the other process: it makes a value, and prints what
// the process under test is to know of it.
func TestHelperKnows(t *testing.T) { //nolint:paralleltest // the one test of its process
	if os.Getenv(knowsEnv) == "" {
		t.Skip("a helper: it runs as the child of the tests that need it")
	}

	var out known

	value := make([]byte, valueSize)
	out.Mask = make([]byte, valueSize)
	out.Masked = make([]byte, valueSize)

	_, _ = rand.Read(value)
	_, _ = rand.Read(out.Mask)
	_, _ = rand.Read(out.Salt[:])

	for i := range value {
		out.Masked[i] = value[i] ^ out.Mask[i]
	}

	var err error

	out.Targets, err = memscan.Targets(out.Salt, 7, value)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = os.Stdout.Write(append(append([]byte("\nknown:"), encoded...), '\n'))
}

// aValue has another process make a value: this one never holds it.
func aValue(t *testing.T) known {
	t.Helper()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperKnows$", "-test.v")

	cmd.Env = append(os.Environ(), knowsEnv+"=1")

	printed, err := cmd.Output()
	if err != nil {
		t.Fatalf("the process that knows: %v\n%s", err, printed)
	}

	for line := range bytes.Lines(printed) {
		encoded, found := bytes.CutPrefix(line, []byte("known:"))
		if !found {
			continue
		}

		var out known

		err = json.Unmarshal(encoded, &out)
		if err != nil {
			t.Fatal(err)
		}

		return out
	}

	t.Fatalf("the process that knows said nothing:\n%s", printed)

	return known{}
}

func scan(t *testing.T, value known) memscan.Result {
	t.Helper()

	result, err := memscan.Scan(value.Salt, value.Targets)
	if err != nil {
		t.Fatal(err)
	}

	if result.Regions == 0 || result.Bytes == 0 {
		t.Fatalf("the scan read %d regions and %d bytes: it read nothing", result.Regions, result.Bytes)
	}

	return result
}

func plant(t *testing.T, mask, masked []byte) *memscan.Planted {
	t.Helper()

	planted, err := memscan.Plant(mask, masked)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(planted.Clear)

	return planted
}

// one is the single place a scan found, or the test's failure.
func one(t *testing.T, result memscan.Result, planted *memscan.Planted, reversed bool, windows int) {
	t.Helper()

	if len(result.Places) != 1 || result.Dropped != 0 {
		t.Fatalf("places = %v, dropped %d, want the one planted", result.Places, result.Dropped)
	}

	place := result.Places[0]
	if place.Address != planted.Address() || place.Reversed != reversed ||
		place.Windows != windows || place.Value != 7 {
		t.Fatalf("found %v, want value 7 at 0x%x, reversed %v, %d windows", place, planted.Address(), reversed, windows)
	}

	if result.Matches != uint64(windows) {
		t.Fatalf("matches = %d, want %d", result.Matches, windows)
	}
}

// The scanner finds nothing of a value this process never had, finds the
// value where it was put, whole and with a byte written over, in either
// byte order, and finds nothing once it is cleared.
func TestScanFindsWhatIsThereAndOnlyThat(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	value := aValue(t)
	whole := valueSize - memscan.Window + 1

	if got := len(value.Targets); got != 2*whole {
		t.Fatalf("%d targets, want %d", got, 2*whole)
	}

	before := scan(t, value)
	if len(before.Places) != 0 || before.Matches != 0 {
		t.Fatalf("before anything was planted: %v", before.Places)
	}

	t.Logf("a scan read %d regions and %d bytes, %d of them blank; %d pieces unread",
		before.Regions, before.Bytes, before.Blank, before.Unread)

	planted := plant(t, value.Mask, value.Masked)
	one(t, scan(t, value), planted, false, whole)

	// A byte written over in the middle takes away the windows it is in.
	planted.Damage()

	damaged := whole - memscan.Window
	one(t, scan(t, value), planted, false, damaged)

	planted.Clear()

	if after := scan(t, value); len(after.Places) != 0 || after.Matches != 0 {
		t.Fatalf("after the value was cleared: %v", after.Places)
	}

	mask, masked := slices.Clone(value.Mask), slices.Clone(value.Masked)
	slices.Reverse(mask)
	slices.Reverse(masked)

	backwards := plant(t, mask, masked)
	one(t, scan(t, value), backwards, true, whole)

	backwards.Clear()

	if after := scan(t, value); len(after.Places) != 0 || after.Matches != 0 {
		t.Fatalf("after the reversed value was cleared: %v", after.Places)
	}
}

// A value that lies over the end of one of the scan's reads is found with
// every one of its windows, however it lies there, and in memory that is
// not malloc's.
func TestScanFindsAValueAcrossItsReads(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	value := aValue(t)
	whole := valueSize - memscan.Window + 1

	planted, err := memscan.PlantAcross(value.Mask, value.Masked)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(planted.Clear)

	copies := planted.Copies()
	if copies < 6 {
		t.Fatalf("%d copies: fewer than the ways to lie over a boundary", copies)
	}

	result := scan(t, value)

	if want := uint64(copies * whole); result.Matches != want {
		t.Fatalf("matches = %d, want %d: %d copies of %d windows", result.Matches, want, copies, whole)
	}

	for _, place := range result.Places {
		if place.Reversed || place.Value != 7 || place.Windows != whole {
			t.Fatalf("found %v, want %d windows of value 7", place, whole)
		}
	}

	planted.Clear()

	if after := scan(t, value); len(after.Places) != 0 || after.Matches != 0 {
		t.Fatalf("after the copies were cleared: %v", after.Places)
	}
}

// Mapped counts what is mapped under a tag, whatever its protection, and
// nothing once it is unmapped. The tag is one of those the system keeps for
// an application's own use, and no other test's.
func TestMappedCountsWhatATagMaps(t *testing.T) {
	t.Parallel()

	const tag = 251

	page := os.Getpagesize()

	if size, regions := memscan.Mapped(tag); size != 0 || regions != 0 {
		t.Fatalf("before anything is mapped under tag %d: %d bytes in %d regions", tag, size, regions)
	}

	// With MAP_ANON, the descriptor is where mmap takes the tag: VM_MAKE_TAG.
	mapped, err := syscall.Mmap(
		tag<<24,
		0,
		3*page,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE,
	)
	if err != nil {
		t.Fatal(err)
	}

	if size, regions := memscan.Mapped(tag); size != uint64(3*page) || regions != 1 {
		t.Errorf("three pages mapped under tag %d: %d bytes in %d regions", tag, size, regions)
	}

	// A page nothing can read is still mapped, and is a region of its own.
	if err = syscall.Mprotect(mapped[:page], syscall.PROT_NONE); err != nil {
		t.Fatal(err)
	}

	if size, regions := memscan.Mapped(tag); size != uint64(3*page) || regions != 2 {
		t.Errorf("three pages under tag %d, one of them protected: %d bytes in %d regions", tag, size, regions)
	}

	if err = syscall.Munmap(mapped); err != nil {
		t.Fatal(err)
	}

	if size, regions := memscan.Mapped(tag); size != 0 || regions != 0 {
		t.Errorf("once unmapped, under tag %d: %d bytes in %d regions", tag, size, regions)
	}
}

// A piece of writable memory the kernel does not give is counted: a scan
// that could not read everything says so. A file of one page is mapped
// over two, and the second is memory nothing can read.
func TestScanCountsWhatItCannotRead(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	value := aValue(t)
	page := os.Getpagesize()

	file, err := os.Create(filepath.Join(t.TempDir(), "one-page"))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = file.Close() }()

	if err = file.Truncate(int64(page)); err != nil {
		t.Fatal(err)
	}

	before := scan(t, value).Unread

	mapped, err := syscall.Mmap(int(file.Fd()), 0, 2*page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}

	during := scan(t, value).Unread

	if err = syscall.Munmap(mapped); err != nil {
		t.Fatal(err)
	}

	if during != before+1 {
		t.Fatalf("unread = %d with a page nothing can read mapped, %d without: want one more", during, before)
	}

	if after := scan(t, value).Unread; after != before {
		t.Fatalf("unread = %d once it is unmapped, want %d", after, before)
	}
}

// Every copy is found with every one of its windows, and there are more
// places than a scan tells apart: the first are told, the rest counted.
func TestScanMissesNoWindow(t *testing.T) { //nolint:paralleltest // it reads the process's whole memory
	const copies = 5000

	value := aValue(t)
	whole := valueSize - memscan.Window + 1

	for range copies {
		plant(t, value.Mask, value.Masked)
	}

	result := scan(t, value)

	if want := uint64(copies * whole); result.Matches != want {
		t.Fatalf("matches = %d, want %d: %d copies of %d windows", result.Matches, want, copies, whole)
	}

	if len(result.Places) == 0 || result.Dropped == 0 {
		t.Fatalf("%d places, %d dropped: want the first told apart and the rest counted",
			len(result.Places), result.Dropped)
	}

	for _, place := range result.Places {
		if place.Reversed || place.Value != 7 {
			t.Fatalf("found %v", place)
		}
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	var salt memscan.Salt

	for _, size := range []int{0, memscan.Window - 1, 256} {
		_, err := memscan.Targets(salt, 0, make([]byte, size))
		if !errors.Is(err, memscan.ErrInvalid) {
			t.Errorf("targets of a value of %d bytes: %v, want ErrInvalid", size, err)
		}

		_, err = memscan.Plant(make([]byte, size), make([]byte, size))
		if !errors.Is(err, memscan.ErrInvalid) {
			t.Errorf("planting a value of %d bytes: %v, want ErrInvalid", size, err)
		}
	}

	_, err := memscan.Plant(make([]byte, valueSize), make([]byte, valueSize-1))
	if !errors.Is(err, memscan.ErrInvalid) {
		t.Errorf("planting halves of two sizes: %v, want ErrInvalid", err)
	}

	_, err = memscan.Scan(salt, nil)
	if !errors.Is(err, memscan.ErrInvalid) {
		t.Errorf("a scan for nothing: %v, want ErrInvalid", err)
	}

	_, err = memscan.Scan(salt, make([]memscan.Target, 2049))
	if !errors.Is(err, memscan.ErrInvalid) {
		t.Errorf("a scan for too many targets: %v, want ErrInvalid", err)
	}

	for _, offset := range []int{-1, 240} {
		_, err = memscan.Scan(salt, []memscan.Target{{Offset: offset}})
		if !errors.Is(err, memscan.ErrInvalid) {
			t.Errorf("a scan for a window at %d: %v, want ErrInvalid", offset, err)
		}
	}
}
