//go:build darwin && cgo

package enclave_test

import (
	"bytes"
	"debug/macho"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// otherSymbols is what the package's C takes from outside itself that is
// not a call into Security.framework: the functions it calls and the
// constants it reads, by the name the linker knows each by. With the calls
// of frameworkCalls it is all of it.
func otherSymbols() []string {
	return []string{
		// Core Foundation.
		"_CFArrayGetCount", "_CFArrayGetTypeID", "_CFArrayGetValueAtIndex",
		"_CFDataCreate", "_CFDataGetBytePtr", "_CFDataGetLength",
		"_CFDictionaryCreateMutable", "_CFDictionaryGetValue", "_CFDictionarySetValue",
		"_CFErrorCopyDescription", "_CFErrorGetCode", "_CFGetTypeID", "_CFNumberCreate",
		"_CFRelease", "_CFRetain",
		"_CFStringCreateWithCString", "_CFStringGetCString", "_CFStringGetTypeID",
		"___CFConstantStringClassReference",
		"_kCFBooleanFalse", "_kCFBooleanTrue",
		"_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",

		// The C library; memcpy, memset and strncpy are in eitherName.
		"___error", "_getpagesize", "_memcmp", "_memset_s", "_strlen",
		"_mlock", "_mmap", "_mprotect", "_munmap",
		"_pthread_attr_destroy", "_pthread_attr_init", "_pthread_attr_setstack",
		"_pthread_create", "_pthread_join", "_pthread_sigmask",

		// What cgo writes around the C: the allocator behind C.calloc and
		// C.free, which the package's Go calls (fromC), and behind the
		// copies cgo makes for Go, and the place of a result on Go's stack.
		"_calloc", "_free", "_malloc", "__cgo_topofstack",

		// The framework's constants. kSecReturnData is not one of them.
		"_kSecAttrAccessControl", "_kSecAttrAccessGroup",
		"_kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
		"_kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
		"_kSecAttrApplicationTag", "_kSecAttrIsPermanent",
		"_kSecAttrKeyClass", "_kSecAttrKeyClassPrivate", "_kSecAttrKeyClassPublic",
		"_kSecAttrKeySizeInBits", "_kSecAttrKeyType", "_kSecAttrKeyTypeECSECPrimeRandom",
		"_kSecAttrLabel", "_kSecAttrTokenID", "_kSecAttrTokenIDSecureEnclave",
		"_kSecClass", "_kSecClassKey",
		"_kSecKeyAlgorithmECDSASignatureMessageX962SHA256",
		"_kSecKeyAlgorithmECDSASignatureMessageX962SHA512",
		"_kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM",
		"_kSecPrivateKeyAttrs", "_kSecReturnRef", "_kSecUseDataProtectionKeychain", "_kSecValueRef",
	}
}

// eitherName is the functions of the C library that an object asks for by
// one of two names: its own, or the one the library's headers give it
// where the compiler is told the size of what is written to. Which one is
// the compiler's choice, by its version and by how it is asked to compile,
// so each may be reached and one of the two must be.
func eitherName() [][2]string {
	return [][2]string{
		{"_memcpy", "___memcpy_chk"},
		{"_memset", "___memset_chk"},
		{"_strncpy", "___strncpy_chk"},
	}
}

// compilerOwn is what a compiler may add that the C does not write: the
// guard of a stack. It may be reached and need not be.
func compilerOwn() []string {
	return []string{"___stack_chk_fail", "___stack_chk_guard"}
}

// The package's C refers to nothing outside itself but what is listed:
// the calls of frameworkCalls and the names of otherSymbols, eitherName
// and compilerOwn.
//
// TestFrameworkCallsAreTheListed reads the source, and a source can be
// written in more ways than a reader knows. This asks the build. A
// function of another package, or of a library, that the C calls by any
// spelling is a name an object leaves to the linker, and one that is not
// listed fails. What is defined in the C itself is not such a name: that C
// is the C the source test read, since the source test fails on an include
// that is neither the system's nor a file it read.
//
// Two sets of objects are read, and neither is compiled from a copy this
// test makes of the C. The first is the build's own: the go command is
// asked for the package as it builds it here, and the objects are taken
// out of that archive; the go command also tries to link them with the
// system alone, and the mark it leaves in the archive where it could not
// fails this test. The second is compiled by this test from the files
// cgo writes for the package, the C behind what cgo puts before it and
// with what cgo puts after, with the build's flags and then three more:
// no optimisation, none of the compiler's own knowledge of the C
// library's functions, and every function kept, so that the compiler
// leaves out nothing it could reason away. A call written in the C is in
// neither set only where it is not compiled at all, taken out by a
// constant or by a macro. The constants a compiler sets by how it is asked
// to compile are spelled with names it keeps, and the source test fails on
// every name that begins with an underscore but the one the C needs, and
// on every conditional line but a header's own guard.
//
// The build read is this machine's, by this go command, which is the one
// the test was built with or the test fails. A release is built elsewhere
// from the same source: a call that the system's headers there, or flags
// given to the C compiler there, would compile and that no compile here
// does is not seen (docs/design.md, "Signing").
func TestTheCReachesOnlyTheListed(t *testing.T) {
	t.Parallel()

	c, _ := sources(t)

	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	if version := goCommand(t, "env", "GOVERSION"); version != runtime.Version() {
		t.Fatalf(
			"the go command is %s and this test was built with %s: its build is not this one",
			version,
			runtime.Version(),
		)
	}

	// What the go command builds the package from, and with.
	const asked = `{{.ImportPath}}|{{join .CgoFiles " "}}|{{join .CFiles " "}}|{{join .MFiles " "}}|` +
		`{{join .CgoCFLAGS " "}}|{{join .CgoCPPFLAGS " "}}|` +
		`{{join .CXXFiles " "}}{{join .SFiles " "}}{{join .SysoFiles " "}}{{join .SwigFiles " "}}{{join .SwigCXXFiles " "}}{{join .FFiles " "}}`

	answer := strings.Split(goCommand(t, "list", "-f", asked, "."), "|")
	if len(answer) != 7 {
		t.Fatalf("go list: %q", answer)
	}

	importPath, cgoFiles := answer[0], strings.Fields(answer[1])
	ownC := append(strings.Fields(answer[2]), strings.Fields(answer[3])...)

	if answer[4] != "" || answer[5] != "" {
		t.Fatalf(
			"the package gives the C compiler flags of its own, %q and %q, that this test does not",
			answer[4],
			answer[5],
		)
	}

	if answer[6] != "" {
		t.Fatalf("the build takes %q, which is no C this test compiles", answer[6])
	}

	// The C the source test read is the C of this build, file for file.
	var read []string

	for name := range c {
		if filepath.Ext(name) != ".h" {
			read = append(read, name)
		}
	}

	built := append(slices.Clone(cgoFiles), ownC...)

	slices.Sort(read)
	slices.Sort(built)

	if !slices.Equal(read, built) {
		t.Fatalf("the source test read the C of %v and this build compiles the C of %v", read, built)
	}

	reached := map[string]string{}

	// The build's own objects.
	archive := goCommand(t, "list", "-export", "-f", "{{.Export}}", ".")
	if archive == "" {
		t.Fatal("the go command names no archive for the package")
	}

	objects := 0

	for name, object := range members(t, archive) {
		// What the go command puts in the archive, with nothing in it,
		// when the package's C does not link with the system alone.
		if name == "dynimportfail" {
			t.Error(
				"the build could not link the package's C on its own: it calls what neither it nor the system defines",
			)

			continue
		}

		objects++

		for _, symbol := range undefined(t, name+" of the build", object) {
			reached[symbol] = name + " of the build"
		}
	}

	// One object for what cgo writes of its own, and one for each file.
	if objects != 1+len(built) {
		t.Fatalf("the build's archive holds %d objects of C, and %d files make %d", objects, len(built), 1+len(built))
	}

	// The same C, nothing left out.
	flags := append(
		strings.Fields(goCommand(t, "env", "CGO_CPPFLAGS")),
		strings.Fields(goCommand(t, "env", "CGO_CFLAGS"))...,
	)
	work := t.TempDir()

	arguments := []string{"tool", "cgo", "-objdir", work + "/", "-importpath", importPath, "--", "-I", work + "/"}
	arguments = append(arguments, flags...)

	for _, name := range cgoFiles {
		arguments = append(arguments, "./"+name)
	}

	goCommand(t, arguments...)

	compiler := strings.Fields(os.Getenv("CC"))
	if len(compiler) == 0 {
		compiler = []string{"clang"}
	}

	units := map[string]string{"what cgo writes": filepath.Join(work, "_cgo_export.c")}

	for _, name := range cgoFiles {
		units[name] = filepath.Join(work, strings.TrimSuffix(name, ".go")+".cgo2.c")
	}

	for _, name := range ownC {
		units[name] = filepath.Join(directory, name)
	}

	whole := map[string]bool{}

	for i, name := range slices.Sorted(maps.Keys(units)) {
		object := filepath.Join(work, "whole"+strconv.Itoa(i)+".o")

		// The build's line, and after it the three flags.
		arguments := append(slices.Clone(compiler[1:]),
			"-I", directory, "-fPIC", "-pthread", "-fmessage-length=0", "-fno-common", "-I", "./")
		arguments = append(arguments, flags...)
		arguments = append(arguments, "-O0", "-fno-builtin", "-femit-all-decls", "-o", object, "-c", units[name])

		command := exec.CommandContext(t.Context(), compiler[0], arguments...)
		command.Dir = work

		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%s does not compile: %v\n%s", name, err, output)
		}

		file, err := os.Open(filepath.Clean(object))
		if err != nil {
			t.Fatal(err)
		}

		for _, symbol := range undefined(t, name, file) {
			reached[symbol] = name
			whole[symbol] = true
		}

		_ = file.Close()
	}

	// What may be reached, and of it what must be.
	listed, needed := map[string]bool{}, map[string]bool{}
	for _, symbol := range otherSymbols() {
		listed[symbol], needed[symbol] = true, true
	}

	for _, symbol := range compilerOwn() {
		listed[symbol] = true
	}

	for _, pair := range eitherName() {
		listed[pair[0]], listed[pair[1]] = true, true

		_, plain := reached[pair[0]]
		_, sized := reached[pair[1]]

		if !plain && !sized {
			t.Errorf("%s is listed and nothing reaches it, by that name or as %s", pair[0], pair[1])
		}
	}

	for call := range frameworkCalls() {
		_, function, _ := strings.Cut(call, ": ")
		listed["_"+function] = true

		// Every function of the C was compiled: each call of the list is
		// in an object.
		if !whole["_"+function] {
			t.Errorf("%s is on the list of calls and in no object: not all of the C was compiled", function)
		}
	}

	for _, symbol := range slices.Sorted(maps.Keys(reached)) {
		if !listed[symbol] {
			t.Errorf("%s reaches %s, which is not listed", reached[symbol], symbol)
		}
	}

	// A name that is listed and not reached is leave nobody uses: it goes.
	for _, symbol := range slices.Sorted(maps.Keys(needed)) {
		if _, found := reached[symbol]; !found {
			t.Errorf("%s is listed and nothing reaches it", symbol)
		}
	}
}

// goCommand is what the go command of this build answers, on one line.
func goCommand(t *testing.T, arguments ...string) string {
	t.Helper()

	command := exec.CommandContext(t.Context(), "go", arguments...)

	var complaint bytes.Buffer

	command.Stderr = &complaint

	output, err := command.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(arguments, " "), err, complaint.String())
	}

	return strings.TrimSpace(string(output))
}

// members is the objects of C in an archive the go command made: every
// member but the two that are Go's own, by name.
func members(t *testing.T, archive string) map[string]io.ReaderAt {
	t.Helper()

	file, err := os.Open(filepath.Clean(archive))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = file.Close() })

	const magic, header = "!<arch>\n", 60

	start := make([]byte, len(magic))
	if _, err := file.ReadAt(start, 0); err != nil || string(start) != magic {
		t.Fatalf("%s is not an archive: %v", archive, err)
	}

	out := map[string]io.ReaderAt{}

	for at := int64(len(magic)); ; {
		head := make([]byte, header)

		n, err := file.ReadAt(head, at)
		if n == 0 && errors.Is(err, io.EOF) {
			return out
		}

		if n != header || string(head[58:]) != "`\n" {
			t.Fatalf("%s: no member at %d: %v", archive, at, err)
		}

		name := strings.TrimSpace(string(head[:16]))

		size, err := strconv.ParseInt(strings.TrimSpace(string(head[48:58])), 10, 64)
		if err != nil {
			t.Fatalf("%s: the size of %s: %v", archive, name, err)
		}

		if name != "__.PKGDEF" && name != "_go_.o" {
			if _, twice := out[name]; twice {
				t.Fatalf("%s holds %s twice", archive, name)
			}

			out[name] = io.NewSectionReader(file, at+header, size)
		}

		// A member begins on an even byte.
		at += header + size + size%2
	}
}

// undefined is every name an object leaves to the linker.
func undefined(t *testing.T, name string, object io.ReaderAt) []string {
	t.Helper()

	file, err := macho.NewFile(object)
	if err != nil {
		t.Fatalf("%s is no object: %v", name, err)
	}

	if file.Symtab == nil {
		t.Fatalf("%s has no symbol table", name)
	}

	var out []string

	for _, symbol := range file.Symtab.Syms {
		// Not a debugger's entry, and defined in no section of this object.
		const debugger, kind = 0xe0, 0x0e

		if symbol.Type&debugger == 0 && symbol.Type&kind == 0 {
			out = append(out, symbol.Name)
		}
	}

	return out
}
