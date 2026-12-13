package enclave_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// frameworkCalls is every call the package makes into Security.framework,
// by the C function it is made from, with how many times: the list
// docs/design.md "Signing" speaks of. Three calls can give a private key's
// bytes, and the list is what keeps them where they are:
//
//   - SecKeyCopyExternalRepresentation is made on a private key in
//     taciturn_make_run alone, once, on the key just made, to encrypt it.
//     Everywhere else it is made on what SecKeyCopyPublicKey returned.
//   - SecKeyCopyAttributes is made in taciturn_blob alone, which is given
//     enclave keys only (F3): for a key that is not the enclave's its
//     answer carries the key.
//   - SecItemCopyMatching is made in taciturn_lookup alone, which asks for
//     a reference and names the enclave's token; kSecReturnData is nowhere.
//
// A call added, moved or removed fails the test until this list says so,
// which is a change a reviewer reads.
func frameworkCalls() map[string]int {
	return map[string]int{
		"taciturn_status: SecCopyErrorMessageString": 1,
		"taciturn_lookup: SecItemCopyMatching":       1,

		"taciturn_access_groups: SecTaskCreateFromSelf":             1,
		"taciturn_access_groups: SecTaskCopyValueForEntitlement":    1,
		"taciturn_generate: SecAccessControlCreateWithFlags":        1,
		"taciturn_generate: SecKeyCreateRandomKey":                  1,
		"taciturn_blob: SecKeyCopyAttributes":                       1,
		"taciturn_load: SecKeyCreateWithData":                       1,
		"taciturn_store: SecItemAdd":                                1,
		"taciturn_delete: SecItemDelete":                            1,
		"taciturn_public: SecKeyCopyPublicKey":                      1,
		"taciturn_public: SecKeyCopyExternalRepresentation":         1,
		"taciturn_sign: SecKeyCreateSignature":                      1,
		"taciturn_make_run: SecKeyCopyPublicKey":                    1,
		"taciturn_make_run: SecKeyCreateRandomKey":                  1,
		"taciturn_make_run: SecKeyCopyExternalRepresentation":       1,
		"taciturn_make_run: SecKeyCreateEncryptedData":              1,
		"taciturn_sign_run: SecKeyCreateDecryptedData":              1,
		"taciturn_sign_run: SecKeyCreateWithData":                   2,
		"taciturn_sign_run: SecKeyCopyPublicKey":                    1,
		"taciturn_sign_run: SecKeyCopyExternalRepresentation":       1,
		"taciturn_sign_run: SecKeyCreateSignature":                  1,
		"taciturn_sign_run: SecKeyVerifySignature":                  1,
		"taciturn_stand_in: SecKeyCreateRandomKey":                  1,
		"taciturn_stand_in_point: SecKeyCopyPublicKey":              1,
		"taciturn_stand_in_point: SecKeyCopyExternalRepresentation": 1,
		"taciturn_stand_in_public: SecKeyCreateWithData":            1,
	}
}

// A name of Security.framework: a function of it, or anything else of it
// that is not a constant (those begin with a lower-case letter). Its types
// end in Ref and are not calls. frameworkWithin is the same wherever it
// stands in a longer text, whatever is before it: a linker's name for a
// function has an underscore in front.
var (
	frameworkName   = regexp.MustCompile(`\bSec[A-Z]\w*\b`)
	frameworkWithin = regexp.MustCompile(`Sec[A-Z]\w*`)
)

// sources is the package's own source, tests left out: the C of the
// header and of each Go file's preamble, and the Go that follows. It is
// all the C the package is built from, and sources fails where it could
// not say so: on anything in the directory that is not a file of a kind
// it reads, and on a Go file that hands C to the compiler in another way
// than the one preambleOf reads. What the go command itself leaves out, a
// name that begins with a dot or an underscore, and a test, which may not
// import "C", is left out here.
func sources(t *testing.T) (c, goCode map[string]string) {
	t.Helper()

	c, goCode = map[string]string{}, map[string]string{}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		if !entry.Type().IsRegular() {
			t.Fatalf(
				"%s is not a file: this test reads the files of the package's directory, and nothing below it",
				name,
			)
		}

		content, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}

		switch filepath.Ext(name) {
		case ".h", ".c", ".m":
			c[name] = string(content)
		case ".go":
			preamble, rest, isCgo := preambleOf(t, name, content)
			goCode[name] = rest

			if isCgo {
				c[name] = preamble
			}
		default:
			t.Fatalf("%s: a kind of file this test does not read", name)
		}
	}

	return c, goCode
}

// preambleOf is the C a Go file hands to cgo, and the Go after it. cgo
// takes C from the comment above an import of "C"; this test reads one
// form of that and fails on every other: one block comment, right above
// one `import "C"` that stands alone, once in the file. The C comes back
// with as many empty lines before it as the file has above it, so that a
// line of it is a line of the file.
func preambleOf(t *testing.T, name string, content []byte) (preamble, rest string, isCgo bool) {
	t.Helper()

	files := token.NewFileSet()

	parsed, err := parser.ParseFile(files, name, content, parser.ImportsOnly|parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}

	var found *ast.GenDecl

	for _, decl := range parsed.Decls {
		imports, isImports := decl.(*ast.GenDecl)
		if !isImports {
			continue
		}

		for _, spec := range imports.Specs {
			one, isImport := spec.(*ast.ImportSpec)
			if !isImport {
				continue
			}

			if path, err := strconv.Unquote(one.Path.Value); err != nil || path != "C" {
				continue
			}

			alone := !imports.Lparen.IsValid() && one.Name == nil && one.Comment == nil && one.Path.Value == `"C"`
			block := imports.Doc != nil && len(imports.Doc.List) == 1 &&
				strings.HasPrefix(imports.Doc.List[0].Text, "/*")

			if found != nil || !alone || !block {
				t.Fatalf(
					"%s:%d: an import of \"C\" this test does not read: it reads one block comment above one `import \"C\"`",
					name,
					files.Position(one.Pos()).Line,
				)
			}

			found = imports
		}
	}

	if found == nil {
		return "", string(content), false
	}

	comment := found.Doc.List[0]
	inner := strings.TrimSuffix(strings.TrimPrefix(comment.Text, "/*"), "*/")

	return strings.Repeat("\n", files.Position(comment.Pos()).Line-1) + inner,
		string(content[files.Position(found.End()).Offset:]),
		true
}

// kept is the names the C writes among those the language keeps for the
// compiler and the system, the ones that begin with an underscore. What
// such a name stands for is the compiler's to say, and it can say one
// thing in one compile and another in the next: the file's name, the
// time, whether the compiler is optimising, what it knows of an object's
// size. A condition written with one could leave a call out of the
// objects TestTheCReachesOnlyTheListed reads and keep it where a release
// is built. The one here asks the C library for memset_s and decides
// nothing.
func kept() []string {
	return []string{"__STDC_WANT_LIB_EXT1__"}
}

// heldToKept fails on a name that begins with an underscore and is not one
// of kept.
func heldToKept(t *testing.T, file string, line int, name string) {
	t.Helper()

	if strings.HasPrefix(name, "_") && !slices.Contains(kept(), name) {
		t.Fatalf("%s:%d: %s: a name kept for the compiler and the system, which may stand for one thing "+
			"in the compiles these tests read and another in a release's", file, line, name)
	}
}

// word is one identifier of the C, or one name of the framework inside a
// string, with the function whose body it is in: none at the top level.
type word struct {
	text     string
	function string
	line     int
}

// functionNamed is the name a top-level declaration gives the body that
// follows it: the identifier before its first parenthesis, attributes left
// out. A struct or an enum has none.
var (
	attribute     = regexp.MustCompile(`__attribute__\s*\(\(.*?\)\)`)
	functionNamed = regexp.MustCompile(`(\w+)\s*\(`)
)

// words reads C the way its compiler does as far as this test needs:
// comments are no code, a string is one thing whatever it holds, a
// preprocessor line is read whole, and a function is what stands between
// its braces. It gives every identifier with the function it is in.
// Whatever it cannot read fails the test, so that nothing is skipped.
//
// A name of the framework is read where it is written, so the C may write
// one in no way but whole and called: words fails on one in a preprocessor
// line or in a string, whole or in strings that follow one another, on one
// that no parenthesis follows, on tokens pasted, on a symbol given another
// name with asm, on a backslash outside a string and a preprocessor line,
// on a block, and on the other spellings of a brace, a bracket and a
// number sign wherever they stand in the file.
//
// The preprocessor lines are the few directive reads, and no other, and a
// name that begins with an underscore is one of kept or fails.
func words(t *testing.T, file, text string) []word {
	t.Helper()

	var (
		out      []word
		header   strings.Builder
		function string
		depth    int
	)

	line := 1
	lineStart := true

	identifier := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}

	for _, other := range []string{"??", "<%", "%>", "<:", ":>", "%:"} {
		if before, _, found := strings.Cut(text, other); found {
			t.Fatalf("%s:%d: %s can spell another character, which this test does not read",
				file, 1+strings.Count(before, "\n"), other)
		}
	}

	// The strings that follow one another with nothing between: one string
	// to the compiler.
	var joined strings.Builder

	for i := 0; i < len(text); {
		c := text[i]

		switch {
		case c == '\n':
			line++
			i++
			lineStart = true

			if depth == 0 {
				header.WriteByte(' ')
			}

			continue
		case c == ' ' || c == '\t':
			i++

			if depth == 0 {
				header.WriteByte(' ')
			}

			continue
		case strings.HasPrefix(text[i:], "//"):
			for i < len(text) && text[i] != '\n' {
				i++
			}

			continue
		case strings.HasPrefix(text[i:], "/*"):
			closing := strings.Index(text[i+2:], "*/")
			if closing < 0 {
				t.Fatalf("%s:%d: a comment that does not end", file, line)
			}

			line += strings.Count(text[i:i+2+closing], "\n")
			i += 2 + closing + 2

			continue
		case c == '#' && lineStart:
			// A preprocessor line, with its continuations.
			from := i
			for i < len(text) && (text[i] != '\n' || text[i-1] == '\\') {
				i++
			}

			started := line
			line += strings.Count(text[from:i], "\n")

			joined.Reset()

			for _, name := range directive(t, file, started, text[from:i], depth) {
				out = append(out, word{text: name, function: function, line: started})
			}

			continue
		case c == '"' || c == '\'':
			from := i

			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\n' {
					t.Fatalf("%s:%d: a string that does not end on its line", file, line)
				}

				if text[i] == '\\' {
					i++
				}
			}

			if i >= len(text) {
				t.Fatalf("%s:%d: a string that does not end", file, line)
			}

			i++

			// A name of the framework in a string is a way to reach it.
			joined.WriteString(text[from+1 : i-1])

			if name := frameworkWithin.FindString(joined.String()); name != "" {
				t.Fatalf("%s:%d: a string that names the framework (%s)", file, line, name)
			}
		case identifier(c):
			joined.Reset()

			from := i
			for i < len(text) && identifier(text[i]) {
				i++
			}

			name := text[from:i]
			out = append(out, word{text: name, function: function, line: line})

			heldToKept(t, file, line, name)

			switch {
			case name == "asm" || name == "__asm" || name == "__asm__":
				t.Fatalf("%s:%d: %s gives a symbol another name", file, line, name)
			case frameworkName.MatchString(name) && !strings.HasSuffix(name, "Ref"):
				// Called where it stands, the parenthesis on its line.
				if !strings.HasPrefix(strings.TrimLeft(text[i:], " \t"), "(") {
					t.Fatalf("%s:%d: %s is named and not called", file, line, name)
				}
			}

			if depth == 0 {
				header.WriteString(name)
			}
		default:
			joined.Reset()

			if c == '\\' {
				t.Fatalf("%s:%d: a backslash outside a string and a preprocessor line", file, line)
			}

			// A block is code kept to be run from elsewhere, and this
			// test follows nothing. The package's C has no other use for
			// the character.
			if c == '^' {
				t.Fatalf("%s:%d: ^, which begins a block", file, line)
			}

			switch {
			case c == '{' && depth == 0:
				declared := attribute.ReplaceAllString(header.String(), " ")
				function = ""

				if match := functionNamed.FindStringSubmatch(declared); match != nil {
					function = match[1]
				}

				header.Reset()

				depth++
			case c == '{':
				depth++
			case c == '}':
				depth--

				if depth < 0 {
					t.Fatalf("%s:%d: a closing brace too many", file, line)
				}

				if depth == 0 {
					function = ""

					header.Reset()
				}
			case c == ';' && depth == 0:
				header.Reset()
			case depth == 0:
				header.WriteByte(c)
			}

			i++
		}

		lineStart = false
	}

	if depth != 0 {
		t.Fatalf("%s: %d braces left open", file, depth)
	}

	return out
}

// What an include may name: a header of the system, by a path that goes
// nowhere but down, or a file of the package's own directory, which the
// test then has to have read.
var (
	directiveParts = regexp.MustCompile(`(?s)^#[ \t]*(\w*)(.*)$`)
	systemHeader   = regexp.MustCompile(`^<\w+(/\w+)*\.h>$`)
	ownHeader      = regexp.MustCompile(`^"\w+\.h"$`)
)

// asmWord is the keyword that gives a symbol another name, as a word of a
// preprocessor line.
var asmWord = regexp.MustCompile(`\b(asm|__asm|__asm__)\b`)

// cgoLine is the one line the package gives the go command about its build.
// Another one could bring in headers and flags this test never sees.
const cgoLine = "#cgo LDFLAGS: -framework Security -framework CoreFoundation"

// directive reads one preprocessor line and gives its words: an include
// as one word, for the list test to hold to the files it read. The lines
// it reads are an include, a define, a header's guard, and the package's
// one #cgo line. Any other fails, and so does one that pastes tokens,
// makes a string of its argument, names the framework or asm, or holds a
// comment.
func directive(t *testing.T, file string, line int, text string, depth int) []string {
	t.Helper()

	parts := directiveParts.FindStringSubmatch(text)
	name, rest := parts[1], strings.TrimSpace(parts[2])

	switch name {
	case "include":
		if !systemHeader.MatchString(rest) && !ownHeader.MatchString(rest) {
			t.Fatalf("%s:%d: #include %s: this test reads <a/header/of/the/system.h> and \"a_file_of_the_package.h\"",
				file, line, rest)
		}

		// The package's directory is searched for a header between angle
		// brackets too, and what the go command leaves out of the package,
		// a name that begins with an underscore, is found there.
		if inside := strings.Trim(rest, "<>"); inside != rest {
			if _, err := os.Lstat(filepath.FromSlash(inside)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s:%d: #include %s is not the system's: the package's directory has it (%v)",
					file, line, rest, err)
			}
		}

		return []string{"#include " + rest}
	case "define":
	case "ifndef", "endif":
		// A header's guard, around all of it, by the header's own name.
		// Lines left out by any other condition would be read here and not
		// built, or the reverse.
		if filepath.Ext(file) != ".h" || depth != 0 {
			t.Fatalf("%s:%d: #%s outside a header's guard", file, line, name)
		}

		guard := "TACITURN_" + strings.ToUpper(strings.TrimSuffix(file, ".h")) + "_H"
		if name == "ifndef" && rest != guard {
			t.Fatalf("%s:%d: #ifndef %s is not the header's guard, %s", file, line, rest, guard)
		}
	case "cgo":
		if strings.Join(strings.Fields(text), " ") != cgoLine {
			t.Fatalf("%s:%d: a #cgo line that is not the package's one: %s", file, line, text)
		}
	default:
		t.Fatalf("%s:%d: #%s, a preprocessor line this test does not read", file, line, name)
	}

	if strings.Contains(text, "##") {
		t.Fatalf("%s:%d: a preprocessor line that pastes tokens", file, line)
	}

	if frameworkName.MatchString(text) {
		t.Fatalf("%s:%d: a preprocessor line that names the framework", file, line)
	}

	if strings.Contains(rest, "#") {
		t.Fatalf("%s:%d: a preprocessor line that makes a string of its argument", file, line)
	}

	if asmWord.MatchString(text) {
		t.Fatalf("%s:%d: a preprocessor line with asm, which gives a symbol another name", file, line)
	}

	if strings.Contains(text, "//") || strings.Contains(text, "/*") {
		t.Fatalf("%s:%d: a preprocessor line with a comment, which this test does not read", file, line)
	}

	found := regexp.MustCompile(`\w+`).FindAllString(text, -1)
	for _, one := range found {
		heldToKept(t, file, line, one)
	}

	return found
}

// lookUp is the ways this test knows to find a function by its name while
// the program runs. There are others, and no list has them all: a look-up
// by another way is the review's to see.
var lookUp = regexp.MustCompile(
	`^(dlsym|dlopen|dlvsym|CFBundle\w*|NS\w*FromString|objc_\w+|sel_\w+|class_\w+|method_\w+)$`,
)

// allWords is words over every file of the package's C.
func allWords(t *testing.T, c map[string]string) map[string][]word {
	t.Helper()

	out := map[string][]word{}
	for name, text := range c {
		out[name] = words(t, name, text)
	}

	return out
}

// Every name of the framework in the package's C is a call, in the function
// the list names, as many times as the list says. None is made from Go,
// past the C that the list covers, and nothing is looked up by name at run
// time in the ways lookUp knows.
//
// What this holds is the names, where they are written, in all the C the
// package is built from. A function that C calls and does not define is
// not this test's to see: TestTheCReachesOnlyTheListed holds those, from
// the compiled C. Neither follows a call once it is reached by another
// name inside the C: a function of the list called from a new place, or
// kept as a pointer and called through it, passes. The first is held for
// the functions of the wrapped kind by TestTheStandInIsOnlyTheTests, and
// both are what a reviewer of a change to this package's C reads for.
func TestFrameworkCallsAreTheListed(t *testing.T) {
	t.Parallel()

	c, goCode := sources(t)
	if len(c) == 0 {
		t.Fatal("no C found in the package's source")
	}

	found := map[string]int{}

	for name, file := range allWords(t, c) {
		for _, w := range file {
			if included, isInclude := strings.CutPrefix(w.text, "#include "); isInclude {
				// The C this test reads is all the C there is: what is
				// included is the system's, or a file of the package's
				// that sources read.
				if quoted := strings.Trim(included, `"`); quoted != included {
					if _, read := c[quoted]; !read {
						t.Fatalf("%s:%d: includes %s, which this test does not read", name, w.line, included)
					}
				}

				continue
			}

			if w.text == "kSecReturnData" {
				t.Fatalf("%s:%d: names kSecReturnData: the keychain is never asked for a key's bytes", name, w.line)
			}

			if lookUp.MatchString(w.text) {
				t.Fatalf("%s:%d: %s: nothing is looked up by its name at run time", name, w.line, w.text)
			}

			if !frameworkName.MatchString(w.text) || strings.HasSuffix(w.text, "Ref") {
				continue
			}

			if w.function == "" {
				t.Fatalf("%s:%d: %s is named outside any function", name, w.line, w.text)
			}

			found[w.function+": "+w.text]++
		}
	}

	for name, text := range goCode {
		for _, mention := range regexp.MustCompile(`\bC\.(Sec[A-Z]\w*)\b`).FindAllStringSubmatch(text, -1) {
			if !strings.HasSuffix(mention[1], "Ref") {
				t.Fatalf("%s reaches the framework from Go (C.%s): the list covers the C alone", name, mention[1])
			}
		}

		for _, banned := range []string{"kSecReturnData", "dlsym", "dlopen", "CFBundle", "objc_"} {
			if strings.Contains(text, banned) {
				t.Fatalf("%s names %s", name, banned)
			}
		}
	}

	if want := frameworkCalls(); !maps.Equal(found, want) {
		t.Fatalf("the calls into the framework are not the listed ones:\n%s", difference(found, want))
	}
}

// fromC is every name the package's Go takes from its C, a type, a
// constant or a function: C.name. A function the C only declares, and
// another package defines, would be called from Go by a name that is not
// here.
func fromC() []string {
	return []string{
		// What cgo itself gives, and the C library.
		"CString", "GoBytes", "GoString", "calloc", "free", "char", "int", "size_t",

		// Core Foundation and the framework: two types, three status
		// values, and what reads and releases what the C gave back.
		"CFDataGetBytePtr", "CFDataGetLength", "CFDataRef", "CFRelease", "CFTypeRef", "SecKeyRef",
		"errSecDuplicateItem", "errSecItemNotFound", "errSecSuccess",

		// The package's own C.
		"TACITURN_AT_BUILD", "TACITURN_AT_DECRYPT", "TACITURN_AT_ENCRYPT", "TACITURN_AT_EXPORT",
		"TACITURN_AT_LOOKUP", "TACITURN_AT_MAKE", "TACITURN_AT_PUBLIC", "TACITURN_AT_SHAPE",
		"TACITURN_AT_SIGN", "TACITURN_AT_VERIFY", "TACITURN_DONE",
		"TACITURN_NO_LOCK", "TACITURN_NO_STACK", "TACITURN_NO_THREAD", "TACITURN_P521_POINT",
		"sizeof_taciturn_outcome", "taciturn_error", "taciturn_outcome",
		"taciturn_access_groups", "taciturn_blob", "taciturn_delete", "taciturn_generate",
		"taciturn_load", "taciturn_lookup", "taciturn_made_point", "taciturn_public", "taciturn_sign",
		"taciturn_stand_in", "taciturn_stand_in_point", "taciturn_stand_in_public",
		"taciturn_status", "taciturn_store",
		"taciturn_wrapped_make", "taciturn_wrapped_sign",
	}
}

// What the package's Go takes from its C is the listed names, and each of
// the package's own functions among them is one the C read here defines.
// The Go is read as the compiler reads it, so that no spelling of C.name
// is missed.
func TestGoTakesFromCTheListed(t *testing.T) {
	t.Parallel()

	c, goCode := sources(t)

	defined := map[string]bool{}

	for _, file := range allWords(t, c) {
		for _, w := range file {
			defined[w.function] = true
		}
	}

	taken := map[string]bool{}

	for _, name := range slices.Sorted(maps.Keys(goCode)) {
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}

		ast.Inspect(parsed, func(node ast.Node) bool {
			selector, isSelector := node.(*ast.SelectorExpr)
			if !isSelector {
				return true
			}

			if of, isName := selector.X.(*ast.Ident); isName && of.Name == "C" {
				taken[selector.Sel.Name] = true
			}

			return true
		})
	}

	listed := fromC()

	for _, name := range slices.Sorted(maps.Keys(taken)) {
		if !slices.Contains(listed, name) {
			t.Errorf("the package's Go takes C.%s, which is not listed", name)
		}
	}

	for _, name := range listed {
		if !taken[name] {
			t.Errorf("C.%s is listed and the package's Go does not take it", name)
		}

		if strings.HasPrefix(name, "taciturn_") && !strings.HasSuffix(name, "_error") &&
			!strings.HasSuffix(name, "_outcome") && !defined[name] {
			t.Errorf("C.%s is a function the C read here does not define", name)
		}
	}
}

func difference(found, want map[string]int) string {
	var lines []string

	for _, key := range slices.Sorted(maps.Keys(found)) {
		if want[key] != found[key] {
			lines = append(lines, fmt.Sprintf("  in the source, not so in the list: %s, %d", key, found[key]))
		}
	}

	for _, key := range slices.Sorted(maps.Keys(want)) {
		if _, present := found[key]; !present {
			lines = append(lines, fmt.Sprintf("  in the list, not in the source: %s, %d", key, want[key]))
		}
	}

	return strings.Join(lines, "\n")
}

// The stand-in for the enclave key is the tests' alone: the package's own
// code makes none, and signs with a wrapped key by the enclave key its
// label names and by no key handed to it. That is held in the C and in the
// Go: each name below is in the package's source so many times and no
// more, its definition counted.
func TestTheStandInIsOnlyTheTests(t *testing.T) {
	t.Parallel()

	c, goCode := sources(t)

	inC := map[string]int{}

	for _, file := range allWords(t, c) {
		for _, w := range file {
			inC[w.text]++
		}
	}

	for name, want := range map[string]int{
		"taciturn_stand_in":        1, // its definition: no C calls it
		"taciturn_stand_in_point":  1, // its definition: no C calls it
		"taciturn_stand_in_public": 1, // its definition: no C calls it
		"taciturn_wrapped_make":    1, // its definition: Go calls it, once (below)
		"taciturn_wrapped_sign":    1, // its definition: Go calls it, once (below)
		"taciturn_make_run":        2, // its definition, and taciturn_wrapped_make handing it to taciturn_apart
		"taciturn_sign_run":        2, // its definition, and taciturn_wrapped_sign handing it to taciturn_apart
		"taciturn_apart":           3, // its definition, and those two
	} {
		if got := inC[name]; got != want {
			t.Errorf("%s is in the package's C %d times, want %d", name, got, want)
		}
	}

	all := ""
	for _, name := range slices.Sorted(maps.Keys(goCode)) {
		all += goCode[name]
	}

	for call, want := range map[string]int{
		// Each is its definition, or the one call the comment names.
		"newSoftwareKey(":                        1, // the definition
		"C.taciturn_stand_in":                    3, // the three below
		"C.taciturn_stand_in(":                   1, // in newSoftwareKey
		"C.taciturn_stand_in_point":              1, // in newSoftwareKey
		"newSoftwarePublic(":                     1, // the definition
		"C.taciturn_stand_in_public":             1, // in newSoftwarePublic
		"C.taciturn_wrapped_make":                1, // in makeApart
		"C.taciturn_wrapped_sign":                1, // in signApart
		"makeApart(":                             2, // the definition, and GenerateWrapped
		"makeApart(wrapping.handle.ref)":         1, // GenerateWrapped, to the enclave key it just made
		"signApart(":                             2, // the definition, and SignWrapped
		"signApart(clabel, 0, public, encrypted": 1, // SignWrapped: by label, no key handed in
		"softwareKey":                            7, // the type, its two constructors and its release
	} {
		if got := strings.Count(all, call); got != want {
			t.Errorf("%q is in the package's Go %d times, want %d", call, got, want)
		}
	}
}
