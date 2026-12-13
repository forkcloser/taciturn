package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// The formats `key list` and `key show` print in.
const (
	formatConsole = "console"
	formatJSON    = "json"
)

// consoleRule is the width of the rule between two entries on the console.
const consoleRule = 80

var errNoFormat = errors.New("invalid argument")

// entry is one thing a command prints: what it is, and what is said of it,
// by name.
type entry struct {
	Object string         `json:"object"`
	Meta   map[string]any `json:"meta,omitempty"`
}

// printEntries prints the entries in the format. A format that is none is
// refused and nothing is printed.
func printEntries(kind string, entries []entry, stdout io.Writer) error {
	var (
		out string
		err error
	)

	switch kind {
	case formatJSON:
		out, err = inJSON(entries)
	case formatConsole:
		out = onConsole(entries)
	default:
		err = fmt.Errorf("%w: %s", errNoFormat, kind)
	}

	if err != nil {
		return fmt.Errorf("format: %w", err)
	}

	if _, err = io.WriteString(stdout, out); err != nil {
		return fmt.Errorf("output: %w", err)
	}

	return nil
}

// inJSON is the entries as one indented array, empty for none.
func inJSON(entries []entry) (string, error) {
	if entries == nil {
		entries = []entry{}
	}

	encoded, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encoding: %w", err)
	}

	return string(encoded) + "\n", nil
}

// onConsole is the entries one after another with a rule between, each its
// name and then its fields in the order of their names.
func onConsole(entries []entry) string {
	var text strings.Builder

	for i, one := range entries {
		if i > 0 {
			text.WriteString("\n" + strings.Repeat("─", consoleRule) + "\n\n")
		}

		text.WriteString("Path: " + one.Object + "\n")

		if len(one.Meta) > 0 {
			text.WriteString("\n")
		}

		for _, name := range slices.Sorted(maps.Keys(one.Meta)) {
			fmt.Fprintf(&text, "%s: %v\n", name, one.Meta[name])
		}
	}

	return text.String()
}
