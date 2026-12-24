package cli

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- the hash OpenSSH's known_hosts format fixes for a host name
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/forkcloser/taciturn/internal/keystore"
)

var errNoHostKeys = errors.New("no host keys for the host in the known_hosts file")

// The allowed-signers timestamp, ssh-keygen(1) ALLOWED SIGNERS:
// YYYYMMDDHHMM[SS][Z].
const signersTimeLayout = "20060102150405Z"

// allowedSigner is the key's line for an allowed-signers file: the
// principal, one options field (the git namespace and the validity window
// from the key's creation to its retirement, comma-separated, as
// ssh-keygen reads it: a second space-separated field would be taken for
// the key type), and the key.
func allowedSigner(principal string, record keystore.Record) string {
	options := []string{
		`namespaces="git"`,
		`valid-after="` + record.Created.UTC().Format(signersTimeLayout) + `"`,
	}

	if record.Retired != nil {
		options = append(options, `valid-before="`+record.Retired.UTC().Format(signersTimeLayout)+`"`)
	}

	return strings.Join([]string{
		principal,
		strings.Join(options, ","),
		record.Algorithm(),
		base64.StdEncoding.EncodeToString(record.PublicKey),
	}, " ")
}

// hostKeysFrom reads the host's keys out of a known_hosts file: every entry
// naming the host exactly, plain or bracketed with a port, and every line
// whose host field is the host's hash (HashKnownHosts) and nothing else. A
// marker line is not a host key; a @cert-authority one that covers the host
// is reported, host certificates being unsupported; a @revoked one takes its key
// away from the hosts it covers, wherever in the file it stands, as it does
// for ssh (sshd(8), SSH_KNOWN_HOSTS FILE FORMAT). Each line is read on its
// own. One x/crypto does not read is left out, the agent verifying a
// binding with x/crypto too, so that such a key could never be bound to.
// leftOut says, a line each, which keys of the host were left out and why.
func hostKeysFrom(path, host string) (keys [][]byte, leftOut []string, err error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator's -known-hosts flag
	if err != nil {
		return nil, nil, fmt.Errorf("known_hosts: %w", err)
	}

	var found, revoked []knownLine

	for number, line := range bytes.Split(data, []byte("\n")) {
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts(line)

		switch {
		case errors.Is(err, io.EOF):
			// Blank, or a comment.
		case err != nil:
			if _, ok := named(unreadHosts(line), host); ok {
				leftOut = append(leftOut, fmt.Sprintf("line %d cannot be read: %v", number+1, err))
			}
		case marker == "revoked":
			revoked = append(revoked, knownLine{number: number + 1, hosts: hosts, key: plainKey(key)})
		default:
			if name, ok := named(hosts, host); marker == "" && ok {
				found = append(found, knownLine{number: number + 1, hosts: []string{name}, key: key.Marshal()})
			} else if why := notTaken(marker, hosts, host); why != "" {
				leftOut = append(leftOut, fmt.Sprintf("line %d %s", number+1, why))
			}
		}
	}

	keys, leftOut = unrevoked(found, revoked, leftOut)
	if len(keys) == 0 {
		return nil, nil, noHostKeys(path, host, leftOut)
	}

	return keys, leftOut, nil
}

// unrevoked is the keys of the lines found that no @revoked line takes
// away, and leftOut with a line for each one taken.
func unrevoked(found, revoked []knownLine, leftOut []string) ([][]byte, []string) {
	var keys [][]byte

	for _, line := range found {
		if by, ok := line.revokedBy(revoked); ok {
			leftOut = append(leftOut, fmt.Sprintf("line %d is revoked by line %d", line.number, by))

			continue
		}

		keys = append(keys, line.key)
	}

	return keys, leftOut
}

// notTaken is what to say of a line that gives the host no key and that its
// writer may have meant for it, or nothing. A certificate authority's line
// that covers the host: not a host key, and no destination carries an
// authority (docs/design.md, non-goals), said so that a host known by its
// certificate alone is not just "no host keys". A line that holds the host's
// hash beside other entries, the host beside a pattern too long for ssh, or
// the host and a '!' pattern that matches it, none of which ssh reads as the
// host's.
func notTaken(marker string, hosts []string, host string) string {
	switch {
	case marker == "cert-authority" && covers(hosts, host):
		return "is a certificate authority's, and host certificates are not supported"
	case marker == "" && hashedAmongOthers(hosts, host):
		return "names the host by a hash beside other entries, which ssh does not read as the host's"
	case marker == "" && tooLong(hosts) && len(written(hosts, host)) > 0:
		return "names the host beside a pattern too long for ssh, which does not read it as the host's"
	case marker == "" && takenBack(hosts, host):
		return "names the host and holds it under a '!' too, which ssh does not read as the host's"
	default:
		return ""
	}
}

// noHostKeys is the error for a host the file holds no usable key for,
// with what was left out when something was.
func noHostKeys(path, host string, leftOut []string) error {
	if len(leftOut) > 0 {
		return fmt.Errorf("%s in %s: %w: left out: %s", host, path, errNoHostKeys, strings.Join(leftOut, "; "))
	}

	return fmt.Errorf("%s in %s: %w", host, path, errNoHostKeys)
}

// knownLine is a known_hosts line that was read: a key of the host, with
// the one entry that names the host, or a @revoked line with its entries.
type knownLine struct {
	number int
	hosts  []string
	key    []byte
}

// revokedBy is the number of the @revoked line that carries the line's key
// for the name the line gives the host.
func (l knownLine) revokedBy(revoked []knownLine) (int, bool) {
	for _, line := range revoked {
		if bytes.Equal(line.key, l.key) && covers(line.hosts, l.hosts[0]) {
			return line.number, true
		}
	}

	return 0, false
}

// plainKey is the key a @revoked line revokes: the key itself, and for a
// certificate the key it certifies, ssh comparing the keys and not what is
// certified about them (sshkey.c, sshkey_equal_public).
func plainKey(key ssh.PublicKey) []byte {
	if certificate, ok := key.(*ssh.Certificate); ok {
		return certificate.Key.Marshal()
	}

	return key.Marshal()
}

// unreadHosts is the host field of a line x/crypto refused, or nothing for
// a marker line.
func unreadHosts(line []byte) []string {
	fields := bytes.Fields(line)
	if len(fields) == 0 || fields[0][0] == '@' {
		return nil
	}

	return strings.Split(string(fields[0]), ",")
}

// named is the name under which a line's host field names the host: the
// host itself, plain or hashed, or the host bracketed with a port. A hash is
// read as ssh reads it (hostfile.c, match_maybe_hashed): a field that begins
// as one is one hashed name, the whole of it, and a hash that stands after
// another entry is a pattern no name matches. So a field that mixes a hash
// with other entries names the host by none of its hashes. A name the field
// also holds under a '!' is not named by it either (match.c,
// match_pattern_list: a negated pattern that matches decides the list), and
// a field with a pattern too long for ssh names nobody.
func named(entries []string, host string) (string, bool) {
	if len(entries) > 0 && strings.HasPrefix(entries[0], hashDelimiter) {
		if len(entries) == 1 && hashedIs(entries[0], host) {
			return host, true
		}

		return "", false
	}

	if tooLong(entries) {
		return "", false
	}

	for _, name := range written(entries, host) {
		if !negated(entries, name) {
			return name, true
		}
	}

	return "", false
}

// tooLong says whether a host field holds a pattern ssh does not read, for
// its length: such a field names nobody, wherever the pattern stands.
func tooLong(entries []string) bool {
	for _, entry := range entries {
		if len(strings.TrimPrefix(entry, "!")) >= patternLimit {
			return true
		}
	}

	return false
}

// written is the names a host field writes out for the host: the host
// itself, and each entry that brackets it with a port.
func written(entries []string, host string) []string {
	var names []string

	for _, entry := range entries {
		if entry == host || strings.HasPrefix(entry, "["+host+"]:") {
			names = append(names, entry)
		}
	}

	return names
}

// negated says whether a host field holds a '!' pattern that matches the
// name, read as covers reads one.
func negated(entries []string, name string) bool {
	name = strings.ToLower(name)

	for _, entry := range entries {
		if pattern, ok := strings.CutPrefix(strings.ToLower(entry), "!"); ok && wildcard(pattern, name) {
			return true
		}
	}

	return false
}

// takenBack says whether a host field writes the host out and holds it
// under a '!' too, every name it gives it: a line ssh does not read as the
// host's, which is worth telling whoever wrote it.
func takenBack(entries []string, host string) bool {
	if len(entries) > 0 && strings.HasPrefix(entries[0], hashDelimiter) {
		return false
	}

	_, ok := named(entries, host)

	return !ok && len(written(entries, host)) > 0
}

// hashedAmongOthers says whether a host field that does not name the host
// holds its hash beside other entries: a line ssh does not read as the
// host's, which is worth telling whoever wrote it.
func hashedAmongOthers(entries []string, host string) bool {
	if len(entries) < 2 {
		return false
	}

	for _, entry := range entries {
		if hashedIs(entry, host) {
			return true
		}
	}

	return false
}

// covers says whether the host field of a @revoked line covers a name, as
// ssh reads it (hostfile.c, match_maybe_hashed; match.c, match_pattern_list,
// case folded). A field that begins as a hash is one hashed name, the whole
// of it. Any other is a list of patterns: one matches the name, and none
// that matches it stands under a '!'. A pattern too long for ssh is read
// here all the same: that takes a key away where ssh would not, never the
// other way.
func covers(entries []string, name string) bool {
	name = strings.ToLower(name)

	if len(entries) > 0 && strings.HasPrefix(entries[0], hashDelimiter) {
		return len(entries) == 1 && hashedIs(entries[0], name)
	}

	covered := false

	for _, entry := range entries {
		pattern, negated := strings.CutPrefix(strings.ToLower(entry), "!")

		switch {
		case !wildcard(pattern, name):
		case negated:
			return false
		default:
			covered = true
		}
	}

	return covered
}

// wildcard is ssh's match_pattern: '*' in the pattern is any run of
// characters, '?' any one, and every other character itself.
func wildcard(pattern, text string) bool {
	// Where the last '*' stood, and how much of the text it has taken.
	star, taken := -1, 0
	index, read := 0, 0

	for read < len(text) {
		switch {
		case index < len(pattern) && pattern[index] == '*':
			star, taken = index, read
			index++
		case index < len(pattern) && (pattern[index] == '?' || pattern[index] == text[read]):
			index++
			read++
		case star >= 0:
			taken++
			index, read = star+1, taken
		default:
			return false
		}
	}

	return strings.Trim(pattern[index:], "*") == ""
}

// The hashed form of a known_hosts entry, sshd(8) SSH_KNOWN_HOSTS FILE
// FORMAT: "|1|", the salt and HMAC-SHA1 of the host name under it, both
// base64.
const (
	hashDelimiter = "|"
	hashedPrefix  = "|1|"
)

// patternLimit is the length from which ssh reads no pattern of a host
// field, the '!' before it not counted (match.c, match_pattern_list: the
// list ends there, unmatched, whatever stood before).
const patternLimit = 1023

// hashedIs says whether an entry is the host's hashed name, as ssh decides it
// (hostfile.c, host_hash and match_maybe_hashed): the salt is twenty bytes,
// and the entry is, byte for byte, what hashing the host under that salt
// writes. So a hash or a salt in an encoding ssh would not write, spare bits
// set or padding astray, is nobody's, though it decodes to the same bytes.
func hashedIs(entry, host string) bool {
	rest, ok := strings.CutPrefix(entry, hashedPrefix)
	if !ok {
		return false
	}

	encoded, _, ok := strings.Cut(rest, hashDelimiter)
	if !ok {
		return false
	}

	salt, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(salt) != sha1.Size {
		return false
	}

	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))

	return entry == hashedPrefix+base64.StdEncoding.EncodeToString(salt)+
		hashDelimiter+base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
