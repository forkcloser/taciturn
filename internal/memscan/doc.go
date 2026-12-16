// Package memscan reads a process's own writable memory for a value the
// process was never given. It is for tests, and no command of taciturn
// links it: it is how the hardware lane shows that a wrapped key leaves
// nothing behind in the process that signs with it (docs/design.md F27,
// "Tests").
//
// The process that knows the value is another one. It gives the process
// under measurement a salt and, for every sixteen bytes in a row of the
// value, in both byte orders, a salted hash: a Target. Scan hashes every
// sixteen bytes in a row of every region the process can read and write and
// says where a target's hash stands. What it is given is not the value,
// holds no sixteen bytes of it, and is not found by the scan itself. It is
// not safe to give for a value that matters: the hash can be undone with
// work, half of a window guessed giving the other half. The values a test
// measures are made for the measurement and thrown away.
//
// A scan that finds nothing says something only of a scanner that finds
// what is there. Plant is for that: it puts a value in the process's
// memory from two halves, neither of which is the value, so that a test
// can show the scan finding it, whole or damaged, and not finding it once
// it is cleared.
//
// Mapped is apart from the scan: it says how much memory the process has
// mapped under a tag of its maker's, for a test that a mapping is there
// while it is used and gone after.
//
// What a scan does not see: fewer than sixteen bytes in a row, a value held
// in another form, memory that is not both readable and writable, and
// whatever the kernel or another process holds.
package memscan
