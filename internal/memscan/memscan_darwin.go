//go:build darwin && cgo

package memscan

/*
#define __STDC_WANT_LIB_EXT1__ 1
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// How many bytes in a row of a value make a match.
#define MEMSCAN_WINDOW 16

// The targets of one scan, in a table that is found by the hash: a power
// of two, at least twice the targets it takes.
#define MEMSCAN_TARGETS 2048
#define MEMSCAN_SLOTS 8192

typedef struct {
	uint64_t hash;
	int value;
	int reversed;
	int offset;
	int used;
} memscan_target;

static memscan_target memscan_table[MEMSCAN_SLOTS];
static uint64_t memscan_salt[2];

// The places one scan tells apart. A whole copy of a value matches at every
// one of its windows and is one place: where its first byte would be.
#define MEMSCAN_PLACES 64

typedef struct {
	int value;
	int reversed;
	int windows;
	uint64_t origin;
	unsigned tag;
	int protection;
	char where[128];
} memscan_place;

typedef struct {
	int places;
	int dropped;
	int regions;
	int unread;
	uint64_t bytes;
	uint64_t blank;
	uint64_t matches;
	memscan_place place[MEMSCAN_PLACES];
} memscan_result;

// What the scan in progress has found. The tables are the process's: one
// scan at a time, which memscan_lock sees to.
static memscan_result memscan_out;
static pthread_mutex_t memscan_lock = PTHREAD_MUTEX_INITIALIZER;

// What a scan reads memory into: static, so that a scan allocates nothing
// in the heap it reads. The bytes before the chunk are the end of the chunk
// before it, for the windows that straddle the two.
#define MEMSCAN_CHUNK 65536
static unsigned char memscan_buffer[MEMSCAN_WINDOW + MEMSCAN_CHUNK];

// memscan_hash is the salted hash of sixteen bytes: each half is mixed with
// its half of the salt by a multiplication that loses nothing, and the two
// are mixed together. Two different windows give the same hash once in
// 2^64 times.
static uint64_t memscan_hash(const void *p, uint64_t s0, uint64_t s1) {
	uint64_t a, b;
	memcpy(&a, p, 8);
	memcpy(&b, (const unsigned char *)p + 8, 8);
	a = (a ^ s0) * 0x9E3779B97F4A7C15ULL;
	a ^= a >> 32;
	b = (b ^ s1) * 0xC2B2AE3D27D4EB4FULL;
	b ^= b >> 29;
	uint64_t h = (a + ((b << 31) | (b >> 33))) * 0x165667B19E3779F9ULL;
	return h ^ (h >> 32);
}

static size_t memscan_slot(uint64_t hash) {
	return (size_t)(hash >> 20) & (MEMSCAN_SLOTS - 1);
}

// memscan_add puts a target in the table.
static void memscan_add(const memscan_target *target) {
	size_t slot = memscan_slot(target->hash);
	while (memscan_table[slot].used) {
		slot = (slot + 1) & (MEMSCAN_SLOTS - 1);
	}
	memscan_table[slot] = *target;
	memscan_table[slot].used = 1;
}

// memscan_wanted is the target a hash is, or NULL; after is where the
// search for another target of the same hash goes on from.
static const memscan_target *memscan_wanted(uint64_t hash, size_t *after) {
	size_t slot = *after;
	while (memscan_table[slot].used) {
		const memscan_target *target = &memscan_table[slot];
		slot = (slot + 1) & (MEMSCAN_SLOTS - 1);
		if (target->hash == hash) {
			*after = slot;
			return target;
		}
	}
	return NULL;
}

// memscan_blank says whether the bytes are all zero.
static int memscan_blank(const unsigned char *p, size_t size) {
	size_t i = 0;
	for (; i + 8 <= size; i += 8) {
		uint64_t word;
		memcpy(&word, p + i, 8);
		if (word != 0) {
			return 0;
		}
	}
	for (; i < size; i++) {
		if (p[i] != 0) {
			return 0;
		}
	}
	return 1;
}

// memscan_where says whose stack the address is in, if any thread's.
static void memscan_where(mach_vm_address_t at, char *out, size_t length) {
	snprintf(out, length, "in no thread's stack");
	thread_act_array_t threads = NULL;
	mach_msg_type_number_t count = 0;
	if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
		snprintf(out, length, "the threads could not be listed");
		return;
	}
	int found = 0;
	for (mach_msg_type_number_t i = 0; i < count; i++) {
		pthread_t p = pthread_from_mach_thread_np(threads[i]);
		if (p != NULL && !found) {
			uintptr_t top = (uintptr_t)pthread_get_stackaddr_np(p);
			size_t size = pthread_get_stacksize_np(p);
			if (at < top && at >= top - size) {
				char name[48] = "";
				pthread_getname_np(p, name, sizeof name);
				found = 1;
				snprintf(out, length, "in the stack of thread %u of %u (%s), %zu bytes below its top",
					i, count, name[0] ? name : "unnamed", (size_t)(top - at));
			}
		}
		mach_port_deallocate(mach_task_self(), threads[i]);
	}
	vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_act_t));
}

// memscan_match counts one window of a value found at an address: a place
// is counted once, with how many of its windows stand there.
static void memscan_match(const memscan_target *target, mach_vm_address_t at, unsigned tag, int protection) {
	uint64_t origin = at - (uint64_t)target->offset;
	memscan_out.matches++;
	for (int i = 0; i < memscan_out.places; i++) {
		memscan_place *place = &memscan_out.place[i];
		if (place->value == target->value && place->reversed == target->reversed && place->origin == origin) {
			place->windows++;
			return;
		}
	}
	if (memscan_out.places >= MEMSCAN_PLACES) {
		memscan_out.dropped++;
		return;
	}
	memscan_place *place = &memscan_out.place[memscan_out.places++];
	place->value = target->value;
	place->reversed = target->reversed;
	place->windows = 1;
	place->origin = origin;
	place->tag = tag;
	place->protection = protection;
	memscan_where(origin, place->where, sizeof place->where);
}

// memscan_scan reads every region of this task that is readable and
// writable, and counts where sixteen bytes in a row hash to a target. Its
// own buffer is not counted, and is cleared before it returns.
static void *memscan_scan(void *unused) {
	(void)unused;
	mach_port_t task = mach_task_self();
	mach_vm_address_t address = 0;
	natural_t depth = 0;
	mach_vm_address_t own_lo = (mach_vm_address_t)memscan_buffer;
	mach_vm_address_t own_hi = own_lo + sizeof memscan_buffer;
	unsigned char *chunk = memscan_buffer + MEMSCAN_WINDOW;
	uint64_t s0 = memscan_salt[0], s1 = memscan_salt[1];
	// Most of what a process can write to was never written to. Sixteen
	// zero bytes are hashed once: when no target is that, a piece of memory
	// that is all zero is not hashed window by window.
	static const unsigned char zeros[MEMSCAN_WINDOW];
	size_t first = memscan_slot(memscan_hash(zeros, s0, s1));
	int skip_blank = memscan_wanted(memscan_hash(zeros, s0, s1), &first) == NULL;
	for (;;) {
		mach_vm_size_t size = 0;
		vm_region_submap_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
		if (mach_vm_region_recurse(task, &address, &size, &depth, (vm_region_recurse_info_t)&info, &count) != KERN_SUCCESS) {
			break;
		}
		if (info.is_submap) {
			depth++;
			continue;
		}
		if ((info.protection & VM_PROT_READ) && (info.protection & VM_PROT_WRITE)) {
			memscan_out.regions++;
			// carry is how many bytes of the chunk before stand before this one.
			size_t carry = 0;
			mach_vm_size_t off = 0;
			while (off < size) {
				mach_vm_size_t want = size - off;
				if (want > MEMSCAN_CHUNK) {
					want = MEMSCAN_CHUNK;
				}
				mach_vm_size_t got = 0;
				if (mach_vm_read_overwrite(task, address + off, want, (mach_vm_address_t)chunk, &got) != KERN_SUCCESS || got == 0) {
					memscan_out.unread++;
					carry = 0;
					off += want;
					continue;
				}
				const unsigned char *from = chunk - carry;
				size_t have = carry + (size_t)got;
				mach_vm_address_t base = address + off - carry;
				// The windows to hash start before this: all of them, or, in a
				// piece that is all zero, those that begin in what was carried.
				size_t windows = have >= MEMSCAN_WINDOW ? have - MEMSCAN_WINDOW + 1 : 0;
				if (skip_blank && memscan_blank(chunk, (size_t)got)) {
					memscan_out.blank += got;
					if (windows > carry) {
						windows = carry;
					}
				}
				for (size_t i = 0; i < windows; i++) {
					uint64_t hash = memscan_hash(from + i, s0, s1);
					size_t slot = memscan_slot(hash);
					const memscan_target *target;
					while ((target = memscan_wanted(hash, &slot)) != NULL) {
						mach_vm_address_t at = base + i;
						if (!(at + MEMSCAN_WINDOW > own_lo && at < own_hi)) {
							memscan_match(target, at, info.user_tag, info.protection);
						}
					}
				}
				carry = have < MEMSCAN_WINDOW - 1 ? have : MEMSCAN_WINDOW - 1;
				memmove(chunk - carry, from + have - carry, carry);
				memscan_out.bytes += got;
				off += got;
			}
		}
		address += size;
	}
	memset_s(memscan_buffer, sizeof memscan_buffer, 0, sizeof memscan_buffer);
	return NULL;
}

// memscan_all is one scan for the targets given, under the salt: 0 and the
// result, or -1 when there are more targets than a scan takes, or -2 when
// the scan's thread could not be made. The scan runs on a thread of its
// own, so that its frames write over nothing on the stack of the thread
// that asks.
static int memscan_all(uint64_t s0, uint64_t s1, const memscan_target *targets, size_t count, memscan_result *out) {
	if (count > MEMSCAN_TARGETS) {
		return -1;
	}
	pthread_mutex_lock(&memscan_lock);
	memset(memscan_table, 0, sizeof memscan_table);
	memset(&memscan_out, 0, sizeof memscan_out);
	memscan_salt[0] = s0;
	memscan_salt[1] = s1;
	for (size_t i = 0; i < count; i++) {
		memscan_add(&targets[i]);
	}
	int rc = 0;
	pthread_t thread;
	if (pthread_create(&thread, NULL, memscan_scan, NULL) != 0) {
		rc = -2;
	} else {
		pthread_join(thread, NULL);
		*out = memscan_out;
	}
	memset(memscan_table, 0, sizeof memscan_table);
	pthread_mutex_unlock(&memscan_lock);
	return rc;
}

// memscan_mapped is how many bytes this task has mapped under a user tag,
// whatever their protection, and in how many regions.
static uint64_t memscan_mapped(unsigned tag, int *regions) {
	mach_port_t task = mach_task_self();
	mach_vm_address_t address = 0;
	natural_t depth = 0;
	uint64_t bytes = 0;
	*regions = 0;
	for (;;) {
		mach_vm_size_t size = 0;
		vm_region_submap_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
		if (mach_vm_region_recurse(task, &address, &size, &depth, (vm_region_recurse_info_t)&info, &count) != KERN_SUCCESS) {
			break;
		}
		if (info.is_submap) {
			depth++;
			continue;
		}
		if (info.user_tag == tag) {
			bytes += size;
			(*regions)++;
		}
		address += size;
	}
	return bytes;
}

// memscan_plant writes the value whose two halves are given into a block
// of its own, one byte at a time: nothing but the block holds two bytes of
// it in a row.
__attribute__((optnone)) static unsigned char *memscan_plant(const unsigned char *mask, const unsigned char *masked, size_t size) {
	unsigned char *block = malloc(size);
	if (block == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < size; i++) {
		block[i] = mask[i] ^ masked[i];
	}
	return block;
}

static void memscan_damage(unsigned char *block, size_t at) {
	block[at] ^= 0xff;
}

static void memscan_clear(unsigned char *block, size_t size) {
	memset_s(block, size, 0, size);
	free(block);
}

// How a copy lies over a page boundary: how many of its bytes are before
// it. All of them, all but one, half, one fewer than a window, one, none.
#define MEMSCAN_LIES 6

// memscan_across maps memory of its own and writes the value into it once
// at every page boundary inside, one byte at a time. A scan reads a region
// in pieces that end on page boundaries, MEMSCAN_CHUNK apart, counted from
// where the region starts, which is not the caller's to choose: so each of
// the ways to lie over a boundary is written at as many boundaries in a
// row as a piece has pages, and one copy of each lies over a piece's end
// wherever the pieces fall.
__attribute__((optnone)) static unsigned char *memscan_across(const unsigned char *mask, const unsigned char *masked, size_t size, size_t *mapped, size_t *copies) {
	size_t page = (size_t)getpagesize();
	size_t per = MEMSCAN_CHUNK / page;
	const size_t before[MEMSCAN_LIES] = {size, size - 1, size / 2, MEMSCAN_WINDOW - 1, 1, 0};
	if (per == 0 || MEMSCAN_CHUNK % page != 0 || size > page) {
		return NULL;
	}
	*copies = MEMSCAN_LIES * per;
	*mapped = (*copies + 2) * page;
	unsigned char *block = mmap(NULL, *mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (block == MAP_FAILED) {
		return NULL;
	}
	for (size_t j = 1; j <= *copies; j++) {
		unsigned char *to = block + j * page - before[(j / per) % MEMSCAN_LIES];
		for (size_t i = 0; i < size; i++) {
			to[i] = mask[i] ^ masked[i];
		}
	}
	return block;
}

static void memscan_unmap(unsigned char *block, size_t mapped) {
	memset_s(block, mapped, 0, mapped);
	munmap(block, mapped);
}
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unsafe"
)

// Window is how many bytes in a row of a value a scan finds.
const Window = 16

// The longest value a target is made of, and the most targets a scan
// takes.
const (
	maxValue   = 255
	maxTargets = C.MEMSCAN_TARGETS
)

// ErrInvalid is a value, or a set of targets, that a scan cannot take.
var ErrInvalid = errors.New("memscan: invalid")

// ErrFailed is a scan that did not run.
var ErrFailed = errors.New("memscan: the scan did not run")

// Salt is what the hashes of one set of targets are salted with.
type Salt [16]byte

func (s Salt) halves() (low, high C.uint64_t) {
	return C.uint64_t(binary.LittleEndian.Uint64(s[:8])), C.uint64_t(binary.LittleEndian.Uint64(s[8:]))
}

// Target is one window of a value, as a scan is given it: its salted hash,
// and which window it is. Value is the caller's own number for the value,
// Reversed says the window is of the value read last byte first, and Offset
// is where the window starts in the value so read.
type Target struct {
	Hash     uint64 `json:"hash"`
	Value    int    `json:"value"`
	Reversed bool   `json:"reversed"`
	Offset   int    `json:"offset"`
}

// Targets is every window of the value, in both byte orders, under the
// salt. It is for the process that knows the value: the value is read here,
// and what comes out does not give it back.
func Targets(salt Salt, number int, value []byte) ([]Target, error) {
	if len(value) < Window || len(value) > maxValue {
		return nil, fmt.Errorf("%w: a value of %d bytes, for %d to %d", ErrInvalid, len(value), Window, maxValue)
	}

	low, high := salt.halves()
	targets := make([]Target, 0, 2*(len(value)-Window+1))

	backwards := slices.Clone(value)
	slices.Reverse(backwards)

	for _, order := range []struct {
		bytes    []byte
		reversed bool
	}{{value, false}, {backwards, true}} {
		for offset := 0; offset+Window <= len(order.bytes); offset++ {
			hash := C.memscan_hash(unsafe.Pointer(&order.bytes[offset]), low, high)
			targets = append(targets, Target{
				Hash:     uint64(hash),
				Value:    number,
				Reversed: order.reversed,
				Offset:   offset,
			})
		}
	}

	clear(backwards)

	return targets, nil
}

// Place is one place where a value stands, in whole or in part: Address is
// where its first byte would be, and Windows how many of its windows are
// there.
type Place struct {
	Value      int
	Reversed   bool
	Address    uint64
	Windows    int
	Tag        uint32
	Protection int
	Where      string
}

func (p Place) String() string {
	order := "first byte first"
	if p.Reversed {
		order = "last byte first"
	}

	return fmt.Sprintf(
		"value %d, %s, %d windows at 0x%x, region tag %d, protection %d, %s",
		p.Value, order, p.Windows, p.Address, p.Tag, p.Protection, p.Where,
	)
}

// Result is what one scan read and found. Matches counts every window
// found, Places tells the first of them apart by where the value would
// start, and Dropped counts the matches of places beyond those. Unread is
// how many pieces of a readable and writable region the kernel did not
// give. Bytes is all that was read, and Blank how much of it was zeros
// from end to end of a piece, which no target is.
type Result struct {
	Places  []Place
	Matches uint64
	Dropped int
	Regions int
	Unread  int
	Bytes   uint64
	Blank   uint64
}

// Scan reads all of this process's readable and writable memory for the
// targets. One scan runs at a time: another waits.
func Scan(salt Salt, targets []Target) (Result, error) {
	if len(targets) == 0 || len(targets) > maxTargets {
		return Result{}, fmt.Errorf("%w: %d targets, for 1 to %d", ErrInvalid, len(targets), maxTargets)
	}

	given := make([]C.memscan_target, len(targets))

	for i, target := range targets {
		if target.Offset < 0 || target.Offset > maxValue-Window {
			return Result{}, fmt.Errorf("%w: a window at offset %d", ErrInvalid, target.Offset)
		}

		given[i].hash = C.uint64_t(target.Hash)
		given[i].value = C.int(target.Value)
		given[i].offset = C.int(target.Offset)

		if target.Reversed {
			given[i].reversed = 1
		}
	}

	// The result is in C's memory: the scan's thread writes it, and it is
	// no memory of Go's.
	out := (*C.memscan_result)(C.calloc(1, C.sizeof_memscan_result))
	if out == nil {
		return Result{}, fmt.Errorf("%w: no memory", ErrFailed)
	}

	defer C.free(unsafe.Pointer(out))

	low, high := salt.halves()

	if C.memscan_all(low, high, &given[0], C.size_t(len(given)), out) != 0 {
		return Result{}, ErrFailed
	}

	result := Result{
		Matches: uint64(out.matches),
		Dropped: int(out.dropped),
		Regions: int(out.regions),
		Unread:  int(out.unread),
		Bytes:   uint64(out.bytes),
		Blank:   uint64(out.blank),
	}

	for i := range int(out.places) {
		place := &out.place[i]
		result.Places = append(result.Places, Place{
			Value:      int(place.value),
			Reversed:   place.reversed != 0,
			Address:    uint64(place.origin),
			Windows:    int(place.windows),
			Tag:        uint32(place.tag),
			Protection: int(place.protection),
			Where:      C.GoString(&place.where[0]),
		})
	}

	return result, nil
}

// Mapped is how much of this process's memory is mapped under a user tag,
// the one its maker gave mmap with VM_MAKE_TAG, whatever its protection:
// the bytes, and the regions the kernel has them in. A mapping whose maker
// tagged it is told from every other by that, so that a test can say it is
// there, and that it is gone. It reads no memory.
func Mapped(tag uint32) (bytes uint64, regions int) {
	var count C.int

	bytes = uint64(C.memscan_mapped(C.uint(tag), &count))

	return bytes, int(count)
}

// Planted is a value put in this process's memory for a scan to find.
type Planted struct {
	block *C.uchar
	size  int

	// For a value put across page boundaries: how much memory was mapped
	// for it, and how many copies are in it.
	mapped C.size_t
	copies int
}

// Plant puts the value mask XOR masked in a block of memory of its own,
// byte by byte, so that the block is the one place the value stands.
func Plant(mask, masked []byte) (*Planted, error) {
	if len(mask) != len(masked) || len(mask) < Window || len(mask) > maxValue {
		return nil, fmt.Errorf("%w: halves of %d and %d bytes", ErrInvalid, len(mask), len(masked))
	}

	block := C.memscan_plant(
		(*C.uchar)(unsafe.Pointer(&mask[0])),
		(*C.uchar)(unsafe.Pointer(&masked[0])),
		C.size_t(len(mask)),
	)
	if block == nil {
		return nil, fmt.Errorf("%w: no memory", ErrFailed)
	}

	return &Planted{block: block, size: len(mask)}, nil
}

// PlantAcross puts the value mask XOR masked in memory mapped for it,
// byte by byte, once over every page boundary inside: with all of the
// value before the boundary, all but a byte, half, fifteen bytes, one
// byte, and none. A scan reads a region in pieces, and this is how a test
// shows that a value lying over the end of a piece is found whole, however
// it lies. The memory is no block of malloc's, which shows the scan on
// another kind of memory than Plant does.
func PlantAcross(mask, masked []byte) (*Planted, error) {
	if len(mask) != len(masked) || len(mask) < Window || len(mask) > maxValue {
		return nil, fmt.Errorf("%w: halves of %d and %d bytes", ErrInvalid, len(mask), len(masked))
	}

	var mapped, copies C.size_t

	block := C.memscan_across(
		(*C.uchar)(unsafe.Pointer(&mask[0])),
		(*C.uchar)(unsafe.Pointer(&masked[0])),
		C.size_t(len(mask)),
		&mapped,
		&copies,
	)
	if block == nil {
		return nil, fmt.Errorf("%w: no memory", ErrFailed)
	}

	return &Planted{block: block, size: len(mask), mapped: mapped, copies: int(copies)}, nil
}

// Copies is how many times the value was put: one for Plant.
func (p *Planted) Copies() int {
	if p.mapped == 0 {
		return 1
	}

	return p.copies
}

// Address is where the value's first byte is, for a value Plant put.
func (p *Planted) Address() uint64 {
	return uint64(uintptr(unsafe.Pointer(p.block)))
}

// Damage writes over the byte in the middle of the value, for a value
// Plant put.
func (p *Planted) Damage() {
	C.memscan_damage(p.block, C.size_t(p.size/2))
}

// Clear writes zeros over the value and gives its memory back. Clearing
// twice is harmless.
func (p *Planted) Clear() {
	if p.block == nil {
		return
	}

	if p.mapped != 0 {
		C.memscan_unmap(p.block, p.mapped)
	} else {
		C.memscan_clear(p.block, C.size_t(p.size))
	}

	p.block = nil
}
