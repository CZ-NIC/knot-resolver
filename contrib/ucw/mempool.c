/*
 *  UCW Library -- Memory Pools (One-Time Allocation)
 *
 *  (c) 1997--2014 Martin Mares <mj@ucw.cz>
 *  (c) 2007--2015 Pavel Charvat <pchar@ucw.cz>
 *  (c) 2015, 2017, 2026 CZ.NIC, z.s.p.o. <knot-dns@labs.nic.cz>
 *
 *  SPDX-License-Identifier: LGPL-2.1-or-later
 *  Source: https://www.ucw.cz/libucw/
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <unistd.h>
#include <ucw/config.h>
#include <ucw/lib.h>
#include <ucw/mempool.h>
#include <lib/log.h>
#include <time.h>

// When CPU_PAGE_SIZE is a true constant, the some computations can get done in compile-time.
#if !defined(MP_ASSUME_4K_PAGES) && (defined(__x86_64__) || defined(__i386__))
	#define MP_ASSUME_4K_PAGES 1
#endif
#if MP_ASSUME_4K_PAGES
	#define CPU_PAGE_SIZE (size_t)4096
#else
	static size_t CPU_PAGE_SIZE = 0;  // set in mp_reusable_init below
#endif

#pragma GCC diagnostic ignored "-Wpointer-arith"
#define MP_SIZE_MAX (UINT32_MAX - MP_CHUNK_TAIL - CPU_PAGE_SIZE)

/** Unused normal chunk or page-sized block of small chunks.
 *
 * - big chunk (>=page):
 *    - struct only exists when the chunk is unused, written where chunk's data normally are
 *    - count == 1, *chunk is a single unused chunk
 * - small chunks (<page):
 *    - struct always exists at the end of the page holding that block of chunks
 */
struct mp_unused {
	uint32_t timestamp;
	uint32_t count; // the number of unused chunks here
	struct mempool_chunk *chunk; // single normal chunk or list of small unused chunks within their page
	struct mp_unused *next; // chunk(s) inserted later
	struct mp_unused *prev; // chunk(s) inserted earlier
};
#define MP_UNUSED_TAIL ALIGN_TO(sizeof(struct mp_unused), CPU_STRUCT_ALIGN)


/* Design overview:
 *
 * A _mempool_ consists of mmapped chunks of different sizes.
 * We use _chunk_ to refer the mempool_chunk struct located after the data area of size chunk->size,
 * which contains data already allocated to the application followed by chunk->free bytes of available space.
 * Normal chunks with sizes of at least one page are mmaped on their own;
 * small chunks are allocated by single whole pages consecutively containing several of them.
 * See mp_reusable_ext_sizes[] in the configuration section below for the specific sizes of reusable chunks;
 * each chunk has its size rounded up to those values, or if it is greater, it is munmapped immediatelly when unneed.
 *
 * When allocating memory to the application,
 * we seek sufficient space in MP_ACTIVE_CHUNKS last chunks of the mempool and move the chosen one to the end of list,
 * or we add a new chunk while getting the lowest-free-space one out of our view.
 * The last allocation may be resized if needed.
 * The size of a new chunk is lower-bounded by wanted allocation size and mempool chunk_size
 * and becomes larger with increasing total size of the mempool.
 *
 * Unused chunks of reusable sizes from deleted pools are recycled globally
 * (or per-thread if MP_IS_THREAD_SAFE is defined).
 * They are pointed by the _unused_ structure mp_unused connected to lists containing same-sized chunks;
 * the structure is located either in the data area of normal chunks
 * or after the group of small chunks, where it represents all unused of them.
 *
 * The unused chunks that were not used for at least the configured time are munmapped
 * either by explicitly calling mp_balance_reusable() while idle or during other mempool operations.
 * If MP_IS_THREAD_SAFE is defined below, only the specific-thread structures are affected by the call.
 *
 * See configuration section below.
 *
 *
 * MEMCHECK summary (ASan + Valgrind annotations):
 *
 * Memory regions are explicitely marked as
 *   * NOACCESS (locked, poisoned, inaccessible),
 *   * UNDEFINED (unlocked but uninitialized), or
 *   * DEFINED (unlocked and initialized).
 * ASan then disallows access to poisoned (NOACCESS) memory,
 * Valgrind addittionally detects decisions based on uninitialized memory.
 *
 * Desired state outside of our code:
 *   * mempool structure is accessible,
 *   * within used chunks
 *      * user-allocated data are accessible,
 *      * free part of the data area is locked,
 *      * chunk (metadata) is locked,
 *   * within unused chunks
 *      * data area is locked except for the possibly contained mp_unused structure,
 *      * chunk (metadata) is accessible,
 *      * unused structure is accessible,
 *   * other internal metadata are accessible.
 * During internal code execution the memory classification is being changed as needed
 * to allow us access the internal structures
 * but disallow it to the user to detect user data overflow to our metadata;
 * also reused memory can be repeteadly handled as uninitialized this way. */


// --- configuration ---

/* The requested external sizes of reusable chunks, to which sizes of all chunks will be rounded up.
 * The chunks of larger sizes will be rounded to pages and immediately munmapped when unneeded.
 *
 * All sizes comprised of at least one page will be rounded up to pages.
 * Smaller chunks are groupped in single pages accompanied with the metadata of MP_UNUSED_TAIL size,
 * their size may be adjusted a little to fully fill the space if possible -- see mp_reusable_init for details.
 *
 * These chunks may be used also to satisfy needs for larger allocations than the natural pool chunk size.
 * The usable internal chunk size is lower than the external size by MP_CHUNK_TAIL,
 * so you may need to make some sizes 1 page larger to accommodate large enough allocations.
 *
 * In case of changing these, see also the beginning of mp_new_reusable_chunk(),
 * where it is defined how default chunk size is increased with growing pool size. */
static const uint32_t mp_reusable_ext_sizes[] = {
	      1344,  // ~1/3 of page, UDP wire_buf size
	  4 * 1024,
	 16 * 1024,
	 68 * 1024,  // support 64K allocations
	128 * 1024,
};
#define MP_REUSABLE_CNT ARRAY_SIZE(mp_reusable_ext_sizes)

/* Call munmap on chunks which were not used for at least this time period. */
#define MP_REUSABLE_HOLD_TIME            60000  // ms

/* Minimal time period between two balancing. */
#define MP_REUSABLE_MIN_FREE_PERIOD       1000  // ms

/* Maximal number of calls to munmap during a single mp_balance_reusable call. */
#define MP_REUSABLE_MAX_CONSECUTIVE_FREES  250

/* Make allocations thread-safe by storing unused chunks in thread local lists.
 * Balancing is then needed independently in all the threads. */
//#define MP_IS_THREAD_SAFE

/* The number of last chunks of the pool that may be used for user allocations;
 * see design overview above.
 *
 * The rationale behind making it by one larger than the number of reusable chunk sizes is
 * that it behaves at least as good as having separate list for each chunk size
 * with just one active chunk in each of them
 * and separately having one active chunk with possibly resizable data. */
#define MP_ACTIVE_CHUNKS (MP_REUSABLE_CNT + 1)

/* If defined, print counts of currently used and all existing chunks of reusable sizes
 * periodically at most once per the given time period during balancing.
 * It also turns on logging of immediate munmapping of too large chunks;
 * you may want to add larger reusable chunk size if this happens often.
 * Finally, reusable chunk sizes are logged on startup. */
//#define MP_LOG_GLOBAL_STATS_PERIOD       60000  // ms

/* If defined, pool statistics are conditionally printed on mp_delete and mp_flush.
 * See or adjust conditions in log_pool_stats().
 *
 * Currently, it informs about pools with too low usage (larger chunks than needed?),
 * too high number of chunks (probably not an issue),
 * and containing non-reusable chunks (larger reusable sizes needed?). */
//#define MP_LOG_POOL_STATS

/* Other options are available in the header file:
     * MP_LOG_LINE and MP_LOG_LINE_WITH_TRACE macros used for logging statistics,
     * MP_DEBUG_CONSISTENCY_CHECKS enabling possibly slow metadata checking. */


// --- getting timestamps ---

static uint32_t get_stamp_default(void)
{
	struct timespec ts = { 0 };
#ifdef CLOCK_MONOTONIC_COARSE
	clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);  // Linux-specific
#else
	clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static uint32_t (*get_stamp)(void) = get_stamp_default;

void mp_set_time(uint32_t (*get_stamp_cb)(void))
{
	get_stamp = get_stamp_cb;
}


// --- allocating pages from system ---

/** \note Imported MMAP backend from bigalloc.c */
#include <sys/mman.h>
static void *page_alloc(size_t len)
{
	if (!len) {
		return NULL;
	}
	if (len > UINT32_MAX) {
		return NULL;
	}
	assert(!(len & (CPU_PAGE_SIZE-1)));
	uint8_t *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (p == (uint8_t*) MAP_FAILED) {
		return NULL;
	}
	// we require CPU_PAGE_SIZE-alignment to find end of the page from an internal address in chunk_to_unused
	assert(!((uintptr_t) p & (CPU_PAGE_SIZE-1)));
	return p;
}

static void page_free(void *start, size_t len)
{
	assert(!(len & (CPU_PAGE_SIZE-1)));
	assert(!((uintptr_t) start & (CPU_PAGE_SIZE-1)));
	munmap(start, len);
}


// --- allocating chunks from pages ---

static void *mp_new_chunk(size_t size)
{
	uint8_t *data = page_alloc(size + MP_CHUNK_TAIL);
	if (!data) {
		return NULL;
	}
	MEMCHECK_NOACCESS(data, size);
	struct mempool_chunk *chunk = (struct mempool_chunk *)(data + size);
	chunk->size = size;
	// MEMCHECK: data locked, chunk unlocked
	return chunk;
}

static void mp_free_chunk(struct mempool_chunk *chunk)
{
	// MEMCHECK: data unknown, chunk unlocked
	uint8_t *data = (uint8_t *)chunk - chunk->size;
	MEMCHECK_UNDEFINED(data, chunk->size);
	page_free(data, chunk->size + MP_CHUNK_TAIL);
}

static struct mp_unused *mp_new_small_chunks(size_t size)
{
	uint8_t *data = page_alloc(CPU_PAGE_SIZE);
	if (!data) {
		return NULL;
	}
	struct mp_unused *unused = (struct mp_unused *)(data + CPU_PAGE_SIZE - MP_UNUSED_TAIL);
	memset(unused, 0, sizeof(*unused));
	while ((data + size + MP_CHUNK_TAIL) <= (uint8_t *) unused) {
		MEMCHECK_NOACCESS(data, size);
		struct mempool_chunk *chunk = (struct mempool_chunk *)(data + size);
		chunk->size = size;
		chunk->prev = unused->chunk;
		unused->chunk = chunk;
		unused->count++;
		data += size + MP_CHUNK_TAIL;
	}
	// MEMCHECK: data locked, chunks defined, unused defined
	return unused;
}

static void mp_free_small_chunks(struct mp_unused *unused)
{
	// MEMCHECK: data unknown, chunks defined, unused defined
	uint8_t *data = (uint8_t *)unused + MP_UNUSED_TAIL - CPU_PAGE_SIZE;
	MEMCHECK_UNDEFINED(data, CPU_PAGE_SIZE);
	page_free(data, CPU_PAGE_SIZE);
}


// --- handling unused chunks ---

/// link chunk from the appropriate mp_unused and return pointer to that
static inline struct mp_unused *chunk_to_unused(struct mempool_chunk *chunk, uint32_t now)
{
	// MEMCHECK: chunk defined, unused defined iff small
	struct mp_unused *unused;
	if (chunk->size + MP_CHUNK_TAIL < CPU_PAGE_SIZE) {
		// mp_unused is located at the end of the page; we require CPU_PAGE_SIZE-alignment of mmapped blocks
		unused = (void *)((uintptr_t)(chunk) & (UINTPTR_MAX - CPU_PAGE_SIZE + 1)) + CPU_PAGE_SIZE - MP_UNUSED_TAIL;
	} else {
		unused = (void *)(chunk) - MP_UNUSED_TAIL;
		MEMCHECK_UNDEFINED(unused, MP_UNUSED_TAIL);
		memset(unused, 0, sizeof(*unused));
	}

	unused->count++;
	chunk->prev = unused->chunk;
	unused->chunk = chunk;
	unused->timestamp = now;

	// MEMCHECK: chunk defined, unused defined
	return unused;
}

static inline void mp_insert_unused(struct mp_unused *item, struct mp_unused *before)
{
	// MEMCHECK: all unused defined
	struct mp_unused *after = before->prev;
	after->next = item;
	item->next = before;
	before->prev = item;
	item->prev = after;
}

static inline void mp_remove_unused(struct mp_unused *item)
{
	// MEMCHECK: all unused defined
	item->prev->next = item->next;
	item->next->prev = item->prev;
	item->next = NULL;
	item->prev = NULL;
}

#ifdef MP_IS_THREAD_SAFE
#define GLOBAL_STORAGE_CLASS static _Thread_local
#else
#define GLOBAL_STORAGE_CLASS static
#endif

/** Structures holding unused chunks before they get reused or munmapped.  Illustrations below:

Normal chunks in mp_reusable:

                ---prev-->  (earlier inserted items)
                <--next---  (later inserted items)

  ...HEAD -- newest_unused -- another_unused -- oldest_unused -- HEAD...

          ^ pushing/popping chunks          munmapping chunks ^


Small chunks in mp_reusable:

                ---prev-->  (earlier inserted items)
                <--next---  (later inserted items)

  ...HEAD -- newest_partially_unused -- ... -- oldest_partially_unused -- SEP -- newest_fully_unused -- ... -- oldest_fully_unused -- HEAD...

                                                                              ^ pushing fully unused                    munmapping ^
          ^ pushing partially unused, getting individual chunks from unused, popping single-chunk unused
 */
struct mp_reusable {
	size_t unused_cnt; // the number of unused chunks held by this mp_reusable
	size_t total_cnt; // the number of unused+used chunks belonging to this mp_reusable
	struct mp_unused head; // empty head of the list
	/** If chunks_per_block > 1, sep is an empty splitter inside the list,
	 * with chunks from *partially* unused blocks on sep->next side
	 * and from fully unused blocks on sep->prev side. */
	struct mp_unused sep;
	uint32_t chunk_size; // mempool_chunk::size
	uint32_t chunks_per_block; // block is what comes from mmap()
};
/// Here we cache unused chunks before they get reused or munmapped.
GLOBAL_STORAGE_CLASS struct mp_reusable mp_reusable[MP_REUSABLE_CNT] = {0};
/// true disables automatic mp_balance_internal() calls
GLOBAL_STORAGE_CLASS bool mp_balance_on_demand = false;

__attribute__((constructor))
void mp_reusable_init(void)
{
	const long ps = sysconf(_SC_PAGESIZE);
#if MP_ASSUME_4K_PAGES
	if (ps != CPU_PAGE_SIZE) {
		fprintf(stderr, "ERROR: assumed page size %zu but got %ld\n", CPU_PAGE_SIZE, ps);
		abort();
	}
#else
	CPU_PAGE_SIZE = ps;
#endif

	for (int i = 0; i < MP_REUSABLE_CNT; i++) {
		struct mp_reusable *r = &mp_reusable[i];
		r->head.next = r->head.prev = &r->head;
		if (mp_reusable_ext_sizes[i] < CPU_PAGE_SIZE) {
			mp_insert_unused(&r->sep, &r->head);
			r->chunks_per_block = CPU_PAGE_SIZE / mp_reusable_ext_sizes[i];
			r->chunk_size = ALIGN_TO((CPU_PAGE_SIZE - MP_UNUSED_TAIL) / r->chunks_per_block - (CPU_CACHE_LINE_ALIGN - 1), CPU_CACHE_LINE_ALIGN)
				- MP_CHUNK_TAIL;
		} else {
			r->chunks_per_block = 1;
			r->chunk_size = ALIGN_TO(mp_reusable_ext_sizes[i], CPU_PAGE_SIZE) - MP_CHUNK_TAIL;
		}
	}
#ifdef MP_LOG_GLOBAL_STATS_PERIOD
	MP_LOG_LINE("CPU_PAGE_SIZE: %zu", CPU_PAGE_SIZE);
	for (int i = 0; i < MP_REUSABLE_CNT; i++) {
		if (mp_reusable_ext_sizes[i] < CPU_PAGE_SIZE) {
			MP_LOG_LINE("reusable chunk%2d:  requested %6d B external size, real %6d B internal size, %2d chunks in page, %3zd B overhead",
					i, mp_reusable_ext_sizes[i], mp_reusable[i].chunk_size, mp_reusable[i].chunks_per_block,
					CPU_PAGE_SIZE - (mp_reusable[i].chunk_size + MP_CHUNK_TAIL) * mp_reusable[i].chunks_per_block - MP_UNUSED_TAIL);
		} else {
			MP_LOG_LINE("reusable chunk%2d:  requested %6d B external size, real %6d B internal size",
					i, mp_reusable_ext_sizes[i], mp_reusable[i].chunk_size);
		}
	}
#endif
}

/// Find mp_reusable with the same size or closest larger (*size may increase) or NULL.
struct mp_reusable *mp_get_reusable(uint32_t *size)
{
	for (int i = 0; i < MP_REUSABLE_CNT; i++) {
		if (*size <= mp_reusable[i].chunk_size) {
			*size = mp_reusable[i].chunk_size;
			return mp_reusable + i;
		}
	}
	return NULL;
}
/// Find mp_reusable with the same size or NULL.
struct mp_reusable *mp_get_reusable_exact(uint32_t size)
{
	for (int i = 0; i < MP_REUSABLE_CNT; i++)
		if (size == mp_reusable[i].chunk_size)
			return mp_reusable + i;
	return NULL;
}

static struct mempool_chunk *mp_new_reusable_chunk(uint32_t requested_size,
					size_t pool_ext_chunk_size, size_t pool_size)
{
	struct mempool_chunk *chunk = NULL;
	uint32_t size;  // size excl. chunk tail
	{
		uint32_t ext_size;  // external size, incl. chunk tail
		ext_size = MIN((pool_size >> 3) + 1, mp_reusable[MP_REUSABLE_CNT - 1].chunk_size + MP_CHUNK_TAIL);
			// minimum growing with pool_size
		ext_size = MAX(ext_size, pool_ext_chunk_size);        // requested pool_size bound
		ext_size = MAX(ext_size, MP_CHUNK_TAIL);
		size = MAX(ext_size - MP_CHUNK_TAIL, requested_size); // requested space in chunk
	}
	struct mp_reusable *reusable = mp_get_reusable(&size);
	if (reusable) {
		// MEMCHECK: data locked excl. unused, chunks defined, unused defined
		struct mp_unused *unused = reusable->head.prev;
		if (unused == &reusable->sep) {
			unused = unused->prev;
		}
		// Note: if `reusable` is empty, we get the head with ->count == 0.
		if (unused->count > 0) { // we reuse
			reusable->unused_cnt--;
			mp_remove_unused(unused);
			chunk = unused->chunk;
			unused->chunk = chunk->prev;
			if (--unused->count) {
				mp_insert_unused(unused, &reusable->head);
			}
			MEMCHECK_NOACCESS((uint8_t *)chunk - chunk->size, chunk->size);
			MP_CHUNK_CHECK(chunk);
			return chunk;
		} else if (reusable->chunks_per_block > 1) { // refill a block of small chunks
			unused = mp_new_small_chunks(size);
			chunk = unused->chunk;
			unused->chunk = chunk->prev;
			reusable->total_cnt += unused->count;
			unused->count--;
			reusable->unused_cnt += unused->count;
			mp_insert_unused(unused, &reusable->head);
			MP_CHUNK_CHECK(chunk);
			return chunk;
		} else {
			reusable->total_cnt++;
			// fall through to get a new big chunk
		}
	} else {
		size = ALIGN_TO(size + MP_CHUNK_TAIL, CPU_PAGE_SIZE) - MP_CHUNK_TAIL;
	}
	chunk = mp_new_chunk(size);
	MP_CHUNK_CHECK(chunk);
	return chunk;
	// MEMCHECK: data locked, chunk defined
}

static void mp_free_reusable_chunk(struct mempool_chunk *chunk, uint32_t now)
{
	// MEMCHECK: data unknown, chunk defined, unused defined if small
	struct mp_reusable *reusable = mp_get_reusable_exact(chunk->size);
	if (reusable) {
		MEMCHECK_NOACCESS((uint8_t *)chunk - chunk->size, chunk->size);
		reusable->unused_cnt++;
		struct mp_unused *unused = chunk_to_unused(chunk, now);
		if (unused->count == 1) { // new unused
			mp_insert_unused(unused, &reusable->head);
		} else if (unused->count == reusable->chunks_per_block) {
			// completed the block, so move towards unmapping
			mp_remove_unused(unused);
			mp_insert_unused(unused, &reusable->sep);
		} // else all done be chunk_to_unused()
		// MEMCHECK: data locked, chunk defined, unused defined
	} else {
#ifdef MP_LOG_GLOBAL_STATS_PERIOD
		MP_LOG_LINE_WITH_TRACE("FREE_REUSABLE: size %8u", chunk->size);
#endif
		mp_free_chunk(chunk);
	}
}

void *mp_rawmem_alloc(size_t *size)
{
	struct mempool_chunk *chunk = mp_new_reusable_chunk(0, *size, 0);
	*size = chunk->size + MP_CHUNK_TAIL;
	void *mem = (void *)chunk - chunk->size;
	MEMCHECK_UNDEFINED(mem, *size);
	return mem;
}

void mp_rawmem_free(void *mem, size_t size)
{
	struct mempool_chunk *chunk = mem + size - MP_CHUNK_TAIL;
	chunk->size = size - MP_CHUNK_TAIL;
	const uint32_t now = get_stamp ? get_stamp() : 0;
	mp_free_reusable_chunk(chunk, now);
}

size_t mp_rawmem_getsize(size_t size) {
	uint32_t internal_size = MAX(size, MP_CHUNK_TAIL + 1) - MP_CHUNK_TAIL;
	if (mp_get_reusable(&internal_size)) {
		return internal_size + MP_CHUNK_TAIL;
	} else {
		return ALIGN_TO(size, CPU_PAGE_SIZE);
	}
}

size_t mp_rawmem_max_reusable_size(void) {
	return mp_reusable_ext_sizes[MP_REUSABLE_CNT - 1];
}

#ifdef MP_LOG_GLOBAL_STATS_PERIOD
static void log_global_stats(void)
{
	char str[30 + 20 * MP_REUSABLE_CNT], *s = str;
	s += snprintf(s, sizeof(str) - (s - str), "MEMPOOL_STATS: ");
	for (int i = 0; i < MP_REUSABLE_CNT; i++) {
		s += snprintf(s, sizeof(str) - (s - str), "%5zu/%-5zu ", mp_reusable[i].total_cnt - mp_reusable[i].unused_cnt, mp_reusable[i].total_cnt);
	}
	MP_LOG_LINE("%s", str);
}
#endif

/// see (docs for) mp_balance_reusable()
static uint64_t mp_balance_internal(uint32_t now)
{
	// MEMCHECK: all data locked, chunks defined, unused defined
	uint32_t longest_unused = 0;
	int max_frees = MP_REUSABLE_MAX_CONSECUTIVE_FREES;
	for (int i = MP_REUSABLE_CNT - 1; i >= 0; i--) { // biggest chunks first
		struct mp_reusable *reus = &mp_reusable[i];
		struct mp_unused *unused;
		while ((unused = reus->head.next)->count > 0) {
			// Note: if there's a `sep` in the list, iteration stops on it.
			if (get_stamp && (now - unused->timestamp < MP_REUSABLE_HOLD_TIME)) {
				longest_unused = MAX(longest_unused, now - unused->timestamp);
				break;
			}
			if (--max_frees < 0) return 0;
			mp_remove_unused(unused);
			reus->total_cnt  -= reus->chunks_per_block;
			reus->unused_cnt -= reus->chunks_per_block;
			if (reus->chunks_per_block > 1) {
				mp_free_small_chunks(unused);
			} else {
				mp_free_chunk(unused->chunk);
			}
		}
	}

#ifdef MP_LOG_GLOBAL_STATS_PERIOD
	static uint32_t log_ts = 0;
	if (now - log_ts >= MP_LOG_GLOBAL_STATS_PERIOD) {
		log_ts = now;
		log_global_stats();
	}
#endif

	return MAX(MP_REUSABLE_HOLD_TIME - longest_unused, MP_REUSABLE_MIN_FREE_PERIOD);
}

uint64_t mp_balance_reusable(void)
{
	mp_balance_on_demand = true; // disable balancing elsewhere
	const uint32_t now = get_stamp ? get_stamp() : 0;
	return mp_balance_internal(now);
}


// --- handling pools ---

#ifdef MP_LOG_POOL_STATS
static void log_pool_stats(struct mempool *pool)
{
	// MEMCHECK: pool defined, pool chunks locked, data unknown
	MP_POOL_CHECK(pool);
	int counts[MP_REUSABLE_CNT + 1] = { 0 };
	int count = 0;
	size_t free = 0, total = 0;
	for (struct mempool_chunk *chunk = pool->last; chunk; ) {
		MEMCHECK_DEFINED(chunk, MP_CHUNK_TAIL);
		free += chunk->free;
		total += chunk->size;  // excl. chunk metadata
		count++;
		int size_index = MP_REUSABLE_CNT;
		for (int i = 0; i < MP_REUSABLE_CNT; i++) {
			if (chunk->size == mp_reusable[i].chunk_size) {
				size_index = i;
				break;
			}
		}
		counts[size_index]++;

		struct mempool_chunk *prev = chunk->prev;
		MEMCHECK_NOACCESS(chunk, MP_CHUNK_TAIL);
		chunk = prev;
	}

	char *log_reason = NULL;
	if ((float)free / total > 0.5) log_reason = "UNDERFULL_POOL";
	if (count > 18) log_reason = "OVERCOUNT_POOL";
	if (counts[MP_REUSABLE_CNT] > 0) log_reason = "NOT-FULLY-REUSED_POOL";

	if (log_reason) {
		char str[100 + 10 * MP_REUSABLE_CNT], *s = str;
		s += snprintf(s, sizeof(str) - (s - str), "%21s: counts", log_reason);
		for (int i = 0; i < MP_REUSABLE_CNT + 1; i++) {
			s += snprintf(s, sizeof(str) - (s - str), " %2d", counts[i]);
		}
		s += snprintf(s, sizeof(str) - (s - str), ", util %5.1f %%", (float)(total - free) / total * 100);
		MP_LOG_LINE_WITH_TRACE("%s", str);
	}
	MP_POOL_CHECK(pool);
}
#endif

void mp_init(struct mempool *pool, size_t ext_chunk_size)
{
	*pool = (struct mempool) {
		.ext_chunk_size = ext_chunk_size,
	};
	// MEMCHECK: pool defined
}

struct mempool *mp_new(size_t ext_chunk_size)
{
	struct mempool_chunk *chunk = mp_new_reusable_chunk(sizeof(struct mempool), ext_chunk_size, 0);
	struct mempool *pool = (void *)chunk - chunk->size;
	MEMCHECK_UNDEFINED(pool, sizeof(*pool));
	chunk->prev = NULL;
#ifdef CONFIG_DEBUG
	chunk->pool = pool;
#endif
	chunk->free = chunk->size - sizeof(*pool);
	*pool = (struct mempool) {
		.last = chunk,
		.total_size = chunk->size + MP_CHUNK_TAIL,
		.ext_chunk_size = ext_chunk_size,
	};
	MEMCHECK_NOACCESS(chunk, MP_CHUNK_TAIL);
	MP_POOL_CHECK(pool);
	if (!mp_balance_on_demand) {
		const uint32_t now = get_stamp ? get_stamp() : 0;
		mp_balance_internal(now);
	}
	return pool;
	// MEMCHECK: pool defined, other data locked, chunk locked
}

void mp_delete(struct mempool *pool)
{
	// MEMCHECK: pool defined, pool chunks locked, data unknown
	MP_POOL_CHECK(pool);
	if (pool == NULL) {
		return;
	}
	const uint32_t now = get_stamp ? get_stamp() : 0;
#ifdef MP_LOG_POOL_STATS
	log_pool_stats(pool);
#endif
	// Note: the chunks may contain *pool
	struct mempool_chunk *chunk = pool->last;
	while (chunk) {
		MEMCHECK_DEFINED(chunk, MP_CHUNK_TAIL);
		struct mempool_chunk *prev = chunk->prev;
		mp_free_reusable_chunk(chunk, now);
		chunk = prev;
	}
	if (!mp_balance_on_demand) mp_balance_internal(now);
}

void mp_flush(struct mempool *pool)
{
	// MEMCHECK: pool defined, pool chunks locked, data unknown
	MP_POOL_CHECK(pool);
	const uint32_t now = get_stamp ? get_stamp() : 0;
#ifdef MP_LOG_POOL_STATS
	log_pool_stats(pool);
#endif
	struct mempool_chunk *chunk = pool->last, *prev, *poolchunk = NULL;
	while (chunk) {
		MEMCHECK_DEFINED(chunk, MP_CHUNK_TAIL);
		prev = chunk->prev;
		if ((uint8_t *)chunk - chunk->size == (uint8_t *)pool) {
			poolchunk = chunk;
			chunk->prev = NULL;
		} else {
			mp_free_reusable_chunk(chunk, now);
		}
		chunk = prev;
	}
	pool->total_size = 0;
	if (poolchunk) {
		chunk = poolchunk;
		chunk->free = chunk->size - sizeof(*pool);
		pool->total_size = chunk->size + MP_CHUNK_TAIL;
		MEMCHECK_NOACCESS((uint8_t *)chunk - chunk->size + sizeof(struct mempool),
				chunk->size - sizeof(struct mempool) + MP_CHUNK_TAIL);
	}
	pool->last = chunk;
	MP_POOL_CHECK(pool);
	if (!mp_balance_on_demand) mp_balance_internal(now);
	// MEMCHECK: pool defined, pool chunks locked, data except pool locked
}

void mp_stats(struct mempool *pool, struct mempool_stats *stats)
{
	// MEMCHECK: pool defined, pool chunks locked
	memset(stats, 0, sizeof(*stats));
	struct mempool_chunk *chunk = pool->last;
	while (chunk) {
		MEMCHECK_DEFINED(chunk, MP_CHUNK_TAIL);
		stats->total_size += chunk->size + MP_CHUNK_TAIL;
		stats->chunks_count++;
		stats->used_size += chunk->size - chunk->free;
		if ((uint8_t *)pool == (uint8_t *)chunk - chunk->size)
			stats->used_size -= sizeof(*pool);

		struct mempool_chunk *prev = chunk->prev;
		MEMCHECK_NOACCESS(chunk, MP_CHUNK_TAIL);
		chunk = prev;
	}
	assert(stats->used_size <= stats->total_size);
}


// --- allocating space from pools ---

/// set NOACCESS on chunks until `c_end`
static void chunks_NOACCESS(struct mempool *pool, struct mempool_chunk *c_end)
{
	if (!MEMCHECK_ACTIVE) // This may not be a compile-time constant!
		return;
	struct mempool_chunk *c = pool->last;
	while (c != c_end) {
		struct mempool_chunk *prev = c->prev;
		MEMCHECK_NOACCESS(c, MP_CHUNK_TAIL);
		c = prev;
	}
}

/// Move *pchunk in the list to *where. (*pchunk != NULL && where != NULL)
static void chunk_move_to(struct mempool_chunk **pchunk, struct mempool_chunk **where)
{
	if (pchunk == where)
		return; // it should work anyway, but it's easier to see this way
	if ((*pchunk)->prev == *where)
		return; // moving next to itself; this case would break
	// remove *pchunk from the list
	struct mempool_chunk *chunk = *pchunk;
	*pchunk = chunk->prev;
	// insert it
	chunk->prev = *where;
	*where = chunk;
}

/// Implements the less typical flows, e.g. no searching pool->last again (if exists).
static void *mp_alloc_internal(struct mempool *pool, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked
	if (unlikely(size > MP_SIZE_MAX)) {
		fprintf(stderr, "Cannot allocate %zu bytes from a mempool", size);
		assert(0);
		return NULL;
	}

	// try finding space within MP_ACTIVE_CHUNKS chunks (excl. the first one)
	if (pool->last) {
		MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
		struct mempool_chunk **pfullest = &pool->last;
		struct mempool_chunk **pchunk = &pool->last->prev;
		for (int i = 1; i < MP_ACTIVE_CHUNKS && *pchunk; ++i, pchunk = &(*pchunk)->prev) {
			// This iteration we work on chunk==*pchunk which is i-th last (0-based).
			struct mempool_chunk *chunk = *pchunk;
			MEMCHECK_DEFINED(chunk, MP_CHUNK_TAIL);

			size_t avail = chunk->free & ~(size_t)(CPU_STRUCT_ALIGN - 1);
			if (size <= avail) { // found space
				chunk->free = avail - size;
				uint8_t *ptr = (uint8_t *)chunk - avail;
				// make chunk the last one (i.e. first in the list)
				chunk_move_to(pchunk, &pool->last);
				// *pchunk now points to what was chunk->prev
				chunks_NOACCESS(pool, *pchunk);

				MP_POOL_CHECK(pool);
				if (!mp_balance_on_demand) {
					const uint32_t now = get_stamp ? get_stamp() : 0;
					mp_balance_internal(now);
				}
				return ptr;
			}
			if (chunk->free <= (*pfullest)->free) { // we prefer older ones here
				pfullest = pchunk;
			}
		}
		// Now *pchunk is either the "last" inACTIVE chunk or NULL;
		// and we move *pfullest on that place; it may become inactive shortly.
		chunk_move_to(pfullest, pchunk);
		chunks_NOACCESS(pool, (*pfullest)->prev);
	}

	// allocate a new chunk
	struct mempool_chunk *chunk = mp_new_reusable_chunk(size, pool->ext_chunk_size, pool->total_size);
	if (!chunk) {
		return NULL;
	}
#ifdef CONFIG_DEBUG
	chunk->pool = pool;
#endif
	chunk->prev = pool->last;
	chunk->free = chunk->size - size;
	void *ptr = (uint8_t *)chunk - chunk->size;
	pool->last = chunk;
	pool->total_size += chunk->size + MP_CHUNK_TAIL;
	MEMCHECK_NOACCESS(chunk, MP_CHUNK_TAIL);
	MP_POOL_CHECK(pool);
	if (!mp_balance_on_demand) {
		const uint32_t now = get_stamp ? get_stamp() : 0;
		mp_balance_internal(now);
	}
	return ptr;
	// MEMCHECK: pool defined, pool chunks locked, alloc'd data still locked, further data locked
}

void *mp_alloc(struct mempool *pool, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked, free data region locked
	MP_POOL_CHECK(pool);
	void *ptr = NULL;
	if (pool->last) {
		MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
		size_t avail = pool->last->free & ~(size_t)(CPU_STRUCT_ALIGN - 1);
		if (size <= avail) {
			pool->last->free = avail - size;
			ptr = (uint8_t *)pool->last - avail;
		}
		MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	}
	if (!ptr) {
		ptr = mp_alloc_internal(pool, size);
	}
	if (ptr) MEMCHECK_UNDEFINED(ptr, size);
	MP_POOL_CHECK(pool);
	return ptr;
	// MEMCHECK: pool defined, pool chunks locked, alloc'd data undefined
}

static void *mp_start_internal(struct mempool *pool, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked
	void *ptr = mp_alloc_internal(pool, size);
	if (!ptr)
		return NULL;
	MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
	pool->last->free += size;
	MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	return ptr;
	// MEMCHECK: pool defined, pool chunks locked, alloc'd data still locked
}

void *mp_start(struct mempool *pool, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked, free data region locked
	MP_POOL_CHECK(pool);
	void *ptr = NULL;
	if (pool->last) {
		MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
		size_t avail = pool->last->free & ~(size_t)(CPU_STRUCT_ALIGN - 1);
		if (size <= avail) {
			pool->last->free = avail;
			ptr = (uint8_t *)pool->last - avail;
		}
		MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	}
	if (!ptr) {
		ptr = mp_start_internal(pool, size);
	}
	if (ptr) {
		MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
		MEMCHECK_UNDEFINED(ptr, pool->last->free);
		MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	}
	MP_POOL_CHECK(pool);
	return ptr;
	// MEMCHECK: pool defined, pool chunks locked, free data undefined
}

void *mp_grow_internal(struct mempool *pool, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked, free data unlocked
	MP_POOL_CHECK(pool);
	if (unlikely(size > MP_SIZE_MAX))
		return NULL;
	size_t avail = mp_avail(pool);
	void *ptr = mp_ptr(pool);
	size = MAX(size, likely(avail <= MP_SIZE_MAX / 2) ? avail * 2 : MP_SIZE_MAX);
	void *p = mp_start_internal(pool, size);
	MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
	MEMCHECK_UNDEFINED(p, pool->last->free);
	MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	memcpy(p, ptr, avail);
	MEMCHECK_NOACCESS(ptr, avail);
	MP_POOL_CHECK(pool);
	return p;
	// MEMCHECK: pool defined, pool chunks locked, free data unlocked, previous free data locked
}

size_t mp_open(struct mempool *pool, void *ptr)
{
	// MEMCHECK: pool defined, pool chunks locked, free data locked
	MP_POOL_CHECK(pool);
	MEMCHECK_DEFINED(pool->last, MP_CHUNK_TAIL);
	size_t size = ((uint8_t *)pool->last - (uint8_t *)ptr) - pool->last->free;
	MEMCHECK_UNDEFINED(ptr + size, pool->last->free);
	pool->last->free += size;
	MEMCHECK_NOACCESS(pool->last, MP_CHUNK_TAIL);
	MP_POOL_CHECK(pool);
	return size;
	// MEMCHECK: pool defined, pool chunks locked, free data unlocked
}

void *mp_realloc(struct mempool *pool, void *ptr, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked, free data locked
	mp_open(pool, ptr);
	ptr = mp_grow(pool, size);
	mp_end(pool, (uint8_t *)ptr + size);
	return ptr;
	// MEMCHECK: pool defined, pool chunks locked, free data locked
}

void *mp_spread_internal(struct mempool *pool, void *p, size_t size)
{
	// MEMCHECK: pool defined, pool chunks locked, free data unlocked
	void *old = mp_ptr(pool);
	void *new = mp_grow_internal(pool, p-old+size);
	if (!new) {
		return NULL;
	}
	return p-old+new;
	// MEMCHECK: pool defined, pool chunks locked, free data unlocked, previous free data locked
}
