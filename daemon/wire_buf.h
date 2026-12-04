/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "lib/log.h"
#include "lib/utils.h"

/** A buffer control struct, with indices marking a chunk containing received
 * but as of yet unprocessed data - the data in this chunk is called "valid
 * data". The struct may be manipulated using `wire_buf_` functions, which
 * contain bounds checks to ensure correct behaviour.
 *
 * The struct may be used to retrieve data piecewise (e.g. from a stream-based
 * transport like TCP) by writing data to the buffer's free space, then
 * "consuming" that space with `wire_buf_consume`. It can also be handy for
 * processing message headers, then trimming the beginning of the buffer (using
 * `wire_buf_trim`) so that the next part of the data may be processed by
 * another part of a pipeline.
 *
 * May be initialized in two possible ways:
 *  - via `wire_buf_init`
 *  - to zero, then reserved via `wire_buf_reserve`. */
struct wire_buf {
	char *buf; /**< Buffer memory. */
	size_t cur_size; /**< Current size of the buffer memory. */
	size_t max_size; /**< Maximal size of the buffer memory. */
	size_t start; /**< Index at which the valid data of the buffer starts (inclusive). */
	size_t end; /**< Index at which the valid data of the buffer ends (exclusive). */
};


// --- Reading data and invalidating them ---

/** Gets a pointer to the data marked as valid in the wire buffer. */
static inline void *wire_buf_data(const struct wire_buf *wb)
{
	return &wb->buf[wb->start];
}

/** Gets the length of the data marked as valid in the wire buffer. */
static inline size_t wire_buf_data_length(const struct wire_buf *wb)
{
	return wb->end - wb->start;
}

/** Adds `length` to the start index of the valid data, marking `length` less
 * bytes as valid.
 *
 * Returns 0 on success.
 * Assert-fails and/or returns `kr_error(EINVAL)` if the start index would
 * exceed the end index. */
int wire_buf_trim(struct wire_buf *wb, size_t length);

/** Marks the wire buffer as empty,
 * all the data are considered invalid and the memory may be deallocated. */
int wire_buf_reset(struct wire_buf *wb);


// --- Maintenance ---

/** Moves the valid bytes of the buffer to the buffer's beginning. */
int wire_buf_movestart(struct wire_buf *wb);

/** Moves wire_buf's underlaying memory (if any) into another wire_buf.
 * The dst has to have buf == NULL, other fields may be uninitialized; all settings are taken from src.
 * The src wire_buf can be then used as after reset, or reinitialized by wire_buf_init. */
void wire_buf_move(struct wire_buf *dst, struct wire_buf *src);


// --- Writing data ---

/** Gets a pointer to the free space after the valid data of the wire buffer. */
static inline void *wire_buf_free_space(const struct wire_buf *wb)
{
	return (wb->buf) ? &wb->buf[wb->end] : NULL;
}

/** Gets the length of the free space after the valid data of the wire buffer. */
static inline size_t wire_buf_free_space_length(const struct wire_buf *wb)
{
	const size_t allowed_size = MIN(wb->cur_size, wb->max_size);
	if (kr_fails_assert(wb->end <= allowed_size))
		return 0;
	return (wb->buf) ? allowed_size - wb->end : 0;
}

/** Ensures that the wire buffer's size is at least `size`. The memory at `wb`
 * must be initialized, either to zero or via `wire_buf_init`. */
int wire_buf_reserve(struct wire_buf *wb, size_t size);

static inline int wire_buf_free_space_reserve(struct wire_buf *wb, size_t length)
{
	if (wire_buf_free_space_length(wb) >= length) {
		return kr_ok();
	}
	return wire_buf_reserve(wb, wire_buf_data_length(wb) + length);
}

/** Adds `length` to the end index of the valid data, marking `length` more
 * bytes as valid.
 *
 * Returns 0 on success.
 * Assert-fails and/or returns `kr_error(EINVAL)` if the end index would exceed
 * the buffer size. */
int wire_buf_consume(struct wire_buf *wb, size_t length);


// --- Initialization ---

/** Initializes the wire buffer with the specified `max_size`. */
void wire_buf_init(struct wire_buf *wb, size_t max_size);

/** Temporary way to ensure old semantics,
 * call before getting free space length to have all the space from wire_buf_init preallocated. */
static inline int wire_buf_reserve_max(struct wire_buf *wb)
{
	return wire_buf_reserve(wb, wb->max_size);
}

/** De-allocates the wire buffer's underlying memory (the struct itself is left intact). */
static inline void wire_buf_deinit(struct wire_buf *wb)
{
	wire_buf_reset(wb);
}

