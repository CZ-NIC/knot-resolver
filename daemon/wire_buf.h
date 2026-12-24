/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "lib/log.h"
#include "lib/utils.h"

/* For list of incompatible changes see transition notes at the end. */

/** @file
 * Wire buffer is a structure for transferring data between protocol layers.
 * It allocates its memory cheaply from the reusable blocks of mempools,
 * dynamically maintains their size and releases them when unneeded.
 * The buffer is divided into a valid data area and a free space around it;
 * reading the data or writing around them moves the boundaries;
 * the underlying memory is allocated iff any valid data are present (or shortly between _reserve and _consume).
 * It is not circular; its use for streams assumes periodically having read all the data
 * or moving the (small) rest of them to the beginning.
 *
 * Possible ways how to use it:
 *   * streaming data:
 *       Writing layer keeps appending new data to the existing ones extending the valid data area.
 *       Reading layer is taking parts of the data from the beginning and trimming them off
 *       by moving the beginning of the valid data area.
 *       To reuse the buffer, all data has to be read or moved to the beginning
 *       when there is not much of them.
 *   * parsing data across layers:
 *       All data are written to the buffer
 *       and each layer reads and trims off its header passing the rest.
 *   * constructing data across layers:
 *       Some space may be reserved at the beginning of the buffer
 *       so that besides gradually appending data
 *       headers of layers can be prepended in the reserved space.
 *
 * To transfer data ownership the whole underlying memory can be moved to another wire buffer,
 * which is semantically equivalent to copying them there and trimming them off in the source buffer.
 * Use wire buffer as short_lived payload for non-stream data and reset it immediately afterwards
 * to release unused data which were not moved elsewhere.
 *
 * Only single-threaded use is assumed. */


/** A buffer control struct, with indices marking a chunk containing received
 * but as of yet unprocessed data - the data in this chunk is called "valid
 * data". The struct may be manipulated using `wire_buf_` functions, which
 * contain bounds checks to ensure correct behaviour.
 *
 * It contains public configuration part, which may be changed anytime
 * and consists of minimal and maximal buffer size
 * and space to be reserved at the beginning.
 * If changed, it is tried to be met on next buffer memory reallocation;
 * it is always met if configured before memory allocation (or after reset).
 * The rest is internal and has to be zero-initialized.
 *
 * The actual buffer memory allocation is performed on demand later;
 * call `wire_buf_reset` to release the memory. */
struct wire_buf {
	// private:
	char *buf;       /**< Buffer memory. */
	size_t buf_size; /**< Current size of the buffer memory. */
	size_t start;    /**< Index at which the valid data of the buffer starts (inclusive). */
	size_t end;      /**< Index at which the valid data of the buffer ends (exclusive). */

	// public configuration:
	size_t max_size;        /**< Maximal size of the buffer memory, zero for max reusable. (rw) */
	size_t min_size;        /**< Minimal size of the buffer memory if allocated. (rw) */
	size_t reserve_before;  /**< Free space before data, lazily maintained. (rw) */
};


// --- Reading data and invalidating them ---

/** Get a pointer to the data marked as valid in the wire buffer;
 * it may be NULL if no data are present. */
static inline void *wire_buf_data(const struct wire_buf *wb)
{
	return &wb->buf[wb->start];
}

/** Get the length of the data marked as valid in the wire buffer. */
static inline size_t wire_buf_data_length(const struct wire_buf *wb)
{
	return wb->end - wb->start;
}

/** Add `length` to the start index of the valid data,
 * marking `length` less bytes as valid.
 * It may release the memory if no valid data remain.
 *
 * Returns 0 on success.
 * Assert-fails and/or returns `kr_error(EINVAL)` if the start index would
 * exceed the end index. */
int wire_buf_trim(struct wire_buf *wb, size_t length);

/** Mark the wire buffer as empty and release the memory. */
int wire_buf_reset(struct wire_buf *wb);


// --- Maintenance ---

/** Move the valid bytes of the buffer just after the reserved free space at the buffer's beginning.
 * The buffer size may be adjusted to satisfy its current configuration.
 * It is no-op if no memory is allocated.
 *
 * Intended to be called after reading all the complete messages in the stream
 * so that not too much data remain for copying. */
int wire_buf_movestart(struct wire_buf *wb);

/** Copy valid data to smaller buffer in case of low buffer utilization.
 *
 * Intended to be called when the payload lifetime is expected to be longer, possibly without further writes;
 * i.e. in `protolayer_payload_ensure_long_lived`, even in case the buffer is already long_lived. */
int wire_buf_compactize(struct wire_buf *wb);

/** Move the underlying buffer memory (if any) into another wire_buf.
 * The whole structure is (shallow-)copied to dst incl. its configuration;
 * src wire buffer can be used as after reset.
 * The initial content of dst may be arbitrary as long as no buffer memory is allocated there.
 *
 * Intended to be called in `protolayer_payload_ensure_long_lived` to prolong the data lifespan without copying;
 * at least if compactification is not needed. */
void wire_buf_move(struct wire_buf *dst, struct wire_buf *src);


// --- Appending data ---

/** Ensure that the buffer contains at least the given free space length after the valid data area,
 * possibly by copying to a larger buffer but with amortized constant complexity per written byte.
 *
 * Returns 0 on success,
 * or ENOMEM if the configured maximal buffer size would be exceeded.
 *
 * If there is not enough free space after the valid data area,
 * the buffer is always enlarged, even if just moving the data to the beginning would be sufficient.
 * Call `wire_buf_movestart` at proper moments with small valid data area to keep the buffer size constant.
 *
 * If the memory is just (re)allocated, the current configuration is met. */
int wire_buf_free_space_reserve(struct wire_buf *wb, size_t length);

/** Get a pointer to the free space after the valid data of the wire buffer,
 * or NULL if no memory is currently allocated. */
static inline void *wire_buf_free_space(const struct wire_buf *wb)
{
	return (wb->buf) ? &wb->buf[wb->end] : NULL;
}

/** Get the length of the free space after the valid data of the wire buffer.
 * It is usually greater than the reserved space as reallocations increase the buffer size to its multiples.*/
static inline size_t wire_buf_free_space_length(const struct wire_buf *wb)
{
	const size_t allowed_size = wb->max_size ? MIN(wb->buf_size, wb->max_size) : wb->buf_size;
	if (kr_fails_assert(wb->end <= allowed_size))
		return 0;
	return (wb->buf) ? allowed_size - wb->end : 0;
}

/** Add `length` to the end index of the valid data, marking `length` more bytes as valid.
 *
 * Returns 0 on success.
 * Assert-fails and/or returns `kr_error(EINVAL)` if the end index would exceed the buffer size.
 *
 * It may be called after writing the data, when their precise amount is known;
 * calling it before writing is also allowed. */
int wire_buf_consume(struct wire_buf *wb, size_t length);


// --- Prepending data ---

/** Get the length of the free space before the valid data of the wire buffer.
 *
 * The intended use assumes that the required space was configured
 * with `wb->reserve_before` before writing data.
 * There is no direct function for reserving space before data,
 * but you can set the member value and use possibly costly data copying with `wire_buf_movestart`. */
static inline size_t wire_buf_free_space_length_before(const struct wire_buf *wb)
{
	return (wb->buf) ? wb->start : 0;
}

/** Subtract `length` from the start index of the valid data, marking `length` more bytes as valid.
 *
 * Returns pointer to the new beginning of the data on success.
 * Assert-fails and/or returns NULL if the start index would surpass the beginning of the buffer.
 *
 * It may be called before writing the data to get the pointer for writing;
 * calling it after writing is also allowed. */
char *wire_buf_consume_before(struct wire_buf *wb, size_t length);


// --- Deprecated functions and transition notes ---

/** Initialize the wire buffer with the specified `max_size`.
 *
 * It does not allocate the memory,
 * so you need at least to call `wire_buf_reserve_max` before writing to the wire buffer.
 * Also keep in mind that memory is released if it is fully read or reset,
 * so reserving is needed before following writes too.
 *
 * Use direct structure initialization instead. */
static inline void wire_buf_init(struct wire_buf *wb, size_t max_size)
{
	*wb = (struct wire_buf){
		.max_size = max_size
	};
}

/** Allocate the whole configured maximal size of memory,
 * so you can continue using existing code with minimal modifications.
 * Having read all the data or resetting buffer requires calling this function again.
 *
 * Use `wire_buf_free_space_reserve` to allocate only the needed amount of free space instead,
 * but with the maximal value keep using this function as a reminder of non-optimal memory consumption. */
static inline int wire_buf_reserve_max(struct wire_buf *wb)
{
	const size_t max_size = wb->max_size ? wb->max_size : mp_rawmem_max_reusable_size();
	if (wb->buf_size >= max_size) {
		return kr_ok();
	}
	return wire_buf_free_space_reserve(wb, max_size - wb->reserve_before - wire_buf_data_length(wb));
}

/** De-allocate the wire buffer's underlying memory.
 *
 * Use `wire_buf_reset` instead. */
static inline void wire_buf_deinit(struct wire_buf *wb)
{
	wire_buf_reset(wb);
}

/* Further changes in semantics:
 *   * calling `wire_buf_reset` or `wire_buf_trim` now strictly forbids further invalidated data accesses,
 *   * calling `wire_buf_data` and `wire_buf_free_space` may return NULL if no memory is allocated,
 *   * `wire_buf_reserve` was removed as reserving now has to be repeated.
 */
