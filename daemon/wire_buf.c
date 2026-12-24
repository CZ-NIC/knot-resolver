/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "daemon/wire_buf.h"
#include "contrib/ucw/mempool.h"

void wire_buf_move(struct wire_buf *dst, struct wire_buf *src)
{
	kr_assert(dst->buf == NULL);
	*dst = *src;
	src->buf = NULL;
	src->buf_size = 0;
	src->start = 0;
	src->end = 0;
}


// Copy/move data to a new/same memory buffer, prepare for replacing
static inline void wb_movedata(struct wire_buf *wb, char *newbuf) {
	size_t len = wire_buf_data_length(wb);
	if (len) {
		if ((wb->buf == newbuf) && (wb->start < wb->reserve_before + len))
			memmove(newbuf + wb->reserve_before, wire_buf_data(wb), len);
		else
			memcpy(newbuf + wb->reserve_before, wire_buf_data(wb), len);
	}
	wb->start = wb->reserve_before;
	wb->end   = wb->reserve_before + len;
	// wb->buf and wb->buf_size has to be replaced if wb->buf != newbuf
}

// Reallocate buffer memory copying valid data there; size is rounded up to mempool reusable ones
static inline int wb_realloc(struct wire_buf *wb, size_t size) {
	size = MAX(size, wb->min_size);
	const size_t max_reusable = mp_rawmem_max_reusable_size();
	kr_require(wb->max_size <= max_reusable);  // support only reusable sizes
	const size_t max_size = wb->max_size ? wb->max_size : max_reusable;
	if (size > max_size) {
		return ENOMEM;
	}

	char *newbuf = mp_rawmem_alloc(&size);
	kr_require(newbuf);

	wb_movedata(wb, newbuf);
	if (wb->buf) {
		mp_rawmem_free(wb->buf, wb->buf_size);
	}
	wb->buf = newbuf;
	wb->buf_size = size;

	return kr_ok();
}

int wire_buf_free_space_reserve(struct wire_buf *wb, size_t length)
{
	if (wire_buf_free_space_length(wb) >= length) {
		return kr_ok();
	}

	return wb_realloc(wb,
			MAX(wb->reserve_before + wire_buf_data_length(wb) + length, wb->buf_size + 1));
}


int wire_buf_reset(struct wire_buf *wb)
{
	if (wb->buf) {
		mp_rawmem_free(wb->buf, wb->buf_size);
		wb->buf = NULL;
		wb->buf_size = 0;
	}
	wb->start = 0;
	wb->end = 0;
	return kr_ok();
}

int wire_buf_movestart(struct wire_buf *wb)
{
	if (!wb->buf || (wb->start == wb->reserve_before)) {
		return kr_ok();
	}

	const size_t required_size = wb->reserve_before + wire_buf_data_length(wb);
	if (required_size > wb->buf_size) {
		return wb_realloc(wb, required_size);
	} else {
		wb_movedata(wb, wb->buf);
		return kr_ok();
	}
}

int wire_buf_compactize(struct wire_buf *wb) {
	const size_t required_size = MAX(wb->reserve_before + wire_buf_data_length(wb), wb->min_size);
	if (mp_rawmem_getsize(required_size) < wb->buf_size) {
		return wb_realloc(wb, required_size);
	}
	return kr_ok();
}


int wire_buf_consume(struct wire_buf *wb, size_t length)
{
	if (kr_fails_assert(wire_buf_free_space_length(wb) >= length))
		return kr_error(EINVAL);

	wb->end += length;
	return kr_ok();
}

char *wire_buf_consume_before(struct wire_buf *wb, size_t length)
{
	if (kr_fails_assert(wire_buf_free_space_length_before(wb) >= length))
		return NULL;

	wb->start -= length;
	return wire_buf_data(wb);
}

int wire_buf_trim(struct wire_buf *wb, size_t length)
{
	size_t ns = wb->start + length;
	if (kr_fails_assert(ns <= wb->end))
		return kr_error(EINVAL);

	wb->start = ns;

	if (wb->start == wb->end) {
		return wire_buf_reset(wb);
	}
	return kr_ok();
}
