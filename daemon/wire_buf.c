/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "daemon/wire_buf.h"
#include "contrib/ucw/mempool.h"

void wire_buf_init(struct wire_buf *wb, size_t max_size)
{
	*wb = (struct wire_buf){
		.max_size = max_size
	};
}

void wire_buf_move(struct wire_buf *dst, struct wire_buf *src)
{
	kr_assert(dst->buf == NULL);
	*dst = *src;
	src->buf = NULL;
	src->cur_size = 0;
	src->start = 0;
	src->end = 0;
}


int wire_buf_reserve(struct wire_buf *wb, size_t size)
{
	if (wb->buf && wb->cur_size >= size)
		return kr_ok();

	if (size > wb->max_size) {
		return ENOMEM;
	}

	size = MAX(size, wb->cur_size * 3 / 2); // for the case we get out of reusable sizes
	char *newbuf = mp_alloc_rawmem(&size);
	kr_require(newbuf);
	size_t len = 0;
	if (wb->buf) {
		len = wire_buf_data_length(wb);
		if (len > 0) {
			memcpy(newbuf, wire_buf_data(wb), len);
		}
		mp_free_rawmem(wb->buf, wb->cur_size);
	}
	wb->buf = newbuf;
	wb->start = 0;
	wb->end = len;
	wb->cur_size = size;
	return kr_ok();
}

int wire_buf_reset(struct wire_buf *wb)
{
	if (wb->buf) {
		mp_free_rawmem(wb->buf, wb->cur_size);
		wb->buf = NULL;
		wb->cur_size = 0;
	}
	wb->start = 0;
	wb->end = 0;
	return kr_ok();
}

int wire_buf_movestart(struct wire_buf *wb)
{
	if (wb->start == 0)
		return kr_ok();
	if (kr_fails_assert(wb->buf))
		return kr_error(EINVAL);

	size_t len = wire_buf_data_length(wb);
	if (len) {
		if (wb->start < len)
			memmove(wb->buf, wire_buf_data(wb), len);
		else
			memcpy(wb->buf, wire_buf_data(wb), len);
	}
	wb->start = 0;
	wb->end = len;
	return kr_ok();
}


int wire_buf_consume(struct wire_buf *wb, size_t length)
{
	if (kr_fails_assert(wire_buf_free_space_length(wb) >= length))
		return kr_error(EINVAL);

	wb->end += length;
	return kr_ok();
}

int wire_buf_trim(struct wire_buf *wb, size_t length)
{
	size_t ns = wb->start + length;
	if (kr_fails_assert(ns <= wb->end))
		return kr_error(EINVAL);

	wb->start = ns;
	return kr_ok();
}
