/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <string.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include <arpa/inet.h>
#include <libknot/dname.h>

#include "libknot/descriptor.h"

struct tcase {
	const char *owner;
	/* addr == NULL -> invalid addr that should not get parsed */
	const char *addr;
	uint8_t len;
};

#define INVALID(owner) { (owner), NULL, 0 }

/* forward decl */
int parse_v4_prefix(knot_dname_t *owner, struct in_addr *addr, uint8_t *s_len);
int parse_v6_prefix(knot_dname_t *owner, struct in6_addr *addr, uint8_t *s_len);

static void run_cases(int family, const struct tcase *cases, size_t n)
{
	for (size_t i = 0; i < n; ++i) {
		const struct tcase *c = &cases[i];
		knot_dname_storage_t buf;
		knot_dname_t *owner =
			knot_dname_from_str(buf, c->owner, sizeof(buf));
		uint8_t got[sizeof(struct in6_addr)] = { 0 };
		uint8_t want[sizeof(struct in6_addr)] = { 0 };
		uint8_t len = 0;
		int ret = family == AF_INET
			? parse_v4_prefix(owner, (struct in_addr *)got, &len)
			: parse_v6_prefix(owner, (struct in6_addr *)got, &len);

		if (!c->addr) {
			assert_int_not_equal(ret, 0);
			continue;
		}
		assert_int_equal(inet_pton(family, c->addr, want), 1);
		size_t alen = family == AF_INET ? 4 : 16;
		assert_int_equal(ret, 0);
		assert_true(memcmp(got, want, alen) == 0 && len == c->len);
	}
}

static void test_ipv4_parser(void **state)
{
	(void)state;
	const struct tcase cases[] = {
		{ "32.255.255.255.255.rpz-ip", "255.255.255.255", 32 },
		{ "31.254.255.255.255.rpz-ip", "255.255.255.254", 31 },
		{ "23.0.254.168.192.rpz-ip", "192.168.254.0", 23 },
		{ "32.1.0.0.127.rpz-ip", "127.0.0.1", 32 },
		{ "24.0.2.0.192.rpz-ip", "192.0.2.0", 24 },
		{ "1.0.0.0.128.rpz-ip", "128.0.0.0", 1 },
		{ "32.4.3.2.1.rpz-ip", "1.2.3.4", 32 },
		{ "32.0.0.0.0.rpz-ip", "0.0.0.0", 32 },
		{ "32.4.3.2.1.RPZ-IP", "1.2.3.4", 32 },
		{ "8.0.0.0.10.rpz-ip", "10.0.0.0", 8 },
		INVALID("32.256.0.0.127.rpz-ip"),
		INVALID("32.1.0.0.0.127.rpz-ip"),
		INVALID("320.1.0.0.127.rpz-ip"),
		INVALID("32.1.0.0.-127.rpz-ip"),
		INVALID("32.-1.0.0.127.rpz-ip"),
		INVALID("32.1.0.0.1270.rpz-ip"),
		INVALID("32.1.0.0.12a.rpz-ip"),
		INVALID("33.1.0.0.127.rpz-ip"),
		INVALID("32.zz.1.127.rpz-ip"),
		INVALID("x.1.0.0.127.rpz-ip"),
		INVALID("32.1.0.127.rpz-ip"),
		INVALID("32.1.0.0.127.foo"),
		INVALID("0.0.0.0.0.rpz-ip"),
		INVALID("32.1.0.0.127"),
		INVALID("32.rpz-ip"),
		INVALID("rpz-ip"),
		INVALID("."),
		/* currently considered valid, though debatable */
		{ "32.01.0.0.127.rpz-ip", "127.0.0.1", 32 },
		{ "24.1.0.0.127.rpz-ip", "127.0.0.1", 24 },
		{ "032.4.3.2.1.rpz-ip", "1.2.3.4", 32 },
	};
	run_cases(AF_INET, cases, sizeof(cases) / sizeof(cases[0]));
}

static void test_ipv6_parser(void **state)
{
	(void)state;
	const struct tcase cases[] = {
		{ "128.ffff.ffff.ffff.ffff.ffff.ffff.ffff.ffff.rpz-ip",
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128 },
		{ "36.93f3.ac42.1234.abaa.10.21ff.4700.2606.rpz-ip",
			"2606:4700:21ff:10:abaa:1234:ac42:93f3", 36 },
		{ "36.93f3.ac42.1234.abaa.zz.21ff.4700.2606.rpz-ip",
			"2606:4700:21ff::abaa:1234:ac42:93f3", 36 },
		{ "36.93f3.ac42.1234.abaa.10.21ff.4700.zz.rpz-ip",
			"::4700:21ff:10:abaa:1234:ac42:93f3", 36 },
		{ "36.93f3.ac42.1234.zz.21ff.4700.2606.rpz-ip",
			"2606:4700:21ff::1234:ac42:93f3", 36 },
		{ "128.93f3.ac42.1234.zz.4700.2606.rpz-ip",
			"2606:4700::1234:ac42:93f3", 128 },
		{ "64.93f3.ac42.1234.zz.4700.2606.rpz-ip",
			"2606:4700::1234:ac42:93f3", 64 },
		{ "36.93f3.ac42.1234.zz.4700.2606.rpz-ip",
			"2606:4700::1234:ac42:93f3", 36 },
		{ "32.179a.6814.zz.10.4700.2606.rpz-ip",
			"2606:4700:10::6814:179a", 32 },
		{ "36.93f3.ac42.zz.4700.2606.rpz-ip",
			"2606:4700::ac42:93f3", 36 },
		{ "36.0000.ac42.zz.2606.0.rpz-ip", "0:2606::ac42:0", 36 },
		{ "128.8.7.6.5.4.3.2.1.rpz-ip", "1:2:3:4:5:6:7:8", 128 },
		{ "36.93f3.ac42.zz.2606.rpz-ip", "2606::ac42:93f3", 36 },
		{ "36.1.2.3.4.5.6.7.zz.rpz-ip", "::7:6:5:4:3:2:1", 36 },
		{ "36.zz.1.2.3.4.5.6.7.rpz-ip", "7:6:5:4:3:2:1::", 36 },
		{ "122.10.10.zz.10.rpz-ip", "10::10:10", 122 },
		{ "36.93f3.zz.2606.rpz-ip", "2606::93f3", 36 },
		{ "22.10.10.zz.10.rpz-ip", "10::10:10", 22 },
		{ "36.93f3.zz.rpz-ip", "::93f3", 36 },
		{ "36.zz.93f3.rpz-ip", "93f3::", 36 },
		{ "36.ABAA.ZZ.rpz-ip", "::abaa", 36 },
		{ "36.zz.rpz-ip", "::", 36 },
		{ "36.zz.RPZ-IP", "::", 36 },
		{ "1.zz.rpz-ip", "::", 1 },
		INVALID("36.93f3.ac42.1234.abaa.zz.10.21ff.4700.2606.rpz-ip"),
		INVALID("36.943f3.ac42.1234.abaa.10.21ff.4700.2606.rpz-ip"),
		INVALID("36.93f3.ac42.1234.ab-aa.10.21ff.4700.2606.rpz-ip"),
		INVALID("36.93f3.ac42.1234.abaa.10-21ff.4700.2606.rpz-ip"),
		INVALID("36.93f3.ac42.1234.abga.10.21ff.4700.2606.rpz-ip"),
		INVALID("36.93f3.ac42.zz.abaa.10.21ff.4700.zz.rpz-ip"),
		INVALID("129.93f3.ac42.1234.zz.4700.2606.rpz-ip"),
		INVALID("36.1.2.3.4.5.6.7.8.zz.rpz-ip"),
		INVALID("36.1.2.3.4.5.6.7.8.9.rpz-ip"),
		INVALID("32.a-a.a-a.a-a.zz.rpz-ip"),
		INVALID("32.aga.aga.aga.zz.rpz-ip"),
		INVALID("36.1234.93f3.zzx.rpz-ip"),
		INVALID("122.10.10.10.10.rpz-ip"),
		INVALID("22.10.10.10.10.rpz-ip"),
		INVALID("36.zz.rpz-ip.example"),
		INVALID("36.1234.93f3.rpz-ip"),
		INVALID("36.zzz.rpz-ip"),
		INVALID("0.zz.rpz-ip"),
		INVALID("36.z.rpz-ip"),
		INVALID("zz.rpz-ip"),
		INVALID("36.zz.foo"),
		INVALID("36.rpz-ip"),
		INVALID("a.rpz-ip"),
		INVALID("rpz-ip"),
		INVALID("36.zz"),
		INVALID("rpz-"),
		INVALID("."),
		/* currently considered valid, though debatable */
		{ "36.0010.zz.rpz-ip", "::10", 36 },
		{ "036.zz.rpz-ip", "::", 36 },
	};
	run_cases(AF_INET6, cases, sizeof(cases) / sizeof(cases[0]));
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_ipv4_parser),
		cmocka_unit_test(test_ipv6_parser),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
