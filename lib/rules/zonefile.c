/*  Copyright (C) CZ.NIC, z.s.p.o. <knot-resolver@labs.nic.cz>
 *  SPDX-License-Identifier: GPL-3.0-or-later
 */
/** @file
 *
 * Code for loading rules from some kinds of zonefile, e.g. RPZ.
 */

#include "lib/rules/api.h"
#include "lib/rules/impl.h"

#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    #include <stdlib.h>
#else
    #include <alloca.h>
#endif

#include <ctype.h>
#include <libzscanner/scanner.h>
#include <libknot/rrset.h>

#include "lib/log.h"
#include "lib/utils.h"
#include "lib/generic/trie.h"

/// State used in zs_scanner_t::process.data
typedef struct {
	const struct kr_rule_zonefile_config *c; /// owned by the caller
	trie_t *rrs; /// map: local_data_key() -> knot_rrset_t  where we only use .ttl and .rrs
	knot_mm_t *pool; /// used for everything inside s_data_t (unless noted otherwise)

	// state data for owner_relativize()
	const knot_dname_t *origin_soa;
	bool seen_record, warned_soa, warned_bailiwick;
} s_data_t;

//TODO: logs should better include file name and position within


/// Process scanned RR of other types, gather RRsets in a map.
static void rr_scan2trie(zs_scanner_t *s, const struct kr_rule_zonefile_config *c)
{
	// Warn if a wildcard.
	static bool warned = false;
	if (!warned && s->r_owner[0] == '\1' && s->r_owner[1] == '*') {
		KR_DNAME_GET_STR(owner_str, s->r_owner);
		kr_log_warning(RULES,
			"configured a non-CNAME wildcard, which is not supported yet ('%s'); "
		 	"reporting this type of issue only once per reload\n",
		 	owner_str);
		warned = true;
	}

	s_data_t *s_data = s->process.data;
	uint8_t key_data[KEY_MAXLEN];
	knot_rrset_t rrs_for_key = {
		.owner = s->r_owner,
		.type = s->r_type,
	};
	knot_db_val_t key = local_data_key(&rrs_for_key, key_data, RULESET_DEFAULT);
	trie_val_t *rr_p = trie_get_ins(s_data->rrs, key.data, key.len);
	knot_rrset_t *rr;
	if (*rr_p) {
		rr = *rr_p;
		if (s->r_ttl < rr->ttl)
			rr->ttl = s->r_ttl; // we could also warn here
	} else {
		rr = *rr_p = mm_alloc(s_data->pool, sizeof(*rr));
		knot_dname_t *owner = NULL; // we only utilize owner for DNAMEs
		// LATER(optim.): there are certainly opportunities around this,
		//   probably function to replace RR type in key from local_data_key(),
		//   but performance of policy-loader isn't that important
		if (s->r_type == KNOT_RRTYPE_DNAME || (c->nodata && s->r_type != KNOT_RRTYPE_CNAME))
			owner = knot_dname_copy(s->r_owner, s_data->pool);
		knot_rrset_init(rr, owner, s->r_type, KNOT_CLASS_IN, s->r_ttl);
	}
	// Let's canonize the rdata first.
	knot_rdata_t *r_data_buf = alloca(offsetof(knot_rdata_t, data) + s->r_data_length);
	r_data_buf->len = s->r_data_length;
	memcpy(r_data_buf->data, s->r_data, s->r_data_length);
#if KNOT_VERSION_HEX >= 0x030500
	int ret = knot_rdata_to_canonical(r_data_buf, s->r_type);
#else // somewhat annoying compat; a bit less performant, for simplicity
	knot_rrset_t rrs;
	knot_rrset_init(&rrs, s->r_owner, s->r_type, s->r_class, s->r_ttl);
	rrs.rrs.count = 1;
	rrs.rrs.size = knot_rdata_size(s->r_data_length);
	rrs.rrs.rdata = r_data_buf;
	int ret = knot_rrset_rr_to_canonical(&rrs);
#endif
	// and insert finally:
	if (likely(ret == KNOT_EOK)) {
		ret = knot_rrset_add_rdata(rr, r_data_buf->data, r_data_buf->len, s_data->pool);
		kr_assert(ret == KNOT_EOK);
		return;
	}
	// or warn
	static bool warned_canon = false;
	if (warned_canon)
		return;
	KR_DNAME_GET_STR(owner_str, s->r_owner);
	KR_RRTYPE_GET_STR(type_str, s->r_type);
	kr_log_error(RULES,
		"skipping a record which failed to process ('%s' %s): %s\n"
		"reporting this type of issue only once per reload\n",
		owner_str, type_str, knot_strerror(ret));
	warned_canon = true;
}
/// Process an RRset of other types into a rule
static int rr_trie2rule(const char *key_data, uint32_t key_len, trie_val_t *rr_p, void *config)
{
	const knot_db_val_t key = { .data = (void *)key_data, .len = key_len };
	const knot_rrset_t *rr = *rr_p;
	const struct kr_rule_zonefile_config *c = config;
	if (c->nodata && rr->type != KNOT_RRTYPE_CNAME) {
		knot_rrset_t rr_empty;
		knot_rrset_init(&rr_empty, rr->owner, KNOT_RRTYPE_CNAME, KNOT_CLASS_IN, rr->ttl);
		int ret = kr_rule_local_data_ins(&rr_empty, NULL, c->tags, c->opts);
		if (ret) return ret;
	}
	return local_data_ins(key, rr, NULL, c->tags, c->opts);
	//TODO: check error logging path here (LMDB)
}

/* The current implementation only supports 'CNAME .', other variations
 * cause warnings and ignore the malformed rules. If complete implementation
 * of CNAME ... is required set the COMPLETE_RPZ_IP_CAME_SEMANTICS macro to 1.
 * That would enable
 *	CNAME .			~> NXDOMAIN
 *	CNAME *.		~> NOERROR (NODATA)
 *	CNAME rpz-passthru.	~> PASSTHRU
 *	CNAME rpz-drop.		~> DROP
 * and REFUSED would not be accessible. */
#define COMPLETE_RPZ_IP_CNAME_SEMANTICS 0

#define IPV4_LABELS 4
#define IPV6_LABELS 8
/* subnet prefix and .rpz-ip */
#define RPZ_IP_CEREMONY 2
#define MAX_RPZ_IPV6_LABELS (IPV6_LABELS + RPZ_IP_CEREMONY)

static int parse_sized_octet(uint8_t *s, uint8_t **end_ptr,
		uint8_t *out_octet)
{
	if (!s || !out_octet || !end_ptr)
		return kr_error(EINVAL);

	uint8_t size = *(s++);
	if (size < 1 || size > 3)
		return kr_error(ERANGE);

	/* allow larger to check 2^8 - 1 limit later */
	uint16_t v = 0;
	for (int i = 0; i < size; ++i) {
		if (!isdigit(*s))
			return kr_error(ERANGE);
		v = v * 10 + *(s++) - '0';
	}
	if (v > 255)
		return kr_error(ERANGE);
	*end_ptr = s;
	*out_octet = (uint8_t)v;
	return kr_ok();
}

static int parse_sized_hex_quartet(const uint8_t *s, uint8_t size,
		uint16_t *out)
{
	if (!s || !out || size < 1 || size > 4)
		return kr_error(EINVAL);
	uint16_t v = 0;
	for (int i = 0; i < size; ++i) {
		if (!isxdigit(s[i]))
			return kr_error(EINVAL);

		v = (v << 4) | (isdigit(s[i])
				? s[i] - '0'
				: tolower(s[i]) - 'a' + 10);
	}
	*out = v;
	return 0;
}

/* Export ipv4 dname parser for unit tests */
KR_EXPORT
int parse_v4_prefix(knot_dname_t *r_owner, struct in_addr *addr, uint8_t *s_len)
{
	int ret = 0;
	uint8_t *ptr = NULL;

	if ((ret = parse_sized_octet(r_owner, &ptr, s_len)) != 0)
		return ret;
	if (*s_len == 0 || *s_len > 32)
		return kr_error(EINVAL);

	uint8_t *bytes = (uint8_t *)addr;
	for (int i = 0; i < IPV4_LABELS; ++i) {
		ret = parse_sized_octet(ptr, &ptr, &bytes[IPV4_LABELS - 1 - i]);
		if (ret != 0)
			return ret;
	}

	return knot_dname_is_case_equal(ptr, (const knot_dname_t *)"\006rpz-ip")
		? kr_ok() : kr_error(EINVAL);
}

/* Export ipv6 dname parser for unit tests */
KR_EXPORT
int parse_v6_prefix(knot_dname_t *r_owner, struct in6_addr *addr, uint8_t *s_len)
{
	int ret = 0;
	uint8_t *ptr = NULL;
	if ((ret = parse_sized_octet(r_owner, &ptr, s_len)) != 0)
		return ret;
	if (*s_len == 0 || *s_len > 128)
		return kr_error(EINVAL);

	size_t labels = knot_dname_labels(r_owner, NULL);
	if (labels <= RPZ_IP_CEREMONY || labels > MAX_RPZ_IPV6_LABELS)
		return kr_error(EINVAL);

	memset(addr, 0, sizeof(*addr));
	const int n_q = labels - RPZ_IP_CEREMONY;
	bool zz_found = false;
	int k = 0;
	for (int i = 0; i < n_q; ++i) {
		uint8_t size = *ptr++;
		if (size == 2 && tolower(ptr[0]) == 'z' && tolower(ptr[1]) == 'z') {
			if (zz_found)
				return kr_error(EINVAL);

			zz_found = true;
			k += IPV6_LABELS - (n_q - 1);
		} else {
			uint16_t q;
			if (k >= IPV6_LABELS)
				return kr_error(EINVAL);
			if ((ret = parse_sized_hex_quartet(ptr, size, &q)) != 0)
				return ret;
			addr->s6_addr16[IPV6_LABELS - 1 - k++] = htons(q);
		}
		ptr += size;
	}

	if (k != IPV6_LABELS || !knot_dname_is_case_equal(ptr,
				(const knot_dname_t *)"\006rpz-ip"))
		return kr_error(EINVAL);
	return kr_ok();
}

static int parse_v4_prefix_rule(knot_dname_t *r_owner,
		kr_rule_ip_action_t action,
		const struct kr_rule_zonefile_config *c)
{
	struct sockaddr_in sa = { .sin_family = AF_INET };
	uint8_t s_len;
	int ret = parse_v4_prefix(r_owner, &sa.sin_addr, &s_len);
	if (ret)
		return ret;
	return kr_rule_prefix_insert_action((struct sockaddr *)&sa, s_len,
			action, c->tags, c->opts);
}

static int parse_v6_prefix_rule(knot_dname_t *r_owner,
		kr_rule_ip_action_t action,
		const struct kr_rule_zonefile_config *c)
{
	struct sockaddr_in6 sa = { .sin6_family = AF_INET6 };
	uint8_t s_len;
	int ret = parse_v6_prefix(r_owner, &sa.sin6_addr, &s_len);
	if (ret)
		return ret;
	return kr_rule_prefix_insert_action((struct sockaddr *)&sa, s_len,
			action, c->tags, c->opts);
}

static int rpz_target2action(knot_dname_t *target, kr_rule_ip_action_t *action)
{
	knot_dname_to_lower(target);
#if COMPLETE_RPZ_IP_CNAME_SEMANTICS
	if (target[0] == '\0')
		*action = KR_RULE_IP_NXDOMAIN;
	else if (knot_dname_is_equal(target, (const knot_dname_t *)"\001*"))
		*action = KR_RULE_IP_NODATA;
	else if (knot_dname_is_equal(target,
				(const knot_dname_t *)"\014rpz-passthru"))
		*action = KR_RULE_IP_PASSTHRU;
	else if (knot_dname_is_equal(target,
				(const knot_dname_t *)"\010rpz-drop"))
		*action = KR_RULE_IP_DROP;
	else if (knot_dname_is_equal(target,
				(const knot_dname_t *)"\014rpz-tcp-only"))
		*action = KR_RULE_IP_TCP_ONLY;
	else
		return kr_error(ENOTSUP);
	return kr_ok();
#endif /* COMPLETE_RPZ_IP_CNAME_SEMANTICS */
	if (target[0] != '\0')
		return kr_error(ENOTSUP);
	*action = KR_RULE_IP_REFUSED;
	return kr_ok();
}


/// Process a scanned CNAME RR into a rule
static void cname_scan2rule(zs_scanner_t *s)
{
	s_data_t *s_data = s->process.data;
	const struct kr_rule_zonefile_config *c = s_data->c;

	knot_dname_to_lower(s->r_data); // the target name may not have been lowercase

	const char *last_label = NULL; // last label of the CNAME
	for (knot_dname_t *dn = s->r_data; *dn != '\0'; dn += 1 + *dn)
		last_label = (const char *)dn + 1;
	if (last_label && strncmp(last_label, "rpz-", 4) == 0) {
		kr_log_warning(RULES, "skipping unsupported CNAME target .%s\n", last_label);
		return;
	}
	int ret = 0;
	knot_dname_t *owner = s->r_owner;
	const knot_dname_t *target = s->r_data;
	if (target[0] == 0) { // "CNAME ." i.e. NXDOMAIN
		if (knot_dname_is_wildcard(owner))
			owner += 2;
		// RPZ_COMPAT: we NXDOMAIN the whole subtree regardless of being wildcard.
		// Exact RPZ semantics would be hard here, it makes more sense
		// to apply also to a subtree, and corresponding wildcard rule
		// usually accompanies this rule anyway.
		ret = kr_rule_local_subtree(owner, KR_RULE_SUB_NXDOMAIN,
						s->r_ttl, c->tags, c->opts);
	} else if (knot_dname_is_wildcard(target) && target[2] == 0) {
		// "CNAME *." -> NODATA
		if (knot_dname_is_wildcard(owner)) {
			owner += 2;
			ret = kr_rule_local_subtree(owner, KR_RULE_SUB_NODATA,
							s->r_ttl, c->tags, c->opts);
		} else { // using special kr_rule_ semantics of empty CNAME RRset
			knot_rrset_t rrs;
			knot_rrset_init(&rrs, owner, KNOT_RRTYPE_CNAME,
					KNOT_CLASS_IN, s->r_ttl);
			ret = kr_rule_local_data_ins(&rrs, NULL, c->tags, c->opts);
		}
	} else if (knot_dname_is_wildcard(owner)) {
		owner += 2;
		ret = rule_local_subtree(owner, KR_RULE_SUB_DNAME_FLAT, target,
						s->r_ttl, c->tags, c->opts);
		// TODO: implement wildcard expansion for target
	} else {
		knot_rrset_t rrs;
		knot_rrset_init(&rrs, s->r_owner, KNOT_RRTYPE_CNAME, KNOT_CLASS_IN, s->r_ttl);
		ret = knot_rrset_add_rdata(&rrs, s->r_data, s->r_data_length, NULL);
		if (!ret) ret = kr_rule_local_data_ins(&rrs, NULL, c->tags, c->opts);
		knot_rdataset_clear(&rrs.rrs, NULL);
	}
	if (ret)
		kr_log_warning(RULES, "failure code %d\n", ret);
}

/// Relativize s->r_owner if suitable.  (Also lowercase and react to SOA.)  Return false to skip RR.
static bool owner_relativize(zs_scanner_t *s)
{
	knot_dname_to_lower(s->r_owner);
	s_data_t *d = s->process.data;
	if (!d->c->is_rpz)
		return true;

	// $ORIGIN as fallback if SOA is missing
	const knot_dname_t *apex = d->origin_soa;
	if (!apex)
		apex = s->zone_origin;

	// SOA determines the zone apex, but lots of error/warn cases
	if (s->r_type == KNOT_RRTYPE_SOA) {
		if (d->seen_record && !knot_dname_is_equal(apex, s->r_owner)) {
			// We most likely inserted some rules wrong already, so abort.
			kr_log_error(RULES,
				"SOA encountered late, with unexpected owner; aborting\n");
			s->state = ZS_STATE_STOP;
			return false;
		}
		if (!d->warned_soa && d->origin_soa) {
			d->warned_soa = true;
			kr_log_warning(RULES, "ignoring repeated SOA record in a RPZ\n");
		} else if (!d->warned_soa && d->seen_record) {
			d->warned_soa = true;
			kr_log_warning(RULES,
				"SOA should come as the first record in a RPZ\n");
		}
		if (!d->origin_soa) // sticking with the first encountered SOA
			apex = d->origin_soa = knot_dname_copy(s->r_owner, d->pool);
	}
	d->seen_record = true;
	if (s->r_type == KNOT_RRTYPE_SOA)
		return false; // otherwise we'd insert `. SOA` record

	const int labels = knot_dname_in_bailiwick(s->r_owner, apex);
	if (labels < 0) {
		if (!d->warned_bailiwick) {
			d->warned_bailiwick = true;
			KR_DNAME_GET_STR(owner_str, s->r_owner);
			kr_log_warning(RULES,
				"skipping out-of-zone record(s); first name %s\n",
				owner_str);
		}
		return false;
	}
	const int len = kr_dname_prefixlen(s->r_owner, labels);
	s->r_owner[len] = '\0'; // not very nice but safe at this point
	return true;
}

/// Process a single scanned RR
static void process_record(zs_scanner_t *s)
{
	s_data_t *s_data = s->process.data;
	if (s->r_class != KNOT_CLASS_IN) {
		kr_log_warning(RULES, "skipping unsupported RR class\n");
		return;
	}

	// inspect the owner name
	const bool ok = knot_dname_size(s->r_owner) == strlen((const char *)s->r_owner) + 1;
	if (!ok) {
		kr_log_warning(RULES, "skipping zero-containing RR owner name\n");
		return;
	}
	// .rpz-* owner; sounds OK to warn and skip even for non-RPZ input
	//  TODO: support "rpz-client-ip"
	char *last_label = NULL;
	for (knot_dname_t *dn = s->r_owner; *dn != '\0'; dn += 1 + *dn)
		last_label = (char *)dn + 1;

	knot_dname_to_lower(s->r_owner);

	if (last_label && strncmp(last_label, "rpz-ip", 6) == 0) {
		kr_rule_ip_action_t action;

		if (s->r_type != KNOT_RRTYPE_CNAME
				|| rpz_target2action(s->r_data, &action)) {
			char owner_str[KNOT_DNAME_TXT_MAXLEN + 1];
			char *r = knot_dname_to_str(owner_str, s->r_owner, sizeof(owner_str));
			if (unlikely(!r))
				strcpy(owner_str, "?");
			kr_log_warning(RULES, "Skipping rpz-ip rule '%s': %s\n",
					/* Might be useful for locating the failing rule */
					owner_str,
					s->r_type != KNOT_RRTYPE_CNAME
					? "unsupported RR type (only CNAME)"
					: "unsupported CNAME target");
			return;
		}
		size_t labels = knot_dname_labels(s->r_owner, NULL);
		int ret = -1;
		char ll_val = last_label[0];
		last_label[0] = '\0';
		bool is_v6 = labels != 6 || strchr((char *)s->r_owner, 'z') != NULL;
		last_label[0] = ll_val;
		ret = is_v6
			? parse_v6_prefix_rule(s->r_owner, action, s_data->c)
			: parse_v4_prefix_rule(s->r_owner, action, s_data->c);
		if (ret != 0) {
			char owner_str[KNOT_DNAME_TXT_MAXLEN + 1];
			char *r = knot_dname_to_str(owner_str, s->r_owner, sizeof(owner_str));
			if (unlikely(!r))
				strcpy(owner_str, "?");
			kr_log_warning(RULES, "Failed to parse or store rpz-ip rule '%s' (ret: %d)\n",
					owner_str, ret);
		}
		return;
	} else if (last_label && strncmp(last_label, "rpz-", 4) == 0) {
		kr_log_warning(RULES, "skipping unsupported RR owner .%s\n", last_label);
		return;
	}
	if (!owner_relativize(s))
		return;

	// RR type: mainly deal with various unsupported cases
	switch (s->r_type) {
	case KNOT_RRTYPE_RRSIG:
	case KNOT_RRTYPE_NSEC:
	case KNOT_RRTYPE_NSEC3:
	case KNOT_RRTYPE_DNSKEY:
	case KNOT_RRTYPE_DS:
	unsupported_type:;
		KR_RRTYPE_GET_STR(type_str, s->r_type);
		kr_log_warning(RULES, "skipping unsupported RR type %s\n", type_str);
		return;
	default:; // Continue below
	}
	if (knot_rrtype_is_metatype(s->r_type))
		goto unsupported_type;
	// Especially the apex NS record in RPZ needs to be ignored.
	// That case is clear and silent.  For non-RPZ we assume the NS is desired.
	if (s->r_type == KNOT_RRTYPE_NS && s_data->c->is_rpz) {
		if (s->r_owner[0] != '\0') {
			auto_free char *owner_text = kr_dname_text(s->r_owner);
			// remove the final dot to hint that the name is relative to apex
			owner_text[strlen(owner_text) - 1] = '\0';
			kr_log_warning(RULES, "skipping `%s NS` record\n", owner_text);
		} else {
			kr_log_debug(RULES, "skipping apex NS\n");
		}
		return;
	}

	if (s_data->c->is_rpz && s->r_type == KNOT_RRTYPE_CNAME) {
		cname_scan2rule(s);
		return;
	}
	// Records in zonefile format generally may not be grouped by name and RR type,
	// so we accumulate RR sets in a trie and push them as rules at the end.
	rr_scan2trie(s, s_data->c);
}

// Let's pull the last error line number from a callback and saving it,
// as zs_parse_all() would apparently lose the information before returning.
// An uint64_t would be harder to print and overflowing 32 bits on a 32bit build seems unlikely.
ssize_t error_line;
static void process_error(zs_scanner_t *s)
{
	error_line = s->line_counter;
}

int kr_rule_zonefile(const struct kr_rule_zonefile_config *c)
{
	ENSURE_the_rules;
	zs_scanner_t s_storage, *s = &s_storage;
	/* zs_init(), zs_set_input_file(), zs_set_processing() returns -1 in case of error,
	 * so don't print error code as it meaningless. */
	uint32_t ttl = c->ttl ? c->ttl : KR_RULE_TTL_DEFAULT; // 0 would be nonsense
	error_line = -1;
	int ret = zs_init(s, NULL, KNOT_CLASS_IN, ttl);
	if (ret) {
		kr_log_error(RULES, "error initializing zone scanner instance, error: %i (%s)\n",
			     s->error.code, zs_strerror(s->error.code));
		return ret;
	}

	s_data_t s_data = { 0 };
	s_data.c = c;
	s_data.pool = mm_ctx_mempool2((size_t)64 * 1024);
	s_data.rrs = trie_create(s_data.pool);
	ret = zs_set_processing(s, process_record, process_error, &s_data);
	if (kr_fails_assert(ret == 0))
		goto finish;

	// set the input to parse
	if (c->filename) {
		kr_assert(!c->input_str && !c->input_len);
		ret = zs_set_input_file(s, c->filename);
		if (ret) {
			kr_log_error(RULES, "error opening zone file `%s`, error: %i (%s)\n",
				     c->filename, s->error.code, zs_strerror(s->error.code));
			goto finish;
		}
	} else {
		if (kr_fails_assert(c->input_str)) {
			ret = kr_error(EINVAL);
		} else {
			size_t len = c->input_len ? c->input_len : strlen(c->input_str);
			ret = zs_set_input_string(s, c->input_str, len);
		}
		if (ret) {
			kr_log_error(RULES, "error %d when opening input with rules\n", ret);
			goto finish;
		}
	}

	/* TODO: disable $INCLUDE?  In future RPZones could come from wherever.
	 * Automatic processing will do $INCLUDE, so perhaps use a manual loop instead?
	 */
	ret = zs_parse_all(s);
	if (ret != 0) {
		kr_log_error(RULES, "error parsing zone file `%s`:%zd, error %i: %s\n",
			c->filename, error_line, s->error.code, zs_strerror(s->error.code));
	} else if (s->state == ZS_STATE_STOP) { // interrupted inside
		ret = kr_error(EINVAL);
	} else { // no fatal error so far
		ret = trie_apply_with_key(s_data.rrs, rr_trie2rule, (void *)c);
	}
finish:
	zs_deinit(s);
	mm_ctx_delete(s_data.pool); // this also deletes whole s_data.rrs
	return ret;
}

