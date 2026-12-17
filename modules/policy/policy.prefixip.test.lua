-- SPDX-License-Identifier: GPL-3.0-or-later

-- Config test for RPZ "rpz-ip" triggers (IP prefixes matched against A/AAAA in
-- the answer). Rules are loaded through kr_rule_zonefile(), i.e. the same
-- C path the policy-loader uses.

local ffi = require('ffi')
local C = ffi.C
local check_answer = require('test_utils').check_answer

local BLOCKED_RCODE = kres.rcode.REFUSED

local function load_rpz(path)
	local c = ffi.new('struct kr_rule_zonefile_config')
	-- test-config.sh copies this directory into the CWD
	c.filename = path
	c.is_rpz = true
	-- KR_RULE_TAGS_ALL
	c.tags = 0
	c.opts = C.KR_RULE_OPTS_DEFAULT
	assert(C.kr_rule_zonefile(c) == 0)
end

-- Insert one RRset into the cache; `rdatas` is one wire-format rdata
-- or a table of them.
local function cache_rr(name, rtype, rdatas)
	if type(rdatas) ~= 'table' then
		rdatas = { rdatas }
	end
	local c = kres.context().cache
	local rr = kres.rrset(todname(name), rtype, kres.class.IN, 66)
	for _, rd in ipairs(rdatas) do
		assert(rr:add_rdata(rd, #rd))
	end
	assert(c:insert(rr, nil, C.KR_RANK_SECURE + C.KR_RANK_AUTH))
end

local function cache_a(name, ...)
	local rds = {}
	for _, a in ipairs({...}) do
		table.insert(rds, kres.str2ip(a))
	end
	cache_rr(name, kres.type.A, rds)
end

local function cache_aaaa(name, ...)
	local rds = {}
	for _, a in ipairs({...}) do
		table.insert(rds, kres.str2ip(a))
	end
	cache_rr(name, kres.type.AAAA, rds)
end

local function cache_cname(name, target)
	cache_rr(name, kres.type.CNAME, todname(target))
end

-- Answers come from the cache, so no upstream server is needed.
local function prepare_cache()
	cache.open(100*MB)
	cache.clear()

	-- test that rpz-* check works in zones that have $ORIGIN defined
	cache_a('origin4.', '5.5.5.5')
	--- IPv4 tests ---
	-- 192.0.2.0/24, boundaries included
	cache_a('blocked4.', '192.0.2.7')
	cache_a('first4.', '192.0.2.0')
	cache_a('last4.', '192.0.2.255')
	cache_a('below4.', '192.0.1.255')
	cache_a('above4.', '192.0.3.0')
	cache_a('allowed4.', '198.51.100.1')
	-- wide /8
	cache_a('wide4.', '10.200.3.4')
	-- cache_a('passthru4-near.', '10.1.1.2')
	-- non-byte-aligned /15
	cache_a('odd4-first.', '198.18.0.0')
	cache_a('odd4-last.', '198.19.255.255')
	cache_a('odd4-below.', '198.17.255.255')
	cache_a('odd4-above.', '198.20.0.0')
	-- /32 host
	cache_a('host4.', '203.0.113.9')
	cache_a('host4-near.', '203.0.113.10')
	-- one bad address in an otherwise good RRset
	cache_a('multi4.', '198.51.100.1', '192.0.2.50')
	-- malformed rules must not have produced anything
	cache_a('malformed4-a.', '100.0.0.1')
	cache_a('malformed4-b.', '101.0.0.1')
	cache_a('rpzipx4.', '11.0.0.5')

	--- IPv6 tests ---
	-- 2001:db8::/48, boundaries included
	cache_aaaa('first6.', '2001:db8::')
	cache_aaaa('last6.', '2001:db8:0:ffff:ffff:ffff:ffff:ffff')
	cache_aaaa('above6.', '2001:db8:1::')
	cache_aaaa('below6.', '2001:db7:ffff:ffff:ffff:ffff:ffff:ffff')
	-- /128 host
	cache_aaaa('host6.', '2001:db9::1')
	cache_aaaa('host6-near.', '2001:db9::2')
	-- non-byte-aligned /20
	cache_aaaa('odd6-last.', '3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff')
	cache_aaaa('odd6-above.', '3fff:1000::')
	-- lookup keys below/above every stored rule key
	cache_aaaa('lowest6.', '::1')
	cache_aaaa('highest6.', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
	-- IPv4-mapped IPv6 address of a blocked IPv4 address
	cache_aaaa('mapped6.', '::ffff:192.0.2.7')

	-- CNAME chains
	cache_cname('alias-blocked.', 'blocked4.')
	cache_cname('alias-allowed.', 'allowed4.')

	-- non-address types are never matched
	cache_rr('txt.', kres.type.TXT, '\003abc')

	kres.context().cache:commit()
end

local function blocked(desc, qname, qtype)
	check_answer(desc, qname, qtype, BLOCKED_RCODE)
end

local function allowed(desc, qname, qtype, rdata)
	check_answer(desc, qname, qtype, kres.rcode.NOERROR, rdata)
end

local function test_ipv4()
	blocked('first address of /24', 'first4.', kres.type.A)
	blocked('last address of /24', 'last4.', kres.type.A)
	allowed('just below /24', 'below4.', kres.type.A, '192.0.1.255')
	allowed('just above /24', 'above4.', kres.type.A, '192.0.3.0')
	blocked('inside wide /8', 'wide4.', kres.type.A)
	-- passthru is not implemented, this test is therefore pointless now
	-- TODO enable in case passthru gets implemented
	-- blocked('/8 still applies next to /32 passthru', 'passthru4-near.',
	-- 	kres.type.A)
	blocked('first address of /15', 'odd4-first.', kres.type.A)
	blocked('last address of /15', 'odd4-last.', kres.type.A)
	allowed('just below /15', 'odd4-below.', kres.type.A, '198.17.255.255')
	allowed('just above /15', 'odd4-above.', kres.type.A, '198.20.0.0')
	blocked('/32 host', 'host4.', kres.type.A)
	allowed('neighbour of /32 host', 'host4-near.', kres.type.A,
		'203.0.113.10')
	blocked('one bad address taints the RRset', 'multi4.', kres.type.A)
end

local function test_ipv6()
	blocked('first address of /48', 'first6.', kres.type.AAAA)
	blocked('last address of /48', 'last6.', kres.type.AAAA)
	allowed('just above /48', 'above6.', kres.type.AAAA, '2001:db8:1::')
	allowed('just below /48', 'below6.', kres.type.AAAA,
		'2001:db7:ffff:ffff:ffff:ffff:ffff:ffff')
	blocked('/128 host', 'host6.', kres.type.AAAA)
	allowed('neighbour of /128 host', 'host6-near.', kres.type.AAAA,
		'2001:db9::2')
	blocked('last address of /20', 'odd6-last.', kres.type.AAAA)
	allowed('just above /20', 'odd6-above.', kres.type.AAAA, '3fff:1000::')
	-- These two exercise the ends of the key space in the rule DB
	-- (read_leq with no smaller / no larger key).
	allowed('below every rule key', 'lowest6.', kres.type.AAAA, '::1')
	allowed('above every rule key', 'highest6.', kres.type.AAAA,
		'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
end

local function test_other()
	blocked('rule relative to $ORIGIN', 'origin4.', kres.type.A)
	blocked('CNAME to a blocked A', 'alias-blocked.', kres.type.A)
	allowed('CNAME to an allowed A', 'alias-allowed.', kres.type.A)
	allowed('TXT is never matched', 'txt.', kres.type.TXT)
	allowed('malformed /33 rule was skipped', 'malformed4-a.', kres.type.A,
		'100.0.0.1')
	allowed('rule with wrong RR type was skipped', 'malformed4-b.',
		kres.type.A, '101.0.0.1')
	allowed('".rpz-ipx" is not an rpz-ip trigger', 'rpzipx4.', kres.type.A,
		'11.0.0.5')
	-- Current behaviour, not necessarily the desired one: an IPv4-mapped
	-- address in AAAA is compared against IPv6 rules only.
	allowed('IPv4-mapped AAAA not matched by IPv4 rule', 'mapped6.',
		kres.type.AAAA, '::ffff:192.0.2.7')
	-- answers produced by local-data rules are filtered too.
	blocked('local-data answer inside a blocked prefix', 'localdata.',
		kres.type.A)
end

net.ipv4 = false
net.ipv6 = false

prepare_cache()
load_rpz('policy.test.prefix.rpz')
load_rpz('policy.test.prefix-origin.rpz')

return {
	test_ipv4,
	test_ipv6,
	test_other
}
