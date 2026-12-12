-- SPDX-License-Identifier: GPL-3.0-or-later

local function make_packet(rrsets)
	return {
		rcode = function()
			return kres.rcode.NOERROR
		end,
		rrsets = function()
			return rrsets
		end,
	}
end

local function test_priming_waits_until_ns_ttl_expires()
	local original_resolve = resolve
	local original_after = event.after
	local original_cancel = event.cancel
	local original_ipv4 = net.ipv4
	local original_ipv6 = net.ipv6
	local loaded = false

	local function restore()
		if loaded then
			pcall(function()
				modules.unload('priming')
			end)
		end
		resolve = original_resolve
		event.after = original_after
		event.cancel = original_cancel
		net.ipv4 = original_ipv4
		net.ipv6 = original_ipv6
	end

	local success, err = xpcall(function()
		net.ipv4 = true
		net.ipv6 = true

		for _, ttl in ipairs({0, 1}) do
			local scheduled = {}
			-- Keep RRsets alive because owner() returns pointers into their storage.
			local address_rrsets = {}
			event.after = function(delay, callback)
				scheduled[#scheduled + 1] = { delay = delay, callback = callback }
				return #scheduled
			end
			event.cancel = function()
				-- The test owns these synthetic event IDs.
			end

			resolve = function(name, qtype, _qclass, _opts, callback)
				if name == "." then
					local ns_rr = {
						type = kres.type.NS,
						rrs = { count = 1 },
						ttl = function()
							return ttl
						end,
						tostring = function()
							return "a.root-servers.net."
						end,
					}
					callback(make_packet({ ns_rr }), {})
					return
				end

				local address = qtype == kres.type.A
					and kres.str2ip("198.41.0.4")
					or kres.str2ip("2001:503:ba3e::2:30")
				local rrset = kres.rrset(todname(name), qtype, kres.class.IN, 60)
				assert(rrset:add_rdata(address, #address))
				address_rrsets[#address_rrsets + 1] = rrset
				callback(make_packet({ rrset }), {})
			end

			modules.load('priming')
			loaded = true
			same(#scheduled, 1, 'priming initialization schedules its first event')
			same(scheduled[1].delay, 0, 'first priming event runs immediately')

			scheduled[1].callback()
			same(#scheduled, 2, 'successful address lookups schedule the next priming event')
			same(
				scheduled[2].delay,
				(ttl + 1) * sec,
				'next priming event waits for TTL expiry when NS TTL is ' .. ttl
			)

			modules.unload('priming')
			loaded = false
		end
	end, debug.traceback)

	restore()
	if not success then
		error(err)
	end
end

return {
	test_priming_waits_until_ns_ttl_expires,
}
