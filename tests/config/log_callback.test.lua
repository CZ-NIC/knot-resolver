-- SPDX-License-Identifier: GPL-3.0-or-later
-- Regression test: request-level log helpers must never be entered from
-- JIT-compiled Lua when the request carries an FFI trace_log callback.
-- LuaJIT panics ("bad callback") if C code called from a compiled trace
-- invokes an ffi.cast callback; kr_log_req1()/kr_log_q1() do exactly that
-- via req->trace_log.  A crash here kills the test process (red).
local ffi = require('ffi')

local ITERATIONS = 200  -- comfortably above LuaJIT's hot-loop threshold

local called = 0
local trace_log_cb = ffi.cast('trace_log_f', function (_, _)
	jit.off(true, true)  -- JIT for (C -> lua)^2 nesting isn't allowed
	called = called + 1
end)

local function make_req(traced)
	local req = ffi.new('struct kr_request')
	if traced then
		req.trace_log = trace_log_cb
	end
	return req
end

local function test_log_req_from_compiled_code()
	called = 0
	-- No branch on the iteration: a conditional would side-exit the compiled
	-- trace and run the traced request in the interpreter, hiding the bug.
	local reqs = {}
	for i = 1, ITERATIONS do reqs[i] = make_req(false) end
	reqs[ITERATIONS] = make_req(true)
	for i = 1, ITERATIONS do
		log_req(reqs[i], 0, 0, ffi.C.LOG_GRP_TESTS, 'log_req iteration %d', i)
	end
	same(called, 1, 'trace_log callback invoked exactly once via log_req')
end

local function test_log_qry_from_compiled_code()
	called = 0
	local qrys, reqs = {}, {}  -- reqs anchors the requests: qry.request is a raw pointer
	for i = 1, ITERATIONS do
		qrys[i] = ffi.new('struct kr_query')
		reqs[i] = make_req(i == ITERATIONS)
		qrys[i].request = reqs[i]
	end
	for i = 1, ITERATIONS do
		log_qry(qrys[i], ffi.C.LOG_GRP_TESTS, 'log_qry iteration %d', i)
	end
	same(called, 1, 'trace_log callback invoked exactly once via log_qry')
end

return {
	test_log_req_from_compiled_code,
	test_log_qry_from_compiled_code,
}
