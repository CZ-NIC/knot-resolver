# SPDX-License-Identifier: GPL-3.0-or-later

project(
  'knot-resolver',
  ['c', 'cpp'],
  license: 'GPLv3+',
  version: files('PROJECT_VERSION'),
  default_options: ['c_std=gnu11', 'b_ndebug=true'],
  meson_version: '>=0.57.0',
)


# Unity build
if get_option('unity') != 'off'
  error('unity builds are not supported! ' +
    'https://gitlab.nic.cz/knot/knot-resolver/issues/460')
endif


message('--- required dependencies ---')
# We try to give better hints when libknot dependency isn't satisfied.
knot_version = '>=3.3'
libknot = dependency('libknot', required: false)
if not libknot.found()
  error('libknot dependency was NOT found; please install it:\n  https://www.knot-dns.cz/docs/latest/html/installation.html')
elif not libknot.version().version_compare(knot_version)
  dpkg = find_program('dpkg', required: false)
  rpm = find_program('rpm', required: false)
  if dpkg.found() and not rpm.found()
    error('libknot dependency is too old; please consider\n  https://pkg.labs.nic.cz/doc/?project=knot-dns')
  elif rpm.found() and not dpkg.found()
    error('libknot dependency is too old; please consider\n  https://copr.fedorainfracloud.org/coprs/g/cznic/knot-dns/')
  else
    error('libknot dependency is too old; please upgrade it:\n  https://www.knot-dns.cz/docs/latest/html/installation.html')
  endif
endif

if libknot.version() < '3.6'
  libdnssec = dependency('libdnssec', version: knot_version)
else
  libdnssec = libknot # the libraries merged
endif
libzscanner = dependency('libzscanner', version: knot_version)

libuv = dependency('libuv', version: '>=1.27')  # need uv_udp_connect()
lmdb = dependency('lmdb', required: false)
if not lmdb.found()  # darwin workaround: missing pkgconfig
  lmdb = meson.get_compiler('c').find_library('lmdb')
endif
gnutls = dependency('gnutls', version: '>=3.4', required: true)
luajit = dependency('luajit')
# https://mesonbuild.com/howtox.html#add-math-library-lm-portably
libm = meson.get_compiler('c').find_library('m', required : false)
message('------------------------------')


# Variables
auto_prefixes = ['/', '/usr', '/usr/local']
libkres_soversion = 9

libext = '.so'
if host_machine.system() == 'darwin'
  libext = '.dylib'
elif host_machine.system() == 'cygwin'
  libext = '.dll'
endif

## Paths
prefix = get_option('prefix')
data_dir = prefix / get_option('datadir') / 'knot-resolver'
doc_dir = prefix / get_option('datadir') / 'doc' / 'knot-resolver'
info_dir = prefix / get_option('datadir') / 'info'
examples_dir = doc_dir / 'examples'
etc_dir = prefix / get_option('sysconfdir') / 'knot-resolver'
lib_dir = prefix / get_option('libdir') / 'knot-resolver'
modules_dir = lib_dir / 'kres_modules'
sbin_dir = prefix / get_option('sbindir')
bin_dir = prefix / get_option('bindir')
if host_machine.system() == 'linux'
  # When installing from sources with a non-standard prefix,
  # we need to set the correct run directory with the prefix,
  # otherwise rwx permissions will fail with a validation error
  # on the run directory
  if prefix in auto_prefixes
    run_dir = '/run' / 'knot-resolver'
  else
    run_dir = prefix / 'run' / 'knot-resolver'
  endif
elif host_machine.system() == 'darwin'
  run_dir = prefix / get_option('localstatedir') / 'run' / 'knot-resolver'
else
  run_dir = get_option('localstatedir') / 'run' / 'knot-resolver'
endif
systemd_work_dir = prefix / get_option('localstatedir') / 'lib' / 'knot-resolver'
systemd_cache_dir = prefix / get_option('localstatedir') / 'cache' / 'knot-resolver'
systemd_unit_dir = prefix / 'lib' / 'systemd' / 'system'
systemd_sysusers_dir = prefix / 'lib' / 'sysusers.d'
completion_dir = prefix / 'share'

## RPath
# When installing from sources into a non-standard prefix and the library is
# shared/dynamic, we need to set the executables' RPATH so that they can find
# `libkresd`, otherwise running them will fail with dynamic linkage errors
rpath_opt = get_option('install_rpath')
if (get_option('default_library') == 'static' or
    rpath_opt == 'disabled' or
    (rpath_opt == 'auto' and prefix in auto_prefixes))
  rpath = ''
else
  rpath = prefix / get_option('libdir')
endif

summary({'prefix': prefix,
         'lib_dir': lib_dir,
         'sbin_dir': sbin_dir,
         'etc_dir': etc_dir,
        }, section: 'Paths')

## Root hints
root_hints = etc_dir / get_option('root_hints')
if root_hints == etc_dir / 'root.hints'
  install_root_hints = true
else
  install_root_hints = false
endif

summary({'root.hints': root_hints,
        }, section: 'Paths')

## Trust anchors
managed_ta = get_option('managed_ta') == 'enabled'
keyfile_default = etc_dir / get_option('keyfile_default')
if keyfile_default == etc_dir / 'root.keys'
  managed_ta = managed_ta or get_option('managed_ta') == 'auto'
endif
install_root_keys = get_option('install_root_keys') == 'enabled'
if get_option('install_root_keys') == 'auto'
  install_root_keys = managed_ta
endif

summary({'keyfile_default': keyfile_default,
         'managed_ta': managed_ta,
         'install_root_keys': install_root_keys,
        }, section: 'Trust anchors', bool_yn: true)

## Additional options
user = get_option('user')
group = get_option('group')

## Optional dependencies
message('--- optional dependencies ---')
nghttp2 = dependency('libnghttp2', required: false)
openssl = dependency('openssl', required: false)

embed_ngtcp2 = false
if get_option('quic') == 'disabled'
  quic_sumstr = 'disabled explicitly'
  enable_quic = false
  libngtcp2_deps = []
else
  libngtcp2 = dependency('libngtcp2', version: '>=1.11.0', required: get_option('quic') == 'external')
  libngtcp2_crypto = dependency('libngtcp2_crypto_gnutls', required: get_option('quic') == 'external')
  if libngtcp2.found() and libngtcp2_crypto.found()
    quic_sumstr = 'with external libngtcp2*'
    enable_quic = true
    libngtcp2_deps = [libngtcp2, libngtcp2_crypto]
  elif gnutls.version() >= '3.7.5' # https://github.com/ngtcp2/ngtcp2?tab=readme-ov-file#requirements
    quic_sumstr = 'with embedded libngtcp2*'
    enable_quic = true
    embed_ngtcp2 = true
    #libngtcp2_deps gets set later, as it's not possible at this point yet
  elif get_option('quic') == 'auto'
    quic_sumstr = 'disabled because missing dependencies'
    enable_quic = false
    libngtcp2_deps = []
  else
    error('failed to satisfy -Dquic=embedded')
  endif
endif

have_asprintf = meson.get_compiler('c').has_function('asprintf',
  prefix: '#define _GNU_SOURCE\n#include <stdio.h>')

### capng
# use empty name to disable the dependency, but still compile the dependent kresd
capng_name = get_option('capng') == 'disabled' ? '' : 'libcap-ng'
capng = dependency(capng_name, required: get_option('capng') == 'enabled')

### sendmmsg
has_sendmmsg = meson.get_compiler('c').has_function('sendmmsg',
  prefix: '#define _GNU_SOURCE\n#include <sys/socket.h>')
if get_option('sendmmsg') == 'enabled' and not has_sendmmsg
  error('missing compiler function: sendmmsg(), use -Dsendmmsg=disabled')
elif get_option('sendmmsg') == 'auto'
  sendmmsg = has_sendmmsg
else
  sendmmsg = get_option('sendmmsg') == 'enabled'
endif

### XDP: not configurable - we just check if libknot supports it
xdp = meson.get_compiler('c').has_header('libknot/xdp/xdp.h')

# Uh, lifted this trivial line from tests/meson.build due to dependency sorting:
build_extra_tests = get_option('extra_tests') == 'enabled'

### Allocator
# use empty name to disable the dependency, but still compile the dependent kresd
malloc_name = ''
if get_option('malloc') == 'jemalloc' or (get_option('malloc') == 'auto' and not build_extra_tests)
  malloc_name = 'jemalloc'
endif
malloc = meson.get_compiler('c').find_library(
  malloc_name,
  required: get_option('malloc') == 'jemalloc',
  # Static linking would most likely cause issues.
  # Unfortunately even `static: false` option won't do that.
  # Fortunately it seems unlikely that dynamic wouldn't be found and static would be.
)

### Valgrind
valgrind = get_option('valgrind') == 'enabled'

### C++ PyTorch
libtorch = dependency('Torch', required: false)

### Public Suffix List library
libpsl = dependency('libpsl', required: false)

summary({'sendmmsg': sendmmsg,
         'XDP (in libknot)': xdp,
         'doh2 (serving)': nghttp2.found(),
         'DoQ': [enable_quic, quic_sumstr],
         'capabilities': capng.found(),
         'malloc': malloc.found() ? malloc_name : 'libc default',
         'valgrind': valgrind,
        }, section: 'Features', bool_yn: true)

### Systemd; most is in systemd/meson.build
systemd_files = get_option('systemd_files')
libsystemd = dependency('libsystemd', version: '>=235', required: systemd_files == 'enabled')
summary({'libsystemd support': libsystemd.found(),
         'files': systemd_files == 'enabled',
        }, section: 'Systemd', bool_yn: true)

message('---------------------------')

## Compiler args
add_project_arguments(
  '-D_GNU_SOURCE',

  # Various warnings.  Let's use any warning that doesn't "cause problems".
  '-Wall',
  '-Wformat',
  '-Wformat-security',
  '-Wtype-limits',
  '-Wshadow',
  '-Werror=implicit-function-declaration', # Probably messed up includes; implicit functions are evil!
  '-Werror=attributes',  # Missing cleanup attribute could lead to memory leaks.
  '-Wstrict-prototypes', # `void foo();` is basically always a mistake, in our code at least.
  '-Wold-style-definition',
  '-Wignored-qualifiers',
  '-Woverride-init',
  '-Wuninitialized',

  '-fvisibility=hidden',
  '-DHAVE_ASPRINTF=' + have_asprintf.to_int().to_string(),

  # libuv handles have aliasing problems; see:
  # https://github.com/libuv/libuv/pull/2588/files#diff-04c6e90faac2675aa89e2176d2eec7d8
  # https://github.com/libuv/libuv/issues/1230#issuecomment-569030944
  # Performance impact in our case seems OK:
  # https://gitlab.nic.cz/knot/knot-resolver/-/merge_requests/962#note_147407
  '-fno-strict-aliasing',

  language: 'c',
)

if meson.get_compiler('c').get_id() == 'gcc'
  add_project_arguments(
    '-Wno-nonnull-compare', # reasonable to do in assertions
    language: 'c',
  )
endif

# Files for clang-tidy lint
c_src_lint = files()

# Lists of tests
# These lists are added to from subdir() and finally used in tests/*

unit_tests = [
  # [name, files(test)]
  # [name, files(test), [extra_suites]]
]

config_tests = [
  # [name, files(test)]  # or
  # [name, files(test), [extra_suites]]
]

integr_tests = [
  # [name, test_dir_relative_to_src_root]
]


# kresconfig.h
conf_data = configuration_data()
conf_data.set_quoted('PACKAGE_VERSION', meson.project_version())
conf_data.set_quoted('LIBDIR', lib_dir)
conf_data.set_quoted('ROOTHINTS', root_hints)
conf_data.set_quoted('LIBEXT', libext)
conf_data.set_quoted('OPERATING_SYSTEM', host_machine.system())
conf_data.set('ENABLE_LIBSYSTEMD', libsystemd.found().to_int())
conf_data.set('ENABLE_SENDMMSG', sendmmsg.to_int())
conf_data.set('ENABLE_XDP', xdp.to_int())
conf_data.set('ENABLE_CAP_NG', capng.found().to_int())
conf_data.set('ENABLE_JEMALLOC', malloc.found().to_int())
conf_data.set('ENABLE_VALGRIND', valgrind.to_int())
conf_data.set('ENABLE_DOH2', nghttp2.found().to_int())
conf_data.set('ENABLE_QUIC', enable_quic.to_int())
conf_data.set('DBG_ASSERTION_ABORT', get_option('debug').to_int())
if get_option('debug')
  conf_data.set('DBG_ASSERTION_FORK', '0')
else
  conf_data.set('DBG_ASSERTION_FORK', '(5 * 60 * 1000) /* five minutes */')
endif

# Getting *runtime* path to knot-dns libs is surprisingly difficult.
# Partially it's because meson isn't meant for general-purpose programming.
foreach libname, lib: { 'libknot': libknot, 'libzscanner': libzscanner }
  l = lib.get_variable(pkgconfig: 'libdir')
  p = lib.get_variable(pkgconfig: 'prefix')
  ep = lib.get_variable(pkgconfig: 'exec_prefix')
  if ep != p # replace `p` with `ep` at the start of `l`
    assert(l.startswith(p))
    p_len = run_command('sh', '-c', 'echo "' + p + '" | wc -c', check: true).stdout().to_int()
    l = ep / l.substring(p_len)
  endif
  conf_data.set_quoted(libname + '_SONAME', l / lib.get_variable(pkgconfig: 'soname'))
endforeach

kresconfig = configure_file(
  output: 'kresconfig.h',
  configuration: conf_data,
)

kresconfig_dep = declare_dependency(
  sources: kresconfig,
  include_directories: include_directories('.'),
)


# Compile
## Dependencies first
subdir('contrib')
subdir('lib')

## Remaining code
subdir('daemon')
subdir('modules')
subdir('python' / 'knot_resolver')
subdir('utils')
if get_option('bench') == 'enabled'
  subdir('bench')
endif


# Tests
subdir('tests')


# Documentation & configs
subdir('doc')
subdir('etc')


# Systemd unit files
subdir('systemd')


# Additional files
install_data(
  sources: [
    'AUTHORS',
    'COPYING',
    'NEWS',
  ],
  install_dir: doc_dir,
)


# Lint
message('--- lint dependencies ---')
clangtidy = find_program('clang-tidy', required: false)
luacheck = find_program('luacheck', required: false)
message('-------------------------')

if clangtidy.found()
  run_target(
    'tidy',
    command: [
      clangtidy,
      '-quiet',
      '-extra-arg=-Wno-unknown-warning-option', # version in CI is weird in this
      '-p', meson.project_build_root(),
    ] + c_src_lint
  )
endif

if luacheck.found()
  run_target(
    'luacheck',
    command: [
      luacheck,
      '--codes',
      '--formatter', 'TAP',
      meson.source_root(),
    ],
  )
endif


