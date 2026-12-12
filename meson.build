project('dpdk-nat-router', 'cpp',
  version : '0.1.0',
  default_options : ['cpp_std=c++20', 'buildtype=release', 'warning_level=1', 'b_ndebug=false'])

add_project_arguments('-march=native', language : 'cpp')
# Static: the binary carries DPDK and its drivers, so it does not depend on
# the loader finding libraries under /usr/local.
dpdk = dependency('libdpdk', static : true)

lib = static_library('natrouter',
  files('src/config.cpp', 'src/fw6.cpp', 'src/nat.cpp', 'src/rules.cpp', 'src/shaper.cpp', 'src/worker.cpp', 'src/worker6.cpp'),
  dependencies : dpdk)

executable('natrouter', 'src/main.cpp', link_with : lib, dependencies : dpdk, install : true)

unit = executable('unit-tests', 'tests/test_main.cpp',
  cpp_args : '-DNR_EXAMPLE_CONF="' + meson.project_source_root() / 'natrouter.conf.example' + '"',
  link_with : lib, dependencies : dpdk, include_directories : 'src')
test('unit', unit, timeout : 120)

# Packet-path benchmark: the worker code on synthetic traffic, no NIC, no root.
executable('bench', 'tests/bench_main.cpp', link_with : lib, dependencies : dpdk, include_directories : 'src')

# Needs the real NIC: see the comment at the top of the file.
executable('hw-steer-test', 'tests/hw_steer_test.cpp', dependencies : dpdk, include_directories : 'src')
