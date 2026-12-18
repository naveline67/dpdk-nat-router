project('dpdk-nat-router', 'cpp',
  version : '0.1.0',
  default_options : ['cpp_std=c++20', 'buildtype=release', 'warning_level=1', 'b_lto=true', 'b_ndebug=true'])

# b_lto: the packet path crosses source files (worker, NAT tables, rules), and
# only the link step can inline across them: 6 to 7 % less time per IPv4 packet
# in build/bench. b_ndebug=true is there for what it takes out, the bounds
# checks of the standard library (-D_GLIBCXX_ASSERTIONS, 1 %); the sources have
# no assert(). Both measured on 2026-12-13, SPEC section 3. These defaults
# reach a new build directory only: an older one takes them with
#   meson configure build -Db_lto=true -Db_ndebug=true

# -Dmarch=native (the default) builds for the processor of this machine. A
# build meant for another machine names a level every target has, e.g.
# -Dmarch=x86-64-v2, and needs a DPDK built the same way (packaging/).
add_project_arguments('-fstack-protector-strong', '-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=3', '-fPIE', language : 'cpp')
add_project_link_arguments('-Wl,-z,relro,-z,now', language : 'cpp')
if not get_option('cpp_link_args').contains('-static-pie')
  add_project_link_arguments('-pie', language : 'cpp')
endif

march = get_option('march')
if march != ''
  add_project_arguments('-march=' + march, language : 'cpp')
endif
add_project_arguments('-DNR_VERSION="' + meson.project_version() + '"', language : 'cpp')
# Static: the binary carries DPDK and its drivers, so it does not depend on
# the loader finding libraries under /usr/local.
dpdk = dependency('libdpdk', static : true)

lib = static_library('natrouter',
  files('src/config.cpp', 'src/control.cpp', 'src/dhcp.cpp', 'src/dhcpd.cpp', 'src/fw6.cpp', 'src/idle.cpp', 'src/lan.cpp', 'src/lease.cpp', 'src/nat.cpp', 'src/policy.cpp',
        'src/portmap.cpp', 'src/rules.cpp', 'src/shaper.cpp', 'src/telemetry.cpp', 'src/uplink.cpp', 'src/worker.cpp', 'src/worker6.cpp'),
  dependencies : dpdk)

executable('natrouter', 'src/main.cpp', link_with : lib, dependencies : dpdk, install : true)

unit = executable('unit-tests', 'tests/test_main.cpp',
  cpp_args : '-DNR_EXAMPLE_CONF="' + meson.project_source_root() / 'natrouter.conf.example' + '"',
  link_with : lib, dependencies : dpdk, include_directories : 'src')
test('unit', unit, timeout : 120)

# Packet-path benchmark: the worker code on synthetic traffic, no NIC, no root.
executable('bench', 'tests/bench_main.cpp', link_with : lib, dependencies : dpdk, include_directories : 'src')

# Needs the real NIC: see the comment at the top of the file.
# Installed beside the bind helper: the way to check the steering on the NIC
# of the machine a package goes to.
pkglibdir = get_option('prefix') / 'lib' / 'natrouter'
executable('hw-steer-test', 'tests/hw_steer_test.cpp', dependencies : dpdk, include_directories : 'src',
  install : true, install_dir : pkglibdir)

# What an installation has besides the binary: the service unit, the helpers
# that give the ports to vfio-pci and reserve the hugepages, the example
# configuration, the Grafana dashboard and the documents. /etc/natrouter/natrouter.conf itself is the
# administrator's: packaging/install.sh creates it once from the example.
confdir = get_option('prefix') / get_option('sysconfdir') / 'natrouter'
datadir = get_option('prefix') / get_option('datadir') / 'natrouter'
docdir = get_option('prefix') / get_option('datadir') / 'doc' / 'natrouter'
unit_conf = configuration_data({
  'bindir' : get_option('prefix') / get_option('bindir'),
  'pkglibdir' : pkglibdir,
  'confdir' : confdir,
  'docdir' : docdir,
})
configure_file(input : 'dist/systemd/natrouter.service.in', output : 'natrouter.service', configuration : unit_conf,
  install_dir : get_option('prefix') / 'lib' / 'systemd' / 'system')
# The drop-in for a router that runs as a user of its own: an example, put in place by hand.
configure_file(input : 'dist/systemd/natrouter-user.conf.in', output : 'natrouter-user.conf', configuration : unit_conf,
  install_dir : datadir)
install_data('dist/natrouter-bind', 'dist/natrouter-hugepages', install_dir : pkglibdir, install_mode : 'rwxr-xr-x')
install_data('natrouter.conf.example', install_dir : datadir)
install_data('dist/grafana/natrouter-dashboard.json', 'dist/grafana/provisioning-example.yaml', install_dir : datadir / 'grafana')
install_data('dist/prometheus/natrouter-alerts.yml', install_dir : datadir / 'prometheus')
install_data('README.md', 'docs/MANUAL.md', 'docs/SPEC.md', install_dir : docdir)
