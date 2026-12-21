# Decisions

## D-1 Standards
IEEE 1905.1, EasyMesh R6 and WSC 2.0.7 for the formats. ETSI EN 303 645
provisions 5.6 and 5.9 as the source of the availability requirement. No
certification target.

## D-2 How the DUT is run: tsf-container
Options: run the daemons as tapi_job on the IUT host (their libraries are
only in the build image), a VM, a container. Choice: a Docker container
started with `tapi_container_run()`, the three processes started inside
with `tapi_container_job_exec()` and read through
`tapi_container_job_filter()`. A fresh container per test resets the
topology of both daemons. `--log-driver none`, 1 GB and 2 CPUs: a DUT that
faults in a loop must not fill the disk or load the lab host. Verified by
deployment/dut_up.

## D-3 Deployment is the IOPSYS CI build, not the OpenWrt feed
No IOPSYS image runs in the lab. The suite reproduces what the feed
installs, the way gitlab-ci/Dockerfile of map-controller does: make install
of ieee1905 with HAS_WIFI, HAS_UBUS and EXTENSION_ALLOWED, make install of
map-controller, EASYMESH_VERSION=6, the UCI files of gitlab-ci/files. The
AL MAC of the lab is aa:aa:aa:10:10:10, from that ieee1905 file.

## D-4 Topology: an internal Docker network and a host-side attacker agent
The DUT sits on an internal Docker network (`map-controller-ts`, bridge
`mapcts0`, no route out). The attacker agent sends whole Ethernet frames
from the host side of the bridge with its own RPC (`mapc_l2_send`, a packet
socket). The bridge forwards them to the container as a LAN switch does.

## D-5 The Docker network is created with the docker CLI (exception to the hard rule)
Need: create and remove one Docker network. Checked: tapi_container (no
network create), tapi_cfg (no Docker objects), a native RPC (a client of
the Docker HTTP API for one call is not worth a module). Command:
`docker network create --internal -o com.docker.network.bridge.name=mapcts0
map-controller-ts`, once in the prologue, through `tapi_job_simple_create()`
with an argv array and no shell. `docker network rm map-controller-ts` in
the epilogue, `docker rm -f map-controller-ts-dut` before a run of the DUT.
Output is not parsed: only the exit status is checked (`docker_cli()` in
lib/mapc_ts.c).

## D-6 Frames are built on the engine
The 1905 frames, TLVs and WSC attributes are built in lib/mapc_ts_wire.c
(pure logic). The agent only sends whole frames. A test reads what it sends
as typed parameters.

## D-9 Spoofed onboarding is not tested
EasyMesh profiles 1 and 2 have no authentication of agents. Spoofed
onboarding (T-8) is a property of the design, not a defect of the code.
Every test uses it to reach the handler under test.

## D-10 Evidence that the test reached its target
No uprobes: the binaries in the container are not reachable by the tracefs
of the agent without host PID namespace work. Each test requires a line of
the code under test at the trace level of its process: the controller logs
`handle_<cmdu>: --->` when a handler starts and `map_cmdu_validate_parse
failed` when its validator refuses a CMDU, ieee1905d logs
`i1905_handle_higherlayer_response` and `First fragment missing`. Without
the line the test fails with `trace.target-not-reached`. ASan stack frames
name the function on a crash.

## D-11 Builds
Four images, `aob-mapc-ts:<build>-<san>`: upstream and fixed, each with the
flags of the CI (plain) and with ASan and UBSan. D-15 lists the feature
flags of the CI that the images carry. harness/make-src.sh makes
the source trees from the clones (the fixed tree merges every aob/* branch),
harness/build-lab.sh builds the images from the builder stage of the CI
Dockerfile. FORTIFY is off in the ASan builds: utils/debug.c of
map-controller calls open() with O_CREAT and no mode, which the fortified
open() refuses at build time. -Werror is removed from both trees so a
warning of the sanitizer build does not stop it. The plain build shows what
a gateway sees (an abort of the stack protector, a SIGSEGV), the ASan build
shows where.

## D-12 "Still serves" means a node for a new agent
After the test CMDU the suite sends a Topology Discovery and an
AP-Autoconfiguration Search from a new peer and waits 15 s for the line
`New 1905 device <mac> added`. An M2 is not the criterion: the M1 of the
suite carries a zero public key, and the controller logs `Error building
m2` for it on every build (Q-4).

## D-13 Which builds each group runs
The groups of the findings run both builds with ASan, because they compare
a defect with its fix. Where the plain build behaves another way on the
gateway (F-1, F-3: the stack protector aborts), a `_stock` run adds the
plain builds. The deployment group runs all four images.

## D-14 Verdicts of a crash
`mapc_ts_judge()` turns the end of a process into one verdict: `<process>
ended: AddressSanitizer <kind> <READ|WRITE> in <function>`, `<process>
ended: glibc <message>` or `<process> ended with status N`. The function is
the first frame of the ASan report outside the sanitizer and libc. No
address, no PID and no time is in a verdict, so TRC matches it on every run.

## D-15 The images carry the feature flags of the CI
gitlab-ci/compile.sh of map-controller builds it with
CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG and, for EASYMESH_VERSION > 2, with
USE_LIBDPP, and gitlab-ci/install-dependencies.sh builds ieee1905 with
DYNAMIC_CNTLR_SYNC_CONFIG and installs libdpp. The first images had none
of these flags, so two code paths that a 1905 neighbour reaches on such a
build were out of the suite (F-11, F-12). All four images now build
libdpp (devel c59e005) and the three programs with these flags.
With USE_LIBDPP the controller calls ecc_key_print() of libeasy at start,
and ASan reports a read past a string with no NUL there on every start
(findings-intake.md, observation). Options: no ASan for the controller
(loses every finding of the controller), check_printf=0 (loses the
printf checks, and with them F-9), or one suppression of the interceptor
reports whose stack holds ecc_key_print. The images use the suppression
file /etc/map-controller-ts/asan.supp with the one line
`interceptor_via_fun:ecc_key_print`, and lib/mapc_ts.c passes it in
ASAN_OPTIONS. cmdu/hld_empty (a printf interceptor report) checks that
the other printf reports still come.

## D-16 The Wi-Fi 7 flags of a radio come from the ubus CLI (exception to the hard rule)
Need: see a write inside struct wifi_radio_element that ASan cannot see
(F-15). Checked: the controller log (it prints no radio capability),
tapi_rpc (the ubus socket is inside the DUT container, and the agent has
no libubus), a native RPC with libubus (the agent host would need libubus
and the socket of the container). The ubus CLI is the management
interface of the controller, so it is the subject under test. Command:
`ubus call map.controller dump_mlo_caps`, in the DUT container through
`tapi_container_job_exec()` with an argv array and no shell. One function
reads it, mapc_ts_mlo_flags() in lib/mapc_ts.c: it finds the radio by its
"ruid" and counts the non-zero str, nstr, emlsr and emlmr support flags of
the AP and of the bSTA. A radio that is missing or an answer without the
8 flags is a test error, never a pass.
