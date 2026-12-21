# map-controller-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the EasyMesh controller of IOPSYS,
[multi-ap/map-controller](https://dev.iopsys.eu/multi-ap/map-controller),
with [multi-ap/ieee1905](https://dev.iopsys.eu/multi-ap/ieee1905) in front
of it, as an IOPSYS gateway runs them: ubusd, ieee1905d with its map and
topology extensions on the LAN interface, then mapcontroller over ubus.
The attacker is a LAN neighbour that sends raw 1905 frames.

The suite reproduces nineteen defects (docs/findings-intake.md) on the
upstream `devel` branches and checks their fixes on the branches `aob/*`
of [interpretica-io/ieee1905](https://github.com/interpretica-io/ieee1905)
and [interpretica-io/map-controller](https://github.com/interpretica-io/map-controller).

## Groups

| Group | What it tests |
|---|---|
| host-baseline | the posture of the IUT agent: accounts, account integrity, file permissions, process owners |
| deployment | the image of each build, the DUT coming up as the init scripts start it, onboarding of a new agent |
| wsc | WSC M1 attributes longer than the buffer of the controller (F-1) |
| validate | CMDUs without a TLV that the profile of their sender requires (F-2) |
| cmdu | more than 128 TLVs of one type (F-3), a short Client Capability Report (F-4), scan capabilities past the radio record (F-5), agent reports with counts past their TLV (F-8, F-19), an empty Higher Layer Data TLV (F-9), a scan result count past the list (F-10), a sync config M1 attribute past the M1 (F-11), a DPP chirp loop (F-12), network keys in the log of a sync config answer (F-14), AP HE capabilities past caps.he and past the CMDU (F-15, F-16) |
| ieee1905 | a last fragment with no first fragment (F-6), IPv4 and IPv6 TLVs with counts past the TLV (F-7), a frame shorter than the CMDU header (F-13), bridge tuples read at the wrong offset (F-17), no limit on pending fragments (F-18) |

Each test checks that the DUT reached the code under test (a trace line of
the handler, or `trace.target-not-reached`), that both daemons still run
with no sanitizer report, and that the controller still adds a new agent.

## How it reaches the DUT

No test runs a script. The DUT container and its processes are driven with
tsf-container (`tapi_container_run`, `tapi_container_job_exec`,
`tapi_container_job_filter`). The Docker network is the one exception, a
single `docker` program with an argv array (docs/decisions.md D-5). The
agent library `agent/rpcs_mapc` adds two RPCs:

- `mapc_l2_send`: send whole Ethernet frames through a packet socket. The
  frames, TLVs and WSC attributes are built on the engine
  (`map-controller-ts/lib/mapc_ts_wire.c`).
- `mapc_proc_owners`: the UIDs of every process, for the host baseline.

## Images

    harness/make-src.sh <ieee1905-clone> <map-controller-clone> <libdpp-clone> <src>
    harness/build-lab.sh <src>/up/ieee1905 <src>/fixed/ieee1905 \
        <src>/up/map-controller <src>/fixed/map-controller <src>/libdpp

make-src.sh exports upstream `devel` (ieee1905 5e4fbc5, map-controller
3b9b1f5, libdpp c59e005) and the ieee1905 and map-controller commits with
every fix branch merged. build-lab.sh builds four images
`aob-mapc-ts:{vuln,fixed}-{asan,plain}` from the builder stage of the CI
Dockerfile of map-controller (`MAPC_TS_BUILDER`, default
`aob-mapc-builder:22.04`), with the feature flags of the CI (D-15).
`MAPC_TS_ONLY=vuln` or `fixed` builds the images of one build only.

## Run

TE next to the suite (`../test-environment`), both agents local and root:

    ./scripts/run.sh guess --cfg=localhost

`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results. `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the requirements, the threat model, the findings and the
decisions the suite is built from.
