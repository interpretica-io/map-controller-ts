# Findings intake

Revisions: multi-ap/ieee1905 `devel` 5e4fbc5, multi-ap/map-controller
`devel` 3b9b1f5. Fixed builds: the aob/* branches of
interpretica-io/ieee1905 and interpretica-io/map-controller, merged by
harness/make-src.sh (the list is in its I1905_FIX and MAPC_FIX).

Inputs: no issue tracker export and no analyzer report ("input not
provided"). The open merge requests of both projects were read to tell new
defects from known ones. None of them touches the code of F-1..F-7.

| ID | Defect | Where | CWE | Fix branch | Test | vuln | fixed |
|---|---|---|---|---|---|---|---|
| F-1 | wsc_msg_get_attr copies attr_len bytes into the buffer of the caller with no size: an RF Bands or Authentication Type Flags attribute longer than 1 or 2 bytes overwrites the stack of cntlr_gen_ap_autoconfig_wsc | ieee1905 `wsc.c`, map-controller `cntlr_cmdu.c` | CWE-121 | ieee1905 aob/wsc-attr-size, map-controller aob/wsc-attr-size | wsc/m1_attr_len | FAILED (ASan WRITE, stock build aborts) | PASSED |
| F-2 | The validators of Topology Response, M1 and AP Capability Report call tlv_validate on a TLV slot that is NULL when the TLV is missing | ieee1905 `cmduchecker.c` | CWE-476 | aob/validate-missing-tlv | validate/missing_tlv | FAILED (SEGV) | PASSED |
| F-3 | cmdu_parse_tlvs stores every TLV of one type in a table of TLV_MAXNUM (128) entries on the stack of the caller with no bound | ieee1905 `cmdu.c` | CWE-121 | aob/parse-tlvs-maxnum | cmdu/ack_error_codes | FAILED (ASan WRITE) | PASSED |
| F-4 | handle_client_cap_report reads the result code and the frame body of a Client Capability Report TLV of any length | map-controller `cntlr_map.c` | CWE-125 | aob/client-cap-len | cmdu/client_cap | FAILED (ASan READ) | PASSED |
| F-5 | cntlr_parse_radio_scan_caps stores num_opclass op classes and num_channel channels in fixed arrays of the radio | map-controller `scan.c` | CWE-121 | aob/scan-caps-bounds | cmdu/scan_caps | FAILED (ASan WRITE) | PASSED |
| F-6 | A last fragment with no first fragment: the queue refuses and frees it, then i1905 defragments it | ieee1905 `i1905.c` | CWE-416 | aob/lone-last-fragment | ieee1905/lone_last_fragment | FAILED (ASan UAF in ieee1905d) | PASSED |
| F-7 | The IPv4 and IPv6 TLV walks trust the counts of interfaces and addresses | ieee1905 `i1905_dm.c`, `topology.c` | CWE-125 | aob/ip-tlv-bounds | ieee1905/hlr_ip | FAILED (ASan READ in ieee1905d) | PASSED |

The vuln and fixed columns come from the full suite run of 2026-12-21 on
the lab host, and the lab scripts of the same day showed the same results
(15 cases, both builds, ASan).

F-1 on the upstream build with ASan: an Authentication Type Flags
attribute of 3 bytes gives an ASan report, one of 64 bytes gives none, and
the controller goes on to the M2. The lab script showed the same. The test
reports it as "the controller took a WSC attribute longer than its
buffer", because no refusal came. Why ASan misses the longer write is not
known. On the plain build an RF Bands attribute of 1000 bytes ends the
controller with SIGSEGV (status 139) before the stack protector checks its
canary.

## Variant hunt
- Other callers of wsc_msg_get_attr: the agent side (not in scope) and the
  M2 path of the controller, which passes buffers of the full attribute size.
- Other users of the TLV table of cmdu_parse_tlvs: every handler of the
  controller passes a table of TLV_MAXNUM, so the bound in the parser
  covers all of them.
- Other validators of cmduchecker.c that call tlv_validate: the fix makes
  the macro return an error for a NULL slot, so it covers all of them.
- Candidates read and not reproduced: scan counter free, policy radio id,
  chirp loop, DPP free, beacon metrics, HE capabilities, bridging
  capabilities, reassembly memory, frames under 22 bytes, WSC public key,
  chirp hash length, vendor TLV length (security-ideas.md).
