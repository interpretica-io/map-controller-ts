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
| F-8 | ieee1905 has no CMDU validator for the Beacon Metrics Response, the Operating Channel Report, the Associated STA Link Metrics Response and the Association Status Notification, and their policies set no TLV length. The handlers walk each TLV by the counts it declares | map-controller `cntlr_map.c` | CWE-125 | aob/report-tlv-bounds | cmdu/report_walks | FAILED (ASan READ) | PASSED |
| F-9 | handle_hld_message() takes the data length of a Higher Layer Data TLV as its length minus 1, and the policy sets no minimum length. An empty TLV gives -1, and btostr() of libeasy compares it with a size_t counter, so it writes past a heap buffer of 126 bytes | map-controller `cntlr_map.c`, libeasy `utils.c` | CWE-191, CWE-787 | aob/hld-empty-tlv | cmdu/hld_empty | FAILED (ASan WRITE) | PASSED |
| F-10 | add_scanres_element() frees a scan result on a bad neighbour and leaves num_scanresult of the radio as it was. After 4 such Channel Scan Reports the count reaches its limit with an empty list, and the next report frees the head of the empty list | map-controller `scan.c` | CWE-763 | aob/scan-result-count | cmdu/scan_report_count | FAILED (ASan SEGV) | PASSED |
| F-11 | With CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG (CI flag), build_sync_config_response() walks the M1 of a Higher Layer Data CMDU of protocol 0xac by the declared attribute lengths. A Public Key attribute that declares 65535 bytes makes the DH computation read past the CMDU | ieee1905 `extensions/map/cntlrsync.c` | CWE-125 | ieee1905 aob/sync-m1-attr-len | cmdu/sync_m1 | FAILED (ASan SEGV) | PASSED |
| F-12 | With USE_LIBDPP (CI flag), handle_dpp_chirp_notification() skips a chirp without an enrollee MAC or a valid hash and does not move to the next chirp. One chirp with its flags at 0 makes the controller loop forever | map-controller `cntlr_map.c` | CWE-835 | aob/chirp-loop | cmdu/chirp_flags | FAILED (no new agent) | PASSED |
| F-13 | i1905_recv_1905() does not check that a frame holds the CMDU header. A first fragment without the flags byte gets a data length of 65535, and cmdu_defrag() copies 65535 bytes from the receive buffer of 1518 bytes | ieee1905 `i1905.c` | CWE-191, CWE-125 | ieee1905 aob/short-frame | ieee1905/short_frame | FAILED (ASan READ) | PASSED |
| F-14 | With CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG (CI flag), build_sync_config_response() prints the controller configuration with %s. readfrom_configfile() reads it into a buffer of its exact size with no NUL, so every valid sync config request of a node makes the controller read past that buffer and write the configuration, with the network keys, to its log | ieee1905 `extensions/map/cntlrsync.c` | CWE-125, CWE-532 | ieee1905 aob/sync-config-log | cmdu/sync_m1 (192), cmdu/sync_m1_stock | FAILED (ASan READ; key in the log) | PASSED |
| F-15 | handle_ap_caps_report() copies the MCS field of an AP HE Capabilities TLV into caps.he[15] of the radio with the length of the TLV (up to 255). The write runs over the Wi-Fi 6 and Wi-Fi 7 capabilities of the radio, and the controller then reports Wi-Fi 7 modes the agent never announced. ASan does not see a write inside one struct; the suite reads the flags over ubus (D-16) | map-controller `cntlr_map.c` | CWE-787 | map-controller aob/he-caps-len | cmdu/he_caps (one_long) | FAILED (Wi-Fi 7 flags set) | PASSED |
| F-16 | The same handler adds the offset of each AP HE Capabilities TLV to the offset of the one before it, so a second TLV makes it read past the CMDU | map-controller `cntlr_map.c` | CWE-125 | map-controller aob/he-caps-len | cmdu/he_caps (two_long) | FAILED (ASan READ) | PASSED |
| F-17 | The topology extension and the data model of ieee1905d take bridge tuple i at byte 1 + i of the Device Bridging Capability TLV, though a tuple holds a count and that many MAC addresses. The count of the second tuple comes from a MAC address byte, and ieee1905d copies up to 1530 bytes from the received frame | ieee1905 `extensions/topology/topology.c`, `i1905_dm.c` | CWE-125 | ieee1905 aob/bridge-tuples | ieee1905/bridge_tuples (ff) | FAILED (ASan READ) | PASSED |
| F-18 | ieee1905d keeps every fragment that is not the last one for 3 s in a buffer of about 1.5 KiB, with no limit on the queue, and pending_cnt drifts up. 10000 first fragments made ieee1905d grow by 15.9 MiB on the lab | ieee1905 `cmdufrag.c` | CWE-770 | ieee1905 aob/frag-queue-limit | ieee1905/frag_flood (10000) | FAILED (+15944 KiB) | PASSED (+1720 KiB) |
| F-19 | ieee1905 has no CMDU validator for the Channel Preference Report, and its policy sets no length for the Channel Preference and CAC Completion Report TLVs. handle_channel_pref_report() walks them with their op class and radio counts and never compares the position with the TLV length | map-controller `cntlr_map.c` | CWE-125 | map-controller aob/chan-pref-bounds | cmdu/pref_walks (255) | FAILED (ASan READ in handle_channel_pref_report) | PASSED |
| F-7 | The IPv4 and IPv6 TLV walks trust the counts of interfaces and addresses | ieee1905 `i1905_dm.c`, `topology.c` | CWE-125 | aob/ip-tlv-bounds | ieee1905/hlr_ip | FAILED (ASan READ in ieee1905d) | PASSED |

The vuln and fixed columns come from the full suite run of 2026-12-21 on
the lab host, and the lab scripts of the same day showed the same results
(15 cases, both builds, ASan).

F-1 on the upstream build with ASan: Authentication Type Flags
attributes of 3 to 63 bytes and of 65 and 100 bytes give an ASan report,
one of exactly 64 bytes gives none, and the controller goes on to the M2.
The memcpy interceptor of ASan checks a range of 33 to 64 bytes at five
points only (QuickCheckForUnpoisonedRegion in
asan_interceptors_memintrinsics.h of GCC 11), and for 64 bytes from
e_auth all five points fall outside the redzones of the frame (inferred from the lengths that ASan reports and the one it does not, not traced). The test
reports this case as "the controller took a WSC attribute longer than its
buffer", because no refusal came, and wsc/m1_auth_flags_stock shows that
the same M1 ends the plain build with SIGSEGV (status 139). On the plain build an RF Bands attribute of 1000 bytes ends the
controller with SIGSEGV (status 139) before the stack protector checks its
canary.

## Observation outside the threat model
- At start, a controller built with USE_LIBDPP calls dpp_init() of
  libdpp, which prints its key with ecc_key_print() of libeasy. That
  function prints the 12-byte point format string of
  ecc_key_get_point_format(), which has no NUL, with %s. ASan reports a
  heap-buffer-overflow READ on every start. No 1905 input reaches it.
  The images suppress this one report (D-15).

## Variant hunt
- F-15 and F-16 came from Q-5 and idea I-11, F-17 from idea I-11, F-18
  from idea I-12.
- F-19 came from idea I-17. Its first test (cmdu/short_tlvs) sent no CAC
  Status Report TLV, which the policy of the CMDU requires, so
  map_cmdu_validate_parse() refused the CMDU after the handler logged its
  entry. The trace check took that entry as the target, and the walks
  never ran. cmdu/pref_walks now waits for a line that the walk itself
  logs. The CAC Status Report walk of the same handler has the same fault
  by reading. The suite cannot reach it, because it needs a 5 GHz radio.
- F-14 came from the control of cmdu/sync_m1: the valid M1 ended the
  ASan build in fprintf().
- F-10, F-11, F-12 and F-13 came from the open ideas I-8, I-14, I-10 and
  I-13 (docs/security-ideas.md). F-11 and F-12 need two flags that
  gitlab-ci/compile.sh of map-controller sets for EASYMESH_VERSION > 2
  (CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG, USE_LIBDPP), so the images now
  carry the flags of the CI (D-15).
- Short TLVs of CMDUs without a validator: an empty BTM Report, Source
  Info (Tunneled), Unassociated STA Link Metrics or Backhaul STA Radio
  Capability TLV reaches its handler (the handler logged its entry for
  the first three), and ASan gives no report: the handler reads the
  bytes after the TLV inside the CMDU buffer, which the controller
  allocates 128 bytes longer than its TLVs. Not a memory fault on this
  lab. cmdu/short_tlvs keeps the result for the first three (I-19).
- The HE Capabilities loop of handle_ap_caps_report() copies hemcs.len
  bytes into caps.he[15] of the radio, and the TLV checker allows any
  length that matches the TLV (by reading). The write stays inside
  struct wifi_radio_element (the capability fields after he[]), where
  ASan does not look, so the lab cannot show it. The loop also keeps
  offset from one HE TLV to the next. Open, no test (Q-5).
- The HLD of protocol 0xac (F-11) gives a node the whole controller
  configuration in an M2. The AP-Autoconfiguration M2 gives the network
  credentials to any 1905 neighbour too, so this follows the trust model
  of EasyMesh (by reading), and the suite reports no finding for it.
- F-9 came from a search for `tlv_length(t) - 1` in the handlers: the
  other site is F-4. The other callers of btostr() pass the length of a
  TLV or of the CMDU, which cannot be negative.
- F-8 came from the reading of every handler of a CMDU without a
  validator in cmduchecker.c. tlv_checker.c holds a checker for each of
  these TLVs, and the CMDU validators of cmduchecker.c call the checkers
  of their own TLVs by name (tlv_validate()), but no validator exists for
  these four CMDUs, and the table tlv_validators[] itself has no caller.
  The fix bounds the walks in the controller instead of adding validators,
  because some checkers would refuse valid TLVs: the Beacon Metrics
  checker compares the bytes of the elements with their number (by
  reading). The CAC Completion Report in a Channel Preference Report and
  the Channel Preference TLV of a known radio walk the same way, and the
  lab script did not make them read past the buffer (255 radios or op
  classes declared, one held): not reproduced, no test yet.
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
