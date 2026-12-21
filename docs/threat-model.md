# Threat model

## Assets
- A1 availability of mapcontroller (onboarding, steering, topology);
- A2 availability of ieee1905d (every 1905 service of the gateway);
- A3 integrity of the memory of both processes.

## Entry points
| EP | Who reaches it | Auth |
|---|---|---|
| EP1 1905 CMDUs to the AL MAC or 01:80:c2:00:00:13 | any host on the LAN bridge or a Wi-Fi client of the gateway | none before the parse |
| EP2 ubus | local processes | ubus ACL, not tested |

## Threats
| ID | EP | Threat | CWE | Asset | Control claimed | Test |
|---|---|---|---|---|---|---|
| T-1 | EP1 | A WSC attribute longer than its destination overflows the stack of the M1 handler (T, D) | CWE-121 | A1, A3 | none | wsc/m1_attr_len (F-1) |
| T-2 | EP1 | A CMDU without a TLV its profile requires makes the validator read a NULL slot (D) | CWE-476 | A1 | map_cmdu_validate_parse | validate/missing_tlv (F-2) |
| T-3 | EP1 | More TLVs of one type than TLV_MAXNUM overflow the TLV table on the stack (T, D) | CWE-121 | A1, A3 | none | cmdu/ack_error_codes (F-3) |
| T-4 | EP1 | An empty Client Capability Report TLV makes the handler read past it (I, D) | CWE-125 | A1 | none | cmdu/client_cap (F-4) |
| T-5 | EP1 | num_opclass of the scan capabilities indexes a fixed array (T, D) | CWE-121 | A1, A3 | none | cmdu/scan_caps (F-5) |
| T-6 | EP1 | A last fragment with no first fragment is used after the queue freed it (T, D) | CWE-416 | A2, A3 | cmdufrag queue | ieee1905/lone_last_fragment (F-6) |
| T-7 | EP1 | Address counts of the IPv4 and IPv6 TLVs walk past the TLV (I, D) | CWE-125 | A2 | none | ieee1905/hlr_ip (F-7) |
| T-9 | EP1 | Counts of agent reports without a CMDU validator walk past the TLV (I, D) | CWE-125 | A1 | none | cmdu/report_walks (F-8), cmdu/pref_walks (F-19) |
| T-10 | EP1 | An empty Higher Layer Data TLV makes a length of -1 that a hex dump writes past its heap buffer (T, D) | CWE-787 | A1, A3 | none | cmdu/hld_empty (F-9) |
| T-11 | EP1 | A refused scan result leaves a count that frees the head of an empty list (T, D) | CWE-763 | A1 | none | cmdu/scan_report_count (F-10) |
| T-12 | EP1 | A sync config M1 with an attribute longer than the M1 (I, D) | CWE-125 | A1 | none | cmdu/sync_m1 (F-11) |
| T-13 | EP1 | A chirp the controller skips without moving on: the controller hangs (D) | CWE-835 | A1 | none | cmdu/chirp_flags (F-12) |
| T-14 | EP1 | A 1905 frame shorter than the CMDU header (I, D) | CWE-191 | A1, A2 | none | ieee1905/short_frame (F-13) |
| T-16 | EP1 | AP HE Capabilities TLVs overwrite radio state or make the controller read past the CMDU (T, D) | CWE-787, CWE-125 | A1, A3 | none | cmdu/he_caps (F-15, F-16) |
| T-17 | EP1 | A Device Bridging Capability TLV makes ieee1905d read past the frame (D) | CWE-125 | A3 | none | ieee1905/bridge_tuples (F-17) |
| T-18 | EP1 | First fragments that never complete grow the memory of ieee1905d (D) | CWE-770 | A3 | ageing after 3 s | ieee1905/frag_flood (F-18) |
| T-15 | EP1 | A valid sync config M1 makes the controller log its configuration with the network keys (I) | CWE-532 | A1, A3 | none | cmdu/sync_m1_stock (F-14) |
| T-8 | EP1 | Spoofed agent onboarding (S) | CWE-306 | A1 | none in profile 1 and 2 by design | not tested, D-9 |

## Rating
Adjacent network, no privileges, no user action. Every confirmed threat
ends the process: AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H. T-1, T-3 and T-5 are
stack writes with attacker bytes, but the lab build has stack protector and
the suite showed no control of the program counter (not measured beyond
the crash). T-6 is a use after free in ieee1905d, rated as a crash.
