# Requirements register

Sources: U = the user's request (test, debug and fix the findings of
map-controller and ieee1905); S = specification (IEEE 1905.1, EasyMesh R6,
WSC 2.0.7); E = ETSI EN 303 645; K = finding (findings-intake.md);
D = derived; A = assumption (open-questions.md).

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-WSC-1 | U, K F-1, S WSC 2.0.7 | The controller refuses an M1 whose RF Bands attribute is not 1 byte or whose Authentication Type Flags attribute is not 2 bytes, and builds no M2 for it. A valid M1 is taken. | security | high | verifiable, atomic | wsc/m1_rf_bands, wsc/m1_auth_flags, wsc/m1_rf_bands_stock |
| REQ-VAL-1 | U, K F-2, S EasyMesh R6 | The controller refuses a Topology Response, an M1 or an AP Capability Report without a TLV that the profile of its sender requires, and keeps running. | robustness | high | verifiable | validate/topology_response, validate/m1, validate/ap_capability_report |
| REQ-VAL-2 | D (from REQ-VAL-1), S EasyMesh R6 | The controller takes an M1 of a Profile-1 agent without the Profile-2 TLVs, which that profile does not send. | interop (control) | medium | verifiable | validate/m1 profile 1 |
| REQ-PARSE-1 | U, K F-3 | A CMDU with more than TLV_MAXNUM (128) TLVs of one type is refused before its TLVs are stored. | security | high | verifiable, limit at 128 and 129 | cmdu/ack_error_codes, cmdu/ack_error_codes_stock |
| REQ-CCAP-1 | U, K F-4 | The controller refuses a Client Capability Report TLV shorter than its result code, and takes a TLV of 1 byte and more. | robustness | medium | verifiable | cmdu/client_cap |
| REQ-SCAN-1 | U, K F-5 | The controller stores at most the op classes and channels its radio record holds from the Channel Scan Capabilities TLV, and still walks the whole TLV. | security | high | verifiable, limit at 64 and 65 | cmdu/scan_caps |
| REQ-FRAG-1 | U, K F-6, S IEEE 1905.1 7.1.1 | ieee1905d drops a last fragment whose first fragment it never received, and keeps running. A single unfragmented CMDU (fid 0) is taken. | security | high | verifiable | ieee1905/lone_last_fragment |
| REQ-IP-1 | U, K F-7, S IEEE 1905.1 6.4.x | ieee1905d reads no IPv4 or IPv6 entry past the end of its TLV, whatever the counts of the TLV say. | robustness | medium | verifiable | ieee1905/hlr_ip |
| REQ-WALK-1 | U, K F-8 | The controller reads no entry of a Beacon Metrics Response, Operating Channel Report, Associated STA Link Metrics or Association Status Notification TLV past the end of the TLV, whatever its counts declare. | robustness | medium | verifiable | cmdu/report_walks |
| REQ-HLD-1 | U, K F-9 | The controller refuses a Higher Layer Data TLV without its protocol byte, and takes a TLV of 1 byte and more. | security | high | verifiable | cmdu/hld_empty, cmdu/hld_empty_stock |
| REQ-SCANRES-1 | U, K F-10 | The controller keeps the count of the scan results of a radio equal to the number on its list when it refuses a Channel Scan Result. | robustness | high | verifiable | cmdu/scan_report_count |
| REQ-SYNC-1 | U, K F-11 | A controller built with CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG refuses a sync config M1 whose attribute is longer than the M1. | security | high | verifiable | cmdu/sync_m1 |
| REQ-CHIRP-1 | U, K F-12 | A controller built with USE_LIBDPP handles each DPP chirp of a Chirp Notification once, and skips a chirp without a MAC address or a valid hash. | robustness | high | verifiable | cmdu/chirp_flags |
| REQ-FRAME-1 | U, K F-13 | ieee1905d drops a 1905 frame shorter than the CMDU header. | security | high | verifiable | ieee1905/short_frame |
| REQ-SYNC-2 | U, K F-14 | A controller built with CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG writes no network key of its configuration to its log and reads no byte past the configuration when it answers a sync config M1. | security | high | verifiable | cmdu/sync_m1, cmdu/sync_m1_stock |
| REQ-HECAP-1 | U, K F-15, F-16 | The controller keeps the HE capabilities of a radio inside caps.he and reads each AP HE Capabilities TLV inside the TLV: the Wi-Fi 7 flags of a radio stay as the agent sent them. | security | medium | verifiable | cmdu/he_caps |
| REQ-BRIDGE-1 | U, K F-17 | ieee1905d reads each tuple of a Device Bridging Capability TLV at its real offset and inside the TLV. | security | high | verifiable | ieee1905/bridge_tuples |
| REQ-FRAGMEM-1 | U, K F-18 | ieee1905d holds a bounded number of fragments that wait for reassembly: 10000 first fragments make it grow by less than 8 MiB. | availability | medium | verifiable | ieee1905/frag_flood |
| REQ-SHORT-1 | derived, I-19 | The controller reads no byte past the CMDU for a short BTM Report, Tunneled or Unassociated STA Link Metrics TLV. | security | medium | verifiable | cmdu/short_tlvs |
| REQ-WALK-2 | U, K F-19 | The controller reads no entry of a Channel Preference or CAC Completion Report TLV past the end of the TLV, whatever its counts declare. | robustness | medium | verifiable | cmdu/pref_walks |
| REQ-DPP-1 | derived, I-10 | The controller ignores an encapsulated DPP frame of an unknown enrollee and stays up. | security | low | verifiable | cmdu/encap_dpp |
| REQ-AV-1 | E 5.9, D | After each test CMDU, mapcontroller and ieee1905d still run, no sanitizer report appears, and the controller adds a new agent. | reliability | high | verifiable | every test of wsc, validate, cmdu, ieee1905 and deployment/smoke (mapc_ts_judge) |
| REQ-DEP-1 | D (deployment) | ubusd, ieee1905d and mapcontroller start in the order of the IOPSYS init scripts and the controller subscribes to the map extension. | installability | high | verifiable | deployment/dut_up, deployment/smoke |
| REQ-DEP-2 | D (deployment) | Every file of the manifest is in the image, a regular file, executable where it must be, not writable by group or others. | installability | medium | verifiable | deployment/install_manifest |
| REQ-HOST-1..4 | D (suite rule) | Host posture of the IUT agent: accounts, account integrity, file permissions, process owners. | security (posture) | medium | verifiable | host-baseline/* |
| REQ-AUTH-1 | S EasyMesh R6 | A spoofed agent cannot onboard. | security | high | excluded: profile 1 and 2 have no authentication by design (D-9) | none |
