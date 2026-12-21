# Traceability

## Requirement to tests
| Requirement | Tests |
|---|---|
| REQ-WSC-1 | wsc/m1_rf_bands, wsc/m1_auth_flags, wsc/m1_rf_bands_stock |
| REQ-VAL-1 | validate/topology_response, validate/m1, validate/ap_capability_report |
| REQ-VAL-2 | validate/m1 |
| REQ-PARSE-1 | cmdu/ack_error_codes, cmdu/ack_error_codes_stock |
| REQ-CCAP-1 | cmdu/client_cap |
| REQ-SCAN-1 | cmdu/scan_caps |
| REQ-FRAG-1 | ieee1905/lone_last_fragment |
| REQ-IP-1 | ieee1905/hlr_ip |
| REQ-WALK-1 | cmdu/report_walks |
| REQ-HLD-1 | cmdu/hld_empty, cmdu/hld_empty_stock |
| REQ-SCANRES-1 | cmdu/scan_report_count |
| REQ-SYNC-1 | cmdu/sync_m1 |
| REQ-CHIRP-1 | cmdu/chirp_flags |
| REQ-FRAME-1 | ieee1905/short_frame |
| REQ-SYNC-2 | cmdu/sync_m1, cmdu/sync_m1_stock |
| REQ-HECAP-1 | cmdu/he_caps |
| REQ-BRIDGE-1 | ieee1905/bridge_tuples |
| REQ-FRAGMEM-1 | ieee1905/frag_flood |
| REQ-SHORT-1 | cmdu/short_tlvs |
| REQ-WALK-2 | cmdu/pref_walks |
| REQ-DPP-1 | cmdu/encap_dpp |
| REQ-AV-1 | every test of wsc, validate, cmdu, ieee1905, deployment/smoke |
| REQ-DEP-1 | deployment/dut_up, deployment/smoke |
| REQ-DEP-2 | deployment/install_manifest |
| REQ-HOST-1..4 | host-baseline/accounts, account_integrity, fs_perm, proc_owners |
| REQ-AUTH-1 | none: excluded (D-9) |

## Test to findings
| Test | Finding | Fix branch |
|---|---|---|
| wsc/m1_* | F-1 | ieee1905 and map-controller aob/wsc-attr-size |
| validate/* | F-2 | ieee1905 aob/validate-missing-tlv |
| cmdu/ack_error_codes* | F-3 | ieee1905 aob/parse-tlvs-maxnum |
| cmdu/client_cap | F-4 | map-controller aob/client-cap-len |
| cmdu/scan_caps | F-5 | map-controller aob/scan-caps-bounds |
| cmdu/report_walks | F-8 | map-controller aob/report-tlv-bounds |
| cmdu/hld_empty* | F-9 | map-controller aob/hld-empty-tlv |
| cmdu/scan_report_count | F-10 | map-controller aob/scan-result-count |
| cmdu/sync_m1 | F-11 | ieee1905 aob/sync-m1-attr-len |
| cmdu/he_caps | F-15, F-16 | map-controller aob/he-caps-len |
| ieee1905/bridge_tuples | F-17 | ieee1905 aob/bridge-tuples |
| ieee1905/frag_flood | F-18 | ieee1905 aob/frag-queue-limit |
| cmdu/short_tlvs | I-19 (not triggered) | none |
| cmdu/pref_walks | F-19 | map-controller aob/chan-pref-bounds |
| cmdu/encap_dpp | I-10 (not triggered) | none |
| cmdu/sync_m1_stock | F-14 | ieee1905 aob/sync-config-log |
| cmdu/chirp_flags | F-12 | map-controller aob/chirp-loop |
| ieee1905/short_frame | F-13 | ieee1905 aob/short-frame |
| ieee1905/lone_last_fragment | F-6 | ieee1905 aob/lone-last-fragment |
| ieee1905/hlr_ip | F-7 | ieee1905 aob/ip-tlv-bounds |
