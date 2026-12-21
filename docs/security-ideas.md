# Security test ideas

| ID | Idea | Source | Test or decision |
|---|---|---|---|
| I-1 | WSC attributes longer than their buffer in M1 | T-1 | wsc/m1_attr_len |
| I-2 | Each required TLV left out of the CMDUs with validators | T-2 | validate/missing_tlv |
| I-3 | 128, 129 and many TLVs of one type | T-3 | cmdu/ack_error_codes |
| I-4 | Client Capability Report TLV of 0, 1 and 9 bytes | T-4 | cmdu/client_cap |
| I-5 | Scan capabilities with 64, 65 and 255 op classes | T-5 | cmdu/scan_caps |
| I-6 | Last fragment with no first fragment | T-6 | ieee1905/lone_last_fragment |
| I-7 | IPv4 and IPv6 TLV with counts of 255 | T-7 | ieee1905/hlr_ip |
| I-16 | Counts of agent reports with no CMDU validator | reading of the handlers | cmdu/report_walks (F-8) |
| I-17 | CAC Completion Report and Channel Preference walks | reading of handle_channel_pref_report | not reproduced: the lab script (255 radios or op classes declared, one held) gave no ASan report and no crash; no test |
| I-18 | Length minus a header byte without a check | search for `tlv_length(t) - 1` | cmdu/hld_empty (F-9) |
| I-19 | Short TLVs of CMDUs without a validator | reading of the handlers | not reproduced: the reads stay in the CMDU buffer, ASan quiet; no test |
| I-8 | Channel scan report counter freed twice | reading of the code | cmdu/scan_report_count (F-10) |
| I-9 | Policy TLV radio id past the radio list | reading of the code | rejected: the controller sends the Policy Config Request and has no handler for it (no entry 0x8003 in its CMDU table), so no 1905 input reaches the code |
| I-10 | DPP chirp loop and DPP free order | reading of the code | chirp loop: cmdu/chirp_flags (F-12); free order: not assessed, no test |
| I-11 | Beacon metrics, HE capabilities, bridging capabilities TLV lengths | reading of the code | beacon metrics: cmdu/report_walks (F-8); HE capabilities: write inside the radio struct, ASan cannot see it, open (Q-5); bridging capabilities: not assessed, no test |
| I-12 | Reassembly memory of many first fragments | reading of the code | not assessed: a memory-exhaustion test needs a long run and a memory limit model; no test |
| I-13 | Frames shorter than the CMDU header | reading of the code | ieee1905/short_frame (F-13) |
| I-14 | WSC public key and chirp hash lengths | reading of the code | sync config M1 public key: cmdu/sync_m1 (F-11); chirp hash length: not assessed, no test |
| I-15 | Vendor TLV length | reading of the code | rejected: handle_vendor_specific() returns at once without EASYMESH_VENDOR_EXT, which the CI does not set, and the ieee1905 validator checks the TLV |
