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
| I-17 | CAC Completion Report and Channel Preference walks | reading of handle_channel_pref_report | cmdu/pref_walks (F-19). The first try (cmdu/short_tlvs) sent no CAC Status Report TLV, which the policy of the CMDU requires: map_cmdu_validate_parse() refused the CMDU after the handler logged its entry, and the walks never ran. The CAC Status Report walk has the same fault by reading; the suite cannot reach it, because it needs a 5 GHz radio |
| I-18 | Length minus a header byte without a check | search for `tlv_length(t) - 1` | cmdu/hld_empty (F-9) |
| I-19 | Short TLVs of CMDUs without a validator | reading of the handlers | not triggered: ieee1905 has no CMDU validator for these CMDUs and tlv_minsize() is 0 for every Multi-AP TLV, so an empty TLV reaches the handler. The handler reads at most 13 bytes past it, and the controller allocates the CMDU 128 bytes longer than its TLVs, so ASan sees no fault (by reading of cmdu_alloc_custom()). The unassoc handler reads a station count of 0 from the next TLV. cmdu/short_tlvs (btm, tunneled, unassoc) keeps that |
| I-8 | Channel scan report counter freed twice | reading of the code | cmdu/scan_report_count (F-10) |
| I-9 | Policy TLV radio id past the radio list | reading of the code | rejected: the controller sends the Policy Config Request and has no handler for it (no entry 0x8003 in its CMDU table), so no 1905 input reaches the code |
| I-10 | DPP chirp loop and DPP free order | reading of the code | chirp loop: cmdu/chirp_flags (F-12); free order: not triggered, libdpp makes an event only for a known DPP peer and handles it before handle_proxied_encap_dpp() frees it; cmdu/encap_dpp keeps that |
| I-11 | Beacon metrics, HE capabilities, bridging capabilities TLV lengths | reading of the code | beacon metrics: cmdu/report_walks (F-8); HE capabilities: cmdu/he_caps (F-15, F-16); bridging capabilities: ieee1905/bridge_tuples (F-17) |
| I-12 | Reassembly memory of many first fragments | reading of the code | ieee1905/frag_flood (F-18) |
| I-13 | Frames shorter than the CMDU header | reading of the code | ieee1905/short_frame (F-13) |
| I-14 | WSC public key and chirp hash lengths | reading of the code | sync config M1 public key: cmdu/sync_m1 (F-11); chirp hash length: not triggered, the empty bufprintf() of libieee1905 takes the place of the one of libdpp, and libdpp compares 32 bytes of the hash only with a known bootstrap entry, inside the 128 spare bytes of the CMDU buffer; cmdu/chirp_flags (long_hash) keeps that |
| I-15 | Vendor TLV length | reading of the code | rejected: handle_vendor_specific() returns at once without EASYMESH_VENDOR_EXT, which the CI does not set, and the ieee1905 validator checks the TLV |
