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
| I-17 | CAC Completion Report and Channel Preference walks | reading of handle_channel_pref_report | open: not reproduced by the lab script |
| I-18 | Length minus a header byte without a check | search for `tlv_length(t) - 1` | cmdu/hld_empty (F-9) |
| I-8 | Channel scan report counter freed twice | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-9 | Policy TLV radio id past the radio list | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-10 | DPP chirp loop and DPP free order | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-11 | Beacon metrics, HE capabilities, bridging capabilities TLV lengths | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-12 | Reassembly memory of many first fragments | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-13 | Frames shorter than the CMDU header | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-14 | WSC public key and chirp hash lengths | reading of the code | open: read, not reproduced on the lab, no test yet |
| I-15 | Vendor TLV length | reading of the code | open: read, not reproduced on the lab, no test yet |
