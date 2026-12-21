# Open questions

| ID | Question | Affects | What the suite does meanwhile |
|---|---|---|---|
| Q-1 | Does procd restart mapcontroller and ieee1905d on a gateway after a crash? A restart turns each crash into a short outage that an attacker repeats. | REQ-AV-1 | treats any exit of either process as a failure |
| Q-2 | Should a Profile-3 agent always send the AP Capability Report TLVs of revision 2, or only when it supports them? The validator requires them for profile 3. | REQ-VAL-1 | refusal is the expected result for a Profile-3 sender without them |
| Q-3 | Should a CMDU with more than 128 TLVs of one type be refused whole, or cut at 128? The fix refuses it whole. | REQ-PARSE-1 | refusal, then the DUT must serve a new agent |
| Q-4 | The M2 of the suite fails ("Error building m2") because the test M1 carries a zero public key. The suite checks that the controller reached the M2 path, not that it sent an M2. | REQ-AV-1, REQ-WSC-1 | "serves" = a new node for a new agent (D-12) |
| Q-5 | handle_ap_caps_report() copies up to 255 bytes of HE MCS data into caps.he[15] of the radio. The write stays inside struct wifi_radio_element, where ASan does not look. Which fields after he[] does a gateway build overwrite, and does any of them hold a pointer? | REQ-PARSE-1 | no test; the finding stays open in docs/findings-intake.md |
