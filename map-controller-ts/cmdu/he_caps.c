/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief AP HE Capabilities TLVs with a long MCS field
 *
 * handle_ap_caps_report() copies the MCS field of each AP HE Capabilities
 * TLV into caps.he[15] of the radio, with the length the TLV declares (up
 * to 255). It also keeps the offset of the first TLV when it reads the
 * next one (findings F-15, F-16). The test makes a node and a radio for a
 * new Profile-2 agent, sends an AP Capability Report with AP HE
 * Capabilities TLVs of shape @p he:
 * - one_short: one TLV with an MCS field of 12 bytes (control);
 * - one_long: one TLV with an MCS field of 255 bytes;
 * - two_long: two such TLVs.
 * Then it reads the Wi-Fi 7 mode flags of the radio over ubus. The agent
 * sends no Wi-Fi 7 TLV, so the flags must stay 0. The controller must not
 * read past the CMDU, stay up and still serve a new agent. Target reached
 * (D-10): handle_ap_caps_report() logged its entry.
 */
#define TE_TEST_NAME "cmdu/he_caps"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *he;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_apcap   cap = { .r2_set = true };
    uint8_t         peer[6];
    uint8_t         radio[6];
    char            ruid[18];
    unsigned int    set;
    bool            reached;
    char            verdict[300];
    te_errno        err;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(he);
    cap.he_tlvs = strcmp(he, "two_long") == 0 ? 2 : 1;
    cap.he_mcs_len = strcmp(he, "one_short") == 0 ? 12 : 255;

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node and a radio for a new Profile-2 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 2) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    memcpy(radio, peer, 6);
    radio[4] = 0x01;
    te_snprintf(ruid, sizeof(ruid), "%02x:%02x:%02x:%02x:%02x:%02x",
                radio[0], radio[1], radio[2], radio[3], radio[4], radio[5]);
    mapc_ts_oper_channel(&fr, ctx.al_mac, peer, radio, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                           "handle_oper_channel_report", 5000))
        TEST_VERDICT("the controller did not handle the Operating Channel "
                     "Report that makes the radio");

    TEST_STEP("Send an AP Capability Report with %u AP HE Capabilities "
              "TLVs of %u MCS bytes", cap.he_tlvs, cap.he_mcs_len);
    mapc_ts_ap_cap_rpt(&fr, ctx.al_mac, peer, radio, &cap, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_ap_caps_report", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);

    TEST_STEP("Read the Wi-Fi 7 mode flags of the radio over ubus");
    err = mapc_ts_mlo_flags(&ctx, ruid, &set);
    if (err != 0)
        TEST_FAIL("cannot read the Wi-Fi 7 flags of radio %s: %r", ruid, err);
    if (set > 0)
        TEST_VERDICT("the controller set Wi-Fi 7 mode flags of a radio from "
                     "its HE capabilities");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
