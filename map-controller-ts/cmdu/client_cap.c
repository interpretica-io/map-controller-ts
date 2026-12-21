/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Client Capability Report TLV without its result code
 *
 * handle_client_cap_report() takes the frame body of a Client Capability
 * Report TLV as the length of the TLV minus 1 for the result code, and
 * copies the body into the record of the station. The TLV policy of
 * ieee1905 sets no minimum length (findings F-4). The test makes a node
 * for a new agent, puts a station on one of its BSSs with an Associated
 * Clients TLV in a Topology Response, then sends a Client Capability
 * Report for that station whose Client Capability Report TLV is @p len
 * bytes long:
 * - 9: a result code and 8 bytes of frame body (control);
 * - 1: a result code, no frame body;
 * - 0: nothing, not even the result code.
 *
 * The controller must refuse a TLV without a result code, stay up and
 * still serve a new agent. Target reached (D-10):
 * handle_client_cap_report() logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/client_cap"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    static const uint8_t bssid[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x20 };
    static const uint8_t sta[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x99 };
    const char     *build;
    const char     *san;
    unsigned int    len;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_seen    shortr;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(len);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent with one station");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    mapc_ts_topo_resp(&fr, ctx.al_mac, peer, MAPC_TS_TOPO_VALID, bssid, sta,
                      ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                           "handle_topology_response", 5000))
        TEST_VERDICT("the controller did not handle the Topology Response "
                     "with the station");
    te_motivated_msleep(1000, "let the controller add the station");

    TEST_STEP("Send a Client Capability Report TLV of %u bytes", len);
    mapc_ts_client_cap_rpt(&fr, ctx.al_mac, peer, bssid, sta, len,
                           ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_client_cap_report", 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_CCAP_SHORT, 1000, &shortr);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (len == 0 && shortr.n == 0)
        TEST_VERDICT("the controller took a Client Capability Report TLV "
                     "without a result code");
    if (len > 0 && shortr.n > 0)
        TEST_VERDICT("the controller refused a Client Capability Report "
                     "TLV with a result code");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
