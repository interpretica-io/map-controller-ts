/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Device Bridging Capability TLV of two tuples
 *
 * A tuple of the Device Bridging Capability TLV holds a MAC address count
 * and that many MAC addresses. The topology extension of ieee1905d and
 * its data model take tuple i at byte 1 + i of the TLV, so they read the
 * count of the second tuple from the first byte of the first MAC address
 * (findings F-17). The test makes a node for a new agent and sends a
 * Topology Response with a Device Bridging Capability TLV of two tuples
 * of one MAC address each, whose first MAC address starts with @p first:
 * - 02: a count of 2 read past the tuple (control);
 * - ff: a count of 255 read past the tuple.
 *
 * ieee1905d must not read past the TLV, stay up and still serve a new
 * agent. Target reached (D-10): ieee1905d passed the Topology Response
 * to the controller, which logged the entry of handle_topology_response().
 */
#define TE_TEST_NAME "ieee1905/bridge_tuples"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *first;
    mapc_ts_topo    topo;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(first);
    if (strcmp(first, "02") == 0)
        topo = MAPC_TS_TOPO_BRIDGE;
    else if (strcmp(first, "ff") == 0)
        topo = MAPC_TS_TOPO_BRIDGE_FF;
    else
        TEST_FAIL("unknown first '%s'", first);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a Topology Response with two bridge tuples whose first "
              "MAC address starts with 0x%s", first);
    mapc_ts_topo_resp(&fr, ctx.al_mac, peer, topo, NULL, NULL, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_topology_response", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
