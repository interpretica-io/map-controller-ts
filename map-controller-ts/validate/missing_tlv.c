/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A CMDU without a TLV that the profile of its sender requires
 *
 * map_cmdu_parse_tlvs() of the map extension of ieee1905 tries the TLV
 * policy of each EasyMesh revision from the newest down to revision 1 and
 * takes the first one the CMDU passes. An older policy does not list the
 * TLVs a newer revision adds, so their slots stay empty, and the
 * validators of cmduchecker.c read them for a node of a later profile
 * (findings F-2). The test makes a node with a Search of profile
 * @p profile and sends one CMDU of shape @p shape:
 * - topo_valid: a Topology Response with the Multi-AP Profile and the BSS
 *   Configuration Report TLVs (control);
 * - topo_no_profile: ...without the Multi-AP Profile TLV;
 * - topo_no_bss_cfg: ...without the BSS Configuration Report TLV;
 * - m1_valid: an M1 with the two Profile-2 TLVs (control);
 * - m1_r1: an M1 with only the TLVs of revision 1, from a Profile-1 agent
 *   (control: EasyMesh R1 onboarding) or a Profile-3 agent;
 * - apcap_r2: an AP Capability Report with the TLVs of revision 2, from a
 *   Profile-2 agent (control) or a Profile-3 agent, which also owes the
 *   1905 Security Capability TLV.
 *
 * The DUT must refuse a CMDU that lacks a TLV the profile of its sender
 * requires, take the controls, stay up and still serve a new agent. Target
 * reached (D-10): the handler of the CMDU logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "validate/missing_tlv"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *shape;
    unsigned int    profile;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_seen    invalid;
    const char     *handler;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    bool            reached;
    bool            refuse;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(shape);
    TEST_GET_UINT_PARAM(profile);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-%u agent", profile);
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, (uint8_t)profile) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;

    TEST_STEP("Send the CMDU '%s'", shape);
    if (strncmp(shape, "topo_", 5) == 0)
    {
        mapc_ts_topo topo = MAPC_TS_TOPO_VALID;

        if (strcmp(shape, "topo_no_profile") == 0)
            topo = MAPC_TS_TOPO_NO_PROFILE;
        else if (strcmp(shape, "topo_no_bss_cfg") == 0)
            topo = MAPC_TS_TOPO_NO_BSS_CFG;
        else if (strcmp(shape, "topo_valid") != 0)
            TEST_FAIL("unknown shape '%s'", shape);
        mapc_ts_topo_resp(&fr, ctx.al_mac, peer, topo, NULL, NULL,
                          ctx.mid++);
        handler = "handle_topology_response";
        refuse = topo != MAPC_TS_TOPO_VALID;
    }
    else if (strncmp(shape, "m1_", 3) == 0)
    {
        mapc_ts_m1 m1 = MAPC_TS_M1_VALID;

        if (strcmp(shape, "m1_r1") == 0)
            m1.r2_tlvs = false;
        else if (strcmp(shape, "m1_valid") != 0)
            TEST_FAIL("unknown shape '%s'", shape);
        mapc_ts_m1_build(&fr, ctx.al_mac, peer, ruid, &m1, ctx.mid++);
        handler = "handle_ap_autoconfig_wsc";
        refuse = !m1.r2_tlvs && profile > 1;
    }
    else if (strcmp(shape, "apcap_r2") == 0)
    {
        mapc_ts_apcap cap = { .scan_opclasses = 1, .r2_set = true };

        mapc_ts_ap_cap_rpt(&fr, ctx.al_mac, peer, ruid, &cap, ctx.mid++);
        handler = "handle_ap_caps_report";
        refuse = profile > 2;
    }
    else
    {
        TEST_FAIL("unknown shape '%s'", shape);
    }
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER, handler, 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_INVALID, 1000, &invalid);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    RING("validation: %s", invalid.n > 0 ? invalid.first : "passed");
    if (refuse && invalid.n == 0)
        TEST_VERDICT("the controller took a CMDU without a TLV that the "
                     "profile of its sender requires");
    if (!refuse && invalid.n > 0)
        TEST_VERDICT("the controller refused a CMDU with every TLV its "
                     "sender owes");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
