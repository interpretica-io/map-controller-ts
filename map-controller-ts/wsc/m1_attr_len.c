/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief An M1 with a long RF Bands or Authentication Type Flags attribute
 *
 * An agent onboards with an M1 in an AP-Autoconfiguration WSC CMDU.
 * cntlr_gen_ap_autoconfig_wsc() reads two attributes of the M1 with
 * wsc_msg_get_attr() of ieee1905: RF Bands into a 1-byte local and
 * Authentication Type Flags into a 2-byte local. wsc_msg_get_attr()
 * copies as many bytes as the attribute declares (findings F-1). The
 * test makes a node for a new agent with a Search, then sends one M1 whose
 * attribute @p attr is @p len bytes long:
 * - rf_bands 1 and auth 2: the lengths of the WSC specification (control);
 * - rf_bands 2 and auth 3: one byte more than the local holds;
 * - rf_bands 1000 and auth 64: far more.
 *
 * The controller must refuse a longer attribute, stay up and still serve
 * a new agent. Target reached (D-10): handle_ap_autoconfig_wsc() logged
 * its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "wsc/m1_attr_len"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *attr;
    unsigned int    len;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_m1      m1 = MAPC_TS_M1_VALID;
    mapc_ts_seen    refused;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    bool            reached;
    bool            longer;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(attr);
    TEST_GET_UINT_PARAM(len);
    if (strcmp(attr, "rf_bands") == 0)
    {
        m1.rf_bands_len = len;
        longer = len > 1;
    }
    else if (strcmp(attr, "auth") == 0)
    {
        m1.auth_len = len;
        longer = len > 2;
    }
    else
    {
        TEST_FAIL("unknown attribute '%s'", attr);
    }

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send an M1 with %s of %u bytes", attr, len);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    mapc_ts_m1_build(&fr, ctx.al_mac, peer, ruid, &m1, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_ap_autoconfig_wsc", 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_M2_FAIL, 1000, &refused);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    RING("after the M1: %s", refused.n > 0 ? refused.first : "an M2");
    if (longer && strstr(refused.first, "Error getting") == NULL)
        TEST_VERDICT("the controller took a WSC attribute longer than its "
                     "buffer");
    if (!longer && strstr(refused.first, "Error getting") != NULL)
        TEST_VERDICT("the controller refused a WSC attribute of the "
                     "specified length");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
