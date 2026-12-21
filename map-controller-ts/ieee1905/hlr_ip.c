/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief IPv4 and IPv6 TLVs whose interface count runs past the TLV
 *
 * A Higher Layer Response carries an IPv4 and an IPv6 TLV: a count of
 * interfaces, then per interface a count of addresses. The data model of
 * ieee1905d and its topology extension walk them with these counts and
 * never compare the position with the length of the TLV (findings F-7).
 * The test makes ieee1905d learn a neighbour and sends a Higher Layer
 * Response of shape @p shape:
 * - valid: IPv4 and IPv6 TLVs of no interface (control);
 * - ipv4_255: an IPv4 TLV of 1 byte that claims 255 interfaces;
 * - ipv6_255: an IPv6 TLV that claims 255 interfaces and holds 1200 bytes
 *   of 0xff.
 *
 * ieee1905d must stop at the end of the TLV, stay up and still serve a new
 * agent. Target reached (D-10): ieee1905d logged that it handles the
 * Higher Layer Response.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "ieee1905/hlr_ip"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *shape;
    int             hlr;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(shape);
    hlr = mapc_ts_hlr_parse(shape);
    if (hlr < 0)
        TEST_FAIL("unknown shape '%s'", shape);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make ieee1905d learn a neighbour");
    mapc_ts_new_peer(&ctx, peer);
    mapc_ts_topo_disc(&fr, peer, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    te_motivated_msleep(500, "let ieee1905d learn the neighbour");

    TEST_STEP("Send the Higher Layer Response '%s'", shape);
    mapc_ts_hl_resp(&fr, ctx.al_mac, peer, hlr, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_line(&ctx.d, MAPC_TS_L_HLR, 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
