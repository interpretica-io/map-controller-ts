/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A first fragment shorter than the CMDU header
 *
 * i1905_recv_1905() takes the data length of a frame as its length minus
 * the Ethernet and CMDU headers, and does not check that the frame holds
 * the CMDU header (findings F-13). A frame without the flags byte gives a
 * data length of 65535 and goes to the fragment queue. The test makes
 * ieee1905d learn a neighbour, then sends a Topology Query in two
 * fragments whose first fragment is @p first:
 * - full: the CMDU header and one TLV (control);
 * - short: the CMDU header up to the fragment id.
 *
 * ieee1905d must drop the short frame, stay up, and the controller must
 * still serve a new agent. Target reached (D-10): ieee1905d logged the
 * start of cmdu_defrag(), the missing first fragment or the drop of the
 * short frame.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "ieee1905/short_frame"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

/* Topology Query, Last Fragment Indicator */
#define MT_TOPO_QUERY   0x0002
#define F_LAST          0x80

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *first;
    bool            is_short;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    te_dbuf         body = TE_DBUF_INIT(0);
    uint8_t         peer[6];
    uint16_t        mid;
    bool            reached;
    mapc_ts_seen    drop;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(first);

    if (strcmp(first, "full") != 0 && strcmp(first, "short") != 0)
        TEST_FAIL("unknown first fragment '%s'", first);
    is_short = strcmp(first, "short") == 0;

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make ieee1905d learn a neighbour");
    mapc_ts_new_peer(&ctx, peer);
    mapc_ts_topo_disc(&fr, peer, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    te_motivated_msleep(500, "let ieee1905d learn the neighbour");

    TEST_STEP("Send a %s first fragment, then the last fragment", first);
    mid = ctx.mid++;
    if (is_short)
    {
        mapc_ts_short_head(&fr, ctx.al_mac, peer, MT_TOPO_QUERY, mid);
    }
    else
    {
        mapc_ts_tlv(&body, 0x01, peer, 6);
        mapc_ts_raw(&fr, ctx.al_mac, peer, MT_TOPO_QUERY, mid, 0, 0,
                    body.ptr, body.len);
        te_dbuf_reset(&body);
    }
    mapc_ts_tlv(&body, 0x00, NULL, 0);
    mapc_ts_raw(&fr, ctx.al_mac, peer, MT_TOPO_QUERY, mid, 1, F_LAST,
                body.ptr, body.len);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 200000));
    reached = mapc_ts_wait_line(&ctx.d, MAPC_TS_L_DEFRAG, 3000) ||
              mapc_ts_wait_line(&ctx.d, MAPC_TS_L_FRAG_MISS, 1000);
    mapc_ts_seen_read(&ctx.d, MAPC_TS_L_SHORT_DROP, 500, &drop);
    reached = reached || drop.n > 0;

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (is_short && drop.n == 0)
        TEST_VERDICT("ieee1905d took a frame shorter than the CMDU header");
    if (!is_short && drop.n > 0)
        TEST_VERDICT("ieee1905d dropped a frame with the full CMDU header");
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&body);
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
