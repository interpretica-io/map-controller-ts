/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Proxied Encap DPP of an enrollee the controller does not know
 *
 * handle_proxied_encap_dpp() passes an encapsulated DPP frame to libdpp
 * as an event, then frees the event (security-ideas I-10). libdpp makes
 * the event only for a DPP peer that it knows, and it handles the event
 * before it returns, so the free comes after the last use. The test keeps
 * that result: it makes a node for a new agent and sends a Proxied Encap
 * DPP CMDU whose 1905 Encap DPP TLV carries a frame of type @p frame for
 * an unknown enrollee:
 * - auth_resp: DPP Authentication Response;
 * - gas: a GAS frame.
 *
 * The controller must ignore the frame, stay up and still serve a new
 * agent. Target reached (D-10): handle_proxied_encap_dpp() logged its
 * entry.
 */
#define TE_TEST_NAME "cmdu/encap_dpp"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

#define TLV_EOM             0x00
#define TLV_ENCAP_DPP       0xcd
#define MT_PROXIED_ENCAP    0x8029

int
main(int argc, char **argv)
{
    static const uint8_t enrollee[6] = { 0x02, 0xaa, 0xbb, 0, 0, 0x98 };
    const char     *build;
    const char     *san;
    const char     *frame;
    uint8_t         type;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    te_dbuf         t = TE_DBUF_INIT(0);
    te_dbuf         v = TE_DBUF_INIT(0);
    uint8_t         peer[6];
    uint8_t         b;
    bool            reached;
    char            verdict[300];
    int             i;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(frame);
    if (strcmp(frame, "auth_resp") == 0)
        type = 1;
    else if (strcmp(frame, "gas") == 0)
        type = 255;
    else
        TEST_FAIL("unknown frame '%s'", frame);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a Proxied Encap DPP with a %s frame", frame);
    /* enrollee MAC present, DPP frame; MAC; frame type; length; frame */
    b = 0xa0;
    te_dbuf_append(&v, &b, 1);
    te_dbuf_append(&v, enrollee, 6);
    te_dbuf_append(&v, &type, 1);
    te_dbuf_append(&v, "\x00\x08", 2);
    for (i = 0; i < 8; i++)
    {
        b = (uint8_t)i;
        te_dbuf_append(&v, &b, 1);
    }
    mapc_ts_tlv(&t, TLV_ENCAP_DPP, v.ptr, v.len);
    mapc_ts_tlv(&t, TLV_EOM, NULL, 0);
    mapc_ts_cmdu(&fr, ctx.al_mac, peer, MT_PROXIED_ENCAP, ctx.mid++, false,
                 &t);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_proxied_encap_dpp", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&t);
    te_dbuf_free(&v);
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
