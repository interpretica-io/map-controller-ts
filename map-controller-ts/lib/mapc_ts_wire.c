/** @file
 * @brief map-controller-ts: IEEE 1905.1 frames and the CMDUs of the tests
 *
 * Pure logic on the engine: no I/O. The attacker agent only sends what
 * these functions build (decision D-6). Field layouts follow the EasyMesh
 * TLV structs of ieee1905 (src/extensions/map/easymesh.h, 1905_tlvs.h).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "MAPC TS WIRE"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "logger_api.h"
#include "mapc_ts.h"

#define ETHERTYPE_1905      0x893a
/* CMDU flags. */
#define CMDU_F_LAST         0x80
#define CMDU_F_RELAY        0x40
/* 1905 and EasyMesh TLV types. */
#define TLV_EOM             0x00
#define TLV_AL_MAC          0x01
#define TLV_MAC             0x02
#define TLV_DEVICE_INFO     0x03
#define TLV_BRIDGE_CAPS     0x04
#define TLV_SEARCHED_ROLE   0x0d
#define TLV_FREQ_BAND       0x0e
#define TLV_WSC             0x11
#define TLV_DEVICE_IDENT    0x15
#define TLV_IPV4            0x17
#define TLV_IPV6            0x18
#define TLV_PROFILE_VERSION 0x1a
#define TLV_SUPP_SERVICE    0x80
#define TLV_SRCH_SERVICE    0x81
#define TLV_OP_BSS          0x83
#define TLV_ASSOC_CLIENTS   0x84
#define TLV_RADIO_BASIC_CAP 0x85
#define TLV_CLIENT_INFO     0x90
#define TLV_CLIENT_CAP      0x91
#define TLV_AP_CAP          0xa1
#define TLV_ERROR_CODE      0xa3
#define TLV_SCAN_CAP        0xa5
#define TLV_CAC_CAP         0xb2
#define TLV_PROFILE         0xb3
#define TLV_PROFILE2_AP_CAP 0xb4
#define TLV_BSS_CFG_REPORT  0xb7
#define TLV_RADIO_ADV_CAP   0xbe
#define TLV_METRIC_INTERVAL 0xc5
#define TLV_AP_HE_CAP       0x88
/* WSC attributes (WSC 2.0.7, table 28). */
#define WSC_AUTH_FLAGS      0x1004
#define WSC_ENC_FLAGS       0x1010
#define WSC_NONCE_E         0x101a
#define WSC_MAC             0x1020
#define WSC_MSG_TYPE        0x1022
#define WSC_PUB_KEY         0x1032
#define WSC_RF_BANDS        0x103c
#define WSC_UUID_E          0x1047
#define WSC_VERSION         0x104a
#define WSC_M1              0x04

static const uint8_t mcast_1905[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x13 };

static void
put16(te_dbuf *b, uint16_t v)
{
    uint8_t x[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    te_dbuf_append(b, x, sizeof(x));
}

static void
put8(te_dbuf *b, uint8_t v)
{
    te_dbuf_append(b, &v, 1);
}

static void
put_n(te_dbuf *b, uint8_t v, size_t n)
{
    while (n-- > 0)
        put8(b, v);
}

static void
frames_add(mapc_ts_frames *fr, const uint8_t *frame, size_t len)
{
    if (fr->n == fr->cap)
    {
        fr->cap = fr->cap == 0 ? 64 : fr->cap * 2;
        fr->lens = realloc(fr->lens, fr->cap * sizeof(*fr->lens));
        if (fr->lens == NULL)
            TE_FATAL_ERROR("out of memory");
    }
    fr->lens[fr->n++] = len;
    te_dbuf_append(&fr->data, frame, len);
}

void
mapc_ts_frames_free(mapc_ts_frames *fr)
{
    te_dbuf_free(&fr->data);
    free(fr->lens);
    memset(fr, 0, sizeof(*fr));
}

void
mapc_ts_tlv(te_dbuf *b, uint8_t type, const void *val, size_t len)
{
    put8(b, type);
    put16(b, (uint16_t)len);
    if (len > 0)
        te_dbuf_append(b, val, len);
}

void
mapc_ts_raw(mapc_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
            uint16_t mtype, uint16_t mid, uint8_t fid, uint8_t flags,
            const void *body, size_t len)
{
    te_dbuf f = TE_DBUF_INIT(0);

    te_dbuf_append(&f, dst, 6);
    te_dbuf_append(&f, src, 6);
    put16(&f, ETHERTYPE_1905);
    put8(&f, 0);                /* message version */
    put8(&f, 0);                /* reserved */
    put16(&f, mtype);
    put16(&f, mid);
    put8(&f, fid);
    put8(&f, flags);
    if (len > 0)
        te_dbuf_append(&f, body, len);
    frames_add(fr, f.ptr, f.len);
    te_dbuf_free(&f);
}

void
mapc_ts_cmdu(mapc_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
             uint16_t mtype, uint16_t mid, bool relay, const te_dbuf *tlvs)
{
    size_t  off = 0;
    uint8_t fid = 0;

    do {
        size_t  chunk = tlvs->len - off;
        uint8_t flags = relay ? CMDU_F_RELAY : 0;

        if (chunk > MAPC_TS_FRAG_PAYLOAD)
            chunk = MAPC_TS_FRAG_PAYLOAD;
        if (off + chunk == tlvs->len)
            flags |= CMDU_F_LAST;
        mapc_ts_raw(fr, dst, src, mtype, mid, fid, flags, tlvs->ptr + off,
                    chunk);
        off += chunk;
        fid++;
    } while (off < tlvs->len);
}

static void
cmdu_end(mapc_ts_frames *fr, const uint8_t dst[6], const uint8_t src[6],
         uint16_t mtype, uint16_t mid, bool relay, te_dbuf *t)
{
    mapc_ts_tlv(t, TLV_EOM, NULL, 0);
    mapc_ts_cmdu(fr, dst, src, mtype, mid, relay, t);
    te_dbuf_free(t);
}

void
mapc_ts_topo_disc(mapc_ts_frames *fr, const uint8_t peer[6], uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);

    mapc_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    mapc_ts_tlv(&t, TLV_MAC, peer, 6);
    cmdu_end(fr, mcast_1905, peer, MAPC_TS_MT_TOPO_DISC, mid, false, &t);
}

void
mapc_ts_search(mapc_ts_frames *fr, const uint8_t peer[6], uint8_t profile,
               uint16_t mid)
{
    static const uint8_t role_registrar = 0x00;
    static const uint8_t band_24 = 0x00;
    static const uint8_t svc_agent[2] = { 1, 0x01 };
    static const uint8_t svc_ctrl[2] = { 1, 0x00 };
    te_dbuf t = TE_DBUF_INIT(0);

    mapc_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    mapc_ts_tlv(&t, TLV_SEARCHED_ROLE, &role_registrar, 1);
    mapc_ts_tlv(&t, TLV_FREQ_BAND, &band_24, 1);
    mapc_ts_tlv(&t, TLV_SUPP_SERVICE, svc_agent, sizeof(svc_agent));
    mapc_ts_tlv(&t, TLV_SRCH_SERVICE, svc_ctrl, sizeof(svc_ctrl));
    mapc_ts_tlv(&t, TLV_PROFILE, &profile, 1);
    cmdu_end(fr, mcast_1905, peer, MAPC_TS_MT_AC_SEARCH, mid, true, &t);
}

/* AP Radio Basic Capabilities: radio, 4 BSSs, op class 81 at 20 dBm with
 * no non-operable channel. */
static void
radio_basic_caps(te_dbuf *t, const uint8_t ruid[6])
{
    te_dbuf v = TE_DBUF_INIT(0);

    te_dbuf_append(&v, ruid, 6);
    put8(&v, 4);
    put8(&v, 1);
    put8(&v, 81);
    put8(&v, 20);
    put8(&v, 0);
    mapc_ts_tlv(t, TLV_RADIO_BASIC_CAP, v.ptr, v.len);
    te_dbuf_free(&v);
}

static void
wsc_attr(te_dbuf *b, uint16_t id, uint8_t fill, size_t len)
{
    put16(b, id);
    put16(b, (uint16_t)len);
    put_n(b, fill, len);
}

void
mapc_ts_m1_build(mapc_ts_frames *fr, const uint8_t dst[6],
                 const uint8_t peer[6], const uint8_t ruid[6],
                 const mapc_ts_m1 *m1, uint16_t mid)
{
    te_dbuf w = TE_DBUF_INIT(0);
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    wsc_attr(&w, WSC_VERSION, 0x10, 1);
    wsc_attr(&w, WSC_MSG_TYPE, WSC_M1, 1);
    wsc_attr(&w, WSC_UUID_E, 0, 16);
    put16(&w, WSC_MAC);
    put16(&w, 6);
    te_dbuf_append(&w, ruid, 6);
    wsc_attr(&w, WSC_NONCE_E, 0, 16);
    wsc_attr(&w, WSC_PUB_KEY, 0, 192);
    /* WPA2-PSK | open | shared: 0x0023, then filler past 2 bytes */
    put16(&w, WSC_AUTH_FLAGS);
    put16(&w, (uint16_t)m1->auth_len);
    if (m1->auth_len >= 2)
    {
        put16(&w, 0x0023);
        put_n(&w, 0x41, m1->auth_len - 2);
    }
    else
    {
        put_n(&w, 0x00, m1->auth_len);
    }
    put16(&w, WSC_ENC_FLAGS);
    put16(&w, 2);
    put16(&w, 0x000d);
    /* 2.4 GHz, then filler past 1 byte */
    put16(&w, WSC_RF_BANDS);
    put16(&w, (uint16_t)m1->rf_bands_len);
    if (m1->rf_bands_len >= 1)
    {
        put8(&w, 0x01);
        put_n(&w, 0x41, m1->rf_bands_len - 1);
    }

    radio_basic_caps(&t, ruid);
    mapc_ts_tlv(&t, TLV_WSC, w.ptr, w.len);
    if (m1->r2_tlvs)
    {
        put_n(&v, 0, 4);
        mapc_ts_tlv(&t, TLV_PROFILE2_AP_CAP, v.ptr, v.len);
        te_dbuf_reset(&v);
        te_dbuf_append(&v, ruid, 6);
        put8(&v, 0);
        mapc_ts_tlv(&t, TLV_RADIO_ADV_CAP, v.ptr, v.len);
    }
    cmdu_end(fr, dst, peer, MAPC_TS_MT_AC_WSC, mid, false, &t);
    te_dbuf_free(&w);
    te_dbuf_free(&v);
}

void
mapc_ts_topo_resp(mapc_ts_frames *fr, const uint8_t dst[6],
                  const uint8_t peer[6], mapc_ts_topo topo,
                  const uint8_t *bssid, const uint8_t *sta, uint16_t mid)
{
    static const uint8_t profile_3 = 3;
    static const uint8_t zero = 0;
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    /* Device Information: AL MAC, no interface */
    te_dbuf_append(&v, peer, 6);
    put8(&v, 0);
    mapc_ts_tlv(&t, TLV_DEVICE_INFO, v.ptr, v.len);
    /* AP Operational BSS: no radio */
    mapc_ts_tlv(&t, TLV_OP_BSS, &zero, 1);
    if (topo == MAPC_TS_TOPO_BRIDGE || topo == MAPC_TS_TOPO_BRIDGE_FF)
    {
        /* two tuples of one MAC each: a reader that takes tuple i at
         * byte 1 + i reads the count of the second one from the first
         * byte of the first MAC */
        te_dbuf_reset(&v);
        put8(&v, 2);
        put8(&v, 1);
        put8(&v, topo == MAPC_TS_TOPO_BRIDGE_FF ? 0xff : 0x02);
        te_dbuf_append(&v, peer + 1, 5);
        put8(&v, 1);
        te_dbuf_append(&v, peer, 6);
        mapc_ts_tlv(&t, TLV_BRIDGE_CAPS, v.ptr, v.len);
    }
    if (bssid != NULL && sta != NULL)
    {
        /* Associated Clients: one BSS with one STA, 5 s ago */
        te_dbuf_reset(&v);
        put8(&v, 1);
        te_dbuf_append(&v, bssid, 6);
        put16(&v, 1);
        te_dbuf_append(&v, sta, 6);
        put16(&v, 5);
        mapc_ts_tlv(&t, TLV_ASSOC_CLIENTS, v.ptr, v.len);
    }
    if (topo != MAPC_TS_TOPO_NO_PROFILE)
        mapc_ts_tlv(&t, TLV_PROFILE, &profile_3, 1);
    if (topo != MAPC_TS_TOPO_NO_BSS_CFG)
        mapc_ts_tlv(&t, TLV_BSS_CFG_REPORT, &zero, 1);
    cmdu_end(fr, dst, peer, MAPC_TS_MT_TOPO_RESP, mid, false, &t);
    te_dbuf_free(&v);
}

void
mapc_ts_ap_cap_rpt(mapc_ts_frames *fr, const uint8_t dst[6],
                   const uint8_t peer[6], const uint8_t ruid[6],
                   const mapc_ts_apcap *cap, uint16_t mid)
{
    static const uint8_t ap_cap = 0x00;
    static const uint8_t cac[3] = { 'U', 'S', 0 };
    static const uint8_t interval[4] = { 0x00, 0x00, 0x03, 0xe8 };
    te_dbuf      t = TE_DBUF_INIT(0);
    te_dbuf      v = TE_DBUF_INIT(0);
    unsigned int i;

    mapc_ts_tlv(&t, TLV_AP_CAP, &ap_cap, 1);
    radio_basic_caps(&t, ruid);
    if (cap->r2_set)
    {
        /* Channel Scan Capability: one radio, on request, no minimum
         * interval, op classes of no channel */
        put8(&v, 1);
        te_dbuf_append(&v, ruid, 6);
        put8(&v, 0);
        put_n(&v, 0, 4);
        put8(&v, (uint8_t)cap->scan_opclasses);
        for (i = 0; i < cap->scan_opclasses; i++)
        {
            put8(&v, 81);
            put8(&v, 0);
        }
        mapc_ts_tlv(&t, TLV_SCAN_CAP, v.ptr, v.len);
        mapc_ts_tlv(&t, TLV_CAC_CAP, cac, sizeof(cac));
        te_dbuf_reset(&v);
        put_n(&v, 0, 4);
        mapc_ts_tlv(&t, TLV_PROFILE2_AP_CAP, v.ptr, v.len);
        mapc_ts_tlv(&t, TLV_METRIC_INTERVAL, interval, sizeof(interval));
    }
    for (i = 0; i < cap->he_tlvs; i++)
    {
        /* radio, MCS field of 0x01 bytes, 2 bytes of flags */
        te_dbuf_reset(&v);
        te_dbuf_append(&v, ruid, 6);
        put8(&v, (uint8_t)cap->he_mcs_len);
        put_n(&v, 0x01, cap->he_mcs_len);
        put_n(&v, 0x01, 2);
        mapc_ts_tlv(&t, TLV_AP_HE_CAP, v.ptr, v.len);
    }
    cmdu_end(fr, dst, peer, MAPC_TS_MT_AP_CAP_RPT, mid, false, &t);
    te_dbuf_free(&v);
}

void
mapc_ts_ack(mapc_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
            unsigned int n, bool empty, uint16_t mid)
{
    static const uint8_t err_code[7] = { 0x01 };
    te_dbuf      t = TE_DBUF_INIT(0);
    unsigned int i;

    for (i = 0; i < n; i++)
        mapc_ts_tlv(&t, TLV_ERROR_CODE, err_code, empty ? 0 : sizeof(err_code));
    cmdu_end(fr, dst, peer, MAPC_TS_MT_ACK, mid, false, &t);
}

void
mapc_ts_client_cap_rpt(mapc_ts_frames *fr, const uint8_t dst[6],
                       const uint8_t peer[6], const uint8_t bssid[6],
                       const uint8_t sta[6], unsigned int len, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    te_dbuf_append(&v, bssid, 6);
    te_dbuf_append(&v, sta, 6);
    mapc_ts_tlv(&t, TLV_CLIENT_INFO, v.ptr, v.len);
    te_dbuf_reset(&v);
    /* result code 0 (success), then a frame body of zeroes */
    put_n(&v, 0, len);
    mapc_ts_tlv(&t, TLV_CLIENT_CAP, v.ptr, v.len);
    cmdu_end(fr, dst, peer, MAPC_TS_MT_CLIENT_CAP_RPT, mid, false, &t);
    te_dbuf_free(&v);
}

#define MT_CHANNEL_SCAN_RPT  0x801c
#define MT_CHIRP             0x802f
#define TLV_CHANNEL_SCAN_RES 0xa7
#define TLV_TIMESTAMP        0xa8
#define TLV_DPP_CHIRP        0xd3

void
mapc_ts_short_head(mapc_ts_frames *fr, const uint8_t dst[6],
                   const uint8_t src[6], uint16_t mtype, uint16_t mid)
{
    te_dbuf f = TE_DBUF_INIT(0);

    te_dbuf_append(&f, dst, 6);
    te_dbuf_append(&f, src, 6);
    put16(&f, ETHERTYPE_1905);
    put8(&f, 0);                /* message version */
    put8(&f, 0);                /* reserved */
    put16(&f, mtype);
    put16(&f, mid);
    put8(&f, 0);                /* fragment id, then no flags byte */
    frames_add(fr, f.ptr, f.len);
    te_dbuf_free(&f);
}

void
mapc_ts_oper_channel(mapc_ts_frames *fr, const uint8_t dst[6],
                     const uint8_t peer[6], const uint8_t radio[6],
                     uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    /* radio, 1 op class: 81 channel 6, txpower 20 */
    te_dbuf_append(&v, radio, 6);
    put8(&v, 1);
    put8(&v, 81);
    put8(&v, 6);
    put8(&v, 20);
    mapc_ts_tlv(&t, 0x8f, v.ptr, v.len);
    cmdu_end(fr, dst, peer, 0x8008, mid, false, &t);
    te_dbuf_free(&v);
}

void
mapc_ts_scan_report(mapc_ts_frames *fr, const uint8_t dst[6],
                    const uint8_t peer[6], const uint8_t radio[6],
                    const char *tsp, unsigned int bw_len, uint16_t mid)
{
    static const uint8_t nbr_bssid[6] = { 0x02, 0, 0, 0, 0x01, 0x01 };
    te_dbuf  t = TE_DBUF_INIT(0);
    te_dbuf  v = TE_DBUF_INIT(0);
    te_dbuf  ts = TE_DBUF_INIT(0);
    size_t   tsp_len = strlen(tsp);
    unsigned int i;

    put8(&ts, tsp_len);
    te_dbuf_append(&ts, tsp, tsp_len);
    mapc_ts_tlv(&t, TLV_TIMESTAMP, ts.ptr, ts.len);

    /* radio, op class 81, channel 6, status success */
    te_dbuf_append(&v, radio, 6);
    put8(&v, 81);
    put8(&v, 6);
    put8(&v, 0);
    te_dbuf_append(&v, ts.ptr, ts.len);
    put8(&v, 0x10);             /* utilization */
    put8(&v, 0x20);             /* noise */
    put16(&v, 1);               /* one neighbour */
    te_dbuf_append(&v, nbr_bssid, 6);
    put8(&v, 2);
    te_dbuf_append(&v, "ab", 2);
    put8(&v, 0x50);             /* RCPI */
    put8(&v, bw_len);
    for (i = 0; i < bw_len; i++)
        put8(&v, i == 0 ? '2' : '0');
    put8(&v, 0);                /* no BSS Load element */
    put16(&v, 0);               /* total scan duration */
    put16(&v, 100);
    put8(&v, 0);                /* scan type */
    mapc_ts_tlv(&t, TLV_CHANNEL_SCAN_RES, v.ptr, v.len);
    cmdu_end(fr, dst, peer, MT_CHANNEL_SCAN_RPT, mid, false, &t);
    te_dbuf_free(&ts);
    te_dbuf_free(&v);
}

void
mapc_ts_chirp(mapc_ts_frames *fr, const uint8_t dst[6],
              const uint8_t peer[6], uint8_t flags, uint8_t hash_len,
              uint16_t mid)
{
    static const uint8_t enrollee[6] = { 0x02, 0xaa, 0xbb, 0, 0, 0x99 };
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    put8(&v, flags);
    if (flags & 0x80)
        te_dbuf_append(&v, enrollee, 6);
    /* hash of 2 bytes */
    put8(&v, hash_len);
    put8(&v, 0x11);
    put8(&v, 0x22);
    mapc_ts_tlv(&t, TLV_DPP_CHIRP, v.ptr, v.len);
    cmdu_end(fr, dst, peer, MT_CHIRP, mid, false, &t);
    te_dbuf_free(&v);
}

void
mapc_ts_sync_m1(mapc_ts_frames *fr, const uint8_t dst[6],
                const uint8_t peer[6], unsigned int pub_len,
                unsigned int pub_held, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);
    unsigned int i;

    put8(&v, 0xac);             /* protocol: dynamic controller sync */
    put16(&v, 0x1020);          /* MAC Address */
    put16(&v, 6);
    te_dbuf_append(&v, peer, 6);
    put16(&v, 0x101a);          /* Enrollee Nonce */
    put16(&v, 16);
    for (i = 0; i < 16; i++)
        put8(&v, i);
    put16(&v, 0x1032);          /* Public Key */
    put16(&v, pub_len);
    put_n(&v, 0x05, pub_held);
    mapc_ts_tlv(&t, 0xa0, v.ptr, v.len);
    cmdu_end(fr, dst, peer, 0x8018, mid, false, &t);
    te_dbuf_free(&v);
}

#define MT_HLD               0x8018
#define TLV_HLD              0xa0

void
mapc_ts_hld(mapc_ts_frames *fr, const uint8_t dst[6], const uint8_t peer[6],
            unsigned int len, uint16_t mid)
{
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    /* protocol 1, then data bytes 0x41 */
    if (len > 0)
    {
        put8(&v, 0x01);
        put_n(&v, 0x41, len - 1);
    }
    mapc_ts_tlv(&t, TLV_HLD, v.ptr, v.len);
    cmdu_end(fr, dst, peer, MT_HLD, mid, false, &t);
    te_dbuf_free(&v);
}

#define MT_OPER_CHANNEL_RPT  0x8008
#define MT_STA_LINK_RESP     0x800e
#define MT_BEACON_RESP       0x8012
#define MT_ASSOC_STATUS      0x8025
#define TLV_OPER_CHANNEL     0x8f
#define TLV_STA_LINK         0x96
#define TLV_BEACON_RESP      0x9a
#define TLV_ASSOC_STATUS     0xbf

static const struct {
    const char *name;
    const char *handler;
} rpt_names[MAPC_TS_RPT_NUM] = {
    [MAPC_TS_RPT_BEACON] = { "beacon", "handle_beacon_metrics_response" },
    [MAPC_TS_RPT_OPER_CHANNEL] = { "oper_channel",
                                   "handle_oper_channel_report" },
    [MAPC_TS_RPT_STA_LINK] = { "sta_link",
                               "handle_sta_link_metrics_response" },
    [MAPC_TS_RPT_ASSOC_STATUS] = { "assoc_status",
                                   "handle_assoc_status_notification" },
};

int
mapc_ts_rpt_parse(const char *name)
{
    int i;

    for (i = 0; i < MAPC_TS_RPT_NUM; i++)
    {
        if (strcmp(rpt_names[i].name, name) == 0)
            return i;
    }
    return -1;
}

const char *
mapc_ts_rpt_handler(mapc_ts_rpt rpt)
{
    return rpt_names[rpt].handler;
}

void
mapc_ts_report(mapc_ts_frames *fr, const uint8_t dst[6],
               const uint8_t peer[6], mapc_ts_rpt rpt, const uint8_t sta[6],
               unsigned int count, uint16_t mid)
{
    /* a BSSID and a radio of the peer that the controller does not know */
    const uint8_t other[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x77 };
    const uint8_t radio[6] = { peer[0], peer[1], peer[2], peer[3], 0x01,
                               peer[5] };
    te_dbuf  t = TE_DBUF_INIT(0);
    te_dbuf  v = TE_DBUF_INIT(0);
    uint16_t mt = 0;

    switch (rpt)
    {
        case MAPC_TS_RPT_BEACON:
            /* sta, reserved, count, one element of 2 bytes (not a
             * measurement report, so the handler only skips it) */
            te_dbuf_append(&v, sta, 6);
            put8(&v, 0);
            put8(&v, count);
            put8(&v, 0x2a);
            put8(&v, 0);
            mapc_ts_tlv(&t, TLV_BEACON_RESP, v.ptr, v.len);
            mt = MT_BEACON_RESP;
            break;

        case MAPC_TS_RPT_OPER_CHANNEL:
            /* radio, count, op class 81 channel 6, txpower 20 */
            te_dbuf_append(&v, radio, 6);
            put8(&v, count);
            put8(&v, 81);
            put8(&v, 6);
            put8(&v, 20);
            mapc_ts_tlv(&t, TLV_OPER_CHANNEL, v.ptr, v.len);
            mt = MT_OPER_CHANNEL_RPT;
            break;

        case MAPC_TS_RPT_STA_LINK:
            /* sta, count, one BSS entry of 19 bytes */
            te_dbuf_append(&v, sta, 6);
            put8(&v, count);
            te_dbuf_append(&v, other, 6);
            put_n(&v, 0, 13);
            mapc_ts_tlv(&t, TLV_STA_LINK, v.ptr, v.len);
            mt = MT_STA_LINK_RESP;
            break;

        case MAPC_TS_RPT_ASSOC_STATUS:
            /* count, one BSS entry: bssid, allowed */
            put8(&v, count);
            te_dbuf_append(&v, other, 6);
            put8(&v, 1);
            mapc_ts_tlv(&t, TLV_ASSOC_STATUS, v.ptr, v.len);
            mt = MT_ASSOC_STATUS;
            break;

        default:
            break;
    }
    cmdu_end(fr, dst, peer, mt, mid, false, &t);
    te_dbuf_free(&v);
}

static const char *hlr_names[MAPC_TS_HLR_NUM] = {
    [MAPC_TS_HLR_VALID] = "valid",
    [MAPC_TS_HLR_IPV4_255] = "ipv4_255",
    [MAPC_TS_HLR_IPV6_255] = "ipv6_255",
};

int
mapc_ts_hlr_parse(const char *name)
{
    int i;

    for (i = 0; i < MAPC_TS_HLR_NUM; i++)
    {
        if (strcmp(hlr_names[i], name) == 0)
            return i;
    }
    return -1;
}

/*
 * A walk that trusts the count of interfaces reads past its TLV into the
 * TLVs after it. The vendor-free filler TLV after the IP TLVs holds 0xff
 * bytes, so every count the walk finds there is 255 again and the walk
 * leaves the CMDU buffer.
 */
#define HLR_FILLER  1200

void
mapc_ts_hl_resp(mapc_ts_frames *fr, const uint8_t dst[6],
                const uint8_t peer[6], mapc_ts_hlr hlr, uint16_t mid)
{
    static const uint8_t version_1a = 0x01;
    static const uint8_t none = 0x00;
    static const uint8_t all = 0xff;
    te_dbuf t = TE_DBUF_INIT(0);
    te_dbuf v = TE_DBUF_INIT(0);

    mapc_ts_tlv(&t, TLV_AL_MAC, peer, 6);
    mapc_ts_tlv(&t, TLV_PROFILE_VERSION, &version_1a, 1);
    put_n(&v, 0, 192);
    mapc_ts_tlv(&t, TLV_DEVICE_IDENT, v.ptr, v.len);
    mapc_ts_tlv(&t, TLV_IPV4, hlr == MAPC_TS_HLR_IPV4_255 ? &all : &none, 1);
    te_dbuf_reset(&v);
    put8(&v, hlr == MAPC_TS_HLR_IPV6_255 ? 0xff : 0x00);
    if (hlr != MAPC_TS_HLR_VALID)
        put_n(&v, 0xff, HLR_FILLER);
    mapc_ts_tlv(&t, TLV_IPV6, v.ptr, v.len);
    cmdu_end(fr, dst, peer, MAPC_TS_MT_HL_RESP, mid, false, &t);
    te_dbuf_free(&v);
}
