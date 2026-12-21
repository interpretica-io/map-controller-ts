/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the map-controller-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* mapc_l2_send(): send whole Ethernet frames on an interface through a
 * packet socket, in order, waiting gap_us between two frames. The frames
 * are concatenated in data; lens[i] is the length of frame i. */
struct tarpc_mapc_l2_send_in {
    struct tarpc_in_arg common;

    string          ifname<>;
    uint8_t         data<>;
    tarpc_uint      lens<>;
    tarpc_uint      gap_us;
};

struct tarpc_mapc_l2_send_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      sent;       /* frames the socket took */
    tarpc_int       err;        /* errno of the first failed call, or 0 */
};

/* mapc_proc_owners(): the UIDs and the resident memory of every
 * process, from /proc. */
struct tarpc_mapc_proc_entry {
    tarpc_int       pid;
    tarpc_uint      ruid;
    tarpc_uint      euid;
    tarpc_uint      suid;
    tarpc_uint      fsuid;
    tarpc_uint      rss_kb;     /* VmRSS, 0 for a kernel thread */
    string          name<>;
};

struct tarpc_mapc_proc_owners_in {
    struct tarpc_in_arg common;
};

struct tarpc_mapc_proc_owners_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      no_proc;    /* the agent has no /proc */
    struct tarpc_mapc_proc_entry procs<>;
};

program mapc
{
    version ver0
    {
        RPC_DEF(mapc_l2_send)
        RPC_DEF(mapc_proc_owners)
    } = 1;
} = 58;
