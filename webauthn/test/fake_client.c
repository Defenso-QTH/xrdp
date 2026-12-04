/**
 * xrdp: A Remote Desktop Protocol server.
 *
 * Copyright (C) 2026 Quentin Thébault <quentin.thebault@defenso.fr>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * fake_client: stands in for the RDP client side of the WebAuthn channel.
 *
 * Listens on a unix stream socket (xrdp-webauthn -x path connects to it)
 * and answers like the FreeRDP client with canned data:
 *   command 8 (API version)  -> S_OK, 4
 *   command 7 (cancel)       -> S_OK (the operation itself is not stopped,
 *                               as with the FreeRDP client)
 *   command 5 (WebAuthn)     -> makeCredential: a valid "none" attestation
 *                               (-p: packed self attestation); getAssertion:
 *                               an assertion signed with the same key
 * With -N a command 5 that gets cancelled is never answered.
 * The answer to command 5 is delayed to give the agent's keepalives
 * something to do.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <cbor.h>

#include "../rdpewa.h"

#define MAX_QUEUE 8

struct job
{
    uint64_t due;
    int is_cmd5;
    uint8_t reply[RDPEWA_MAX_REPLY];
    int len;
};

static EVP_PKEY *g_key;
static uint8_t g_x[32];
static uint8_t g_y[32];

static int g_verbose;
static int g_packed;
static int g_drop_cancelled;
static int g_delay_ms = 600;
static int g_chunk;

static struct rdpewa_request g_req;
static uint8_t g_in[RDPEWA_MAX_REPLY];
static size_t g_in_len;
static struct job g_jobs[MAX_QUEUE];
static int g_njobs;

/*****************************************************************************/
static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/*****************************************************************************/
static void
add_pair(cbor_item_t *map, cbor_item_t *k, cbor_item_t *v)
{
    struct cbor_pair p;

    p.key = k;
    p.value = v;
    if (!cbor_map_add(map, p))
    {
        abort();
    }
    cbor_decref(&k);
    cbor_decref(&v);
}

/*****************************************************************************/
static size_t
put_item(cbor_item_t *item, uint8_t *out, size_t cap)
{
    size_t n = cbor_serialized_size(item);

    if (n == 0 || n > cap || cbor_serialize(item, out, cap) != n)
    {
        abort();
    }
    cbor_decref(&item);
    return n;
}

/*****************************************************************************/
/* One P-256 key for all canned credentials, so that libfido2 can verify
 * what it gets */
static void
init_key(void)
{
    BIGNUM *bx = NULL;
    BIGNUM *by = NULL;

    g_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (g_key == NULL ||
            !EVP_PKEY_get_bn_param(g_key, OSSL_PKEY_PARAM_EC_PUB_X, &bx) ||
            !EVP_PKEY_get_bn_param(g_key, OSSL_PKEY_PARAM_EC_PUB_Y, &by) ||
            BN_bn2binpad(bx, g_x, 32) != 32 ||
            BN_bn2binpad(by, g_y, 32) != 32)
    {
        fprintf(stderr, "fake_client: cannot generate a key\n");
        exit(1);
    }
    BN_free(bx);
    BN_free(by);
}

/*****************************************************************************/
/* ES256 signature (DER) over msg; returns its length */
static size_t
sign_es256(const uint8_t *msg, size_t len, uint8_t *sig, size_t cap)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t n = cap;

    if (ctx == NULL ||
            EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, g_key) != 1 ||
            EVP_DigestSign(ctx, sig, &n, msg, len) != 1)
    {
        fprintf(stderr, "fake_client: signing failed\n");
        exit(1);
    }
    EVP_MD_CTX_free(ctx);
    return n;
}

static int
get_client_data_hash(const uint8_t *req, size_t len, unsigned int key,
                     uint8_t *hash);

/*****************************************************************************/
/* CTAP2 makeCredential response: status 0 + {1: "none", 2: authData,
 * 3: {}}, or with -p {1: "packed", 2: authData, 3: {alg, sig}} (self
 * attestation, verifiable with the public key) */
static size_t
canned_make_credential(const char *rpid, const uint8_t *req, size_t req_len,
                       uint8_t *out, size_t cap)
{
    uint8_t auth[256];
    size_t n = 0;
    size_t i;
    cbor_item_t *m;

    SHA256((const uint8_t *)rpid, strlen(rpid), auth);
    n = 32;
    auth[n++] = 0x41;                  /* UP | AT */
    auth[n++] = 0; auth[n++] = 0; auth[n++] = 0; auth[n++] = 1;
    for (i = 0; i < 16; ++i)
    {
        auth[n++] = 0;                 /* aaguid */
    }
    auth[n++] = 0;
    auth[n++] = 16;                    /* credential id length */
    for (i = 0; i < 16; ++i)
    {
        auth[n++] = (uint8_t)(0xc0 + i);
    }
    /* COSE_Key: {1: 2, 3: -7, -1: 1, -2: x, -3: y} */
    auth[n++] = 0xa5;
    auth[n++] = 0x01; auth[n++] = 0x02;
    auth[n++] = 0x03; auth[n++] = 0x26;
    auth[n++] = 0x20; auth[n++] = 0x01;
    auth[n++] = 0x21; auth[n++] = 0x58; auth[n++] = 0x20;
    memcpy(auth + n, g_x, 32);
    n += 32;
    auth[n++] = 0x22; auth[n++] = 0x58; auth[n++] = 0x20;
    memcpy(auth + n, g_y, 32);
    n += 32;

    if (!g_packed)
    {
        m = cbor_new_definite_map(3);
        add_pair(m, cbor_build_uint8(1), cbor_build_string("none"));
        add_pair(m, cbor_build_uint8(2), cbor_build_bytestring(auth, n));
        add_pair(m, cbor_build_uint8(3), cbor_new_definite_map(0));
    }
    else
    {
        /* packed self attestation: sign authData || clientDataHash */
        uint8_t tbs[256 + 32];
        uint8_t sig[128];
        size_t sig_len;
        cbor_item_t *stmt = cbor_new_definite_map(2);

        memcpy(tbs, auth, n);
        if (get_client_data_hash(req, req_len, 1, tbs + n) != 0)
        {
            memset(tbs + n, 0, 32);
        }
        sig_len = sign_es256(tbs, n + 32, sig, sizeof(sig));
        add_pair(stmt, cbor_build_string("alg"), cbor_build_negint8(6));
        add_pair(stmt, cbor_build_string("sig"),
                 cbor_build_bytestring(sig, sig_len));
        m = cbor_new_definite_map(3);
        add_pair(m, cbor_build_uint8(1), cbor_build_string("packed"));
        add_pair(m, cbor_build_uint8(2), cbor_build_bytestring(auth, n));
        add_pair(m, cbor_build_uint8(3), stmt);
    }
    out[0] = 0x00;
    return 1 + put_item(m, out + 1, cap - 1);
}

/*****************************************************************************/
/* clientDataHash (key 2) of a CTAP2 getAssertion request, 32 bytes */
static int
get_client_data_hash(const uint8_t *req, size_t len, unsigned int key,
                     uint8_t *hash)
{
    struct cbor_load_result res;
    cbor_item_t *root;
    size_t i;
    int rv = -1;

    root = cbor_load(req + 1, len - 1, &res);
    if (root == NULL || !cbor_isa_map(root))
    {
        goto done;
    }
    for (i = 0; i < cbor_map_size(root); ++i)
    {
        cbor_item_t *k = cbor_map_handle(root)[i].key;
        cbor_item_t *v = cbor_map_handle(root)[i].value;

        if (cbor_isa_uint(k) && cbor_get_int(k) == key &&
                cbor_isa_bytestring(v) && cbor_bytestring_length(v) == 32)
        {
            memcpy(hash, cbor_bytestring_handle(v), 32);
            rv = 0;
        }
    }
done:
    if (root != NULL)
    {
        cbor_decref(&root);
    }
    return rv;
}

/*****************************************************************************/
/* CTAP2 getAssertion response: status 0 + {1: {id, type}, 2: authData,
 * 3: signature}, signed with the key of the canned credential */
static size_t
canned_get_assertion(const char *rpid, const uint8_t *req, size_t req_len,
                     uint8_t *out, size_t cap)
{
    uint8_t signed_data[37 + 32];
    uint8_t cred_id[16];
    uint8_t sig[128];
    size_t sig_len;
    cbor_item_t *m;
    cbor_item_t *cred;
    size_t i;

    SHA256((const uint8_t *)rpid, strlen(rpid), signed_data);
    signed_data[32] = 0x01;            /* UP */
    signed_data[33] = 0; signed_data[34] = 0; signed_data[35] = 0;
    signed_data[36] = 2;
    if (get_client_data_hash(req, req_len, 2, signed_data + 37) != 0)
    {
        memset(signed_data + 37, 0, 32);
    }
    for (i = 0; i < sizeof(cred_id); ++i)
    {
        cred_id[i] = (uint8_t)(0xc0 + i);
    }
    sig_len = sign_es256(signed_data, sizeof(signed_data), sig, sizeof(sig));

    cred = cbor_new_definite_map(2);
    add_pair(cred, cbor_build_string("id"),
             cbor_build_bytestring(cred_id, sizeof(cred_id)));
    add_pair(cred, cbor_build_string("type"),
             cbor_build_string("public-key"));
    m = cbor_new_definite_map(3);
    add_pair(m, cbor_build_uint8(1), cred);
    add_pair(m, cbor_build_uint8(2), cbor_build_bytestring(signed_data, 37));
    add_pair(m, cbor_build_uint8(3), cbor_build_bytestring(sig, sig_len));
    out[0] = 0x00;
    return 1 + put_item(m, out + 1, cap - 1);
}

/*****************************************************************************/
static void
queue_job(uint64_t due, const uint8_t *reply, int len, int is_cmd5)
{
    struct job *j;

    if (g_njobs >= MAX_QUEUE || len < 0 || len > (int)sizeof(j->reply))
    {
        fprintf(stderr, "fake_client: queue full, dropping a reply\n");
        return;
    }
    j = &g_jobs[g_njobs++];
    j->due = due;
    j->is_cmd5 = is_cmd5;
    j->len = len;
    memcpy(j->reply, reply, (size_t)len);
}

/*****************************************************************************/
static void
handle_request(const uint8_t *data, size_t len, uint64_t now)
{
    uint8_t ctap[CTAPHID_MAX_MSG];
    uint8_t reply[RDPEWA_MAX_REPLY];
    int n;
    size_t cn;

    if (rdpewa_decode_request(data, len, &g_req) != 0)
    {
        fprintf(stderr, "fake_client: undecodable request (%zu bytes)\n", len);
        return;
    }
    if (g_verbose)
    {
        fprintf(stderr, "fake_client: command %u flags 0x%x timeout %u "
                "request %zu bytes rpId '%s'\n", (unsigned int)g_req.command,
                (unsigned int)g_req.flags, (unsigned int)g_req.timeout,
                g_req.request_len, g_req.has_rpid ? g_req.rpid : "");
    }
    switch (g_req.command)
    {
        case RDPEWA_CMD_API_VERSION:
            memset(reply, 0, 8);
            reply[4] = 4;
            queue_job(now, reply, 8, 0);
            break;

        case RDPEWA_CMD_CANCEL:
            memset(reply, 0, 4);
            if (g_drop_cancelled)
            {
                /* never answer the cancelled command 5 */
                int k;

                for (k = 0; k < g_njobs;)
                {
                    if (g_jobs[k].is_cmd5)
                    {
                        g_jobs[k] = g_jobs[--g_njobs];
                    }
                    else
                    {
                        ++k;
                    }
                }
            }
            queue_job(now, reply, 4, 0);
            break;

        case RDPEWA_CMD_WEBAUTHN:
            if (g_req.request_len < 1 || !g_req.has_rpid)
            {
                static const uint8_t bad = 0x01;

                n = rdpewa_encode_reply_webauthn(RDPEWA_E_FAIL, &bad, 1,
                                                 reply, sizeof(reply));
            }
            else
            {
                if (g_req.request[0] == RDPEWA_CTAP_MAKE_CREDENTIAL)
                {
                    cn = canned_make_credential(g_req.rpid, g_req.request,
                                                g_req.request_len, ctap,
                                                sizeof(ctap));
                }
                else if (g_req.request[0] == RDPEWA_CTAP_GET_ASSERTION)
                {
                    cn = canned_get_assertion(g_req.rpid, g_req.request,
                                              g_req.request_len, ctap,
                                              sizeof(ctap));
                }
                else
                {
                    ctap[0] = 0x01;
                    cn = 1;
                }
                n = rdpewa_encode_reply_webauthn(RDPEWA_S_OK, ctap, cn,
                                                 reply, sizeof(reply));
            }
            if (n > 0)
            {
                queue_job(now + (uint64_t)g_delay_ms, reply, n, 1);
            }
            break;

        default:
            memset(reply, 0, 4);
            reply[0] = 0x01; /* E_NOTIMPL = 0x80004001 */
            reply[1] = 0x40;
            reply[2] = 0x00;
            reply[3] = 0x80;
            queue_job(now, reply, 4, 0);
            break;
    }
}

/*****************************************************************************/
static int
send_all(int fd, const uint8_t *p, size_t len)
{
    size_t off = 0;

    while (off < len)
    {
        size_t n = len - off;
        ssize_t w;

        if (g_chunk > 0 && n > (size_t)g_chunk)
        {
            n = (size_t)g_chunk;
        }
        w = send(fd, p + off, n, MSG_NOSIGNAL);
        if (w < 0)
        {
            if (errno == EAGAIN || errno == EINTR)
            {
                usleep(1000);
                continue;
            }
            return -1;
        }
        off += (size_t)w;
        if (g_chunk > 0)
        {
            usleep(2000);
        }
    }
    return 0;
}

/*****************************************************************************/
static void
serve(int fd)
{
    g_in_len = 0;
    g_njobs = 0;
    for (;;)
    {
        struct pollfd pfd;
        uint64_t now = now_ms();
        int timeout = -1;
        int i;
        ssize_t n;

        for (i = 0; i < g_njobs; ++i)
        {
            int t = g_jobs[i].due <= now ? 0 : (int)(g_jobs[i].due - now);

            if (timeout < 0 || t < timeout)
            {
                timeout = t;
            }
        }
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, timeout) < 0 && errno != EINTR)
        {
            return;
        }
        now = now_ms();
        if (pfd.revents & (POLLIN | POLLHUP))
        {
            n = recv(fd, g_in + g_in_len, sizeof(g_in) - g_in_len, 0);
            if (n <= 0)
            {
                if (g_verbose)
                {
                    fprintf(stderr, "fake_client: agent went away\n");
                }
                return;
            }
            g_in_len += (size_t)n;
            for (;;)
            {
                int il = rdpewa_cbor_item_len(g_in, g_in_len);

                if (il == 0)
                {
                    break;
                }
                if (il < 0)
                {
                    fprintf(stderr, "fake_client: garbage from the agent\n");
                    return;
                }
                handle_request(g_in, (size_t)il, now);
                memmove(g_in, g_in + il, g_in_len - (size_t)il);
                g_in_len -= (size_t)il;
            }
        }
        for (i = 0; i < g_njobs;)
        {
            if (g_jobs[i].due <= now)
            {
                if (send_all(fd, g_jobs[i].reply, (size_t)g_jobs[i].len) != 0)
                {
                    return;
                }
                g_jobs[i] = g_jobs[--g_njobs];
            }
            else
            {
                ++i;
            }
        }
    }
}

/*****************************************************************************/
int
main(int argc, char **argv)
{
    struct sockaddr_un sa;
    int lfd;
    int ch;

    while ((ch = getopt(argc, argv, "vpNd:c:")) != -1)
    {
        switch (ch)
        {
            case 'v':
                g_verbose = 1;
                break;
            case 'p':
                g_packed = 1;
                break;
            case 'N':
                g_drop_cancelled = 1;
                break;
            case 'd':
                g_delay_ms = atoi(optarg);
                break;
            case 'c':
                g_chunk = atoi(optarg);
                break;
            default:
                fprintf(stderr, "usage: fake_client [-vpN] [-d delay_ms] "
                        "[-c chunk_bytes] socket-path\n");
                return 2;
        }
    }
    if (optind + 1 != argc || strlen(argv[optind]) >= sizeof(sa.sun_path))
    {
        fprintf(stderr, "usage: fake_client [-vpN] [-d delay_ms] "
                "[-c chunk_bytes] socket-path\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    init_key();
    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0)
    {
        perror("socket");
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, argv[optind]);
    unlink(sa.sun_path);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
            listen(lfd, 1) < 0)
    {
        perror("bind/listen");
        return 1;
    }
    chmod(sa.sun_path, 0666);
    for (;;)
    {
        int fd = accept(lfd, NULL, NULL);

        if (fd < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            perror("accept");
            return 1;
        }
        if (g_verbose)
        {
            fprintf(stderr, "fake_client: agent connected\n");
        }
        fcntl(fd, F_SETFL, O_NONBLOCK);
        serve(fd);
        close(fd);
    }
}
