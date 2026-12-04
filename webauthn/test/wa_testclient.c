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

/**
 * @file wa_testclient.c
 * @brief Test stand-in for the xrdp-webauthn agent: connects to
 *        xrdp-webauthnd, prints the HELLO and acts as a trivial CTAPHID
 *        authenticator (INIT and CBOR getInfo only, everything else is
 *        answered with ERR_INVALID_CMD).
 *
 * usage: wa_testclient [-s socket]
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../webauthn_proto.h"

#define CID_BROADCAST 0xffffffffU
#define CMD_INIT 0x86
#define CMD_CBOR 0x90
#define CMD_ERROR 0xbf
#define ERR_INVALID_CMD 0x01

static int g_fd;
static uint32_t g_next_cid = 0x01020300;

/* {1: ["FIDO_2_0"], 3: h'00 * 16'} */
static const uint8_t g_getinfo[] =
{
    0x00,                   /* CTAP2_OK */
    0xa2,                   /* map(2) */
    0x01, 0x81, 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '0',
    0x03, 0x50,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

/*****************************************************************************/
static void
put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

/*****************************************************************************/
static uint32_t
get_be32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | p[3];
}

/*****************************************************************************/
/* send one CTAPHID message of at most 57 bytes (one initialisation packet) */
static int
send_hid(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len)
{
    struct wa_msg_report msg;

    if (len > WA_REPORT_SIZE - 7)
    {
        return -1;
    }
    memset(&msg, 0, sizeof(msg));
    msg.type = WA_MSG_INPUT;
    put_be32(msg.data, cid);
    msg.data[4] = cmd;
    msg.data[5] = (uint8_t) (len >> 8);
    msg.data[6] = (uint8_t) len;
    memcpy(msg.data + 7, data, len);
    if (send(g_fd, &msg, sizeof(msg), MSG_EOR) != (ssize_t) sizeof(msg))
    {
        perror("send");
        return -1;
    }
    return 0;
}

/*****************************************************************************/
static int
handle_output(const uint8_t *r)
{
    uint8_t out[17];
    uint32_t cid;
    uint32_t ncid;
    uint8_t cmd;
    unsigned int len;
    uint8_t err;

    cid = get_be32(r);
    cmd = r[4];
    len = ((unsigned int) r[5] << 8) | r[6];
    printf("OUTPUT cid %08x cmd %02x len %u\n", (unsigned int) cid,
           (unsigned int) cmd, len);
    if (cmd == CMD_INIT && len == 8)
    {
        ncid = (cid == CID_BROADCAST) ? ++g_next_cid : cid;
        memcpy(out, r + 7, 8);
        put_be32(out + 8, ncid);
        out[12] = 2;        /* CTAPHID protocol version */
        out[13] = 1;        /* device version major */
        out[14] = 0;        /* minor */
        out[15] = 0;        /* build */
        out[16] = 0x0c;     /* CBOR | NMSG */
        return send_hid(cid, CMD_INIT, out, sizeof(out));
    }
    if (cmd == CMD_CBOR && len == 1 && r[7] == 0x04 &&
            cid != CID_BROADCAST && cid != 0)
    {
        return send_hid(cid, CMD_CBOR, g_getinfo, sizeof(g_getinfo));
    }
    err = ERR_INVALID_CMD;
    return send_hid(cid, CMD_ERROR, &err, 1);
}

/*****************************************************************************/
int
main(int argc, char **argv)
{
    struct sockaddr_un sa;
    struct wa_msg_hello hello;
    struct wa_msg_report rep;
    const char *path;
    uint8_t buf[256];
    ssize_t n;
    int ch;

    path = WA_DEFAULT_SOCKET;
    while ((ch = getopt(argc, argv, "s:")) != -1)
    {
        if (ch != 's')
        {
            fprintf(stderr, "usage: wa_testclient [-s socket]\n");
            return 2;
        }
        path = optarg;
    }
    g_fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (g_fd < 0)
    {
        perror("socket");
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path))
    {
        fprintf(stderr, "path too long\n");
        return 1;
    }
    strcpy(sa.sun_path, path);
    if (connect(g_fd, (struct sockaddr *) &sa, sizeof(sa)) != 0)
    {
        perror("connect");
        return 1;
    }
    n = recv(g_fd, &hello, sizeof(hello), 0);
    if (n != (ssize_t) sizeof(hello) || hello.type != WA_MSG_HELLO ||
            hello.devname[sizeof(hello.devname) - 1] != '\0')
    {
        fprintf(stderr, "no valid HELLO (n=%d)\n", (int) n);
        return 1;
    }
    printf("HELLO version %d devname %s\n", (int) hello.version,
           hello.devname);
    fflush(stdout);
    for (;;)
    {
        n = recv(g_fd, buf, sizeof(buf), 0);
        if (n <= 0)
        {
            printf("connection closed (%d)\n", (int) n);
            return 0;
        }
        if (n == (ssize_t) sizeof(struct wa_msg_event) &&
                (buf[0] == WA_MSG_OPENED || buf[0] == WA_MSG_CLOSED))
        {
            printf("%s\n", buf[0] == WA_MSG_OPENED ? "OPENED" : "CLOSED");
        }
        else if (n == (ssize_t) sizeof(rep) && buf[0] == WA_MSG_OUTPUT)
        {
            memcpy(&rep, buf, sizeof(rep));
            if (handle_output(rep.data) != 0)
            {
                return 1;
            }
        }
        else
        {
            fprintf(stderr, "bad message (len %d type %d)\n", (int) n,
                    (int) buf[0]);
            return 1;
        }
        fflush(stdout);
    }
}
