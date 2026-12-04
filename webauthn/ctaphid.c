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

#if defined(HAVE_CONFIG_H)
#include "config_ac.h"
#endif

#include <string.h>

#include "ctaphid.h"

#define PROTOCOL_VERSION 2
#define DEVICE_VERSION_MAJOR 1
#define DEVICE_VERSION_MINOR 0
#define DEVICE_VERSION_BUILD 0

/*****************************************************************************/
static uint32_t
get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/*****************************************************************************/
static void
put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/*****************************************************************************/
/* Returns the number of reports needed to carry len bytes */
static unsigned int
reports_needed(size_t len)
{
    unsigned int n = 1;

    if (len > CTAPHID_INIT_DATA)
    {
        n += (unsigned int)((len - CTAPHID_INIT_DATA + CTAPHID_CONT_DATA - 1) /
                            CTAPHID_CONT_DATA);
    }
    return n;
}

/*****************************************************************************/
/* Fragment a message into the transmit queue. Returns 0 or -1 if full. */
static int
tx_push(struct ctaphid *c, uint32_t cid, uint8_t cmd,
        const uint8_t *data, size_t len)
{
    size_t off = 0;
    size_t n;
    unsigned int seq = 0;
    uint8_t *r;

    if (len > CTAPHID_MAX_MSG ||
            c->tx_count + reports_needed(len) > CTAPHID_TXQ_SIZE)
    {
        return -1;
    }

    r = c->txq[(c->tx_head + c->tx_count) % CTAPHID_TXQ_SIZE];
    c->tx_count++;
    memset(r, 0, CTAPHID_REPORT_SIZE);
    put_be32(r, cid);
    r[4] = (uint8_t)(0x80 | cmd);
    r[5] = (uint8_t)(len >> 8);
    r[6] = (uint8_t)len;
    n = len < CTAPHID_INIT_DATA ? len : CTAPHID_INIT_DATA;
    if (n > 0)
    {
        memcpy(r + 7, data, n);
    }
    off = n;

    while (off < len)
    {
        r = c->txq[(c->tx_head + c->tx_count) % CTAPHID_TXQ_SIZE];
        c->tx_count++;
        memset(r, 0, CTAPHID_REPORT_SIZE);
        put_be32(r, cid);
        r[4] = (uint8_t)seq++;
        n = len - off;
        if (n > CTAPHID_CONT_DATA)
        {
            n = CTAPHID_CONT_DATA;
        }
        memcpy(r + 5, data + off, n);
        off += n;
    }
    return 0;
}

/*****************************************************************************/
static void
tx_error(struct ctaphid *c, uint32_t cid, uint8_t code)
{
    tx_push(c, cid, CTAPHID_CMD_ERROR, &code, 1);
}

/*****************************************************************************/
static int
cid_allocated(const struct ctaphid *c, uint32_t cid)
{
    unsigned int i;

    for (i = 0; i < CTAPHID_NUM_CIDS; ++i)
    {
        if (c->cids[i] == cid)
        {
            return 1;
        }
    }
    return 0;
}

/*****************************************************************************/
static uint32_t
cid_allocate(struct ctaphid *c)
{
    uint32_t cid;

    do
    {
        cid = c->cid_counter++;
    }
    while (cid == 0 || cid == CTAPHID_BROADCAST_CID || cid_allocated(c, cid));

    c->cids[c->cid_next_slot] = cid;
    c->cid_next_slot = (c->cid_next_slot + 1) % CTAPHID_NUM_CIDS;
    return cid;
}

/*****************************************************************************/
void
ctaphid_init(struct ctaphid *c, uint32_t seed)
{
    memset(c, 0, sizeof(*c));
    c->cid_counter = seed;
}

/*****************************************************************************/
void
ctaphid_reset(struct ctaphid *c)
{
    c->state = CTAPHID_ST_IDLE;
    c->tx_head = 0;
    c->tx_count = 0;
}

/*****************************************************************************/
static void
send_init_response(struct ctaphid *c, uint32_t reply_cid, const uint8_t *nonce,
                   uint32_t new_cid)
{
    uint8_t d[17];

    memcpy(d, nonce, 8);
    put_be32(d + 8, new_cid);
    d[12] = PROTOCOL_VERSION;
    d[13] = DEVICE_VERSION_MAJOR;
    d[14] = DEVICE_VERSION_MINOR;
    d[15] = DEVICE_VERSION_BUILD;
    d[16] = CTAPHID_CAPFLAG_CBOR | CTAPHID_CAPFLAG_NMSG;
    tx_push(c, reply_cid, CTAPHID_CMD_INIT, d, sizeof(d));
}

/*****************************************************************************/
/* A complete message is in c->buf */
static enum ctaphid_event
message_complete(struct ctaphid *c, uint64_t now_ms)
{
    switch (c->cmd)
    {
        case CTAPHID_CMD_PING:
            tx_push(c, c->cid, CTAPHID_CMD_PING, c->buf, c->bcnt);
            c->state = CTAPHID_ST_IDLE;
            break;

        case CTAPHID_CMD_INIT:
            /* unicast resync, the channel keeps its id */
            send_init_response(c, c->cid, c->buf, c->cid);
            c->state = CTAPHID_ST_IDLE;
            break;

        case CTAPHID_CMD_CBOR:
            c->state = CTAPHID_ST_PENDING;
            c->next_keepalive = now_ms + CTAPHID_KEEPALIVE_MS;
            return CTAPHID_EV_CBOR;

        default:
            c->state = CTAPHID_ST_IDLE;
            break;
    }
    return CTAPHID_EV_NONE;
}

/*****************************************************************************/
enum ctaphid_event
ctaphid_input(struct ctaphid *c, const uint8_t *report, uint64_t now_ms)
{
    uint32_t cid;
    uint8_t cmd;
    uint16_t bcnt;
    size_t n;
    enum ctaphid_event ev = CTAPHID_EV_NONE;

    ctaphid_tick(c, now_ms);

    cid = get_be32(report);
    if (cid == 0)
    {
        tx_error(c, cid, CTAPHID_ERR_INVALID_CHANNEL);
        return CTAPHID_EV_NONE;
    }

    if ((report[4] & 0x80) == 0)
    {
        /* continuation packet */
        if (c->state != CTAPHID_ST_RX || cid != c->cid)
        {
            return CTAPHID_EV_NONE;
        }
        if (report[4] != c->seq)
        {
            tx_error(c, cid, CTAPHID_ERR_INVALID_SEQ);
            c->state = CTAPHID_ST_IDLE;
            return CTAPHID_EV_NONE;
        }
        c->seq++;
        n = (size_t)(c->bcnt - c->got);
        if (n > CTAPHID_CONT_DATA)
        {
            n = CTAPHID_CONT_DATA;
        }
        memcpy(c->buf + c->got, report + 5, n);
        c->got = (uint16_t)(c->got + n);
        c->rx_deadline = now_ms + CTAPHID_RX_TIMEOUT_MS;
        if (c->got == c->bcnt)
        {
            return message_complete(c, now_ms);
        }
        return CTAPHID_EV_NONE;
    }

    /* initialization packet */
    cmd = report[4] & 0x7f;
    bcnt = (uint16_t)(((uint16_t)report[5] << 8) | report[6]);

    if (cid == CTAPHID_BROADCAST_CID)
    {
        /* channel allocation is allowed whatever the state */
        if (cmd != CTAPHID_CMD_INIT)
        {
            tx_error(c, cid, CTAPHID_ERR_INVALID_CHANNEL);
        }
        else if (bcnt != 8)
        {
            tx_error(c, cid, CTAPHID_ERR_INVALID_LEN);
        }
        else
        {
            send_init_response(c, cid, report + 7, cid_allocate(c));
        }
        return CTAPHID_EV_NONE;
    }

    if (!cid_allocated(c, cid))
    {
        tx_error(c, cid, CTAPHID_ERR_INVALID_CHANNEL);
        return CTAPHID_EV_NONE;
    }

    if (c->state != CTAPHID_ST_IDLE)
    {
        if (cid != c->cid)
        {
            tx_error(c, cid, CTAPHID_ERR_CHANNEL_BUSY);
            return CTAPHID_EV_NONE;
        }
        if (c->state == CTAPHID_ST_PENDING)
        {
            if (cmd == CTAPHID_CMD_CANCEL)
            {
                /* the caller answers with ctaphid_respond */
                return bcnt == 0 ? CTAPHID_EV_CANCEL : CTAPHID_EV_NONE;
            }
            if (cmd != CTAPHID_CMD_INIT)
            {
                tx_error(c, cid, CTAPHID_ERR_CHANNEL_BUSY);
                return CTAPHID_EV_NONE;
            }
            /* resync: the request is abandoned, tell the caller */
            ev = CTAPHID_EV_CANCEL;
        }
        else if (cmd != CTAPHID_CMD_INIT)
        {
            /* init packet where a continuation was expected */
            tx_error(c, cid, CTAPHID_ERR_INVALID_SEQ);
            c->state = CTAPHID_ST_IDLE;
            return CTAPHID_EV_NONE;
        }
        c->state = CTAPHID_ST_IDLE;
    }

    switch (cmd)
    {
        case CTAPHID_CMD_PING:
            break;

        case CTAPHID_CMD_INIT:
            if (bcnt != 8)
            {
                tx_error(c, cid, CTAPHID_ERR_INVALID_LEN);
                return ev;
            }
            break;

        case CTAPHID_CMD_CBOR:
            if (bcnt < 1)
            {
                tx_error(c, cid, CTAPHID_ERR_INVALID_LEN);
                return ev;
            }
            break;

        case CTAPHID_CMD_CANCEL:
            /* nothing to cancel */
            return ev;

        default:
            /* MSG, LOCK, WINK and unknown commands */
            tx_error(c, cid, CTAPHID_ERR_INVALID_CMD);
            return ev;
    }

    if (bcnt > CTAPHID_MAX_MSG)
    {
        tx_error(c, cid, CTAPHID_ERR_INVALID_LEN);
        return ev;
    }

    c->state = CTAPHID_ST_RX;
    c->cid = cid;
    c->cmd = cmd;
    c->bcnt = bcnt;
    c->seq = 0;
    n = bcnt < CTAPHID_INIT_DATA ? bcnt : CTAPHID_INIT_DATA;
    memcpy(c->buf, report + 7, n);
    c->got = (uint16_t)n;
    c->rx_deadline = now_ms + CTAPHID_RX_TIMEOUT_MS;
    if (c->got == c->bcnt)
    {
        if (ev == CTAPHID_EV_CANCEL)
        {
            /* the caller learns about the cancel first, the new message
             * is delivered on its next event; only a CBOR request would
             * be lost, which the host has to retry */
            message_complete(c, now_ms);
            if (c->state == CTAPHID_ST_PENDING)
            {
                c->state = CTAPHID_ST_IDLE;
                tx_error(c, cid, CTAPHID_ERR_CHANNEL_BUSY);
            }
            return ev;
        }
        return message_complete(c, now_ms);
    }
    return ev;
}

/*****************************************************************************/
void
ctaphid_tick(struct ctaphid *c, uint64_t now_ms)
{
    if (c->state == CTAPHID_ST_RX && now_ms >= c->rx_deadline)
    {
        tx_error(c, c->cid, CTAPHID_ERR_MSG_TIMEOUT);
        c->state = CTAPHID_ST_IDLE;
    }
    else if (c->state == CTAPHID_ST_PENDING && now_ms >= c->next_keepalive)
    {
        uint8_t st = CTAPHID_KEEPALIVE_UPNEEDED;

        tx_push(c, c->cid, CTAPHID_CMD_KEEPALIVE, &st, 1);
        c->next_keepalive = now_ms + CTAPHID_KEEPALIVE_MS;
    }
}

/*****************************************************************************/
int
ctaphid_timeout_ms(const struct ctaphid *c, uint64_t now_ms)
{
    uint64_t t;

    if (c->state == CTAPHID_ST_RX)
    {
        t = c->rx_deadline;
    }
    else if (c->state == CTAPHID_ST_PENDING)
    {
        t = c->next_keepalive;
    }
    else
    {
        return -1;
    }
    return t <= now_ms ? 0 : (int)(t - now_ms);
}

/*****************************************************************************/
const uint8_t *
ctaphid_request(const struct ctaphid *c, size_t *len)
{
    if (c->state != CTAPHID_ST_PENDING)
    {
        *len = 0;
        return NULL;
    }
    *len = c->bcnt;
    return c->buf;
}

/*****************************************************************************/
uint32_t
ctaphid_request_cid(const struct ctaphid *c)
{
    return c->cid;
}

/*****************************************************************************/
int
ctaphid_is_pending(const struct ctaphid *c)
{
    return c->state == CTAPHID_ST_PENDING;
}

/*****************************************************************************/
int
ctaphid_respond(struct ctaphid *c, const uint8_t *data, size_t len)
{
    int rv;

    if (c->state != CTAPHID_ST_PENDING || len > CTAPHID_MAX_MSG)
    {
        return -1;
    }
    c->state = CTAPHID_ST_IDLE;
    rv = tx_push(c, c->cid, CTAPHID_CMD_CBOR, data, len);
    if (rv != 0)
    {
        tx_error(c, c->cid, CTAPHID_ERR_OTHER);
    }
    return rv;
}

/*****************************************************************************/
void
ctaphid_abort(struct ctaphid *c)
{
    if (c->state == CTAPHID_ST_PENDING)
    {
        c->state = CTAPHID_ST_IDLE;
    }
}

/*****************************************************************************/
int
ctaphid_pop_report(struct ctaphid *c, uint8_t *report)
{
    if (c->tx_count == 0)
    {
        return 0;
    }
    memcpy(report, c->txq[c->tx_head], CTAPHID_REPORT_SIZE);
    c->tx_head = (c->tx_head + 1) % CTAPHID_TXQ_SIZE;
    c->tx_count--;
    return 1;
}
