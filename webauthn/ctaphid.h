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
 * CTAPHID transport state machine (FIDO CTAP 2.1, section 11.2).
 *
 * Pure: no I/O, no clock reads. The caller feeds 64-byte reports from the
 * device and a millisecond clock, and collects 64-byte reports to send back
 * and events ("CBOR request ready", "cancel").
 */

#if !defined(CTAPHID_H)
#define CTAPHID_H

#include <stddef.h>
#include <stdint.h>

#define CTAPHID_REPORT_SIZE 64
#define CTAPHID_INIT_DATA 57
#define CTAPHID_CONT_DATA 59
#define CTAPHID_MAX_MSG 7609
#define CTAPHID_BROADCAST_CID 0xffffffffu

#define CTAPHID_CMD_PING 0x01
#define CTAPHID_CMD_MSG 0x03
#define CTAPHID_CMD_LOCK 0x04
#define CTAPHID_CMD_INIT 0x06
#define CTAPHID_CMD_WINK 0x08
#define CTAPHID_CMD_CBOR 0x10
#define CTAPHID_CMD_CANCEL 0x11
#define CTAPHID_CMD_KEEPALIVE 0x3b
#define CTAPHID_CMD_ERROR 0x3f

#define CTAPHID_ERR_INVALID_CMD 0x01
#define CTAPHID_ERR_INVALID_PAR 0x02
#define CTAPHID_ERR_INVALID_LEN 0x03
#define CTAPHID_ERR_INVALID_SEQ 0x04
#define CTAPHID_ERR_MSG_TIMEOUT 0x05
#define CTAPHID_ERR_CHANNEL_BUSY 0x06
#define CTAPHID_ERR_INVALID_CHANNEL 0x0b
#define CTAPHID_ERR_OTHER 0x7f

#define CTAPHID_KEEPALIVE_UPNEEDED 2

/* capability bits in the INIT response */
#define CTAPHID_CAPFLAG_WINK 0x01
#define CTAPHID_CAPFLAG_CBOR 0x04
#define CTAPHID_CAPFLAG_NMSG 0x08

#define CTAPHID_RX_TIMEOUT_MS 500
#define CTAPHID_KEEPALIVE_MS 100

#define CTAPHID_NUM_CIDS 16
#define CTAPHID_TXQ_SIZE 256 /* reports; a maximal message needs 134 */

enum ctaphid_event
{
    CTAPHID_EV_NONE = 0,
    CTAPHID_EV_CBOR,   /* a CBOR request is ready, see ctaphid_request() */
    CTAPHID_EV_CANCEL  /* CANCEL received for the pending request */
};

enum ctaphid_state
{
    CTAPHID_ST_IDLE = 0,
    CTAPHID_ST_RX,      /* assembling a message */
    CTAPHID_ST_PENDING  /* request delivered, waiting for ctaphid_respond */
};

struct ctaphid
{
    enum ctaphid_state state;
    uint32_t cid;           /* channel of the message in progress */
    uint8_t cmd;
    uint16_t bcnt;
    uint16_t got;
    uint8_t seq;
    uint64_t rx_deadline;
    uint64_t next_keepalive;
    uint8_t buf[CTAPHID_MAX_MSG];

    uint32_t cids[CTAPHID_NUM_CIDS]; /* allocated channels, 0 = free */
    unsigned int cid_next_slot;
    uint32_t cid_counter;

    uint8_t txq[CTAPHID_TXQ_SIZE][CTAPHID_REPORT_SIZE];
    unsigned int tx_head;
    unsigned int tx_count;
};

/* seed only influences the channel ids handed out */
void
ctaphid_init(struct ctaphid *c, uint32_t seed);

/* drop any transaction in progress and queued output; keep channel ids */
void
ctaphid_reset(struct ctaphid *c);

/* feed one report from the host */
enum ctaphid_event
ctaphid_input(struct ctaphid *c, const uint8_t *report, uint64_t now_ms);

/* timeouts and keepalives; call when the timer from ctaphid_timeout_ms fires */
void
ctaphid_tick(struct ctaphid *c, uint64_t now_ms);

/* ms until ctaphid_tick has work, -1 for never */
int
ctaphid_timeout_ms(const struct ctaphid *c, uint64_t now_ms);

/* the pending CBOR request: first byte is the CTAP command */
const uint8_t *
ctaphid_request(const struct ctaphid *c, size_t *len);

/* channel of the pending request */
uint32_t
ctaphid_request_cid(const struct ctaphid *c);

int
ctaphid_is_pending(const struct ctaphid *c);

/* answer the pending CBOR request. data = CTAP status byte + CTAP CBOR.
 * Returns 0, or -1 if nothing is pending or data is too long. */
int
ctaphid_respond(struct ctaphid *c, const uint8_t *data, size_t len);

/* forget the pending request without answering */
void
ctaphid_abort(struct ctaphid *c);

/* next report to send to the host; 1 if one was copied, 0 if none */
int
ctaphid_pop_report(struct ctaphid *c, uint8_t *report);

#endif
