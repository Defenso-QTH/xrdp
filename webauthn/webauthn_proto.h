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
 * @file webauthn_proto.h
 * @brief Socket protocol between xrdp-webauthnd (root, cuse) and the
 *        per-session xrdp-webauthn agent.
 *
 * SOCK_SEQPACKET unix socket. Every message is exactly one packet and the
 * first byte is the message type. All sizes are fixed; any other size or an
 * unknown / unexpected type is a protocol error and the receiver must close
 * the connection.
 *
 * Lifecycle: the agent connects, the daemon creates the device for the peer
 * uid and sends HELLO. When the connection is closed by either side the
 * daemon destroys the device.
 */

#ifndef WEBAUTHN_PROTO_H
#define WEBAUTHN_PROTO_H

#include <stdint.h>

#define WA_PROTO_VERSION 1
#define WA_REPORT_SIZE 64
#ifndef WA_DEFAULT_SOCKET
#define WA_DEFAULT_SOCKET "/var/run/xrdp/webauthn.sock"
#endif

enum
{
    /* daemon -> agent, once, after the device exists */
    WA_MSG_HELLO = 1,
    /* agent -> daemon: report to be read by the device user */
    WA_MSG_INPUT = 2,
    /* daemon -> agent: report written by the device user */
    WA_MSG_OUTPUT = 3,
    /* daemon -> agent: device opened by a process */
    WA_MSG_OPENED = 4,
    /* daemon -> agent: device closed by a process */
    WA_MSG_CLOSED = 5
};

#pragma pack(push, 1)

struct wa_msg_hello
{
    uint8_t type;
    uint8_t version;
    /* NUL terminated device name below /dev, e.g. "uhid63" */
    char devname[32];
};

struct wa_msg_report
{
    uint8_t type;
    uint8_t data[WA_REPORT_SIZE];
};

struct wa_msg_event
{
    uint8_t type;
};

#pragma pack(pop)

_Static_assert(sizeof(struct wa_msg_hello) == 34, "wa_msg_hello size");
_Static_assert(sizeof(struct wa_msg_report) == 65, "wa_msg_report size");
_Static_assert(sizeof(struct wa_msg_event) == 1, "wa_msg_event size");

#endif /* WEBAUTHN_PROTO_H */
