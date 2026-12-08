/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#ifndef CONTAINERS_H
#define CONTAINERS_H

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#if defined(__linux__)
#include <linux/wireguard.h>
#elif defined(__OpenBSD__)
#include <net/if_wg.h>
#endif

#ifndef WG_KEY_LEN
#define WG_KEY_LEN 32
#endif

#ifndef MAX_AWG_STRING_LEN
#define MAX_AWG_STRING_LEN 5 * 1024
#endif

/* Cross platform __kernel_timespec */
struct timespec64 {
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct wgallowedip {
	uint16_t family;
	union {
		struct in_addr ip4;
		struct in6_addr ip6;
	};
	uint8_t cidr;
	struct wgallowedip *next_allowedip;
};

#define WG_LOSS_HISTORY_SIZE 16

#define WG_WEIGHT_DEFAULT 1.0
#define WG_WEIGHT_FLOOR   0.01
#define WG_WEIGHT_MAX     1.0

struct wgendpoint {
	struct sockaddr_storage addr;
	uint32_t state;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	int64_t rtt_nanos; /* last RTT from statistics response (0 = not yet measured) */
	struct timespec64 last_received_time;
	/* Packet loss per 1000 (from UAPI endpoint_loss_history, endpoint_peer_loss_history) */
	uint16_t loss_history[WG_LOSS_HISTORY_SIZE];
	uint16_t peer_loss_history[WG_LOSS_HISTORY_SIZE];
	size_t loss_history_len;
	size_t peer_loss_history_len;
	/* Local bind port for this endpoint (from IPC Get endpointN=host:port:bindPort; 0 = not set) */
	uint16_t bind_port;
	/* Peer's bind port from its stats requests (UAPI endpoint_remote_bind_portN); responders only, 0 = unknown */
	uint16_t remote_bind_port;
	bool is_initiator; /* true = configured outbound endpoint, false = learned from incoming packets */
	uint16_t tx_rank;  /* 0 = not selected for TX, 1 = primary, 2 = secondary, etc. */
	uint16_t avg_loss; /* average loss per 1000 (from UAPI endpoint_avg_loss) */
	uint8_t obf_type;  /* 0 = none (default bwg:high-entropy), 1 = quic */
	char obf_sni[256]; /* pinned SNI for quic obfuscation; empty = random decoy */
	double weight;          /* static selection bias; from UAPI endpoint_weightN */
	double computed_weight; /* throughput-derived weight; from endpoint_computed_weightN */
	bool has_weight;
	bool has_computed_weight;
	bool has_avg_loss; /* true once endpoint_avg_lossN received from GET */
	int64_t min_rtt_nanos;
	uint64_t btlbw_bps;
	uint64_t fast_rate_bps;
	bool has_min_rtt;
	bool has_btlbw;
	bool has_fast_rate;
};

enum {
	WG_EP_STATE_DARK = 0,
	WG_EP_STATE_GREEN = 1,
	WG_EP_STATE_ERROR = 2,
	WG_EP_STATE_BLUE = 3,
	WG_EP_STATE_ORANGE = 4
};

enum {
	WGPEER_REMOVE_ME = 1U << 0,
	WGPEER_REPLACE_ALLOWEDIPS = 1U << 1,
	WGPEER_HAS_PUBLIC_KEY = 1U << 2,
	WGPEER_HAS_PRESHARED_KEY = 1U << 3,
	WGPEER_HAS_PERSISTENT_KEEPALIVE_INTERVAL = 1U << 4,
	WGPEER_HAS_AWG = 1U << 5,
	WGPEER_HAS_CONTROL_ENDPOINT = 1U << 6,
	WGPEER_HAS_ENDPOINT_STRATEGY = 1U << 7,
	WGPEER_HAS_PROBE = 1U << 8,
	WGPEER_HAS_CONTROL_RELAY = 1U << 9,
	WGPEER_HAS_THROUGHPUT_WEIGHTING = 1U << 10
};

struct wgpeer {
	uint32_t flags;

	uint8_t public_key[WG_KEY_LEN];
	uint8_t preshared_key[WG_KEY_LEN];

	union {
		struct sockaddr addr;
		struct sockaddr_in addr4;
		struct sockaddr_in6 addr6;
	} endpoint;

	/* Control endpoint for dual-port mode (handshake packets) */
	union {
		struct sockaddr addr;
		struct sockaddr_in addr4;
		struct sockaddr_in6 addr6;
	} control_endpoint;

	struct timespec64 last_handshake_time;
	uint64_t rx_bytes, tx_bytes;                       /* Data socket bytes */
	uint64_t control_rx_bytes, control_tx_bytes;       /* Control socket bytes */
	uint16_t persistent_keepalive_interval;
	uint32_t probe_timeout_sec;
	int probe_num_tests;

	bool awg;

	struct wgendpoint *endpoints;
	size_t endpoints_len;
	size_t endpoints_cap;

	char *endpoint_strategy;
	char *selected_endpoint_indices; /* from UAPI GET; comma-separated 1-based indices */

	char *control_relay;        /* comma-separated relay IPs (e.g. "8.8.8.8,1.1.1.1") */
	char *control_relay_active; /* currently active relay IP (runtime, read-only) */
	uint64_t direct_recoveries; /* count of successful direct fallback recoveries (runtime, read-only) */
	bool throughput_weighting;  /* when true, selection uses computed_weight */

	struct wgallowedip *first_allowedip, *last_allowedip;
	struct wgpeer *next_peer;
};

enum {
	WGDEVICE_REPLACE_PEERS = 1U << 0,
	WGDEVICE_HAS_PRIVATE_KEY = 1U << 1,
	WGDEVICE_HAS_PUBLIC_KEY = 1U << 2,
	WGDEVICE_HAS_LISTEN_PORT = 1U << 3,
	WGDEVICE_HAS_FWMARK = 1U << 4,
	WGDEVICE_HAS_JC = 1U << 5,
	WGDEVICE_HAS_JMIN = 1U << 6,
	WGDEVICE_HAS_JMAX = 1U << 7,
	WGDEVICE_HAS_S1 = 1U << 8,
	WGDEVICE_HAS_S2 = 1U << 9,
	WGDEVICE_HAS_H1 = 1U << 10,
	WGDEVICE_HAS_H2 = 1U << 11,
	WGDEVICE_HAS_H3 = 1U << 12,
	WGDEVICE_HAS_H4 = 1U << 13,
	WGDEVICE_HAS_S3 = 1U << 14,
	WGDEVICE_HAS_S4 = 1U << 15,
	WGDEVICE_HAS_I1 = 1U << 16,
	WGDEVICE_HAS_I2 = 1U << 17,
	WGDEVICE_HAS_I3 = 1U << 18,
	WGDEVICE_HAS_I4 = 1U << 19,
	WGDEVICE_HAS_I5 = 1U << 20,
	WGDEVICE_HAS_DATA_PORT = 1U << 21,
	WGDEVICE_HAS_DNS_ZONE = 1U << 22,
	WGDEVICE_HAS_DNS_ZONE_NS = 1U << 23,
	WGDEVICE_HAS_DNS_NS_IP = 1U << 24
};

struct wgdevice {
	char name[IFNAMSIZ];
	uint32_t ifindex;

	uint32_t flags;

	uint8_t public_key[WG_KEY_LEN];
	uint8_t private_key[WG_KEY_LEN];

	uint32_t fwmark;
	uint16_t listen_port;
	uint16_t data_port;  /* Data port for dual-port mode (0 or same as listen_port = single mode) */
	char *listen_data_ports;

	struct wgpeer *first_peer, *last_peer;

	uint16_t junk_packet_count;
	uint16_t junk_packet_min_size;
	uint16_t junk_packet_max_size;
	uint16_t init_packet_junk_size;
	uint16_t response_packet_junk_size;
	uint16_t cookie_reply_packet_junk_size;
	uint16_t transport_packet_junk_size;
	char* init_packet_magic_header;
	char* response_packet_magic_header;
	char* underload_packet_magic_header;
	char* transport_packet_magic_header;
	char*    i1;
	char*    i2;
	char*    i3;
	char*    i4;
	char*    i5;

	char*    dns_zone;    /* delegated zone apex, e.g. "t1.vinchi.xyz" */
	char*    dns_zone_ns; /* NS target hostname, e.g. "t1ns.vinchi.xyz" */
	char*    dns_ns_ip;   /* optional glue A record IP, e.g. "94.158.219.12" */
};

#define for_each_wgpeer(__dev, __peer) for ((__peer) = (__dev)->first_peer; (__peer); (__peer) = (__peer)->next_peer)
#define for_each_wgallowedip(__peer, __allowedip) for ((__allowedip) = (__peer)->first_allowedip; (__allowedip); (__allowedip) = (__allowedip)->next_allowedip)

static inline void free_wgdevice(struct wgdevice *dev)
{
	if (!dev)
		return;
	for (struct wgpeer *peer = dev->first_peer, *np = peer ? peer->next_peer : NULL; peer; peer = np, np = peer ? peer->next_peer : NULL) {
		for (struct wgallowedip *allowedip = peer->first_allowedip, *na = allowedip ? allowedip->next_allowedip : NULL; allowedip; allowedip = na, na = allowedip ? allowedip->next_allowedip : NULL)
			free(allowedip);
		free(peer->endpoints);
		free(peer->endpoint_strategy);
		free(peer->selected_endpoint_indices);
		free(peer->control_relay);
		free(peer->control_relay_active);
		free(peer);
	}

	free(dev->init_packet_magic_header);
	free(dev->response_packet_magic_header);
	free(dev->underload_packet_magic_header);
	free(dev->transport_packet_magic_header);
	free(dev->i1);
	free(dev->i2);
	free(dev->i3);
	free(dev->i4);
	free(dev->i5);
	free(dev->listen_data_ports);
	free(dev->dns_zone);
	free(dev->dns_zone_ns);
	free(dev->dns_ns_ip);

	free(dev);
}

#endif
