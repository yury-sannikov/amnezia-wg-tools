/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Shared endpoint metric helpers for bwg show and bwg metrics.
 */

#ifndef ENDPOINT_STATS_H
#define ENDPOINT_STATS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "containers.h"

double ep_weight_floor(double w);
double ep_static_weight(const struct wgendpoint *ep);
double ep_effective_weight(const struct wgendpoint *ep, const struct wgpeer *peer);
double ep_tx_share(const struct wgendpoint *ep, const struct wgpeer *peer, size_t endpoint_index);
bool ep_in_selected_set(size_t endpoint_index, const char *selected_indices);
double ep_selected_weight_sum(const struct wgpeer *peer, const char *selected_indices);
bool ep_selected_share_pct(const struct wgendpoint *ep, const struct wgpeer *peer, size_t endpoint_index, double *out_pct);
uint16_t ep_loss_history_avg(const uint16_t *history, size_t len);
bool ep_peer_loss_avg(const struct wgendpoint *ep, uint16_t *out_avg);
const char *ep_obf_short(const struct wgendpoint *ep);
void format_bps_short(char *buf, size_t len, uint64_t bps);
const char *ep_obfuscation_json(const struct wgendpoint *ep);

/* Waterline P from "assymetric:N:P"; 0 when absent. */
int ep_waterline(const char *strategy);
/* Configured endpoint at or above the waterline (1-based endpoint_index > P). */
bool ep_is_backup(const struct wgpeer *peer, const struct wgendpoint *ep, size_t endpoint_index);

enum ep_loss_level { EP_LOSS_OK, EP_LOSS_WARN, EP_LOSS_BAD };
/* BAD at the daemon's healthy limit (30% with throughput weighting, else 10%), WARN from a third of it. */
enum ep_loss_level ep_loss_level(uint16_t loss_per_1k, bool throughput_weighting);

/* "wg0_3fa2_in_p36215": interface, first 2 bytes of the peer key, in/out,
 * and the path's port (the peer's bind for in, ours for out). Only
 * [a-z0-9_]. False while that port is 0. */
bool ep_metric_id(char *buf, size_t len, const char *iface, const uint8_t *peer_key, const struct wgendpoint *ep);
/* "now", "45s", "1m22s", "1h02m", "1d01h". */
void format_ago_short(char *buf, size_t len, long long seconds);

#endif
