// SPDX-License-Identifier: MIT
/*
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "containers.h"
#include "curve25519.h"
#include "encoding.h"
#include "ctype.h"

#ifdef _WIN32
#include "ipc-uapi-windows.h"
#else
#include "ipc-uapi-unix.h"
#endif

static int endpoint_index_from_key(const char *key, const char *prefix)
{
	size_t prefix_len = strlen(prefix);
	const char *p = key;
	unsigned long index = 0;

	if (strncmp(key, prefix, prefix_len))
		return 0;
	p += prefix_len;
	if (!char_is_digit(*p))
		return 0;
	while (char_is_digit(*p)) {
		index = index * 10 + (*p - '0');
		p++;
	}
	if (*p != '\0' || index == 0)
		return 0;
	return (int)index;
}

static struct wgendpoint *ensure_peer_endpoint(struct wgpeer *peer, size_t index)
{
	if (!peer || index == 0)
		return NULL;
	if (index > peer->endpoints_len) {
		size_t needed = index;
		if (needed > peer->endpoints_cap) {
			size_t new_cap = peer->endpoints_cap ? peer->endpoints_cap : 2;
			while (new_cap < needed)
				new_cap *= 2;
			struct wgendpoint *next = realloc(peer->endpoints, new_cap * sizeof(*peer->endpoints));
			if (!next) {
				perror("realloc");
				return NULL;
			}
			peer->endpoints = next;
			peer->endpoints_cap = new_cap;
		}
		memset(&peer->endpoints[peer->endpoints_len], 0, (needed - peer->endpoints_len) * sizeof(*peer->endpoints));
		peer->endpoints_len = needed;
	}
	return &peer->endpoints[index - 1];
}

static int userspace_set_device(struct wgdevice *dev)
{
	char hex[WG_KEY_LEN_HEX], ip[INET6_ADDRSTRLEN], host[4096 + 1], service[512 + 1];
	struct wgpeer *peer;
	struct wgallowedip *allowedip;
	FILE *f;
	int ret, set_errno = -EPROTO;
	socklen_t addr_len;
	size_t line_buffer_len = 0, line_len;
	char *key = NULL, *value;

	f = userspace_interface_file(dev->name);
	if (!f)
		return -errno;
	fprintf(f, "set=1\n");

	if (dev->flags & WGDEVICE_HAS_PRIVATE_KEY) {
		key_to_hex(hex, dev->private_key);
		fprintf(f, "private_key=%s\n", hex);
	}
	if (dev->flags & WGDEVICE_HAS_LISTEN_PORT)
		fprintf(f, "listen_control_port=%u\n", dev->listen_port);
	if (dev->flags & WGDEVICE_HAS_DATA_PORT && dev->listen_data_ports)
		fprintf(f, "listen_data_ports=%s\n", dev->listen_data_ports);
	if (dev->flags & WGDEVICE_HAS_FWMARK)
		fprintf(f, "fwmark=%u\n", dev->fwmark);
	if (dev->flags & WGDEVICE_REPLACE_PEERS)
		fprintf(f, "replace_peers=true\n");
	if (dev->flags & WGDEVICE_HAS_JC)
		fprintf(f, "jc=%u\n", dev->junk_packet_count);
	if (dev->flags & WGDEVICE_HAS_JMIN)
		fprintf(f, "jmin=%u\n", dev->junk_packet_min_size);
	if (dev->flags & WGDEVICE_HAS_JMAX)
		fprintf(f, "jmax=%u\n", dev->junk_packet_max_size);
	if (dev->flags & WGDEVICE_HAS_S1)
		fprintf(f, "s1=%u\n", dev->init_packet_junk_size);
	if (dev->flags & WGDEVICE_HAS_S2)
		fprintf(f, "s2=%u\n", dev->response_packet_junk_size);
	if (dev->flags & WGDEVICE_HAS_S3)
		fprintf(f, "s3=%u\n", dev->cookie_reply_packet_junk_size);
	if (dev->flags & WGDEVICE_HAS_S4)
		fprintf(f, "s4=%u\n", dev->transport_packet_junk_size);
	if (dev->flags & WGDEVICE_HAS_H1)
		fprintf(f, "h1=%s\n", dev->init_packet_magic_header);
	if (dev->flags & WGDEVICE_HAS_H2)
		fprintf(f, "h2=%s\n", dev->response_packet_magic_header);
	if (dev->flags & WGDEVICE_HAS_H3)
		fprintf(f, "h3=%s\n", dev->underload_packet_magic_header);
	if (dev->flags & WGDEVICE_HAS_H4)
		fprintf(f, "h4=%s\n", dev->transport_packet_magic_header);

	if (dev->flags & WGDEVICE_HAS_I1)
		fprintf(f, "i1=%s\n", dev->i1);
	if (dev->flags & WGDEVICE_HAS_I2)
		fprintf(f, "i2=%s\n", dev->i2);
	if (dev->flags & WGDEVICE_HAS_I3)
		fprintf(f, "i3=%s\n", dev->i3);
	if (dev->flags & WGDEVICE_HAS_I4)
		fprintf(f, "i4=%s\n", dev->i4);
	if (dev->flags & WGDEVICE_HAS_I5)
		fprintf(f, "i5=%s\n", dev->i5);

	if (dev->flags & WGDEVICE_HAS_DNS_ZONE && dev->dns_zone)
		fprintf(f, "dns_zone=%s\n", dev->dns_zone);
	if (dev->flags & WGDEVICE_HAS_DNS_ZONE_NS && dev->dns_zone_ns)
		fprintf(f, "dns_zone_ns=%s\n", dev->dns_zone_ns);
	if (dev->flags & WGDEVICE_HAS_DNS_NS_IP && dev->dns_ns_ip)
		fprintf(f, "dns_ns_ip=%s\n", dev->dns_ns_ip);

	for_each_wgpeer(dev, peer) {
		key_to_hex(hex, peer->public_key);
		fprintf(f, "public_key=%s\n", hex);
		if (peer->flags & WGPEER_HAS_AWG) {
			ret = -EINVAL;
			goto out;
		}
		if (peer->flags & WGPEER_REMOVE_ME) {
			fprintf(f, "remove=true\n");
			continue;
		}
		if (peer->flags & WGPEER_HAS_PRESHARED_KEY) {
			key_to_hex(hex, peer->preshared_key);
			fprintf(f, "preshared_key=%s\n", hex);
		}
		if (peer->flags & WGPEER_HAS_ENDPOINT_STRATEGY && peer->endpoint_strategy)
			fprintf(f, "endpoint_strategy=%s\n", peer->endpoint_strategy);
		/* Output data endpoints */
		for (size_t i = 0; i < peer->endpoints_len; i++) {
			struct wgendpoint *ep = &peer->endpoints[i];
			if (ep->addr.ss_family == AF_INET || ep->addr.ss_family == AF_INET6) {
				addr_len = 0;
				if (ep->addr.ss_family == AF_INET)
					addr_len = sizeof(struct sockaddr_in);
				else if (ep->addr.ss_family == AF_INET6)
					addr_len = sizeof(struct sockaddr_in6);
				if (!getnameinfo((struct sockaddr *)&ep->addr, addr_len, host, sizeof(host), service, sizeof(service), NI_DGRAM | NI_NUMERICSERV | NI_NUMERICHOST)) {
					if (ep->bind_port) {
						if (ep->addr.ss_family == AF_INET6 && strchr(host, ':'))
							fprintf(f, "endpoint%zu=[%s]:%s:%u\n", i + 1, host, service, ep->bind_port);
						else
							fprintf(f, "endpoint%zu=%s:%s:%u\n", i + 1, host, service, ep->bind_port);
					} else if (ep->addr.ss_family == AF_INET6 && strchr(host, ':'))
						fprintf(f, "endpoint%zu=[%s]:%s\n", i + 1, host, service);
					else
						fprintf(f, "endpoint%zu=%s:%s\n", i + 1, host, service);
					if (ep->obf_type == 1) {
						if (ep->obf_sni[0])
							fprintf(f, "endpoint_obf%zu=quic:%s\n", i + 1, ep->obf_sni);
						else
							fprintf(f, "endpoint_obf%zu=quic\n", i + 1);
					}
					if (ep->has_weight)
						fprintf(f, "endpoint_weight%zu=%.4f\n", i + 1, ep->weight);
				}
			}
		}
		/* Output control endpoint */
		if ((peer->flags & WGPEER_HAS_CONTROL_ENDPOINT) &&
		    (peer->control_endpoint.addr.sa_family == AF_INET || peer->control_endpoint.addr.sa_family == AF_INET6)) {
			socklen_t ctrl_len = 0;
			char ctrl_host[4096 + 1];
			char ctrl_service[512 + 1];
			if (peer->control_endpoint.addr.sa_family == AF_INET)
				ctrl_len = sizeof(struct sockaddr_in);
			else if (peer->control_endpoint.addr.sa_family == AF_INET6)
				ctrl_len = sizeof(struct sockaddr_in6);
			if (!getnameinfo(&peer->control_endpoint.addr, ctrl_len, ctrl_host, sizeof(ctrl_host), ctrl_service, sizeof(ctrl_service), NI_DGRAM | NI_NUMERICSERV | NI_NUMERICHOST)) {
				if (peer->control_endpoint.addr.sa_family == AF_INET6 && strchr(ctrl_host, ':'))
					fprintf(f, "control_endpoint=[%s]:%s\n", ctrl_host, ctrl_service);
				else
					fprintf(f, "control_endpoint=%s:%s\n", ctrl_host, ctrl_service);
			}
		}
		/* Output control relay (can coexist with control_endpoint). */
		if ((peer->flags & WGPEER_HAS_CONTROL_RELAY) && peer->control_relay)
			fprintf(f, "control_relay=%s\n", peer->control_relay);
		if (peer->flags & WGPEER_HAS_PERSISTENT_KEEPALIVE_INTERVAL)
			fprintf(f, "persistent_keepalive_interval=%u\n", peer->persistent_keepalive_interval);
		if (peer->flags & WGPEER_HAS_PROBE)
			fprintf(f, "probe=%u:%d\n", peer->probe_timeout_sec, peer->probe_num_tests);
		if (peer->flags & WGPEER_HAS_THROUGHPUT_WEIGHTING)
			fprintf(f, "throughput_weighting=%s\n", peer->throughput_weighting ? "true" : "false");
		if (peer->flags & WGPEER_REPLACE_ALLOWEDIPS)
			fprintf(f, "replace_allowed_ips=true\n");
		for_each_wgallowedip(peer, allowedip) {
			if (allowedip->family == AF_INET) {
				if (!inet_ntop(AF_INET, &allowedip->ip4, ip, INET6_ADDRSTRLEN))
					continue;
			} else if (allowedip->family == AF_INET6) {
				if (!inet_ntop(AF_INET6, &allowedip->ip6, ip, INET6_ADDRSTRLEN))
					continue;
			} else
				continue;
			fprintf(f, "allowed_ip=%s/%d\n", ip, allowedip->cidr);
		}
	}
	fprintf(f, "\n");
	fflush(f);

	while (getline(&key, &line_buffer_len, f) > 0) {
		line_len = strlen(key);
		ret = set_errno;
		if (line_len == 1 && key[0] == '\n')
			goto out;
		value = strchr(key, '=');
		if (!value || line_len == 0 || key[line_len - 1] != '\n')
			break;
		*value++ = key[--line_len] = '\0';

		if (!strcmp(key, "errno")) {
			long long num;
			char *end;
			if (value[0] != '-' && !char_is_digit(value[0]))
				break;
			num = strtoll(value, &end, 10);
			if (*end || num > INT_MAX || num < INT_MIN)
				break;
			set_errno = num;
		}
	}
	ret = errno ? -errno : -EPROTO;
out:
	free(key);
	fclose(f);
	errno = -ret;
	return ret;
}

/* NUM(max): parse the current key=value line; value (string after '=') is parsed
 * with strtoull(); max is the allowed upper bound. Returns the parsed number. */
#define NUM(max) ({ \
	unsigned long long num; \
	char *end; \
	if (!char_is_digit(value[0])) \
		break; \
	num = strtoull(value, &end, 10); \
	if (*end || num > max) \
		break; \
	num; \
})

static int userspace_get_device(struct wgdevice **out, const char *iface)
{
	struct wgdevice *dev;
	struct wgpeer *peer = NULL;
	struct wgallowedip *allowedip = NULL;
	size_t line_buffer_len = 0, line_len;
	char *key = NULL, *value;
	FILE *f;
	int ret = -EPROTO;

	*out = dev = calloc(1, sizeof(*dev));
	if (!dev)
		return -errno;

	f = userspace_interface_file(iface);
	if (!f) {
		ret = -errno;
		free(dev);
		*out = NULL;
		return ret;
	}

	fprintf(f, "get=1\n\n");
	fflush(f);

	strncpy(dev->name, iface, IFNAMSIZ - 1);
	dev->name[IFNAMSIZ - 1] = '\0';

	while (getline(&key, &line_buffer_len, f) > 0) {
		line_len = strlen(key);
		if (line_len == 1 && key[0] == '\n')
			goto err;
		value = strchr(key, '=');
		if (!value || line_len == 0 || key[line_len - 1] != '\n')
			break;
		*value++ = key[--line_len] = '\0';

		if (!peer && !strcmp(key, "private_key")) {
			if (!key_from_hex(dev->private_key, value))
				break;
			curve25519_generate_public(dev->public_key, dev->private_key);
			dev->flags |= WGDEVICE_HAS_PRIVATE_KEY | WGDEVICE_HAS_PUBLIC_KEY;
		} else if (!peer && !strcmp(key, "listen_control_port")) {
			dev->listen_port = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_LISTEN_PORT;
		} else if (!peer && !strcmp(key, "listen_data_ports")) {
			dev->listen_data_ports = strdup(value);
			if (!dev->listen_data_ports) {
				ret = -ENOMEM;
				goto err;
			}
			dev->flags |= WGDEVICE_HAS_DATA_PORT;
		} else if (!peer && !strcmp(key, "fwmark")) {
			dev->fwmark = NUM(0xffffffffU);
			dev->flags |= WGDEVICE_HAS_FWMARK;
		} else if(!peer && !strcmp(key, "jc")) {
			dev->junk_packet_count = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_JC;
		} else if(!peer && !strcmp(key, "jmin")) {
			dev->junk_packet_min_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_JMIN;
		} else if(!peer && !strcmp(key, "jmax")) {
			dev->junk_packet_max_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_JMAX;
		} else if(!peer && !strcmp(key, "s1")) {
			dev->init_packet_junk_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_S1;
		} else if(!peer && !strcmp(key, "s2")) {
			dev->response_packet_junk_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_S2;
		} else if(!peer && !strcmp(key, "s3")) {
			dev->cookie_reply_packet_junk_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_S3;
		} else if(!peer && !strcmp(key, "s4")) {
			dev->transport_packet_junk_size = NUM(0xffffU);
			dev->flags |= WGDEVICE_HAS_S4;
		} else if(!peer && !strcmp(key, "h1")) {
			dev->init_packet_magic_header = strdup(value);
			if (!dev->init_packet_magic_header) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_H1;
		} else if(!peer && !strcmp(key, "h2")) {
			dev->response_packet_magic_header = strdup(value);
			if (!dev->response_packet_magic_header) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_H2;
		} else if(!peer && !strcmp(key, "h3")) {
			dev->underload_packet_magic_header = strdup(value);
			if (!dev->underload_packet_magic_header) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_H3;
		} else if(!peer && !strcmp(key, "h4")) {
			dev->transport_packet_magic_header = strdup(value);
			if (!dev->transport_packet_magic_header) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_H4;
		} else if (!peer && !strcmp(key, "i1")) {
			dev->i1 = strdup(value);
			if (!dev->i1) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_I1;
		} else if (!peer && !strcmp(key, "i2")) {
			dev->i2 = strdup(value);
			if (!dev->i2) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_I2;
		} else if (!peer && !strcmp(key, "i3")) {
			dev->i3 = strdup(value);
			if (!dev->i3) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_I3;
		} else if (!peer && !strcmp(key, "i4")) {
			dev->i4 = strdup(value);
			if (!dev->i4) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_I4;
		} else if (!peer && !strcmp(key, "i5")) {
			dev->i5 = strdup(value);
			if (!dev->i5) {
				ret = -ENOMEM;
				goto err;
			}

			dev->flags |= WGDEVICE_HAS_I5;
		} else if (!peer && !strcmp(key, "dns_zone")) {
			dev->dns_zone = strdup(value);
			if (!dev->dns_zone) {
				ret = -ENOMEM;
				goto err;
			}
			dev->flags |= WGDEVICE_HAS_DNS_ZONE;
		} else if (!peer && !strcmp(key, "dns_zone_ns")) {
			dev->dns_zone_ns = strdup(value);
			if (!dev->dns_zone_ns) {
				ret = -ENOMEM;
				goto err;
			}
			dev->flags |= WGDEVICE_HAS_DNS_ZONE_NS;
		} else if (!peer && !strcmp(key, "dns_ns_ip")) {
			dev->dns_ns_ip = strdup(value);
			if (!dev->dns_ns_ip) {
				ret = -ENOMEM;
				goto err;
			}
			dev->flags |= WGDEVICE_HAS_DNS_NS_IP;
		} else if (!strcmp(key, "public_key")) {
			struct wgpeer *new_peer = calloc(1, sizeof(*new_peer));

			if (!new_peer) {
				ret = -ENOMEM;
				goto err;
			}
			allowedip = NULL;
			if (peer)
				peer->next_peer = new_peer;
			else
				dev->first_peer = new_peer;
			peer = new_peer;
			if (!key_from_hex(peer->public_key, value))
				break;
			peer->flags |= WGPEER_HAS_PUBLIC_KEY;
		} else if (peer && !strcmp(key, "preshared_key")) {
			if (!key_from_hex(peer->preshared_key, value))
				break;
			if (!key_is_zero(peer->preshared_key))
				peer->flags |= WGPEER_HAS_PRESHARED_KEY;
		} else if (peer && !strcmp(key, "endpoint_strategy")) {
			peer->endpoint_strategy = strdup(value);
			if (!peer->endpoint_strategy) {
				ret = -ENOMEM;
				goto err;
			}
			peer->flags |= WGPEER_HAS_ENDPOINT_STRATEGY;
		} else if (peer && !strcmp(key, "selected_endpoint_indices")) {
			free(peer->selected_endpoint_indices);
			peer->selected_endpoint_indices = strdup(value);
			if (!peer->selected_endpoint_indices) {
				ret = -ENOMEM;
				goto err;
			}
		} else if (peer && endpoint_index_from_key(key, "endpoint") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint");
			char *begin, *end;
			char *last_colon;
			struct addrinfo *resolved;
			struct addrinfo hints = {
				.ai_family = AF_UNSPEC,
				.ai_socktype = SOCK_DGRAM,
				.ai_protocol = IPPROTO_UDP
			};
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->bind_port = 0;
			if (!strlen(value))
				break;
			/* Strip optional trailing :bindPort. For IPv6 only look after ']:' so we don't treat the peer port as bindPort. */
			{
				char *port_suffix = (value[0] == '[') ? NULL : value;
				int is_ipv6_suffix = 0;
				if (value[0] == '[') {
					char *rb = strchr(value, ']');
					if (rb && rb[1] == ':' && rb[2])
						port_suffix = rb + 2;
					is_ipv6_suffix = (port_suffix != NULL);
				}
				last_colon = port_suffix ? strrchr(port_suffix, ':') : NULL;
				/* Strip when we have port:bindPort. For IPv6 suffix it's "port:bindPort" (one colon); for IPv4 we need two colons so strchr != last_colon. */
				if (last_colon && last_colon > port_suffix && *(last_colon + 1) &&
				    (is_ipv6_suffix || strchr(port_suffix, ':') != last_colon)) {
					char *p = last_colon + 1;
					for (; *p && char_is_digit(*p); p++)
						;
					if (*p == '\0' && p > last_colon + 1) {
						*last_colon = '\0';
						unsigned long n = strtoul(last_colon + 1, NULL, 10);
						if (n <= 0xFFFF)
							ep->bind_port = (uint16_t)n;
					} else if (!is_ipv6_suffix) {
						*last_colon = ':';
					}
				}
			}
			if (value[0] == '[') {
				begin = &value[1];
				end = strchr(value, ']');
				if (!end)
					break;
				*end++ = '\0';
				if (*end++ != ':' || !*end)
					break;
			} else {
				begin = value;
				end = strrchr(value, ':');
				if (!end || !*(end + 1))
					break;
				*end++ = '\0';
			}
			if (getaddrinfo(begin, end, &hints, &resolved) != 0) {
				ret = ENETUNREACH;
				goto err;
			}
			if ((resolved->ai_family == AF_INET && resolved->ai_addrlen == sizeof(struct sockaddr_in)) ||
			    (resolved->ai_family == AF_INET6 && resolved->ai_addrlen == sizeof(struct sockaddr_in6)))
				memcpy(&ep->addr, resolved->ai_addr, resolved->ai_addrlen);
			else  {
				freeaddrinfo(resolved);
				break;
			}
			if (endpoint_index == 1) {
				if (ep->addr.ss_family == AF_INET)
					memcpy(&peer->endpoint.addr, &ep->addr, sizeof(struct sockaddr_in));
				else if (ep->addr.ss_family == AF_INET6)
					memcpy(&peer->endpoint.addr, &ep->addr, sizeof(struct sockaddr_in6));
			}
			freeaddrinfo(resolved);
		} else if (peer && endpoint_index_from_key(key, "endpoint_state") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_state");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			if (!strcmp(value, "dark"))
				ep->state = WG_EP_STATE_DARK;
			else if (!strcmp(value, "green"))
				ep->state = WG_EP_STATE_GREEN;
			else if (!strcmp(value, "error"))
				ep->state = WG_EP_STATE_ERROR;
			else if (!strcmp(value, "blue"))
				ep->state = WG_EP_STATE_BLUE;
			else if (!strcmp(value, "orange"))
				ep->state = WG_EP_STATE_ORANGE;
		} else if (peer && endpoint_index_from_key(key, "endpoint_is_initiator") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_is_initiator");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->is_initiator = !strcmp(value, "true");
		} else if (peer && endpoint_index_from_key(key, "endpoint_remote_bind_port") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_remote_bind_port");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->remote_bind_port = (uint16_t)NUM(0xffffU);
		} else if (peer && endpoint_index_from_key(key, "endpoint_tx_bytes") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_tx_bytes");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->tx_bytes = NUM(UINT64_MAX);
		} else if (peer && endpoint_index_from_key(key, "endpoint_rx_bytes") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_rx_bytes");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->rx_bytes = NUM(UINT64_MAX);
		} else if (peer && endpoint_index_from_key(key, "endpoint_last_received_time_sec") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_last_received_time_sec");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->last_received_time.tv_sec = NUM(0x7fffffffffffffffULL);
		} else if (peer && endpoint_index_from_key(key, "endpoint_last_received_time_nsec") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_last_received_time_nsec");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->last_received_time.tv_nsec = NUM(0x7fffffffffffffffULL);
		} else if (peer && endpoint_index_from_key(key, "endpoint_rtt_nanos") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_rtt_nanos");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->rtt_nanos = (int64_t)NUM(0x7fffffffffffffffULL);
		} else if (peer && endpoint_index_from_key(key, "endpoint_weight") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_weight");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			char *end;
			if (!ep)
				break;
			ep->weight = strtod(value, &end);
			if (end == value || *end != '\0')
				break;
			ep->has_weight = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_tx_rank") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_tx_rank");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->tx_rank = (uint16_t)NUM(0xffffU);
		} else if (peer && endpoint_index_from_key(key, "endpoint_avg_loss") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_avg_loss");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->avg_loss = (uint16_t)NUM(1000U);
			ep->has_avg_loss = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_computed_weight") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_computed_weight");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			char *end;
			if (!ep)
				break;
			ep->computed_weight = strtod(value, &end);
			if (end == value || *end != '\0')
				break;
			ep->has_computed_weight = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_min_rtt") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_min_rtt");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->min_rtt_nanos = (int64_t)NUM(0x7fffffffffffffffULL);
			ep->has_min_rtt = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_btlbw_bps") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_btlbw_bps");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->btlbw_bps = NUM(UINT64_MAX);
			ep->has_btlbw = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_fast_rate_bps") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_fast_rate_bps");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			ep->fast_rate_bps = NUM(UINT64_MAX);
			ep->has_fast_rate = true;
		} else if (peer && endpoint_index_from_key(key, "endpoint_loss_history") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_loss_history");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			char *val, *tok;
			if (!ep)
				break;
			ep->loss_history_len = 0;
			for (val = value; ep->loss_history_len < WG_LOSS_HISTORY_SIZE && (tok = strsep(&val, ",")); ) {
				unsigned long n;
				char *end;
				if (!char_is_digit(*tok) && *tok != '\0')
					continue;
				n = strtoul(tok, &end, 10);
				if (*end || n > 1000)
					continue;
				ep->loss_history[ep->loss_history_len++] = (uint16_t)n;
			}
		} else if (peer && endpoint_index_from_key(key, "endpoint_peer_loss_history") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_peer_loss_history");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			char *val, *tok;
			if (!ep)
				break;
			ep->peer_loss_history_len = 0;
			for (val = value; ep->peer_loss_history_len < WG_LOSS_HISTORY_SIZE && (tok = strsep(&val, ",")); ) {
				unsigned long n;
				char *end;
				if (!char_is_digit(*tok) && *tok != '\0')
					continue;
				n = strtoul(tok, &end, 10);
				if (*end || n > 1000)
					continue;
				ep->peer_loss_history[ep->peer_loss_history_len++] = (uint16_t)n;
			}
		} else if (peer && endpoint_index_from_key(key, "endpoint_obf") > 0) {
			int endpoint_index = endpoint_index_from_key(key, "endpoint_obf");
			struct wgendpoint *ep = ensure_peer_endpoint(peer, endpoint_index);
			if (!ep)
				break;
			if (!strcmp(value, "quic")) {
				ep->obf_type = 1;
				ep->obf_sni[0] = '\0';
			} else if (!strncmp(value, "quic:", 5)) {
				ep->obf_type = 1;
				snprintf(ep->obf_sni, sizeof(ep->obf_sni), "%s", value + 5);
			} else {
				ep->obf_type = 0;
				ep->obf_sni[0] = '\0';
			}
		} else if (peer && !strcmp(key, "control_endpoint")) {
			char *begin, *end;
			struct addrinfo *resolved;
			struct addrinfo hints = {
				.ai_family = AF_UNSPEC,
				.ai_socktype = SOCK_DGRAM,
				.ai_protocol = IPPROTO_UDP
			};
			if (!strlen(value))
				break;
			if (value[0] == '[') {
				begin = &value[1];
				end = strchr(value, ']');
				if (!end)
					break;
				*end++ = '\0';
				if (*end++ != ':' || !*end)
					break;
			} else {
				begin = value;
				end = strrchr(value, ':');
				if (!end || !*(end + 1))
					break;
				*end++ = '\0';
			}
			if (getaddrinfo(begin, end, &hints, &resolved) != 0) {
				ret = ENETUNREACH;
				goto err;
			}
			if ((resolved->ai_family == AF_INET && resolved->ai_addrlen == sizeof(struct sockaddr_in)) ||
			    (resolved->ai_family == AF_INET6 && resolved->ai_addrlen == sizeof(struct sockaddr_in6))) {
				memcpy(&peer->control_endpoint.addr, resolved->ai_addr, resolved->ai_addrlen);
				peer->flags |= WGPEER_HAS_CONTROL_ENDPOINT;
			} else {
				freeaddrinfo(resolved);
				break;
			}
			freeaddrinfo(resolved);
		} else if (peer && !strcmp(key, "control_relay")) {
			free(peer->control_relay);
			peer->control_relay = strdup(value);
			if (!peer->control_relay) {
				ret = -ENOMEM;
				goto err;
			}
			peer->flags |= WGPEER_HAS_CONTROL_RELAY;
		} else if (peer && !strcmp(key, "control_relay_active")) {
			free(peer->control_relay_active);
			peer->control_relay_active = strdup(value);
			if (!peer->control_relay_active) {
				ret = -ENOMEM;
				goto err;
			}
		} else if (peer && !strcmp(key, "direct_recoveries"))
			peer->direct_recoveries = NUM(0xffffffffffffffffULL);
		else if (peer && !strcmp(key, "throughput_weighting")) {
			peer->throughput_weighting = !strcmp(value, "true");
			peer->flags |= WGPEER_HAS_THROUGHPUT_WEIGHTING;
		} else if (peer && !strcmp(key, "probe")) {
			char *colon = strchr(value, ':');
			unsigned long timeout_val;
			long num_tests_val;
			char *end;
			if (!colon || colon == value || !colon[1])
				break;
			*colon = '\0';
			if (!char_is_digit(value[0]))
				break;
			timeout_val = strtoul(value, &end, 10);
			if (*end || timeout_val > 0xffffffffU)
				break;
			num_tests_val = strtol(colon + 1, &end, 10);
			*colon = ':';
			if (*end || num_tests_val < 0 || num_tests_val > INT_MAX)
				break;
			peer->probe_timeout_sec = (uint32_t)timeout_val;
			peer->probe_num_tests = (int)num_tests_val;
			peer->flags |= WGPEER_HAS_PROBE;
		} else if (peer && !strcmp(key, "persistent_keepalive_interval")) {
			peer->persistent_keepalive_interval = NUM(0xffffU);
			peer->flags |= WGPEER_HAS_PERSISTENT_KEEPALIVE_INTERVAL;
		} else if (peer && !strcmp(key, "allowed_ip")) {
			struct wgallowedip *new_allowedip;
			char *end, *mask = value, *ip = strsep(&mask, "/");

			if (!mask || !char_is_digit(mask[0]))
				break;
			new_allowedip = calloc(1, sizeof(*new_allowedip));
			if (!new_allowedip) {
				ret = -ENOMEM;
				goto err;
			}
			if (allowedip)
				allowedip->next_allowedip = new_allowedip;
			else
				peer->first_allowedip = new_allowedip;
			allowedip = new_allowedip;
			allowedip->family = AF_UNSPEC;
			if (strchr(ip, ':')) {
				if (inet_pton(AF_INET6, ip, &allowedip->ip6) == 1)
					allowedip->family = AF_INET6;
			} else {
				if (inet_pton(AF_INET, ip, &allowedip->ip4) == 1)
					allowedip->family = AF_INET;
			}
			allowedip->cidr = strtoul(mask, &end, 10);
			if (*end || allowedip->family == AF_UNSPEC || (allowedip->family == AF_INET6 && allowedip->cidr > 128) || (allowedip->family == AF_INET && allowedip->cidr > 32))
				break;
		} else if (peer && !strcmp(key, "last_handshake_time_sec"))
			peer->last_handshake_time.tv_sec = NUM(0x7fffffffffffffffULL);
		else if (peer && !strcmp(key, "last_handshake_time_nsec"))
			peer->last_handshake_time.tv_nsec = NUM(0x7fffffffffffffffULL);
		else if (peer && !strcmp(key, "rx_bytes"))
			peer->rx_bytes = NUM(0xffffffffffffffffULL);
		else if (peer && !strcmp(key, "tx_bytes"))
			peer->tx_bytes = NUM(0xffffffffffffffffULL);
		else if (peer && !strcmp(key, "control_rx_bytes"))
			peer->control_rx_bytes = NUM(0xffffffffffffffffULL);
		else if (peer && !strcmp(key, "control_tx_bytes"))
			peer->control_tx_bytes = NUM(0xffffffffffffffffULL);
		else if (!strcmp(key, "errno"))
			ret = -NUM(0x7fffffffU);
	}
	ret = -EPROTO;
err:
	free(key);
	if (ret) {
		free_wgdevice(dev);
		*out = NULL;
	}
	fclose(f);
	errno = -ret;
	return ret;

}
#undef NUM
