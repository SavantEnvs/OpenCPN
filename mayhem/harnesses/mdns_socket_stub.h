// Socket mock shared by the mDNS harnesses: the fuzz input is the one UDP
// datagram recvfrom() returns, and sendto() swallows (and records) replies;
// getsockname() reports a socket bound to the mDNS port.
// Only libc socket calls are mocked; all OpenCPN / mdns.h code runs as is.
#pragma once
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <string>

static const uint8_t* g_fuzz_data = nullptr;
static size_t g_fuzz_size = 0;
static std::string g_last_sent;  // bytes of the last reply, for the selftest
static int g_sent_count = 0;

static ssize_t fuzz_recvfrom(int, void* buf, size_t len, int,
                             struct sockaddr* from, socklen_t* fromlen) {
  size_t n = g_fuzz_size < len ? g_fuzz_size : len;
  memcpy(buf, g_fuzz_data, n);
  if (from && fromlen && *fromlen >= sizeof(struct sockaddr_in)) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(5353);
    sa.sin_addr.s_addr = htonl(0xC0A80102);  // 192.168.1.2
    memcpy(from, &sa, sizeof(sa));
    *fromlen = sizeof(sa);
  }
  return (ssize_t)n;
}

static ssize_t fuzz_sendto(int, const void* buf, size_t len, int,
                           const struct sockaddr*, socklen_t) {
  g_last_sent.assign((const char*)buf, len);
  g_sent_count++;
  return (ssize_t)len;
}

// mdns.h asks the socket for its local address before every multicast send;
// report the mDNS port, as service_mdns()'s sockets are bound to it.
static int fuzz_getsockname(int, struct sockaddr* addr, socklen_t* len) {
  if (!addr || !len || *len < sizeof(struct sockaddr_in)) return -1;
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(5353);
  sa.sin_addr.s_addr = htonl(0xC0A80101);  // 192.168.1.1
  memcpy(addr, &sa, sizeof(sa));
  *len = sizeof(sa);
  return 0;
}

#define recvfrom fuzz_recvfrom
#define getsockname fuzz_getsockname
#define sendto fuzz_sendto
