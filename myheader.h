#ifndef MYHEADER_H
#define MYHEADER_H

#include <stdint.h>
#include <netinet/in.h>

/*
 * Ethernet Header
 * - dst MAC: 6 bytes
 * - src MAC: 6 bytes
 * - ether type: 2 bytes
 * 총 14 bytes
 */
#define WHS_ETHERTYPE_IP 0x0800
#define WHS_ETHER_ADDR_LEN 6

struct ethheader {
    uint8_t  ether_dhost[WHS_ETHER_ADDR_LEN];  // destination MAC
    uint8_t  ether_shost[WHS_ETHER_ADDR_LEN];  // source MAC
    uint16_t ether_type;                       // IPv4이면 0x0800
} __attribute__((packed));


/*
 * IPv4 Header
 * 첫 번째 바이트:
 * - 상위 4비트: version
 * - 하위 4비트: header length
 */
struct ipheader {
    uint8_t  iph_ihl_version;
    uint8_t  iph_tos;
    uint16_t iph_len;
    uint16_t iph_ident;
    uint16_t iph_flags_offset;
    uint8_t  iph_ttl;
    uint8_t  iph_protocol;
    uint16_t iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
} __attribute__((packed));

#define IP_HL(ip) ((ip)->iph_ihl_version & 0x0f)
#define IP_V(ip)  (((ip)->iph_ihl_version & 0xf0) >> 4)


/*
 * TCP Header
 * tcp_offx2의 상위 4비트가 TCP header length를 의미함.
 */
struct tcpheader {
    uint16_t tcp_sport;
    uint16_t tcp_dport;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t  tcp_offx2;
    uint8_t  tcp_flags;
    uint16_t tcp_win;
    uint16_t tcp_sum;
    uint16_t tcp_urp;
} __attribute__((packed));

#define TH_OFF(th) (((th)->tcp_offx2 & 0xf0) >> 4)

#endif