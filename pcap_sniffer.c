#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "myheader.h"

static void print_mac(const uint8_t *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void print_payload_as_text(const u_char *payload, int payload_len) {
    int max_print = payload_len;

    if (max_print > 1000) {
        max_print = 1000;
    }

    for (int i = 0; i < max_print; i++) {
        unsigned char c = payload[i];

        if (isprint(c) || c == '\n' || c == '\r' || c == '\t') {
            putchar(c);
        } else {
            putchar('.');
        }
    }

    if (payload_len > max_print) {
        printf("\n... (%d bytes more)", payload_len - max_print);
    }

    printf("\n");
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args;

    if (header->caplen < sizeof(struct ethheader)) {
        return;
    }

    const struct ethheader *eth = (const struct ethheader *)packet;

    if (ntohs(eth->ether_type) != WHS_ETHERTYPE_IP) {
        return;
    }

    const u_char *ip_start = packet + sizeof(struct ethheader);

    if (header->caplen < sizeof(struct ethheader) + sizeof(struct ipheader)) {
        return;
    }

    const struct ipheader *ip = (const struct ipheader *)ip_start;

 
    if (IP_V(ip) != 4) {
        return;
    }

    int ip_header_len = IP_HL(ip) * 4;

    if (ip_header_len < 20) {
        return;
    }

    if (header->caplen < sizeof(struct ethheader) + (size_t)ip_header_len) {
        return;
    }


    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }


    const u_char *tcp_start = packet + sizeof(struct ethheader) + ip_header_len;

    if (header->caplen < (size_t)(tcp_start - packet) + sizeof(struct tcpheader)) {
        return;
    }

    const struct tcpheader *tcp = (const struct tcpheader *)tcp_start;


    int tcp_header_len = TH_OFF(tcp) * 4;

    if (tcp_header_len < 20) {
        return;
    }


    int ip_total_len = ntohs(ip->iph_len);

    int payload_len = ip_total_len - ip_header_len - tcp_header_len;
    int header_total_len = (int)sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    if (payload_len < 0) {
        return;
    }

    if (header->caplen < (size_t)header_total_len) {
        return;
    }

    int captured_payload_len = (int)header->caplen - header_total_len;
    if (payload_len > captured_payload_len) {
        payload_len = captured_payload_len;
    }

    const u_char *payload = packet + header_total_len;


    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &(ip->iph_sourceip), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip->iph_destip), dst_ip, sizeof(dst_ip));


    uint16_t src_port = ntohs(tcp->tcp_sport);
    uint16_t dst_port = ntohs(tcp->tcp_dport);


    printf("\n========== TCP Packet ==========\n");

    printf("[Ethernet Header]\n");
    printf("  Src MAC: ");
    print_mac(eth->ether_shost);
    printf("\n");

    printf("  Dst MAC: ");
    print_mac(eth->ether_dhost);
    printf("\n");

    printf("[IP Header]\n");
    printf("  Src IP : %s\n", src_ip);
    printf("  Dst IP : %s\n", dst_ip);
    printf("  IP Header Length : %d bytes\n", ip_header_len);

    printf("[TCP Header]\n");
    printf("  Src Port: %u\n", src_port);
    printf("  Dst Port: %u\n", dst_port);
    printf("  TCP Header Length: %d bytes\n", tcp_header_len);

    printf("[HTTP Message]\n");

    if (payload_len <= 0) {
        printf("  <No Application Data>\n");
    } else if (src_port == 80 || dst_port == 80) {
        print_payload_as_text(payload, payload_len);
    } else {
        printf("  <TCP payload exists, but not HTTP port 80>\n");
    }

    printf("================================\n");
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program fp;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: sudo %s <interface> [filter]\n", argv[0]);
        fprintf(stderr, "Example: sudo %s en0\n", argv[0]);
        fprintf(stderr, "Example: sudo %s en0 \"tcp port 80\"\n", argv[0]);
        return 1;
    }

    const char *dev = argv[1];

    const char *filter_exp = (argc == 3) ? argv[2] : "tcp";

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live() failed: %s\n", errbuf);
        return 1;
    }

    int link_type = pcap_datalink(handle);
    if (link_type != DLT_EN10MB) {
        const char *name = pcap_datalink_val_to_name(link_type);
        fprintf(stderr, "Unsupported link-layer type: %d", link_type);
        if (name != NULL) {
            fprintf(stderr, " (%s)", name);
        }
        fprintf(stderr, "\nThis program expects Ethernet packets.\n");
        pcap_close(handle);
        return 1;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "pcap_compile() failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return 1;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter() failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return 1;
    }

    printf("Capturing on interface: %s\n", dev);
    printf("Filter: %s\n", filter_exp);
    printf("Press Ctrl+C to stop.\n");

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);

    return 0;
}