#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define ETHERNET_HEADER_LEN 14
#define HTTP_PRINT_LIMIT 1024

/* Ethernet header */
struct ethheader {
    u_char  ether_dhost[6];    /* destination host address */
    u_char  ether_shost[6];    /* source host address */
    u_short ether_type;        /* IP? ARP? RARP? etc */
};

/* IP Header */
struct ipheader {
    unsigned char      iph_ihl:4,      /* IP header length */
                       iph_ver:4;      /* IP version */
    unsigned char      iph_tos;        /* Type of service */
    unsigned short int iph_len;        /* IP packet length */
    unsigned short int iph_ident;      /* Identification */
    unsigned short int iph_flag:3,     /* Fragmentation flags */
                       iph_offset:13;  /* Flags offset */
    unsigned char      iph_ttl;        /* Time to Live */
    unsigned char      iph_protocol;   /* Protocol type */
    unsigned short int iph_chksum;     /* IP datagram checksum */
    struct in_addr     iph_sourceip;   /* Source IP address */
    struct in_addr     iph_destip;     /* Destination IP address */
};

/* TCP Header */
struct tcpheader {
    u_short tcp_sport;        /* source port */
    u_short tcp_dport;        /* destination port */
    u_int   tcp_seq;          /* sequence number */
    u_int   tcp_ack;          /* acknowledgement number */
    u_char  tcp_offx2;        /* data offset, reserved */
#define TH_OFF(th) (((th)->tcp_offx2 & 0xf0) >> 4)
    u_char  tcp_flags;
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20
#define TH_ECE  0x40
#define TH_CWR  0x80
    u_short tcp_win;          /* window */
    u_short tcp_sum;          /* checksum */
    u_short tcp_urp;          /* urgent pointer */
};

static void print_mac(const u_char *mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static int is_http_message(const u_char *data, int len)
{
    if (len <= 0) {
        return 0;
    }

    return (len >= 4 && memcmp(data, "GET ", 4) == 0) ||
           (len >= 5 && memcmp(data, "POST ", 5) == 0) ||
           (len >= 5 && memcmp(data, "HEAD ", 5) == 0) ||
           (len >= 4 && memcmp(data, "PUT ", 4) == 0) ||
           (len >= 7 && memcmp(data, "DELETE ", 7) == 0) ||
           (len >= 7 && memcmp(data, "OPTIONS", 7) == 0) ||
           (len >= 5 && memcmp(data, "HTTP/", 5) == 0);
}

static void print_http_message(const u_char *data, int len)
{
    int print_len = len;

    if (print_len > HTTP_PRINT_LIMIT) {
        print_len = HTTP_PRINT_LIMIT;
    }

    for (int i = 0; i < print_len; i++) {
        u_char c = data[i];

        if ((c >= 32 && c <= 126) || c == '\r' || c == '\n' || c == '\t') {
            putchar(c);
        } else {
            putchar('.');
        }
    }

    if (len > print_len) {
        printf("\n... omitted %d bytes ...", len - print_len);
    }

    putchar('\n');
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    (void)args;

    if (header->caplen < ETHERNET_HEADER_LEN) {
        return;
    }

    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    if (header->caplen < ETHERNET_HEADER_LEN + sizeof(struct ipheader)) {
        return;
    }

    struct ipheader *ip = (struct ipheader *)(packet + ETHERNET_HEADER_LEN);

    if (ip->iph_ver != 4) {
        return;
    }

    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    int ip_header_len = ip->iph_ihl * 4;
    if (ip_header_len < 20) {
        return;
    }

    if (header->caplen < ETHERNET_HEADER_LEN + ip_header_len + sizeof(struct tcpheader)) {
        return;
    }

    struct tcpheader *tcp = (struct tcpheader *)(packet + ETHERNET_HEADER_LEN + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;
    if (tcp_header_len < 20) {
        return;
    }

    int ip_total_len = ntohs(ip->iph_len);
    int payload_offset = ETHERNET_HEADER_LEN + ip_header_len + tcp_header_len;
    int payload_len = ip_total_len - ip_header_len - tcp_header_len;

    if (payload_len < 0) {
        return;
    }

    if (header->caplen < (bpf_u_int32)payload_offset) {
        return;
    }

    if (payload_len > (int)header->caplen - payload_offset) {
        payload_len = (int)header->caplen - payload_offset;
    }

    const u_char *payload = packet + payload_offset;

    if (!is_http_message(payload, payload_len)) {
        return;
    }

    printf("\n================ HTTP Packet ================\n");

    printf("[Ethernet Header]\n");
    printf("src mac : ");
    print_mac(eth->ether_shost);
    printf("\n");
    printf("dst mac : ");
    print_mac(eth->ether_dhost);
    printf("\n");

    printf("\n[IP Header]\n");
    printf("src ip  : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("dst ip  : %s\n", inet_ntoa(ip->iph_destip));

    printf("\n[TCP Header]\n");
    printf("src port: %u\n", ntohs(tcp->tcp_sport));
    printf("dst port: %u\n", ntohs(tcp->tcp_dport));

    printf("\n[HTTP Message]\n");
    print_http_message(payload, payload_len);
}

int main(int argc, char *argv[])
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <pcap file>\n", argv[0]);
        fprintf(stderr, "Example: %s sample.pcap\n", argv[0]);
        return EXIT_FAILURE;
    }

    handle = pcap_open_offline(argv[1], errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_offline error: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "pcap_compile error: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter error: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);

    return EXIT_SUCCESS;
}
