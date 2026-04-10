#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PACKETS 1000

typedef enum {
    TCP,
    UDP
} Protocol;

typedef union {
    int SYN;
    int ACK;
    int RST;
    int FIN;
} TcpFlags;

typedef struct {
    unsigned int seq;
    unsigned int ack;
    TcpFlags flags;
} TcpHeader;

typedef struct {
    unsigned int pid;
    char reserved[8];
} UdpHeader;

typedef union {
    TcpHeader tcp;
    UdpHeader udp;
} ProtoData;

typedef struct {
    unsigned int ip;
    Protocol proto;
    ProtoData data;
    unsigned int len;
    char* payload; 
} Packet;


unsigned int parse_ip(char* ip) {

    unsigned int a, b, c, d;

    if (sscanf_s(ip,
        "%u.%u.%u.%u",
        &a, &b, &c, &d) != 4)

        return 0;

    return (a << 24) |
        (b << 16) |
        (c << 8) |
        d;
}

void parse_flag(char* str,
    TcpFlags* f) {

    f->SYN = 0;

    if (strcmp(str, "SYN") == 0)
        f->SYN = 1;

    else if (strcmp(str, "ACK") == 0)
        f->ACK = 2;

    else if (strcmp(str, "RST") == 0)
        f->RST = 3;

    else if (strcmp(str, "FIN") == 0)
        f->FIN = 4; 
}



int compare_udp(const void* a,
    const void* b) {

    unsigned int pa =
        ((Packet*)a)->data.udp.pid;

    unsigned int pb =
        ((Packet*)b)->data.udp.pid;

    if (pa < pb) return -1;
    if (pa > pb) return 1;

    return 0;
}

void process_udp(Packet packets[],
    int count) {

    Packet unique[MAX_PACKETS];
    int ucount = 0;

    for (int i = 0; i < count; i++) {

        int exists = 0;

        for (int j = 0; j < ucount; j++) {

            if (unique[j].data.udp.pid ==
                packets[i].data.udp.pid) {

                exists = 1;
                break;
            }
        }

        if (!exists) {

            if (ucount < MAX_PACKETS)
                unique[ucount++] =
                packets[i];
        }
    }

    qsort(unique,
        ucount,
        sizeof(Packet),
        compare_udp);

    printf("UDP RESULT: ");

    for (int i = 0; i < ucount; i++) {

        if (unique[i].len == 0)
            continue;

        printf("%s",
            unique[i].payload);
    }

    printf("\n");
}


int compare_tcp(const void* a,
    const void* b) {

    unsigned int sa =
        ((Packet*)a)->data.tcp.seq;

    unsigned int sb =
        ((Packet*)b)->data.tcp.seq;

    if (sa < sb) return -1;
    if (sa > sb) return 1;

    return 0;
}

void process_tcp(Packet packets[],
    int count) {

    if (count == 0)
        return;

    qsort(packets,
        count,
        sizeof(Packet),
        compare_tcp);

    int has_fin = 0;
    int has_rst = 0;

    for (int i = 0; i < count; i++) {

        if (packets[i].data.tcp.flags.RST == 3)
            has_rst = 1;

        if (packets[i].data.tcp.flags.FIN == 4)
            has_fin = 1;
    }

    if (has_rst) {

        printf("TCP SESSION DROPPED\n");
        return;
    }

    if (has_fin) {

        printf("TCP RESULT: ");

        for (int i = 0; i < count; i++) {

            if (packets[i].len == 0)
                continue;

            printf("%s",
                packets[i].payload);
        }

        printf("\n");
    }
}


int main() {

    FILE* file = NULL;

    if (fopen_s(&file,
        "test.txt",
        "r") != 0) {

        printf("Error opening file\n");
        return 1;
    }

    Packet tcp_packets[MAX_PACKETS];
    Packet udp_packets[MAX_PACKETS];

    int tcp_count = 0;
    int udp_count = 0;

    char proto[10];
    char ip_str[20];
    char flag[10];

    char data[256];

    unsigned int seq;
    unsigned int ack;
    unsigned int len;
    unsigned int pid;

    while (fscanf_s(file,
        "%9s",
        proto,
        (unsigned)_countof(proto))
        != EOF) {


        if (strcmp(proto,
            "TCP") == 0) {

            fscanf_s(file,
                "%19s %9s %u %u %u %255s",

                ip_str,
                (unsigned)_countof(ip_str),

                flag,
                (unsigned)_countof(flag),

                &seq,
                &ack,
                &len,

                data,
                (unsigned)_countof(data)
            );

            Packet p = { 0 };

            p.proto = TCP;
            p.ip =
                parse_ip(ip_str);
            p.len = len;

            if (strcmp(data, "-") == 0) {
                p.payload = (char*)malloc(1);
                if (p.payload) p.payload[0] = '\0';
            }
            else {
                size_t dlen = strlen(data) + 1;
                p.payload = (char*)malloc(dlen);
                if (p.payload) strcpy_s(p.payload, dlen, data);
            }

            parse_flag(
                flag,
                &p.data.tcp.flags);

            p.data.tcp.seq = seq;
            p.data.tcp.ack = ack;

            if (tcp_count < MAX_PACKETS)

                tcp_packets[
                    tcp_count++
                ] = p;
        }


        else if (strcmp(proto,
            "UDP") == 0) {

            fscanf_s(file,
                "%19s %u %u %255s",

                ip_str,
                (unsigned)_countof(ip_str),

                &pid,
                &len,

                data,
                (unsigned)_countof(data)
            );

            Packet p = { 0 };

            p.proto = UDP;
            p.ip =
                parse_ip(ip_str);
            p.len = len;

            if (strcmp(data, "-") == 0) {
                p.payload = (char*)malloc(1);
                if (p.payload) p.payload[0] = '\0';
            }
            else {
                size_t dlen = strlen(data) + 1;
                p.payload = (char*)malloc(dlen);
                if (p.payload) strcpy_s(p.payload, dlen, data);
            }

            p.data.udp.pid = pid;

            if (udp_count < MAX_PACKETS)

                udp_packets[
                    udp_count++
                ] = p;
        }
    }

    fclose(file);


    if (udp_count > 0)
        process_udp(
            udp_packets,
            udp_count);

    if (tcp_count > 0)
        process_tcp(
            tcp_packets,
            tcp_count);


    for (int i = 0; i < tcp_count; i++) {
        if (tcp_packets[i].payload) {
            free(tcp_packets[i].payload);
        }
    }

    for (int i = 0; i < udp_count; i++) {
        if (udp_packets[i].payload) {
            free(udp_packets[i].payload);
        }
    }

    return 0;
}
