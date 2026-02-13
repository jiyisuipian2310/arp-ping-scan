#include "discovery.h"

// 常见端口列表
int common_ports[] = {
    21,    // FTP
    22,    // SSH
    23,    // Telnet
    25,    // SMTP
    53,    // DNS
    80,    // HTTP
    110,   // POP3
    111,   // RPC
    135,   // MSRPC
    139,   // NetBIOS
    143,   // IMAP
    443,   // HTTPS
    445,   // SMB
    993,   // IMAPS
    995,   // POP3S
    1433,  // MSSQL
    1521,  // Oracle
    1723,  // PPTP
    3306,  // MySQL
    3389,  // RDP
    5432,  // PostgreSQL
    5900,  // VNC
    8080   // HTTP-Alt
};

#define COMMON_PORT_COUNT (sizeof(common_ports) / sizeof(common_ports[0]))

void port_scan(device_info_t *device, int timeout_ms) {
    if (!device || !device->is_up) {
        return;
    }
    
    printf("  扫描设备 %s 的端口...\n", device->ip);
    
    // 扫描常见端口
    for (int i = 0; i < COMMON_PORT_COUNT && !stop_flag; i++) {
        int port = common_ports[i];
        
        // 使用TCP连接扫描
        if (tcp_connect_scan(device->ip, port, timeout_ms) == 0) {
            printf("    [+] 端口 %d 开放\n", port);
            
            // 添加到设备信息
            if (device->port_count < 20) {
                device->open_ports[device->port_count++] = port;
            }
        }
        
        // 控制扫描速率
        usleep(10000);  // 每个端口之间暂停10ms
    }
}

// TCP连接扫描（最基础的扫描方式）
int tcp_connect_scan(const char *ip, int port, int timeout_ms) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return -1;
    }
    
    // 设置超时
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    
    // 设置目标地址
    struct sockaddr_in target_addr;
    memset(&target_addr, 0, sizeof(target_addr));
    target_addr.sin_family = AF_INET;
    target_addr.sin_port = htons(port);
    target_addr.sin_addr.s_addr = inet_addr(ip);
    
    // 尝试连接
    int result = connect(sock, (struct sockaddr *)&target_addr, sizeof(target_addr));
    
    close(sock);
    
    return (result == 0) ? 0 : -1;
}

// TCP SYN扫描（需要root权限）
int tcp_syn_scan(int raw_sock, const char *src_ip, const char *dst_ip, 
                 int port, int timeout_ms) {
    // 发送SYN包
    int src_port = 12345;  // 随机源端口
    send_tcp_syn(raw_sock, src_ip, dst_ip, src_port, port);
    
    // 等待响应
    return receive_tcp_response(raw_sock, dst_ip, port, timeout_ms);
}

void send_tcp_syn(int raw_sock, const char *src_ip, const char *dst_ip, 
                  int src_port, int dst_port) {
    // 创建IP和TCP头部
    char packet[4096];
    memset(packet, 0, sizeof(packet));
    
    struct iphdr *ip = (struct iphdr *)packet;
    struct tcphdr *tcp = (struct tcphdr *)(packet + sizeof(struct iphdr));
    
    // 填充IP头部
    ip->version = 4;
    ip->ihl = 5;
    ip->tos = 0;
    ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip->id = htons(54321);
    ip->frag_off = 0;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = inet_addr(src_ip);
    ip->daddr = inet_addr(dst_ip);
    ip->check = checksum(ip, sizeof(struct iphdr));
    
    // 填充TCP头部
    tcp->source = htons(src_port);
    tcp->dest = htons(dst_port);
    tcp->seq = htonl(123456);
    tcp->ack_seq = 0;
    tcp->doff = 5;
    tcp->syn = 1;
    tcp->window = htons(5840);
    tcp->check = 0;
    tcp->urg_ptr = 0;
    
    // 计算TCP校验和
    struct pseudo_header {
        uint32_t src_addr;
        uint32_t dst_addr;
        uint8_t zero;
        uint8_t protocol;
        uint16_t tcp_length;
    } psh;
    
    psh.src_addr = ip->saddr;
    psh.dst_addr = ip->daddr;
    psh.zero = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(sizeof(struct tcphdr));
    
    char checksum_buf[sizeof(struct pseudo_header) + sizeof(struct tcphdr)];
    memcpy(checksum_buf, &psh, sizeof(struct pseudo_header));
    memcpy(checksum_buf + sizeof(struct pseudo_header), tcp, sizeof(struct tcphdr));
    
    tcp->check = checksum(checksum_buf, sizeof(checksum_buf));
    
    // 发送数据包
    struct sockaddr_in dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_addr.s_addr = ip->daddr;
    
    sendto(raw_sock, packet, sizeof(struct iphdr) + sizeof(struct tcphdr), 0,
           (struct sockaddr *)&dest_addr, sizeof(dest_addr));
}

int receive_tcp_response(int raw_sock, const char *dst_ip, int dst_port, 
                         int timeout_ms) {
    char buffer[4096];
    struct sockaddr_in from_addr;
    socklen_t from_len = sizeof(from_addr);
    
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(raw_sock, &readfds);
    
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    if (select(raw_sock + 1, &readfds, NULL, NULL, &tv) <= 0) {
        return -1;  // 超时
    }
    
    int len = recvfrom(raw_sock, buffer, sizeof(buffer), 0, 
                      (struct sockaddr *)&from_addr, &from_len);
    if (len < 0) {
        return -1;
    }
    
    struct iphdr *ip = (struct iphdr *)buffer;
    if (ip->protocol != IPPROTO_TCP) {
        return -1;
    }
    
    struct tcphdr *tcp = (struct tcphdr *)(buffer + (ip->ihl * 4));
    
    // 检查是否是目标IP和端口
    if (ntohl(ip->daddr) != inet_addr(dst_ip) || ntohs(tcp->dest) != dst_port) {
        return -1;
    }
    
    // 检查是否是SYN-ACK回复
    if (tcp->syn && tcp->ack) {
        return 0;  // 端口开放
    } else if (tcp->rst) {
        return -1; // 端口关闭
    }
    
    return -1;
}
