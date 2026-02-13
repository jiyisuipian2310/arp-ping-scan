#include "discovery.h"

typedef struct {
    device_info_t **device_list;
    int timeout_ms;
    int thread_id;
    uint32_t beginAddr;
    uint32_t endAddr;
    int debug;
} ping_thread_args_t;

void ping_sweep(const char *network, device_info_t **device_list, 
                int timeout_ms, int max_threads, int debug) {
    
    // 解析网络段
    char network_ip[16];
    int prefix_len;
    if (sscanf(network, "%15[^/]/%d", network_ip, &prefix_len) != 2) {
        fprintf(stderr, "[-] 无效的网络格式: %s\n", network);
        return;
    }
    
    struct in_addr network_addr;
    if (!inet_aton(network_ip, &network_addr)) {
        fprintf(stderr, "[-] 无效的IP地址: %s\n", network_ip);
        return;
    }
    
    uint32_t mask = 0xffffffff << (32 - prefix_len);

    //这是网络地址
    uint32_t net_addr = ntohl(network_addr.s_addr) & mask;

    //这是广播地址
    uint32_t broadcast_addr = net_addr | (~mask);
    
    // 计算IP数量
    int ip_count = broadcast_addr - net_addr - 1;
    if (ip_count <= 0) {
        printf("[-] 无有效的IP地址\n");
        return;
    }

    printf("[+] 需要扫描 %d 个IP地址\n", ip_count);
    
    // 创建线程池
    pthread_t *threads = (pthread_t*)malloc(max_threads * sizeof(pthread_t));
    ping_thread_args_t *args = (ping_thread_args_t*)malloc(max_threads * sizeof(ping_thread_args_t));
    if (!threads || !args) {
        perror("[-] 内存分配失败");
        free(threads);
        free(args);
        return;
    }

    uint32_t beginAddr = net_addr + 1;
    uint32_t endAddr = broadcast_addr - 1;
    
    // 计算每个线程处理的IP数量
    max_threads = 1;
    int ips_per_thread = ip_count / max_threads;
    int remain_ips = ip_count % max_threads;
    if (ips_per_thread == 0) {
        max_threads = ip_count;
        ips_per_thread = 1;
        remain_ips = 0;
    }

    int thread_count = 0;
    while (thread_count < max_threads && !stop_flag) {
        args[thread_count].beginAddr = beginAddr;
        args[thread_count].endAddr = beginAddr + ips_per_thread - 1;
        args[thread_count].device_list = device_list;
        args[thread_count].timeout_ms = timeout_ms;
        args[thread_count].thread_id = thread_count+1;
        args[thread_count].debug = debug;

        if(thread_count+1 == max_threads) {
            args[thread_count].endAddr += remain_ips;
        }
        
        if (pthread_create(&threads[thread_count], NULL, ping_thread, &args[thread_count]) != 0) {
            perror("[-] 创建Ping线程失败");
            break;
        }
        
        thread_count++;
        beginAddr = beginAddr + ips_per_thread;
    }
    
    // 等待所有线程完成
    for (int i = 0; i < thread_count; i++) {
        pthread_join(threads[i], NULL);
    }
    
    free(threads);
    free(args);
    
    printf("[+] Ping扫描完成\n");
}

void *ping_thread(void *arg) {
    int seq = 0;
    ping_thread_args_t *args = (ping_thread_args_t *)arg;
    
    // 创建原始套接字（需要root权限）
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        perror("[-] 创建ICMP套接字失败");
        return NULL;
    }
    
    // 设置超时
    struct timeval tv;
    tv.tv_sec = args->timeout_ms / 1000;
    tv.tv_usec = (args->timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    
    // 获取本地IP（用于计算每个线程的扫描范围）
    uint32_t start_ip = args->beginAddr;
    uint32_t end_ip = args->endAddr;
    
    char arrBeginIp[16] = { 0 }, arrEndIp[16] = { 0 };
    struct in_addr addrTmp = { .s_addr = htonl(start_ip) };
    strcpy(arrBeginIp, inet_ntoa(addrTmp));

    addrTmp = { .s_addr = htonl(end_ip) };
    strcpy(arrEndIp, inet_ntoa(addrTmp));
    printf("[+] 线程 %d 扫描范围: %s - %s\n", args->thread_id, arrBeginIp, arrEndIp);

    for (uint32_t ip = start_ip; ip <= end_ip && !stop_flag; ip++) {
        struct in_addr target_addr = { .s_addr = htonl(ip) };
        char target_ip[16] = { 0 }, src_ip[16] = { 0 };
        strcpy(target_ip, inet_ntoa(target_addr));

        if(args->debug) { 
            printf("[+] 线程 %d 开始扫描：%s,\n", args->thread_id, target_ip);
        }

        if (send_ping(sock, target_ip, seq++) == 0) {
            if (receive_ping_reply(sock, src_ip, args->timeout_ms) == 0) {
                if (strcmp(src_ip, target_ip) == 0) {
                    printf("[+]线程 %d, Ping响应来自: %s, target_ip: %s\n", args->thread_id, src_ip, target_ip);
                }
            }
        }
    }

    if(args->debug) {
        printf("[+] 扫描结束，线程 %d 扫描范围: %s - %s,\n", args->thread_id, arrBeginIp, arrEndIp);
    }
    
    close(sock);
    return NULL;
}

int send_ping(int sock, const char *dst_ip, uint16_t seq) {
    struct icmphdr icmp;
    char packet[sizeof(struct icmphdr) + 64];  // ICMP头 + 数据
    
    memset(&icmp, 0, sizeof(icmp));
    icmp.type = ICMP_ECHO;
    icmp.code = 0;
    icmp.un.echo.id = htons(getpid() & 0xFFFF);
    icmp.un.echo.sequence = htons(seq);
    icmp.checksum = 0;
    
    // 添加一些数据
    memset(packet, 0xA5, sizeof(packet));
    memcpy(packet, &icmp, sizeof(icmp));
    
    // 计算校验和
    icmp.checksum = checksum(packet, sizeof(packet));
    memcpy(packet, &icmp, sizeof(icmp));
    
    // 设置目标地址
    struct sockaddr_in dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_addr.s_addr = inet_addr(dst_ip);
    
    if (sendto(sock, packet, sizeof(packet), 0, 
               (struct sockaddr *)&dest_addr, sizeof(dest_addr)) <= 0) {
        perror("[-] 发送Ping失败");
        return -1;
    }
    
    return 0;
}

int receive_ping_reply(int sock, char *src_ip, int timeout_ms) {
    char buffer[1024];
    struct sockaddr_in from_addr;
    socklen_t from_len = sizeof(from_addr);
    
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(sock, &readfds);
    
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    if (select(sock + 1, &readfds, NULL, NULL, &tv) <= 0) {
        return -1;  // 超时
    }
    
    int len = recvfrom(sock, buffer, sizeof(buffer), 0, 
                      (struct sockaddr *)&from_addr, &from_len);
    if (len < 0) {
        return -1;
    }
    
    // 提取源IP
    strcpy(src_ip, inet_ntoa(from_addr.sin_addr));
    
    // 检查是否是ICMP回显回复
    struct iphdr *ip = (struct iphdr *)buffer;
    if (ip->protocol != IPPROTO_ICMP) {
        return -1;
    }
    
    struct icmphdr *icmp = (struct icmphdr *)(buffer + (ip->ihl * 4));
    if (icmp->type != ICMP_ECHOREPLY) {
        return -1;
    }
    
    return 0;
}
