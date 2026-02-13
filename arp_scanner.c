#include "discovery.h"
#include <linux/if_packet.h>
#include <errno.h>

typedef struct {
    int sock;
    device_info_t **device_list;
    int timeout_ms;
} arp_thread_args_t;

// ARP头部结构
struct arp_header {
    uint16_t hardware_type;     // 硬件类型
    uint16_t protocol_type;     // 协议类型
    uint8_t hardware_len;       // 硬件地址长度
    uint8_t protocol_len;       // 协议地址长度
    uint16_t opcode;            // 操作码
    uint8_t sender_mac[6];      // 发送方MAC
    uint8_t sender_ip[4];       // 发送方IP
    uint8_t target_mac[6];      // 目标MAC
    uint8_t target_ip[4];       // 目标IP
};

// ARP扫描主函数
void arp_discovery(const char *network, const char *interface, 
                   device_info_t **device_list, int timeout_ms) {
    int sock;
    struct sockaddr_ll sa;
    
    // 创建原始套接字
    sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (sock < 0) {
        perror("[-] 创建ARP套接字失败");
        return;
    }

    if(device_list == NULL) {
        printf("device_list  is NULL\n");
    }
    
    // 绑定到指定接口
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ARP);
    
    struct ifreq ifr;
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("[-] 获取接口索引失败");
        close(sock);
        return;
    }
    sa.sll_ifindex = ifr.ifr_ifindex;
    
    if (bind(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("[-] 绑定接口失败");
        close(sock);
        return;
    }
    
    // 获取本地IP和MAC
    char local_ip[16];
    char local_mac[18];
    struct ifreq ifr_ip, ifr_mac;
    
    strncpy(ifr_ip.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFADDR, &ifr_ip) < 0) {
        perror("[-] 获取本地IP失败");
        close(sock);
        return;
    }
    struct sockaddr_in *ip_addr = (struct sockaddr_in *)&ifr_ip.ifr_addr;
    strcpy(local_ip, inet_ntoa(ip_addr->sin_addr));
    
    strncpy(ifr_mac.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFHWADDR, &ifr_mac) < 0) {
        perror("[-] 获取本地MAC失败");
        close(sock);
        return;
    }
    unsigned char *mac = (unsigned char *)ifr_mac.ifr_hwaddr.sa_data;
    snprintf(local_mac, sizeof(local_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    
    printf("[+] 本地IP: %s, MAC: %s\n", local_ip, local_mac);
    
    // 解析网络段
    char network_ip[16];
    int prefix_len;
    if (sscanf(network, "%15[^/]/%d", network_ip, &prefix_len) != 2) {
        fprintf(stderr, "[-] 无效的网络格式: %s\n", network);
        close(sock);
        return;
    }
    
    struct in_addr network_addr;
    if (!inet_aton(network_ip, &network_addr)) {
        fprintf(stderr, "[-] 无效的IP地址: %s\n", network_ip);
        close(sock);
        return;
    }
    
    // 计算网络地址和广播地址
    uint32_t mask = 0xffffffff << (32 - prefix_len);
    uint32_t net_addr = ntohl(network_addr.s_addr) & mask;
    uint32_t broadcast_addr = net_addr | (~mask);
   
#if 0 
    printf("[+] 扫描范围: %s - %s\n", 
           inet_ntoa(*(struct in_addr *)&htonl(net_addr)),
           inet_ntoa(*(struct in_addr *)&htonl(broadcast_addr - 1)));
#endif
    
    //接收线程
    arp_thread_args_t thread_args = {
        .sock = sock,
        .device_list = device_list,
        .timeout_ms = timeout_ms
    };
    
    // 启动接收线程
    pthread_t tid;
    if (pthread_create(&tid, NULL, (void *(*)(void *))process_arp_reply, &thread_args) != 0) {
        perror("[-] 创建接收线程失败");
        close(sock);
        return;
    }
    
    // 发送ARP请求
    printf("[+] 发送ARP请求...\n");
    int request_count = 0;
    
    for (uint32_t ip = net_addr + 1; ip <= broadcast_addr - 1 && !stop_flag; ip++) {
        struct in_addr target_addr = { .s_addr = htonl(ip) };
        char target_ip[16];
        strcpy(target_ip, inet_ntoa(target_addr));
        
        // 跳过本地IP
        if (strcmp(target_ip, local_ip) == 0) {
            continue;
        }
        
        if (send_arp_request(sock, local_ip, local_mac, target_ip, interface) == 0) {
            request_count++;
            
            // 限制发送速率，避免网络拥塞
            if (request_count % 10 == 0) {
                usleep(1000);  // 每10个包暂停1ms
            }
        }
    }
    
    printf("[+] 已发送 %d 个ARP请求\n", request_count);
    
    // 等待接收响应
    printf("[+] 等待响应 (超时: %d ms)...\n", timeout_ms);
    usleep(timeout_ms * 1000);
    
    // 设置停止标志
    stop_flag = 1;
    
    // 等待线程结束
    pthread_join(tid, NULL);
    
    close(sock);
    printf("[+] ARP扫描完成\n");
}

// 发送ARP请求
int send_arp_request(int sock, const char *src_ip, const char *src_mac, 
                     const char *target_ip, const char *interface) {
    unsigned char buffer[ETH_FRAME_LEN];
    memset(buffer, 0, sizeof(buffer));
    
    // 以太网头部
    struct ethhdr *eth = (struct ethhdr *)buffer;
    
    // 目标MAC为广播地址
    memset(eth->h_dest, 0xff, ETH_ALEN);
    
    // 源MAC
    unsigned char src_mac_bytes[6];
    sscanf(src_mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
           &src_mac_bytes[0], &src_mac_bytes[1], &src_mac_bytes[2],
           &src_mac_bytes[3], &src_mac_bytes[4], &src_mac_bytes[5]);
    memcpy(eth->h_source, src_mac_bytes, ETH_ALEN);
    
    eth->h_proto = htons(ETH_P_ARP);
    
    // ARP头部
    struct arp_header *arp = (struct arp_header *)(buffer + ETH_HLEN);
    arp->hardware_type = htons(ARPHRD_ETHER);
    arp->protocol_type = htons(ETH_P_IP);
    arp->hardware_len = ETH_ALEN;
    arp->protocol_len = 4;
    arp->opcode = htons(ARPOP_REQUEST);
    
    // 发送方MAC和IP
    memcpy(arp->sender_mac, src_mac_bytes, ETH_ALEN);
    inet_aton(src_ip, (struct in_addr *)arp->sender_ip);
    
    // 目标MAC为空（请求中为0）
    memset(arp->target_mac, 0, ETH_ALEN);
    
    // 目标IP
    inet_aton(target_ip, (struct in_addr *)arp->target_ip);
    
    // 发送数据包
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ARP);
    
    struct ifreq ifr;
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("[-] 获取接口索引失败");
        return -1;
    }
    sa.sll_ifindex = ifr.ifr_ifindex;
    sa.sll_halen = ETH_ALEN;
    memcpy(sa.sll_addr, eth->h_dest, ETH_ALEN);
    
    if (sendto(sock, buffer, ETH_HLEN + sizeof(struct arp_header), 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("[-] 发送ARP请求失败");
        return -1;
    }
    
    return 0;
}

// 处理ARP回复
void process_arp_reply(void* arg)
{
    arp_thread_args_t *args = (arp_thread_args_t *)arg;
    int sock = args->sock;
    device_info_t **device_list = args->device_list;
    int timeout_ms = args->timeout_ms;
    
    unsigned char buffer[ETH_FRAME_LEN];
    struct timeval tv;
    
    // 设置超时
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    
    while (!stop_flag) {
        int len = recv(sock, buffer, sizeof(buffer), 0);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                // 超时
                break;
            }
            perror("[-] 接收ARP响应失败");
            continue;
        }
        
        // 检查是否是ARP包
        struct ethhdr *eth = (struct ethhdr *)buffer;
        if (ntohs(eth->h_proto) != ETH_P_ARP) {
            continue;
        }
        
        // 解析ARP头部
        struct arp_header *arp = (struct arp_header *)(buffer + ETH_HLEN);
        
        // 只处理ARP回复
        if (ntohs(arp->opcode) != ARPOP_REPLY) {
            continue;
        }
        
        // 提取IP和MAC
        char src_ip[16];
        snprintf(src_ip, sizeof(src_ip), "%d.%d.%d.%d",
                 arp->sender_ip[0], arp->sender_ip[1],
                 arp->sender_ip[2], arp->sender_ip[3]);
        
        char src_mac[18];
        snprintf(src_mac, sizeof(src_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 arp->sender_mac[0], arp->sender_mac[1], arp->sender_mac[2],
                 arp->sender_mac[3], arp->sender_mac[4], arp->sender_mac[5]);
        
        printf("[+] 发现设备: IP=%s, MAC=%s\n", src_ip, src_mac);
        
        // 添加到设备列表
        pthread_mutex_lock(&list_mutex);
        
        // 检查是否已存在
        device_info_t *current = *device_list;
        device_info_t *found = NULL;
        while (current != NULL) {
            if (strcmp(current->ip, src_ip) == 0) {
                found = current;
                break;
            }
            current = current->next;
        }
        
        if (found == NULL) {
            // 创建新设备
            device_info_t *new_device = create_device(src_ip, src_mac);
            if (new_device != NULL) {
                new_device->is_up = 1;
                new_device->last_seen = time(NULL);
                
                // 获取主机名
                char *hostname = ip_to_hostname(src_ip);
                if (hostname) {
                    strncpy(new_device->hostname, hostname, sizeof(new_device->hostname) - 1);
                    free(hostname);
                }
                
                // 获取厂商信息
                char *vendor = mac_to_vendor(src_mac);
                if (vendor) {
                    strncpy(new_device->vendor, vendor, sizeof(new_device->vendor) - 1);
                    free(vendor);
                }
                
                add_device(device_list, new_device);
            }
        } else {
            // 更新现有设备
            found->is_up = 1;
            found->last_seen = time(NULL);
            if (strlen(found->mac) == 0) {
                strncpy(found->mac, src_mac, sizeof(found->mac) - 1);
            }
        }
        
        pthread_mutex_unlock(&list_mutex);
    }
}
