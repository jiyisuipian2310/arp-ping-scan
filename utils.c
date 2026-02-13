#include "discovery.h"

// 计算校验和
unsigned short checksum(void *b, int len) {
    unsigned short *buf = (unsigned short *)b;
    unsigned int sum = 0;
    unsigned short result;
    
    for (sum = 0; len > 1; len -= 2) {
        sum += *buf++;
    }
    
    if (len == 1) {
        sum += *(unsigned char *)buf;
    }
    
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = ~sum;
    
    return result;
}

// 获取本地IP和掩码
int get_local_ip(char *interface, char *ip_buffer, char *netmask_buffer) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }
    
    struct ifreq ifr_ip, ifr_mask;
    
    // 获取IP地址
    strncpy(ifr_ip.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFADDR, &ifr_ip) < 0) {
        perror("ioctl SIOCGIFADDR");
        close(sock);
        return -1;
    }
    
    struct sockaddr_in *ip_addr = (struct sockaddr_in *)&ifr_ip.ifr_addr;
    strcpy(ip_buffer, inet_ntoa(ip_addr->sin_addr));
    
    // 获取子网掩码
    strncpy(ifr_mask.ifr_name, interface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFNETMASK, &ifr_mask) < 0) {
        perror("ioctl SIOCGIFNETMASK");
        close(sock);
        return -1;
    }
    
    struct sockaddr_in *mask_addr = (struct sockaddr_in *)&ifr_mask.ifr_netmask;
    strcpy(netmask_buffer, inet_ntoa(mask_addr->sin_addr));
    
    close(sock);
    return 0;
}

// 创建设备信息
device_info_t *create_device(const char *ip, const char *mac) {
    device_info_t *device = (device_info_t *)malloc(sizeof(device_info_t));
    if (!device) {
        return NULL;
    }
    
    memset(device, 0, sizeof(device_info_t));
    strncpy(device->ip, ip, sizeof(device->ip) - 1);
    if (mac) {
        strncpy(device->mac, mac, sizeof(device->mac) - 1);
    }
    
    device->is_up = 0;
    device->last_seen = time(NULL);
    device->port_count = 0;
    device->next = NULL;
    
    return device;
}

// 添加设备到链表
void add_device(device_info_t **head, device_info_t *device) {
    if (!head || !device) {
        return;
    }
    
    if (*head == NULL) {
        *head = device;
    } else {
        device_info_t *current = *head;
        while (current->next != NULL) {
            current = current->next;
        }
        current->next = device;
    }
}

// 释放设备链表
void free_device_list(device_info_t *head) {
    device_info_t *current = head;
    while (current != NULL) {
        device_info_t *next = current->next;
        free(current);
        current = next;
    }
}

void print_ping_info(device_info_t *device) {
    if (!device) {
        return;
    }
    
    printf("设备: %s (%s)\n", device->ip, device->is_up ? "在线" : "离线");
}

// 打印设备信息
void print_device_info(device_info_t *device) {
    if (!device) {
        return;
    }
    
    printf("设备: %s (%s)\n", device->ip, device->is_up ? "在线" : "离线");
    
    if (strlen(device->mac) > 0) {
        printf("  MAC地址: %s\n", device->mac);
    }
    
    if (strlen(device->hostname) > 0) {
        printf("  主机名: %s\n", device->hostname);
    }
    
    if (strlen(device->vendor) > 0) {
        printf("  厂商: %s\n", device->vendor);
    }
    
    if (device->port_count > 0) {
        printf("  开放端口: ");
        for (int i = 0; i < device->port_count; i++) {
            printf("%d", device->open_ports[i]);
            if (i < device->port_count - 1) {
                printf(", ");
            }
        }
        printf("\n");
    }
}

// 保存结果到文件
void save_to_file(device_info_t *head, const char *filename) {
    FILE *fp = fopen(filename, "w");
    if (!fp) {
        perror("[-] 无法打开文件");
        return;
    }
    
    fprintf(fp, "网络设备发现结果\n");
    fprintf(fp, "生成时间: %s\n\n", get_current_time());
    
    device_info_t *current = head;
    while (current != NULL) {
        fprintf(fp, "设备: %s\n", current->ip);
        fprintf(fp, "  状态: %s\n", current->is_up ? "在线" : "离线");
        fprintf(fp, "  MAC地址: %s\n", current->mac);
        fprintf(fp, "  主机名: %s\n", current->hostname);
        fprintf(fp, "  厂商: %s\n", current->vendor);
        
        if (current->port_count > 0) {
            fprintf(fp, "  开放端口: ");
            for (int i = 0; i < current->port_count; i++) {
                fprintf(fp, "%d", current->open_ports[i]);
                if (i < current->port_count - 1) {
                    fprintf(fp, ", ");
                }
            }
            fprintf(fp, "\n");
        }
        
        current = current->next;
    }
    
    fclose(fp);
}

// 根据MAC地址获取厂商信息
char *mac_to_vendor(const char *mac) {
    // 这是一个简化的实现，实际应用中应该使用完整的OUI数据库
    static struct {
        const char *prefix;
        const char *vendor;
    } oui_db[] = {
        {"00:0c:29", "VMware"},
        {"00:50:56", "VMware"},
        {"00:1a:11", "Google"},
        {"00:1b:63", "Apple"},
        {"00:24:36", "Cisco"},
        {"00:26:bb", "Dell"},
        {"00:0d:3a", "HP"},
        {"00:1f:29", "Dell"},
        {"00:21:70", "HP"},
        {"00:0f:fe", "NETGEAR"},
        {"00:13:46", "ASUSTek"},
        {"00:16:6f", "Cisco"},
        {"00:17:f2", "Apple"},
        {"00:19:99", "D-Link"},
        {"00:1c:b3", "Belkin"},
        {"00:1d:60", "Samsung"},
        {"00:1e:8c", "TP-Link"},
        {"00:23:15", "Intel"},
        {"00:25:00", "Microsoft"},
        {"00:26:18", "Huawei"},
        {NULL, "Unknown"}
    };
    
    // 提取MAC地址前8个字符（前3个字节）
    char prefix[9];
    strncpy(prefix, mac, 8);
    prefix[8] = '\0';
    
    for (int i = 0; oui_db[i].prefix != NULL; i++) {
        if (strcasecmp(prefix, oui_db[i].prefix) == 0) {
            return strdup(oui_db[i].vendor);
        }
    }
    
    return strdup("Unknown");
}

// 根据IP地址获取主机名
char *ip_to_hostname(const char *ip) {
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(ip);
    
    char hostname[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&addr, sizeof(addr), 
                    hostname, sizeof(hostname), NULL, 0, 0) == 0) {
        // 如果主机名就是IP地址，返回空
        if (strcmp(hostname, ip) == 0) {
            return NULL;
        }
        return strdup(hostname);
    }
    
    return NULL;
}

// 获取当前时间字符串
char *get_current_time() {
    static char time_str[64];
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
    return time_str;
}
