#include "discovery.h"
#include <getopt.h>

// 全局变量
int stop_flag = 0;
device_info_t *global_device_list = NULL;
pthread_mutex_t list_mutex = PTHREAD_MUTEX_INITIALIZER;

int parse_args(int argc, char *argv[], scan_config_t* config);
int find_local_network(char* local_ip, char* netmask, scan_config_t* config);
void print_usage(const char *program_name);

int main(int argc, char *argv[])
{
    scan_config_t config = {
        .network = NULL,
        .interface = NULL,
        .timeout_ms = 1000,
        .max_threads = 1,
        .arp_scan = 0,
        .ping_scan = 0,
        .port_scan = 0,
        .debug = 0
    };

    if(parse_args(argc, argv, &config) < 0) {
        return 0;
    }
    
    if (!config.arp_scan && !config.ping_scan && !config.port_scan) {
        printf("请查看帮助信息，指定扫描方式！\n");
        return 0;
    }

    if((config.arp_scan && config.ping_scan) || 
       (config.arp_scan && config.port_scan) ||
       (config.ping_scan && config.port_scan)
       ) {
        printf("请查看帮助信息，只能指定一种扫描方式！\n");
        return 0;
    }

    if (config.interface == NULL) {
        printf("请查看帮助信息，指定网卡名！\n");
        return 0;
    }
    
    // 注册信号处理
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // 获取本地网络信息
    char local_ip[16] = {0};
    char netmask[16] = {0};
    if (get_local_ip(config.interface, local_ip, netmask) != 0) {
        fprintf(stderr, "错误: 无法获取接口 %s 的信息\n", config.interface);
        return 0;
    }
    
    printf("[*] 本地信息:\n");
    printf("    接口: %s\n", config.interface);
    printf("    IP地址: %s\n", local_ip);
    printf("    子网掩码: %s\n", netmask);
    
    // 如果没有指定网络，使用本地网络
    if (config.network == NULL) {
        find_local_network(local_ip, netmask, &config);
    }
    
    printf("\n");
    printf("[*] 开始设备发现...\n");
    printf("    网络段: %s\n", config.network);
    printf("    超时: %d ms\n", config.timeout_ms);
    printf("    最大线程数: %d\n", config.max_threads);
    printf("    扫描类型: %s%s%s\n",
           config.arp_scan ? "ARP " : "",
           config.ping_scan ? "Ping " : "",
           config.port_scan ? "Port" : "");
    printf("\n");
    
    struct timeval start_time, end_time;
    gettimeofday(&start_time, NULL);
    
    // 执行ARP扫描
    if (config.arp_scan && !stop_flag) {
        printf("[*] 开始ARP扫描...\n");
        arp_discovery(config.network, config.interface, &global_device_list, config.timeout_ms);
    }
    
    stop_flag = 0;

    // 执行Ping扫描
    if (config.ping_scan && !stop_flag) {
        printf("[*] 开始Ping扫描...\n");
        ping_sweep(config.network, &global_device_list, config.timeout_ms, config.max_threads, config.debug);
    }
    
    // 执行端口扫描
    if (config.port_scan && !stop_flag && global_device_list != NULL) {
        printf("[*] 开始端口扫描...\n");
        
        device_info_t *current = global_device_list;
        while (current != NULL && !stop_flag) {
            if (current->is_up) {
                printf("  扫描 %s 的端口...\n", current->ip);
                port_scan(current, config.timeout_ms);
            }
            current = current->next;
        }
    }
    
    gettimeofday(&end_time, NULL);
    double elapsed = (end_time.tv_sec - start_time.tv_sec) * 1000.0 +
                    (end_time.tv_usec - start_time.tv_usec) / 1000.0;
    
    printf("\n");
    printf("[*] 扫描完成! 耗时: %.2f ms\n", elapsed);
    
    // 统计结果
    int total_devices = 0;
    int active_devices = 0;
    
    device_info_t *current = global_device_list;
    while (current != NULL) {
        total_devices++;
        if (current->is_up) {
            active_devices++;
        }
        current = current->next;
    }
    
    printf("[*] 发现 %d 个设备 (%d 个在线)\n", total_devices, active_devices);
    printf("\n");
    
    // 打印发现的设备
    if (global_device_list != NULL) {
        printf("================ 发现结果 ===============\n");
        current = global_device_list;
        while (current != NULL) {
            if(config.ping_scan) {
               print_ping_info(current);
            }
            else {
                print_device_info(current);
                printf("\n");
            }
            current = current->next;
        }
    }
    
    pthread_mutex_destroy(&list_mutex);
    return 0;
}

void signal_handler(int sig) {
    printf("\n[*] 收到信号 %d, 正在停止...\n", sig);
    stop_flag = 1;
}

int find_local_network(char* local_ip, char* netmask, scan_config_t* config)
{
    // 从IP和掩码计算网络段
    struct in_addr ip_addr, mask_addr;
    inet_aton(local_ip, &ip_addr);
    inet_aton(netmask, &mask_addr);
    
    uint32_t network_addr = ip_addr.s_addr & mask_addr.s_addr;
    struct in_addr network_in_addr = { .s_addr = network_addr };
    
    // 计算CIDR前缀长度
    uint32_t mask = ntohl(mask_addr.s_addr);
    int cidr = 0;
    while (mask) {
        cidr += mask & 1;
        mask >>= 1;
    }
    
    char network_str[32];
    snprintf(network_str, sizeof(network_str), "%s/%d", 
            inet_ntoa(network_in_addr), cidr);
    
    config->network = strdup(network_str);
    printf("[*] 使用自动检测的网络: %s\n", config->network);

    return 0;
}

void print_usage(const char *program_name)
{
    printf("用法: %s [选项]\n", program_name);
    printf("\n");
    printf("选项:\n");
    printf("  -n, --network NETWORK    指定网络段 (默认: 自动检测)\n");
    printf("                           示例: 192.168.1.0/24, 10.0.0.0/16\n");
    printf("  -i, --interface IFACE    指定网络接口 (默认: eth0)\n");
    printf("  -a, --arp                启用ARP扫描\n");
    printf("  -p, --ping               启用Ping扫描\n");
    printf("  -P, --port               启用端口扫描\n");
    printf("  -T, --thread             扫描线程的数量\n");
    printf("  -t, --timeout            超时时间(单位毫秒)\n");
    printf("  -h, --help               显示帮助\n");
    printf("\n");
    printf("示例:\n");
    printf("  %s -n 192.168.1.0/24 -i ens33 --ping --network 192.168.103.0/24 --thread 10\n", program_name);
}

int parse_args(int argc, char *argv[], scan_config_t* config)
{
    int opt;
    static struct option long_options[] = {
        {"network", required_argument, 0, 'n'},
        {"interface", required_argument, 0, 'i'},
        {"thread", required_argument, 0, 'T'},
        {"timeout", required_argument, 0, 't'},
        {"arp", no_argument, 0, 'a'},
        {"ping", no_argument, 0, 'p'},
        {"port", no_argument, 0, 'P'},
        {"output", required_argument, 0, 'o'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
        
    while ((opt = getopt_long(argc, argv, "n:i:t:T:aPpo:vh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'n':
                config->network = optarg; break;
            case 'i':
                config->interface = optarg; break;
            case 'a':
                config->arp_scan = 1; break;
            case 'p':
                config->ping_scan = 1; break;
            case 'P':
                config->port_scan = 1; break;
            case 'v':
                config->debug = 1; break;
            case 'T':
                config->max_threads = atoi(optarg); break;
            case 't':
                config->timeout_ms = atoi(optarg); break;
            case 'h':
                print_usage(argv[0]);
                return -1;
            default:
                print_usage(argv[0]);
                return -1;
        }
    }

    return 0;
}