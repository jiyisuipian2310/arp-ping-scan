#ifndef DISCOVERY_H
#define DISCOVERY_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <netinet/ether.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>

extern int stop_flag;
extern pthread_mutex_t list_mutex;

// 设备信息结构
typedef struct device_info {
    char ip[16];                // IP地址
    char mac[18];               // MAC地址
    char hostname[256];         // 主机名
    char vendor[64];            // 厂商信息
    int is_up;                  // 是否在线
    time_t last_seen;           // 最后发现时间
    int open_ports[20];         // 开放端口
    int port_count;             // 开放端口数量
    struct device_info *next;   // 链表指针
} device_info_t;

// 扫描参数
typedef struct scan_config {
    char *network;              // 网络段，如 "192.168.1.0/24"
    char *interface;            // 网络接口
    int timeout_ms;             // 超时时间(毫秒)
    int max_threads;            // 最大线程数
    int arp_scan;               // 启用ARP扫描
    int ping_scan;              // 启用Ping扫描
    int port_scan;              // 启用端口扫描
    int debug;
} scan_config_t;

// 通用函数声明
void print_banner();
void print_usage(const char *program_name);
int get_local_ip(char *interface, char *ip_buffer, char *netmask_buffer);
device_info_t *create_device(const char *ip, const char *mac);
void add_device(device_info_t **head, device_info_t *device);
void free_device_list(device_info_t *head);
void print_ping_info(device_info_t *device);
void print_device_info(device_info_t *device);
void save_to_file(device_info_t *head, const char *filename);

// ARP扫描函数
void arp_discovery(const char *network, const char *interface, 
                   device_info_t **device_list, int timeout_ms);
int send_arp_request(int sock, const char *src_ip, const char *src_mac, 
                     const char *target_ip, const char *interface);
void process_arp_reply(void *arg);
char *get_mac_from_arp_cache(const char *ip);

// Ping扫描函数
void ping_sweep(const char *network, device_info_t **device_list, 
                int timeout_ms, int max_threads, int debug);
void *ping_thread(void *arg);
int send_ping(int sock, const char *dst_ip, uint16_t seq);
int receive_ping_reply(int sock, char *src_ip, int timeout_ms);

// 端口扫描函数
void port_scan(device_info_t *device, int timeout_ms);
int tcp_connect_scan(const char *ip, int port, int timeout_ms);
int tcp_syn_scan(int raw_sock, const char *src_ip, const char *dst_ip, 
                 int port, int timeout_ms);
void send_tcp_syn(int raw_sock, const char *src_ip, const char *dst_ip, 
                  int src_port, int dst_port);
int receive_tcp_response(int raw_sock, const char *dst_ip, int dst_port, 
                         int timeout_ms);

// 工具函数
unsigned short checksum(void *b, int len);
char *get_mac_address(const char *interface);
char *ip_to_hostname(const char *ip);
char *mac_to_vendor(const char *mac);
char *get_current_time();
void signal_handler(int sig);

#endif
