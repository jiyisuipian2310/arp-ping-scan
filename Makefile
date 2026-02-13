CC = g++
CFLAGS = -g -Wall -Wextra -O0 -pthread
TARGET = network_discovery
SRCS = discovery.c arp_scanner.c ping_sweeper.c port_scanner.c utils.c
OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c discovery.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET) *.txt

install: $(TARGET)
	sudo cp $(TARGET) /usr/local/bin/
	sudo setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/$(TARGET)

uninstall:
	sudo rm -f /usr/local/bin/$(TARGET)

.PHONY: all clean install uninstall
