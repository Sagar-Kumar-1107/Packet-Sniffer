CC = g++
CFLAGS = -Iinclude
LIBS = -lpcap

SRC = $(wildcard src/*.cpp)

sniffer:
	$(CC) $(SRC) $(CFLAGS) $(LIBS) -o sniffer