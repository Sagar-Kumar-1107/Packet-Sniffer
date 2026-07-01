CC = g++
CFLAGS = -Iinclude
LIBS = -lpcap

SRC = $(wildcard src/*.cpp)
HEADERS = $(wildcard include/*.hpp)

sniffer: $(SRC) $(HEADERS)
	$(CC) $(SRC) $(CFLAGS) -o sniffer $(LIBS)