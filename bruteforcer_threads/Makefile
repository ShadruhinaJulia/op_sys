CC = gcc
CFLAGS = -Wall -Wextra -Werror -pthread
LDFLAGS = -lcrypt -pthread

all: bruteforcer

bruteforcer: main.c
	$(CC) $(CFLAGS) main.c -o bruteforcer $(LDFLAGS)

clean:
	rm -f bruteforcer