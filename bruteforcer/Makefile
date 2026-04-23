CC = gcc
CFLAGS = -Wall -Wextra -Werror
LDFLAGS = -lcrypt

all: bruteforcer

bruteforcer: main.c
	$(CC) $(CFLAGS) main.c -o bruteforcer $(LDFLAGS)

clean:
	rm -f bruteforcer