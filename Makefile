CC      = gcc
CFLAGS  = -Wall -Wextra -O2

SRCS    = src/fakeconnect.c src/socket.c src/capture.c
OBJS    = $(SRCS:.c=.o)

fakeconnect: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

clean:
	rm -f fakeconnect $(OBJS)

.PHONY: clean
