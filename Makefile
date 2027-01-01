NAME = ft_ssl
CC = cc
CFLAGS = -Wall -Wextra -Werror -std=c99 -Iinclude
SOURCES = src/main.c src/cli.c src/hash_commands.c src/md5.c src/sha256.c
OBJECTS = $(SOURCES:.c=.o)

all: $(NAME)

$(NAME): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(NAME)

src/%.o: src/%.c include/ft_ssl.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS)

fclean: clean
	rm -f $(NAME)

re: fclean
	$(MAKE) all

.PHONY: all clean fclean re
