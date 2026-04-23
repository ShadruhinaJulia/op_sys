#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <crypt.h>

void print_usage(const char *prog_name) {
    fprintf(stderr, "Usage: %s -a <alphabet> -n <length> -h <hash> -s <setting>\n", prog_name);
}

int brute_force(const char *alphabet, int alphabet_len, int n, int pos,
                char *current, const char *target_hash, const char *setting) {
    if (pos == n) {
        current[n] = '\0';

        char *result = crypt(current, setting);
        if (result != NULL && strcmp(result, target_hash) == 0) {
            printf("%s\n", current);
            return 1;
        }
        return 0;
    }

    for (int i = 0; i < alphabet_len; i++) {
        current[pos] = alphabet[i];
        if (brute_force(alphabet, alphabet_len, n, pos + 1,
                        current, target_hash, setting)) {
            return 1;
        }
    }

    return 0;
}

int main(int argc, char *argv[]) {
    char *alphabet = NULL;
    char *target_hash = NULL;
    char *setting = NULL;
    int n = -1;

    int opt;
    while ((opt = getopt(argc, argv, "a:n:h:s:")) != -1) {
        switch (opt) {
            case 'a':
                alphabet = optarg;
                break;
            case 'n':
                n = atoi(optarg);
                break;
            case 'h':
                target_hash = optarg;
                break;
            case 's':
                setting = optarg;
                break;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (alphabet == NULL || target_hash == NULL || setting == NULL || n < 0) {
        print_usage(argv[0]);
        return 1;
    }

    int alphabet_len = strlen(alphabet);
    if (alphabet_len == 0) {
        fprintf(stderr, "Alphabet must not be empty\n");
        return 1;
    }

    char *current = malloc(n + 1);
    if (current == NULL) {
        fprintf(stderr, "Memory allocation error\n");
        return 1;
    }

    int found = brute_force(alphabet, alphabet_len, n, 0, current, target_hash, setting);

    if (!found) {
        fprintf(stderr, "Hash not found\n");
    }

    free(current);
    return found ? 0 : 1;
}