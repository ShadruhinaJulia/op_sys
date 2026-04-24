#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <crypt.h>
#include <pthread.h>

typedef struct {
    const char *alphabet;
    int alphabet_len;
    int n;
    int start;
    int end;
    const char *target_hash;
    const char *setting;
} ThreadData;

static int found = 0;
static char *found_string = NULL;
static pthread_mutex_t found_mutex;

void print_usage(const char *prog_name) {
    fprintf(stderr,
            "Usage: %s -a <alphabet> -n <length> -h <hash> -s <setting> -j <threads>\n",
            prog_name);
}

int brute_force_range(const char *alphabet, int alphabet_len, int n, int pos,
                      int start, int end, char *current,
                      const char *target_hash, const char *setting,
                      struct crypt_data *crypt_buf) {
    pthread_mutex_lock(&found_mutex);
    int already_found = found;
    pthread_mutex_unlock(&found_mutex);

    if (already_found) {
        return 1;
    }

    if (pos == n) {
        current[n] = '\0';

        char *result = crypt_r(current, setting, crypt_buf);
        if (result != NULL && strcmp(result, target_hash) == 0) {
            pthread_mutex_lock(&found_mutex);
            if (!found) {
                found = 1;
                strcpy(found_string, current);
            }
            pthread_mutex_unlock(&found_mutex);
            return 1;
        }

        return 0;
    }

    int from = 0;
    int to = alphabet_len;

    if (pos == 0) {
        from = start;
        to = end;
    }

    for (int i = from; i < to; i++) {
        pthread_mutex_lock(&found_mutex);
        int stop = found;
        pthread_mutex_unlock(&found_mutex);

        if (stop) {
            return 1;
        }

        current[pos] = alphabet[i];

        if (brute_force_range(alphabet, alphabet_len, n, pos + 1,
                              start, end, current, target_hash, setting,
                              crypt_buf)) {
            pthread_mutex_lock(&found_mutex);
            int success = found;
            pthread_mutex_unlock(&found_mutex);

            if (success) {
                return 1;
            }
        }
    }

    return 0;
}

void *thread_func(void *arg) {
    ThreadData *data = (ThreadData *)arg;

    char *current = malloc(data->n + 1);
    if (current == NULL) {
        pthread_exit(NULL);
    }

    struct crypt_data crypt_buf;
    crypt_buf.initialized = 0;

    brute_force_range(data->alphabet, data->alphabet_len, data->n, 0,
                      data->start, data->end, current,
                      data->target_hash, data->setting, &crypt_buf);

    free(current);
    pthread_exit(NULL);
}

int main(int argc, char *argv[]) {
    char *alphabet = NULL;
    char *target_hash = NULL;
    char *setting = NULL;
    int n = -1;
    int threads_num = -1;

    int opt;
    while ((opt = getopt(argc, argv, "a:n:h:s:j:")) != -1) {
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
            case 'j':
                threads_num = atoi(optarg);
                break;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (alphabet == NULL || target_hash == NULL || setting == NULL ||
        n < 0 || threads_num <= 0) {
        print_usage(argv[0]);
        return 1;
    }

    int alphabet_len = (int)strlen(alphabet);
    if (alphabet_len == 0) {
        fprintf(stderr, "Alphabet must not be empty\n");
        return 1;
    }

    if (threads_num > alphabet_len) {
        threads_num = alphabet_len;
    }

    found_string = malloc(n + 1);
    if (found_string == NULL) {
        fprintf(stderr, "Memory allocation error\n");
        return 1;
    }

    if (pthread_mutex_init(&found_mutex, NULL) != 0) {
        fprintf(stderr, "Mutex init error\n");
        free(found_string);
        return 1;
    }

    pthread_t *threads = malloc(sizeof(pthread_t) * threads_num);
    ThreadData *thread_data = malloc(sizeof(ThreadData) * threads_num);

    if (threads == NULL || thread_data == NULL) {
        fprintf(stderr, "Memory allocation error\n");
        free(threads);
        free(thread_data);
        free(found_string);
        pthread_mutex_destroy(&found_mutex);
        return 1;
    }

    int base = alphabet_len / threads_num;
    int extra = alphabet_len % threads_num;
    int current_start = 0;

    for (int i = 0; i < threads_num; i++) {
        int size = base;
        if (i < extra) {
            size++;
        }

        thread_data[i].alphabet = alphabet;
        thread_data[i].alphabet_len = alphabet_len;
        thread_data[i].n = n;
        thread_data[i].start = current_start;
        thread_data[i].end = current_start + size;
        thread_data[i].target_hash = target_hash;
        thread_data[i].setting = setting;

        if (pthread_create(&threads[i], NULL, thread_func, &thread_data[i]) != 0) {
            fprintf(stderr, "Thread creation error\n");
            found = 1;
            for (int j = 0; j < i; j++) {
                pthread_join(threads[j], NULL);
            }
            free(threads);
            free(thread_data);
            free(found_string);
            pthread_mutex_destroy(&found_mutex);
            return 1;
        }

        current_start += size;
    }

    for (int i = 0; i < threads_num; i++) {
        pthread_join(threads[i], NULL);
    }

    if (found) {
        printf("%s\n", found_string);
    } else {
        fprintf(stderr, "Hash not found\n");
    }

    free(threads);
    free(thread_data);
    free(found_string);
    pthread_mutex_destroy(&found_mutex);

    return found ? 0 : 1;
}