#include <limits.h>
#include <pthread.h>
#include <stddef.h>

/*
 * On Linux/glibc, pthread_getattr_np() opens /proc/self/maps only on the initial
 * OS thread. Pre-exec Landlock enforces ProcAccess.NONE, which causes GraalVM
 * SubstrateVM isolate init to fail with UNKNOWN_STACK_BOUNDARIES (code 32).
 * Running __real_main on a pthread_create() thread (matching HotSpot libjli's
 * ContinueInNewThread0) lets glibc read stack boundaries from memory with zero
 * /proc syscalls while keeping ProcAccess.NONE intact.
 */
extern int __real_main(int argc, char **argv);

typedef struct {
    int argc;
    char **argv;
    int exit_code;
} MainArgs;

static void *run_main_thread(void *raw) {
    MainArgs *args = (MainArgs *)raw;
    args->exit_code = __real_main(args->argc, args->argv);
    return NULL;
}

int __wrap_main(int argc, char **argv) {
    MainArgs args = { .argc = argc, .argv = argv, .exit_code = 1 };
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        return 1;
    }
    const size_t min_stack = 4u * 1024u * 1024u;
#ifdef PTHREAD_STACK_MIN
    const size_t pthread_min = (size_t)PTHREAD_STACK_MIN;
    const size_t stack_size = min_stack < pthread_min ? pthread_min : min_stack;
#else
    const size_t stack_size = min_stack;
#endif
    if (pthread_attr_setstacksize(&attr, stack_size) != 0) {
        pthread_attr_destroy(&attr);
        return 1;
    }
    pthread_t thread;
    int rc = pthread_create(&thread, &attr, run_main_thread, &args);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        return 1;
    }
    if (pthread_join(thread, NULL) != 0) {
        return 1;
    }
    return args.exit_code;
}
