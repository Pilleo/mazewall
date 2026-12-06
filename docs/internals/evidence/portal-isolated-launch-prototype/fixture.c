#include <jni.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>

JNIEXPORT jint JNICALL Java_Fixture_receiveFixtureByte(JNIEnv *env, jclass type) {
    (void)env;
    (void)type;
    unsigned char byte;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr message = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)
    };
    if (recvmsg(STDIN_FILENO, &message, MSG_CMSG_CLOEXEC) != 1) return -1;
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS
        || header->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    ssize_t size = read(fd, &byte, 1);
    close(fd);
    return size == 1 && !(message.msg_flags & MSG_CTRUNC) ? byte : -1;
}
