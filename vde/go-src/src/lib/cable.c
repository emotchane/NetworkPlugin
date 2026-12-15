/* A cable between two interfaces, with link state.
 *
 * A network in `cable` mode has no VDE switch. One thread of the plugin holds the taps of its two
 * interfaces, copies the frames between them, and gives each end the carrier the other end deserves:
 * an end has its carrier when the other end is plugged and administratively up.
 *
 * Whether an interface is up is read from a netlink socket opened in the network namespace of its
 * container. The tap is plugged while it is still in the namespace of the plugin, before Docker moves
 * and renames it: it is recognised in its namespace by the name TUNGETIFF gives, then followed by its index.
 *
 * Every descriptor of a cable belongs to its thread. The plugin asks it (join, leave, stop) one request at
 * a time, and waits for the answer. */
#define _GNU_SOURCE
#include "cable.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#ifndef TUNSETCARRIER
#define TUNSETCARRIER _IOW('T', 226, int)
#endif
#define LOWER_UP 0x10000        /* IFF_LOWER_UP of linux/if.h, which cannot be included with net/if.h */
#define FRAME_MAX 65536
#define MESSAGES_MAX 32768
#define BURST 64                /* Frames copied from an end before the other one is looked at */

enum request { REQUEST_NONE, REQUEST_JOIN, REQUEST_LEAVE, REQUEST_STOP };

struct end {
    int used;                   /* An endpoint has this end, until it leaves */
    int tap, nl;                /* -1 when closed (e.g. the interface was deleted by its container) */
    int ifindex;                /* Index in its namespace, 0 when it was not seen there yet */
    int up;                     /* Administratively up */
    int lower_up;               /* Carrier reported by the kernel, only meaningful when the interface is up */
    int asked;                  /* Last carrier given to the tap */
};

struct cable {
    char name[32];
    pthread_t thread;
    struct end ends[2];
    int wake;                   /* eventfd, written when a request waits */
    pthread_mutex_t lock;       /* Protects the request and its answer */
    pthread_cond_t answered;
    enum request request;
    int request_tap, request_nl, request_end;
    int answer;
    char messages[MESSAGES_MAX] __attribute__((aligned(NLMSG_ALIGNTO)));
    char frame[FRAME_MAX];
};

static void say(const struct cable *c, const char *format, ...) {
    char text[256];
    va_list arguments;

    va_start(arguments, format);
    vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    fprintf(stderr, "Cable %s: %s\n", c->name, text);
}

/* Delete the tap through its descriptor: a tap which is not persistent goes with it. This works in any
 * network namespace, whatever the name and the index the interface has there. */
static void delete_tap(int fd) {
    ioctl(fd, TUNSETPERSIST, 0);
    close(fd);
}

static int plugged(const struct end *e) {
    return e->used && e->tap >= 0;
}

/* Nothing is left of the interface of an end: the end stays taken until its endpoint leaves */
static void close_end(struct end *e) {
    if (e->tap >= 0)
        delete_tap(e->tap);
    if (e->nl >= 0)
        close(e->nl);
    e->tap = e->nl = -1;
    e->ifindex = e->up = e->lower_up = e->asked = 0;
}

/* Give each end the carrier the other end deserves */
static void set_carriers(struct cable *c) {
    for (int i = 0; i < 2; i++) {
        struct end *e = &c->ends[i], *peer = &c->ends[1 - i];
        int carrier = plugged(peer) && peer->up;

        if (!plugged(e))
            continue;
        /* Set again when the container changed the carrier itself (`ip link set eth0 carrier on`) */
        if (e->asked == carrier && !(e->up && e->lower_up != carrier))
            continue;

        if (ioctl(e->tap, TUNSETCARRIER, &carrier) < 0 && e->asked != carrier)
            say(c, "unable to set the carrier of end %d: %s", i, strerror(errno));
        e->asked = carrier;
        e->lower_up = carrier;  /* Until netlink says otherwise */
    }
}

/* Read the current name of the interface of an end, wherever it is. Returns -1 when it was deleted. */
static int interface_name(const struct end *e, char *name) {
    struct ifreq ifr;

    memset(&ifr, 0, sizeof(ifr));
    if (ioctl(e->tap, TUNGETIFF, &ifr) < 0)
        return -1;
    memcpy(name, ifr.ifr_name, IFNAMSIZ);
    name[IFNAMSIZ - 1] = '\0';

    return 0;
}

/* Ask the namespace of an end for all its interfaces: the answers are read like the notifications */
static void ask_links(struct cable *c, int i) {
    struct {
        struct nlmsghdr header;
        struct ifinfomsg info;
    } request;
    struct sockaddr_nl kernel;

    memset(&request, 0, sizeof(request));
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.info));
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.info.ifi_family = AF_UNSPEC;
    memset(&kernel, 0, sizeof(kernel));
    kernel.nl_family = AF_NETLINK;
    if (sendto(c->ends[i].nl, &request, request.header.nlmsg_len, 0, (struct sockaddr *) &kernel, sizeof(kernel)) < 0)
        say(c, "unable to ask the state of end %d: %s", i, strerror(errno));
}

static const char *name_in(const struct nlmsghdr *message) {
    struct ifinfomsg *info = NLMSG_DATA(message);
    int left = (int) IFLA_PAYLOAD(message);

    for (struct rtattr *a = IFLA_RTA(info); RTA_OK(a, left); a = RTA_NEXT(a, left))
        if (a->rta_type == IFLA_IFNAME)
            return RTA_DATA(a);

    return "";
}

static void on_link(struct cable *c, int i, const struct nlmsghdr *message) {
    struct end *e = &c->ends[i];
    const struct ifinfomsg *info = NLMSG_DATA(message);
    char name[IFNAMSIZ];

    if (message->nlmsg_type != RTM_NEWLINK && message->nlmsg_type != RTM_DELLINK)
        return;
    /* The AF_BRIDGE messages are about a bridge port: a port which leaves its bridge is a RTM_DELLINK */
    if (info->ifi_family != AF_UNSPEC)
        return;

    if (message->nlmsg_type == RTM_DELLINK) {
        if (info->ifi_index != e->ifindex)
            return;
        /* Deleted, or moved to another namespace where its state is unknown */
        if (interface_name(e, name) < 0)
            close_end(e);
        else
            e->ifindex = e->up = e->lower_up = 0;
        return;
    }

    if (e->ifindex == 0) {
        if (interface_name(e, name) < 0) {
            close_end(e);
            return;
        }
        if (strcmp(name, name_in(message)) != 0)
            return;
        e->ifindex = info->ifi_index;
    } else if (info->ifi_index != e->ifindex) {
        return;
    }

    e->up = (info->ifi_flags & IFF_UP) != 0;
    e->lower_up = (info->ifi_flags & LOWER_UP) != 0;
}

static void on_netlink(struct cable *c, int i) {
    struct end *e = &c->ends[i];

    while (plugged(e)) {
        ssize_t received = recv(e->nl, c->messages, MESSAGES_MAX, MSG_DONTWAIT);
        if (received <= 0) {
            if (received < 0 && errno == EINTR)
                continue;
            if (received < 0 && errno == ENOBUFS) {
                /* Notifications were lost */
                ask_links(c, i);
                continue;
            }
            if (received < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                say(c, "unable to read the state of end %d: %s", i, strerror(errno));
                close_end(e);
            }
            return;
        }

        int left = (int) received;
        for (struct nlmsghdr *m = (struct nlmsghdr *) c->messages; plugged(e) && NLMSG_OK(m, left);
             m = NLMSG_NEXT(m, left))
            on_link(c, i, m);
    }
}

static void on_frames(struct cable *c, int i) {
    struct end *e = &c->ends[i], *peer = &c->ends[1 - i];

    for (int n = 0; n < BURST; n++) {
        ssize_t length = read(e->tap, c->frame, FRAME_MAX);
        if (length < 0) {
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                close_end(e);
            return;
        }

        /* A frame the other end cannot take (interface down, for instance) is lost, as on a cable */
        if (plugged(peer))
            write(peer->tap, c->frame, (size_t) length);
    }
}

/* Answer the request of the plugin. Returns 1 when the cable must end. */
static int on_request(struct cable *c) {
    uint64_t count;
    int stop = 0;

    if (read(c->wake, &count, sizeof(count)) < 0 && errno != EAGAIN)
        say(c, "unable to read the requests: %s", strerror(errno));

    pthread_mutex_lock(&c->lock);
    if (c->request != REQUEST_NONE) {
        c->answer = -1;
        if (c->request == REQUEST_JOIN) {
            int i = !c->ends[0].used ? 0 : !c->ends[1].used ? 1 : -1;
            if (i >= 0) {
                struct end *e = &c->ends[i];
                e->used = 1;
                e->tap = c->request_tap;
                e->nl = c->request_nl;
                c->answer = i;
            }
        } else if (c->request == REQUEST_LEAVE) {
            if (c->request_end == 0 || c->request_end == 1) {
                close_end(&c->ends[c->request_end]);
                c->ends[c->request_end].used = 0;
                c->answer = 0;
            }
        } else {
            stop = 1;
            c->answer = 0;
        }
        c->request = REQUEST_NONE;
        pthread_cond_signal(&c->answered);
    }
    pthread_mutex_unlock(&c->lock);

    return stop;
}

static void *run_cable(void *arg) {
    struct cable *c = (struct cable *) arg;
    sigset_t all;

    /* The signals of the process are for its other threads */
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);

    while (1) {
        /* A negative descriptor is ignored */
        struct pollfd pfd[] = {{c->wake,        POLLIN, 0},
                               {c->ends[0].tap, POLLIN, 0},
                               {c->ends[0].nl,  POLLIN, 0},
                               {c->ends[1].tap, POLLIN, 0},
                               {c->ends[1].nl,  POLLIN, 0}};
        if (poll(pfd, 5, -1) < 0) {
            if (errno == EINTR)
                continue;
            /* The requests are still answered, otherwise the plugin would wait for ever */
            say(c, "poll: %s", strerror(errno));
            usleep(100000);
            pfd[0].revents = POLLIN;
        }

        for (int i = 0; i < 2; i++) {
            struct end *e = &c->ends[i];
            short tap_events = pfd[1 + 2 * i].revents, nl_events = pfd[2 + 2 * i].revents;

            if (nl_events != 0 && plugged(e))
                on_netlink(c, i);
            if ((tap_events & POLLIN) && plugged(e))
                on_frames(c, i);
            /* The interface was deleted, by its container for instance: poll would report it at once, for ever */
            if ((tap_events & POLLERR) && plugged(e))
                close_end(e);
        }

        if (pfd[0].revents != 0 && on_request(c))
            break;

        set_carriers(c);
    }

    close_end(&c->ends[0]);
    close_end(&c->ends[1]);

    return NULL;
}

/* Send a request to the thread of the cable and wait for its answer. The plugin handles one Docker
 * request at a time, hence there is never another one waiting. */
static int ask(struct cable *c, enum request request, int tap, int nl, int end) {
    uint64_t one = 1;
    int answer;

    pthread_mutex_lock(&c->lock);
    c->request = request;
    c->request_tap = tap;
    c->request_nl = nl;
    c->request_end = end;
    if (write(c->wake, &one, sizeof(one)) < 0)
        say(c, "unable to send a request: %s", strerror(errno));
    while (c->request != REQUEST_NONE)
        pthread_cond_wait(&c->answered, &c->lock);
    answer = c->answer;
    pthread_mutex_unlock(&c->lock);

    return answer;
}

struct netlink_job {
    const char *ns;
    int fd;
    int error;
};

/* Open a netlink socket which tells the changes of the interfaces of a network namespace. This is done in a
 * thread of its own, which ends at once: no thread of the plugin must stay in that namespace. */
static void *open_netlink(void *arg) {
    struct netlink_job *job = (struct netlink_job *) arg;
    struct sockaddr_nl address;
    int ns = open(job->ns, O_RDONLY | O_CLOEXEC);

    if (ns < 0 || setns(ns, CLONE_NEWNET) < 0)
        goto exit_failure;

    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    address.nl_groups = RTMGRP_LINK;
    if ((job->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE)) < 0)
        goto exit_failure;
    if (bind(job->fd, (struct sockaddr *) &address, sizeof(address)) < 0)
        goto exit_failure;

    close(ns);
    return NULL;

    exit_failure:
    job->error = errno;
    if (job->fd >= 0)
        close(job->fd);
    job->fd = -1;
    if (ns >= 0)
        close(ns);
    return NULL;
}

uintptr_t cable_create(const char *name) {
    struct cable *c = calloc(1, sizeof(struct cable));
    if (c == NULL)
        return 0;

    snprintf(c->name, sizeof(c->name), "%s", name);
    for (int i = 0; i < 2; i++)
        c->ends[i].tap = c->ends[i].nl = -1;

    if ((c->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) < 0) {
        free(c);
        return 0;
    }

    pthread_mutex_init(&c->lock, NULL);
    pthread_cond_init(&c->answered, NULL);
    if (pthread_create(&c->thread, NULL, run_cable, c) != 0) {
        pthread_mutex_destroy(&c->lock);
        pthread_cond_destroy(&c->answered);
        close(c->wake);
        free(c);
        return 0;
    }

    return (uintptr_t) c;
}

int cable_join(uintptr_t cable, const char *tap_name, const char *ns, char *error, size_t size) {
    struct netlink_job job = {ns, -1, 0};
    struct ifreq ifr;
    pthread_t thread;
    int off = 0, end;
    int tap = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);

    if (tap < 0) {
        snprintf(error, size, "/dev/net/tun: %s", strerror(errno));
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", tap_name);
    if (ioctl(tap, TUNSETIFF, &ifr) < 0) {
        snprintf(error, size, "%s", strerror(errno));
        close(tap);
        return -1;
    }

    /* No carrier until the other end is up */
    if (ioctl(tap, TUNSETCARRIER, &off) < 0) {
        snprintf(error, size, "unable to set the carrier: %s", strerror(errno));
        goto exit_failure;
    }

    if (pthread_create(&thread, NULL, open_netlink, &job) != 0) {
        snprintf(error, size, "unable to create a thread");
        goto exit_failure;
    }
    pthread_join(thread, NULL);
    if (job.fd < 0) {
        snprintf(error, size, "network namespace %s: %s", ns, strerror(job.error));
        goto exit_failure;
    }

    if ((end = ask((struct cable *) cable, REQUEST_JOIN, tap, job.fd, -1)) < 0) {
        snprintf(error, size, "a cable joins two interfaces, and this one already has both");
        close(job.fd);
        goto exit_failure;
    }

    return end;

    exit_failure:
    delete_tap(tap);
    return -1;
}

void cable_leave(uintptr_t cable, int end) {
    ask((struct cable *) cable, REQUEST_LEAVE, -1, -1, end);
}

void cable_delete(uintptr_t cable) {
    struct cable *c = (struct cable *) cable;

    ask(c, REQUEST_STOP, -1, -1, -1);
    pthread_join(c->thread, NULL);
    pthread_mutex_destroy(&c->lock);
    pthread_cond_destroy(&c->answered);
    close(c->wake);
    free(c);
}
