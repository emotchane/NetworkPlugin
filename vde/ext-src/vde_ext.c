#define _GNU_SOURCE
#include <poll.h>
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <net/if.h>
#include <string.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <libvdeplug.h>
#include <sys/signalfd.h>
#include <linux/if_tun.h>
#include <arpa/inet.h>
#include <string.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/virtio_net.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <sys/uio.h>
#include <linux/limits.h>

struct vde_ext {
    pthread_mutex_t mutex;
    int plugged;
    char *name;
    char *url;
};

static char pid_path[PATH_MAX];

static pthread_t *th_ptr;
void vde_ext_unplug() {
    if (th_ptr != NULL) {
        pthread_kill(*th_ptr, SIGUSR1);
    }

    free(th_ptr);
}

static void sig_handler(int sig)
{
    vde_ext_unplug();

    unlink(pid_path);

    signal(sig, SIG_DFL);
}

static void save_pidfile()
{
	int fd = open(pid_path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	FILE *f;
	if (fd == -1) {
        fprintf(stderr, "Error while opening pid fd.\n");
		return;
	}

	if ((f = fdopen(fd, "w")) == NULL) {
        fprintf(stderr, "Error while opening pid file.\n");
		return;
	}

	if (fprintf(f, "%ld\n", (long int) getpid()) <= 0) {
        fprintf(stderr, "Error while printing pid in file.\n");
		return;
	}

	fclose(f);
}

/* What the socket gives for a frame: a header which describes it, then the frame. The kernel merges the TCP
 * segments of a connection in frames of up to 64 kB (GRO), far over the MTU and without a TCP checksum. */
#define EXT_FRAMESIZE (65536 + ETH_HLEN + 8)
#define EXT_BUFSIZE (sizeof(struct virtio_net_hdr) + EXT_FRAMESIZE)
/* Ethernet with two 802.1Q tags, then IPv4 and TCP with all their options */
#define EXT_MAXHEADERS (ETH_HLEN + 8 + 60 + 60)

#define TCP_FIN 0x01
#define TCP_PSH 0x08
#define TCP_CWR 0x80

static uint16_t get16(const uint8_t *p) {
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return ntohs(value);
}

static void put16(uint8_t *p, uint16_t value) {
    value = htons(value);
    memcpy(p, &value, sizeof(value));
}

static uint32_t get32(const uint8_t *p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return ntohl(value);
}

static void put32(uint8_t *p, uint32_t value) {
    value = htonl(value);
    memcpy(p, &value, sizeof(value));
}

/* The Internet checksum: the words are added as they are in memory, and the result is stored the same way */
static uint64_t add_words(const uint8_t *data, size_t len, uint64_t sum) {
    uint32_t word;
    for (; len >= sizeof(word); data += sizeof(word), len -= sizeof(word)) {
        memcpy(&word, data, sizeof(word));
        sum += word;
    }
    if (len > 0) {
        word = 0;
        memcpy(&word, data, len);
        sum += word;
    }
    return sum;
}

static void put_checksum(uint8_t *p, uint64_t sum) {
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    uint16_t checksum = ~sum;
    memcpy(p, &checksum, sizeof(checksum));
}

/* Send a merged TCP frame as the segments it was made of, each with its own headers and checksums.
 * The headers of a segment are written just before its data, over the data of the one already sent. */
static void send_segments(VDECONN *conn, uint8_t *frame, size_t len, size_t segment_size) {
    uint8_t headers[EXT_MAXHEADERS];
    size_t type = 2 * ETH_ALEN;
    for (int tags = 0; tags < 2 && (get16(frame + type) == ETH_P_8021Q || get16(frame + type) == ETH_P_8021AD); tags++)
        type += 4;

    size_t ip = type + 2, tcp;
    int ipv6 = get16(frame + type) == ETH_P_IPV6;
    if (ipv6 && len >= ip + 60 && frame[ip + 6] == IPPROTO_TCP)
        tcp = ip + 40;
    else if (get16(frame + type) == ETH_P_IP && len >= ip + 40 && frame[ip + 9] == IPPROTO_TCP)
        tcp = ip + (frame[ip] & 0x0f) * 4;
    else
        return;

    if (tcp < ip + 20 || len < tcp + 20)
        return;

    size_t headers_len = tcp + (frame[tcp + 12] >> 4) * 4;
    if (headers_len < tcp + 20 || len <= headers_len || segment_size == 0 || headers_len + segment_size > VDE_ETHBUFSIZE)
        return;

    memcpy(headers, frame, headers_len);
    uint16_t id = get16(headers + ip + 4);
    uint32_t seq = get32(headers + tcp + 4);

    size_t data_len = len - headers_len;
    for (size_t sent = 0; sent < data_len; sent += segment_size) {
        size_t segment_len = data_len - sent < segment_size ? data_len - sent : segment_size;
        size_t tcp_len = headers_len - tcp + segment_len;
        uint8_t *segment = frame + sent;
        memcpy(segment, headers, headers_len);

        uint64_t sum;
        if (ipv6) {
            put16(segment + ip + 4, tcp_len);
            sum = add_words(segment + ip + 8, 32, 0);
        } else {
            put16(segment + ip + 2, tcp - ip + tcp_len);
            put16(segment + ip + 4, id++);
            put16(segment + ip + 10, 0);
            put_checksum(segment + ip + 10, add_words(segment + ip, tcp - ip, 0));
            sum = add_words(segment + ip + 12, 8, 0);
        }

        put32(segment + tcp + 4, seq + sent);
        if (sent > 0)
            segment[tcp + 13] &= ~TCP_CWR;
        if (sent + segment_len < data_len)
            segment[tcp + 13] &= ~(TCP_FIN | TCP_PSH);
        put16(segment + tcp + 16, 0);
        sum += htons(IPPROTO_TCP) + (uint64_t) htonl(tcp_len);
        put_checksum(segment + tcp + 16, add_words(segment + tcp, tcp_len, sum));

        vde_send(conn, segment, headers_len + segment_len, 0);
    }
}

/* Send a frame of the external interface to the switch, as it was on the wire */
static void send_frame(VDECONN *conn, const struct virtio_net_hdr *hdr, uint8_t *frame, size_t len) {
    uint8_t gso_type = hdr->gso_type & ~VIRTIO_NET_HDR_GSO_ECN;
    if (gso_type == VIRTIO_NET_HDR_GSO_TCPV4 || gso_type == VIRTIO_NET_HDR_GSO_TCPV6) {
        send_segments(conn, frame, len, hdr->gso_size);
        return;
    }

    if (gso_type != VIRTIO_NET_HDR_GSO_NONE || len > VDE_ETHBUFSIZE)
        return;

    /* A frame made on this host (by a container or a virtual machine), whose checksum was left to the card */
    if (hdr->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) {
        size_t start = hdr->csum_start, field = start + hdr->csum_offset;
        if (field + 2 > len)
            return;
        put_checksum(frame + field, add_words(frame + start, len - start, 0));
        /* For UDP, 0 means that there is no checksum */
        if (get16(frame + field) == 0)
            put16(frame + field, 0xffff);
    }

    vde_send(conn, frame, len, 0);
}

void *plug_vde(void *arg) {
    VDECONN *conn = NULL;
    int sigfd = -1;
    sigset_t mask;
    struct vde_ext *ext_info = (struct vde_ext *) arg;

    struct ifreq ifr;
	size_t if_name_len = strlen(ext_info->name);
	int sockfd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (sockfd < 0) {
        fprintf(stderr, "Failed to open socket for interface %s.\n", ext_info->name);
        goto exit_failure;
	}

	if (if_name_len < sizeof(ifr.ifr_name)) {
		memcpy(ifr.ifr_name, ext_info->name, if_name_len);
		ifr.ifr_name[if_name_len] = 0;
	} else {
        fprintf(stderr, "Interface name %s is longer than maximum allowed (%ld).\n", ext_info->name, sizeof(ifr.ifr_name));
		close(sockfd);
		goto exit_failure;
	}

	int res = ioctl(sockfd, SIOCGIFINDEX, &ifr);
    if (res != 0) {
        fprintf(stderr, "Unable to find interface index for name %s.\n", ext_info->name);
	    close(sockfd);
	    goto exit_failure;
    }

    struct sockaddr_ll sa;
    socklen_t fromlen = sizeof(sa);
	memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ALL);
    sa.sll_ifindex = ifr.ifr_ifindex;

    int vnet_hdr = 1;
    if (setsockopt(sockfd, SOL_PACKET, PACKET_VNET_HDR, &vnet_hdr, sizeof(vnet_hdr)) < 0) {
        fprintf(stderr, "Unable to get the description of the frames of interface %s.\n", ext_info->name);
        close(sockfd);
        goto exit_failure;
    }

    fcntl(sockfd, F_SETFL, O_NONBLOCK);
	int ss = bind(sockfd, (const struct sockaddr *) &sa, sizeof(sa));
	if (ss < 0) {
        fprintf(stderr, "Unable to bind socket on interface index %d.\n", sa.sll_ifindex);
        close(sockfd);
        goto exit_failure;
    }

    if ((conn = vde_open(ext_info->url, "kathara", NULL)) == NULL) {
        close(sockfd);
        goto exit_failure;
    }

    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);
    if ((sigfd = signalfd(-1, &mask, SFD_CLOEXEC)) == -1) {
        fprintf(stderr, "Unable to create signal fd for interface %s.\n", ext_info->name);
        vde_close(conn);
        close(sockfd);
        goto exit_failure;
    }

    pthread_mutex_unlock(&ext_info->mutex);

    int n = 0;
    uint8_t buf[EXT_BUFSIZE];
    struct virtio_net_hdr hdr, plain_hdr = {0};
    struct pollfd pfd[] = {{vde_datafd(conn), POLLIN, 0},
                           {sockfd,           POLLIN, 0},
                           {sigfd,            POLLIN, 0}};
    while (ppoll(pfd, 3, NULL, &mask) >= 0) {
        if (pfd[0].revents & POLLIN) {
            n = vde_recv(conn, buf, VDE_ETHBUFSIZE, 0);
            if (n == 0)
                goto terminate;

            struct iovec frame[] = {{&plain_hdr, sizeof(plain_hdr)}, {buf, n}};
            writev(sockfd, frame, 2);
        }

        /* The interface went down: poll reports the error of the socket at once, for ever, until it is read.
         * The kernel attaches the socket to the interface again when it comes back up. */
        if (pfd[1].revents & POLLERR) {
            int error;
            socklen_t error_len = sizeof(error);
            getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &error, &error_len);
        }

        if (pfd[1].revents & POLLIN) {
            struct sockaddr_ll recv_addr;
	        socklen_t fromlen = sizeof(recv_addr);
            n = recvfrom(sockfd, buf, sizeof(buf), MSG_TRUNC, (struct sockaddr *) &recv_addr, &fromlen);
            if (n == 0)
                goto terminate;

            /* With MSG_TRUNC, n is the real length of a frame longer than the buffer */
            if (n > (int) (sizeof(hdr) + ETH_HLEN) && n <= (int) sizeof(buf) && recv_addr.sll_pkttype != PACKET_OUTGOING) {
                memcpy(&hdr, buf, sizeof(hdr));
                send_frame(conn, &hdr, buf + sizeof(hdr), n - sizeof(hdr));
            }
        }

        if (pfd[2].revents & POLLIN) {
            goto terminate;
        }
    }

    terminate:
    vde_close(conn);
    close(sockfd);
    close(sigfd);
    pthread_exit(NULL);

    exit_failure:
    ext_info->plugged = -1;
    pthread_mutex_unlock(&ext_info->mutex);
    pthread_exit(NULL);
}

uintptr_t vde_ext_plug(char *name, char *sock) {
    struct vde_ext ext_info = {PTHREAD_MUTEX_INITIALIZER, 0, name, sock};

    if ((th_ptr = malloc(sizeof(pthread_t))) == NULL)
        return 0;

    pthread_mutex_lock(&ext_info.mutex);
    if (pthread_create(th_ptr, NULL, plug_vde, &ext_info) == 0) {
        pthread_mutex_lock(&ext_info.mutex);

        if (ext_info.plugged != 0) {
            pthread_join(*th_ptr, NULL);
            free(th_ptr);
            th_ptr = NULL;
        }
    } else {
        free(th_ptr);
        th_ptr = NULL;
    }

    pthread_mutex_unlock(&ext_info.mutex);
    pthread_mutex_destroy(&ext_info.mutex);
}

void usage(char **argv) {
    fprintf(stderr, "Usage: %s -s ctl_sock_path -p pid_path eth_name\n", argv[0]);
    exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
    int opt;
    char sock_path[PATH_MAX], eth_name[IFNAMSIZ];
    int daemonize = 0;
    while ((opt = getopt(argc, argv, "s:p:d")) != -1) {
        switch (opt) {
            case 's':
                strncpy(sock_path, optarg, PATH_MAX - 1);
                break;
            case 'p':
                strncpy(pid_path, optarg, PATH_MAX - 1);
                break;
            case 'd':
				daemonize = 1;
				break;
            default: /* '?' */
                usage(argv);
        }
    }

    if (optind < argc)
        strncpy(eth_name, argv[optind], IFNAMSIZ - 1);
	else
		usage(argv); 

    vde_ext_plug(eth_name, sock_path);
    if (th_ptr != NULL) {
        save_pidfile();

        signal(SIGINT, sig_handler);

        pthread_join(*th_ptr, NULL);
    } else {
        exit(EXIT_FAILURE);
    }

    return 0;
}