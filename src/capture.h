struct s_packet_hdr {
    int sock;

    char packet_data[1500];
    int  packet_size;

    struct tcphdr * tcp;
    struct ip * ip;
};

struct s_packet_hdr *sock_capture_init(void);
int sock_capture(struct s_packet_hdr *s_packet);
