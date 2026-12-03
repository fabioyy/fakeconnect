struct s_queue_hdr {
	unsigned long s_addr;
	unsigned long d_addr;
	int sport;
	int dport;
	unsigned long seq;
	unsigned long ack;
	int status;
	
	
	struct s_queue_hdr * s_right;
	struct s_queue_hdr * s_left;
};
struct s_queue {
	struct s_queue_hdr * s_first;
	struct s_queue_hdr * s_last;
};

int send_syn(int socket, char *source, char *dest, unsigned long seq, int sport, int dport);
int send_ack(int socket, char *source, char *dest, int sport, int dport, unsigned long seq, unsigned long ack);
int i_send_ack(int socket, unsigned long source, unsigned long dest, int sport, int dport, unsigned long seq, unsigned long ack);
int send_data(int socket, char *source, char *dest, int sport, int dport, unsigned long seq, unsigned long ack, char *data, int data_size);
int i_send_data(int socket, unsigned long source, unsigned long dest, int sport, int dport, unsigned long seq, unsigned long ack, char *data, int data_size);

