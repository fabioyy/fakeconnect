#define __FAVOR_BSD

#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h> 
#include <sys/time.h> 
#include <sys/errno.h> 
#include <net/if.h> 
#include <net/ppp_defs.h> 
#include <arpa/inet.h> 

#include <net/if_ppp.h> 
#include <netinet/if_ether.h> 

#include <netinet/ip.h>
//#include <linux/ip.h> 
#include <linux/tcp.h> 
#include <linux/udp.h> 
#include <linux/icmp.h> 

#include <features.h> 
#include <netpacket/packet.h> 
#include <net/ethernet.h> 
#include <net/if_arp.h> 

#include "capture.h"

struct s_packet_hdr *  sock_capture_init()
{
    struct s_packet_hdr * s_packet;
    int fd;
    
    s_packet = calloc( 1, sizeof( struct s_packet_hdr ) );
    
    if ((fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0) {
	perror("socket");
	exit(1);
    }
    
    s_packet->sock = fd; 
    
    return s_packet;
}


int sock_capture( struct s_packet_hdr * s_packet )
{
    unsigned int fromlen=sizeof( struct sockaddr );
    struct sockaddr_ll fromaddr;
    int link_off;

    if(( s_packet->packet_size = recvfrom( s_packet->sock, s_packet->packet_data, 1500,0,(struct sockaddr *) &fromaddr, &fromlen))<=0){
	return 0;
    }
    
    s_packet->ip = NULL;
    s_packet->tcp = NULL;

    switch (fromaddr.sll_hatype) {
	case ARPHRD_ETHER:
	case ARPHRD_LOOPBACK:
		link_off = 14;
	break;
	case ARPHRD_PPP:
	default:
		link_off = 0;
	break;
    }

    /* Need at least the link header plus a minimal IP header. */
    if (s_packet->packet_size < link_off + (int) sizeof(struct ip)) {
	return 0;
    }

    s_packet->ip = (struct ip *) &s_packet->packet_data[link_off];

    /* Only locate the TCP header for IPv4, honouring any IP options
       (ip_hl words), instead of assuming a fixed 20-byte IP header.
       Validate the header length and that a full TCP header fits in
       the captured frame before exposing the pointer. */
    if (s_packet->ip->ip_v == 4 && s_packet->ip->ip_hl >= 5) {
	int tcp_off = link_off + (s_packet->ip->ip_hl << 2);

	if (tcp_off + (int) sizeof(struct tcphdr) <= s_packet->packet_size) {
	    s_packet->tcp = (struct tcphdr *) &s_packet->packet_data[tcp_off];
	}
    }

    return link_off;
}

