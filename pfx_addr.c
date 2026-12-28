
#include "pfx_addr.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include<string.h>
#include <ctype.h>

void pfx_addr2str(pfx_ipaddr_t addr, char* str, ssize_t strlen) {
	if (addr.addrtype == v4) {
		snprintf(str, strlen, "%d.%d.%d.%d",
			(addr.addr.v4&0xff000000U)>>24, 
			(addr.addr.v4&0xff0000U)>>16, 
			(addr.addr.v4&0xff00U)>>8, 
			(addr.addr.v4&0xffU));
	} else {
		struct sockaddr_in6 sa;

		if ( (addr.addr.v6.h == 0) && ((addr.addr.v6.l >> 32) == 0xffffU) ) { // only ::ffff:0:0/96
			snprintf(str, strlen, "::ffff:%llx:%llx", 
				(unsigned long long)(addr.addr.v6.l&0xffff0000U)>>16,
				(unsigned long long)(addr.addr.v6.l&0xffffU));
		} else {
			sa.sin6_addr.s6_addr[0]  = (addr.addr.v6.h >> 56) & 0xff;
			sa.sin6_addr.s6_addr[1]  = (addr.addr.v6.h >> 48) & 0xff;
			sa.sin6_addr.s6_addr[2]  = (addr.addr.v6.h >> 40) & 0xff;
			sa.sin6_addr.s6_addr[3]  = (addr.addr.v6.h >> 32) & 0xff;
			sa.sin6_addr.s6_addr[4]  = (addr.addr.v6.h >> 24) & 0xff;
			sa.sin6_addr.s6_addr[5]  = (addr.addr.v6.h >> 16) & 0xff;
			sa.sin6_addr.s6_addr[6]  = (addr.addr.v6.h >>  8) & 0xff;
			sa.sin6_addr.s6_addr[7]  = (addr.addr.v6.h >>  0) & 0xff;
			sa.sin6_addr.s6_addr[8]  = (addr.addr.v6.l >> 56) & 0xff;
			sa.sin6_addr.s6_addr[9]  = (addr.addr.v6.l >> 48) & 0xff;
			sa.sin6_addr.s6_addr[10] = (addr.addr.v6.l >> 40) & 0xff;
			sa.sin6_addr.s6_addr[11] = (addr.addr.v6.l >> 32) & 0xff;
			sa.sin6_addr.s6_addr[12] = (addr.addr.v6.l >> 24) & 0xff;
			sa.sin6_addr.s6_addr[13] = (addr.addr.v6.l >> 16) & 0xff;
			sa.sin6_addr.s6_addr[14] = (addr.addr.v6.l >>  8) & 0xff;
			sa.sin6_addr.s6_addr[15] = (addr.addr.v6.l >>  0) & 0xff;
			inet_ntop(AF_INET6, &(sa.sin6_addr), str, strlen);
		}
	}
}


// parse the prefix length behind '/': must start with a digit and be <= maxmask
// it has to end there: /1o isn't /1 and /0.0.0.255 isn't /0, but "192.0.2.7/31 (unaligned)" or "10.0.0.0/8," is ok
static int pfx_parsemask(const char *s, long maxmask, unsigned char *mask) {
	char *end;
	long m;

	if (*s < '0' || *s > '9') {
		return 0;
	}
	m = strtol(s, &end, 10);
	if (m > maxmask) {
		return 0;
	}
	if (isalnum((unsigned char)*end) || (*end == '.' && isdigit((unsigned char)end[1]))) {
		return 0;
	}
	*mask = (unsigned char) m;
	return 1;
}

// parse a dotted IPv4 address with 1-4 parts, missing parts at the end are 0 (10.5 => 10.5.0.0)
// parts are always decimal: 010 is 10, not 8 as with inet_aton
// returns the number of parts or 0, if it's not a valid address
static int pfx_parsev4(const char *s, pfx_v4addr_t *v4addr) {
	pfx_v4addr_t a = 0;
	int parts;

	for (parts=1; parts<=4; parts++) {
		unsigned int v = 0;

		if (*s < '0' || *s > '9') {
			return 0;
		}
		while (*s >= '0' && *s <= '9') {
			v = v*10 + (*s++ - '0');
			if (v > 255) {
				return 0;
			}
		}
		a = (a<<8) | v;
		if (!*s) {
			*v4addr = a<<(8*(4-parts));
			return parts;
		}
		if (*s++ != '.') {
			return 0;
		}
	}
	return 0; // more than 4 parts
}

// there's no prefix length directly behind the address, so what about the rest of the line?
//  1: single address     10.0.0.1  "10.0.0.1 comment"  10.0.0.1;  fe80::1%eth0
//  0: not an address     10.5  "42 prefixes"  10.0.0.1abc
// -1: there is a prefix length, but not where it should be
//                        "10.0.0.0 /8"  "10.0.0.0 255.0.0.0"  fe80::1%eth0/64  2001:db8::12g4/64
static int pfx_checkrest(char *rest, int complete) {
	pfx_v4addr_t netmask;

	if (isspace((unsigned char)*rest)) {
		while (isspace((unsigned char)*rest)) {
			rest++;
		}
		if (*rest == '/') {
			rest++;
			rest += strspn(rest, " \t");
			return (isdigit((unsigned char)*rest) ? -1 : complete); // "10.0.0.1 // comment" is ok
		}
		rest[strcspn(rest, " \t\r\n")] = 0;
		if (pfx_parsev4(rest, &netmask)==4 && !(~netmask & (~netmask+1))) {
			return -1;
		}
		return complete;
	}
	if (!complete) {
		return 0;
	}
	// "10.0.0.1," or "10.0.0.1:80" is ok, but have a closer look at letters, % and non-ascii (e.g. a no-break space)
	if ((*rest == '%' || !ispunct((unsigned char)*rest)) && rest[strcspn(rest, "/ \t\r\n")] == '/') {
		return -1;
	}
	return !isalnum((unsigned char)*rest);
}

// returns 1 if ok, 2 if ok, but there's something else behind it (other than whitespace or a # comment),
// 0 if it's not a prefix and -1 if the prefix length doesn't follow the address directly
int pfx_str2addr(pfx_ipaddr_t *addr, unsigned char *mask, char* strarg) {
	char *sptr;
	char *str;
	int retval;
	int complete = 1;
	char savedchar;
	
	if (!strarg) {
		return 0;
	}
	str = strdup(strarg);
	if (!str) {
		fprintf(stderr, "pfx_str2addr: Malloc failure!\n");
		exit(2);
	}
	sptr = str;
	while (*sptr && *sptr != '.' && *sptr != ':' && ((*sptr>='0'&&*sptr<='9') || (*sptr>='a'&&*sptr<='f') || (*sptr>='A'&&*sptr<='F'))) {
		sptr++;
	}
	if (*sptr==':') { // seeing a : we consider this as an IPv6 address in any case
		// cut of temporary "junk" at the end
		struct sockaddr_in6 sa;
		pfx_v4addr_t v4part = 0;
		char *v4str;

		while (*sptr && (*sptr == ':' || *sptr == '.' || (*sptr>='0'&&*sptr<='9') || (*sptr>='a'&&*sptr<='f') || (*sptr>='A'&&*sptr<='F'))) {
			sptr++;
		}
		if (*sptr!='/') {
			*mask = 128;
		} else if (!pfx_parsemask(sptr+1, 128, mask)) {
			free(str);
			return 0;
		}
		savedchar = *sptr;
		*sptr = 0;
		// an IPv4 address at the end (::ffff:192.0.2.1) is up to us, inet_pton might not like leading zeros
		v4str = strrchr(str, ':')+1;
		if (strchr(v4str, '.')) {
			if (pfx_parsev4(v4str, &v4part) != 4) {
				free(str);
				return 0;
			}
			memcpy(v4str, "0:0", 4); // fits, 4 parts are longer
		}
//fprintf(stderr, "calling inet_pton with %s\n", str);
		retval = inet_pton(AF_INET6, str, &(sa.sin6_addr));
		addr->addrtype  = v6;
		addr->addr.v6.h =
			(( (unsigned long long)(sa.sin6_addr.s6_addr[0]))  <<56) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[1]))  <<48) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[2]))  <<40) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[3]))  <<32) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[4]))  <<24) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[5]))  <<16) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[6]))  <<8 ) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[7]))  <<0 );
		addr->addr.v6.l =
			(( (unsigned long long)(sa.sin6_addr.s6_addr[8]))  <<56) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[9]))  <<48) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[10])) <<40) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[11])) <<32) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[12])) <<24) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[13])) <<16) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[14])) <<8 ) +
			(( (unsigned long long)(sa.sin6_addr.s6_addr[15])) <<0) +
			v4part;
	} else { 
		// either it's just a number or we've seen the end or a dot ... IPv4 ...
		// ok, we do not allow by this octal or hex stype IPv4 address presentation
		int parts;
		while (*sptr && (*sptr == '.' || (*sptr>='0'&&*sptr<='9'))) {
			sptr++;
		}
		if (*sptr!='/') {
			*mask = 32;
		} else if (!pfx_parsemask(sptr+1, 32, mask)) {
			free(str);
			return 0;
		}
		savedchar = *sptr;
		*sptr = 0;
		// 10/8 is ok, but without a prefix length we want to see all 4 parts;
		// just 10 or 10.5 might be anything
		parts = pfx_parsev4(str, &(addr->addr.v4));
		retval = (parts>0);
		complete = (parts==4);
		addr->addrtype = v4;
	}
	*sptr = savedchar;
	if (retval && savedchar!='/') {
		retval = pfx_checkrest(sptr, complete);
	}
	if (retval > 0) {
		if (savedchar=='/') {
			sptr++;
			sptr += strspn(sptr, "0123456789");
		}
		while (isspace((unsigned char)*sptr)) {
			sptr++;
		}
		if (*sptr && *sptr != '#') {
			retval = 2;
		}
	}
	free(str);
	return retval;
}

int pfx_masknet(pfx_ipaddr_t net, unsigned char mask, pfx_ipaddr_t *newnet) {
	// we assume the caller gave us equal addr types
	newnet->addrtype = net.addrtype;
	if (newnet->addrtype == v4) {
		if (mask>32) {
			mask = 32;
		}
		newnet->addr.v4 = net.addr.v4 & pfx_v4masks[mask].addr.v4;
		return (newnet->addr.v4==net.addr.v4);
	} else {
		if (mask>128) {
			mask = 128;
		}
		newnet->addr.v6.h = net.addr.v6.h & pfx_v6masks[mask].addr.v6.h;
		newnet->addr.v6.l = net.addr.v6.l & pfx_v6masks[mask].addr.v6.l;
		return (newnet->addr.v6.h==net.addr.v6.h && newnet->addr.v6.l==net.addr.v6.l);
	}
}


pfx_ipaddr_t pfx_v4masks[33];
pfx_ipaddr_t pfx_v6masks[129];
pfx_ipaddr_t pfx_v4middleadds[33];
pfx_ipaddr_t pfx_v6middleadds[129];
pfx_ipaddr_t pfx_v4bits[33];
pfx_ipaddr_t pfx_v6bits[129];

// If your compiler doesn't support construct attribute, then
// remove this and call pfx_addr_init at beginning of main;
static int pfx_addr_isinit = 0;

__attribute__((constructor))
void pfx_addr_init() {
	if (!pfx_addr_isinit) {
		int i;
		
		pfx_addr_isinit=1;
		
		for (i=0; i<33; i++) {
			pfx_v4masks[i].addrtype   = v4;
			pfx_v4middleadds[i].addrtype = v4;
			pfx_v4bits[i].addrtype    = v4;
			pfx_v4masks[i].addr.v4    = (0xffffffffULL<<(32-i))&0xffffffffUL;
			pfx_v4middleadds[i].addr.v4  = (0x100000000ULL>>(i+1));
			pfx_v4bits[i].addr.v4     = ((i)?(1UL<<(i-1)):0);
		}
		for (i=0; i<129; i++) {
			pfx_v6masks[i].addrtype   = v6;
			pfx_v6middleadds[i].addrtype = v6;
			pfx_v6bits[i].addrtype    = v6;

			pfx_v6masks[i].addr.v6.h = ((i<64)?((i==0)?0:(0xffffffffffffffffULL<<(64-i))):0xffffffffffffffffULL);
			pfx_v6masks[i].addr.v6.l = ((i<64)?(0x0000000000000000ULL)        :((i==64)?0:(0xffffffffffffffffULL<<(64-(i-64)))));
			
			pfx_v6middleadds[i].addr.v6.h = ((i<64)?(1ULL<<(63-i)):0);
			pfx_v6middleadds[i].addr.v6.l = ((i<64)?0            :((i<128)?(1ULL<<(128-i-1)):0));
			
			pfx_v6bits[i].addr.v6.h    = ((i>64)?(1ULL<<(i-64-1)):0);
			pfx_v6bits[i].addr.v6.l    = ((i>0&&i<=64)?(1ULL<<(i-1)):0);
		}
	}
}
