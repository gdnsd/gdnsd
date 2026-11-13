# Basic dynamic resource tests

use _GDT ();
use Net::DNS;
use Test::More tests => 7;

my $optrr_req_nsid = Net::DNS::RR->new(
    type => "OPT",
    class => 'IN',
    version => 0,
    name => "",
    size => 1024,
    rcode => 0,
    flags => 0,
);
_GDT::optrr_option_set($optrr_req_nsid, 'NSID', '');

my $optrr_nsid = Net::DNS::RR->new(
    type => "OPT",
    class => 'IN',
    version => 0,
    name => "",
    size => 1024,
    rcode => 0,
    flags => 0,
);
_GDT::optrr_option_set($optrr_nsid, 'NSID', pack('H*', '6578616D706C65'));

my $optrr_nonsid = Net::DNS::RR->new(
    type => "OPT",
    class => 'IN',
    version => 0,
    name => "",
    size => 1024,
    rcode => 0,
    flags => 0,
);

my $pid = _GDT->test_spawn_daemon();

_GDT->test_dns(
    qname => 'com', qtype => 'A',
    answer => 'com 43200 A 192.0.2.3',
);

_GDT->test_dns(
    qname => 'www.com', qtype => 'A',
    q_optrr => $optrr_req_nsid,
    answer => 'www.com 43200 A 192.0.2.4',
    addtl => $optrr_nsid,
    stats => [qw/udp_reqs noerror edns/],
);

# Two NSID requests in one OPT RR get one NSID response option
my $qpacket_dup_nsid = pack('nCCnnnn', 4322, 0, 0, 1, 0, 0, 1)
    . "\x03www\x03com\x00" . pack('nn', 1, 1)
    . pack('CnnNn', 0, 41, 1024, 0, 8)
    . pack('nnnn', 3, 0, 3, 0);
_GDT->test_dns(
    v4_only => 1,
    qid => 4322,
    qname => 'www.com', qtype => 'A',
    qpacket_raw => $qpacket_dup_nsid,
    answer => 'www.com 43200 A 192.0.2.4',
    addtl => $optrr_nsid,
    stats => [qw/udp_reqs noerror edns/],
);

_GDT->test_dns(
    resopts => { usevc => 0, igntc => 0, udppacketsize => 32000 },
    qname => 'www.com', qtype => 'A',
    answer => 'www.com 43200 A 192.0.2.4',
    addtl => $optrr_nonsid,
    stats => [qw/udp_reqs noerror edns/],
);

# This test covers using an SOA record
#  that isn't the first rrset stored in a node.
_GDT->test_dns(
    qname => 'foo.com', qtype => 'A',
    header => { rcode => 'NXDOMAIN' },
    auth => 'com 900 SOA ns1.com dns-admin.com 1 7200 1800 259200 900',
    stats => [qw/udp_reqs nxdomain/],
);

_GDT->test_kill_daemon($pid);
