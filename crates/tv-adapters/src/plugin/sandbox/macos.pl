# Fixed launcher for /usr/bin/perl -MPOSIX -e. No plugin code runs here.
use strict;
use warnings;
die unless getpgrp(0) == $$;

# Seatbelt cannot revoke inherited file descriptions. Enumerate /dev/fd
# instead of assuming that the current soft limit bounds existing descriptors.
opendir(my $dir, '/dev/fd') or die;
my @close;
while (1) {
    $! = 0;
    my $fd = readdir($dir);
    if (!defined($fd)) { die if $!; last }
    next if $fd eq '.' or $fd eq '..';
    die unless $fd =~ /^[0-9]+$/;
    push @close, $fd if $fd > 2 && $fd != fileno($dir);
}
closedir($dir) or die;
for my $fd (@close) { defined(POSIX::close($fd)) or die }

# The fixed cleanup helper needs the same descriptor hygiene, with its own
# connection to the adapter for the entire snapshot lifetime.
if ($ARGV[0] eq '/bin/sh') {
    exec { $ARGV[0] } @ARGV;
    die;
}

die unless $ARGV[0] eq '/usr/bin/sandbox-exec';
# The adapter owns the write end until it reaps the process group leader.
# On unexpected EOF while that leader is still alive, the parent disappeared.
# The watcher is in the private group, so its group ID cannot be recycled.
my $leader = $$;
my $watcher = fork();
die unless defined $watcher;
if ($watcher == 0) {
    # Keep watching the parent pipe during the group's termination grace.
    $SIG{TERM} = 'IGNORE';
    POSIX::close(1);
    POSIX::close(2);
    sysread(STDIN, my $unused, 1);
    kill 9, 0 if getppid() == $leader;
    POSIX::_exit(0);
}

open(STDIN, '<', '/dev/null') or die;
exec { $ARGV[0] } @ARGV;
die;
