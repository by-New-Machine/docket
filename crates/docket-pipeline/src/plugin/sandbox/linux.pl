# Fixed launcher for /usr/bin/perl -MPOSIX -e. No plugin code runs here.
use strict;
use warnings;
die unless getpgrp(0) == $$;
die unless -l '/proc/self/fd/0' && -l '/proc/self/fd/1' && -l '/proc/self/fd/2';
die unless @ARGV && defined $ARGV[0];

# Bubblewrap forwards extra descriptors to its target. Enumerate /proc/self/fd
# instead of assuming that the current soft limit bounds existing descriptors.
opendir(my $dir, '/proc/self/fd') or die;
defined(my $dirfd = fileno($dir)) or die;
my @close;
while (1) {
    $! = 0;
    my $fd = readdir($dir);
    if (!defined($fd)) { die if $!; last }
    next if $fd eq '.' or $fd eq '..';
    die unless $fd =~ /^[0-9]+$/;
    push @close, $fd if $fd > 2 && $fd != $dirfd;
}
closedir($dir) or die;
for my $fd (@close) { defined(POSIX::close($fd)) or die }

opendir(my $check, '/proc/self/fd') or die;
defined(my $checkfd = fileno($check)) or die;
while (1) {
    $! = 0;
    my $fd = readdir($check);
    if (!defined($fd)) { die if $!; last }
    next if $fd eq '.' or $fd eq '..';
    die unless $fd =~ /^[0-9]+$/;
    die if $fd > 2 && $fd != $checkfd;
}
closedir($check) or die;

# The fixed cleanup helper needs the same descriptor hygiene, with its own
# connection to the adapter on fd 0 for the entire snapshot lifetime.
if ($ARGV[0] eq '/usr/bin/sh') {
    exec { $ARGV[0] } @ARGV;
    die;
}

die unless $ARGV[0] eq '/usr/bin/bwrap';
$^F = 3;
my $seccomp = POSIX::dup2(0, 3);
die unless defined($seccomp) && $seccomp == 3;
open(STDIN, '<', '/dev/null') or die;
die unless defined(fileno(STDIN)) && fileno(STDIN) == 0;
exec { $ARGV[0] } @ARGV;
die;
