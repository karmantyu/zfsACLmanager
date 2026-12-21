use strict;
use warnings;
use Test::More;
my ($listing,$acls,@invocations);
BEGIN {
    $INC{'WebminCore.pm'}=1;
    *CORE::GLOBAL::open = sub (*;$@) {
        if (@_ > 2 && $_[1] eq '-|') {
            my $program = $_[2];
            die "Unexpected command: $program" unless $program eq 'find' || $program eq 'getfacl';
            push @invocations, [@_[2..$#_]];
            my $ref = $program eq 'find' ? \$listing : \$acls;
            return CORE::open($_[0],'<',$ref);
        }
        return CORE::open($_[0],$_[1],$_[2]);
    };
}
sub init_config {}
require './zfsaclmanager-lib.pl';
our ($TARGET,$JOB,%STAT,$CROSS_MOUNTS);
$TARGET='/pool';
$JOB={};
my @visited;
no warnings qw(redefine once);
local *process_acl_block = sub { $STAT{stat_scanned}++; push @visited, [$_[2],$_[3]]; };
$listing="/pool\0/pool/a b\0";
$acls="# file: /pool\nfirst\n# file: /pool/a b\nlast\n";
reset_stats();
is(count_targets(),2,'optional pre-count');
is(process_recursive_buffered('backup','',$TARGET),0,'read batch successfully');
is_deeply(\@visited,[['/pool',"first\n"],['/pool/a b',"last\n"]],'correct path per block and final block flushed');
is_deeply($invocations[-1],['getfacl','-n','/pool','/pool/a b'],'backup requests numeric IDs without shell interpolation');
like(join(' ',@{$invocations[0]}),qr/-xdev/,'mount boundary by default');
$CROSS_MOUNTS=1;
unlike(join(' ',find_command()),qr/-xdev/,'explicit traversal');
$acls="# file: /pool/other\nwrong\n";
eval { process_recursive_buffered('matrix','',$TARGET) };
like($@,qr/Unexpected getfacl output/,'reject unexpected path');
is(scalar @visited,2,'no calls for mismatched batch');
done_testing();
