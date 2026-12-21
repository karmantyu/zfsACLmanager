use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json);

our ($module_config_directory, %in);
$module_config_directory = tempdir(CLEANUP => 1);
my $dir = "$module_config_directory/run_logs";
mkdir $dir or die $!;
my $job = 'testjob';
sub ReadParse { %in = (poll => 1, job => $job, keep_logs => 1) }
BEGIN {
    $INC{'./zfsaclmanager-lib.pl'} = 1;
    *CORE::GLOBAL::exit = sub { die "CGI_EXIT\n" };
}
sub poll {
    my $html = '';
    open my $capture, '>', \$html or die $!;
    local *STDOUT = $capture;
    do './apply.cgi';
    die $@ if $@ ne "CGI_EXIT\n";
    $html =~ s/^Content-type: application\/json\r?\n\r?\n//;
    return decode_json($html);
}
open my $log, '>', "$dir/$job.log" or die $!;
print $log "old progress\n" x 5000;
print $log "latest\tstatus\x01\n";
close $log;
my $data = poll();
is($data->{done}, 0, 'running job');
ok(length($data->{output}) <= 4096, 'bounded poll response');
like($data->{output}, qr/latest\tstatus\x01/, 'last line and control characters intact');
is(_summary_only("summary folder\n==== SUMMARY ====\nresults\n"), "==== SUMMARY ====\nresults", 'match summary marker only');
done_testing();
