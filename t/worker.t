use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Cwd qw(abs_path);
BEGIN {
    $INC{'WebminCore.pm'}=1;
    *CORE::GLOBAL::exit = sub { die "CGI_EXIT\n" };
}
sub init_config {}
sub backquote_command { die "Unexpected command $_[0]" }
require './zfsaclmanager-lib.pl';
our ($module_config_directory,%in);
my $tmp = tempdir(CLEANUP=>1,DIR=>'.');
$module_config_directory = $tmp;
my $dir = job_directory();
sub ReadParse { %in = (poll=>1,job=>'123_1_1') }
sub html_escape { return $_[0] }
{
    open my $cap,'>',\my $response or die $!;
    local *STDOUT = $cap;
    do './apply.cgi';
    die $@ if $@ ne "CGI_EXIT\n";
}
my $file = "$tmp/fixture";
open my $out,'>',$file or die $!;
close $out;
my $path = abs_path($file);
$path =~ s/^[A-Za-z]:// if $^O eq 'MSWin32';
ok(-f $path,'fixture exists');
my $acl = join("\n",'owner@:rw-p--aARWcCos:-------:allow','group@:r--p--a-R-c--s:-------:allow',
           'everyone@:r--p--a-R-c--s:-------:allow');
no warnings qw(once redefine);
local *detect_target_info = sub {return {type=>'FILE',exists=>1,profile=>'MEDIA',dataset=>'tank/docs',mountpoint=>'/tank',
    posix_uid=>0,posix_gid=>0,acl_users=>'alex'}};
local *get_acl_safe = sub {return (0,$acl)};
my $base = "$dir/123_1_1";
my $meta = {mode=>'inspect',target=>$path,start=>time(),label=>'Read-only audit'};
job_write("$base.meta",job_json($meta));
run_worker($base,$meta,{mode=>'inspect',target=>$path},undef);
is(job_read("$base.status"),'done','worker finishes audit');
is(job_decode(job_read("$base.progress"))->{count},1,'live count updated');
like(job_read("$base.summary"),qr/Objects with differences : 1/,'summary retained');
ok(!-e "$base.log",'extra logs optional');
like(job_read("$base.report"),qr/user:alex/,'expected ACL persisted');
my $html = '';
{
    open my $cap,'>',\$html or die $!;
    local *STDOUT = $cap;
    render_history($dir);
    show_report($base,'123_1_1');
}
like($html,qr/Read-only audit/,'job listed');
like($html,qr/Clear history \(1\)/,'clear button counts eligible jobs');
like($html,qr/onsubmit="return confirm/,'clear requires confirmation');
like($html,qr/missing alex/,'details rendered');
my $live = job_decode(job_json(job_poll($dir,'123_1_1','done',1)));
like($live->{result_html}, qr/Objects with differences : 1/,'completion includes summary');
like($live->{result_html}, qr/missing alex/,'live view includes the report');
is(scalar(() = $live->{result_html} =~ /method="get" action="apply.cgi"/g),2,'filter and pager have explicit destinations');
is(scalar(() = $live->{result_html} =~ /name="job" value="123_1_1"/g),3,'filter, pager and delete retain job ID');
ok(!exists job_poll($dir,'123_1_1','done',0)->{result_html},'history polling does not resend report');
ok(!exists job_poll($dir,'123_1_1','',1)->{result_html},'running jobs do not send partial results');
my $backup = "$dir/123_1_2";
run_worker($backup,{mode=>'backup'},{mode=>'backup',target=>$path},undef);
is(job_read("$backup.status"),'done','worker finishes backup');
is(job_decode(job_read("$backup.acl"))->{path},$path,'backup recorded');
my $preview = "$dir/123_1_3";
run_worker($preview,{mode=>'add'},{mode=>'add',target=>$path,users=>'bob',dry_run=>1},undef);
is(job_read("$preview.status"),'done','worker finishes preview');
like(job_read("$preview.report"),qr/user:bob/,'preview shows new user');
my $cancel = "$dir/123_1_4";
job_write("$cancel.cancel",'stop');
run_worker($cancel,{mode=>'backup'},{mode=>'backup',target=>$path},undef);
is(job_read("$cancel.status"),'cancelled','cancel flag observed');
ok(!-e "$cancel.acl",'no partial backup on cancellation');
job_write("$backup.meta",job_json({%$meta, mode=>'backup'}));
job_write("$cancel.meta",job_json($meta));
like(job_poll($dir,'123_1_2','done',1)->{result_html},qr/Preview restore/,'backup completion offers restore actions');
like(job_poll($dir,'123_1_4','cancelled',1)->{result_html},qr/Cancelled by user/,'cancelled jobs retain final output');
for my $state (qw(failed incomplete)) {
    like(job_poll($dir,'123_1_1',$state,1)->{result_html},qr/<h3>$state<\/h3>/,"$state status displayed");
}
my $running = "$dir/123_1_5";
job_write("$running.meta",job_json($meta));
job_write("$running.log",'still running');
job_write("$dir/profiles.json",'{}');
my $ids = '123_1_1,123_1_2,123_1_4,123_1_5,../123_1_1';
{
    local $ENV{REQUEST_METHOD} = 'GET';
    eval { clear_history($dir,$ids) };
    like($@,qr/POST required/,'reject GET');
}
local $ENV{REQUEST_METHOD} = 'POST';
{
    local *is_readonly_mode = sub {1};
    eval { clear_history($dir,$ids) };
    like($@,qr/Read-only/,'respect read-only sessions');
}
like(clear_history($dir,$ids),qr/cleared: 2\b/,'clear finished and cancelled jobs');
ok(!-e "$base.meta" && !-e "$base.report" && !-e "$base.status" && !-e "$cancel.log",'remove job data');
ok(-e "$running.meta" && -e "$running.log",'keep active jobs');
ok(-e "$backup.meta" && -s "$backup.acl" && -e "$backup.status",'keep restorable backups');
ok(-e "$dir/profiles.json",'preserve profiles');
ok(-e "$preview.status",'keep jobs outside the submitted list');
done_testing();
