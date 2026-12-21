use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
BEGIN { $INC{'WebminCore.pm'}=1; *CORE::GLOBAL::getpwuid = sub { 'alex' }; *CORE::GLOBAL::getgrgid = sub { 'staff' }; }
sub init_config {}
require './zfsaclmanager-lib.pl';
our ($module_config_directory,%text,%in);
$module_config_directory = tempdir(CLEANUP=>1);
%text=(title=>'ZFS ACL Manager',detect=>'Detect');
sub ReadParse { %in=(target=>'/pool/docs') }
sub html_escape {
    my $s = shift // '';
    $s =~ s/&/&amp;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    return $s;
}
sub quote_escape { return html_escape(@_); }
no warnings qw(redefine once);
local *ui_print_header = sub {};
local *ui_print_footer = sub {1};
local *ui_filebox = sub {'<input name="target_path">'};
local *ui_hidden = sub {qq{<input type="hidden" name="$_[0]" value="$_[1]">}};
local *ui_form_end = sub {'</form>'};
local *ui_form_start = sub {'<form class="theme-form">'};
local *detect_target_info = sub { return {exists=>1, target=>'/pool/docs', type=>'FILESYSTEM',
    datasets=>{'/pool/docs'=>'pool/docs'}, dataset=>'pool/docs',profile=>'JAILEXEC',
    actual_mode=>'2750', mode_dir=>'2775',mode_file=>'775',posix_uid=>'',posix_gid=>'',acl_users=>'alex bob JUID292 JGID292'} };
local *zfs_props_for_dataset = sub { [['acltype','nfsv4']] };
local *list_system_users = sub {['alex','bob','daemon','carol']};
local *list_system_groups = sub {['staff']};
local *list_samba_users = sub {['carol','alex','carol']};
local *get_acl_safe = sub { (0,"   user:alex:rwxpDdaARWcCos:fd-----:allow\n  user:bob:rwxpDdaARWcCos:fd-----:allow\n") };
my $html = '';
{
    open my $capture,'>',\$html or die $!;
    local *STDOUT = $capture;
    do './index.cgi';
    die $@ if $@;
}
like($html,qr/id="zam-Overview"/,'overview rendered');
like($html,qr/id="zam-Permissions"/,'permissions rendered');
like($html,qr/id="zam-Profiles"/,'profiles rendered');
like($html,qr/id="zam-ZFS"/,'ZFS rendered');
like($html,qr/id="zam-History"/,'history rendered');
like($html,qr/value="inspect" selected/,'read-only default');
like($html,qr/&quot;name&quot;:&quot;alex&quot;/,'matrix is HTML escaped');
like($html,qr/value="alex bob"/,'policy loaded');
my ($available) = $html =~ /<select id="zam-account"[^>]*>(.*?)<\/select>/s;
is($available,'<option value="carol">carol</option>', 'available list excludes selected, duplicate and system-only accounts');
like($html,qr/<select id="zam-selected"[^>]*><option value="alex">alex<\/option><option value="bob">bob<\/option>/,'keep selected accounts from either source');
like($html,qr/<input type="checkbox" id="zam-system">/,'system users are opt-in');
like($html,qr/<datalist id="zam-users">[^<]*.*?<option value="daemon">daemon<\/option>/s,'system accounts available for expansion');
like($html,qr/value="staff"/,'group datalist');
is(scalar(() = $html =~ /name="tab"/g),5,'five server navigable tabs');
is(scalar(() = $html =~ /<section id="zam-\w+" hidden>/g),4,'only one initial panel');
like($html,qr/<td>user:alex<\/td>.*<td>user:bob<\/td>/s,'server renders both ACL rows');
like($html,qr/name="custom_mode_dir"[^>]+value="2775"/,'directory value includes setgid');
like($html,qr/name="custom_mode_file"[^>]+value="775"/,'file mode populated');
like($html,qr/Current target mode: 2750/,'actual mode shown separately');
like($html,qr/name="jail_uid"[^>]+value="292"/,'existing jail ID populated');
like($html,qr/<script>\s*\(function/,'script included with fragment');
like($html,qr/<span>2\.0<\/span>/,'updated major version');
done_testing();
