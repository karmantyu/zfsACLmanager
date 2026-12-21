use strict;
use warnings;
use Test::More;
use File::Temp qw(tempfile);

# Exercise the real engine with no Webmin installation or filesystem writes.
BEGIN { $INC{'WebminCore.pm'} = 1 }
sub init_config {}
my (@commands, $fail, $reply);
sub backquote_command {
    push @commands, $_[0];
    $? = $fail ? 256 : 0;
    return $reply // '';
}
require './zfsaclmanager-lib.pl';
our (%STAT, $MODE_DIR, $MODE_FILE, $POSIX_UID, $POSIX_GID, $ENFORCE_USERS_NL);
init_config_run();
reset_stats();

my $prop = 'ann bob JUID0 JGID44 CMODE_FILE:600 CMODE_DIR:750';
is_deeply([profile_modes('JAILEXEC')],['2775','775'],'Jail exec defaults');
is_deeply([profile_modes('MEDIA','640','2750')],['2750','640'],'setgid directory override');
my $jail = 'alex JUID292 JGID292 CMODE_FILE:640 CMODE_DIR:2750';
is(build_acl_users_prop_value(parse_acl_users_prop($jail)), $jail, 'setgid policy round trip');
is_deeply([parse_custom_modes_prop($jail)],['640','2750'],'target detection reads setgid mode');
ok(!validate_posix_mode('2775') && !validate_posix_mode('4775',1),'no special file or setuid mode');
is(build_acl_users_prop_value(parse_acl_users_prop($prop)), $prop, 'property round trip');
ok(set_acl_users_for_dataset('tank/test', $prop), 'save policy');
like($commands[-1], qr/\Q$prop\E/, 'custom modes survive save');
ok(set_acl_users_for_dataset('tank/test', ''), 'clear policy');
like($commands[-1], qr/^zfs inherit /, 'empty policy inherits');
$fail = 1;
ok(!set_profile_for_dataset('tank/test', 'MEDIA'), 'failed save reported');
$fail = 0;
@commands = ();
$reply = "atime\toff\naclmode\tpassthrough\nacltype\tnfsv4\nxattr\tsa\naclinherit\tpassthrough\n";
my $props = zfs_props_for_dataset('tank/test');
is(scalar @commands, 1, 'batch all five properties');
is_deeply([map { $_->[1] } @$props], [qw(nfsv4 passthrough passthrough sa off)], 'map by key');
my $acl = join("\n", 'owner@:rw-p--aARWcCos:-------:allow',
    'group@:r--p--a-R-c--s:-------:allow', 'everyone@:r--p--a-R-c--s:-------:allow');
ok(acl_precheck('strict', 0, $acl, ''), 'matching file ACL');
(my $deny = $acl) =~ s/:allow/:deny/;
ok(!acl_precheck('strict', 0, $deny, ''), 'deny cannot satisfy allow');
ok(!acl_precheck('baseline', 0, "$acl\n$acl", ''), 'reject duplicate baseline');
@commands = ();
my $ace = 'user:ann:rw-pDdaARWcCos:-------:allow';
is(add_users_acl('ann', '/file', "$acl\n$ace", 0), 1, 'skip existing user');
is(scalar @commands, 0, 'no write on unchanged ACL');
is(add_users_acl('ann bob', '/file', "$acl\n$ace", 0), 0, 'add only missing user');
unlike($commands[-1], qr/user:ann:/, 'skip existing entry');
build_user_rights_flags('revoke', 1, 0, 0);
my $rights = "user:ann:rw-pDdaARWcCos:------I:allow\nuser:bob:r-------------:-------:deny";
is(update_user_rights_acl('ann bob', '/file', $rights, 0), 0, 'change rights');
like($commands[-1], qr/user:ann:r---Dda-R-cCos:------I:allow/, 'preserve flags and unrelated permissions');
unlike($commands[-1], qr/user:bob:/, 'do not convert deny to allow');
$fail = 1;
reset_stats();
is(reset_acl_baseline_only('/file', "$acl\n$ace", 0), 2, 'reset fails');
is($STAT{stat_users_removed}, 0, 'failed removal not counted');
is($STAT{stat_write_errors}, 1, 'record write error');
$fail = 0;

{
    no warnings qw(redefine once);
    my $runs = 0;
    local *detect_target_info = sub { return {
        exists => 1, type => 'FILESYSTEM', dataset => 'tank/test', mountpoint => '/test',
        acl_users => $prop, custom_mode_file => '600', custom_mode_dir => '750',
        posix_uid => 0, posix_gid => 0, profile => 'MEDIA'
    } };
    local *process_single = sub { $runs++; };
    @commands = ();
    my %opt = (target => '/test', mode => 'audit_posix', snapshot => 1);
    my $log = run_acl_manager(%opt, dry_run => 1, enforce_zfs => 1);
    like(join("\n", @$log), qr/DRY-RUN: zfs snapshot/, 'preview snapshot');
    is(scalar(grep { !/^zfs get / } @commands), 0, 'preview has no writes');
    is_deeply([$MODE_DIR,$MODE_FILE,$POSIX_UID,$POSIX_GID], ['750','600',0,0], 'use saved modes and preserve zero IDs');
    is($ENFORCE_USERS_NL, "ann\nbob\n0", 'policy excludes non-user metadata');
    is($STAT{stat_zfs_props_changed}, 0, 'leave matching properties alone');
    $fail = 1;
    $log = run_acl_manager(%opt);
    like(join("\n", @$log), qr/ERROR: zfs snapshot/, 'failed snapshot logged');
    is($runs, 1, 'stop before modifying objects if snapshot fails');
    $fail = 0;
    @commands = ();
    run_acl_manager(target => '/test', mode => 'remove', users => 'ann');
    apply_mode_to_obj('remove', 'ann', '/file', 0, $acl);
    unlike($commands[-1] // '', qr/user:ann:/, 'never re-add an absent removal target');
    @commands = ();
    apply_mode_to_obj('add', 'bob carol', '/file', 0, $deny);
    is(scalar @commands, 1, 'normalize and add in one call');
    like($commands[0], qr/user:carol:/, 'normalization includes requested addition');
    my ($fh, $path) = tempfile(UNLINK => 1);
    close $fh;
    $log = run_acl_manager(%opt, dry_run => 1, log_file => $path);
    is(scalar @$log, 0, 'file logging avoids duplicate memory buffer');
    ok(-s $path, 'summary persisted');
}
$reply = "tank\tyes\t/data\ntank/docs\tyes\t/data/my docs\ntank/off\tno\t/off\n";
my $datasets = mounted_datasets();
is_deeply($datasets, {'/data'=>'tank', '/data/my docs'=>'tank/docs'}, 'mounted filesystems only');
$reply = "src on /data/other disk (nullfs, local)\n";
my $mounts = get_mountpoints();
is_deeply([resolve_dataset_from_path('/data/other disk/test', $mounts, $datasets)],
          [undef, '/data/other disk'], 'stop at intervening non-ZFS mount');
is_deeply([resolve_dataset_from_path('/data/my docs/test', $mounts, $datasets)],
          ['tank/docs', '/data/my docs'], 'resolve nearest dataset including spaces');
is_deeply([resolve_dataset_from_path('/data2', $mounts, $datasets)],
          [undef, undef], 'match whole components only');
{
    no warnings qw(redefine once);
    local $main::TARGET = '/data/subdir';
    local $main::MOUNTPOINT = '/data';
    local $main::TYPE = 'FILESYSTEM';
    local *process_recursive_buffered = sub {
        is($_[2], '/data/subdir', 'never widen recursive target');
        return 1;
    };
    reset_stats();
    process_recursive('reset', '');
    is($STAT{stat_scan_errors}, 1, 'incomplete scan reported');
}
done_testing();
