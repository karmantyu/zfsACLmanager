use strict;
use warnings;
use WebminCore;
require './operations-lib.pl';
our $JOB;

our (%config, %text);
init_config();
do './ui-lib.pl' if (-r 'ui-lib.pl');

$ENV{PATH} = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin";

our $MODULE_VERSION    = '2.0';
our $ZFS_PROFILE_PROP    = 'org.zfsguru:profile';
our $ZFS_ACL_USERS_PROP  = 'org.zfsguru:acl_users';
our @ZFS_PROP_LIST       = qw(acltype aclinherit aclmode xattr atime);
our %ZFS_PROP_OPTIONS    = (
    acltype    => [ qw(nfsv4 posix off) ],
    aclinherit => [ qw(discard noallow restricted passthrough passthrough-x) ],
    aclmode    => [ qw(discard groupmask passthrough restricted) ],
    xattr      => [ qw(sa on off) ],
    atime      => [ qw(on off) ],
);
our %ZFS_PROP_RECOMMENDED = (
    acltype    => { nfsv4 => 1 },
    aclinherit => { passthrough => 1 },
    aclmode    => { passthrough => 1 },
    xattr      => { sa => 1 },
    atime      => { off => 1 },
);
our ($MODE_DIR, $MODE_FILE);
our $CROSS_MOUNTS = 0;

sub state_get
{
    my ($key, $default) = @_;
    my $k = "state_".$key;
    return exists $config{$k} ? $config{$k} : $default;
}

sub state_set
{
    my ($key, $value) = @_;
    my $k = "state_".$key;
    $config{$k} = $value;
}

sub state_save
{
    &save_module_config(\%config);
}

sub _quote_shell
{
    my ($s) = @_;
    $s =~ s/'/'"'"'/g;
    return "'$s'";
}

sub _normalize_path
{
    my ($p) = @_;
    return '' if (!defined $p);
    $p =~ s{/+\z}{} if (length($p) > 1);
    return '/' if $p eq '' && $_[0] =~ m{^/};
    return $p;
}

sub _write_zfs
{
    my ($cmd) = @_;
    my $out = &backquote_command("$cmd 2>&1");
    return defined($out) && $? == 0;
}

sub _sanitize_user_list
{
    my ($val) = @_;
    my @raw = split(/[\0,\s]+/, ($val // ''));
    my %seen;
    my @users;
    foreach my $u (@raw) {
        next if ($u eq '');
        next if ($u !~ /^(?:[a-zA-Z0-9._-]+|JUID[0-9]+|JGID[0-9]+)$/);
        next if ($seen{$u}++);
        push @users, $u;
    }
    return @users;
}

sub format_user_label
{
    my ($name, $uid) = @_;
    my $n = (defined $name && $name ne '') ? $name : '-';
    my $i = (defined $uid && $uid ne '') ? $uid : '-';
    return $n.':'.$i;
}

sub format_group_label
{
    my ($name, $gid) = @_;
    my $n = (defined $name && $name ne '') ? $name : '-';
    my $i = (defined $gid && $gid ne '') ? $gid : '-';
    return $n.':'.$i;
}

sub user_uid_for_name
{
    my ($name) = @_;
    return undef if (!defined $name || $name eq '');
    my @p = getpwnam($name);
    return undef if (!@p);
    return $p[2];
}

sub group_gid_for_name
{
    my ($name) = @_;
    return undef if (!defined $name || $name eq '');
    my @g = getgrnam($name);
    return undef if (!@g);
    return $g[2];
}

sub normalize_acl_user_token
{
    my ($user) = @_;
    return $1 if ($user =~ /^JUID([0-9]+)$/);
    return undef if ($user =~ /^JGID([0-9]+)$/);
    return $user;
}

sub parse_acl_users_prop
{
    my ($val) = @_;
    my @raw = split(/[\0,\s]+/, ($val // ''));
    my @users;
    my $jail_uid = '';
    my $jail_gid = '';
    my $custom_mode_file = '';
    my $custom_mode_dir = '';
    foreach my $token (@raw) {
        next if ($token eq '');
        if ($token =~ /^JUID([0-9]+)$/) {
            $jail_uid = $1;
        }
        elsif ($token =~ /^JGID([0-9]+)$/) {
            $jail_gid = $1;
        }
        elsif ($token =~ /^CMODE_FILE:([0-7]{3})$/) {
            $custom_mode_file = $1 if validate_posix_mode($1);
        }
        elsif ($token =~ /^CMODE_DIR:(2?[0-7]{3})$/) {
            $custom_mode_dir = $1 if validate_posix_mode($1,1);
        }
        elsif ($token =~ /^[a-zA-Z0-9._-]+$/) {
            push @users, $token;
        }
    }
    return (join("\n", @users), $jail_uid, $jail_gid, $custom_mode_file, $custom_mode_dir);
}

sub build_acl_users_prop_value
{
    my ($users_nl, $jail_uid, $jail_gid, $custom_mode_file, $custom_mode_dir) = @_;
    my @users = _sanitize_user_list($users_nl);
    if (defined($jail_uid) && $jail_uid ne '' && $jail_uid =~ /^[0-9]+$/) {
        push @users, "JUID".$jail_uid;
    }
    if (defined($jail_gid) && $jail_gid ne '' && $jail_gid =~ /^[0-9]+$/) {
        push @users, "JGID".$jail_gid;
    }
    if (defined($custom_mode_file) && $custom_mode_file ne '' && validate_posix_mode($custom_mode_file)) {
        push @users, "CMODE_FILE:".$custom_mode_file;
    }
    if (defined($custom_mode_dir) && $custom_mode_dir ne '' && validate_posix_mode($custom_mode_dir,1)) {
        push @users, "CMODE_DIR:".$custom_mode_dir;
    }
    return join(' ', @users);
}

sub validate_posix_mode
{
    my ($mode,$directory) = @_;
    return 0 unless defined $mode;
    return $directory ? $mode =~ /\A2?[0-7]{3}\z/ : $mode =~ /\A[0-7]{3}\z/;
}

sub parse_custom_modes_prop
{
    my ($val) = @_;
    my @raw = split(/[\0,\s]+/, ($val // ''));
    my $custom_file = '';
    my $custom_dir = '';
    foreach my $token (@raw) {
        next if ($token eq '');
        if ($token =~ /^CMODE_FILE:([0-7]{3})$/) {
            $custom_file = $1 if validate_posix_mode($1);
        }
        elsif ($token =~ /^CMODE_DIR:(2?[0-7]{3})$/) {
            $custom_dir = $1 if validate_posix_mode($1,1);
        }
    }
    return ($custom_file, $custom_dir);
}

sub build_custom_modes_prop_value
{
    my ($custom_file, $custom_dir) = @_;
    my @modes;
    if (defined($custom_file) && $custom_file ne '' && validate_posix_mode($custom_file)) {
        push @modes, "CMODE_FILE:".$custom_file;
    }
    if (defined($custom_dir) && $custom_dir ne '' && validate_posix_mode($custom_dir,1)) {
        push @modes, "CMODE_DIR:".$custom_dir;
    }
    return join(' ', @modes);
}

sub get_mountpoints
{
    my %mounts;
    my $out = _run_cmd("mount");
    foreach my $line (split(/\n/, $out)) {
        next if ($line =~ /^\s*$/);
        next unless $line =~ /^.+? on (\/.*?) (?:\(|type )/;
        my $mp = _normalize_path($1);
        $mounts{$mp} = 1 if ($mp ne '');
    }
    return \%mounts;
}

sub mounted_datasets
{
    my %datasets;
    my $out = _run_cmd("zfs list -H -o name,mounted,mountpoint -t filesystem");
    foreach my $line (split(/\n/, $out)) {
        my ($ds, $mounted, $mp) = split(/\t/, $line, 3);
        next unless defined $mp && $mounted eq 'yes' && $mp =~ m{^/};
        $datasets{_normalize_path($mp)} = $ds;
    }
    return \%datasets;
}

sub resolve_dataset_from_path
{
    my ($path, $mounts, $datasets) = @_;
    $mounts //= get_mountpoints();
    $datasets //= mounted_datasets();
    my $mp = _normalize_path($path);
    # Stop at the nearest mount, including non-ZFS filesystems.
    while ($mp =~ m{^/}) {
        return ($datasets->{$mp}, $mp) if $mounts->{$mp} || $datasets->{$mp};
        last if $mp eq '/';
        $mp =~ s{/[^/]*$}{};
        $mp ||= '/';
    }
    return (undef, undef);
}

sub detect_profile_from_dataset
{
    my ($ds) = @_;
    return 'MEDIA' if (!$ds);
    my $val = _run_cmd("zfs get -H -o value $ZFS_PROFILE_PROP "._quote_shell($ds));
    $val = uc($val // '');
    return ($val eq 'EXEC' || $val eq 'MEDIA' || $val eq 'JAILMEDIA' || $val eq 'JAILEXEC') ? $val : 'MEDIA';
}

sub set_profile_for_dataset
{
    my ($ds, $profile) = @_;
    return 0 if (!$ds);
    $profile = uc($profile || '');
    return 0 if ($profile ne 'MEDIA' && $profile ne 'EXEC' && $profile ne 'JAILMEDIA' && $profile ne 'JAILEXEC');
    my $prop = $ZFS_PROFILE_PROP."=".$profile;
    return _write_zfs("zfs set "._quote_shell($prop)." "._quote_shell($ds));
}

sub get_acl_users_for_dataset
{
    my ($ds) = @_;
    return '' if (!$ds);
    my ($rc, $val) = _cmd_out("zfs get -H -o value $ZFS_ACL_USERS_PROP "._quote_shell($ds));
    return undef if $rc;
    $val =~ s/\s+\z//;
    return '' if (!defined $val || $val eq '-');
    return $val;
}

sub set_acl_users_for_dataset
{
    my ($ds, $val) = @_;
    return 0 if (!$ds);
    my $line = build_acl_users_prop_value(parse_acl_users_prop($val));
    if ($line eq '') {
        return _write_zfs("zfs inherit "._quote_shell($ZFS_ACL_USERS_PROP)." "._quote_shell($ds));
    }
    my $prop = $ZFS_ACL_USERS_PROP."=".$line;
    return _write_zfs("zfs set "._quote_shell($prop)." "._quote_shell($ds));
}

sub list_smb_group_users
{
    my @users;
    my $line = _run_cmd("getent group smbuser");
    if (!$line) {
        $line = _run_cmd("pw group show smbuser");
    }
    if ($line) {
        if ($line =~ /:(?:[^:]*:){2}(.+)$/) {
            @users = split(/,/, $1);
        }
    }
    elsif (-r '/etc/group') {
        if (open my $fh, '<', '/etc/group') {
            while (my $l = <$fh>) {
                chomp $l;
                next if ($l !~ /^smbuser:/);
                if ($l =~ /:(?:[^:]*:){2}(.+)$/) {
                    @users = split(/,/, $1);
                }
                last;
            }
            close $fh;
        }
    }
    my %seen;
    my @clean;
    foreach my $u (@users) {
        next if ($u eq '');
        next if ($u !~ /^[a-zA-Z0-9._-]+$/);
        next if ($seen{$u}++);
        push @clean, $u;
    }
    return \@clean;
}

sub list_samba_users
{
    my @users;
    my @cmds;
    if (-r '/usr/local/etc/smb4.conf') {
        push @cmds, "pdbedit -L -s /usr/local/etc/smb4.conf";
    }
    if (-r '/usr/local/etc/smb.conf') {
        push @cmds, "pdbedit -L -s /usr/local/etc/smb.conf";
    }
    push @cmds, "pdbedit -L";
    foreach my $cmd (@cmds) {
        my $out = _run_cmd($cmd);
        foreach my $line (split(/\n/, $out)) {
            next if ($line =~ /^\s*$/);
            if ($line =~ /^([^:]+):/) {
                push @users, $1;
            }
        }
        last if (@users);
    }
    if (!@users) {
        my @st_cmds;
        if (-r '/usr/local/etc/smb4.conf') {
            push @st_cmds, "samba-tool -s /usr/local/etc/smb4.conf user list";
        }
        if (-r '/usr/local/etc/smb.conf') {
            push @st_cmds, "samba-tool -s /usr/local/etc/smb.conf user list";
        }
        push @st_cmds, "samba-tool user list";
        foreach my $cmd (@st_cmds) {
            my $out = _run_cmd($cmd);
            foreach my $line (split(/\n/, $out)) {
                $line =~ s/^\s+|\s+$//g;
                next if ($line eq "");
                push @users, $line;
            }
            last if (@users);
        }
    }
    if (!@users) {
        my $fallback = list_smb_group_users();
        @users = @$fallback if ($fallback);
    }
    my %seen;
    my @clean;
    foreach my $u (@users) {
        next if ($u eq '');
        next if ($u !~ /^[a-zA-Z0-9._-]+$/);
        next if ($seen{$u}++);
        push @clean, $u;
    }
    return \@clean;
}

sub list_system_users
{
    my @users;
    my $out = _run_cmd("getent passwd");
    if ($out) {
        foreach my $line (split(/\n/, $out)) {
            next if ($line =~ /^\s*$/);
            my ($u) = split(/:/, $line, 2);
            push @users, $u if ($u);
        }
    }
    elsif (-r '/etc/passwd') {
        if (open my $fh, '<', '/etc/passwd') {
            while (my $line = <$fh>) {
                chomp $line;
                my ($u) = split(/:/, $line, 2);
                push @users, $u if ($u);
            }
            close $fh;
        }
    }
    my %seen;
    my @clean;
    foreach my $u (@users) {
        next if ($u eq '');
        next if ($u !~ /^[a-zA-Z0-9._-]+$/);
        next if ($seen{$u}++);
        push @clean, $u;
    }
    return \@clean;
}

sub list_system_groups
{
    my @groups;
    my $out = _run_cmd("getent group");
    if ($out) {
        foreach my $line (split(/\n/, $out)) {
            next if ($line =~ /^\s*$/);
            my ($g) = split(/:/, $line, 2);
            push @groups, $g if ($g);
        }
    }
    elsif (-r '/etc/group') {
        if (open my $fh, '<', '/etc/group') {
            while (my $line = <$fh>) {
                chomp $line;
                my ($g) = split(/:/, $line, 2);
                push @groups, $g if ($g);
            }
            close $fh;
        }
    }
    my %seen;
    my @clean;
    foreach my $g (@groups) {
        next if ($g eq '');
        next if ($g !~ /^[a-zA-Z0-9._-]+$/);
        next if ($seen{$g}++);
        push @clean, $g;
    }
    return \@clean;
}

sub profile_modes
{
    my ($profile, $custom_file, $custom_dir) = @_;
    
    # If custom modes are provided and valid, use them
    if (defined($custom_file) && $custom_file ne '' && validate_posix_mode($custom_file)) {
        if (defined($custom_dir) && $custom_dir ne '' && validate_posix_mode($custom_dir,1)) {
            return ($custom_dir, $custom_file);
        }
        elsif (!defined($custom_dir) || $custom_dir eq '') {
            # Only custom file mode provided, use default dir for profile
            $profile = uc($profile || '');
            my ($default_dir, $default_file) = _profile_modes_default($profile);
            return ($default_dir, $custom_file);
        }
    }
    if (defined($custom_dir) && $custom_dir ne '' && validate_posix_mode($custom_dir,1)) {
        # Only custom dir mode provided, use default file for profile
        $profile = uc($profile || '');
        my ($default_dir, $default_file) = _profile_modes_default($profile);
        return ($custom_dir, $default_file);
    }
    
    # No custom modes or invalid, use profile defaults
    $profile = uc($profile || '');
    return _profile_modes_default($profile);
}

sub _profile_modes_default
{
    my ($profile) = @_;
    $profile = uc($profile || '');
    return ('2775', '775') if ($profile eq 'JAILEXEC');
    return ('2775', '664') if ($profile eq 'JAILMEDIA');
    return ('775', '755') if ($profile eq 'EXEC');
    return ('775', '644');
}

sub set_jailmedia_profile
{
    set_media_profile();
    $MODE_DIR = '2775';
    $MODE_FILE = '664';
}

sub set_jailexec_profile
{
    set_exec_profile();
    $MODE_DIR = '2775';
    $MODE_FILE = '775';
}

sub zfs_props_for_dataset
{
    my ($ds) = @_;
    return [] if (!$ds);
    my $out = _run_cmd("zfs get -H -o property,value ".join(',', @ZFS_PROP_LIST)." "._quote_shell($ds));
    my %values;
    foreach my $line (split(/\n/, $out)) {
        my ($key, $value) = split(/\t/, $line, 2);
        $values{$key} = $value if defined $value;
    }
    my @rows;
    foreach my $p (@ZFS_PROP_LIST) {
        my $v = $values{$p} // '';
        $v = "(unsupported/unknown)" if ($v eq '');
        push @rows, [ $p, $v ];
    }
    return \@rows;
}

sub zfs_prop_options
{
    return \%ZFS_PROP_OPTIONS;
}

sub zfs_prop_recommended
{
    return \%ZFS_PROP_RECOMMENDED;
}

sub set_zfs_prop_for_dataset
{
    my ($ds, $prop, $val) = @_;
    return 0 if (!$ds || !$prop);
    my $opts = zfs_prop_options();
    return 0 if (!$opts->{$prop});
    return 0 if (!defined $val || $val eq '');
    my %allowed = map { $_ => 1 } @{ $opts->{$prop} };
    return 0 if (!$allowed{$val});
    my $propstr = $prop."=".$val;
    return _write_zfs("zfs set "._quote_shell($propstr)." "._quote_shell($ds));
}

sub detect_target_info
{
    my ($target) = @_;
    my %info = (
        target    => $target,
        exists    => 0,
        type      => 'OTHER',
        dataset   => '',
        mountpoint=> '',
        profile   => 'NONE',
        acl_users => '',
        posix_uid => '',
        posix_gid => '',
        mode_dir  => '755',
        mode_file => '644',
    );

    return \%info if (!$target);
    $info{exists} = (-e $target) ? 1 : 0;
    return \%info if (!$info{exists});

    $info{datasets} = mounted_datasets();
    my ($ds, $mp) = resolve_dataset_from_path($target, get_mountpoints(), $info{datasets});
    $info{dataset} = $ds // '';
    if (defined $mp && $mp eq _normalize_path($target)) {
        $info{type} = 'FILESYSTEM';
        $info{mountpoint} = $mp;
    }
    else {
        $info{type} = -d $target ? 'DIRECTORY' : -f $target ? 'FILE' : 'OTHER';
        $info{mountpoint} = $mp if $ds;
    }

    if ($info{dataset}) {
        $info{profile} = detect_profile_from_dataset($info{dataset});
        my $policy = get_acl_users_for_dataset($info{dataset});
        $info{policy_error} = !defined $policy;
        $info{acl_users} = $policy // '';
    }

    my ($custom_mode_file, $custom_mode_dir) = parse_custom_modes_prop($info{acl_users});
    my ($mode_dir, $mode_file) = profile_modes($info{profile}, $custom_mode_file, $custom_mode_dir);
    $info{mode_dir} = $mode_dir;
    $info{mode_file} = $mode_file;
    $info{custom_mode_file} = $custom_mode_file;
    $info{custom_mode_dir} = $custom_mode_dir;

    my @st = stat($target);
    if (@st) {
        $info{actual_mode} = sprintf('%o', $st[2] & 07777);
        $info{posix_uid} = $st[4];
        $info{posix_gid} = $st[5];
    }

    return \%info;
}

#
# Runtime engine (Perl port of acl_manager.sh.orig)
#
our ($TARGET, $TYPE, $DATASET, $MOUNTPOINT);
our ($PROFILE, $DRY_RUN);
our ($POSIX_UID, $POSIX_GID, $POSIX_OWNER, $POSIX_GROUP);
our ($DIR_OWNER_PERMS, $DIR_GROUP_PERMS, $DIR_EVERY_PERMS);
our ($FILE_OWNER_PERMS, $FILE_GROUP_PERMS, $FILE_EVERY_PERMS);
our ($DIR_USER_PERMS, $FILE_USER_PERMS);
our ($DIR_FLAGS, $FILE_FLAGS);
our ($REC_ACLTYPE, $REC_ACLINHERIT, $REC_ACLMODE, $REC_XATTR, $REC_ATIME);
our ($ENFORCE_USERS_NL, $REMOVE_USERS_NL);
our ($modified_mask, $LAST_MOD_MASK);
our ($PROGRESS_EVERY);
our (%STAT, @RUN_LOG);
our ($RUN_LOG_FH, $RUN_LOG_FILE);
our ($UR_MODE, $UR_ADD, $UR_REM, $UR_CREATE_FLAG);

sub _log_line
{
    my ($msg) = @_;
    push @RUN_LOG, $msg unless $RUN_LOG_FH;
    if ($RUN_LOG_FH) {
        print $RUN_LOG_FH $msg."\n";
    }
}

sub _cmd_str
{
    my (@args) = @_;
    return join(" ", map { _quote_shell($_) } @args);
}

sub run_setfacl
{
    my (@args) = @_;
    if ($DRY_RUN) {
        if ($JOB) {
            my @op = @args;
            pop @op;
            push @{$JOB->{commands}}, \@op;
        }
        _log_line("DRY-RUN: setfacl "._cmd_str(@args)) unless $JOB && $JOB->{prefix} && !$JOB->{keep_logs};
        return 0;
    }
    my $cmd = "setfacl "._cmd_str(@args);
    my $out = &backquote_command("$cmd 2>&1");
    my $rc = ($? >> 8) || (($? || !defined $out) ? 1 : 0);
    if ($rc) {
        $STAT{stat_write_errors}++;
        $out //= '';
        _log_line("ERROR: $cmd failed (rc=$rc)");
        $out =~ s/\s+\z//;
        _log_line("ERROR: $out") if ($out ne '');
    }
    return $rc;
}

sub _cmd_out
{
    my ($cmd) = @_;
    my $out = &backquote_command("$cmd 2>/dev/null");
    my $rc = ($? >> 8) || (($? || !defined $out) ? 1 : 0);
    return ($rc, $out);
}

sub _run_cmd
{
    my ($cmd) = @_;
    my $out = &backquote_command("$cmd 2>/dev/null") // '';
    $out =~ s/\s+\z//;
    return $out;
}

sub reset_stats
{
    %STAT = (
        stat_scanned           => 0,
        stat_dirs              => 0,
        stat_files             => 0,
        stat_dirs_modified     => 0,
        stat_files_modified    => 0,
        stat_acl_normalized    => 0,
        stat_dup_users_removed => 0,
        stat_users_added       => 0,
        stat_users_removed     => 0,
        stat_zfs_props_changed => 0,
        stat_missing_objects   => 0,
        stat_acl_read_errors   => 0,
        stat_write_errors      => 0,
        stat_scan_errors       => 0,
        stat_user_rights_changed => 0,
        stat_userace_missing   => 0,
    );
    $modified_mask = 0;
    $LAST_MOD_MASK = 0;
}

sub decode_modified_mask
{
    my ($m) = @_;
    my $out = "";
    $out .= "POSIX+"  if ($m & 1);
    $out .= "ACL+"    if ($m & 2);
    $out .= "ADD+"    if ($m & 4);
    $out .= "REMOVE+" if ($m & 8);
    $out .= "RIGHTS+" if ($m & 16);
    $out =~ s/\+$//;
    return $out eq "" ? "NONE" : $out;
}

sub init_config_run
{
    # Baseline profile templates (see set_media_profile / set_exec_profile)
    our ($MEDIA_DIR_OWNER_PERMS, $MEDIA_DIR_GROUP_PERMS, $MEDIA_DIR_EVERY_PERMS);
    our ($MEDIA_FILE_OWNER_PERMS, $MEDIA_FILE_GROUP_PERMS, $MEDIA_FILE_EVERY_PERMS);
    our ($MEDIA_FILE_USER_PERMS, $MEDIA_DIR_USER_PERMS);
    our ($EXEC_DIR_OWNER_PERMS, $EXEC_DIR_GROUP_PERMS, $EXEC_DIR_EVERY_PERMS);
    our ($EXEC_FILE_OWNER_PERMS, $EXEC_FILE_GROUP_PERMS, $EXEC_FILE_EVERY_PERMS);
    our ($EXEC_FILE_USER_PERMS, $EXEC_DIR_USER_PERMS);

    $MEDIA_DIR_OWNER_PERMS = "rwxp--aARWcCos";
    $MEDIA_DIR_GROUP_PERMS = "r-xp--a-R-c--s";
    $MEDIA_DIR_EVERY_PERMS = "r-xp--a-R-c--s";
    $MEDIA_FILE_OWNER_PERMS = "rw-p--aARWcCos";
    $MEDIA_FILE_GROUP_PERMS = "r--p--a-R-c--s";
    $MEDIA_FILE_EVERY_PERMS = "r--p--a-R-c--s";
    $MEDIA_FILE_USER_PERMS = "rw-pDdaARWcCos";
    $MEDIA_DIR_USER_PERMS = "rwxpDdaARWcCos";

    $EXEC_DIR_OWNER_PERMS = "rwxp--aARWcCos";
    $EXEC_DIR_GROUP_PERMS = "r-xp--a-R-c--s";
    $EXEC_DIR_EVERY_PERMS = "r-xp--a-R-c--s";
    $EXEC_FILE_OWNER_PERMS = "rwxp--aARWcCos";
    $EXEC_FILE_GROUP_PERMS = "r-xp--a-R-c--s";
    $EXEC_FILE_EVERY_PERMS = "r-xp--a-R-c--s";
    $EXEC_FILE_USER_PERMS = "rwxpDdaARWcCos";
    $EXEC_DIR_USER_PERMS = "rwxpDdaARWcCos";

    $PROFILE = "MEDIA";
    set_media_profile();

    $DIR_FLAGS = "fd-----";
    $FILE_FLAGS = "-------";

    $REC_ACLTYPE = "nfsv4";
    $REC_ACLINHERIT = "passthrough";
    $REC_ACLMODE = "passthrough";
    $REC_XATTR = "sa";
    $REC_ATIME = "off";
    $PROGRESS_EVERY = 50;
}

sub set_media_profile
{
    our ($MEDIA_DIR_OWNER_PERMS, $MEDIA_DIR_GROUP_PERMS, $MEDIA_DIR_EVERY_PERMS);
    our ($MEDIA_FILE_OWNER_PERMS, $MEDIA_FILE_GROUP_PERMS, $MEDIA_FILE_EVERY_PERMS);
    our ($MEDIA_FILE_USER_PERMS, $MEDIA_DIR_USER_PERMS);
    $DIR_OWNER_PERMS = $MEDIA_DIR_OWNER_PERMS;
    $DIR_GROUP_PERMS = $MEDIA_DIR_GROUP_PERMS;
    $DIR_EVERY_PERMS = $MEDIA_DIR_EVERY_PERMS;
    $FILE_OWNER_PERMS = $MEDIA_FILE_OWNER_PERMS;
    $FILE_GROUP_PERMS = $MEDIA_FILE_GROUP_PERMS;
    $FILE_EVERY_PERMS = $MEDIA_FILE_EVERY_PERMS;
    $DIR_USER_PERMS = $MEDIA_DIR_USER_PERMS;
    $FILE_USER_PERMS = $MEDIA_FILE_USER_PERMS;
    $MODE_DIR = "775";
    $MODE_FILE = "644";
}

sub set_exec_profile
{
    our ($EXEC_DIR_OWNER_PERMS, $EXEC_DIR_GROUP_PERMS, $EXEC_DIR_EVERY_PERMS);
    our ($EXEC_FILE_OWNER_PERMS, $EXEC_FILE_GROUP_PERMS, $EXEC_FILE_EVERY_PERMS);
    our ($EXEC_FILE_USER_PERMS, $EXEC_DIR_USER_PERMS);
    $DIR_OWNER_PERMS = $EXEC_DIR_OWNER_PERMS;
    $DIR_GROUP_PERMS = $EXEC_DIR_GROUP_PERMS;
    $DIR_EVERY_PERMS = $EXEC_DIR_EVERY_PERMS;
    $FILE_OWNER_PERMS = $EXEC_FILE_OWNER_PERMS;
    $FILE_GROUP_PERMS = $EXEC_FILE_GROUP_PERMS;
    $FILE_EVERY_PERMS = $EXEC_FILE_EVERY_PERMS;
    $DIR_USER_PERMS = $EXEC_DIR_USER_PERMS;
    $FILE_USER_PERMS = $EXEC_FILE_USER_PERMS;
    $MODE_DIR = "775";
    $MODE_FILE = "755";
}

sub apply_profile
{
    if ($PROFILE eq "MEDIA") {
        set_media_profile();
    }
    elsif ($PROFILE eq "EXEC") {
        set_exec_profile();
    }
    elsif ($PROFILE eq "JAILMEDIA") {
        set_jailmedia_profile();
    }
    elsif ($PROFILE eq "JAILEXEC") {
        set_jailexec_profile();
    }
    else {
        set_media_profile();
    }
}

sub get_acl_safe
{
    my ($p,$numeric) = @_;
    return (1, undef) if (!-e $p);
    my ($rc, $out) = _cmd_out("getfacl -q ".($numeric ? "-n " : "")._quote_shell($p));
    return (2, undef) if $rc || !$out;
    return (0, $out);
}

sub get_acl_base_lines
{
    my ($p) = @_;
    my ($rc, $out) = get_acl_safe($p);
    return [] if ($rc);
    my %keep;
    my @users;
    foreach my $line (split(/\n/, $out || "")) {
        $line =~ s/^\s+|\s+$//g;
        next if ($line eq '' || $line =~ /^#/);
        my ($who) = split(/:/, $line, 2);
        next if (!$who);
        if ($who eq 'owner@' || $who eq 'group@' || $who eq 'everyone@') {
            $keep{$who} = $line;
        }
        elsif ($who eq 'user') {
            push @users, $line;
        }
    }
    my @out_lines;
    push @out_lines, $keep{'owner@'} if ($keep{'owner@'});
    push @out_lines, $keep{'group@'} if ($keep{'group@'});
    push @out_lines, $keep{'everyone@'} if ($keep{'everyone@'});
    push @out_lines, @users if (@users);
    return \@out_lines;
}

sub extract_unique_users
{
    my ($acl) = @_;
    my %seen;
    my @out;
    foreach my $line (split(/\n/, $acl || "")) {
        $line =~ s/^\s+|\s+$//g;
        next if ($line !~ /^user:([^:]+):/);
        my $u = $1;
        next if ($seen{$u}++);
        push @out, $u;
    }
    return join("\n", @out);
}

sub merge_unique_users_nl
{
    my ($list) = @_;
    my %seen;
    my @out;
    foreach my $u (split(/\n/, $list // "")) {
        next if ($u eq "");
        next if ($seen{$u}++);
        push @out, $u;
    }
    return join("\n", @out);
}

sub subtract_users_nl
{
    my ($list, $rm_list) = @_;
    my %rm;
    foreach my $u (split(/\n/, $rm_list // "")) {
        next if ($u eq "");
        $rm{$u} = 1;
    }
    my @out;
    foreach my $u (split(/\n/, $list // "")) {
        next if ($u eq "");
        push @out, $u if (!$rm{$u});
    }
    return join("\n", @out);
}

sub users_nl_to_csv
{
    my ($list) = @_;
    my @u = grep { $_ ne "" } split(/\n/, $list // "");
    return join(",", @u);
}

sub count_dup_users
{
    my ($acl) = @_;
    my %u;
    foreach my $line (split(/\n/, $acl || "")) {
        $line =~ s/^\s+|\s+$//g;
        next if ($line !~ /^user:([^:]+):/);
        $u{$1}++;
    }
    my $c = 0;
    foreach my $k (keys %u) {
        $c++ if ($u{$k} > 1);
    }
    return $c;
}

sub acl_precheck
{
    my ($mode, $isdir, $acl, $reqcsv) = @_;
    my $op = $isdir ? $DIR_OWNER_PERMS : $FILE_OWNER_PERMS;
    my $gp = $isdir ? $DIR_GROUP_PERMS : $FILE_GROUP_PERMS;
    my $ep = $isdir ? $DIR_EVERY_PERMS : $FILE_EVERY_PERMS;
    my $up = $isdir ? $DIR_USER_PERMS : $FILE_USER_PERMS;
    my $want_flags = $isdir ? $DIR_FLAGS : $FILE_FLAGS;

    my %req;
    foreach my $u (split(/,/, $reqcsv // "")) {
        next if ($u eq "");
        $req{$u} = 1;
    }

    my %count;
    my %ok_user;
    my %uc;
    my ($ok_owner, $ok_group, $ok_every) = (0, 0, 0);
    # Inheritance origin is independent of the effective permissions.
    my $bad = 0;

    foreach my $line (split(/\n/, $acl || "")) {
        $line =~ s/\r//g;
        $line =~ s/^\s+|\s+$//g;
        next if ($line eq "" || $line =~ /^#/);
        my @a = split(/:/, $line);
        my $subj = $a[0] // "";
        if ($subj eq "owner@" || $subj eq "group@" || $subj eq "everyone@") {
            $count{$subj}++;
            if ($count{$subj} > 1 || ($a[3] // '') ne 'allow') { $bad = 1; next; }
            my $perms = $a[1] // "";
            my $flags = $a[2] // "";
            $flags =~ s/I$/-/;
            my $ok_flags = $flags eq $want_flags;
            if ($subj eq "owner@" && $perms eq $op && $ok_flags) { $ok_owner = 1; next; }
            if ($subj eq "group@" && $perms eq $gp && $ok_flags) { $ok_group = 1; next; }
            if ($subj eq "everyone@" && $perms eq $ep && $ok_flags) { $ok_every = 1; next; }
            $bad = 1 if ($mode eq "strict");
            next;
        }
        if ($subj eq "user") {
            if ($mode eq "baseline") { $bad = 1; next; }
            my $user = $a[1] // "";
            my $perms = $a[2] // "";
            my $flags = $a[3] // "";
            $uc{$user}++;
            $flags =~ s/I$/-/;
            my $ok_flags = $flags eq $want_flags;
            if ($uc{$user} > 1) { $bad = 1; }
            if ($mode eq "strict" && !$req{$user}) { $bad = 1; next; }
            if ($perms eq $up && $ok_flags && ($a[4] // '') eq 'allow') { $ok_user{$user} = 1; next; }
            $bad = 1 if ($mode eq "strict");
            next;
        }
        $bad = 1;
    }

    if (!$ok_owner || !$ok_group || !$ok_every) { $bad = 1; }
    foreach my $u (keys %req) {
        $bad = 1 if (!$ok_user{$u});
    }
    return $bad ? 0 : 1;
}

sub build_user_ace_list
{
    my ($users_nl, $isdir) = @_;
    my @u = grep { $_ ne "" } split(/\n/, $users_nl // "");
    my @aces;
    foreach my $u (@u) {
        my $norm = normalize_acl_user_token($u);
        next if (!defined $norm || $norm eq '');
        if ($isdir) {
            push @aces, "user:$norm:$DIR_USER_PERMS:$DIR_FLAGS:allow";
        }
        else {
            push @aces, "user:$norm:$FILE_USER_PERMS:$FILE_FLAGS:allow";
        }
    }
    return join(",", @aces);
}

sub apply_baseline_and_users
{
    my ($obj, $isdir, $users_nl) = @_;
    my ($owner, $group, $everyone, $flags) = $isdir
        ? ($DIR_OWNER_PERMS, $DIR_GROUP_PERMS, $DIR_EVERY_PERMS, $DIR_FLAGS)
        : ($FILE_OWNER_PERMS, $FILE_GROUP_PERMS, $FILE_EVERY_PERMS, $FILE_FLAGS);
    my $base = "owner\@:$owner:$flags:allow,group\@:$group:$flags:allow,everyone\@:$everyone:$flags:allow";
    my $aces = build_user_ace_list($users_nl, $isdir);
    return run_setfacl("-b", "-m", $aces ? "$base,$aces" : $base, $obj);
}

sub normalize_acl_if_bad
{
    my ($obj, $acltxt, $isdir, $enf_nl, $rm_nl, $strict, $extra_users) = @_;
    my $req_nl = $enf_nl // "";
    if (defined $rm_nl && $rm_nl ne '') {
        $req_nl = subtract_users_nl($req_nl, $rm_nl);
    }
    my $reqcsv = users_nl_to_csv($req_nl);
    if ($strict) {
        return 1 if (acl_precheck("strict", $isdir, $acltxt, $reqcsv));
    }
    else {
        return 1 if (acl_precheck("policy", $isdir, $acltxt, $reqcsv));
    }
    my $dup = count_dup_users($acltxt);
    my $users_nl = "";
    if ($strict) {
        $users_nl = $req_nl;
    }
    else {
        my $exist_nl = extract_unique_users($acltxt);
        $users_nl = merge_unique_users_nl(join("\n", grep { $_ ne "" } ($exist_nl, $req_nl)));
        $users_nl = subtract_users_nl($users_nl, $rm_nl) if (defined $rm_nl && $rm_nl ne '');
    }
    my %present = map { $_ => 1 } split(/\n/, $users_nl);
    my @extra = grep { !$present{$_}++ } split(/\s+/, $extra_users // '');
    $users_nl = join("\n", $users_nl, @extra) if @extra;
    return 2 if apply_baseline_and_users($obj, $isdir, $users_nl);
    $STAT{stat_users_added} += scalar @extra;
    $LAST_MOD_MASK |= 4 if @extra;
    $STAT{stat_dup_users_removed} += $dup;
    $STAT{stat_acl_normalized}++;
    return 0;
}

sub reset_acl_baseline_only
{
    my ($obj, $acltxt, $isdir) = @_;
    return 1 if (acl_precheck("baseline", $isdir, $acltxt, ""));
    return 2 if apply_baseline_and_users($obj, $isdir, "");
    my $exist_nl = extract_unique_users($acltxt);
    if ($exist_nl ne "") {
        my $cnt = scalar(grep { $_ ne "" } split(/\n/, $exist_nl));
        $STAT{stat_users_removed} += $cnt;
    }
    my $dup = count_dup_users($acltxt);
    $STAT{stat_dup_users_removed} += $dup if ($dup > 0);
    return 0;
}

sub add_users_acl
{
    my ($users, $obj, $acltxt, $isdir) = @_;
    my %present = map { $_ => 1 } split(/\n/, extract_unique_users($acltxt));
    my @new = grep { !$present{$_}++ } split(/\s+/, $users // '');
    return 1 unless @new;
    my $aces = build_user_ace_list(join("\n", @new), $isdir);
    return 2 if run_setfacl("-m", $aces, $obj);
    $STAT{stat_users_added} += scalar @new;
    return 0;
}

sub remove_users_acl_rebuild
{
    my ($users_to_remove, $obj, $acltxt, $isdir) = @_;
    my $existing_nl = extract_unique_users($acltxt);
    return 1 if ($existing_nl eq '');

    my %rm = map { $_ => 1 } grep { $_ ne "" } split(/\s+/, $users_to_remove // "");
    my @removed;
    foreach my $u (split(/\n/, $existing_nl // "")) {
        push @removed, $u if ($rm{$u});
    }
    return 1 if (!@removed);

    my $removed_list_nl = join("\n", @removed);
    my $removed_cnt = scalar(@removed);
    my $filtered_users_nl = subtract_users_nl($existing_nl, $removed_list_nl);

    my $dup = count_dup_users($acltxt);
    if ($dup == 0) {
        my $reqcsv = users_nl_to_csv($filtered_users_nl);
        if (acl_precheck("policy", $isdir, $acltxt, $reqcsv)) {
            my %rm2 = map { $_ => 1 } @removed;
            my @del;
            foreach my $line (split(/\n/, $acltxt || "")) {
                $line =~ s/^\s+|\s+$//g;
                next if ($line !~ /^user:([^:]+):/);
                my $u = $1;
                push @del, $line if ($rm2{$u});
            }
            if (@del) {
                my $del_list = join(",", @del);
                return 2 if run_setfacl("-x", $del_list, $obj);
            }
            $STAT{stat_users_removed} += $removed_cnt;
            return 0;
        }
    }

    return 2 if apply_baseline_and_users($obj, $isdir, $filtered_users_nl);
    $STAT{stat_dup_users_removed} += $dup;
    $STAT{stat_users_removed} += $removed_cnt;
    return 0;
}

sub build_user_rights_flags
{
    my ($mode, $w, $d, $x) = @_;
    $UR_ADD = "";
    $UR_REM = "";
    if ($w) {
        if ($mode eq "add") { $UR_ADD .= "wpAW"; }
        else { $UR_REM .= "wpAW"; }
    }
    if ($d) {
        if ($mode eq "add") { $UR_ADD .= "Dd"; }
        else { $UR_REM .= "Dd"; }
    }
    if ($x) {
        if ($mode eq "add") { $UR_ADD .= "x"; }
        else { $UR_REM .= "x"; }
    }
    return 0 if ($UR_ADD eq "" && $UR_REM eq "");
    return 1;
}

sub perm_modify
{
    my ($perms, $add, $rem) = @_;
    my @P = split(/\s+/, "r w x p D d a A R W c C o s");
    my $out = "";
    for (my $i = 0; $i < @P; $i++) {
        my $want = $P[$i];
        my $ch = substr($perms, $i, 1);
        if (index($add, $want) >= 0) { $out .= $want; next; }
        if (index($rem, $want) >= 0) { $out .= "-"; next; }
        $out .= ($ch eq $want) ? $want : "-";
    }
    return $out;
}

sub update_user_rights_acl
{
    my ($users, $obj, $acltxt, $isdir) = @_;
    my (%entries, @del, @set);
    foreach my $line (split(/\n/, $acltxt)) {
        $line =~ s/^\s+|\s+$//g;
        next unless $line =~ /^user:([^:]+):[^:]+:[^:]*:allow$/;
        push @{ $entries{$1} }, $line;
    }
    my ($add, $rem) = ($UR_ADD, $UR_REM);
    unless ($isdir) {
        $add =~ s/D//g;
        $rem =~ s/D//g;
    }
    foreach my $u (split(/\s+/, $users // '')) {
        if (!$entries{$u}) {
            $STAT{stat_userace_missing}++;
            next unless $UR_CREATE_FLAG && $UR_MODE eq "add";
            my ($base, $flags) = $isdir ? ($DIR_USER_PERMS, $DIR_FLAGS) : ($FILE_USER_PERMS, $FILE_FLAGS);
            my $new = perm_modify($base, $add, $rem);
            push @set, "user:$u:$new:$flags:allow";
            next;
        }
        foreach my $line (@{ $entries{$u} }) {
            my (undef, undef, $perms, $flags) = split(/:/, $line);
            my $new = perm_modify($perms, $add, $rem);
            next if $new eq $perms;
            push @del, $line;
            push @set, "user:$u:$new:$flags:allow";
        }
    }
    return 1 unless @set;
    my @args = @del ? ("-x", join(",", @del)) : ();
    return 2 if run_setfacl(@args, "-m", join(",", @set), $obj);
    $STAT{stat_user_rights_changed} += scalar @set;
    return 0;
}

sub posix_reset
{
    my ($p, $isdir) = @_;
    my @st = stat($p);
    return 3 if !@st;
    $isdir = -d _ unless defined $isdir;
    my ($want_uid, $want_gid) = ($POSIX_UID, $POSIX_GID);
    my $want_mode = $isdir ? $MODE_DIR : $MODE_FILE;
    my $cur_uid = $st[4];
    my $cur_gid = $st[5];
    my $cur_oct = $st[2] & 07777;
    my $want_oct = oct($want_mode);
    my $changed = 0;
    if (defined $want_uid && defined $want_gid) {
        if ($cur_uid != $want_uid || $cur_gid != $want_gid) {
            if (!$DRY_RUN) {
                chown($want_uid, $want_gid, $p) || return 4;
            }
            $changed = 1;
        }
    }
    if ($cur_oct != $want_oct || ($changed && ($want_oct & 06000))) {
        if (!$DRY_RUN) {
            chmod($want_oct, $p) || return 5;
        }
        $changed = 1;
    }
    return $changed ? 0 : 1;
}

sub apply_mode_to_obj
{
    my ($mode, $users, $obj, $isdir, $acltxt) = @_;
    # A baseline rebuild would discard named groups and explicit denies.
    if (($mode eq 'add' || $mode eq 'remove') && $acltxt =~ /(?:^\s*group:|:(?:deny|audit|alarm)\s*$)/m) {
        if ($mode eq 'add') {
            $LAST_MOD_MASK |= 4 unless add_users_acl($users,$obj,$acltxt,$isdir);
        } else {
            my %remove = map { $_ => 1 } split /\s+/, $users;
            my @old = acl_lines($acltxt);
            my @new = grep { !(/^user:([^:]+):.*:allow$/ && $remove{$1}) } @old;
            if (@new && !write_ordered_acl($obj,\@old,\@new)) {
                $LAST_MOD_MASK |= 8;
                $STAT{stat_users_removed} += @old - @new;
                $JOB->{planned_acl} = \@new if $JOB && $DRY_RUN;
            }
        }
        return 0;
    }
    if ($mode eq "reset") {
        if (!reset_acl_baseline_only($obj, $acltxt, $isdir)) { $LAST_MOD_MASK |= 2; }
    }
    elsif ($mode eq "add") {
        my $result = normalize_acl_if_bad($obj, $acltxt, $isdir, $ENFORCE_USERS_NL, $REMOVE_USERS_NL, 0, $users);
        return 1 if $result == 2;
        if (!$result) {
            $LAST_MOD_MASK |= 2;
        }
        elsif (!add_users_acl($users, $obj, $acltxt, $isdir)) { $LAST_MOD_MASK |= 4; }
    }
    elsif ($mode eq "remove") {
        my $result = remove_users_acl_rebuild($users, $obj, $acltxt, $isdir);
        return 1 if $result == 2;
        if (!$result) {
            $LAST_MOD_MASK |= 8;
        }
        else {
            if (!normalize_acl_if_bad($obj, $acltxt, $isdir, $ENFORCE_USERS_NL, $REMOVE_USERS_NL, 0)) {
                $LAST_MOD_MASK |= 2;
            }
        }
    }
    elsif ($mode eq "audit_acl") {
        if (!normalize_acl_if_bad($obj, $acltxt, $isdir, $ENFORCE_USERS_NL, $REMOVE_USERS_NL, 1)) { $LAST_MOD_MASK |= 2; }
    }
    elsif ($mode eq "audit_posix") {
        my $result = posix_reset($obj, $isdir);
        if ($result > 1) {
            $STAT{stat_write_errors}++;
            _log_line("ERROR: POSIX update failed for $obj: $!");
            return 1;
        }
        if (!$result) {
            $LAST_MOD_MASK |= 1;
            unless ($DRY_RUN) {
                my ($rc, $txt) = get_acl_safe($obj);
                if ($rc || !$txt) {
                    $STAT{stat_acl_read_errors}++;
                    return 1;
                }
                $acltxt = $txt;
            }
        }
        if (!normalize_acl_if_bad($obj, $acltxt, $isdir, $ENFORCE_USERS_NL, $REMOVE_USERS_NL, 1)) { $LAST_MOD_MASK |= 2; }
    }
    elsif ($mode eq "user_rights") {
        if (!update_user_rights_acl($users, $obj, $acltxt, $isdir)) { $LAST_MOD_MASK |= 16; }
    }
    else {
        return 1;
    }
    return 0;
}

sub process_acl_block
{
    my ($mode,$users,$obj,$acltxt) = @_;
    publish_progress($obj);
    $STAT{stat_scanned}++;
    my @st = lstat($obj);
    if (@st && !$CROSS_MOUNTS && defined $JOB->{device} && $st[0] != $JOB->{device}) {
        $STAT{skipped_mounts}++;
        return;
    }
    if (!@st || -l _ || !(-d _ || -f _)) {
        $STAT{stat_missing_objects}++;
        record_detail($obj,'Missing or unsupported object','','Skipped');
        return;
    }
    my $isdir = -d _ ? 1 : 0;
    $isdir ? $STAT{stat_dirs}++ : $STAT{stat_files}++;
    my @lines = acl_lines($acltxt);
    if (!valid_acl(\@lines)) {
        $STAT{stat_acl_read_errors}++;
        record_detail($obj,'Unreadable or unsupported NFSv4 ACL','','Skipped');
        return;
    }
    return inspect_acl($obj,$isdir,\@lines,\@st) if $mode eq 'inspect';
    return save_acl_row($obj,\@lines,\@st) if $mode eq 'backup';
    $LAST_MOD_MASK = 0;
    local $JOB->{commands} = [];
    local $JOB->{planned_acl};
    my $errors = run_errors();
    if ($mode eq 'matrix') {
        $LAST_MOD_MASK = 16 unless apply_matrix($obj,$isdir,\@lines,$JOB->{rows});
    } else {
        apply_mode_to_obj($mode,$users,$obj,$isdir,$acltxt);
    }
    if (run_errors() > $errors && $mode ne 'matrix') {
        record_detail($obj,'Operation incomplete',join("\n",@lines),'Check log');
    }
    if ($LAST_MOD_MASK) {
        $modified_mask |= $LAST_MOD_MASK;
        $isdir ? $STAT{stat_dirs_modified}++ : $STAT{stat_files_modified}++;
        if ($DRY_RUN) {
            my @old = @lines;
            my @new = $JOB->{planned_acl} ? @{$JOB->{planned_acl}} : @lines;
            unless ($JOB->{planned_acl}) {
                for my $command (@{$JOB->{commands}}) {
                    my @args = @$command;
                    while (@args) {
                        my $op = shift @args;
                        if ($op eq '-b') { @new = (); next; }
                        my $entries = shift @args;
                        for my $entry (split /,/,$entries) {
                            if ($op eq '-x') { @new = grep { $_ ne $entry } @new; }
                            else { push @new,$entry; }
                        }
                    }
                }
            }
            if ($LAST_MOD_MASK & 1) {
                unshift @old,sprintf('%04o %s:%s',$st[2]&07777,@st[4,5]);
                unshift @new,sprintf('%04o %s:%s',oct($isdir ? $MODE_DIR : $MODE_FILE),$POSIX_UID,$POSIX_GID);
            }
            record_detail($obj,decode_modified_mask($LAST_MOD_MASK),join("\n",@old),join("\n",@new));
        }
    }
}

sub process_recursive_buffered
{
    my ($mode, $users, $root) = @_;
    $JOB->{device} = (stat $root)[0];
    open my $fh, "-|", find_command(), '-print0' or return 1;
    my (@batch,$bytes);
    while (1) {
        my $obj;
        { local $/ = "\0"; $obj = <$fh>; }
        last unless defined $obj;
        chop $obj;
        if ($obj =~ /[\r\n]/) {
            $STAT{stat_scan_errors}++;
            record_detail($obj,'Unsupported newline in path','','Skipped');
            next;
        }
        push @batch,$obj;
        $bytes += length($obj)+1;
        if (@batch >= 256 || $bytes >= 65536) {
            process_acl_batch($mode,$users,\@batch);
            @batch = ();
            $bytes = 0;
        }
    }
    my $ok = close $fh;
    process_acl_batch($mode,$users,\@batch) if @batch;
    return $ok && $STAT{stat_scanned} ? 0 : 1;
}

# Only act on paths returned by find. Keep one bounded batch in memory.
sub process_acl_batch
{
    my ($mode,$users,$paths) = @_;
    my @cmd = ('getfacl');
    push @cmd,'-n' if $mode eq 'backup';
    open my $acl,'-|',@cmd,@$paths or die "Cannot open getfacl\n";
    my %wanted = map { $_ => 1 } @$paths;
    my (%blocks,$cur);
    while (<$acl>) {
        if (/^# file: (.*)$/) {
            $cur = $1;
            die "Unexpected getfacl output\n" if !$wanted{$cur} || exists $blocks{$cur};
            $blocks{$cur} = '';
        } elsif (defined $cur) {
            $blocks{$cur} .= $_;
        }
    }
    my $ok = close $acl;
    $STAT{stat_scan_errors}++ unless $ok;
    for my $path (@$paths) {
        my $txt = $blocks{$path};
        # Re-read individually if the batch was interrupted.
        if (!$ok) {
            my ($rc,$one) = get_acl_safe($path,$mode eq 'backup');
            $txt = $rc ? '' : $one;
        }
        process_acl_block($mode,$users,$path,$txt);
    }
}

sub process_single
{
    my ($mode,$users) = @_;
    my ($rc,$txt) = get_acl_safe($TARGET,$mode eq 'backup');
    process_acl_block($mode,$users,$TARGET,$rc ? '' : $txt);
    return 0;
}

sub process_recursive
{
    my ($mode, $users) = @_;
    return 0 if (!process_recursive_buffered($mode, $users, $TARGET));
    $STAT{stat_scan_errors}++;
    _log_line("ERROR: Recursive scan incomplete.");
    return 1;
}

sub run_zfs_change
{
    my ($cmd) = @_;
    if ($DRY_RUN) {
        _log_line("DRY-RUN: $cmd");
        return 1;
    }
    return 1 if _write_zfs($cmd);
    _log_line("ERROR: $cmd failed");
    return 0;
}

sub enforce_zfs_props_run
{
    return 0 unless $DATASET;
    my %recommended = (acltype => $REC_ACLTYPE, aclinherit => $REC_ACLINHERIT,
        aclmode => $REC_ACLMODE, xattr => $REC_XATTR, atime => $REC_ATIME);
    foreach my $row (@{ zfs_props_for_dataset($DATASET) }) {
        my ($p, $cur) = @$row;
        next if $cur eq $recommended{$p};
        if ($cur eq "(unsupported/unknown)") {
            _log_line("ERROR: Cannot read ZFS property $p");
            return 0;
        }
        return 0 unless run_zfs_change("zfs set "._quote_shell("$p=$recommended{$p}")." "._quote_shell($DATASET));
        $STAT{stat_zfs_props_changed}++;
    }
    _log_line("ZFS properties already match recommended values.") unless $STAT{stat_zfs_props_changed};
    return 1;
}

sub load_policy_users
{
    my ($val) = @_;
    $ENFORCE_USERS_NL = "";
    return "" if (!$DATASET && !$MOUNTPOINT && !length($val // ""));
    if (defined $val && $val ne '') {
        my ($names, $uid) = parse_acl_users_prop($val);
        $ENFORCE_USERS_NL = merge_unique_users_nl("$names\n$uid");
        return $ENFORCE_USERS_NL;
    }
    if ($MOUNTPOINT) {
        my ($rc, $acl) = get_acl_safe($MOUNTPOINT);
        if (!$rc && $acl) {
            $ENFORCE_USERS_NL = extract_unique_users($acl);
            return $ENFORCE_USERS_NL;
        }
    }
    if ($TARGET) {
        my ($rc, $acl) = get_acl_safe($TARGET);
        if (!$rc && $acl) {
            $ENFORCE_USERS_NL = extract_unique_users($acl);
            return $ENFORCE_USERS_NL;
        }
    }
    _log_line("ERROR: Unable to read ACL policy");
    return undef;
}

sub print_summary_run
{
    _log_line("================ SUMMARY ================");
    _log_line("Scanned objects          : $STAT{stat_scanned} (dirs: $STAT{stat_dirs}, files: $STAT{stat_files})");
    if ($JOB && $JOB->{mode} eq 'inspect') {
        _log_line("Objects with differences : ".($STAT{differences} // 0));
        _log_line("POSIX mismatches         : ".($STAT{posix_diff} // 0));
        _log_line("ACL mismatches           : ".($STAT{acl_diff} // 0));
        _log_line("Objects with duplicates  : ".($STAT{duplicates} // 0));
    }
    _log_line("Mount points skipped    : $STAT{skipped_mounts}") if $STAT{skipped_mounts};
    _log_line("ACLs backed up          : $STAT{saved}") if $STAT{saved};
    _log_line("Directories modified    : $STAT{stat_dirs_modified}");
    _log_line("Files modified          : $STAT{stat_files_modified}");
    _log_line("Bad ACL normalized      : $STAT{stat_acl_normalized}");
    _log_line("Duplicate users removed : $STAT{stat_dup_users_removed}");
    _log_line("Users added             : $STAT{stat_users_added}");
    _log_line("Users removed           : $STAT{stat_users_removed}");
    _log_line("User ACE missing        : $STAT{stat_userace_missing}");
    _log_line("User rights changed     : $STAT{stat_user_rights_changed}");
    _log_line("Missing during scan     : $STAT{stat_missing_objects}");
    _log_line("ACL read errors         : $STAT{stat_acl_read_errors}");
    _log_line("Write errors            : $STAT{stat_write_errors}");
    _log_line("Scan errors             : $STAT{stat_scan_errors}");
    _log_line("Modification summary    : ".decode_modified_mask($modified_mask));
    if ($TYPE eq "FILESYSTEM" && $DATASET) {
        _log_line("ZFS props changed       : $STAT{stat_zfs_props_changed}");
    }
    _log_line("*** DRY RUN - NO CHANGES WERE APPLIED ***") if ($DRY_RUN);
    _log_line("========================================");
}

sub run_acl_manager
{
    my (%opt) = @_;
    local $JOB = { %opt, start=>Time::HiRes::time(), phase=>'Preparing' };
    @RUN_LOG = ();
    local $RUN_LOG_FH;
    $RUN_LOG_FILE = $opt{log_file} || '';
    if ($RUN_LOG_FILE) {
        if (open my $fh, '>', $RUN_LOG_FILE) {
            $RUN_LOG_FH = $fh;
            my $old = select($RUN_LOG_FH);
            $| = 1;
            select($old);
        }
        else {
            die "Cannot open run log: $!";
        }
    }
    init_config_run();
    reset_stats();

    $TARGET = _normalize_path($opt{target});
    my $mode = $opt{mode} || "";
    $DRY_RUN = ($opt{dry_run} || $mode eq 'inspect') ? 1 : 0;
    publish_progress($TARGET,1);
    $CROSS_MOUNTS = $opt{cross_mounts} ? 1 : 0;

    my $info = detect_target_info($TARGET);
    if (!$info->{exists} || $TARGET !~ m{^/} || $TARGET =~ /[\r\n\0]/ || $TARGET =~ m{(?:^|/)\.\.(?:/|$)} || -l $TARGET) {
        _log_line("ERROR: Expected an existing absolute path without a final symlink");
        return \@RUN_LOG;
    }
    if (!$DRY_RUN && defined(&is_readonly_mode) && &is_readonly_mode()) {
        _log_line("ERROR: Webmin is in read-only mode");
        return \@RUN_LOG;
    }
    $TYPE = $info->{type} || "OTHER";
    $DATASET = $info->{dataset} || "";
    $MOUNTPOINT = $info->{mountpoint} || "";

    $PROFILE = $opt{profile} || $info->{profile} || "MEDIA";
    apply_profile();
    ($MODE_DIR, $MODE_FILE) = profile_modes($PROFILE, $opt{custom_mode_file} // $info->{custom_mode_file}, $opt{custom_mode_dir} // $info->{custom_mode_dir});

    $POSIX_UID = $info->{posix_uid};
    $POSIX_GID = $info->{posix_gid};
    $POSIX_OWNER = "";
    $POSIX_GROUP = "";

    if (($mode eq 'audit_posix' || $mode eq 'inspect') && !!$opt{base_owner} != !!$opt{base_group}) {
        die "Set both owner and group or leave both blank\n";
    }
    if ($opt{base_owner} && $opt{base_group}) {
        my $uid = getpwnam($opt{base_owner});
        # Never silently substitute the target owner for an unknown account.
        my $gid = getgrnam($opt{base_group});
        if (defined $uid && defined $gid) {
            $POSIX_UID = $uid;
            $POSIX_GID = $gid;
            $POSIX_OWNER = $opt{base_owner};
            $POSIX_GROUP = $opt{base_group};
        }
        elsif ($mode eq 'audit_posix' || $mode eq 'inspect') {
            _log_line("ERROR: Unknown owner or group");
            return \@RUN_LOG;
        }
    }
    elsif (($PROFILE eq 'JAILMEDIA' || $PROFILE eq 'JAILEXEC') &&
           defined $opt{jail_uid} && $opt{jail_uid} ne '' && $opt{jail_uid} =~ /^[0-9]+$/ &&
           defined $opt{jail_gid} && $opt{jail_gid} ne '' && $opt{jail_gid} =~ /^[0-9]+$/) {
        $POSIX_UID = $opt{jail_uid};
        $POSIX_GID = $opt{jail_gid};
        $POSIX_OWNER = '';
        $POSIX_GROUP = '';
    }

    $ENFORCE_USERS_NL = "";
    $REMOVE_USERS_NL = "";
    if ($mode !~ /\A(?:inspect|matrix|backup|restore|reset|add|remove|audit_acl|audit_posix|user_rights)\z/) {
        _log_line("ERROR: Invalid operation");
        return \@RUN_LOG;
    }
    if ($mode eq 'matrix') {
        $JOB->{rows} = parse_matrix($opt{matrix});
        die "Select matrix rows\n" unless @{$JOB->{rows}};
    }
    if ($mode =~ /^(?:inspect|add|remove|audit_acl|audit_posix)$/) {
        if ($info->{policy_error}) {
            _log_line("ERROR: Cannot read dataset ACL policy");
            return \@RUN_LOG;
        }
        my $policy = $info->{acl_users};
        if ($opt{use_form_policy} && $mode =~ /^(?:inspect|audit_acl|audit_posix)$/) {
            $policy = build_acl_users_prop_value(@opt{qw(users jail_uid jail_gid)});
        }
        return \@RUN_LOG unless defined load_policy_users($policy);
    }
    my $users = $opt{users} // "";
    my %seen;
    my @safe_users = grep { defined $_ && !$seen{$_}++ }
                     map { normalize_acl_user_token($_) } _sanitize_user_list($users);
    $users = join(' ', @safe_users);
    if (($mode eq "add" || $mode eq "remove" || $mode eq "user_rights") && $users eq "") {
        _log_line("ERROR: users required for $mode");
        return \@RUN_LOG;
    }
    $REMOVE_USERS_NL = join("\n", @safe_users) if $mode eq "remove";
    if ($mode eq "user_rights") {
        $UR_MODE = $opt{rights} || "";
        if ($UR_MODE ne "add" && $UR_MODE ne "revoke") {
            _log_line("ERROR: missing/invalid rights action");
            return \@RUN_LOG;
        }
        if (!build_user_rights_flags($UR_MODE, $opt{write}, $opt{delete}, $opt{execute})) {
            _log_line("ERROR: no rights selected");
            return \@RUN_LOG;
        }
        $UR_CREATE_FLAG = $opt{create_missing} ? 1 : 0;
    }
    if ($mode eq 'backup' || $mode eq 'inspect') {
        $opt{snapshot} = $opt{enforce_zfs} = 0;
    }
    if ($opt{snapshot} && $TYPE eq "FILESYSTEM" && $DATASET) {
        my @t = localtime(time());
        my $ts = sprintf("%04d-%02d-%02d_%02d%02d%02d",
            $t[5]+1900, $t[4]+1, $t[3], $t[2], $t[1], $t[0]);
        return \@RUN_LOG unless run_zfs_change("zfs snapshot "._quote_shell($DATASET."\@acl-$ts"));
    }
    if ($opt{enforce_zfs}) {
        return \@RUN_LOG unless enforce_zfs_props_run();
    }

    if ($mode ne 'restore') {
        $JOB->{total} = $opt{recursive} ? 0 : 1;
        if ($opt{recursive} && $opt{precount}) {
            $JOB->{phase} = 'Counting';
            publish_progress($TARGET,1);
            $JOB->{total} = count_targets();
        }
    }
    $JOB->{phase} = 'Processing';
    $JOB->{work_start} = Time::HiRes::time();
    publish_progress($TARGET,1);
    if ($mode eq 'restore') { restore_rows($opt{restore_fh}); }
    elsif ($opt{recursive}) { process_recursive($mode, $users); }
    else { process_single($mode, $users); }

    $JOB->{phase} = run_errors() ? 'Incomplete' : 'Finished';
    publish_progress('',1);
    print_summary_run();
    $opt{result}->{status} = run_errors() ? 'incomplete' : 'done' if $opt{result};
    if ($RUN_LOG_FH) {
        close $RUN_LOG_FH;
        $RUN_LOG_FH = undef;
    }
    return \@RUN_LOG;
}

1;
