use strict;
use warnings;
require './jobs-lib.pl';
our ($JOB, $TARGET, $CROSS_MOUNTS, $DRY_RUN, $LAST_MOD_MASK, $modified_mask, %STAT);
our ($MODE_DIR,$MODE_FILE,$POSIX_UID,$POSIX_GID,$ENFORCE_USERS_NL);
our ($DIR_OWNER_PERMS,$DIR_GROUP_PERMS,$DIR_EVERY_PERMS,$DIR_USER_PERMS,$DIR_FLAGS);
our ($FILE_OWNER_PERMS,$FILE_GROUP_PERMS,$FILE_EVERY_PERMS,$FILE_USER_PERMS,$FILE_FLAGS);

sub acl_lines {
    my ($text) = @_;
    my @lines = split /\n/,$text // '';
    for (@lines) { s/^\s+|\s+$//g; }
    return grep { length && !/^#/ } @lines;
}

sub valid_acl {
    my ($lines) = @_;
    return 0 unless @$lines;
    for (@$lines) {
        return 0 unless /\A(?:owner\@|group\@|everyone\@|(?:user|group):[^:,\r\n]+):[rwxpDdaARWcCos-]{14}:[fdinSFI-]{7}:(?:allow|deny|audit|alarm)\z/;
    }
    return 1;
}

sub record_detail {
    my ($path,$reason,$before,$after) = @_;
    return unless $JOB;
    $JOB->{details}++;
    my $row = [$path,$reason,$before // '',$after // ''];
    if (my $fh = $JOB->{report_fh}) {
        print $fh job_json($row)."\n" or die "Report write failed\n";
    } else {
        _log_line(join(" | ",@$row));
    }
}

sub publish_progress {
    my ($path,$force) = @_;
    return unless $JOB && $JOB->{prefix};
    my $now = Time::HiRes::time();
    return if !$force && $now < ($JOB->{next} // 0);
    $JOB->{next} = $now + 0.5;
    my $base = $JOB->{prefix};
    die "Cancelled by user\n" if -e "$base.cancel";
    my $elapsed = $now - $JOB->{start};
    my $work = $now - ($JOB->{work_start} // $now);
    job_write("$base.progress",job_json({
        path=>$path, elapsed=>int($elapsed), total=>$JOB->{total} // 0,
        phase=>$JOB->{phase}, count=>$STAT{stat_scanned},
        rate=>$work > 0 ? int($STAT{stat_scanned}/$work) : 0,
        changed=>$STAT{stat_dirs_modified}+$STAT{stat_files_modified},
        errors=>run_errors(), details=>$JOB->{details} // 0
    }));
}

sub run_errors {
    my $n = 0;
    $n += $STAT{$_} // 0 for qw(stat_missing_objects stat_acl_read_errors stat_write_errors stat_scan_errors);
    return $n;
}

sub expected_acl {
    my ($dir) = @_;
    my ($o,$g,$e,$f) = $dir ? ($DIR_OWNER_PERMS,$DIR_GROUP_PERMS,$DIR_EVERY_PERMS,$DIR_FLAGS)
                             : ($FILE_OWNER_PERMS,$FILE_GROUP_PERMS,$FILE_EVERY_PERMS,$FILE_FLAGS);
    my $named = build_user_ace_list($ENFORCE_USERS_NL,$dir);
    return join("\n","owner\@:$o:$f:allow","group\@:$g:$f:allow","everyone\@:$e:$f:allow",split /,/,$named);
}

sub inspect_acl {
    my ($path,$dir,$lines,$st) = @_;
    my $actual = join("\n",@$lines);
    $JOB->{policy_csv} //= users_nl_to_csv($ENFORCE_USERS_NL);
    my @issues;
    my $before = sprintf('%04o %s:%s',$st->[2]&07777,@$st[4,5]);
    my $want = sprintf('%04o %s:%s',oct($dir ? $MODE_DIR : $MODE_FILE),$POSIX_UID,$POSIX_GID);
    if ($before ne $want) {
        $STAT{posix_diff}++;
        push @issues,'POSIX';
    }
    unless (acl_precheck('strict',$dir,$actual,$JOB->{policy_csv})) {
        $STAT{acl_diff}++;
        push @issues,'ACL';
        if (count_dup_users($actual)) {
            $STAT{duplicates}++;
            push @issues,'duplicate users';
        }
        my %have = map { $_ => 1 } split /\n/,extract_unique_users($actual);
        my @missing = grep { !$have{$_} } split /\n/,$ENFORCE_USERS_NL;
        $STAT{stat_userace_missing} += scalar @missing;
        push @issues,'missing '.join(',',@missing) if @missing;
    }
    if (@issues) {
        $STAT{differences}++;
        $JOB->{expected}{$dir} //= expected_acl($dir);
        record_detail($path,join(', ',@issues),"$before\n$actual","$want\n".$JOB->{expected}{$dir});
    }
}

# Replace only the differing interval. Positions refer to the current ordered
# NFSv4 ACL. Remove from the end so earlier indices stay valid.
sub write_ordered_acl {
    my ($path,$old,$new) = @_;
    my ($start,$end,$last) = (0,$#$old,$#$new);
    $start++ while $start <= $end && $start <= $last && $old->[$start] eq $new->[$start];
    return 1 if $start > $end && $start > $last;
    while ($end >= $start && $last >= $start && $old->[$end] eq $new->[$last]) { $end--; $last--; }
    my @args;
    for (my $i=$end; $i >= $start; $i--) { push @args,'-x',$i; }
    push @args,'-a',$start,join(',',@$new[$start..$last]) if $last >= $start;
    return 2 if run_setfacl(@args,$path);
    return 0;
}

sub apply_matrix {
    my ($path,$dir,$old,$rows) = @_;
    my @next = @$old;
    for my $r (@$rows) {
        my $who = "$r->{kind}:$r->{name}";
        my @match = grep { $next[$_] =~ /^\Q$who\E:.*:allow$/ } 0..$#next;
        if (@match > 1) {
            $STAT{stat_write_errors}++;
            record_detail($path,"Ambiguous allow entries for $who",join("\n",@$old),'Skipped');
            return 2;
        }
        if ($r->{remove}) {
            splice @next,$match[0],1 if @match;
            next;
        }
        my $flags = $dir ? substr($r->{flags},0,4).'---' : '-------';
        my $perms = $r->{perms};
        substr($perms,4,1,'-') unless $dir;
        my $ace = "$who:$perms:$flags:allow";
        if (@match) { $next[$match[0]] = $ace; }
        else { push @next,$ace; }
    }
    if (!@next) {
        $STAT{stat_write_errors}++;
        record_detail($path,'Cannot remove the last ACE',join("\n",@$old),'Skipped');
        return 2;
    }
    my $rc = write_ordered_acl($path,$old,\@next);
    record_detail($path,'Matrix update failed',join("\n",@$old),join("\n",@next)) if $rc == 2;
    $JOB->{planned_acl} = \@next if !$rc && $DRY_RUN;
    return $rc;
}

sub save_acl_row {
    my ($path,$lines,$st) = @_;
    my $fh = $JOB->{backup_fh} or die "Missing backup destination\n";
    print $fh job_json({path=>$path,dev=>"$st->[0]",ino=>"$st->[1]",acl=>$lines})."\n"
        or die "ACL backup write failed\n";
    $STAT{saved}++;
}

sub restore_rows {
    my ($fh) = @_;
    while (my $line = <$fh>) {
        my $row = job_decode($line);
        my $path = $row->{path};
        die "Invalid ACL backup\n" unless valid_acl($row->{acl}) &&
            ($path eq $TARGET || index($path,$TARGET eq '/' ? '/' : "$TARGET/") == 0) &&
            $path !~ /[\r\n\0]/ && $path !~ m{(?:^|/)\.\.?(?:/|$)};
        publish_progress($path);
        $STAT{stat_scanned}++;
        my @st = lstat($path);
        if (!@st || -l _ || !(-d _ || -f _) || "$st[0]" ne $row->{dev} || "$st[1]" ne $row->{ino}
            || (abs_path($path) // '') ne $path) {
            $STAT{stat_missing_objects}++;
            record_detail($path,'Missing or replaced object','','Skipped');
            next;
        }
        my $dir = -d $path;
        $dir ? $STAT{stat_dirs}++ : $STAT{stat_files}++;
        my ($rc,$txt) = get_acl_safe($path,1);
        my @old = acl_lines($txt);
        if ($rc || !valid_acl(\@old)) {
            $STAT{stat_acl_read_errors}++;
            record_detail($path,'Cannot read current ACL','','Skipped');
            next;
        }
        my $result = write_ordered_acl($path,\@old,$row->{acl});
        if (!$result) {
            if (!$DRY_RUN) {
                my ($err,$readback) = get_acl_safe($path,1);
                if ($err || join("\n",acl_lines($readback)) ne join("\n",@{$row->{acl}})) {
                    $STAT{stat_write_errors}++;
                    record_detail($path,'Restore verification failed',$readback,join("\n",@{$row->{acl}}));
                    next;
                }
            }
            $modified_mask |= 2;
            $dir ? $STAT{stat_dirs_modified}++ : $STAT{stat_files_modified}++;
            record_detail($path,'Restore ACL',join("\n",@old),join("\n",@{$row->{acl}}));
        } elsif ($result == 2) {
            record_detail($path,'Restore failed','','Check log');
        }
    }
    die "Empty or incomplete backup\n" unless $STAT{stat_scanned} && $STAT{stat_scanned} == $JOB->{total};
}

sub find_command {
    my @args = ('find',$TARGET);
    push @args,'-xdev' unless $CROSS_MOUNTS;
    our $module_config_directory;
    if ($module_config_directory) {
        push @args, '-path', "$module_config_directory/run_logs", '-prune', '-o';
    }
    return (@args,'(','-type','d','-o','-type','f',')');
}

sub count_targets {
    open my $fh,'-|',find_command(),'-print0' or die "Cannot start count\n";
    local $/ = "\0";
    my $n = 0;
    while (<$fh>) {
        $n++;
        publish_progress("Counted $n objects") if $n % 256 == 0;
    }
    close $fh or die "Incomplete count\n";
    return $n;
}

1;
