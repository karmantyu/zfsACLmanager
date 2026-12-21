use strict;
use warnings;
use JSON::PP ();
use Fcntl qw(:flock);
use Cwd qw(abs_path);
use Time::HiRes ();
our ($remote_user,$module_config_directory);

my $codec = JSON::PP->new->canonical;
sub job_json { return $codec->encode($_[0]); }
sub job_decode { return $codec->decode($_[0]); }

sub module_script {
    my ($file) = @_;
    die "Invalid script name" unless $file eq 'manager.js' || $file eq 'progress.js';
    my $script = job_read("./$file");
    return "<p role=\"alert\">Cannot load $file. Check the module installation.</p>" unless length $script;
    return "<script>\n$script\n</script>";
}

sub job_directory {
    my $base = $module_config_directory || die "Missing Webmin configuration directory\n";
    my $dir = "$base/run_logs";
    for my $part ('', defined $remote_user ? ('/u'.unpack('H*',$remote_user)) : ()) {
        $dir .= $part;
        mkdir($dir,0700) unless -d $dir;
        die "Run directory unavailable\n" unless -d $dir && !-l $dir;
    }
    return $dir;
}

sub require_job_write {
    die "POST required\n" unless ($ENV{REQUEST_METHOD} // '') eq 'POST';
    die "Read-only Webmin session\n" if defined(&is_readonly_mode) && &is_readonly_mode();
}

sub job_read {
    my ($path,$tail) = @_;
    open my $fh,'<',$path or return '';
    if ($tail && -s $fh > $tail) {
        seek($fh,-$tail,2);
        scalar <$fh>;
    }
    local $/;
    return scalar(<$fh>) // '';
}

sub job_write {
    my ($path,$data) = @_;
    my $tmp = "$path.$$.tmp";
    open my $fh,'>',$tmp or die "Cannot open job data: $!\n";
    print $fh $data or die "Cannot write job data: $!\n";
    close $fh or die "Cannot finish job data: $!\n";
    rename $tmp,$path or die "Cannot publish job data: $!\n";
}

sub job_meta {
    my ($dir,$job) = @_;
    die "Invalid job\n" unless $job =~ /\A\d+_\d+_\d+\z/;
    return job_decode(job_read("$dir/$job.meta") || die "Job expired or missing\n");
}

sub validate_settings {
    my ($o) = @_;
    die "Unknown template\n" unless ($o->{profile} // '') =~ /\A(?:MEDIA|EXEC|JAILMEDIA|JAILEXEC)\z/;
    die "Invalid file mode (expected e.g. 644)\n"
        if length($o->{custom_mode_file} // '') && !validate_posix_mode($o->{custom_mode_file});
    die "Invalid directory mode (expected e.g. 775 or 2775)\n"
        if length($o->{custom_mode_dir} // '') && !validate_posix_mode($o->{custom_mode_dir},1);
    for (qw(jail_uid jail_gid)) {
        die "Invalid jail ID\n" if length($o->{$_} // '') && $o->{$_} !~ /\A\d{1,10}\z/;
    }
    for (split /[,\s]+/, $o->{users} // '') {
        die "Invalid user name\n" if !/\A[A-Za-z0-9._-]+\z/ || /^J[UG]ID\d+$/;
    }
}

sub read_presets { return job_decode(job_read("$_[0]/profiles.json") || '{}'); }

sub save_preset {
    my ($dir,$o) = @_;
    my $name = $o->{preset_name} // '';
    die "Use a profile name with 1-48 letters, digits, spaces, dots or dashes\n"
        unless $name =~ /\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}\z/;
    open my $lock,'>>',"$dir/profiles.lock" or die $!;
    flock($lock,LOCK_EX) or die $!;
    my $profiles = read_presets($dir);
    if ($o->{delete_preset}) {
        delete $profiles->{$name};
    } else {
        validate_settings($o);
        my %preset = map { $_ => $o->{$_} // '' } qw(profile users jail_uid jail_gid custom_mode_dir custom_mode_file base_owner base_group);
        $preset{matrix} = parse_matrix($o->{matrix});
        $profiles->{$name} = \%preset;
    }
    job_write("$dir/profiles.json", job_json($profiles));
}

sub clearable_run {
    my ($base,$status) = @_;
    return ($status =~ /\A(?:done|failed|cancelled|incomplete)\s*\z/ && !-e "$base.acl");
}

sub clear_history {
    my ($dir,$ids) = @_;
    require_job_write();
    my ($removed,$failed) = (0,0);
    # Only consider jobs already finished when the history panel was rendered.
    for my $id (split /,/, $ids // '') {
        next unless $id =~ /\A\d+_\d+_\d+\z/;
        my $base = "$dir/$id";
        next unless -f "$base.meta" && clearable_run($base,job_read("$base.status"));
        my $ok = 1;
        for my $ext (qw(log report summary progress cancel meta status)) {
            next unless -e "$base.$ext";
            unless (unlink "$base.$ext") { $ok = 0; last; }
        }
        $ok ? $removed++ : $failed++;
    }
    return "History entries cleared: $removed.".($failed ? " Failed: $failed." : '');
}

sub render_history {
    my ($dir,$target) = @_;
    opendir my $dh,$dir or die $!;
    my @ids = sort { $b cmp $a } map { /^(\d+_\d+_\d+)\.meta$/ ? $1 : () } readdir $dh;
    if (!@ids) { print '<p>No previous runs.</p>'; return; }
    my @clearable;
    print '<div class="zam-scroll"><table><thead><tr><th>Started</th><th>Operation</th><th>Path</th><th>Status</th><th>Details</th></tr></thead><tbody>';
    for my $id (@ids) {
        my $meta = job_meta($dir,$id);
        my $status = job_read("$dir/$id.status") || 'running';
        push @clearable,$id if clearable_run("$dir/$id",$status);
        print '<tr>';
        print '<td>'.&html_escape($_).'</td>' for (scalar localtime($meta->{start}),$meta->{label},$meta->{target},$status);
        print qq{<td><a href="apply.cgi?view=1&amp;job=$id">Open</a></td></tr>};
    }
    print '</tbody></table></div>';
    return unless @clearable && !(defined(&is_readonly_mode) && &is_readonly_mode());
    my $count = scalar @clearable;
    print qq{<form class="zam-actions" method="post" action="index.cgi" onsubmit="return confirm('Clear $count finished jobs and their logs and reports? This cannot be undone.')">};
    print '<input type="hidden" name="tab" value="History">';
    print '<input type="hidden" name="target" value="'.&html_escape($target // '').'">';
    print '<input type="hidden" name="history_ids" value="'.join(',',@clearable).'">';
    print qq{<button type="submit" name="clear_history" value="1">Clear history ($count)</button>};
    print '<small>Running jobs, ACL backups and saved profiles are kept.</small></form>';
}

sub matrix_from_acl {
    my ($acl) = @_;
    my @rows;
    my %seen;
    for (split /\n/,$acl) {
        next unless /^\s*(user|group):([A-Za-z0-9._-]+):([^:]+):([^:]+):allow\s*$/;
        my ($kind,$name,$perms,$flags) = ($1,$2,$3,$4);
        next if $seen{"$kind:$name"}++;
        push @rows,{kind=>$kind,name=>$name,perms=>$perms,flags=>$flags};
    }
    return \@rows;
}

sub parse_matrix {
    my ($text) = @_;
    my $rows = job_decode($text || '[]');
    die "Invalid matrix\n" unless ref $rows eq 'ARRAY' && @$rows <= 512;
    my %seen;
    for my $r (@$rows) {
        die "Invalid matrix entry\n" unless ref $r eq 'HASH' &&
            ($r->{kind}//'') =~ /\A(?:user|group)\z/ && ($r->{name}//'') =~ /\A[A-Za-z0-9._-]+\z/ &&
            ($r->{perms}//'') =~ /\A[r-][w-][x-][p-][D-][d-][a-][A-][R-][W-][c-][C-][o-][s-]\z/ &&
            ($r->{flags}//'') =~ /\A[f-][d-][i-][n-][S-][F-][I-]\z/ &&
            ($r->{remove}//0) =~ /\A[01]\z/ && !$seen{"$r->{kind}:$r->{name}"}++;
        die "Inheritance needs a file or directory flag\n" if $r->{flags} =~ /^--[in-]*[in]/;
    }
    return $rows;
}

1;
