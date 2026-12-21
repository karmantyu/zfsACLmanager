#!/usr/local/bin/perl
use strict;
use warnings;
use Fcntl qw(:flock);
require './zfsaclmanager-lib.pl';
require './jobs-lib.pl';
our (%in,%text,%STAT,$module_config_directory);
&ReadParse();
umask 0077;

sub _summary_only {
    my ($s) = @_;
    $s =~ s/\A.*?(?=^=+ SUMMARY =+$)//ms;
    $s =~ s/\s+\z//;
    return $s;
}

sub esc { return &html_escape($_[0] // ''); }
sub stream_file {
    my ($path,$filename,$json) = @_;
    open my $fh,'<',$path or die "Report unavailable\n";
    print "Content-Type: ".($json ? 'application/x-ndjson' : 'text/plain')."\n";
    print "Content-Disposition: attachment; filename=\"$filename\"\n\n";
    while (<$fh>) { print; }
    exit;
}

sub show_report {
    my ($base,$id) = @_;
    return unless -s "$base.report";
    my $page = ($in{page} // '') =~ /\A\d{1,8}\z/ ? int($in{page}) : 0;
    my $filter = substr($in{filter} // '',0,150);
    my $search = esc($filter);
    print qq{<h3>Object details</h3><form method="get" action="apply.cgi" class="zam-actions">
      <input type="hidden" name="view" value="1"><input type="hidden" name="job" value="$id">
      <input name="filter" value="$search" placeholder="Path or issue"><button>Filter</button>
      <a href="apply.cgi?job=$id&amp;download=report">Export JSON Lines</a></form>
      <div class="zam-scroll zam-report"><table><thead><tr><th>Path</th><th>Finding</th><th>Before</th><th>Expected / planned</th></tr></thead><tbody>};
    open my $fh,'<',"$base.report" or die $!;
    my $n = 0;
    while (<$fh>) {
        my $row = job_decode($_);
        next if length $filter && index(lc("$row->[0] $row->[1]"),lc $filter) < 0;
        next if ++$n <= $page*50;
        last if $n > ($page+1)*50;
        print '<tr>',(map { '<td>'.esc($_).'</td>' } @$row),'</tr>';
    }
    print '</tbody></table></div>';
    print qq{<form class="zam-actions" method="get" action="apply.cgi"><input type="hidden" name="job" value="$id"><input type="hidden" name="view" value="1"><input type="hidden" name="filter" value="$search">};
    print '<button name="page" value="'.($page-1).'">Previous</button>' if $page;
    print 'Page '.($page+1);
    print '<button name="page" value="'.($page+1).'">Next</button>' if $n > ($page+1)*50;
    print '</form>';
}

sub show_result {
    my ($base,$id,$meta,$status) = @_;
    print '<h3>'.esc($status).'</h3><pre>'.esc(job_read("$base.summary")).'</pre>';
    print qq{<a href="apply.cgi?job=$id&amp;download=log">Download full log</a>} if -f "$base.log";
    if ($status eq 'done' && $meta->{mode} eq 'backup' && -s "$base.acl") {
        print qq{<form method="post" class="zam-actions" action="apply.cgi">
            <input type="hidden" name="source" value="$id"><input type="hidden" name="mode" value="restore">
            <button name="dryrun" value="1">Preview restore</button>
            <button name="run" value="1" onclick="return confirm('Replace ACLs on the original objects?')">Restore ACLs</button></form>};
    }
    show_report($base,$id);
    print qq{<form method="post" action="apply.cgi" onsubmit="return confirm('Delete this history entry and any associated backup?')">
        <input type="hidden" name="job" value="$id"><button name="cleanup" value="1">Delete job and files</button></form>};
}

sub job_poll {
    my ($dir,$id,$status,$include_result) = @_;
    my $base = "$dir/$id";
    my $data = {
        done => $status ? 1 : 0, status => $status,
        progress => job_decode(job_read("$base.progress") || '{}'),
        output => $status ? job_read("$base.summary") : job_read("$base.log",4096)
    };
    if ($status && $include_result) {
        # The same result markup is used for live completion and History.
        my $html = '';
        open my $capture,'>',\$html or die $!;
        local *STDOUT = $capture;
        show_result($base,$id,job_meta($dir,$id),$status);
        close $capture;
        $data->{result_html} = $html;
    }
    return $data;
}

sub view_job {
    my ($dir,$id,$meta) = @_;
    my $base = "$dir/$id";
    my $status = job_read("$base.status");
    &ui_print_header(undef,$text{title},"");
    print '<link rel="stylesheet" href="manager.css"><div class="zam"><div class="zam-head"><strong>'.esc($meta->{label}).
        '</strong><a href="index.cgi?tab=History&amp;target='.&urlize($meta->{target}).'">All jobs</a></div><h3>'.esc($meta->{target}).'</h3>';
    print '<p>'.esc(scalar localtime($meta->{start})).' &middot; '.esc($meta->{profile}).' &middot; '.
        ($meta->{recursive} ? 'Recursive' : 'Single object').'</p>';
    print qq{<div id="zam-job" data-job="$id"><progress></progress><div role="status"></div><div class="zam-grid"></div></div><div id="zam-result">};
    if (!$status) {
        print '<pre></pre><button id="zam-cancel" type="button">Cancel job</button><p>You can leave this page and return from History.</p>';
    } else {
        show_result($base,$id,$meta,$status);
    }
    print '</div><form method="get" action="index.cgi">'.&ui_hidden('target',$meta->{target}).'<button>Back to target</button></form>';
    print '</div>', module_script('progress.js');
    &ui_print_footer('/', $text{title});
    exit;
}

sub run_worker {
    my ($base,$meta,$opts,$source) = @_;
    my $result = {};
    my $ok = eval {
        open my $report,'>',"$base.report" or die $!;
        $opts->{report_fh} = $report;
        if ($meta->{mode} eq 'backup') {
            open my $fh,'>',"$base.acl" or die $!;
            $opts->{backup_fh} = $fh;
        }
        if ($source) {
            open my $fh,'<',"$source.acl" or die "Backup unavailable\n";
            $opts->{restore_fh} = $fh;
            $opts->{total} = job_decode(job_read("$source.progress"))->{count};
        }
        run_acl_manager(%$opts,prefix=>$base,log_file=>"$base.log",result=>$result);
        close $report or die "Report write failed\n";
        if ($opts->{backup_fh}) {
            close $opts->{backup_fh} or die "Backup write failed\n";
        }
        1;
    };
    my $error = $@;
    for my $field (qw(report_fh backup_fh restore_fh)) {
        my $handle = delete $opts->{$field};
        close $handle if $handle && defined fileno($handle);
    }
    my $status = $ok ? ($result->{status} || 'failed') : $error =~ /^Cancelled by user/ ? 'cancelled' : 'failed';
    my $summary = _summary_only(job_read("$base.log",32768));
    $summary .= "\nNo changes were applied." if $status eq 'failed' && $ok && !$STAT{stat_scanned};
    $summary .= "\n$error" unless $ok;
    job_write("$base.summary",$summary);
    unlink "$base.log" unless $opts->{keep_logs} || $status ne 'done';
    unlink "$base.acl" if $meta->{mode} eq 'backup' && $status ne 'done';
    unlink "$base.cancel" if -e "$base.cancel";
    job_write("$base.status",$status);
}

my $dir = job_directory();
if ($in{job}) {
    my $id = $in{job};
    die "Invalid job\n" unless $id =~ /\A[A-Za-z0-9_-]+\z/;
    my $base = "$dir/$id";
    my $status = job_read("$base.status");
    if ($in{poll}) {
        my $data = job_poll($dir,$id,$status,$in{include_result});
        print "Content-type: application/json\n\n",job_json($data);
        exit;
    }
    my $meta = job_meta($dir,$id);
    if ($in{cancel} || $in{cleanup}) {
        die "Job not found\n" unless -f "$base.meta";
        require_job_write();
        if ($in{cancel}) {
            job_write("$base.cancel","stop") unless $status;
            print "Content-type: text/plain\n\nOK";
        } else {
            die "Job is running\n" unless $status;
            for (qw(log report summary progress acl cancel status meta)) {
                unlink "$base.$_" if -f "$base.$_";
            }
            &redirect('index.cgi?tab=History&target='.&urlize($meta->{target}));
        }
        exit;
    }
    if ($status && $in{download}) {
        stream_file("$base.report","$id.jsonl",1) if $in{download} eq 'report';
        stream_file("$base.log","$id.log",0) if $in{download} eq 'log';
    }
    view_job($dir,$id,$meta);
}

my ($id,$base,$meta,$source,$lock);
my %opts;
my $started = eval {
    require_job_write();
    my $mode = $in{mode} || '';
    die "Invalid operation\n" unless $mode =~ /\A(?:matrix|inspect|backup|restore|audit_posix|audit_acl|add|remove|reset|user_rights)\z/;
    my $dry = $in{dryrun} || $mode eq 'inspect' ? 1 : 0;
    die "Choose Preview or Run\n" unless $dry || $in{run};
    die "Use Back up ACLs to create a backup\n" if $dry && $mode eq 'backup';
    open $lock,'>>',"$module_config_directory/acl-run.lock" or die $!;
    flock($lock,($dry || $mode eq 'backup' ? LOCK_SH : LOCK_EX) | LOCK_NB) or die "Another conflicting job is active. Check History.\n";
    if ($mode eq 'restore') {
        my $saved = job_meta($dir,$in{source} // '');
        $source = "$dir/$in{source}";
        die "No complete backup\n" unless $saved->{mode} eq 'backup' && job_read("$source.status") eq 'done' && -s "$source.acl";
        %opts = (target=>$saved->{target},profile=>$saved->{profile},recursive=>$saved->{recursive});
    } else {
        validate_settings(\%in);
        %opts = map { $_ => $in{$_} // '' } qw(target profile users jail_uid jail_gid base_owner base_group
            custom_mode_dir custom_mode_file rights write delete execute create_missing snapshot cross_mounts recursive precount keep_logs matrix);
        $opts{use_form_policy} = 1;
        die "Select matrix rows\n" if $mode eq 'matrix' && !@{parse_matrix($opts{matrix})};
    }
    my $target = _normalize_path($opts{target});
    die "Choose an existing, canonical path without symlinks\n" unless length $target && $target =~ m{^/} &&
        (Cwd::abs_path($target) // '') eq $target && (-d $target || -f $target);
    $opts{target} = $target;
    $opts{mode} = $mode;
    $opts{dry_run} = $dry;
    $id = time()."_".$$."_".int(rand(1000000));
    $base = "$dir/$id";
    my %label = (inspect=>'Read-only audit',matrix=>'Update matrix',audit_acl=>'Repair ACL',
        audit_posix=>'Repair POSIX and ACL',user_rights=>'User rights',backup=>'ACL backup',restore=>'ACL restore');
    $meta = {target=>$target,start=>time(),mode=>$mode,profile=>$opts{profile},recursive=>$opts{recursive},
        label=>($dry && $mode ne 'inspect' ? 'Preview - ' : '').($label{$mode} || ucfirst $mode)};
    job_write("$base.meta",job_json($meta));
    1;
};
if (!$started) {
    my $error = $@;
    &ui_print_header(undef,$text{title},"");
    print '<p role="alert">'.esc($error).'</p><a href="index.cgi">Back</a>';
    &ui_print_footer('/',$text{title});
    exit;
}
my $pid = fork();
if (!defined $pid) {
    run_worker($base,$meta,\%opts,$source);
} elsif (!$pid) {
    $SIG{HUP} = 'IGNORE';
    open STDIN,'<','/dev/null';
    open STDOUT,'>','/dev/null';
    open STDERR,'>','/dev/null';
    run_worker($base,$meta,\%opts,$source);
    exit;
}
&redirect("apply.cgi?view=1&job=$id");
