#!/usr/local/bin/perl
use strict;
use warnings;
require './zfsaclmanager-lib.pl';
require './jobs-lib.pl';
our (%in, %text, $MODULE_VERSION);
&ReadParse();
sub esc { return &html_escape($_[0] // ''); }
sub options {
    my ($selected, @pairs) = @_;
    return join '', map {
        my ($v,$label) = ref($_) ? @$_ : ($_, $_);
        '<option value="'.esc($v).'"'.($v eq $selected ? ' selected' : '').'>'.esc($label).'</option>'
    } @pairs;
}
my $target = $in{target_path} || $in{target_dataset} || $in{target} || '';
my $info = $target ne '' ? detect_target_info($target) : {};
my $dir = job_directory();
my $message = '';
if ($in{clear_history}) {
    $message = eval { clear_history($dir,$in{history_ids}) };
    $message = "Error: $@" if $@;
}
elsif ($in{save_settings} || $in{save_preset} || $in{delete_preset}) {
    eval {
        require_job_write();
        die "Select an existing target\n" unless $info->{exists};
        if ($in{save_preset} || $in{delete_preset}) {
            save_preset($dir, \%in);
            $message = $in{delete_preset} ? 'Profile deleted' : 'Profile saved. Load it under Profiles.';
        } else {
            die "No readable dataset policy\n" unless $info->{dataset} && !$info->{policy_error};
            validate_settings(\%in);
            my $ds = $info->{dataset};
            # Displayed defaults should not become permanent dataset overrides.
            my ($default_dir,$default_file) = profile_modes($in{profile});
            my ($file,$folder) = @in{qw(custom_mode_file custom_mode_dir)};
            $file = '' if ($file // '') eq $default_file;
            $folder = '' if ($folder // '') eq $default_dir;
            my $value = build_acl_users_prop_value(@in{qw(users jail_uid jail_gid)},$file,$folder);
            set_profile_for_dataset($ds,$in{profile}) or die "Profile save failed\n";
            set_acl_users_for_dataset($ds,$value) or die "Policy save failed\n";
            for my $p (@{zfs_props_for_dataset($ds)}) {
                my ($key,$cur) = @$p;
                my $v = $in{"zfs_$key"};
                next unless defined $v && $v ne $cur && $v ne '';
                set_zfs_prop_for_dataset($ds,$key,$v) or die "Failed to save $key\n";
            }
            $message = 'Dataset settings saved';
        }
    };
    $message = "Error: $@" if $@;
    $info = detect_target_info($target);
}
&ui_print_header(undef,$text{title},"");
print '<link rel="stylesheet" href="manager.css?v=2.0.1"><div class="zam">';
print '<div class="zam-head"><strong>ZFS ACL Manager</strong><span>'.esc($MODULE_VERSION).'</span></div>';
print '<p role="status">'.esc($message).'</p>' if $message;
my $ds = $info->{datasets} || mounted_datasets();
my @mounts = map { [$_, "$ds->{$_} ($_)"] } sort keys %$ds;
print &ui_form_start('index.cgi','get',undef,'id="zam-target"');
print '<div class="zam-grid"><label>Mounted dataset<select name="target_dataset">'.
    options($target, ['', 'Select a dataset'], @mounts).'</select></label><div>Directory or file<br>'.
    &ui_filebox('target_path',exists $ds->{$target} ? '' : $target,48,0,undef,'').
    '</div></div>';
print &ui_form_end([['detect',$text{detect}]]);
my @sections = $info->{exists} ? qw(Overview Permissions Profiles ZFS History) : qw(Overview History);
my $tab = $in{tab} // 'Overview';
$tab = 'Overview' unless grep { $_ eq $tab } @sections;
my %hidden = map { $_ => ($_ eq $tab ? '' : ' hidden') } @sections;
print '<form method="get" action="index.cgi" class="zam-tabs" aria-label="ACL manager">';
print &ui_hidden('target',$target);
for (@sections) {
    my $pressed = $_ eq $tab ? 'true' : 'false';
    print qq{<button type="submit" name="tab" value="$_" aria-pressed="$pressed" aria-controls="zam-$_">$_</button>};
}
print '</form>';
if (!$info->{exists}) {
    print '<section id="zam-Overview"'.$hidden{Overview}.'>'.($target ? 'Target not found' : 'Choose a dataset or directory to inspect permissions.').'</section>';
} else {
    my ($users,$uid,$gid) = parse_acl_users_prop($info->{acl_users});
    $users =~ s/\n/ /g;
    my $profile = $info->{profile} eq 'NONE' ? 'MEDIA' : $info->{profile};
    my $props = zfs_props_for_dataset($info->{dataset});
    my $owner = getpwuid($info->{posix_uid}) // $info->{posix_uid};
    my $group = getgrgid($info->{posix_gid}) // $info->{posix_gid};
    my ($rc,$acl) = get_acl_safe($target);
    my $rules = matrix_from_acl($acl // '');
    my $system = list_system_users();
    my $groups = list_system_groups();
    my $samba = list_samba_users();
    my %seen;
    my @smb = sort { lc($a) cmp lc($b) } grep { !$seen{$_}++ } @$samba;
    my @accounts = (@smb, sort { lc($a) cmp lc($b) } grep { !$seen{$_}++ } @$system);
    print '<datalist id="zam-users">'.options('',@accounts).'</datalist><datalist id="zam-groups">'.options('',@$groups).'</datalist>';
    print &ui_form_start('apply.cgi','post',undef,'id="zam-run"');
    print &ui_hidden('target',$target);
    print '<section id="zam-Overview"'.$hidden{Overview}.'><h3>'.esc($target).'</h3><div class="zam-grid">';
    for my $pair (['Dataset',$info->{dataset} || 'No dataset'],['Type',$info->{type}],
        ['Owner / group',"$owner / $group"],['Profile',$profile],
        ['Actual target mode',$info->{actual_mode} // 'Unknown'],
        ['Directory / file',"$info->{mode_dir} / $info->{mode_file}"],
        ['ACL type',@$props ? $props->[0][1] : 'Unknown']) {
        print '<div class="zam-card"><small>'.$pair->[0].'</small><strong>'.esc($pair->[1]).'</strong></div>';
    }
    print '</div><h4>Current access control list</h4><pre>'.esc($rc ? 'ACL unavailable' : $acl).'</pre></section>';
    print '<section id="zam-Permissions"'.$hidden{Permissions}.'><h3>Policy users</h3>';
    my @selected = _sanitize_user_list($users);
    my %selected = map { $_ => 1 } @selected;
    print '<div class="zam-actions"><label>Filter accounts <input type="search" id="zam-search" placeholder="Search by name"></label>';
    print '<label><input type="checkbox" id="zam-system"> Include system users</label></div>';
    print '<div class="zam-grid zam-picker"><div><label for="zam-account" id="zam-source">Samba users</label>';
    print '<select id="zam-account" multiple size="6" data-samba-count="'.scalar(@smb).'">'.
        options('',grep { !$selected{$_} } @smb).'</select>';
    print '<button type="button" id="zam-add">Add user</button> <small id="zam-available" role="status"></small></div>';
    print '<div><label for="zam-selected">Selected policy users</label><select id="zam-selected" multiple size="6">'.
        options('',@selected).'</select><button type="button" id="zam-remove">Remove from list</button></div></div>';
    print '<details><summary>Edit names manually</summary><label>Policy users<input name="users" value="'.esc($users).'"></label></details>';
    print <<'HTML';
<h3>Permission matrix</h3>
<p>Choose rows to apply with &quot;Update matrix&quot;. Only selected named allow entries change. Deny entries and other accounts stay in place. Inheritance applies to directories.</p>
<div class="zam-actions"><select id="zam-kind"><option>user</option><option>group</option></select>
<input id="zam-name" list="zam-users" placeholder="Search users or groups"><button type="button" id="zam-row">Add row</button>
<input type="search" id="zam-filter" placeholder="Filter rows"></div>
<div class="zam-scroll"><table id="zam-matrix"><thead><tr><th>Apply</th><th>Account</th><th>Read</th><th>Write</th><th>Execute</th><th>Delete</th><th>Inherit</th><th>Advanced</th><th>Remove ACE</th></tr></thead><tbody>
HTML
    # Keep the detected entries visible even if the theme delays scripts.
    for my $rule (@$rules) {
        print '<tr><td></td><td>'.esc("$rule->{kind}:$rule->{name}").'</td>';
        for my $bit (qw(r w x d f)) {
            my $mask = $bit eq 'f' ? $rule->{flags} : $rule->{perms};
            print '<td>'.(index($mask,$bit) >= 0 ? 'Yes' : '-').'</td>';
        }
        print '<td>'.esc("$rule->{perms}:$rule->{flags}").'</td><td></td></tr>';
    }
    print <<'HTML';
</tbody></table></div>
<input type="hidden" name="matrix" value="[]">
HTML
    print '<input type="hidden" id="zam-current" value="'.esc(job_json($rules)).'"></section>';
    print '<section id="zam-Profiles"'.$hidden{Profiles}.'><h3>Profiles</h3><div class="zam-grid">';
    my @templates = qw(MEDIA EXEC JAILMEDIA JAILEXEC);
    my %modes = map { $_ => [profile_modes($_)] } @templates;
    print '<label>Template<select name="profile" data-modes="'.esc(job_json(\%modes)).'">'.options($profile,@templates).'</select></label>';
    for my $field (['custom_mode_dir','Directory mode',$info->{mode_dir}],['custom_mode_file','File mode',$info->{mode_file}],
        ['jail_uid','Jail UID',$uid],['jail_gid','Jail GID',$gid],['base_owner','Owner override',''],['base_group','Group override','']) {
        my ($key,$label,$v) = @$field;
        my $extra = $key eq 'custom_mode_dir' ? 'pattern="2?[0-7]{3}" maxlength="4"' :
            $key eq 'custom_mode_file' ? 'pattern="[0-7]{3}" maxlength="3"' :
            $key =~ /jail/ ? 'pattern="[0-9]+"' : $key eq 'base_owner' ? 'list="zam-users"' : 'list="zam-groups"';
        print '<label>'.$label.'<input name="'.$key.'" '.$extra.' value="'.esc($v).'"></label>';
    }
    print '</div><p>Current target mode: '.esc($info->{actual_mode} // 'Unknown').' &middot; Owner: '.esc($owner).' &middot; Group: '.esc($group).'</p>';
    print '<p>Changing the template resets both modes. Edit them to override the defaults. Set both owner and group to override ownership.</p>';
    my $presets = read_presets($dir);
    print '<input type="hidden" id="zam-presets" value="'.esc(job_json($presets)).'">';
    print '<div class="zam-actions"><select id="zam-templates">'.options('', ['', 'Load saved profile'],sort keys %$presets).'</select>';
    print <<'HTML';
<input name="preset_name" placeholder="Profile name" maxlength="48">
<button formaction="index.cgi" name="save_preset" value="1">Save profile</button>
<button formaction="index.cgi" name="delete_preset" value="1">Delete profile</button></div>
<p>Profiles store the template, ownership, modes, users and selected matrix rows for your Webmin account. Run &quot;Update matrix&quot; to apply those rows.</p></section>
HTML
    print '<section id="zam-ZFS"'.$hidden{ZFS}.'>';
    print <<'HTML';
<h3>ZFS properties</h3><div class="zam-grid">
HTML
    for my $row (@$props) {
        my ($key,$v) = @$row;
        my @opts = map { [$_, $_.(zfs_prop_recommended()->{$key}{$_} ? ' (recommended)' : '')] } @{zfs_prop_options()->{$key}};
        unshift @opts, ['', $v] unless grep { $_->[0] eq $v } @opts;
        print '<label>'.$key.'<select name="zfs_'.$key.'">'.options($v,@opts).'</select></label>';
    }
    print '</div>';
    print $info->{dataset} ? '<p>Save writes the template, modes, jail IDs, policy users and ZFS properties to the dataset. This is separate from preview and audit.</p><button formaction="index.cgi" name="save_settings" value="1">Save dataset settings</button>' : 'No mounted ZFS dataset.';
    print '</section>';
    my @modes = (['inspect',$text{mode_inspect} || 'Audit only - no changes'],['matrix',$text{mode_matrix} || 'Update matrix'],['audit_acl','Repair ACL from policy'],
        ['audit_posix','Repair POSIX and ACL'],['reset','Reset ACL to baseline'],['add','Add users'],
        ['remove','Remove users'],['user_rights','Edit user rights'],['backup',$text{mode_backup} || 'Back up ACLs']);
    print '<div id="zam-controls"'.($tab eq 'History' ? ' hidden' : '').'><div class="zam-actions"><label>Operation<select name="mode">'.options('inspect',@modes).'</select></label>';
    print '<label><input type="checkbox" name="recursive" value="1" checked> Recursive</label>';
    for my $opt (['cross_mounts','Cross mounts'],['precount','Count first for ETA'],['keep_logs','Keep full log'],['snapshot','Snapshot first']) {
        next if $opt->[0] eq 'snapshot' && !($info->{dataset} && $info->{type} eq 'FILESYSTEM');
        print '<label><input type="checkbox" name="'.$opt->[0].'" value="1"> '.$opt->[1].'</label>';
    }
    print <<'HTML';
</div><div id="zam-rights" hidden><select name="rights"><option value="add">Add</option><option value="revoke">Revoke</option></select>
<label><input name="write" type="checkbox" value="1"> Write</label>
<label><input name="execute" type="checkbox" value="1"> Execute</label>
<label><input name="delete" type="checkbox" value="1"> Delete</label>
<label><input name="create_missing" type="checkbox" value="1"> Create missing</label></div>
<p id="zam-note"></p><div class="zam-actions"><button name="dryrun" value="1">Preview changes</button>
<button class="zam-primary" id="zam-start" name="run" value="1">Run audit</button></div></div>
HTML
    print &ui_form_end();
}
print '<section id="zam-History"'.$hidden{History}.'><h3>Background jobs and ACL backups</h3>';
render_history($dir,$target);
print '</section></div>';
print module_script('manager.js');
&ui_print_footer('/', $text{title});
