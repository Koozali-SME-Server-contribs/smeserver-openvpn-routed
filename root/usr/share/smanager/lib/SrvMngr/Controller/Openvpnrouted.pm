package SrvMngr::Controller::Openvpnrouted;

#----------------------------------------------------------------------
# heading       : VPN
# description   : OpenVPN routed
# navigation    : 6500 150
#
# name : openvpnrouted,  method : get,  url : /openvpnrouted,         ctlact : openvpnrouted#main
# name : openvpnroutedd, method : post, url : /openvpnrouted,         ctlact : openvpnrouted#do_display
# name : openvpnroutedr, method : get,  url : /openvpnrouted/display, ctlact : openvpnrouted#do_display
# name : openvpnroutedu, method : post, url : /openvpnrouted/display, ctlact : openvpnrouted#do_action
#
# routes : end
#----------------------------------------------------------------------
use strict;
use warnings;
use Mojo::Base 'Mojolicious::Controller';
use Mojo::ByteStream;
use Locale::gettext;
use SrvMngr::I18N;
use SrvMngr qw(theme_list init_session);
use esmith::ConfigDB::UTF8;
use esmith::util;
use Net::OpenVPN::Manage;

my $cdb;

our $pubdir  = '/etc/openvpn/routed/pub';
our $privdir = '/etc/openvpn/routed/priv';

our $bridgepubdir  = '/etc/openvpn/bridge/pub';
our $bridgeprivdir = '/etc/openvpn/bridge/priv';

sub main {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my %ovr_datas = ();
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    my $title = $c->l('ovr_FORM_TITLE');
    $ovr_datas{'trt'}       = 'LST';
    $ovr_datas{'status'}    = get_status($c);
    $ovr_datas{'link'}      = get_link_status($c);
    $ovr_datas{'auth_type'} = get_auth_type($c);
    $ovr_datas{'network'}   = get_network();
    $ovr_datas{'port'}      = get_proto_port();
    ($ovr_datas{'crt_status'}, $ovr_datas{'crt_ok'}) = crt_status($c);
    $ovr_datas{'hmac'}      = get_current_hmac();
    $ovr_datas{'cipher'}    = get_current_cipher();
    $ovr_datas{'br_copy'}   = (!$ovr_datas{'crt_ok'} && bridge_certs_available()) ? 1 : 0;
    $c->stash(title => $title, ovr_datas => \%ovr_datas);
    $c->render(template => 'openvpnrouted');
} ## end sub main

sub do_display {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my $trt       = ($c->param('trt') || 'LST');

    return $c->main if $trt eq 'LST';

    my %ovr_datas = ();
    my $title     = $c->l('ovr_FORM_TITLE');
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $ovr_datas{'trt'} = $trt;

    if ($trt eq 'CFG') {
        $ovr_datas{'status'}        = get_prop('status', 'enabled');
        $ovr_datas{'proto'}         = get_prop('Protocol', 'udp');
        $ovr_datas{'port'}          = get_port();
        $ovr_datas{'network'}       = get_network();
        $ovr_datas{'auth_type'}     = get_prop('Authentication', 'CrtWithPass');
        $ovr_datas{'hmac'}          = get_current_hmac();
        $ovr_datas{'cipher'}        = get_current_cipher();
        $ovr_datas{'hmac_opts'}     = get_digests_options($c);
        $ovr_datas{'cipher_opts'}   = get_ciphers_options($c);
        $ovr_datas{'redirect_gw'}   = get_prop('RedirectGateway', 'disabled');
        $ovr_datas{'push_nets'}     = get_prop('PushLocalNetworks', 'enabled');
        $ovr_datas{'Compression'}   = get_prop('Compression', 'disabled');
        $ovr_datas{'dup_cn'}        = get_prop('DuplicateCN', 'disabled');
        $ovr_datas{'max_clients'}   = get_prop('MaxClients', '');
        $ovr_datas{'conf_required'} = get_prop('ConfigRequired', 'disabled');
    } ## end if ($trt eq 'CFG')

    if ($trt eq 'CRT') {
        $ovr_datas{'crl_url'} = get_prop('CrlUrl', '');
        $ovr_datas{'ca_pem'}  = read_pem($c, 'cacert.pem') || '';
        $ovr_datas{'crt_pem'} = read_pem($c, 'cert.pem')   || '';
        $ovr_datas{'key_pem'} = read_pem($c, 'key.pem')    || '';
        $ovr_datas{'dh_pem'}  = read_pem($c, 'dh.pem')     || '';
        $ovr_datas{'ta_pem'}  = read_pem($c, 'takey.pem')  || '';
    } ## end if ($trt eq 'CRT')

    if ($trt eq 'CLT') {
        $ovr_datas{'clients'} = get_clients($c);
    } ## end if ($trt eq 'CLT')

    if ($trt eq 'DSC') {
        $ovr_datas{'common_name'} = $c->param('common_name') || '';
    } ## end if ($trt eq 'DSC')

    if ($trt eq 'CNF') {
        $ovr_datas{'conf'} = get_client_conf();
    } ## end if ($trt eq 'CNF')

    $c->stash(title => $title, ovr_datas => \%ovr_datas);
    $c->render(template => 'openvpnrouted');
} ## end sub do_display

#    return a localized string with literal newlines turned into <br>,
#    safe for raw output in templates (lexicon strings are plain text)
sub ovr_txt {
    my ($c, $txt) = @_;
    $txt //= '';
    $txt =~ s/\\n/<br>/g;
    $txt =~ s/\n/<br>/g;
    return Mojo::ByteStream->new($txt);
} ## end sub ovr_txt

sub do_action {
    my $c   = shift;
    $c->app->log->info($c->log_req);
    my $trt = ($c->param('trt') || '');
    my $res = '';

    if ($trt eq 'BRC') {
        $res = copy_from_bridge($c);

        if ($res eq 'OK') {
            $c->flash(success => $c->l('ovr_BRIDGE_COPY_SUCCESS'));
        } ## end if ($res eq 'OK')
        else {
            $c->flash(error => $res);
        } ## end else [ if ($res eq 'OK') ]
        return $c->redirect_to('/openvpnrouted');
    } ## end if ($trt eq 'BRC')

    if ($trt eq 'DSC') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('ovr_CANCELED'));
            return $c->redirect_to('/openvpnrouted');
        } ## end if ($c->param('cancel'))

        $res = disconnect_client($c);

        if ($res eq 'OK') {
            $c->flash(success => $c->l('ovr_CLIENT_DISCONNECTED'));
            return $c->redirect_to('/openvpnrouted');
        } ## end if ($res eq 'OK')
        $c->flash(error => $res);
        return $c->redirect_to('/openvpnrouted/display?trt=DSC&common_name=' . ($c->param('common_name') || ''));
    } ## end if ($trt eq 'DSC')

    my %ovr_datas = ();
    my $title     = $c->l('ovr_FORM_TITLE');
    $ovr_datas{'trt'} = $trt;
    my $result = '';
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";

    if ($trt eq 'CFG') {
        $res = validate_settings($c);
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            apply_settings($c);
            $result = $c->l('ovr_SUCCESS');
        } ## end if (!$result)
    } ## end if ($trt eq 'CFG')

    if ($trt eq 'CRT') {
        $res = write_pem($c);
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $result = $c->l('ovr_SUCCESS');
        } ## end if (!$result)
    } ## end if ($trt eq 'CRT')

    if ($res ne 'OK') {
        $c->stash(error => $result);
        return $c->do_display;
    } ## end if ($res ne 'OK')

    my $message = "'Openvpnrouted' update ($trt) DONE";
    $c->app->log->info($message);
    $c->flash(success => $result);
    $c->redirect_to('/openvpnrouted');
} ## end sub do_action

#    return the requested openvpn-routed configuration property
sub get_prop {
    my ($prop, $default) = @_;
    return $cdb->get_prop('openvpn-routed', $prop) || $default;
} ## end sub get_prop

#    return the localized service status
sub get_status {
    my ($c) = @_;
    my $status = get_prop('status', 'enabled');
    return $c->l('ENABLED') if $status eq 'enabled';
    return $c->l('DISABLED');
} ## end sub get_status

#    return the localized authentication mode
sub get_auth_type {
    my ($c) = @_;
    my $auth_type = get_prop('Authentication', 'CrtWithPass');
    return $c->l('ovr_CRT_ONLY')      if $auth_type eq 'CrtOnly';
    return $c->l('ovr_CRT_WITH_PASS') if $auth_type eq 'CrtWithPass';
    return $c->l('ovr_BAD_VALUE');
} ## end sub get_auth_type

#    return the VPN network as a display string
sub get_network {
    return get_prop('Network', '192.168.29.0/255.255.255.0');
} ## end sub get_network

#    return the protocol and port as a display string
sub get_proto_port {
    my $proto = get_prop('Protocol', 'udp');
    my $port  = ($proto eq 'tcp') ? get_prop('TCPPort', '1194') : get_prop('UDPPort', '1194');
    return "$proto/$port";
} ## end sub get_proto_port

#    return the port for the currently selected protocol
sub get_port {
    my $proto = get_prop('Protocol', 'udp');
    return ($proto eq 'tcp') ? get_prop('TCPPort', '1194') : get_prop('UDPPort', '1194');
} ## end sub get_port

#    return the digests select options as [[label, value], ...]
sub get_digests_options {
    my ($c)        = @_;
    my $suggested  = $c->l('ovr_SUGGESTED');
    my $insecure   = $c->l('ovr_CHANGEME_INSECURE');
    my %options    = (
        'SHA512' => 'SHA512 (512)',
        'SHA384' => 'SHA384 (384)',
        'SHA256' => 'SHA256: ' . $suggested,
        'SHA224' => 'SHA224 (224)',
        'SHA1'   => 'SHA1 (160): ' . $insecure,
        'MD5'    => 'MD5 (128): ' . $insecure,
    );
    return [ map { [ $options{$_} => $_ ] } sort keys %options ];
} ## end sub get_digests_options

#    return the ciphers select options as [[label, value], ...]
sub get_ciphers_options {
    my ($c)       = @_;
    my $suggested = $c->l('ovr_SUGGESTED');
    my %options   = (
        'AES-128-CBC'      => 'AES-128-CBC (128 key, 128 block)',
        'AES-128-GCM'      => 'AES-128-GCM (128 key, 128 block)',
        'AES-192-CBC'      => 'AES-192-CBC (192 key, 128 block)',
        'AES-192-GCM'      => 'AES-192-GCM (192 key, 128 block)',
        'AES-256-CBC'      => 'AES-256-CBC (256 key, 128 block)',
        'AES-256-GCM'      => 'AES-256-GCM (256 key, 128 block): ' . $suggested,
        'CAMELLIA-128-CBC' => 'CAMELLIA-128-CBC (128 key, 128 block)',
        'CAMELLIA-192-CBC' => 'CAMELLIA-192-CBC (192 key, 128 block)',
        'CAMELLIA-256-CBC' => 'CAMELLIA-256-CBC (256 key, 128 block)',
        'SEED-CBC'         => 'SEED-CBC (128 key, 128 block)',
    );
    return [ map { [ $options{$_} => $_ ] } sort keys %options ];
} ## end sub get_ciphers_options

#    return the status of the link as a localized string
sub get_link_status {
    my ($c) = @_;
    return $c->l('DISABLED') if get_prop('status', 'enabled') ne 'enabled';

    my $act = `/usr/bin/systemctl is-active openvpn-routed.service`;
    chomp $act;
    return $c->l('ovr_SYSTEMD_RETURNED') . " $act" unless $act eq "active";

    my $vpn = vpn_connect()
        or return $c->l('ovr_ERROR_CONNECT_TO_MANAGER');
    my $r = $vpn->status_ref();
    return $c->l('ovr_UP') if $r->{TITLE};
    return $c->l('ovr_ERROR');
} ## end sub get_link_status

#    return a connected Net::OpenVPN::Manage object
sub vpn_connect {
    my $pass = get_prop('ManagementPassword', 'secret') || 'secret';
    my $vpn  = Net::OpenVPN::Manage->new({
        host     => '127.0.0.1',
        port     => 11195,
        password => $pass,
        timeout  => 3
    });
    return undef unless $vpn->connect();
    return $vpn;
} ## end sub vpn_connect

#    return an array ref of connected clients
#    each entry is a hash ref with cn, realip, virtip, sent, received, since
#    returns undef if the management interface is unreachable
sub get_clients {
    my ($c)  = @_;
    my $vpn  = vpn_connect() or return undef;
    my $r    = $vpn->status_ref();
    my @clients;

    foreach (@{$r->{CLIENT_LIST}}) {
        my $cn = $$_[0];
        my ($realip, $remoteport) = split(/:/, $$_[1]);
        push @clients, {
            cn       => $cn,
            realip   => "$realip ($remoteport)",
            virtip   => $$_[2],
            sent     => sprintf("%.2f", $$_[4] / 1048576) . ' MB',
            received => sprintf("%.2f", $$_[3] / 1048576) . ' MB',
            since    => $$_[5],
        };
    } ## end foreach (@{$r->{CLIENT_LIST...}})
    return \@clients;
} ## end sub get_clients

#    return the certificates status as a localized string
#    and a true/false ok flag so the template can pick a css class
#    cacrl.pem and takey.pem are optional for openvpn-routed
sub crt_status {
    my ($c) = @_;

    if (
        ((-z "$pubdir/cacert.pem") || (!-e "$pubdir/cacert.pem")) ||
        ((-z "$pubdir/cert.pem")   || (!-e "$pubdir/cert.pem"))   ||
        ((-z "$privdir/key.pem")   || (!-e "$privdir/key.pem"))   ||
        ((-z "$pubdir/dh.pem")     || (!-e "$pubdir/dh.pem"))
    ) {
        return ($c->l('ovr_CRT_CONFIG_ERROR'), 0);
    } ## end if (((-z "$pubdir/cacert.pem") || (!-e "$pubdir/cacert.pem")) ||...)
    return ($c->l('ovr_CRT_CONFIG_OK'), 1);
} ## end sub crt_status

#    return true if the openvpn-bridge certificates are usable
#    to seed this service (same file names, same layout)
sub bridge_certs_available {

    if (
        ((-z "$bridgepubdir/cacert.pem") || (!-e "$bridgepubdir/cacert.pem")) ||
        ((-z "$bridgepubdir/cert.pem")   || (!-e "$bridgepubdir/cert.pem"))   ||
        ((-z "$bridgeprivdir/key.pem")   || (!-e "$bridgeprivdir/key.pem"))   ||
        ((-z "$bridgepubdir/dh.pem")     || (!-e "$bridgepubdir/dh.pem"))
    ) {
        return 0;
    } ## end if (((-z "$bridgepubdir/cacert.pem") || (!-e "$bridgepubdir/cacert.pem")) ||...)
    return 1;
} ## end sub bridge_certs_available

#    copy the openvpn-bridge certificates and set the UDP port
#    then raise the update event, returns 'OK' or a localized error
sub copy_from_bridge {
    my ($c) = @_;
    return $c->l('ovr_BRIDGE_NO_CERTS') unless bridge_certs_available();

    unless ((-d '/etc/openvpn/routed/priv') && (-d '/etc/openvpn/routed/pub')) {
        return $c->l('ovr_ERROR_OCCURED');
    } ## end unless ((-d '/etc/openvpn/routed/priv') && (-d '/etc/openvpn/routed/pub'...))

    $cdb->set_prop('openvpn-routed', 'UDPPort', '1195');

    if (system("/bin/cp", "-a", "$bridgeprivdir", "$bridgepubdir", "/etc/openvpn/routed/") != 0) {
        return $c->l('ovr_BRIDGE_COPY_ERROR');
    } ## end if (system("/bin/cp", "-a", "$bridgeprivdir", "$bridgepubdir", "/etc/openvpn/routed/"...))

    if (system("/sbin/e-smith/signal-event", "openvpn-routed-update") != 0) {
        return $c->l('ovr_ERROR_OCCURED');
    } ## end if (system("/sbin/e-smith/signal-event", "openvpn-routed-update") != 0)
    return 'OK';
} ## end sub copy_from_bridge

#    validate the settings page entries
sub validate_settings {
    my ($c) = @_;
    my $proto = $c->param('proto') || 'udp';
    return $c->l('ovr_BAD_VALUE') unless (($proto eq 'udp') || ($proto eq 'tcp'));

    return $c->l('ovr_NOT_A_VALID_PORT') unless port_is_valid($c->param('port'));

    my $res = net_is_valid($c, $c->param('network'));
    return $res unless $res eq 'OK';

    my $max_clients = $c->param('max_clients') || '';
    return $c->l('ovr_NOT_A_VALID_NUM') unless (($max_clients eq '') || ($max_clients =~ /^\d+$/));
    return 'OK';
} ## end sub validate_settings

#    write the settings to the configuration database and raise the update event
#    store a property unless it matches the default baked in the
#    templates, in which case remove it: a future version changing the
#    default then applies to this server, while the admin can still
#    force an explicit value at any time
sub set_or_default {
    my ($prop, $value, $default) = @_;
    my $rec = $cdb->get('openvpn-routed') or return;
    if ((defined $value) && ($value ne '') && (!defined $default || $value ne $default)) {
        $rec->set_prop($prop, $value);
    } ## end if ((defined $value) && ($value ne '') && (!defined $default || ...))
    else {
        $rec->delete_prop($prop);
    } ## end else [ if ((defined $value) && ($value ne '') && (!defined $default || ...)) ]
    return;
} ## end sub set_or_default

sub apply_settings {
    my ($c) = @_;
    set_or_default('status',             $c->param('status'),        'enabled');
    set_or_default('Protocol',           $c->param('proto'),         'udp');

    #    one single port field: store it for the selected protocol
    #    and remove the other one so it falls back to its default
    if ($c->param('proto') eq 'tcp') {
        set_or_default('TCPPort', $c->param('port'), '1194');
        set_or_default('UDPPort', undef,             '1194');
    } ## end if ($c->param('proto') eq 'tcp')
    else {
        set_or_default('UDPPort', $c->param('port'), '1194');
        set_or_default('TCPPort', undef,             '1194');
    } ## end else [ if ($c->param('proto') eq 'tcp') ]

    set_or_default('Network',            $c->param('network'),       '192.168.29.0/255.255.255.0');
    set_or_default('Authentication',     $c->param('auth_type'),     'CrtWithPass');
    set_or_default('RedirectGateway',    $c->param('redirect_gw'),   'disabled');
    set_or_default('PushLocalNetworks',  $c->param('push_nets'),     'enabled');
    set_or_default('Compression',        $c->param('Compression'),   'disabled');
    set_or_default('DuplicateCN',        $c->param('dup_cn'),        'disabled');
    set_or_default('ConfigRequired',     $c->param('conf_required'), 'disabled');
    set_or_default('HMAC',               $c->param('hmac'),          'SHA256');
    set_or_default('Cipher',             $c->param('cipher'),        'AES-256-GCM');
    set_or_default('MaxClients',         $c->param('max_clients'),   '');

    system("/sbin/e-smith/signal-event", "openvpn-routed-update");
    return;
} ## end sub apply_settings

#    write the pem files posted from the certificates page
#    and raise the update event, returns 'OK' or a localized error
sub write_pem {
    my ($c) = @_;
    my $ca  = $c->param('ca_pem');
    my $crt = $c->param('crt_pem');
    my $key = $c->param('key_pem');
    my $dh  = $c->param('dh_pem');
    my $ta  = $c->param('ta_pem');
    my $url = $c->param('crl_url') || '';

    unless ($url =~ /^(http:\/\/)|(https:\/\/)/) {
        return $c->l('ovr_NOT_A_VALID_URL', $url);
    } ## end unless ($url =~ /^(http:\/\/)|(https:\/\/)/)

    $cdb->set_prop('openvpn-routed', 'CrlUrl', $url);

    my ($CA, $CRT, $KEY, $DH, $TA);

    if (!open($CA, '>', "$pubdir/cacert.pem")) {
        return $c->l('ovr_ERROR_OPEN_CA');
    }
    print $CA $ca;
    close $CA;

    if (!open($CRT, '>', "$pubdir/cert.pem")) {
        return $c->l('ovr_ERROR_OPEN_CRT');
    }
    print $CRT $crt;
    close $CRT;

    if (!open($KEY, '>', "$privdir/key.pem")) {
        return $c->l('ovr_ERROR_OPEN_KEY');
    }
    print $KEY $key;
    close $KEY;
    chmod(0600, "$privdir/key.pem");
    esmith::util::chownFile("root", "root", "$privdir/key.pem");

    if (!open($DH, '>', "$pubdir/dh.pem")) {
        return $c->l('ovr_ERROR_OPEN_DH');
    }
    print $DH $dh;
    close $DH;

    if (!open($TA, '>', "$privdir/takey.pem")) {
        return $c->l('ovr_ERROR_OPEN_TA');
    }
    print $TA $ta;
    close $TA;
    chmod(0600, "$privdir/takey.pem");
    esmith::util::chownFile("root", "root", "$privdir/takey.pem");

    #    restrict permissions on sensitive data
    esmith::util::chownFile("root", "root", "$privdir");
    esmith::util::chownFile("root", "root", "$pubdir");
    chmod 0700, "$privdir";
    chmod 0755, "$pubdir";

    if (system("/sbin/e-smith/signal-event", "openvpn-routed-update") != 0) {
        return $c->l('ovr_ERROR_OCCURED');
    } ## end if (system("/sbin/e-smith/signal-event", "openvpn-routed-update") != 0)
    return 'OK';
} ## end sub write_pem

#    disconnect a client through the management interface
sub disconnect_client {
    my ($c) = @_;
    my $cn  = $c->param('common_name');
    return $c->l('ovr_BAD_VALUE') unless (($cn // '') =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/);
    my $vpn = vpn_connect() or return $c->l('ovr_ERROR_CONNECT_TO_MANAGER');
    return $c->l('ovr_ERROR_CONNECT_TO_MANAGER') unless $vpn->kill($cn);
    return 'OK';
} ## end sub disconnect_client

#    return the content of a pem file
sub read_pem {
    my ($c, $pem) = @_;
    my $dir = '';
    my $ret = '';

    if (($pem eq 'cacert.pem') || ($pem eq 'cert.pem') || ($pem eq 'dh.pem')) {
        $dir = $pubdir;
    } ## end if (($pem eq 'cacert.pem') || ($pem eq 'cert.pem') ||...)
    elsif (($pem eq 'key.pem') || ($pem eq 'takey.pem')) {
        $dir = $privdir;
    } ## end elsif (($pem eq 'key.pem') || ($pem eq 'takey.pem'))

    my $PEM;
    if (!open($PEM, '<', "$dir/$pem")) {
        return '';
    }

    while (<$PEM>) {
        $ret .= $_;
    }
    close $PEM;
    return $ret;
} ## end sub read_pem

#    return a sample client configuration file
sub get_client_conf {
    my $proto    = get_prop('Protocol', 'udp');
    $proto       = 'tcp-client' if ($proto eq 'tcp');
    my $port     = ($proto eq 'udp' ? (get_prop('UDPPort', '1194')) : (get_prop('TCPPort', '1194')));
    my $cipher   = get_current_cipher();
    my $hmac     = get_current_hmac();
    my $compress = get_prop('Compression', 'disabled');

    my $fic = '';

    $fic .= "client\n";
    $fic .= "rport $port\n";
    $fic .= "proto $proto\n";
    $fic .= "dev tun\n";
    $fic .= "nobind\n";
    $fic .= "# Uncomment the following line if your system\n# support passtos (not supported on Windows)\n";
    $fic .= "# passtos\n";
    $fic .= "remote " . $cdb->get('SystemName')->value . "." . $cdb->get('DomainName')->value . "\n\n";
    $fic .= "tls-client\n";
    $fic .= "tls-auth takey.pem 1\n"
        if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"));
    $fic .= "remote-cert-tls server\n\n";
    $fic .= "cipher $cipher\n" if (($cipher ne '') && ($cipher ne 'auto'));
    $fic .= "auth $hmac\n"     if (($hmac ne '')   && ($hmac ne 'auto'));
    $fic .= "\n";
    $fic .= (get_prop('Authentication', 'CrtWithPass') eq 'CrtWithPass' ? "auth-user-pass\n\n" : "\n");
    $fic .= "\n";
    $fic .= "mtu-test\n";
    $fic .= "comp-lzo adaptive\n" if ($compress eq 'enabled');
    $fic .= "pull\n";
    $fic .= "\n";
    $fic .= "# Uncomment and replace user.p12 \n# with the certificate bundle in PKCS12 format\n";
    $fic .= "#pkcs12 user.p12\n\n";
    $fic .= "# You can replace the pkcs12\n# directive with the old ones\n";
    $fic .= "#ca cacert.pem\n#cert user.pem\n#key user-key.pem\n\n";
    $fic .= "# Alternatively you can paste your cert and private key here:\n";
    $fic .= "# client certificate - uncomment and paste between delimiters \n";
    $fic .= "#<cert>\n";
    $fic .= "#</cert>\n";
    $fic .= "# client private key - uncomment and paste between delimiters\n";
    $fic .= "#<key>\n";
    $fic .= "#</key>\n";
    $fic .= "\n";
    $fic .= "# CA certificate\n";
    $fic .= "<ca>\n";
    $fic .= read_pem(undef, 'cacert.pem') . "\n";
    $fic .= "</ca>\n";

    if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem")) {
        $fic .= "\n# Shared TLS key\n";
        $fic .= "<tls-auth>\n";
        $fic .= read_pem(undef, 'takey.pem') . "\n";
        $fic .= "</tls-auth>\n";
    } ## end if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"))
    return $fic;
} ## end sub get_client_conf

#    return the current HMAC algorithm, SHA256 as suggested default
sub get_current_hmac {
    return get_prop('HMAC', 'SHA256');
} ## end sub get_current_hmac

#    return the current cipher, AES-256-GCM as suggested default
sub get_current_cipher {
    return get_prop('Cipher', 'AES-256-GCM');
} ## end sub get_current_cipher

#    validations

#    check the port is a valid tcp/udp port number
sub port_is_valid {
    my ($port) = @_;
    return 0 unless (defined $port && ($port =~ /^\d+$/));
    return 0 unless (($port >= 1) && ($port <= 65535));
    return 1;
} ## end sub port_is_valid

#    check the network is valid as address/netmask
#    the mask must be contiguous and the address the network address
sub net_is_valid {
    my ($c, $network) = @_;
    my ($addr, $mask) = split(/\//, ($network // ''));

    return $c->l('ovr_NOT_A_VALID_NET') unless (defined $addr && defined $mask);
    return $c->l('ovr_NOT_A_VALID_NET') unless ip_is_valid($addr);
    return $c->l('ovr_NOT_A_VALID_NET') unless mask_is_valid($mask);

    my $addr_num = ip_to_num($addr);
    my $mask_num = ip_to_num($mask);
    return $c->l('ovr_NOT_A_VALID_NET') unless (($addr_num & $mask_num) == $addr_num);
    return 'OK';
} ## end sub net_is_valid

#    check the string is a valid dotted quad IP address
sub ip_is_valid {
    my ($ip) = @_;
    return 0 unless (defined $ip && ($ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/));
    foreach my $oct ($1, $2, $3, $4) {
        return 0 if ($oct > 255);
    } ## end foreach my $oct ($1, $2, $3, $4)
    return 1;
} ## end sub ip_is_valid

#    check the string is a valid contiguous dotted quad netmask
sub mask_is_valid {
    my ($mask) = @_;
    return 0 unless ip_is_valid($mask);
    my $num = ip_to_num($mask);
    my $inv = (~$num) & 0xFFFFFFFF;
    return 0 if ($inv == 0xFFFFFFFF);
    return ((($inv + 1) & $inv) == 0);
} ## end sub mask_is_valid

#    return the numeric value of a dotted quad IP address
sub ip_to_num {
    my ($ip) = @_;
    my @oct = split(/\./, $ip);
    return (($oct[0] << 24) + ($oct[1] << 16) + ($oct[2] << 8) + $oct[3]);
} ## end sub ip_to_num

1;
