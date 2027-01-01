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
use esmith::PHPKI::OpenVPN;

my $cdb;
my $rdb;

our $pubdir  = '/etc/openvpn/routed/pub';
our $privdir = '/etc/openvpn/routed/priv';

our $bridgepubdir  = '/etc/openvpn/bridge/pub';
our $bridgeprivdir = '/etc/openvpn/bridge/priv';

sub main {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my %ovr_datas = ();
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');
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
    $ovr_datas{'tls_mode'}  = get_current_tls_mode();
    $ovr_datas{'phpki_available'} = (get_phpki()->is_phpki_available()) ? 1 : 0;
    $ovr_datas{'br_copy'}   = (!$ovr_datas{'crt_ok'} && bridge_certs_available()) ? 1 : 0;
    $c->stash(title => $title, ovr_datas => \%ovr_datas);
    $c->render(template => 'openvpnrouted');
} ## end sub main

sub do_display {
    my $c   = shift;
    $c->app->log->info($c->log_req);
    my $trt = ($c->param('trt') || 'LST');

    return $c->main if $trt eq 'LST';

    my %ovr_datas = ();
    my $title     = $c->l('ovr_FORM_TITLE');
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');
    $ovr_datas{'trt'} = $trt;
    $ovr_datas{'phpki_available'} = (get_phpki()->is_phpki_available()) ? 1 : 0;

    #    file downloads: .ovpn profile or .mobileconfig (iOS) attachment
    if ($trt eq 'DOWN' || $trt eq 'MOB') {
        my $cn = $c->param('common_name') || '';
        unless ($cn =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/) {
            $c->flash(error => $c->l('ovr_BAD_VALUE'));
            return $c->redirect_to('/openvpnrouted');
        }
        my $rec = $rdb->get($cn);
        unless ($rec) {
            $c->flash(error => $c->l('ovr_RULE_NOT_FOUND'));
            return $c->redirect_to('/openvpnrouted');
        }

        if ($trt eq 'DOWN') {
            my $conf = get_user_client_conf($cn);
            $c->res->headers->content_type('application/x-openvpn-profile');
            $c->res->headers->content_disposition('attachment; filename="' . $cn . '.ovpn"');
            return $c->render(data => $conf);
        }

        my $mobileconfig = get_mobileconfig($c, $cn);
        unless ($mobileconfig) {
            $c->flash(error => $c->l('ovr_NO_CLIENT_CERT'));
            return $c->redirect_to('/openvpnrouted/display?trt=RUL');
        }
        $c->res->headers->content_type('application/x-apple-aspen-config');
        $c->res->headers->content_disposition('attachment; filename="' . $cn . '.mobileconfig"');
        return $c->render(data => $mobileconfig);
    } ## end if ($trt eq 'DOWN' || $trt eq 'MOB')

    if ($trt eq 'CFG') {
        $ovr_datas{'status'}        = get_prop('status', 'enabled');
        $ovr_datas{'proto'}         = get_prop('Protocol', 'udp');
        $ovr_datas{'port'}          = get_port();
        $ovr_datas{'external_address'} = get_prop('ExternalAddress', '');
        $ovr_datas{'network'}       = get_network();
        $ovr_datas{'auth_type'}     = get_prop('Authentication', 'CrtWithPass');
        $ovr_datas{'hmac'}          = get_current_hmac();
        $ovr_datas{'cipher'}        = get_current_cipher();
        $ovr_datas{'tls_mode'}      = get_current_tls_mode();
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
        $ovr_datas{'phpki_avail'} = (get_phpki()->is_phpki_available()) ? 1 : 0;
        #    on POST error re-render, keep the submitted values;
        #    otherwise prefill from the configuration and the pem files
        $ovr_datas{'crl_url'} //= $c->param('crl_url') // get_prop('CrlUrl', '');
        $ovr_datas{'ca_pem'}  //= $c->param('ca_pem')  // (read_pem($c, 'cacert.pem') || '');
        $ovr_datas{'crt_pem'} //= $c->param('crt_pem') // (read_pem($c, 'cert.pem')   || '');
        $ovr_datas{'key_pem'} //= $c->param('key_pem') // (read_pem($c, 'key.pem')    || '');
        $ovr_datas{'dh_pem'}  //= $c->param('dh_pem')  // (read_pem($c, 'dh.pem')     || '');
        $ovr_datas{'ta_pem'}  //= $c->param('ta_pem')  // (read_pem($c, 'takey.pem')  || '');
    } ## end if ($trt eq 'CRT')

    if ($trt eq 'RUL') {
        my @rules = $rdb->get_all_by_prop(type => 'rule');
        #    enrich rules with user and phpki cert info
        for my $rule (@rules) {
            $rule->{user}      = $rule->prop('user') || 'admin';
            $rule->{tlsMode}   = get_current_tls_mode();
            $rule->{phpkiCert} = $rule->prop('phpkiCert') || '';
            $rule->{hasPhpkiCert} = 0;
            if ($ovr_datas{'phpki_available'} && $rule->{phpkiCert}) {
                $rule->{hasPhpkiCert} = get_phpki()->has_user_cert($rule->{phpkiCert}) ? 1 : 0;
            }
        }
        $c->stash(rules => \@rules);
    } ## end if ($trt eq 'RUL')

    if ($trt eq 'NRM') {
        $ovr_datas{'action'}      = $c->param('action') || 'create';
        $ovr_datas{'common_name'} = $c->param('common_name') || '';

        if ($ovr_datas{'action'} eq 'modify' && $ovr_datas{'common_name'}) {
            my $rec = $rdb->get($ovr_datas{'common_name'});

            if ($rec) {
                $ovr_datas{'comment'}     = $rec->prop('comment')    || '';
                $ovr_datas{'reserved_ip'} = $rec->prop('ip')         || '';
                $ovr_datas{'gw_redirect'} = $rec->prop('redirectGW') || 'disabled';
                $ovr_datas{'access'}      = $rec->prop('access')     || 'allowed';
                $ovr_datas{'user'}        = $rec->prop('user')       || 'admin';
                $ovr_datas{'phpki_cert'}  = $rec->prop('phpkiCert')  || '';
            } ## end if ($rec)
        } ## end if ($ovr_datas{'action'}...)
        else {
            $ovr_datas{'user'}       = 'admin';
            $ovr_datas{'phpki_cert'} = '';
        }

        #    load available PHPKI client/client-server certs if available
        if ($ovr_datas{'phpki_available'}) {
            my $certs = get_phpki()->list_client_certs() || [];
            $ovr_datas{'phpki_certs'} = $certs;
            $ovr_datas{'phpki_users'} = $certs;
        }
        else {
            $ovr_datas{'phpki_certs'} = [];
            $ovr_datas{'phpki_users'} = [];
        }
        #    load SME users
        $ovr_datas{'sme_users'} = get_sme_users();
    } ## end if ($trt eq 'NRM')

    if ($trt eq 'REM') {
        $ovr_datas{'common_name'} = $c->param('common_name') || '';
        my $rec = $rdb->get($ovr_datas{'common_name'});
        $ovr_datas{'comment'} = $rec->prop('comment') || '' if $rec;
    } ## end if ($trt eq 'REM')

    if ($trt eq 'DSC') {
        $ovr_datas{'common_name'} = $c->param('common_name') || '';
    } ## end if ($trt eq 'DSC')

    if ($trt eq 'CNF') {
        $ovr_datas{'conf'} = get_client_conf();
    } ## end if ($trt eq 'CNF')

    if ($trt eq 'UCNF') {
        $ovr_datas{'common_name'} = $c->param('common_name') || '';
        $ovr_datas{'user_conf'}   = get_user_client_conf($ovr_datas{'common_name'});
    } ## end if ($trt eq 'UCNF')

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
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');

    if ($trt eq 'CFG') {
        $res = validate_settings($c);
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            apply_settings($c);
            $result = $c->l('ovr_SUCCESS');
        } ## end if (!$result)
    } ## end if ($trt eq 'CFG')

    if ($trt eq 'NRM') {
        $res = create_or_modify_rule($c);
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $result = $c->l('ovr_SUCCESS');
        } ## end if (!$result)
    } ## end if ($trt eq 'NRM')

    if ($trt eq 'REM') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('ovr_CANCELED'));
            return $c->redirect_to('/openvpnrouted');
        } ## end if ($c->param('cancel'))

        $res = remove_rule($c);
        $result .= $res unless $res eq 'OK';

        if (!$result) {
            $result = $c->l('ovr_SUCCESS');
        } ## end if (!$result)
    } ## end if ($trt eq 'REM')

    if ($trt eq 'CRT') {
        my $import_data;

        if ($c->param('import_phpki')) {
            my $bundle = get_phpki()->get_server_bundle(
                cn          => 'openvpn',
                cert_type   => 'vpn_server_ext',
                auto_create => 1,
            );

            if ($bundle) {
                #    esmith::PHPKI::OpenVPN::get_server_bundle looks for the
                #    static key in the phpki store: prefer the existing routed
                #    takey.pem when there is one, and keep the current dh.pem
                #    when the phpki store has no dh parameters file
                my $existing_ta = _slurp("$privdir/takey.pem");
                $bundle->{static_key} = $existing_ta if $existing_ta;
                $bundle->{dh_params} = _slurp("$pubdir/dh.pem")
                    unless $bundle->{dh_params};

                $import_data = {
                    ca_pem  => $bundle->{ca_cert}     || '',
                    crt_pem => $bundle->{server_cert} || '',
                    key_pem => $bundle->{server_key}  || '',
                    dh_pem  => $bundle->{dh_params}   || '',
                    ta_pem  => $bundle->{static_key}  || '',
                    crl_url => $c->param('crl_url') || $bundle->{crl_url},
                };
            }
            else {
                $result .= $c->l('ovr_PHPKI_IMPORT_ERROR');
            }
        } ## end if ($c->param('import_phpki'))

        if (!$result) {
            $res = write_pem($c, $import_data);
            $result .= $res unless $res eq 'OK';

            if (!$result) {
                $result = $c->l('ovr_SUCCESS');
            } ## end if (!$result)
        } ## end if (!$result)
    } ## end if ($trt eq 'CRT')

    if ($res ne 'OK') {
        $c->stash(error => $result);
        return $c->do_display;
    } ## end if ($res ne 'OK')

    my $message = "'Openvpnrouted' update ($trt) DONE";
    $c->app->log->info($message);
    $c->flash(success => $result);
    if ($trt eq 'NRM' || $trt eq 'REM') {
        return $c->redirect_to('/openvpnrouted/display?trt=RUL');
    }
    $c->redirect_to('/openvpnrouted');
} ## end sub do_action

#    return the requested openvpn-routed configuration property
sub get_prop {
    my ($prop, $default) = @_;
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    return $cdb->get_prop('openvpn-routed', $prop) || $default;
} ## end sub get_prop

#    return a phpki openvpn helper bound to the routed directories
sub get_phpki {
    return esmith::PHPKI::OpenVPN->new(pub_dir => $pubdir, priv_dir => $privdir);
} ## end sub get_phpki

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

#    return the current TLS mode (tls-auth or tls-crypt)
sub get_current_tls_mode {
    my $mode = get_prop('tlsMode', 'tls-auth');
    return $mode eq 'tls-crypt' ? 'tls-crypt' : 'tls-auth';
} ## end sub get_current_tls_mode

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
    return undef unless ref($r) eq 'HASH';
    my @clients;

    foreach (@{$r->{CLIENT_LIST} || [] }) {
        my $cn = $$_[0];
        my ($realip, $remoteport) = split(/:/, $$_[1]);
        push @clients, {
            cn       => $cn,
            realip   => "$realip ($remoteport)",
            virtip   => $$_[2],
            virtip6  => $$_[3],
            sent     => sprintf("%.2f", $$_[4] / 1048576) . ' MB',
            received => sprintf("%.2f", $$_[5] / 1048576) . ' MB',
            since    => $$_[6],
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

    $cdb = esmith::ConfigDB::UTF8->open() || return $c->l('ovr_ERROR_OCCURED');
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

    my $external = $c->param('external_address') || '';
    return $c->l('ovr_BAD_VALUE')
        if ($external ne '' && $external !~ /^([a-zA-Z0-9][a-zA-Z0-9\.\-]*)$/);

    my $res = net_is_valid($c, $c->param('network'));
    return $res unless $res eq 'OK';

    my $max_clients = $c->param('max_clients') || '';
    return $c->l('ovr_NOT_A_VALID_NUM') unless (($max_clients eq '') || ($max_clients =~ /^\d+$/));
    return 'OK';
} ## end sub validate_settings

#    write the settings to the configuration database and raise the update event
sub apply_settings {
    my ($c) = @_;
    $cdb->set_prop('openvpn-routed', 'status',             $c->param('status'));
    $cdb->set_prop('openvpn-routed', 'Protocol',           $c->param('proto'));

    #    one single port field: store it for the selected protocol
    #    and remove the other one so it falls back to its default
    if ($c->param('proto') eq 'tcp') {
        $cdb->set_prop('openvpn-routed', 'TCPPort', $c->param('port'));
        my $rec = $cdb->get('openvpn-routed');
        $rec->delete_prop('UDPPort') if $rec;
    } ## end if ($c->param('proto') eq 'tcp')
    else {
        $cdb->set_prop('openvpn-routed', 'UDPPort', $c->param('port'));
        my $rec = $cdb->get('openvpn-routed');
        $rec->delete_prop('TCPPort') if $rec;
    } ## end else [ if ($c->param('proto') eq 'tcp') ]

    $cdb->set_prop('openvpn-routed', 'Network',            $c->param('network'));
    $cdb->set_prop('openvpn-routed', 'Authentication',     $c->param('auth_type'));
    $cdb->set_prop('openvpn-routed', 'tlsMode',            $c->param('tls_mode'));

    if ($c->param('external_address') =~ /\S/) {
        $cdb->set_prop('openvpn-routed', 'ExternalAddress', $c->param('external_address'));
    }
    else {
        my $rec = $cdb->get('openvpn-routed');
        $rec->delete_prop('ExternalAddress') if $rec;
    } ## end else [ if ($c->param('external_address') =~ /\S/) ]
    $cdb->set_prop('openvpn-routed', 'RedirectGateway',    $c->param('redirect_gw'));
    $cdb->set_prop('openvpn-routed', 'PushLocalNetworks',  $c->param('push_nets'));
    $cdb->set_prop('openvpn-routed', 'Compression',        $c->param('Compression'));
    $cdb->set_prop('openvpn-routed', 'DuplicateCN',        $c->param('dup_cn'));
    $cdb->set_prop('openvpn-routed', 'ConfigRequired',     $c->param('conf_required'));

    if ($c->param('max_clients') =~ /^\d+$/) {
        $cdb->set_prop('openvpn-routed', 'MaxClients', $c->param('max_clients'));
    } ## end if ($c->param('max_clients') =~ /^\d+$/)
    else {
        my $rec = $cdb->get('openvpn-routed');
        $rec->delete_prop('MaxClients') if $rec;
    } ## end else [ if ($c->param('max_clients') =~ /^\d+$/) ]

    $cdb->set_prop('openvpn-routed', 'HMAC',   $c->param('hmac'));
    $cdb->set_prop('openvpn-routed', 'Cipher', $c->param('cipher'));

    system("/sbin/e-smith/signal-event", "openvpn-routed-update");
    return;
} ## end sub apply_settings

#    create or modify a ccd rule and raise the reload-ccd event
sub create_or_modify_rule {
    my ($c)            = @_;
    my $rule           = $c->param('common_name');
    my $comment        = $c->param('comment');
    my $ip             = $c->param('reserved_ip') || '';
    my $gw_redirection = $c->param('gw_redirection');
    my $access         = $c->param('access');
    my $user           = $c->param('user')    || 'admin';
    my $phpki_cert     = $c->param('phpki_cert') || '';
    my $action         = $c->param('form_action') || 'create';

    return $c->l('ovr_NOT_A_VALID_IP') if ($ip ne '' && !ip_is_valid($ip));

    if ($phpki_cert eq '__CREATE__') {
        my $phpki = get_phpki();
        return $c->l('ovr_PHPKI_NOT_AVAILABLE') unless $phpki->is_phpki_available();

        if (!$phpki->has_user_cert($rule)) {
            my $serial = $phpki->create_cert(
                cn        => $rule,
                cert_type => 'vpn_client_ext',
                passwd    => '',
            );
            return $c->l('ovr_PHPKI_CREATE_ERROR') unless $serial;
        }
        $phpki_cert = $rule;
    } ## end if ($phpki_cert eq '__CREATE__')

    if ($action eq 'create') {
        return $c->l('ovr_CN_CONFLICT') if $rdb->get($rule);

        my $msg = validate_common_name($c, $rule);
        return $msg unless $msg eq 'OK';

        $rdb->new_record(
            $rule,
            {
                comment    => $comment,
                ip         => $ip,
                redirectGW => $gw_redirection,
                access     => $access,
                type       => 'rule',
                user       => $user,
                phpkiCert  => $phpki_cert,
            }
        );
    } ## end if ($action eq 'create')
    else {
        my $rec_rule = $rdb->get($rule);
        return $c->l('ovr_ERROR_OCCURED') unless $rec_rule;
        $rec_rule->set_prop('comment',    $comment);
        $rec_rule->set_prop('ip',         $ip);
        $rec_rule->set_prop('redirectGW', $gw_redirection);
        $rec_rule->set_prop('access',     $access);
        $rec_rule->set_prop('user',       $user);
        $rec_rule->set_prop('phpkiCert',  $phpki_cert);
    } ## end else [ if ($action eq 'create') ]

    if (system("/sbin/e-smith/signal-event", "openvpn-routed-reload-ccd") != 0) {
        return $c->l('ovr_ERROR_OCCURED');
    } ## end if (system("/sbin/e-smith/signal-event", "openvpn-routed-reload-ccd") !=...)
    return 'OK';
} ## end sub create_or_modify_rule

#    remove a ccd rule and raise the reload-ccd event
sub remove_rule {
    my ($c) = @_;
    my $rule = $c->param('common_name');
    my $rec  = $rdb->get($rule);
    return $c->l('ovr_ERROR_OCCURED') unless $rec;
    $rec->delete();

    if (system("/sbin/e-smith/signal-event", "openvpn-routed-reload-ccd") != 0) {
        return $c->l('ovr_ERROR_OCCURED');
    } ## end if (system("/sbin/e-smith/signal-event", "openvpn-routed-reload-ccd") !=...)
    return 'OK';
} ## end sub remove_rule

#    disconnect a client through the management interface
sub disconnect_client {
    my ($c) = @_;
    my $cn  = $c->param('common_name');
    return $c->l('ovr_BAD_VALUE') unless (($cn // '') =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/);
    my $vpn = vpn_connect() or return $c->l('ovr_ERROR_CONNECT_TO_MANAGER');
    return $c->l('ovr_ERROR_CONNECT_TO_MANAGER') unless $vpn->kill($cn);
    return 'OK';
} ## end sub disconnect_client

#    write the pem files posted from the certificates page
#    and raise the update event, returns 'OK' or a localized error
#    an override hash can provide the pem contents (phpki import)
sub write_pem {
    my ($c, $override) = @_;
    $override ||= {};

    my $ca  = exists $override->{ca_pem}  ? $override->{ca_pem}  : ($c->param('ca_pem')  // '');
    my $crt = exists $override->{crt_pem} ? $override->{crt_pem} : ($c->param('crt_pem') // '');
    my $key = exists $override->{key_pem} ? $override->{key_pem} : ($c->param('key_pem') // '');
    my $dh  = exists $override->{dh_pem}  ? $override->{dh_pem}  : ($c->param('dh_pem')  // '');
    my $ta  = exists $override->{ta_pem}  ? $override->{ta_pem}  : ($c->param('ta_pem')  // '');
    my $url = exists $override->{crl_url} ? $override->{crl_url} : ($c->param('crl_url') // '');

    #    normalisation des fins de ligne CRLF -> LF et nettoyage des espaces superflus
    for my $pem ($ca, $crt, $key, $dh, $ta) {
        $pem =~ s/\r\n?/\n/g;
        $pem =~ s/\A\s+|\s+\z//g;
        $pem .= "\n" if length $pem;
    }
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
    return build_client_conf();
} ## end sub get_client_conf

#    return a client configuration file, optionally embedding a user
#    certificate and private key (full configuration for a known user)
sub build_client_conf {
    my ($user_cert, $user_key) = @_;
    my $proto    = get_prop('Protocol', 'udp');
    $proto       = 'tcp-client' if ($proto eq 'tcp');
    my $port     = ($proto eq 'udp' ? (get_prop('UDPPort', '1194')) : (get_prop('TCPPort', '1194')));
    my $cipher   = get_current_cipher();
    my $hmac     = get_current_hmac();
    my $compress = get_prop('Compression', 'disabled');
    my $tls_mode = get_current_tls_mode();

    my $fic = '';

    my $ta_exists = ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"));
    my $external  = get_prop('ExternalAddress', '') ||
        $cdb->get('SystemName')->value . "." . $cdb->get('DomainName')->value;
    #    OpenVPN 3 (iOS): the remote directive carries host, port and
    #    protocol; the 'client' shortcut already implies tls-client/pull
    my $remote_proto = ($proto eq 'tcp-client') ? 'tcp' : 'udp';

    $fic .= "client\n";
    $fic .= "dev tun\n";
    $fic .= "nobind\n";
    $fic .= "# Uncomment the following line if your system\n# support passtos (not supported on Windows)\n";
    $fic .= "# passtos\n";
    $fic .= "remote $external $port $remote_proto\n\n";
    #    the shared key is embedded in the <tls-auth>/<tls-crypt> block below:
    #    never reference takey.pem as a file (iPhone import); tls-auth needs
    #    an explicit key-direction, tls-crypt needs no extra line
    if ($ta_exists && $tls_mode ne 'tls-crypt') {
        $fic .= "key-direction 1\n";
    }
    $fic .= "remote-cert-tls server\n\n";
    $fic .= "cipher $cipher\n" if (($cipher ne '') && ($cipher ne 'auto'));
    $fic .= "auth $hmac\n"     if (($hmac ne '')   && ($hmac ne 'auto'));
    $fic .= "\n";
    $fic .= (get_prop('Authentication', 'CrtWithPass') eq 'CrtWithPass' ? "auth-user-pass\n\n" : "\n");
    $fic .= "\n";
    $fic .= "comp-lzo adaptive\n" if ($compress eq 'enabled');
    $fic .= "\n";

    if (defined $user_cert && defined $user_key) {
        $fic .= "# Client certificate\n";
        $fic .= "<cert>\n";
        $fic .= $user_cert . "\n";
        $fic .= "</cert>\n\n";
        $fic .= "# Client private key\n";
        $fic .= "<key>\n";
        $fic .= $user_key . "\n";
        $fic .= "</key>\n\n";
    }
    else {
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
        $fic .= "#</key>\n\n";
    }

    $fic .= "# CA certificate\n";
    $fic .= "<ca>\n";
    $fic .= read_pem(undef, 'cacert.pem') . "\n";
    $fic .= "</ca>\n";

    if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem")) {
        $fic .= "\n# Shared TLS key\n";
        if ($tls_mode eq 'tls-crypt') {
            $fic .= "<tls-crypt>\n";
            $fic .= read_pem(undef, 'takey.pem') . "\n";
            $fic .= "</tls-crypt>\n";
        }
        else {
            $fic .= "<tls-auth>\n";
            $fic .= read_pem(undef, 'takey.pem') . "\n";
            $fic .= "</tls-auth>\n";
        }
    } ## end if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"))
    return $fic;
} ## end sub build_client_conf

#    resolve the phpki certificate entry for a rule: the rule's phpkiCert
#    property first, then a certificate matching the rule common name.
#    Returns ($phpki, $entry) or an empty list when nothing is resolvable.
sub resolve_rule_cert_entry {
    my ($common_name) = @_;
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');
    my $rec = $rdb->get($common_name);
    return unless $rec;

    my $phpki = get_phpki();
    return unless $phpki->is_phpki_available();

    my $phpki_cert = $rec->prop('phpkiCert') || '';
    my $entry = $phpki_cert ? $phpki->get_last_valid_user_entry($phpki_cert) : undef;
    $entry ||= $phpki->get_last_valid_user_entry($common_name);
    if (!$entry) {
        #    last resort: a certificate named after the SME user of the rule
        my $rule_user = $rec->prop('user') || '';
        $entry = $phpki->get_last_valid_user_entry($rule_user) if ($rule_user ne '');
    }
    return unless $entry;
    return ($phpki, $entry);
} ## end sub resolve_rule_cert_entry

#    return a full client configuration file for a specific rule,
#    embedding the phpki certificate and key of the rule when available
sub get_user_client_conf {
    my ($common_name) = @_;
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');

    my $rec = $rdb->get($common_name);
    return "Rule not found: $common_name\n" unless $rec;

    my ($phpki, $entry) = resolve_rule_cert_entry($common_name);

    if ($entry) {
        my $cert_path = $phpki->_resolve_cert_path($entry);
        my $key_path  = $phpki->_resolve_key_path($entry);

        if ($cert_path && $key_path) {
            return build_client_conf(_slurp($cert_path), _slurp($key_path));
        }
    }
    return get_client_conf();
} ## end sub get_user_client_conf

#    return a UUID (uppercase) for the apple configuration profile
sub _uuid {
    open(my $fh, '<', '/proc/sys/kernel/random/uuid') or return undef;
    my $uuid = <$fh>;
    close $fh;
    chomp $uuid;
    return uc $uuid;
} ## end sub _uuid

#    escape a text for inclusion in a plist XML string
sub _xml_escape {
    my ($txt) = @_;
    $txt //= '';
    $txt =~ s/&/&amp;/g;
    $txt =~ s/</&lt;/g;
    $txt =~ s/>/&gt;/g;
    return $txt;
} ## end sub _xml_escape

#    return an apple .mobileconfig profile for OpenVPN Connect
#    (com.apple.vpn.managed payload, VPNSubType net.openvpn.connect.app)
#    with a VendorConfig embedding the ca/cert/key and the connection
#    settings of a rule; no PKCS12 payload is needed.
#    undef when no client certificate can be resolved in phpki
sub get_mobileconfig {
    my ($c, $common_name) = @_;
    my ($phpki, $entry) = resolve_rule_cert_entry($common_name);
    return undef unless $entry;

    my $cert_path = $phpki->_resolve_cert_path($entry);
    my $key_path  = $phpki->_resolve_key_path($entry);
    return undef unless ($cert_path && $key_path);

    my $ca_pem  = read_pem(undef, 'cacert.pem');
    my $crt_pem = _slurp($cert_path);
    my $key_pem = _slurp($key_path);
    return undef unless ($ca_pem && $crt_pem && $key_pem);

    my $tls_mode = get_current_tls_mode();
    my $ta_pem   = read_pem(undef, 'takey.pem');
    if ($ta_pem) {
        #    strip comment lines from the static key (openvpn --genkey
        #    header) for the single-line VendorConfig representation
        $ta_pem =~ s/^\#[^\n]*\n//mg;
    }
    my $proto    = get_prop('Protocol', 'udp');
    my $remote_proto = $proto;
    $proto       = 'tcp-client' if ($proto eq 'tcp');
    my $port     = ($proto eq 'udp' ? (get_prop('UDPPort', '1194')) : (get_prop('TCPPort', '1194')));
    my $external = get_prop('ExternalAddress', '') ||
        $cdb->get('SystemName')->value . "." . $cdb->get('DomainName')->value;
    my $cipher = get_current_cipher();
    my $hmac   = get_current_hmac();

    #    VendorConfig entries: OpenVPN directives for OpenVPN Connect
    my %vendor = (
        'ca'              => $ca_pem,
        'cert'            => $crt_pem,
        'key'             => $key_pem,
        'client'          => 'NOARGS',
        'remote'          => "$external $port $remote_proto",
        'remote-cert-tls' => 'server',
        'vpn-on-demand'   => '0',
    );
    $vendor{'cipher'} = $cipher if (($cipher ne '') && ($cipher ne 'auto'));
    $vendor{'auth'}   = $hmac   if (($hmac ne '')   && ($hmac ne 'auto'));

    #    the shared TLS key is embedded as a VendorConfig entry; tls-auth
    #    needs an explicit key-direction, tls-crypt needs no extra line
    if ($ta_pem && $ta_pem ne '') {
        if ($tls_mode eq 'tls-crypt') {
            $vendor{'tls-crypt'} = $ta_pem;
        }
        else {
            $vendor{'tls-auth'}      = $ta_pem;
            $vendor{'key-direction'} = '1';
        }
    }
    if (get_prop('Authentication', 'CrtWithPass') eq 'CrtWithPass') {
        $vendor{'auth-user-pass'} = 'NOARGS';
    }

    my $vendor_xml = '';
    for my $k (sort keys %vendor) {
        my $v = _xml_escape($vendor{$k});
        #    OpenVPN Connect expects single-line values with the
        #    literal \n sequence instead of real newlines
        $v =~ s/\n/\\n/g;
        $vendor_xml .= '                <key>' . _xml_escape($k) . "</key>\n";
        $vendor_xml .= '                <string>' . $v . "</string>\n";
    }

    my $rec        = $rdb->get($common_name);
    my $rule_user  = ($rec && $rec->prop('user')) || 'admin';
    my $rule_user_xml = _xml_escape($rule_user);
    my $external_xml  = _xml_escape($external);

    my $profile_uuid = _uuid();
    my $payload_uuid = _uuid();
    my $identifier   = 'org.koozali.openvpn-routed.' . $common_name;

    my $xml = <<__EOF__;
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadDescription</key>
            <string>Configures VPN settings</string>
            <key>PayloadDisplayName</key>
            <string>VPN</string>
            <key>PayloadIdentifier</key>
            <string>com.apple.vpn.managed.$payload_uuid</string>
            <key>PayloadType</key>
            <string>com.apple.vpn.managed</string>
            <key>PayloadUUID</key>
            <string>$payload_uuid</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>UserDefinedName</key>
            <string>$common_name</string>
            <key>VPNSubType</key>
            <string>net.openvpn.connect.app</string>
            <key>VPNType</key>
            <string>VPN</string>
            <key>VPN</key>
            <dict>
                <key>AuthName</key>
                <string>$rule_user_xml</string>
                <key>AuthenticationMethod</key>
                <string>Password</string>
                <key>RemoteAddress</key>
                <string>$external_xml</string>
            </dict>
            <key>VendorConfig</key>
            <dict>
$vendor_xml            </dict>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>$common_name OpenVPN routed</string>
    <key>PayloadIdentifier</key>
    <string>$identifier</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>$profile_uuid</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
__EOF__
    return $xml;
} ## end sub get_mobileconfig

#    Get list of SME users
sub get_sme_users {
    my @users;
    my $udb = esmith::ConfigDB::UTF8->open('users');
    return ['admin'] unless $udb;
    for my $record ($udb->get_all) {
        my $type = $record->type || '';
        #    include standard users and the special 'admin' user
        next unless $type eq 'user' || $record->key eq 'admin';
        push @users, $record->key;
    }
    #    always include admin as fallback
    push @users, 'admin' unless grep { $_ eq 'admin' } @users;
    return \@users;
} ## end sub get_sme_users

#    slurp a whole file, undef when unreadable
sub _slurp {
    my ($path) = @_;
    return undef unless defined $path && -r $path;
    open(my $fh, '<', $path) or return undef;
    local $/;
    my $data = <$fh>;
    close $fh;
    return $data;
} ## end sub _slurp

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

#    check the common name only holds allowed characters
sub validate_common_name {
    my ($c, $common_name) = @_;

    unless ($common_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/) {
        return $c->l('ovr_INVALID_CHARS', $common_name);
    } ## end unless ($common_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/)
    return 'OK';
} ## end sub validate_common_name

#    return the current HMAC algorithm, SHA256 as suggested default
sub get_current_hmac {
    return get_prop('HMAC', 'SHA256');
} ## end sub get_current_hmac

#    return the current cipher, AES-256-GCM as suggested default
sub get_current_cipher {
    return get_prop('Cipher', 'AES-256-GCM');
} ## end sub get_current_cipher

1;
