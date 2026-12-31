package SrvMngr::Controller::Openvpnroutedvpn;

#----------------------------------------------------------------------
# heading     : Current User
# description : VPN Client Profiles (OpenVPN routed)
# navigation  : 6000 6501
# menu        : U
#
# routes : start
# name : openvpnroutedvpn,  method : get,  url : /openvpnroutedvpn,        ctlact : openvpnroutedvpn#main
# name : openvpnroutedvpnc, method : get,  url : /openvpnroutedvpn/config, ctlact : openvpnroutedvpn#do_config
# name : openvpnroutedvpnd, method : get,  url : /openvpnroutedvpn/download, ctlact : openvpnroutedvpn#do_download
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

# Optional PHPKI integration (provided by the openvpn-bridge sub-package)
my $phpki_available = 0;
BEGIN {
    eval {
        require esmith::PHPKI::OpenVPN;
        $phpki_available = 1;
    };
}

my $cdb;
my $rdb;

our $pubdir  = '/etc/openvpn/routed/pub';
our $privdir = '/etc/openvpn/routed/priv';

sub main {
    my $c = shift;
    $c->app->log->info($c->log_req);

    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');

    my %udatas = ();
    $udatas{'trt'} = 'LST';
    $udatas{'user'} = $c->session->{username};
    $udatas{'clients'} = get_user_clients($c->session->{username});
    $udatas{'phpki_available'} = $phpki_available;

    $c->stash(title => $c->l('ovr_USER_PANEL_TITLE'), udatas => \%udatas);
    $c->render(template => 'openvpnrouteduser');
} ## end sub main

sub do_config {
    my $c = shift;
    $c->app->log->info($c->log_req);

    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');

    my $common_name = $c->param('common_name') || '';
    unless ($common_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/) {
        $c->flash(error => $c->l('ovr_BAD_VALUE'));
        return $c->redirect_to('/openvpnroutedvpn');
    }

    my %udatas = ();
    $udatas{'trt'} = 'UCNF';
    $udatas{'user'} = $c->session->{username};
    $udatas{'common_name'} = $common_name;
    $udatas{'user_conf'} = get_user_client_conf($c, $common_name);
    $udatas{'phpki_available'} = $phpki_available;

    $c->stash(title => $c->l('ovr_USER_PANEL_TITLE'), udatas => \%udatas);
    $c->render(template => 'openvpnrouteduser');
} ## end sub do_config

#    download the .ovpn profile (default) or the .mobileconfig iOS profile
#    (fmt=mobileconfig) of one of the current user's rules
sub do_download {
    my $c = shift;
    $c->app->log->info($c->log_req);

    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $rdb = esmith::ConfigDB::UTF8->open('openvpn-routed')
        || esmith::ConfigDB::UTF8->create('openvpn-routed');

    my $common_name = $c->param('common_name') || '';
    unless ($common_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/) {
        $c->flash(error => $c->l('ovr_BAD_VALUE'));
        return $c->redirect_to('/openvpnroutedvpn');
    }

    my $fmt         = $c->param('fmt') || 'ovpn';

    my $rec = $rdb->get($common_name);
    #    a user can only download the files of their own rules
    if (!$rec || ($rec->prop('user') || 'admin') ne $c->session->{username}) {
        $c->flash(error => $c->l('ovr_RULE_NOT_FOUND'));
        return $c->redirect_to('/openvpnroutedvpn');
    }

    if ($fmt eq 'mobileconfig') {
        my $mobileconfig = get_mobileconfig($c, $common_name);
        unless ($mobileconfig) {
            $c->flash(error => $c->l('ovr_NO_CLIENT_CERT'));
            return $c->redirect_to('/openvpnroutedvpn');
        }
        $c->res->headers->content_type('application/x-apple-aspen-config');
        $c->res->headers->content_disposition('attachment; filename="' . $common_name . '.mobileconfig"');
        return $c->render(data => $mobileconfig);
    }

    my $conf = get_user_client_conf($c, $common_name);
    $c->res->headers->content_type('application/x-openvpn-profile');
    $c->res->headers->content_disposition('attachment; filename="' . $common_name . '.ovpn"');
    return $c->render(data => $conf);
} ## end sub do_download

#    return a localized string with literal newlines turned into <br>
sub ovr_txt {
    my ($c, $txt) = @_;
    $txt //= '';
    $txt =~ s/\\n/<br>/g;
    $txt =~ s/\n/<br>/g;
    return Mojo::ByteStream->new($txt);
} ## end sub ovr_txt

#    return a phpki openvpn helper bound to the routed directories
sub get_phpki {
    return esmith::PHPKI::OpenVPN->new(pub_dir => $pubdir, priv_dir => $privdir);
} ## end sub get_phpki

#    return the rules associated with a specific user
sub get_user_clients {
    my ($user) = @_;
    my @clients;
    my @rules = $rdb->get_all_by_prop(type => 'rule');
    for my $rule (@rules) {
        my $rule_user = $rule->prop('user') || 'admin';
        if ($rule_user eq $user) {
            push @clients, {
                cn         => $rule->key,
                comment    => $rule->prop('comment') || '',
                ip         => $rule->prop('ip') || '',
                tlsMode    => get_current_tls_mode(),
                phpkiCert  => $rule->prop('phpkiCert') || '',
            };
        }
    }
    return \@clients;
} ## end sub get_user_clients

#    return the current TLS mode (tls-auth or tls-crypt)
sub get_current_tls_mode {
    my $mode = $cdb->get_prop('openvpn-routed', 'tlsMode') || 'tls-auth';
    return $mode eq 'tls-crypt' ? 'tls-crypt' : 'tls-auth';
} ## end sub get_current_tls_mode

#    return the requested openvpn-routed configuration property
sub get_prop {
    my ($prop, $default) = @_;
    return $cdb->get_prop('openvpn-routed', $prop) || $default;
} ## end sub get_prop

#    return the current HMAC algorithm, SHA256 as suggested default
sub get_current_hmac {
    return get_prop('HMAC', 'SHA256');
} ## end sub get_current_hmac

#    return the current cipher, AES-256-GCM as suggested default
sub get_current_cipher {
    return get_prop('Cipher', 'AES-256-GCM');
} ## end sub get_current_cipher

#    resolve the phpki certificate entry for a rule: the rule's phpkiCert
#    property first, then a certificate matching the rule common name.
#    Returns ($phpki, $entry) or an empty list when nothing is resolvable.
sub resolve_rule_cert_entry {
    my ($common_name) = @_;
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
    my ($c, $common_name) = @_;
    my $rec = $rdb->get($common_name);
    return "Rule not found: $common_name\n" unless $rec;

    #    a user can only display the configuration of their own rules
    my $rule_user = $rec->prop('user') || 'admin';
    return "Rule not found: $common_name\n"
        unless ($rule_user eq $c->session->{username});

    my $tls_mode = get_current_tls_mode();
    my ($phpki, $entry) = resolve_rule_cert_entry($common_name);

    if ($entry) {
        my $cert_path = $phpki->_resolve_cert_path($entry);
        my $key_path  = $phpki->_resolve_key_path($entry);

        if ($cert_path && $key_path) {
            return build_client_conf(_slurp($cert_path), _slurp($key_path), $tls_mode);
        }
    }
    return build_client_conf(undef, undef, $tls_mode);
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

    my $ca_pem  = read_pem('cacert.pem');
    my $crt_pem = _slurp($cert_path);
    my $key_pem = _slurp($key_path);
    return undef unless ($ca_pem && $crt_pem && $key_pem);

    my $tls_mode = get_current_tls_mode();
    my $ta_pem   = read_pem('takey.pem');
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

#    return a client configuration file, optionally embedding a user
#    certificate and private key (full configuration for a known user)
sub build_client_conf {
    my ($user_cert, $user_key, $tls_mode) = @_;
    my $proto    = get_prop('Protocol', 'udp');
    $proto       = 'tcp-client' if ($proto eq 'tcp');
    my $port     = ($proto eq 'udp' ? (get_prop('UDPPort', '1194')) : (get_prop('TCPPort', '1194')));
    my $cipher   = get_current_cipher();
    my $hmac     = get_current_hmac();
    my $compress = get_prop('Compression', 'disabled');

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
    $fic .= read_pem('cacert.pem') . "\n";
    $fic .= "</ca>\n";

    if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem")) {
        $fic .= "\n# Shared TLS key\n";
        if ($tls_mode eq 'tls-crypt') {
            $fic .= "<tls-crypt>\n";
            $fic .= read_pem('takey.pem') . "\n";
            $fic .= "</tls-crypt>\n";
        }
        else {
            $fic .= "<tls-auth>\n";
            $fic .= read_pem('takey.pem') . "\n";
            $fic .= "</tls-auth>\n";
        }
    } ## end if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"))
    return $fic;
} ## end sub build_client_conf

#    return the content of a pem file
sub read_pem {
    my ($pem) = @_;
    my $dir = '';
    if (($pem eq 'cacert.pem') || ($pem eq 'cert.pem') || ($pem eq 'dh.pem')) {
        $dir = $pubdir;
    }
    else {
        $dir = $privdir;
    }
    my $ret = '';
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

1;
