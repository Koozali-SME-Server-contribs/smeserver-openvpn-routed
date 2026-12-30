package SrvMngr::Controller::Openvpnroutedvpn;

#----------------------------------------------------------------------
# heading     : Current User
# description : VPN Client Profiles (OpenVPN routed)
# navigation  : 6000 6500
# menu        : U
#
# routes : start
# name : openvpnroutedvpn,  method : get,  url : /openvpnroutedvpn,        ctlact : openvpnroutedvpn#main
# name : openvpnroutedvpnc, method : get,  url : /openvpnroutedvpn/config, ctlact : openvpnroutedvpn#do_config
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

    my %udatas = ();
    $udatas{'trt'} = 'UCNF';
    $udatas{'user'} = $c->session->{username};
    $udatas{'common_name'} = $common_name;
    $udatas{'user_conf'} = get_user_client_conf($c, $common_name);
    $udatas{'phpki_available'} = $phpki_available;

    $c->stash(title => $c->l('ovr_USER_PANEL_TITLE'), udatas => \%udatas);
    $c->render(template => 'openvpnrouteduser');
} ## end sub do_config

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

    my $tls_mode   = get_current_tls_mode();
    my $phpki_cert = $rec->prop('phpkiCert') || '';

    if ($phpki_available && $phpki_cert) {
        my $phpki = get_phpki();
        my $entry = $phpki->get_last_valid_user_entry($phpki_cert);

        if ($entry) {
            my $cert_path = $phpki->_resolve_cert_path($entry);
            my $key_path  = $phpki->_resolve_key_path($entry);

            if ($cert_path && $key_path) {
                return build_client_conf(_slurp($cert_path), _slurp($key_path), $tls_mode);
            }
        }
    }
    return build_client_conf(undef, undef, $tls_mode);
} ## end sub get_user_client_conf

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

    $fic .= "client\n";
    $fic .= "rport $port\n";
    $fic .= "proto $proto\n";
    $fic .= "dev tun\n";
    $fic .= "nobind\n";
    $fic .= "remote " . $cdb->get('SystemName')->value . "." . $cdb->get('DomainName')->value . "\n\n";
    $fic .= "tls-client\n";
    if ($tls_mode eq 'tls-crypt') {
        $fic .= "tls-crypt takey.pem\n"
            if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"));
    }
    else {
        $fic .= "tls-auth takey.pem 1\n"
            if ((-e "$privdir/takey.pem") && (!-z "$privdir/takey.pem"));
    }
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
