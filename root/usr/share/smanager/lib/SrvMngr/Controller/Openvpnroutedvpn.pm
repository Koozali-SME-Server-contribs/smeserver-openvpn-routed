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
use SrvMngr::Controller::Openvpnrouted;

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
    my $rec = $rdb->get($common_name);
    return $c->redirect_to('openvpnbridgevpn') unless $rec;
    my $owner= $rec->prop('user')||"admin";
    if ($owner ne $c->session->{username}) {
        # Optional: pass an error message via flash if your main template displays flash messages
        $c->flash(error => 'Unauthorized access');
        return $c->redirect_to('openvpnroutedvpn');
    }

    my %udatas = ();
    $udatas{'trt'} = 'UCNF';
    $udatas{'user'} = $c->session->{username};
    $udatas{'common_name'} = $common_name;
    $udatas{'user_conf'} = SrvMngr::Controller::Openvpnrouted::get_user_client_conf($common_name);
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
        my $mobileconfig = SrvMngr::Controller::Openvpnrouted::get_mobileconfig($c, $common_name);
        unless ($mobileconfig) {
            $c->flash(error => $c->l('ovr_NO_CLIENT_CERT'));
            return $c->redirect_to('/openvpnroutedvpn');
        }
        $c->res->headers->content_type('application/x-apple-aspen-config');
        $c->res->headers->content_disposition('attachment; filename="' . $common_name . '.mobileconfig"');
        return $c->render(data => $mobileconfig);
    }

    my $conf = SrvMngr::Controller::Openvpnrouted::get_user_client_conf($common_name);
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
                tlsMode    => SrvMngr::Controller::Openvpnrouted::get_current_tls_mode(),
                phpkiCert  => $rule->prop('phpkiCert') || '',
            };
        }
    }
    return \@clients;
} ## end sub get_user_clients

#    return the requested openvpn-routed configuration property
sub get_prop {
    my ($prop, $default) = @_;
    return $cdb->get_prop('openvpn-routed', $prop) || $default;
} ## end sub get_prop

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
