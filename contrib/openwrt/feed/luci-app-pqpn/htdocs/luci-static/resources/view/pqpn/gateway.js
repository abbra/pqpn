'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';

var callInitGateway = rpc.declare({
	object: 'luci.pqpn',
	method: 'init_gateway',
	expect: {}
});

return view.extend({
	load: function() {
		return uci.load('pqpn');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('pqpn', _('PQPN Gateway'),
			_('Run a post-quantum HTTPS/2 VPN gateway on this router so remote devices can reach your home LAN securely.'));

		s = m.section(form.NamedSection, 'gateway', 'gateway', _('Gateway Settings'));
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('Enable Gateway'));
		o.rmempty = false;

		o = s.option(form.Value, 'listen', _('Listen Address'),
			_('Local address and TCP port to bind (e.g. 0.0.0.0:8444 or 0.0.0.0:443).'));
		o.default = '0.0.0.0:8444';
		o.rmempty = false;

		o = s.option(form.Value, 'hostname', _('Gateway Hostname / SNI'),
			_('Used in the self-signed TLS certificate and client invites.'));
		o.default = 'home.vpn.local';
		o.rmempty = false;

		o = s.option(form.Value, 'public_endpoint', _('Public Endpoint (optional)'),
			_('External host:port or DDNS name embedded in client invites (e.g. vpn.example.com:8444).'));
		o.placeholder = 'vpn.example.com:8444';
		o.optional = true;

		o = s.option(form.Flag, 'open_wan_port', _('Open WAN Firewall Port'),
			_('Automatically allow inbound TCP traffic on the gateway port from the wan zone.'));
		o.default = '1';

		o = s.option(form.Value, 'tun_ifname', _('TUN Interface'));
		o.default = 'pqpn-gw0';
		o.rmempty = false;

		o = s.option(form.Value, 'subnet', _('Virtual IPv4 Pool'));
		o.datatype = 'cidr4';
		o.default = '10.100.0.0/24';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'push_route', _('Pushed Routes'),
			_('Subnets advertised to connected clients (include your home LAN subnet, e.g. 192.168.1.0/24, or 0.0.0.0/0 for full tunnel).'));
		o.datatype = 'cidr4';

		o = s.option(form.DynamicList, 'dns', _('Pushed DNS Servers'));
		o.datatype = 'ipaddr';

		o = s.option(form.Value, 'mtu', _('MTU'));
		o.datatype = 'range(576, 9000)';
		o.default = '1400';

		o = s.option(form.Button, '_init_keys', _('Gateway Identity Keys'));
		o.inputtitle = _('Initialize / Verify Keys');
		o.inputstyle = 'action';
		o.onclick = function() {
			return callInitGateway().then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p', _('Gateway Peer ID: %s').format(res.peer_id)), 'info');
				} else {
					ui.addNotification(null, E('p', _('Failed to initialize gateway keys.')), 'error');
				}
			});
		};

		return m.render();
	}
});
