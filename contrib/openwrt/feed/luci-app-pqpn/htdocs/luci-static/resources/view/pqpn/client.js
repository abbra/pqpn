'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';

var callInitClient = rpc.declare({
	object: 'luci.pqpn',
	method: 'init_client',
	params: [ 'section' ],
	expect: {}
});

var callClientJoin = rpc.declare({
	object: 'luci.pqpn',
	method: 'client_join',
	params: [ 'name', 'invite_url' ],
	expect: {}
});

return view.extend({
	load: function() {
		return uci.load('pqpn');
	},

	render: function() {
		var m, s, o;

		var joinNameInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': 'client',
			'placeholder': 'profile_name'
		});
		var joinUrlInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'pqpn://join?...',
			'style': 'width: 100%; font-family: monospace;'
		});

		var joinSection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Join Gateway via One-Time Invite (pqpn://)')),
			E('p', {}, _('Paste an invite URL generated on a PQPN gateway to automatically generate keys, redeem the invite, create the client profile, and connect.')),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Profile Name')),
				E('div', { 'class': 'cbi-value-field' }, joinNameInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Invite URL')),
				E('div', { 'class': 'cbi-value-field' }, joinUrlInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, ''),
				E('div', { 'class': 'cbi-value-field' },
					E('button', {
						'class': 'btn cbi-button cbi-button-add',
						'click': function() {
							var name = (joinNameInput.value || '').trim();
							var url = (joinUrlInput.value || '').trim();
							if (!name || !url) {
								ui.addNotification(null, E('p', _('Profile Name and Invite URL are required.')), 'error');
								return;
							}
							callClientJoin(name, url).then(function(res) {
								if (res && res.ok) {
									ui.addNotification(null, E('p', _('Joined %s as profile "%s" (Peer ID: %s).').format(res.server, res.name, res.peer_id)), 'info');
									window.location.reload();
								} else {
									ui.addNotification(null, E('p', _('Join failed: %s').format((res && res.error) || 'unknown')), 'error');
								}
							});
						}
					}, _('Join Gateway'))
				)
			])
		]);

		m = new form.Map('pqpn', _('PQPN Client Profiles'),
			_('Configure one or more PQPN client connections from this router to remote PQPN gateways.'));

		s = m.section(form.GridSection, 'client', _('Client Profiles'));
		s.addremove = true;
		s.anonymous = false;
		s.nodescriptions = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Value, 'server', _('Remote Gateway (host:port)'));
		o.placeholder = 'vpn.example.com:8444';

		o = s.option(form.DynamicList, 'fallback_server', _('Fallback Gateways (optional)'),
			_('Additional host:port endpoints sharing the same Gateway Peer ID, tried in order if the primary is unreachable.'));
		o.modalonly = true;
		o.optional = true;

		o = s.option(form.Value, 'sni', _('TLS SNI (optional)'));
		o.modalonly = true;
		o.optional = true;

		o = s.option(form.Value, 'server_peer_id', _('Gateway Peer ID'));
		o.placeholder = '64-character hex Peer ID';
		o.modalonly = true;

		o = s.option(form.TextValue, 'ca_cert_pem', _('CA Certificate PEM (optional)'),
			_('Paste the gateway PEM certificate here for self-signed gateways; it is written to ca.pem automatically.'));
		o.rows = 6;
		o.monospace = true;
		o.modalonly = true;
		o.optional = true;

		o = s.option(form.Value, 'ca_cert', _('CA Certificate Path (optional)'),
			_('Filesystem path to a PEM CA/cert file (used when CA Certificate PEM above is empty).'));
		o.modalonly = true;
		o.optional = true;

		o = s.option(form.ListValue, 'suite', _('Post-Quantum Suite'));
		o.value('768', 'ML-KEM-768 / ML-DSA-65 (NIST Cat 3)');
		o.value('1024', 'ML-KEM-1024 / ML-DSA-87 (NIST Cat 5)');
		o.default = '768';
		o.modalonly = true;

		o = s.option(form.ListValue, 'mode', _('Dataplane Mode'));
		o.value('tun', 'L3 TUN');
		o.value('proxy', 'SOCKS5 / CONNECT Proxy');
		o.default = 'tun';

		o = s.option(form.Value, 'ifname', _('TUN Interface'));
		o.depends('mode', 'tun');
		o.default = 'pqpn0';

		o = s.option(form.Value, 'shards', _('Parallel Tunnel Shards'));
		o.depends('mode', 'tun');
		o.datatype = 'range(1, 16)';
		o.default = '2';
		o.modalonly = true;

		o = s.option(form.Flag, 'on_demand', _('Connect On Demand'));
		o.depends('mode', 'tun');
		o.default = '0';
		o.modalonly = true;

		o = s.option(form.Flag, 'exit_node', _('Use as Exit Node (Default Route)'),
			_('Route all internet traffic through this gateway (pins a /32 bypass route to the gateway IP automatically).'));
		o.default = '0';
		o.modalonly = true;

		o = s.option(form.Value, 'proxy_listen', _('Proxy Listen Address'));
		o.depends('mode', 'proxy');
		o.default = '127.0.0.1:1080';
		o.modalonly = true;

		o = s.option(form.DynamicList, 'route', _('Additional Routes'),
			_('Extra remote CIDRs to route through the tunnel.'));
		o.datatype = 'cidr4';
		o.modalonly = true;

		o = s.option(form.Button, '_init_client', _('Client Identity Key'));
		o.inputtitle = _('Generate / Show Client Peer ID');
		o.inputstyle = 'action';
		o.modalonly = true;
		o.onclick = function(ev, section_id) {
			return callInitClient(section_id).then(function(res) {
				if (res && res.ok) {
					ui.addNotification(null, E('p', _('Profile "%s" Peer ID: %s').format(res.section, res.peer_id)), 'info');
				} else {
					ui.addNotification(null, E('p', _('Failed to initialize client key: %s').format((res && res.error) || 'unknown')), 'error');
				}
			});
		};

		return m.render().then(function(mapEl) {
			return E('div', {}, [ joinSection, mapEl ]);
		});
	}
});
