'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';

var callStatus = rpc.declare({
	object: 'luci.pqpn',
	method: 'status',
	expect: {}
});

var callServiceAction = rpc.declare({
	object: 'luci.pqpn',
	method: 'service_action',
	params: [ 'action', 'target' ],
	expect: {}
});

var callSessionKick = rpc.declare({
	object: 'luci.pqpn',
	method: 'session_kick',
	params: [ 'session_id' ],
	expect: {}
});

var callApplyPreset = rpc.declare({
	object: 'luci.pqpn',
	method: 'apply_preset',
	params: [ 'preset' ],
	expect: {}
});

function formatBytes(n) {
	n = Number(n || 0);
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
	if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MiB';
	return (n / 1073741824).toFixed(2) + ' GiB';
}

function formatDuration(secs) {
	secs = Number(secs || 0);
	var d = Math.floor(secs / 86400);
	var h = Math.floor((secs % 86400) / 3600);
	var m = Math.floor((secs % 3600) / 60);
	var s = secs % 60;
	if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
	if (h > 0) return h + 'h ' + m + 'm ' + s + 's';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

function badge(ok, onText, offText) {
	return E('span', {
		'class': 'label ' + (ok ? 'success' : 'important'),
		'style': 'padding: 2px 8px; border-radius: 3px; font-weight: bold;'
	}, ok ? onText : offText);
}

return view.extend({
	handleService: function(action, target) {
		return callServiceAction(action, target || 'all').then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Action "%s" on "%s" completed.').format(action, target || 'all')), 'info');
			} else {
				ui.addNotification(null, E('p', _('Action failed: %s').format((res && res.error) || 'unknown')), 'error');
			}
		});
	},

	handleKick: function(sessionId) {
		return callSessionKick(sessionId).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Disconnected session %s.').format(sessionId.slice(0, 12))), 'info');
			} else {
				ui.addNotification(null, E('p', _('Failed to kick session: %s').format((res && res.error) || 'unknown')), 'error');
			}
		});
	},

	handlePreset: function(preset) {
		return callApplyPreset(preset).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Applied preset "%s".').format(preset)), 'info');
			} else {
				ui.addNotification(null, E('p', _('Failed to apply preset: %s').format((res && res.error) || 'unknown')), 'error');
			}
		});
	},

	renderActionButtons: function(target) {
		return E('span', {}, [
			E('button', {
				'class': 'btn cbi-button cbi-button-apply',
				'click': ui.createHandlerFn(this, 'handleService', 'start', target)
			}, _('Start')),
			' ',
			E('button', {
				'class': 'btn cbi-button cbi-button-reset',
				'click': ui.createHandlerFn(this, 'handleService', 'restart', target)
			}, _('Restart')),
			' ',
			E('button', {
				'class': 'btn cbi-button cbi-button-negative',
				'click': ui.createHandlerFn(this, 'handleService', 'stop', target)
			}, _('Stop'))
		]);
	},

	renderBody: function(data) {
		var self = this;
		var stats = data.stats || null;
		var sessions = Array.isArray(data.sessions) ? data.sessions : [];
		var clients = Array.isArray(data.clients) ? data.clients : [];

		var gwTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '25%' }, _('Status')),
				E('td', { 'class': 'td left' }, [
					badge(data.gateway_running, _('Running'), _('Stopped')),
					' ',
					E('span', { 'style': 'margin-left:8px;color:#666;' },
						data.gateway_ifname ? '(' + data.gateway_ifname + ')' : '')
				])
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Gateway Peer ID')),
				E('td', { 'class': 'td left' },
					E('code', {}, data.gateway_peer_id || _('(not initialized)')))
			]),
			E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left' }, _('Controls')),
				E('td', { 'class': 'td left' }, this.renderActionButtons('gateway'))
			])
		]);

		var blocks = [
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Gateway')),
				gwTable
			])
		];

		var clientRows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Profile')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th' }, _('Remote Server')),
				E('th', { 'class': 'th' }, _('Mode / Interface')),
				E('th', { 'class': 'th' }, _('Client Peer ID')),
				E('th', { 'class': 'th right' }, _('Controls'))
			])
		];

		if (clients.length === 0) {
			clientRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td', 'colspan': '6' }, E('em', {}, _('No client profiles configured.')))
			]));
		} else {
			clients.forEach(function(c) {
				clientRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, c.name)),
					E('td', { 'class': 'td' }, badge(c.running, _('Running'), _('Stopped'))),
					E('td', { 'class': 'td' }, c.server || '-'),
					E('td', { 'class': 'td' }, c.mode === 'proxy' ? 'proxy' : (c.ifname || 'pqpn0')),
					E('td', { 'class': 'td' }, E('code', {}, c.peer_id ? c.peer_id.slice(0, 16) + '…' : _('(not initialized)'))),
					E('td', { 'class': 'td right' }, self.renderActionButtons('client:' + c.name))
				]));
			});
		}

		blocks.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Client Profiles')),
			E('table', { 'class': 'table' }, clientRows)
		]));

		if (stats) {
			blocks.push(E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Gateway Statistics')),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left', 'width': '25%' }, _('Uptime')),
						E('td', { 'class': 'td left' }, formatDuration(stats.uptime_secs))
					]),
					E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left' }, _('Active Sessions')),
						E('td', { 'class': 'td left' }, String(stats.active_sessions || 0))
					]),
					E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left' }, _('IP Pool Leases')),
						E('td', { 'class': 'td left' }, (stats.active_leases || 0) + ' / ' + (stats.pool_capacity || 0))
					]),
					E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left' }, _('Traffic (RX / TX)')),
						E('td', { 'class': 'td left' },
							formatBytes(stats.rx_bytes) + ' (' + (stats.rx_packets || 0) + ' pkts) / ' +
							formatBytes(stats.tx_bytes) + ' (' + (stats.tx_packets || 0) + ' pkts)')
					]),
					E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td left' }, _('Handshakes / Rekeys')),
						E('td', { 'class': 'td left' },
							(stats.handshakes_ok || 0) + ' ok, ' +
							(stats.handshakes_failed || 0) + ' failed, ' +
							(stats.rekeys || 0) + ' rekeys')
					])
				])
			]));
		}

		var sessionRows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Session')),
				E('th', { 'class': 'th' }, _('Peer ID')),
				E('th', { 'class': 'th' }, _('Virtual IPv4')),
				E('th', { 'class': 'th' }, _('Epoch')),
				E('th', { 'class': 'th' }, _('Uptime')),
				E('th', { 'class': 'th right' }, _('Actions'))
			])
		];

		if (sessions.length === 0) {
			sessionRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td', 'colspan': '6' }, E('em', {}, _('No active sessions.')))
			]));
		} else {
			sessions.forEach(function(s) {
				var peerCell = s.label
					? [ E('strong', {}, s.label), ' ', E('code', {}, '(' + (s.peer_id || '').slice(0, 12) + '…)') ]
					: [ E('code', {}, (s.peer_id || '').slice(0, 16) + '…') ];
				sessionRows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('code', {}, (s.session_id || '').slice(0, 12) + '…')),
					E('td', { 'class': 'td' }, peerCell),
					E('td', { 'class': 'td' }, s.assigned_ipv4 || '-'),
					E('td', { 'class': 'td' }, String(s.epoch || 0)),
					E('td', { 'class': 'td' }, formatDuration(s.connected_secs)),
					E('td', { 'class': 'td right' },
						E('button', {
							'class': 'btn cbi-button cbi-button-negative',
							'click': ui.createHandlerFn(self, 'handleKick', s.session_id)
						}, _('Kick'))
					)
				]));
			});
		}

		blocks.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Quick Router Presets')),
			E('p', {}, _('Configure firewall masquerading and PQPN role defaults in one click:')),
			E('div', { 'style': 'display:flex; gap:8px; flex-wrap:wrap;' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, 'handlePreset', 'home_gateway')
				}, _('Home Gateway (WAN Port + Masq)')),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, 'handlePreset', 'site_to_site_client')
				}, _('Site-to-Site Client (No NAT / Preserve LAN IPs)')),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(this, 'handlePreset', 'exit_node_client')
				}, _('Exit-Node Client (Default Route + Masq)'))
			])
		]));

		blocks.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Active Gateway Sessions')),
			E('table', { 'class': 'table' }, sessionRows)
		]));

		return E('div', {}, blocks);
	},

	load: function() {
		return callStatus();
	},

	render: function(initial) {
		var self = this;
		var container = E('div', {}, [
			E('h2', {}, _('PQPN Post-Quantum VPN')),
			E('div', { 'id': 'pqpn-status-body' }, this.renderBody(initial))
		]);

		poll.add(function() {
			return callStatus().then(function(data) {
				var el = document.getElementById('pqpn-status-body');
				if (el) dom.content(el, self.renderBody(data));
			});
		}, 5);

		return container;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
