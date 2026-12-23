'use strict';
'require view';
'require rpc';
'require ui';
'require uci';

var callDevices = rpc.declare({
	object: 'luci.pqpn',
	method: 'lan_devices',
	expect: { devices: [] }
});

var callSet = rpc.declare({
	object: 'luci.pqpn',
	method: 'lan_route_set',
	params: [ 'mac', 'ip', 'name', 'client' ],
	expect: {}
});

return view.extend({
	load: function() {
		return Promise.all([ callDevices(), uci.load('pqpn') ]);
	},

	render: function(data) {
		var devices = data[0];
		var clients = uci.sections('pqpn', 'client').map(function(s) { return s['.name']; });

		var rows = devices.map(function(d) {
			var select = E('select', { 'class': 'cbi-input-select' },
				[ E('option', { 'value': '' }, _('Direct (not through PQPN)')) ].concat(
					clients.map(function(c) {
						return E('option', { 'value': c, 'selected': c === d.client }, c);
					})));
			select.addEventListener('change', function() {
				callSet(d.mac, d.ip, d.name, select.value).then(function(r) {
					if (r && r.ok)
						ui.addNotification(null, E('p', _('Saved. Rules are applied within seconds.')), 'info');
					else
						ui.addNotification(null, E('p', (r && r.error) || _('Failed')), 'error');
				});
			});
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, d.name && d.name !== '*' ? d.name : '-'),
				E('td', { 'class': 'td' }, d.ip),
				E('td', { 'class': 'td' }, E('code', {}, d.mac)),
				E('td', { 'class': 'td' }, select)
			]);
		});

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('LAN Devices')),
			E('p', { 'class': 'cbi-map-descr' }, _('Choose which devices on this network go through a PQPN client connection. Devices are matched by MAC address, so a new DHCP lease follows them. If the chosen connection is down, the device has no internet access instead of falling back to the normal WAN. Traffic to the local network is not affected. Tunnel-mode client profiles only.')),
			clients.length ? E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Name')),
					E('th', { 'class': 'th' }, _('IP')),
					E('th', { 'class': 'th' }, _('MAC')),
					E('th', { 'class': 'th' }, _('Route through'))
				])
			].concat(rows)) : E('p', {}, _('Create a client connection first (Client tab).'))
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
