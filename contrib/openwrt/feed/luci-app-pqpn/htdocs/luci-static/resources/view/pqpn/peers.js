'use strict';
'require view';
'require rpc';
'require ui';
'require dom';
'require pqpn.qrcode as qrcode';

var callPeersList = rpc.declare({
	object: 'luci.pqpn',
	method: 'peers_list',
	expect: { peers: [] }
});

var callPeerAdd = rpc.declare({
	object: 'luci.pqpn',
	method: 'peer_add',
	params: [ 'peer_id', 'name' ],
	expect: {}
});

var callPeerRemove = rpc.declare({
	object: 'luci.pqpn',
	method: 'peer_remove',
	params: [ 'peer_id' ],
	expect: {}
});

var callInviteCreate = rpc.declare({
	object: 'luci.pqpn',
	method: 'invite_create',
	params: [ 'name', 'ttl' ],
	expect: {}
});

return view.extend({
	refreshPeers: function() {
		var self = this;
		return callPeersList().then(function(peers) {
			var tbody = document.getElementById('pqpn-peers-tbody');
			if (!tbody) return;
			var rows = [];
			if (!peers || peers.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', 'colspan': '4' }, E('em', {}, _('No authorized peers yet.')))
				]));
			} else {
				peers.forEach(function(p) {
					rows.push(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, p.name || '-'),
						E('td', { 'class': 'td' }, E('code', {}, p.peer_id)),
						E('td', { 'class': 'td' }, p.source || 'authorized'),
						E('td', { 'class': 'td right' },
							E('button', {
								'class': 'btn cbi-button cbi-button-negative',
								'click': function() {
									callPeerRemove(p.peer_id).then(function(res) {
										if (res && res.ok) {
											ui.addNotification(null, E('p', _('Peer revoked.')), 'info');
											self.refreshPeers();
										} else {
											ui.addNotification(null, E('p', _('Revoke failed: %s').format((res && res.error) || 'unknown')), 'error');
										}
									});
								}
							}, _('Revoke'))
						)
					]));
				});
			}
			dom.content(tbody, rows);
		});
	},

	load: function() {
		return callPeersList();
	},

	render: function(peers) {
		var self = this;
		var inviteName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': 'phone', 'placeholder': 'device-name' });
		var inviteTtl = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '60', 'min': '1', 'max': '10080', 'style': 'width: 90px;' });
		var inviteResult = E('div', { 'style': 'margin-top: 10px;' });

		var peerIdInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '64-character hex Peer ID', 'style': 'width: 420px;' });
		var peerNameInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'laptop' });

		var viewNode = E('div', {}, [
			E('h2', {}, _('Peers & One-Time Invites')),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Mint One-Time Invite')),
				E('p', {}, _('Create a single-use pqpn:// invite URL for the PQPN Android app or CLI (pqpn join).')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Device Label')),
					E('div', { 'class': 'cbi-value-field' }, inviteName)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Validity (minutes)')),
					E('div', { 'class': 'cbi-value-field' }, inviteTtl)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' }, [
						E('button', {
							'class': 'btn cbi-button cbi-button-add',
							'click': function() {
								var name = (inviteName.value || '').trim();
								var ttl = parseInt(inviteTtl.value, 10) || 60;
								callInviteCreate(name, ttl).then(function(res) {
									if (res && res.ok && res.url) {
										var urlInput = E('input', {
											'type': 'text',
											'readonly': 'readonly',
											'class': 'cbi-input-text',
											'style': 'flex:1; font-family: monospace;',
											'value': res.url
										});
										var copyBtn = E('button', {
											'class': 'btn cbi-button cbi-button-action',
											'click': function() {
												urlInput.select();
												if (navigator.clipboard && navigator.clipboard.writeText) {
													navigator.clipboard.writeText(res.url);
												} else {
													document.execCommand('copy');
												}
												ui.addNotification(null, E('p', _('Invite URL copied.')), 'info');
											}
										}, _('Copy URL'));
										var items = [
											E('p', { 'style': 'margin-bottom:4px;' }, _('One-time invite URL (expires in %d min):').format(ttl)),
											E('div', { 'style': 'display:flex; gap:8px; align-items:center;' }, [ urlInput, copyBtn ]),
											E('div', { 'style': 'margin-top:10px;' }, [
												E('img', {
													'src': qrcode.toSvgDataUri(res.url),
													'width': '220',
													'height': '220',
													'alt': 'Invite QR Code',
													'style': 'background:#fff; padding:4px; border-radius:4px;'
												})
											])
										];
										dom.content(inviteResult, items);
										urlInput.select();
									} else {
										ui.addNotification(null, E('p', _('Invite failed: %s').format((res && res.error) || 'unknown')), 'error');
									}
								});
							}
						}, _('Generate Invite'))
					])
				]),
				inviteResult
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Authorize Peer Manually')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Peer ID (SHA-256 hex)')),
					E('div', { 'class': 'cbi-value-field' }, peerIdInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Label')),
					E('div', { 'class': 'cbi-value-field' }, peerNameInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' },
						E('button', {
							'class': 'btn cbi-button cbi-button-apply',
							'click': function() {
								var pid = (peerIdInput.value || '').trim();
								var label = (peerNameInput.value || '').trim();
								callPeerAdd(pid, label).then(function(res) {
									if (res && res.ok) {
										peerIdInput.value = '';
										peerNameInput.value = '';
										ui.addNotification(null, E('p', _('Peer authorized.')), 'info');
										self.refreshPeers();
									} else {
										ui.addNotification(null, E('p', _('Failed: %s').format((res && res.error) || 'unknown')), 'error');
									}
								});
							}
						}, _('Authorize Peer'))
					)
				])
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Authorized Peers')),
				E('table', { 'class': 'table' }, [
					E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('Label')),
						E('th', { 'class': 'th' }, _('Peer ID')),
						E('th', { 'class': 'th' }, _('Source')),
						E('th', { 'class': 'th right' }, _('Actions'))
					])),
					E('tbody', { 'id': 'pqpn-peers-tbody' })
				])
			])
		]);

		setTimeout(function() { self.refreshPeers(); }, 0);
		return viewNode;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
