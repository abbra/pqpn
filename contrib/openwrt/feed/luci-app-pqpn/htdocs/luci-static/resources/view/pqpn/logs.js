'use strict';
'require view';
'require rpc';
'require poll';
'require dom';

var callLogs = rpc.declare({
	object: 'luci.pqpn',
	method: 'logs',
	params: [ 'lines' ],
	expect: {}
});

return view.extend({
	currentLines: 200,

	load: function() {
		return callLogs(this.currentLines);
	},

	refreshLogs: function() {
		return callLogs(this.currentLines).then(function(res) {
			var pre = document.getElementById('pqpn-log-output');
			if (pre) {
				pre.textContent = (res && res.log) ? res.log : _('(no PQPN log entries yet)');
				pre.scrollTop = pre.scrollHeight;
			}
		});
	},

	render: function(initial) {
		var self = this;
		var select = E('select', {
			'class': 'cbi-input-select',
			'style': 'width: auto;',
			'change': function(ev) {
				self.currentLines = parseInt(ev.target.value, 10) || 200;
				self.refreshLogs();
			}
		}, [
			E('option', { 'value': '50' }, _('Last 50 lines')),
			E('option', { 'value': '200', 'selected': 'selected' }, _('Last 200 lines')),
			E('option', { 'value': '500' }, _('Last 500 lines'))
		]);

		var pre = E('pre', {
			'id': 'pqpn-log-output',
			'style': 'max-height: 520px; overflow: auto; background: #1e1e1e; color: #dcdcdc; padding: 12px; border-radius: 4px; font-size: 12px; line-height: 1.4;'
		}, (initial && initial.log) ? initial.log : _('(no PQPN log entries yet)'));

		poll.add(function() {
			return self.refreshLogs();
		}, 5);

		return E('div', {}, [
			E('h2', {}, _('PQPN Service Logs')),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'style': 'display:flex; gap:8px; align-items:center; margin-bottom:10px;' }, [
					select,
					E('button', {
						'class': 'btn cbi-button cbi-button-action',
						'click': function() { self.refreshLogs(); }
					}, _('Refresh'))
				]),
				pre
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
