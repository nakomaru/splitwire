'use strict';
'require view';
'require form';
'require fs';
'require uci';
'require network';
'require poll';

const colors = { up: 'green', connecting: 'darkorange', failed: 'red' };

function bytes(n) {
	return '%.1mB'.format(n || 0);
}

// Reads the running service's tunnels, by name.
function states() {
	return fs.exec('/usr/sbin/splitwired', ['status', '-json']).then(answer => {
		const byName = {};
		JSON.parse(answer.stdout || '[]').forEach(t => { byName[t.Name] = t; });
		return byName;
	}).catch(() => ({}));
}

function describe(t) {
	if (!t)
		return E('em', {}, _('Off'));
	const parts = [E('span', { style: 'color:' + colors[t.State] }, _(t.State))];
	if (t.State == 'up')
		(t.Peers || []).forEach(p => parts.push(E('small', {}, ' ' + _('%s received, %s sent').format(bytes(p.RxBytes), bytes(p.TxBytes)))));
	else if (t.Error)
		parts.push(E('br'), E('small', {}, t.Error));
	return E('span', {}, parts);
}

function file(name) {
	return '/etc/splitwire/' + name + '.conf';
}

return view.extend({
	load() {
		return Promise.all([uci.load('splitwire'), network.getHostHints(), states()]);
	},

	render([, hints, first]) {
		const m = new form.Map('splitwire', _('SplitWire'),
			_('Tunnels for every device of the network, or for some of them. Any number run at once.'));
		let s, o;

		s = m.section(form.NamedSection, 'main', 'splitwire');
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'kill_switch', _('Kill switch'),
			_('While a tunnel is for every device, blocks traffic that no tunnel carries.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'allow_lan', _('Allow private addresses'),
			_('Lets devices reach private addresses outside the tunnels, such as those of a modem.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'direct', _('Always direct'),
			_('Address ranges, addresses and host names that never go through a tunnel for every device.'));

		o = s.option(form.DynamicList, 'interface', _('Local interfaces'),
			_('Connections that arrive through any other one, such as port forwards, are answered outside the tunnels.'));
		o.default = ['br-lan'];

		s = m.section(form.GridSection, 'tunnel', _('Tunnels'));
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;
		s.modaltitle = name => _('Tunnel') + ' ' + name;
		const remove = s.handleRemove;
		s.handleRemove = function(name, ev) {
			return fs.remove(file(name)).catch(() => {}).then(() => remove.call(this, name, ev));
		};

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.editable = true;
		o.rmempty = false;

		o = s.option(form.DummyValue, '_state', _('State'));
		o.modalonly = false;
		o.textvalue = name => E('span', { 'data-splitwire': name }, describe(first[name]));

		o = s.option(form.ListValue, 'mode', _('For'));
		o.value('everyone', _('Every device'));
		o.value('include', _('Only these devices'));
		o.value('exclude', _('Every device but these'));
		o.default = 'everyone';
		o.rmempty = false;

		o = s.option(form.DynamicList, 'device', _('Devices'),
			_('A hardware address, an address or a name; * stands for any part.'));
		o.depends('mode', 'include');
		o.depends('mode', 'exclude');
		o.rmempty = false;
		hints.getMACHints().forEach(([mac, name]) => o.value(mac.toLowerCase(), name ? '%s (%s)'.format(name, mac.toLowerCase()) : mac.toLowerCase()));

		o = s.option(form.TextValue, '_text', _('Configuration'),
			_('A WireGuard or AmneziaWG configuration, or a vless:// link. It holds secrets, so keep it to yourself.'));
		o.modalonly = true;
		o.rows = 14;
		o.monospace = true;
		o.wrap = 'off';
		o.rmempty = false;
		o.cfgvalue = name => fs.read(file(name)).catch(() => '');
		o.load = o.cfgvalue;
		o.write = (name, value) => fs.write(file(name), value.trim().replace(/\r\n/g, '\n') + '\n', 0o600).then(() => {
			// The service rereads its files when the settings change.
			uci.set('splitwire', name, 'edited', String(Date.now()));
		});
		o.remove = () => {};

		poll.add(() => states().then(now => {
			document.querySelectorAll('[data-splitwire]').forEach(e =>
				e.replaceChildren(describe(now[e.getAttribute('data-splitwire')])));
		}), 5);

		return m.render();
	}
});
