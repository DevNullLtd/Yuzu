/* yuzu-estate.js -- device containment (quarantine) controls on /hardware.
 *
 * One delegated click listener (capture phase) over `[data-act]` controls rendered by the
 * containment fragments and the hardware list. No inline handlers, no markup sinks: every
 * string is set with textContent; ids and keys are encodeURIComponent-ed into paths.
 * Depends on window.YuzuDialog (yuzu-dialog.js).
 *
 *   data-act="row-containment"  list row link: stop the row's own click handler so the
 *                               anchor opens the Containment lens, not the plain record.
 *   data-act="quarantine"       two steps: form (reason, whitelist) then a danger confirm
 *                               that performs POST /api/v1/quarantine.
 *   data-act="release"          danger confirm that performs DELETE /api/v1/quarantine/{id}.
 *   data-act="stored-data-remove"  typed hostname (agent id when none) then a danger confirm
 *                               that performs DELETE /api/v1/sle/agents/{id}.
 */
(function () {
  'use strict';

  var D = window.YuzuDialog;
  var WHITELIST_TOKEN = /^[0-9A-Fa-f.:]{1,45}$/;

  function enc(s) { return encodeURIComponent(s); }

  function failMessage(res) {
    if (res.status === 0) return res.message || 'The request may not have applied.';
    if (res.status >= 500) {
      var cid = res.data && res.data.error && res.data.error.correlation_id;
      return 'The server could not complete this request.' + (cid ? ' Reference: ' + cid : '');
    }
    return res.message || 'The request was refused.';
  }

  function refresh(agent) {
    if (!window.htmx) { location.reload(); return; }
    var path = '/fragments/hardware/ci/containment?id=' + enc(agent);
    if (document.getElementById('hw-containment'))
      window.htmx.ajax('GET', path, { target: '#hw-containment', swap: 'outerHTML' });
    if (document.getElementById('hw-quarantine-banner'))
      window.htmx.ajax('GET', path + '&banner=1', { target: '#hw-quarantine-banner', swap: 'outerHTML' });
  }

  function validateWhitelist(v) {
    var raw = (v.whitelist || '').trim();
    if (!raw) return null;
    var parts = raw.split(',');
    for (var i = 0; i < parts.length; i++) {
      if (!WHITELIST_TOKEN.test(parts[i].trim()))
        return 'Use comma-separated IPv4 or IPv6 addresses only (no ranges, no host names).';
    }
    return null;
  }

  function quarantine(btn) {
    var agent = btn.getAttribute('data-agent') || '';
    var host = btn.getAttribute('data-host') || agent;
    var online = btn.getAttribute('data-online');
    D.form({
      title: 'Quarantine ' + host,
      body: 'Say why this device is being contained. The reason is stored with the record.',
      fields: [
        { name: 'reason', label: 'Reason', type: 'textarea', maxlength: 1024, rows: 3, required: true },
        { name: 'whitelist', label: 'Allowed addresses (optional)', type: 'text', maxlength: 512,
          hint: 'Comma-separated IPv4 or IPv6 addresses (no ranges, no host names). The agent adds its ' +
                'configured server address on its own; on a dual-stack host, with a pinned route, or ' +
                'after a server address change, add the server explicitly. A device that cannot reach ' +
                'the server needs out-of-band recovery. See security-hardening.md, "The whitelist (read ' +
                'this before quarantining a dual-stack host)".' }
      ],
      submitLabel: 'Continue',
      validate: validateWhitelist
    }).then(function (v) {
      if (!v) return null;
      var body = [
        host + ' will be cut off from the network except the addresses you list, the Yuzu server, ' +
          "DHCP and the device's DNS resolvers.",
        'Instructions sent from Yuzu to this device are withheld until it is released.'
      ];
      if (online === '0')
        body.push('This device is offline. The quarantine is recorded now and applied when it next connects.');
      return D.form({
        title: 'Quarantine ' + host + '?',
        body: body,
        fields: [],
        danger: true,
        submitLabel: 'Quarantine device',
        submit: function () {
          return D.request('POST', '/api/v1/quarantine', {
            json: { agent_id: agent, reason: v.reason.trim(), whitelist: (v.whitelist || '').trim() }
          }).then(function (res) { return res.ok ? null : failMessage(res); });
        }
      }).then(function (done) { if (done) refresh(agent); });
    }).catch(function () { /* a dialog was already open; the click is ignored */ });
  }

  function release(btn) {
    var agent = btn.getAttribute('data-agent') || '';
    var host = btn.getAttribute('data-host') || agent;
    D.form({
      title: 'Release ' + host + ' from quarantine?',
      body: [
        "This lifts the device's firewall rules. The quarantine record ends when the device confirms, " +
          'and instructions stay withheld until then.',
        'If the device is offline, the release is applied when it next connects.'
      ],
      fields: [],
      danger: true,
      submitLabel: 'Release device',
      submit: function () {
        return D.request('DELETE', '/api/v1/quarantine/' + enc(agent))
          .then(function (res) { return res.ok ? null : failMessage(res); });
      }
    }).then(function (done) { if (done) refresh(agent); })
      .catch(function () { /* a dialog was already open */ });
  }

  // Stored data. The result slot lives in the panel fragment (#hw-stored-data-result).
  function slot() {
    var r = document.getElementById('hw-stored-data-result');
    if (r) r.textContent = '';
    return r;
  }

  function banner(r, text, bad) {
    if (!r) return null;
    var d = document.createElement('div');
    d.className = 'gp-banner' + (bad ? ' hw-degrade' : '');
    d.textContent = text;
    r.appendChild(d);
    return d;
  }

  function showStores(r, stores) {
    if (!r || !stores || typeof stores !== 'object') return;
    var ul = document.createElement('ul');
    Object.keys(stores).forEach(function (k) {
      var li = document.createElement('li');
      li.textContent = k + ': ' + String(stores[k]);
      ul.appendChild(li);
    });
    r.appendChild(ul);
  }

  function removeStoredData(btn) {
    var agent = btn.getAttribute('data-agent') || '';
    var host = btn.getAttribute('data-host') || '';
    var expected = btn.getAttribute('data-confirm') || agent;
    var label = host || agent;
    D.form({
      title: 'Remove stored data for ' + label,
      body: [
        'Type ' + expected + ' to confirm. This is compared exactly, including case.',
        'Agent id: ' + agent
      ],
      fields: [
        { name: 'typed', label: 'Type ' + expected + ' to confirm', type: 'text', required: true,
          autocomplete: 'off' }
      ],
      submitLabel: 'Continue',
      validate: function (v) {
        return (v.typed || '') === expected ? null : 'The text does not match ' + expected + '.';
      }
    }).then(function (v) {
      if (!v) return null;
      return D.form({
        title: 'Remove stored data for ' + label + '?',
        body: [
          'This erases the device from twelve stores: inventory, installed software, device ' +
            'configuration, application performance, detected licences, application usage, the ' +
            'endpoint presence row, fleet certificates, Guardian compliance results, protection state, the declared OS support-end date and management-group ' +
            'memberships. ' +
            'Guardian event history and DEX observations are kept until retention expires (30 ' +
            'days by default). It cannot be undone.',
          'It does not unenrol the device; a connected agent will report again, but Guardian ' +
            'compliance results return when the agent next reports a rule result (after a ' +
            'state change, a restart or a rule push), and when the agent next registers the server tries to add it back to the ' +
            'All Devices group only (best effort), not the other management groups it was in. Stop the agent first: a device that is ' +
            'still connected stays outside every group until it registers again and is added back to the All Devices group. Tags, custom properties, quarantine ' +
            'records and property schemas are not removed.'
        ],
        fields: [],
        danger: true,
        submitLabel: 'Remove stored data',
        submit: function () {
          var r = slot();
          return D.request('DELETE', '/api/v1/sle/agents/' + enc(agent)).then(function (res) {
            if (res.ok && !res.auditFailed) { location.assign('/hardware'); return null; }
            if (res.ok) {
              banner(r, 'The stored data was erased, but the outcome audit entry could not be ' +
                        'written. Record this erasure manually.', true);
              return null;
            }
            var err = res.data && res.data.error;
            var stores = err && err.details && err.details.stores;
            if (res.status === 500 && stores) {
              banner(r, 'Removal was incomplete. Re-issue to retry the failures (the cascade is ' +
                        'idempotent).', true);
              showStores(r, stores);
              return null;
            }
            if (res.auditFailed) {
              banner(r, 'The audit entry could not be written, so nothing was erased.', true);
              return null;
            }
            return failMessage(res);
          });
        }
      });
    }).catch(function () { /* a dialog was already open */ });
  }

  document.addEventListener('click', function (e) {
    var t = e.target && e.target.closest ? e.target.closest('[data-act]') : null;
    if (!t) return;
    var act = t.getAttribute('data-act');
    if (act === 'row-containment') {
      e.stopPropagation();
      return;
    }
    if (act === 'quarantine' || act === 'release' || act === 'stored-data-remove') {
      e.preventDefault();
      if (!D) return;
      if (act === 'quarantine') quarantine(t);
      else if (act === 'release') release(t);
      else removeStoredData(t);
    }
  }, true);
})();
