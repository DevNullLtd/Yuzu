/* Integrations page controller: the "Outbound connections" panel.
 *
 * Server HTML arrives only through htmx swaps of the server-rendered fragment. This file never
 * assigns server text as markup, never evals, and writes every message with textContent.
 *
 * Every action is a call to an existing REST route through YuzuDialog.request, so the route's own
 * permission, MFA step-up, same-site check and audit apply; the panel has no write route of its
 * own. The dialog module owns the step-up prompt, the audit-failed flag and the network-error
 * sentence. A session that cannot satisfy the step-up prompt (a SAML session) is refused by the
 * server with its own sentence, which the dialog or the result note shows.
 *
 * One delegated click listener (the fragment is swapped, so no per-node listeners). An action
 * whose outcome is left open (no answer, 404, 409, a server error) is reported as such and the
 * list is refreshed once; the request is never sent a second time.
 *
 * Every path built from a data-* value is checked against the charset its route accepts and then
 * percent-encoded with encodeURIComponent.
 */
(function () {
  'use strict';

  var CONNECTIONS = '/api/v1/outbound/connections/';
  var REQUESTS = '/api/v1/outbound/requests/';
  var CONN_ID = /^[0-9]{1,18}$/;
  var REQ_ID = /^[0-9A-Za-z-]{1,64}$/;
  var ATTEMPT = /^[0-9]{1,9}$/;
  var MAX_TEXT_BYTES = 256;
  var AUDIT_FAILED = 'The change was made, but its audit record could not be saved.';
  var NO_DIALOG = 'The dialog helper did not load, so no action can be taken here. Reload the page.';
  var inFlight = false;

  function seg(v) { return encodeURIComponent(v); }
  function byteLength(s) { return new TextEncoder().encode(s).length; }

  // The result note lives in the static page shell, so a message survives the fragment swap.
  function say(text, ok) {
    var box = document.querySelector('[data-ob-result]');
    if (!box) { return; }
    box.textContent = text;
    box.classList.toggle('warn', !ok);
    box.hidden = false;
  }

  function refresh() {
    if (window.htmx && document.body) { window.htmx.trigger(document.body, 'refreshOutbound'); }
  }

  // A reply that leaves the outcome open: no answer (0), already changed or gone (404, 409), or a
  // server error that may have followed the write. The list then refreshes once, never retries;
  // any other refusal changed nothing and needs no refresh.
  function outcomeOpen(status) { return status === 0 || status === 404 || status === 409 || status >= 500; }

  function failureText(r) {
    var text = r.message || ('The request failed (HTTP ' + r.status + ').');
    if (outcomeOpen(r.status)) {
      text += ' The outcome is not certain; the list below was refreshed. Check it before trying again.';
    }
    return text;
  }

  // Reports a final answer of a request that is not inside a dialog.
  function finish(r, doneText) {
    if (r.ok) {
      say(doneText + (r.auditFailed ? ' ' + AUDIT_FAILED : '') + (r.warning ? ' ' + r.warning : ''), !r.auditFailed);
      refresh();
      return;
    }
    say(failureText(r), false);
    if (outcomeOpen(r.status)) { refresh(); }
  }

  function dialogs() {
    var D = window.YuzuDialog;
    if (!D) { say(NO_DIALOG, false); return null; }
    return D;
  }

  // ---- pause and resume ----

  function pauseResume(btn, action) {
    var D = dialogs();
    if (!D) { return; }
    var id = btn.getAttribute('data-id') || '';
    var slug = btn.getAttribute('data-slug') || 'this connection';
    if (!CONN_ID.test(id)) { say('That connection id is not valid.', false); return; }
    var pausing = action === 'pause';
    var path = CONNECTIONS + seg(id) + (pausing ? '/pause' : '/resume');
    D.confirm({
      title: (pausing ? 'Pause ' : 'Resume ') + slug + '?',
      body: pausing
        ? ['Nothing is sent through this connection while it is paused. Queued requests stay queued until you resume it.',
           'New requests for it are refused while it is paused.']
        : ['Requests queued for this connection are sent again.'],
      confirmLabel: pausing ? 'Pause' : 'Resume',
      danger: pausing
    }).then(function (yes) {
      if (!yes) { return null; }
      if (inFlight) { say('An action is already in progress.', false); return null; }
      inFlight = true;
      return D.request('POST', path).then(function (r) {
        inFlight = false;
        finish(r, (pausing ? 'Paused ' : 'Resumed ') + slug + '.');
      });
    }, function () { /* another dialog is open: do nothing */ });
  }

  // ---- resolve ----

  var ACTION_NAMES = { delivered: 'delivered', send_again: 'sent again', abandon: 'abandoned' };

  function resolveFields() {
    return [
      { name: 'action', label: 'What happened to it', type: 'select', required: true, options: [
        { value: '', label: 'Choose one' },
        { value: 'delivered', label: 'Delivered: the vendor applied it' },
        { value: 'send_again', label: 'Send again: the vendor did not apply it' },
        { value: 'abandon', label: 'Abandon: do not send it' }] },
      { name: 'external_ref', label: 'Vendor reference (delivered only, optional)', type: 'text', maxlength: MAX_TEXT_BYTES },
      { name: 'duplicate', label: 'Send again can create a duplicate. I accept the risk of a duplicate', type: 'select', options: [
        { value: 'no', label: 'No' },
        { value: 'yes', label: 'Yes, I accept the risk' }],
        hint: 'Used only with Send again.' },
      { name: 'note', label: 'Note (optional)', type: 'textarea', maxlength: MAX_TEXT_BYTES }
    ];
  }

  function resolveValidate(v) {
    var ref = v.external_ref.trim();
    if (ref && v.action !== 'delivered') { return 'A vendor reference goes with Delivered only.'; }
    if (v.action === 'send_again' && v.duplicate !== 'yes') {
      return 'Send again needs you to accept the risk of a duplicate.';
    }
    if (byteLength(ref) > MAX_TEXT_BYTES || byteLength(v.note.trim()) > MAX_TEXT_BYTES) {
      return 'The reference and the note may each be at most 256 bytes.';
    }
    return null;
  }

  function resolveBody(v, attempt) {
    var body = { action: v.action, expected_attempt_no: attempt };
    var ref = v.external_ref.trim();
    var note = v.note.trim();
    if (v.action === 'delivered' && ref) { body.external_ref = ref; }
    if (v.action === 'send_again') { body.confirm_duplicate_risk = true; }
    if (note) { body.note = note; }
    return body;
  }

  function resolve(btn) {
    var D = dialogs();
    if (!D) { return; }
    var id = btn.getAttribute('data-id') || '';
    var attemptText = btn.getAttribute('data-attempt') || '';
    if (!REQ_ID.test(id) || !ATTEMPT.test(attemptText) || parseInt(attemptText, 10) < 1) {
      say('That request cannot be resolved from here.', false);
      return;
    }
    var attempt = parseInt(attemptText, 10);
    var path = REQUESTS + seg(id) + '/resolve';
    var result = null;
    D.form({
      title: 'Resolve request',
      body: [
        'Request ' + id + ' was sent and Yuzu cannot tell whether the vendor applied it. Check the vendor first. Yuzu cannot verify your answer.',
        'Delivered records that the vendor applied it. Send again queues it for another attempt and can create a duplicate. Abandon ends it without sending.'
      ],
      note: 'The screen shows attempt ' + attempt + '. If the request has moved on since this page loaded, the server refuses the change.',
      fields: resolveFields(),
      submitLabel: 'Resolve',
      validate: resolveValidate,
      submit: function (v) {
        if (inFlight) { return 'An action is already in progress.'; }
        inFlight = true;
        return D.request('POST', path, { json: resolveBody(v, attempt) }).then(function (r) {
          inFlight = false;
          if (!r.ok) {
            if (outcomeOpen(r.status)) { refresh(); }
            return failureText(r);
          }
          result = { r: r, action: v.action };
          return null;
        });
      }
    }).then(function (v) {
      var done = result;
      result = null;
      if (v === null || !done) { return; }
      var state = done.r.data && done.r.data.data && typeof done.r.data.data.state === 'string' ? done.r.data.data.state : '';
      finish(done.r, 'Request ' + id + ' settled as ' + ACTION_NAMES[done.action] + (state ? ' (now ' + state + ')' : '') + '.');
    }, function () { /* another dialog is open: do nothing */ });
  }

  // ---- one delegated listener ----

  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (!t || !t.closest) { return; }
    if (t.closest('[data-ob-refresh]')) { refresh(); return; }
    var btn = t.closest('[data-ob-action]');
    if (!btn) { return; }
    var action = btn.getAttribute('data-ob-action');
    if (action === 'pause' || action === 'resume') { pauseResume(btn, action); }
    else if (action === 'resolve') { resolve(btn); }
  });
})();
