// The one way the page gets a token: authorize(scopes, why). The first time, and whenever a scope
// can remove keys, it asks in a dialog; after that the SDK signs with what it remembered for this
// device boot (DEV-532: the session key of the boot, not the password) and the dialog stays shut.
//
// Two methods, one dialog: the password now, the phone (authorizeRemote) written and switched off
// until it is tried - PHONE is the switch.
import { h } from './ui.mjs';

export const PHONE = false;
const EXP = 900;                                 // s; the engine asks again right before each use
const ALWAYS_ASK = (scopes) => scopes.includes('keymgmt:del');

const READ = {
  'keymgmt:gen': 'make keys',
  'keymgmt:del': 'delete keys - any key of the module, not only these',
};
const readScope = (s) => READ[s] ?? (s.startsWith('keymgmt:use:') ? `use key ${s.slice(12, 20)}…` : s);

export function makeAuthorize(getHem, { onSignedIn, log, host } = {}) {
  let busy = Promise.resolve();
  return (scopes, why) => { const p = busy.then(() => ask(getHem(), scopes, why, { onSignedIn, log, host })); busy = p.catch(() => {}); return p; };
}

// The SDK hands out a cached token that covers the scopes (one token, several scopes: the seat's
// gen + use:session + use:pq serves the post-quantum round and the rounds too) for as long as it is
// valid, to the last second. One about to run out would fail the requests it is asked for: then the
// cache is dropped and a new token is issued from the remembered session key, without the dialog.
const MARGIN = 60;   // s
function nearEnd(hem, scopes) {
  const now = Date.now() / 1000;
  const covering = (hem.tokens ?? []).filter((t) => {
    const has = [].concat(t.scope).flatMap((x) => String(x).split(/[\s,]+/));
    return scopes.every((s) => has.includes(s));
  });
  return covering.length > 0 && covering.every((t) => t.exp - now < MARGIN);
}

async function ask(hem, scopes, why, { onSignedIn, log, host }) {
  if (nearEnd(hem, scopes)) hem.clearCache();
  if (!ALWAYS_ASK(scopes)) {
    try {
      const t = await hem.authorizePassword(null, scopes, { expSeconds: EXP });
      log?.(`signed in for ${scopes.join(' · ')}`);
      return t;
    } catch (e) {
      if (e?.code !== 'auth_password_required') throw e;
    }
  }
  return dialog(hem, scopes, why, { onSignedIn, log, host });
}

function dialog(hem, scopes, why, { onSignedIn, log, host }) {
  return new Promise((resolve, reject) => {
    let method = 'password', abort = null;
    const err = h('p.error', { role: 'alert', hidden: true });
    const pw = h('input', { type: 'password', autocomplete: 'current-password', id: 'ko-pw', required: true });
    const phoneNote = h('p.soft', { hidden: true }, 'Approve the request on the phone paired with this module.');
    const submit = h('button.button.wide', { type: 'submit' }, 'Unlock');
    const pwField = h('div.field', {}, h('label', { for: 'ko-pw' }, 'Password'), pw);
    const methods = h('div.method', {},
      h('button.button.small.plain', { type: 'button', 'aria-pressed': 'true', onclick: () => pick('password') }, 'Password'),
      h('button.button.small.plain', { type: 'button', 'aria-pressed': 'false', disabled: !PHONE, title: PHONE ? null : 'Comes in the next version', onclick: () => pick('phone') }, 'Ask my phone'));
    const pick = (m) => {
      method = m;
      for (const b of methods.children) b.setAttribute('aria-pressed', String(b.textContent.toLowerCase().includes(m === 'phone' ? 'phone' : 'password')));
      pwField.hidden = m !== 'password'; phoneNote.hidden = m !== 'phone';
      submit.textContent = m === 'phone' ? 'Send the request' : 'Unlock';
    };
    const close = () => veil.remove();
    const cancel = h('button.button.plain', { type: 'button', onclick: () => { abort?.abort(); close(); reject(Object.assign(new Error('The sign-in was cancelled.'), { code: 'cancelled' })); } }, 'Cancel');
    const form = h('form.card-body', {
      onsubmit: async (ev) => {
        ev.preventDefault();
        err.hidden = true; submit.disabled = true;
        try {
          let t;
          if (method === 'password') {
            t = await hem.authorizePassword(pw.value, scopes, { expSeconds: EXP });
            pw.value = '';
          } else {
            abort = new AbortController();
            submit.textContent = 'Waiting for the phone…';
            await hem.hemCheckin();
            t = await hem.authorizeRemote(scopes, { note: why.slice(0, 120), signal: abort.signal, pollTimeout: 120_000 });
          }
          close(); log?.(`signed in (${method}) for ${scopes.join(' · ')}`); onSignedIn?.(method); resolve(t);
        } catch (e) {
          submit.disabled = false; pick(method);
          err.textContent = e?.code === 'http_401' ? 'The module did not accept the password.'
            : e?.code === 'denied' ? 'The phone declined the request.'
            : e?.code === 'timeout' ? 'The phone did not answer in time.'
            : e?.code === 'network' ? 'The module did not answer. Check its address and that it accepts this site.'
            : `The module refused: ${e?.message ?? e}`;
          err.hidden = false;
        }
      },
    },
      h('div.stack-s', {}, h('p.eyebrow', {}, 'The module asks'), h('h1', {}, why), h('p.soft', {}, 'This page is asking for:')),
      h('div.scopes', {}, ...scopes.map((s) => h('code', { title: s }, readScope(s)))),
      methods, pwField, phoneNote, err,
      h('div.row', {}, submit, cancel));
    const veil = h('div.veil', { role: 'dialog', 'aria-modal': 'true' },
      h('div.card.asking.lifted', {}, h('div.card-head', {}, h('span', {}, 'SIGN IN'), h('span.v', {}, host?.() ?? '')), form));
    document.body.append(veil);
    pw.focus();
  });
}
