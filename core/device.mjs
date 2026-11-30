// KO1 - is a module a genuine Encedo device, and of which tier? One answer for the ceremony, the
// module screen and the record check, in one of two ways:
//
//   Encedo (default)  attest.encedo.com/v1/device/validate: the token and the device certificate
//                     against the certificate path, the registry of issued certificates and the
//                     revocation lists. The token and the certificate go to Encedo.
//   privacy mode      the device certificate is checked here, up to the pinned Encedo root
//                     (Attest#verifyDevice), and against the Encedo revocation lists (core/x509.mjs).
//                     Only the CA certificates and the CRLs are fetched, from pki.encedo.com, the same
//                     files for everyone; attest.encedo.com is not asked, nothing about the module leaves. Not checked: Encedo's register of issued
//                     certificates. `revocation` says whether the lists could be read.
//
// assurance: 'hard' (PPA, Custody CA) or 'soft' (EPA, EPA Custody CA).
import { crlCheck, encedoCas } from './x509.mjs';

// key -> {until, r}. Privacy mode: kept as long as the CRLs it was checked against (x509.mjs, the max-age
// pki.encedo.com gives). attest.encedo.com says nothing about it, so its answer is kept ENCEDO_TTL.
// The server keeps running: a module revoked later must not pass on an old answer.
const verdicts = new Map();
const ENCEDO_TTL = 10 * 60 * 1000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * @param {object} attestSvc  an Attest instance
 * @param {object} Attest     the SDK class (static verify)
 * @param {string} jwt        the module's attestation token (its header key is the device key)
 * @param {string} crt        the device certificate (base64 DER)
 * @returns {Promise<{status: 'valid'|'valid_unverified'|'invalid', assurance?: 'hard'|'soft', how: 'encedo'|'local',
 *          revocation?: 'checked'|'unchecked', why?: string, expired?: boolean, reason?: string}>}
 */
export async function checkDevice(attestSvc, Attest, jwt, crt, { privacy = false } = {}) {
  const key = `${privacy ? 'local' : 'encedo'}:${crt}`;
  const hit = verdicts.get(key);
  if (hit && Date.now() < hit.until) return hit.r;
  verdicts.delete(key);
  const { until, ...r } = privacy ? await local(attestSvc, Attest, jwt, crt) : { ...(await validate(attestSvc, jwt, crt)), how: 'encedo', until: Date.now() + ENCEDO_TTL };
  if (r.status === 'valid' && r.revocation !== 'unchecked') verdicts.set(key, { until, r });   // unread lists: try again next time
  if (verdicts.size > 1000) for (const [k, v] of verdicts) if (Date.now() >= v.until) verdicts.delete(k);
  return r;
}

async function local(attestSvc, Attest, jwt, crt) {
  const v = await Attest.verify(jwt);
  if (!v.point) return { status: 'invalid', how: 'local', reason: 'token' };
  const cas = await encedoCas();
  const d = await attestSvc.verifyDevice(v.point, crt, { cas });
  if (!d.ok) return { status: 'invalid', how: 'local', reason: d.reason };
  const c = await crlCheck(crt, cas);
  if (c.revoked) return { status: 'invalid', how: 'local', reason: c.who === d.chain[0] ? 'revoked' : `revoked: ${c.who}` };
  return { status: 'valid', how: 'local', assurance: d.chain.some((n) => /EPA/.test(n)) ? 'soft' : 'hard', chain: d.chain,
    revocation: c.checked ? 'checked' : 'unchecked', ...(c.checked ? { until: c.until } : { why: c.why }) };
}

/** The service limits requests per address (POST 1/s, burst 10): 429 is waited out. */
async function validate(attestSvc, jwt, crt) {
  for (let i = 0; ; i++) {
    try { return await attestSvc.validate(jwt, { crt }); } catch (e) {
      if (e?.status !== 429 || i >= 8) throw e;
      await sleep(1500 * (i + 1));
    }
  }
}
