/**
 * The site's own statement that it verifies AIAF agents: /.well-known/aiaf-relying-party
 * (AIAF §6.5). Optional, and OFF unless the site switches it on (`publishPolicy: true`).
 *
 * It is generated from the options the middleware enforces, so the two cannot drift:
 *
 *   {"aiaf_relying_party":1,"registries":["https://api.evolivcore.com"],
 *    "minimum_assurance":{"oal":1},
 *    "contact":"mailto:security@shop.example",            // only with policyContact
 *    "directory_listing":["https://api.evolivcore.com"]}  // only with listInDirectory
 *
 * Serving it calls nobody. `directory_listing` is the site's consent to be named in that
 * registry's public list of verifying sites; the registry reads the file only after someone asks
 * it to (POST <issuer>/v1/sites {"domain": ...}) and takes the site off when the consent is gone.
 */

export const WELL_KNOWN_PATH = '/.well-known/aiaf-relying-party';
export const DOCUMENT_VERSION = 1;

/** The document for these options, or null when publishing is off. */
export function relyingPartyDocument({
  issuer, minAgal = 0, minOal = 0, minKal = 0,
  publishPolicy = false, policyContact = null, listInDirectory = false,
} = {}) {
  if (!publishPolicy) {
    if (listInDirectory) throw new Error('aidr(): listInDirectory needs publishPolicy: true');
    return null;
  }
  const registry = String(issuer).replace(/\/+$/, '');
  const document = { aiaf_relying_party: DOCUMENT_VERSION, registries: [registry] };
  const floors = {};
  for (const [name, level] of [['agal', minAgal], ['oal', minOal], ['kal', minKal]]) {
    if (level > 0) floors[name] = level;
  }
  if (Object.keys(floors).length) document.minimum_assurance = floors;
  if (policyContact) {
    if (typeof policyContact !== 'string' || !/^(mailto:|https:\/\/)\S+$/.test(policyContact) || policyContact.length > 320) {
      throw new Error('aidr(): policyContact must be a mailto: or https:// address');
    }
    document.contact = policyContact;
  }
  if (listInDirectory) document.directory_listing = [registry];
  return document;
}

/**
 * Answer the request if it is GET/HEAD for the published document. Returns true when it did.
 * `body` is the JSON string from relyingPartyDocument(), or null when publishing is off.
 */
export function servePolicyDocument(body, req, res, rawPath) {
  if (body === null || rawPath !== WELL_KNOWN_PATH || (req.method !== 'GET' && req.method !== 'HEAD')) return false;
  res.statusCode = 200;
  res.setHeader('content-type', 'application/json');
  res.setHeader('cache-control', 'public, max-age=3600');
  res.setHeader('content-length', String(Buffer.byteLength(body)));
  res.end(req.method === 'HEAD' ? undefined : body);
  return true;
}
