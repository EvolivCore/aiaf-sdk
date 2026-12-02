/**
 * /.well-known/aiaf-relying-party from aidr() (AIAF 6.5): off unless switched on, generated from
 * what the middleware enforces, and never a call to anyone.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { RELYING_PARTY_PATH, aidr, relyingPartyDocument } from '../index.mjs';

const ISSUER = 'https://registry.example';
const calls = [];
const offline = async (url) => { calls.push(String(url)); return new Response('{}', { status: 503 }); };

function request(middleware, method = 'GET', path = RELYING_PARTY_PATH) {
  const req = { method, originalUrl: path, headers: { host: 'shop.example' } };
  const res = { statusCode: 200, headers: {}, body: null, ended: false,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    end(body) { this.ended = true; this.body = body ?? null; } };
  let passed = false;
  middleware(req, res, () => { passed = true; });
  return { passed, res };
}

function site(options = {}) {
  return aidr({ issuer: ISSUER, publicOrigin: 'https://shop.example', fetch: offline, ...options });
}

describe('the relying-party policy document', () => {
  it('is off by default: the path is the application\'s own', () => {
    const middleware = site();
    const { passed, res } = request(middleware);
    assert.equal(passed, true);
    assert.equal(res.ended, false);
    assert.equal(relyingPartyDocument({ issuer: ISSUER }), null);
    middleware.close();
  });

  it('states what the middleware enforces when switched on', () => {
    const middleware = site({ publishPolicy: true, minOal: 1, minAgal: 1, policyContact: 'mailto:security@shop.example' });
    const { passed, res } = request(middleware);
    assert.equal(passed, false);
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['content-type'], 'application/json');
    assert.equal(res.headers['cache-control'], 'public, max-age=3600');
    assert.deepEqual(JSON.parse(res.body), { aiaf_relying_party: 1, registries: [ISSUER],
      minimum_assurance: { agal: 1, oal: 1 }, contact: 'mailto:security@shop.example' });
    const head = request(middleware, 'HEAD');
    assert.equal(head.res.statusCode, 200);
    assert.equal(head.res.body, null);
    middleware.close();
  });

  it('publishing is not consent to be listed; listing is a second switch', () => {
    assert.equal('directory_listing' in relyingPartyDocument({ issuer: ISSUER, publishPolicy: true }), false);
    assert.deepEqual(relyingPartyDocument({ issuer: `${ISSUER}/`, publishPolicy: true, listInDirectory: true, minKal: 2 }),
      { aiaf_relying_party: 1, registries: [ISSUER], minimum_assurance: { kal: 2 }, directory_listing: [ISSUER] });
  });

  it('answers only GET and HEAD on the exact path', () => {
    const middleware = site({ publishPolicy: true });
    assert.equal(request(middleware, 'POST').passed, true);
    assert.equal(request(middleware, 'GET', `${RELYING_PARTY_PATH}/x`).passed, true);
    assert.equal(request(middleware, 'GET', `/a${RELYING_PARTY_PATH}`).passed, true);
    assert.equal(request(middleware, 'GET', `${RELYING_PARTY_PATH}?x=1`).passed, false);
    middleware.close();
  });

  it('a wrong setting is an error at start, not a wrong document', () => {
    assert.throws(() => site({ listInDirectory: true }), /publishPolicy/);
    assert.throws(() => site({ publishPolicy: true, policyContact: 'security@shop.example' }), /policyContact/);
    assert.throws(() => site({ publishPolicy: true, policyContact: 'javascript:alert(1)' }), /policyContact/);
    assert.throws(() => site({ publishPolicy: true, policyContact: 'mailto:a b@shop.example' }), /policyContact/);
  });

  it('serving it contacts nobody beyond the trust sync every verifier already does', async () => {
    const middleware = site({ publishPolicy: true, listInDirectory: true });
    await middleware.ready.catch(() => {});
    const before = calls.length;
    for (let i = 0; i < 5; i += 1) request(middleware);
    assert.equal(calls.length, before);
    assert.ok(calls.every((url) => url.startsWith(`${ISSUER}/.well-known/`) || url.startsWith(`${ISSUER}/v1/revocations`)));
    middleware.close();
  });
});
