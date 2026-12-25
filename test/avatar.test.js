/* Copyright Yukino Song, SudoMaker Ltd.
 *
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 * 	http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import { createTokenCipher } from '../src/token-crypto.js';
import { createFixture } from './helpers/server.js';

test('getAvatar proxies the linked Plex user avatar, caches lookup, and omits X-Plex-Token on CDN fetch', async (t) => {
  const { app, params } = await createFixture(t, (_, response) => response.writeHead(404).end());
  const cipher = createTokenCipher({ fallbackSeed: app.config.sessionSecret });
  app.repo.upsertPlexLink({ accountId: 'test', encryptedToken: cipher.encrypt('plex-user-token') });

  const calls = [];
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({ url: target, headers: init.headers || {} });
    if (target === 'https://plex.tv/api/v2/user') {
      assert.equal(init.headers['X-Plex-Token'], 'plex-user-token');
      return new Response(JSON.stringify({
        id: 42,
        username: 'plexuser',
        thumb: 'https://cdn.example.com/avatar.png',
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (target === 'https://cdn.example.com/avatar.png') {
      assert.equal(init.headers?.['X-Plex-Token'], undefined);
      return new Response('png-bytes', { status: 200, headers: { 'content-type': 'image/png' } });
    }
    return new Response('not found', { status: 404 });
  };

  // First call hits plex.tv/api/v2/user + avatar CDN.
  const first = await app.inject(`/rest/getAvatar?${new URLSearchParams({ ...params, username: 'tester' })}`);
  assert.equal(first.statusCode, 200);
  assert.equal(first.headers['content-type'], 'image/png');
  assert.equal(first.body, 'png-bytes');
  assert.equal(calls.filter((c) => c.url === 'https://plex.tv/api/v2/user').length, 1);

  // Second call reuses cached avatar URL without re-querying plex.tv.
  const second = await app.inject(`/rest/getAvatar?${new URLSearchParams(params)}`);
  assert.equal(second.statusCode, 200);
  assert.equal(second.body, 'png-bytes');
  assert.equal(calls.filter((c) => c.url === 'https://plex.tv/api/v2/user').length, 1);

  // Requesting another user's avatar returns Subsonic error 70.
  const other = await app.inject(`/rest/getAvatar?${new URLSearchParams({ ...params, username: 'someoneelse' })}`);
  assert.equal(other.json()['subsonic-response'].error.code, 70);
});

test('getAvatar returns Subsonic error 70 when Plex account is not linked', async (t) => {
  const { app, params } = await createFixture(t, (_, response) => response.writeHead(404).end());
  const resp = await app.inject(`/rest/getAvatar?${new URLSearchParams(params)}`);
  assert.equal(resp.json()['subsonic-response'].error.code, 70);
});
