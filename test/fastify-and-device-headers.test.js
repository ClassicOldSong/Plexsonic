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
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';
import { updatePlexPlaybackStatus } from '../src/plex.js';
import { createFixture } from './helpers/server.js';

test('server initializes without Fastify FSTDEP023 deprecation warning', async (t) => {
  const warnings = [];
  const onWarning = (warning) => warnings.push(warning);
  process.on('warning', onWarning);
  t.after(() => process.off('warning', onWarning));

  const { app, params } = await createFixture(t, (_, response) => response.writeHead(404).end());
  const resp = await app.inject(`/rest/ping?${new URLSearchParams(params)}`);
  assert.equal(resp.json()['subsonic-response'].status, 'ok');
  assert.equal(
    warnings.some((w) => w?.code === 'FSTDEP023'),
    false,
    `Unexpected FSTDEP023 warning: ${warnings.map((w) => `${w.code}:${w.message}`).join(', ')}`,
  );
});

test('updatePlexPlaybackStatus sends X-Plex-Device and X-Plex-Platform headers', async (t) => {
  let receivedHeaders = null;
  const server = createServer((req, res) => {
    receivedHeaders = req.headers;
    res.writeHead(200).end('');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections();
    server.close(resolve);
  }));

  await updatePlexPlaybackStatus({
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    plexToken: 'token',
    itemId: '1',
    clientName: 'Yoin',
    product: 'Yoin',
    clientIdentifier: 'cid-1',
  });

  assert.equal(receivedHeaders['x-plex-product'], 'Yoin');
  assert.equal(receivedHeaders['x-plex-device'], 'Yoin');
  assert.equal(receivedHeaders['x-plex-device-name'], 'Yoin');
  assert.equal(receivedHeaders['x-plex-platform'], 'Subsonic');
});
