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
import { createFixture } from './helpers/server.js';

test('playlists expose composite coverArt, comment, and readonly for smart playlists', async (t) => {
  const { app, params } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/playlists') {
      response.end(JSON.stringify({
        MediaContainer: {
          Metadata: [
            {
              ratingKey: '20',
              title: 'All Music',
              smart: true,
              leafCount: 10,
              duration: 600000,
              composite: '/playlists/20/composite/12345',
              summary: 'All tracks in library.',
            },
            {
              ratingKey: '21',
              title: 'My Mix',
              smart: false,
              leafCount: 2,
              duration: 120000,
              thumb: '/library/metadata/1/thumb/1',
            },
            {
              ratingKey: '22',
              title: 'Empty Smart Playlist',
              smart: true,
              leafCount: 0,
              duration: 0,
            },
          ],
        },
      }));
      return;
    }
    if (url.pathname === '/playlists/20/composite/12345') {
      response.setHeader('content-type', 'image/jpeg');
      response.end('composite-bytes');
      return;
    }
    if (url.pathname === '/library/metadata/20') {
      response.end(JSON.stringify({
        MediaContainer: {
          Metadata: [{ ratingKey: '20', composite: '/playlists/20/composite/12345' }],
        },
      }));
      return;
    }
    response.writeHead(404).end();
  });

  const resp = await app.inject(`/rest/getPlaylists?${new URLSearchParams(params)}`);
  const playlists = resp.json()['subsonic-response'].playlists.playlist;

  assert.equal(playlists[0].coverArt, '/playlists/20/composite/12345');
  assert.equal(playlists[0].comment, 'All tracks in library.');
  assert.equal(playlists[0].readonly, true);

  assert.equal(playlists[1].coverArt, '/library/metadata/1/thumb/1');
  assert.equal('comment' in playlists[1], false);
  assert.equal(playlists[1].readonly, false);

  assert.equal('coverArt' in playlists[2], false);
  assert.equal(playlists[2].readonly, true);

  const byPath = await app.inject(`/rest/getCoverArt?${new URLSearchParams({ ...params, id: playlists[0].coverArt })}`);
  assert.equal(byPath.statusCode, 200);
  assert.equal(byPath.body, 'composite-bytes');

  const byId = await app.inject(`/rest/getCoverArt?${new URLSearchParams({ ...params, id: '20' })}`);
  assert.equal(byId.statusCode, 200);
  assert.equal(byId.body, 'composite-bytes');
});
