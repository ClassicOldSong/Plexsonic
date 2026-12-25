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

const artist = { type: 'artist', ratingKey: '100', title: 'Test Artist' };
const album = { type: 'album', ratingKey: '10', title: 'Test Album', parentRatingKey: '100', parentTitle: 'Test Artist' };
const track = {
  type: 'track',
  ratingKey: '1',
  title: 'Test Track',
  parentRatingKey: '10',
  parentTitle: 'Test Album',
  grandparentRatingKey: '100',
  grandparentTitle: 'Test Artist',
  duration: 180000,
  Media: [{ container: 'mp3', Part: [{ key: '/library/parts/1/file.mp3' }] }],
};

test('getOpenSubsonicExtensions advertises formPost v1 in JSON and XML and accepts POST', async (t) => {
  const { app } = await createFixture(t, (_, response) => response.writeHead(404).end());

  const jsonResp = await app.inject({
    method: 'POST',
    url: '/rest/getOpenSubsonicExtensions',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'f=json',
  });
  assert.equal(jsonResp.statusCode, 200);
  const exts = jsonResp.json()['subsonic-response'].openSubsonicExtensions;
  const formPost = exts.find((ext) => ext.name === 'formPost');
  assert.deepEqual(formPost, { name: 'formPost', versions: [1] });

  const xmlResp = await app.inject('/rest/getOpenSubsonicExtensions?f=xml');
  assert.equal(xmlResp.statusCode, 200);
  assert.match(xmlResp.body, /<openSubsonicExtension name="formPost" versions="1"\/>/);
});

test('formPost accepts form-urlencoded POST bodies in getTopSongs, getArtist, and getAlbum', async (t) => {
  const { app, params } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/library/metadata/10') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [album] } }));
      return;
    }
    if (url.pathname === '/library/metadata/10/children') {
      response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [track] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [artist] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100/children') {
      response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [album] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100/allLeaves') {
      response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [track] } }));
      return;
    }
    if (url.pathname === '/library/sections') {
      response.end(JSON.stringify({ MediaContainer: { Directory: [{ key: '1', type: 'artist' }] } }));
      return;
    }
    if (url.pathname === '/library/sections/1/all') {
      const type = url.searchParams.get('type');
      const items = type === '8' ? [artist] : type === '9' ? [album] : [track];
      response.end(JSON.stringify({ MediaContainer: { totalSize: items.length, Metadata: items } }));
      return;
    }
    if (url.pathname === '/playlists') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [] } }));
      return;
    }
    response.writeHead(404).end();
  });

  const cases = [
    ['ping', {}],
    ['getAlbum', { id: '10' }],
    ['getArtist', { id: '100' }],
    ['getTopSongs', { artist: 'Test Artist', count: '1' }],
    ['getPlaylists', {}],
    ['getPlayQueue', {}],
  ];
  for (const [endpoint, extra] of cases) {
    const resp = await app.inject({
      method: 'POST',
      url: `/rest/${endpoint}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ ...params, ...extra }).toString(),
    });
    assert.equal(resp.statusCode, 200, `${endpoint} HTTP status`);
    assert.equal(resp.json()['subsonic-response'].status, 'ok', `${endpoint} Subsonic status`);
  }
});
