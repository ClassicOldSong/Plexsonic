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

const ARTIST_MBID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

function makeTrack(ratingKey, extra = {}) {
  return {
    type: 'track',
    ratingKey,
    title: `Track ${ratingKey}`,
    parentRatingKey: '10',
    parentTitle: 'Test Album',
    grandparentRatingKey: '100',
    grandparentTitle: 'Test Artist',
    duration: 180000,
    Media: [{ container: 'mp3', Part: [{ key: `/library/parts/${ratingKey}/file.mp3` }] }],
    ...extra,
  };
}

function makeArtist(ratingKey, extra = {}) {
  return { type: 'artist', ratingKey, title: `Artist ${ratingKey}`, ...extra };
}

test('getSimilarSongs prefers Plex Sonic nearest, then related hubs, then artist tracks', async (t) => {
  let mode = 'nearest';
  const { app, params } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/library/metadata/1') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeTrack('1')] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeArtist('100')] } }));
      return;
    }
    if (url.pathname === '/library/metadata/1/nearest') {
      if (mode === 'nearest') {
        response.end(JSON.stringify({
          MediaContainer: {
            Metadata: [makeTrack('1'), makeArtist('999'), makeTrack('22'), makeTrack('22'), makeTrack('11')],
          },
        }));
        return;
      }
      response.writeHead(404).end();
      return;
    }
    if (url.pathname === '/library/metadata/1/related') {
      if (mode === 'related') {
        response.end(JSON.stringify({
          MediaContainer: { Hub: [{ title: 'Similar Tracks', Metadata: [makeTrack('1'), makeTrack('33'), makeTrack('44')] }] },
        }));
        return;
      }
      response.writeHead(500).end();
      return;
    }
    if (url.pathname === '/library/metadata/100/nearest') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeArtist('200')] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100/related') {
      response.end(JSON.stringify({ MediaContainer: { Hub: [] } }));
      return;
    }
    if (url.pathname === '/library/metadata/100/allLeaves') {
      response.end(JSON.stringify({ MediaContainer: { totalSize: 2, Metadata: [makeTrack('1'), makeTrack('55')] } }));
      return;
    }
    response.writeHead(404).end();
  });

  const sonicResp = await app.inject(`/rest/getSimilarSongs?${new URLSearchParams({ ...params, id: '1', count: '5' })}`);
  assert.deepEqual(sonicResp.json()['subsonic-response'].similarSongs.song.map((s) => s.id), ['22', '11']);

  mode = 'related';
  const relatedResp = await app.inject(`/rest/getSimilarSongs?${new URLSearchParams({ ...params, id: '1', count: '5' })}`);
  assert.deepEqual(relatedResp.json()['subsonic-response'].similarSongs.song.map((s) => s.id), ['33', '44']);

  mode = 'fallback';
  const fallbackResp = await app.inject(`/rest/getSimilarSongs?${new URLSearchParams({ ...params, id: '1', count: '5' })}`);
  assert.deepEqual(fallbackResp.json()['subsonic-response'].similarSongs.song.map((s) => s.id), ['55']);

  const artistResp = await app.inject(`/rest/getSimilarSongs2?${new URLSearchParams({ ...params, id: '100', count: '5' })}`);
  assert.deepEqual(artistResp.json()['subsonic-response'].similarSongs2.song.map((s) => s.id).sort(), ['1', '55']);

  const missingResp = await app.inject(`/rest/getSimilarSongs?${new URLSearchParams({ ...params, id: '404' })}`);
  assert.equal(missingResp.json()['subsonic-response'].error.code, 70);
});

test('getArtistInfo and getArtistInfo2 return similarArtist in JSON/XML with cached albumCount fallback', async (t) => {
  let sonicAvailable = true;
  const { app, params, cacheKey } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/library/metadata/100') {
      response.end(JSON.stringify({
        MediaContainer: {
          Metadata: [makeArtist('100', { summary: 'Test Bio', Guid: [{ id: `mbid://${ARTIST_MBID}` }] })],
        },
      }));
      return;
    }
    if (url.pathname === '/library/metadata/100/nearest') {
      if (sonicAvailable) {
        response.end(JSON.stringify({
          MediaContainer: {
            Metadata: [makeArtist('100'), makeArtist('201', { title: 'Sonic Peer', childCount: 3 })],
          },
        }));
        return;
      }
      response.writeHead(404).end();
      return;
    }
    if (url.pathname === '/library/metadata/100/related') {
      response.end(JSON.stringify({
        MediaContainer: {
          Hub: [
            { title: 'Singles & EPs', Metadata: [{ type: 'album', ratingKey: '10', title: 'Alb' }] },
            {
              title: 'Similar Artists',
              Metadata: [
                makeArtist('201', { title: 'Sonic Peer', childCount: 3 }),
                makeArtist('202', { title: 'Related Peer' }),
              ],
            },
          ],
        },
      }));
      return;
    }
    response.writeHead(404).end();
  });

  // Cached albums for artist 202 so albumCount falls back to counting cache rows.
  const now = Math.floor(Date.now() / 1000);
  app.cacheDb.prepare(`INSERT INTO plex_library_cache_albums
    (cache_key, rating_key, parent_rating_key, title, updated_cache_at) VALUES (?, 'a1', '202', 'A1', ?), (?, 'a2', '202', 'A2', ?)`)
    .run(cacheKey, now, cacheKey, now);

  const info2Json = await app.inject({
    method: 'POST',
    url: '/rest/getArtistInfo2',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ ...params, id: '100', count: '10' }).toString(),
  });
  const artistInfo2 = info2Json.json()['subsonic-response'].artistInfo2;
  assert.equal(artistInfo2.biography, 'Test Bio');
  assert.equal(artistInfo2.musicBrainzId, ARTIST_MBID);
  assert.deepEqual(artistInfo2.similarArtist.map((a) => [a.id, a.name, a.albumCount]), [
    ['201', 'Sonic Peer', 3],
    ['202', 'Related Peer', 2],
  ]);

  const info2Xml = await app.inject(`/rest/getArtistInfo2?${new URLSearchParams({ ...params, f: 'xml', id: '100' })}`);
  assert.match(info2Xml.body, /<similarArtist id="201" name="Sonic Peer" coverArt="201" albumCount="3"\/>/);
  assert.match(info2Xml.body, /<similarArtist id="202" name="Related Peer" coverArt="202" albumCount="2"\/>/);

  sonicAvailable = false;
  const info1Json = await app.inject(`/rest/getArtistInfo?${new URLSearchParams({ ...params, id: '100', count: '1' })}`);
  const artistInfo = info1Json.json()['subsonic-response'].artistInfo;
  assert.equal(artistInfo.similarArtist.length, 1);
  assert.equal(artistInfo.similarArtist[0].albumCount, undefined);
});
