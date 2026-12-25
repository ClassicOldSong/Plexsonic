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
import Database from 'better-sqlite3';
import { migrateCache } from '../src/db.js';
import { createFixture } from './helpers/server.js';

const TRACK_MBID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const ALBUM_MBID = '11111111-2222-4333-8444-555555555555';

function makeTrack(ratingKey, extra = {}) {
  return {
    type: 'track',
    ratingKey,
    title: `Track ${ratingKey}`,
    titleSort: `Track ${ratingKey} Sort`,
    parentRatingKey: '10',
    parentTitle: 'Test Album',
    grandparentRatingKey: '100',
    grandparentTitle: 'Test Artist',
    originallyAvailableAt: '2026-03-14',
    summary: 'Track notes.',
    duration: 180000,
    index: Number(ratingKey) || 1,
    Media: [{
      bitrate: 320,
      container: 'flac',
      audioChannels: 2,
      Part: [{
        key: `/library/parts/${ratingKey}/file.flac`,
        size: 12345678,
        file: `/music/track-${ratingKey}.flac`,
        Stream: [{
          streamType: 2,
          samplingRate: 44100,
          bitDepth: 16,
          channels: 2,
          gain: '-5.25',
          peak: '0.98',
          albumGain: '-4.1',
          albumPeak: '1',
        }],
      }],
    }],
    Guid: [{ id: `musicbrainz://recording/${TRACK_MBID}` }],
    ...extra,
  };
}

function makeAlbum(ratingKey = '10', extra = {}) {
  return {
    type: 'album',
    ratingKey,
    title: 'Test Album',
    titleSort: 'Test Album Sort',
    parentRatingKey: '100',
    parentTitle: 'Test Artist',
    originallyAvailableAt: '2026-03-14',
    summary: 'Album notes here.',
    leafCount: 1,
    duration: 180000,
    year: 2026,
    Guid: [{ id: `mbid://${ALBUM_MBID}` }],
    ...extra,
  };
}

test('song and album expose extended OpenSubsonic metadata and getAlbumInfo/2 in JSON and XML', async (t) => {
  const { app, params } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/library/metadata/1') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeTrack('1')] } }));
      return;
    }
    if (url.pathname === '/library/metadata/2') {
      response.end(JSON.stringify({
        MediaContainer: {
          Metadata: [makeTrack('2', {
            titleSort: '',
            summary: '',
            originallyAvailableAt: '',
            Guid: [],
            Media: [{ container: 'mp3', Part: [{ key: '/audio/2', Stream: [{ streamType: 2, channels: 6, gain: 0 }] }] }],
          })],
        },
      }));
      return;
    }
    if (url.pathname === '/library/metadata/10') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeAlbum('10')] } }));
      return;
    }
    if (url.pathname === '/library/metadata/10/children') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeTrack('1')], totalSize: 1 } }));
      return;
    }
    if (url.pathname === '/library/metadata/11') {
      response.end(JSON.stringify({ MediaContainer: { Metadata: [makeAlbum('11', { summary: '', Guid: [] })] } }));
      return;
    }
    response.writeHead(404).end();
  });

  const song = (await app.inject(`/rest/getSong?${new URLSearchParams({ ...params, id: '1' })}`))
    .json()['subsonic-response'].song;
  assert.equal(song.channelCount, 2);
  assert.equal(song.musicBrainzId, TRACK_MBID);
  assert.equal(song.sortName, 'Track 1 Sort');
  assert.equal(song.mediaType, 'song');
  assert.equal(song.comment, 'Track notes.');
  assert.deepEqual(song.releaseDate, { year: 2026, month: 3, day: 14 });
  assert.deepEqual(song.replayGain, { trackGain: -5.25, albumGain: -4.1, trackPeak: 0.98, albumPeak: 1 });

  const songXml = (await app.inject(`/rest/getSong?${new URLSearchParams({ ...params, f: 'xml', id: '1' })}`)).body;
  assert.match(songXml, /channelCount="2"/);
  assert.match(songXml, new RegExp(`musicBrainzId="${TRACK_MBID}"`));
  assert.match(songXml, /<replayGain trackGain="-5.25" albumGain="-4.1" trackPeak="0.98" albumPeak="1"\/>/);
  assert.match(songXml, /<releaseDate year="2026" month="3" day="14"\/>/);

  const zeroSong = (await app.inject(`/rest/getSong?${new URLSearchParams({ ...params, id: '2' })}`))
    .json()['subsonic-response'].song;
  assert.equal(zeroSong.channelCount, 6);
  assert.deepEqual(zeroSong.replayGain, { trackGain: 0 });
  assert.equal('sortName' in zeroSong, false);
  assert.equal('comment' in zeroSong, false);
  assert.equal('musicBrainzId' in zeroSong, false);

  const info2Json = await app.inject({
    method: 'POST',
    url: '/rest/getAlbumInfo2',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ ...params, id: '10' }).toString(),
  });
  assert.deepEqual(info2Json.json()['subsonic-response'].albumInfo2, {
    notes: 'Album notes here.',
    musicBrainzId: ALBUM_MBID,
  });

  const info1Xml = (await app.inject(`/rest/getAlbumInfo?${new URLSearchParams({ ...params, f: 'xml', id: '10' })}`)).body;
  assert.match(info1Xml, /<notes>Album notes here\.<\/notes>/);
  assert.match(info1Xml, new RegExp(`<musicBrainzId>${ALBUM_MBID}</musicBrainzId>`));

  const emptyInfoXml = (await app.inject(`/rest/getAlbumInfo2?${new URLSearchParams({ ...params, f: 'xml', id: '11' })}`)).body;
  assert.match(emptyInfoXml, /<albumInfo2\/>/);
});

test('cache migration adds metadata columns non-destructively and cached reads preserve them', async (t) => {
  const oldDb = new Database(':memory:');
  t.after(() => oldDb.close());
  oldDb.exec(`
    CREATE TABLE plex_library_cache_albums (
      cache_key TEXT NOT NULL,
      rating_key TEXT NOT NULL,
      order_index INTEGER NOT NULL DEFAULT 0,
      sort_key TEXT NOT NULL DEFAULT '',
      title TEXT,
      parent_rating_key TEXT,
      user_rating INTEGER,
      play_count INTEGER,
      updated_cache_at INTEGER NOT NULL,
      PRIMARY KEY (cache_key, rating_key)
    );
    CREATE TABLE plex_library_cache_tracks (
      cache_key TEXT NOT NULL,
      rating_key TEXT NOT NULL,
      order_index INTEGER NOT NULL DEFAULT 0,
      sort_key TEXT NOT NULL DEFAULT '',
      title TEXT,
      parent_rating_key TEXT,
      grandparent_rating_key TEXT,
      user_rating INTEGER,
      updated_cache_at INTEGER NOT NULL,
      PRIMARY KEY (cache_key, rating_key)
    );
    INSERT INTO plex_library_cache_albums (cache_key, rating_key, title, updated_cache_at)
      VALUES ('k', '10', 'Existing Album', 1);
    INSERT INTO plex_library_cache_tracks (cache_key, rating_key, title, updated_cache_at)
      VALUES ('k', '1', 'Existing Track', 1);
  `);
  migrateCache(oldDb);
  assert.equal(oldDb.prepare('SELECT title FROM plex_library_cache_albums WHERE rating_key = ?').get('10').title, 'Existing Album');
  assert.equal(oldDb.prepare('SELECT title FROM plex_library_cache_tracks WHERE rating_key = ?').get('1').title, 'Existing Track');
  const trackCols = new Set(oldDb.prepare('PRAGMA table_info(plex_library_cache_tracks)').all().map((c) => c.name));
  for (const col of [
    'audio_channels', 'audio_gain', 'audio_peak', 'audio_album_gain',
    'audio_album_peak', 'musicbrainz_id', 'originally_available_at', 'summary',
  ]) {
    assert.ok(trackCols.has(col), `expected track column ${col}`);
  }
  const albumCols = new Set(oldDb.prepare('PRAGMA table_info(plex_library_cache_albums)').all().map((c) => c.name));
  for (const col of ['musicbrainz_id', 'originally_available_at', 'summary']) {
    assert.ok(albumCols.has(col), `expected album column ${col}`);
  }

  let trackRequests = 0;
  const { app, params } = await createFixture(t, (request, response) => {
    const url = new URL(request.url, 'http://fixture');
    if (url.pathname === '/library/sections') {
      response.end(JSON.stringify({ MediaContainer: { Directory: [{ key: '1', type: 'artist' }] } }));
      return;
    }
    if (url.pathname === '/library/sections/1/all') {
      const type = url.searchParams.get('type');
      if (type === '8') {
        response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [{ type: 'artist', ratingKey: '100', title: 'Test Artist', titleSort: 'Artist Sort' }] } }));
        return;
      }
      if (type === '9') {
        response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [makeAlbum('10')] } }));
        return;
      }
      if (type === '10') {
        trackRequests += 1;
        response.end(JSON.stringify({ MediaContainer: { totalSize: 1, Metadata: [makeTrack('1')] } }));
        return;
      }
    }
    response.writeHead(404).end();
  });

  const first = await app.inject(`/rest/getRandomSongs?${new URLSearchParams({ ...params, size: '1' })}`);
  const cachedSong = first.json()['subsonic-response'].randomSongs.song[0];
  assert.equal(cachedSong.channelCount, 2);
  assert.equal(cachedSong.musicBrainzId, TRACK_MBID);
  assert.equal(cachedSong.sortName, 'Track 1 Sort');
  assert.equal(cachedSong.comment, 'Track notes.');
  assert.deepEqual(cachedSong.releaseDate, { year: 2026, month: 3, day: 14 });
  assert.deepEqual(cachedSong.replayGain, { trackGain: -5.25, albumGain: -4.1, trackPeak: 0.98, albumPeak: 1 });
  assert.equal(trackRequests, 1);

  const artist = (await app.inject(`/rest/getArtists?${new URLSearchParams(params)}`))
    .json()['subsonic-response'].artists.index[0].artist[0];
  assert.equal(artist.sortName, 'Artist Sort');
  assert.equal(artist.mediaType, 'artist');

  const album = (await app.inject(`/rest/getAlbumList2?${new URLSearchParams({ ...params, type: 'newest' })}`))
    .json()['subsonic-response'].albumList2.album[0];
  assert.equal(album.musicBrainzId, ALBUM_MBID);
  assert.equal(album.sortName, 'Test Album Sort');
  assert.equal(album.mediaType, 'album');
  assert.equal(album.comment, 'Album notes here.');
  assert.deepEqual(album.releaseDate, { year: 2026, month: 3, day: 14 });
});
