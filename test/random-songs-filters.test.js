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

test('getRandomSongs supports genre, fromYear, and toYear filters', async (t) => {
  const { app, params, cacheKey } = await createFixture(t, (_, response) => response.writeHead(500).end());
  const now = Math.floor(Date.now() / 1000);
  app.cacheDb.prepare(`INSERT INTO plex_library_cache_state
    (cache_key, last_synced_at, last_checked_at, updated_at) VALUES (?, ?, ?, ?)`)
    .run(cacheKey, now, Date.now(), now);
  const insertTrack = app.cacheDb.prepare(`INSERT INTO plex_library_cache_tracks
    (cache_key, rating_key, title, year, updated_cache_at)
    VALUES (?, ?, ?, ?, ?)`);
  insertTrack.run(cacheKey, '1', 'Alpha', 2020, now);
  insertTrack.run(cacheKey, '2', 'Beta', 2023, now);
  insertTrack.run(cacheKey, '3', 'Gamma', 2025, now);
  const insertGenre = app.cacheDb.prepare(`INSERT INTO plex_library_cache_track_genres
    (cache_key, track_rating_key, genre_name) VALUES (?, ?, ?)`);
  insertGenre.run(cacheKey, '1', 'Rock');
  insertGenre.run(cacheKey, '2', 'rock');
  insertGenre.run(cacheKey, '3', 'Pop');

  const combined = await app.inject(`/rest/getRandomSongs?${new URLSearchParams({
    ...params,
    genre: 'ROCK',
    fromYear: '2021',
    toYear: '2024',
  })}`);
  assert.deepEqual(combined.json()['subsonic-response'].randomSongs.song.map((s) => s.id), ['2']);

  const byGenre = await app.inject(`/rest/getRandomSongs?${new URLSearchParams({ ...params, genre: 'rock' })}`);
  assert.deepEqual(byGenre.json()['subsonic-response'].randomSongs.song.map((s) => s.id).sort(), ['1', '2']);

  const byYearOnly = await app.inject(`/rest/getRandomSongs?${new URLSearchParams({ ...params, fromYear: '2025' })}`);
  assert.deepEqual(byYearOnly.json()['subsonic-response'].randomSongs.song.map((s) => s.id), ['3']);

  const unfiltered = await app.inject(`/rest/getRandomSongs?${new URLSearchParams({ ...params, size: '10' })}`);
  assert.deepEqual(unfiltered.json()['subsonic-response'].randomSongs.song.map((s) => s.id).sort(), ['1', '2', '3']);
});
