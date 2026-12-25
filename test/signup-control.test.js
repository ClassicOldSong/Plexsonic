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
import { loadConfig } from '../src/config.js';
import { createFixture } from './helpers/server.js';

async function loginCookie(app, username, password) {
  const login = await app.inject({
    method: 'POST',
    url: '/auth/login',
    payload: { username, password },
  });
  assert.equal(login.statusCode, 200);
  return login.headers['set-cookie'].split(';')[0];
}

test('admin can disable and re-enable signup from the web UI', async (t) => {
  const { app } = await createFixture(t, (_, response) => response.writeHead(404).end());
  const cookie = await loginCookie(app, 'tester', 'password');

  // Initially signup is open and shown on login page.
  const initialLogin = await app.inject('/login');
  assert.equal(initialLogin.statusCode, 200);
  assert.match(initialLogin.body, /href="\/signup"/);

  const initialSignup = await app.inject('/signup');
  assert.equal(initialSignup.statusCode, 200);

  // Admin sees registration controls on /link/plex.
  const settingsPage = await app.inject({ url: '/link/plex', headers: { cookie } });
  assert.equal(settingsPage.statusCode, 200);
  assert.match(settingsPage.body, /action="\/account\/settings\/signup"/);
  assert.match(settingsPage.body, /Disable registration/);

  // Disable registration.
  const disable = await app.inject({
    method: 'POST',
    url: '/account/settings/signup',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'enabled=0',
  });
  assert.equal(disable.statusCode, 302);
  assert.match(disable.headers.location, /disabled/);

  // GET /signup and POST /signup return 403 and do not create accounts.
  const blockedGet = await app.inject('/signup');
  assert.equal(blockedGet.statusCode, 403);
  assert.doesNotMatch(blockedGet.body, /action="\/signup"/);

  const blockedPost = await app.inject({
    method: 'POST',
    url: '/signup',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'username=intruder&password=longpassword123',
  });
  assert.equal(blockedPost.statusCode, 403);
  assert.equal(app.repo.getAccountByUsername('intruder'), null);

  // Login page hides "Create account" link while disabled.
  const disabledLogin = await app.inject('/login');
  assert.equal(disabledLogin.statusCode, 200);
  assert.doesNotMatch(disabledLogin.body, /href="\/signup"/);

  // Re-enable registration and confirm signup works again.
  const enable = await app.inject({
    method: 'POST',
    url: '/account/settings/signup',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'enabled=1',
  });
  assert.equal(enable.statusCode, 302);

  const reopened = await app.inject({
    method: 'POST',
    url: '/signup',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'username=seconduser&password=longpassword123',
  });
  assert.equal(reopened.statusCode, 303);
  assert.ok(app.repo.getAccountByUsername('seconduser'));

  // Non-admin account cannot see or change registration settings.
  const secondCookie = reopened.headers['set-cookie'].split(';')[0];
  const secondPage = await app.inject({ url: '/link/plex', headers: { cookie: secondCookie } });
  assert.equal(secondPage.statusCode, 200);
  assert.doesNotMatch(secondPage.body, /action="\/account\/settings\/signup"/);

  const forbiddenToggle = await app.inject({
    method: 'POST',
    url: '/account/settings/signup',
    headers: { cookie: secondCookie, 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'enabled=0',
  });
  assert.equal(forbiddenToggle.statusCode, 403);
  assert.equal(app.repo.getSetting('signup_enabled'), '1');
});

test('ALLOW_SIGNUP env var overrides DB setting and locks UI toggle', async (t) => {
  const { app } = await createFixture(
    t,
    (_, response) => response.writeHead(404).end(),
    { allowSignup: false },
  );
  const cookie = await loginCookie(app, 'tester', 'password');

  // Direct POST /signup blocked even without touching DB setting.
  const blocked = await app.inject({
    method: 'POST',
    url: '/signup',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'username=blocked&password=longpassword123',
  });
  assert.equal(blocked.statusCode, 403);
  assert.equal(app.repo.getAccountByUsername('blocked'), null);

  // Admin page shows env-managed state without toggle form.
  const settingsPage = await app.inject({ url: '/link/plex', headers: { cookie } });
  assert.equal(settingsPage.statusCode, 200);
  assert.match(settingsPage.body, /ALLOW_SIGNUP/);
  assert.doesNotMatch(settingsPage.body, /action="\/account\/settings\/signup"/);

  // Attempt to override via POST does not change DB setting.
  const toggleAttempt = await app.inject({
    method: 'POST',
    url: '/account/settings/signup',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'enabled=1',
  });
  assert.equal(toggleAttempt.statusCode, 302);
  assert.equal(app.repo.getSetting('signup_enabled'), null);
});

test('loadConfig parses ALLOW_SIGNUP values strictly', () => {
  assert.equal(loadConfig({}).allowSignup, null);
  assert.equal(loadConfig({ ALLOW_SIGNUP: '' }).allowSignup, null);
  assert.equal(loadConfig({ ALLOW_SIGNUP: '0' }).allowSignup, false);
  assert.equal(loadConfig({ ALLOW_SIGNUP: 'false' }).allowSignup, false);
  assert.equal(loadConfig({ ALLOW_SIGNUP: '1' }).allowSignup, true);
  assert.equal(loadConfig({ ALLOW_SIGNUP: 'true' }).allowSignup, true);
  assert.throws(() => loadConfig({ ALLOW_SIGNUP: 'flase' }), /Invalid ALLOW_SIGNUP/);
});
