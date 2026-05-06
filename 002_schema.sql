CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END
$$;

GRANT anon TO CURRENT_USER;
GRANT authenticated TO CURRENT_USER;

DO $$
BEGIN
  EXECUTE format(
    'ALTER DATABASE %I SET api.jwt_secret = %L',
    current_database(),
    :'jwt_secret'
  );
END
$$;

CREATE SCHEMA IF NOT EXISTS api;
CREATE SCHEMA IF NOT EXISTS private;

REVOKE ALL ON SCHEMA private FROM PUBLIC;

CREATE OR REPLACE FUNCTION api.jwt_secret()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT current_setting('api.jwt_secret', true)
$$;

CREATE OR REPLACE FUNCTION api.request_user_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(current_setting('request.jwt.claim.user_id', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION api.base64url_encode(data bytea)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT translate(rtrim(encode(data, 'base64'), '='), '+/', '-_')
$$;

CREATE OR REPLACE FUNCTION api.hmac_sha256(data text, secret text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT hmac(data, secret, 'sha256')
$$;

CREATE OR REPLACE FUNCTION api.jwt_sign(claims jsonb)
RETURNS text
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  header_json jsonb := jsonb_build_object('alg', 'HS256', 'typ', 'JWT');
  secret text := api.jwt_secret();
  signing_input text;
  signature text;
BEGIN
  IF secret IS NULL OR secret = '' THEN
    RAISE EXCEPTION 'JWT secret is not configured (api.jwt_secret setting)';
  END IF;

  signing_input :=
    api.base64url_encode(convert_to(header_json::text, 'utf8')) || '.' ||
    api.base64url_encode(convert_to(claims::text, 'utf8'));

  signature := api.base64url_encode(api.hmac_sha256(signing_input, secret));
  RETURN signing_input || '.' || signature;
END
$$;

CREATE TABLE IF NOT EXISTS api.users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE,
  display_name text NOT NULL,
  bio text NOT NULL DEFAULT '',
  avatar_url text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS private.auth_accounts (
  user_id uuid PRIMARY KEY REFERENCES api.users (id) ON DELETE CASCADE,
  email text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api.follows (
  follower_id uuid NOT NULL REFERENCES api.users (id) ON DELETE CASCADE,
  followee_id uuid NOT NULL REFERENCES api.users (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (follower_id, followee_id),
  CONSTRAINT follows_not_self CHECK (follower_id <> followee_id)
);

CREATE TABLE IF NOT EXISTS api.chats (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  is_group boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api.chat_members (
  chat_id uuid NOT NULL REFERENCES api.chats (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES api.users (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (chat_id, user_id)
);

CREATE TABLE IF NOT EXISTS api.messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  chat_id uuid NOT NULL REFERENCES api.chats (id) ON DELETE CASCADE,
  sender_id uuid NOT NULL REFERENCES api.users (id) ON DELETE CASCADE,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS messages_chat_id_created_at_idx ON api.messages (chat_id, created_at);

CREATE TABLE IF NOT EXISTS api.live_streams (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL REFERENCES api.users (id) ON DELETE CASCADE,
  title text NOT NULL,
  stream_key text NOT NULL UNIQUE,
  is_live boolean NOT NULL DEFAULT false,
  started_at timestamptz,
  ended_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS live_streams_is_live_idx ON api.live_streams (is_live);

ALTER TABLE api.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.follows ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.chats ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.chat_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.live_streams ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS users_select ON api.users;
CREATE POLICY users_select ON api.users
  FOR SELECT
  USING (true);

DROP POLICY IF EXISTS users_update_self ON api.users;
CREATE POLICY users_update_self ON api.users
  FOR UPDATE
  USING (api.request_user_id() = id)
  WITH CHECK (api.request_user_id() = id);

DROP POLICY IF EXISTS follows_select_own ON api.follows;
CREATE POLICY follows_select_own ON api.follows
  FOR SELECT
  USING (
    api.request_user_id() IS NOT NULL
    AND (follower_id = api.request_user_id() OR followee_id = api.request_user_id())
  );

DROP POLICY IF EXISTS follows_insert_own ON api.follows;
CREATE POLICY follows_insert_own ON api.follows
  FOR INSERT
  WITH CHECK (api.request_user_id() IS NOT NULL AND follower_id = api.request_user_id());

DROP POLICY IF EXISTS follows_delete_own ON api.follows;
CREATE POLICY follows_delete_own ON api.follows
  FOR DELETE
  USING (api.request_user_id() IS NOT NULL AND follower_id = api.request_user_id());

DROP POLICY IF EXISTS chats_select_member ON api.chats;
CREATE POLICY chats_select_member ON api.chats
  FOR SELECT
  USING (
    api.request_user_id() IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM api.chat_members m
      WHERE m.chat_id = id AND m.user_id = api.request_user_id()
    )
  );

DROP POLICY IF EXISTS chat_members_select_member ON api.chat_members;
CREATE POLICY chat_members_select_member ON api.chat_members
  FOR SELECT
  USING (
    api.request_user_id() IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM api.chat_members m2
      WHERE m2.chat_id = chat_id AND m2.user_id = api.request_user_id()
    )
  );

DROP POLICY IF EXISTS messages_select_member ON api.messages;
CREATE POLICY messages_select_member ON api.messages
  FOR SELECT
  USING (
    api.request_user_id() IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM api.chat_members m
      WHERE m.chat_id = chat_id AND m.user_id = api.request_user_id()
    )
  );

DROP POLICY IF EXISTS messages_insert_member ON api.messages;
CREATE POLICY messages_insert_member ON api.messages
  FOR INSERT
  WITH CHECK (
    api.request_user_id() IS NOT NULL
    AND sender_id = api.request_user_id()
    AND EXISTS (
      SELECT 1
      FROM api.chat_members m
      WHERE m.chat_id = chat_id AND m.user_id = api.request_user_id()
    )
  );

DROP POLICY IF EXISTS live_streams_select_public ON api.live_streams;
CREATE POLICY live_streams_select_public ON api.live_streams
  FOR SELECT
  USING (true);

DROP POLICY IF EXISTS live_streams_insert_own ON api.live_streams;
CREATE POLICY live_streams_insert_own ON api.live_streams
  FOR INSERT
  WITH CHECK (api.request_user_id() IS NOT NULL AND owner_id = api.request_user_id());

DROP POLICY IF EXISTS live_streams_update_own ON api.live_streams;
CREATE POLICY live_streams_update_own ON api.live_streams
  FOR UPDATE
  USING (api.request_user_id() IS NOT NULL AND owner_id = api.request_user_id())
  WITH CHECK (api.request_user_id() IS NOT NULL AND owner_id = api.request_user_id());

CREATE OR REPLACE FUNCTION api.signup(email text, password text, username text, display_name text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, api, private
AS $$
DECLARE
  new_user api.users%ROWTYPE;
  display text := COALESCE(display_name, username);
  token text;
  exp_epoch bigint := extract(epoch from (now() + interval '30 days'))::bigint;
BEGIN
  INSERT INTO api.users (username, display_name)
  VALUES (username, display)
  RETURNING * INTO new_user;

  INSERT INTO private.auth_accounts (user_id, email, password_hash)
  VALUES (new_user.id, email, crypt(password, gen_salt('bf')));

  token := api.jwt_sign(
    jsonb_build_object(
      'role', 'authenticated',
      'user_id', new_user.id::text,
      'username', new_user.username,
      'exp', exp_epoch
    )
  );

  RETURN jsonb_build_object(
    'token', token,
    'user', jsonb_build_object(
      'id', new_user.id,
      'username', new_user.username,
      'display_name', new_user.display_name,
      'bio', new_user.bio,
      'avatar_url', new_user.avatar_url
    )
  );
END
$$;

CREATE OR REPLACE FUNCTION api.login(email text, password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, api, private
AS $$
DECLARE
  acc private.auth_accounts%ROWTYPE;
  u api.users%ROWTYPE;
  token text;
  exp_epoch bigint := extract(epoch from (now() + interval '30 days'))::bigint;
BEGIN
  SELECT *
  INTO acc
  FROM private.auth_accounts a
  WHERE a.email = login.email;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invalid credentials';
  END IF;

  IF crypt(login.password, acc.password_hash) <> acc.password_hash THEN
    RAISE EXCEPTION 'Invalid credentials';
  END IF;

  SELECT *
  INTO u
  FROM api.users
  WHERE id = acc.user_id;

  token := api.jwt_sign(
    jsonb_build_object(
      'role', 'authenticated',
      'user_id', u.id::text,
      'username', u.username,
      'exp', exp_epoch
    )
  );

  RETURN jsonb_build_object(
    'token', token,
    'user', jsonb_build_object(
      'id', u.id,
      'username', u.username,
      'display_name', u.display_name,
      'bio', u.bio,
      'avatar_url', u.avatar_url
    )
  );
END
$$;

CREATE OR REPLACE FUNCTION api.create_direct_chat(other_user_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, api
AS $$
DECLARE
  me uuid := api.request_user_id();
  existing_chat_id uuid;
  new_chat_id uuid;
BEGIN
  IF me IS NULL THEN
    RAISE EXCEPTION 'Not authenticated';
  END IF;

  SELECT c.id
  INTO existing_chat_id
  FROM api.chats c
  JOIN api.chat_members m ON m.chat_id = c.id
  WHERE c.is_group = false AND m.user_id IN (me, other_user_id)
  GROUP BY c.id
  HAVING
    count(*) = 2
    AND (SELECT count(*) FROM api.chat_members m_all WHERE m_all.chat_id = c.id) = 2;

  IF existing_chat_id IS NOT NULL THEN
    RETURN existing_chat_id;
  END IF;

  INSERT INTO api.chats (is_group) VALUES (false) RETURNING id INTO new_chat_id;
  INSERT INTO api.chat_members (chat_id, user_id) VALUES (new_chat_id, me);
  INSERT INTO api.chat_members (chat_id, user_id) VALUES (new_chat_id, other_user_id);
  RETURN new_chat_id;
END
$$;

CREATE OR REPLACE FUNCTION api.start_live(title text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, api
AS $$
DECLARE
  me uuid := api.request_user_id();
  s api.live_streams%ROWTYPE;
  key text := replace(gen_random_uuid()::text, '-', '');
  domain text := current_setting('request.header.host', true);
  rtmp_url text;
  playback_hls_url text;
BEGIN
  IF me IS NULL THEN
    RAISE EXCEPTION 'Not authenticated';
  END IF;

  INSERT INTO api.live_streams (owner_id, title, stream_key, is_live, started_at)
  VALUES (me, start_live.title, key, true, now())
  RETURNING * INTO s;

  rtmp_url := 'rtmp://' || COALESCE(domain, 'YOUR_DOMAIN') || '/live/' || key;
  playback_hls_url := 'https://' || COALESCE(domain, 'YOUR_DOMAIN') || '/live/' || key || '.m3u8';

  RETURN jsonb_build_object(
    'id', s.id,
    'stream_key', s.stream_key,
    'rtmp_url', rtmp_url,
    'playback_hls_url', playback_hls_url
  );
END
$$;

CREATE OR REPLACE FUNCTION api.stop_live(live_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, api
AS $$
DECLARE
  me uuid := api.request_user_id();
BEGIN
  IF me IS NULL THEN
    RAISE EXCEPTION 'Not authenticated';
  END IF;

  UPDATE api.live_streams
  SET is_live = false, ended_at = now()
  WHERE id = stop_live.live_id AND owner_id = me;
END
$$;

CREATE OR REPLACE VIEW api.chat_summaries AS
SELECT
  c.id AS chat_id,
  (
    SELECT u2.id
    FROM api.chat_members m2
    JOIN api.users u2 ON u2.id = m2.user_id
    WHERE m2.chat_id = c.id AND u2.id <> api.request_user_id()
    ORDER BY m2.created_at ASC
    LIMIT 1
  ) AS other_user_id,
  (
    SELECT u2.username
    FROM api.chat_members m2
    JOIN api.users u2 ON u2.id = m2.user_id
    WHERE m2.chat_id = c.id AND u2.id <> api.request_user_id()
    ORDER BY m2.created_at ASC
    LIMIT 1
  ) AS other_username,
  (
    SELECT u2.display_name
    FROM api.chat_members m2
    JOIN api.users u2 ON u2.id = m2.user_id
    WHERE m2.chat_id = c.id AND u2.id <> api.request_user_id()
    ORDER BY m2.created_at ASC
    LIMIT 1
  ) AS other_display_name,
  (
    SELECT m.body
    FROM api.messages m
    WHERE m.chat_id = c.id
    ORDER BY m.created_at DESC
    LIMIT 1
  ) AS last_message,
  (
    SELECT m.created_at
    FROM api.messages m
    WHERE m.chat_id = c.id
    ORDER BY m.created_at DESC
    LIMIT 1
  ) AS last_at
FROM api.chats c
WHERE
  api.request_user_id() IS NOT NULL
  AND EXISTS (
    SELECT 1
    FROM api.chat_members m
    WHERE m.chat_id = c.id AND m.user_id = api.request_user_id()
  );

GRANT USAGE ON SCHEMA api TO anon, authenticated;

GRANT SELECT ON api.users TO anon, authenticated;
GRANT UPDATE (display_name, bio, avatar_url) ON api.users TO authenticated;

GRANT SELECT, INSERT, DELETE ON api.follows TO authenticated;

GRANT SELECT ON api.chats TO authenticated;
GRANT SELECT ON api.chat_members TO authenticated;
GRANT SELECT, INSERT ON api.messages TO authenticated;

GRANT SELECT ON api.chat_summaries TO authenticated;

GRANT SELECT, INSERT, UPDATE ON api.live_streams TO authenticated;
GRANT SELECT ON api.live_streams TO anon;

GRANT EXECUTE ON FUNCTION api.signup(email text, password text, username text, display_name text) TO anon;
GRANT EXECUTE ON FUNCTION api.login(email text, password text) TO anon;
GRANT EXECUTE ON FUNCTION api.create_direct_chat(other_user_id uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION api.start_live(title text) TO authenticated;
GRANT EXECUTE ON FUNCTION api.stop_live(live_id uuid) TO authenticated;
