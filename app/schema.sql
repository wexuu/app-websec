-- Database schema for the forum.
--
-- Applied by "python -m app.manage migrate", connected as the schema OWNER.
-- It must be safe to run again and again, so every statement uses
-- IF NOT EXISTS. To change an existing table later, add an
-- "ALTER TABLE ... ADD COLUMN IF NOT EXISTS ..." statement below; never edit
-- a CREATE TABLE that already ran in production.
--
-- The app logs in with a separate role that gets only SELECT, INSERT, UPDATE
-- and DELETE on these tables (granted by app/manage.py).

-- Registered users. No default accounts are ever inserted.
CREATE TABLE IF NOT EXISTS users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Always stored in lowercase (app/validation.py), so "Alice" = "alice".
    username      text        NOT NULL UNIQUE,
    -- Argon2id hash including its salt and parameters.
    password_hash text        NOT NULL,
    -- 'moderator' may delete anyone's content. Granted only with
    -- "python -m app.manage grant-moderator <username>".
    role          text        NOT NULL DEFAULT 'user'
                  CHECK (role IN ('user', 'moderator')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Server-side sessions. The cookie holds a random token; only
-- its SHA-256 hash is stored, so a database leak does not leak live sessions.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash            text        PRIMARY KEY,
    user_id               bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at            timestamptz NOT NULL DEFAULT now(),  -- absolute timeout
    last_seen_at          timestamptz NOT NULL DEFAULT now(),  -- idle timeout
    -- For the second factor (TOTP): TRUE = password was correct but the
    -- TOTP code is still missing. Such a session does NOT count as logged in.
    second_factor_pending boolean     NOT NULL DEFAULT false,
    -- For re-authentication: when the user last typed the password.
    password_confirmed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions (user_id);

-- Failed login attempts for brute-force protection. Stored in the
-- database because several Cloud Run instances share it. The username is
-- stored even if no such user exists, so a lockout reveals nothing.
CREATE TABLE IF NOT EXISTS login_failures (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind      text        NOT NULL,  -- 'password' now, 'totp' for the second factor
    username  text        NOT NULL,
    client_ip text        NOT NULL,
    failed_at timestamptz NOT NULL DEFAULT now()
);
-- FALSE after a successful login of that user: the row then no longer counts
-- for the account, but still counts for the client IP (app/lockout.py).
ALTER TABLE login_failures ADD COLUMN IF NOT EXISTS counts_for_account boolean
    NOT NULL DEFAULT true;
CREATE INDEX IF NOT EXISTS login_failures_username ON login_failures (username, failed_at);
CREATE INDEX IF NOT EXISTS login_failures_client_ip ON login_failures (client_ip, failed_at);

-- Forum posts. Content is plain text and always shown escaped.
-- Deleting a user would delete their posts too; the app never deletes users.
CREATE TABLE IF NOT EXISTS posts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    author_id  bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    title      text        NOT NULL,
    body       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Equal to created_at until the post is edited.
    updated_at timestamptz NOT NULL DEFAULT now()
);
-- The post list is sorted newest first.
CREATE INDEX IF NOT EXISTS posts_created_at ON posts (created_at DESC);

-- Comments belong to one post. ON DELETE CASCADE: when a post is deleted its
-- comments go with it, because a comment without its post can never be shown.
CREATE TABLE IF NOT EXISTS comments (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    post_id    bigint      NOT NULL REFERENCES posts (id) ON DELETE CASCADE,
    author_id  bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    body       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS comments_post_id ON comments (post_id, created_at);

-- Two-factor authentication with TOTP. Added with ALTER ... IF NOT
-- EXISTS so the migration also works on databases created before.
-- totp_secret: NULL = 2FA off. Stored ENCRYPTED with TOTP_ENCRYPTION_KEY
--   (app/totp.py), so a copy of the database alone does not reveal it.
-- totp_last_step: time step of the last accepted code; a code from the same
--   or an older step is refused, so a code cannot be used twice (replay).
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret text;
-- During setup the new secret belongs to the SESSION that started it (not to
-- the account), so no other session can see or finish that setup. It goes
-- away with the session. (An earlier version kept it on users; removed.)
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS totp_pending_secret text;
ALTER TABLE users DROP COLUMN IF EXISTS totp_pending_secret;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step bigint;

-- One-time recovery codes for a lost phone. Only a SHA-256 hash is stored
-- (the codes are long random values, so a fast hash is enough). Using a
-- code deletes its row.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  text        NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_id ON recovery_codes (user_id);
