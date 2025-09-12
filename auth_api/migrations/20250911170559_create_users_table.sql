-- Add migration script here
-- Create the 'users' table
-- This table will store our user's data.

CREATE TABLE users (
    -- 'id' is a universally unique identifier (UUID) for each user.
    -- This is a good practice as it doesn't reveal the number of users.
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- 'email' is the user's login identifier.
    -- We enforce a UNIQUE constraint to prevent multiple accounts with the same email.
    email VARCHAR(255) NOT NULL UNIQUE,

    -- 'password_hash' stores the result of our password hashing algorithm (Argon2).
    -- It needs to be a long enough string to hold the hash.
    password_hash VARCHAR(255) NOT NULL,

    -- 'created_at' is a timestamp with a timezone for when the user was registered.
    -- It's useful for auditing and data management.
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
--