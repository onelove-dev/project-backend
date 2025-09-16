use chrono::prelude::*;
use jsonwebtoken::{encode, decode, Header, EncodingKey, DecodingKey, Validation, TokenData};
use serde::{Deserialize, Serialize};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, PasswordHash,
};
use uuid::Uuid;

/// Represents the data a user sends to the API for registration or login.
#[derive(Debug, Deserialize, Serialize)]
pub struct Credentials {
    pub email: String,
    pub password: String,
}

/// Represents the user data as stored in the database.
#[derive(Debug, Deserialize, Serialize)]
pub struct User {
    pub id: uuid::Uuid,
    pub email: String,
    pub password_hash: String,
    pub created_at: chrono::DateTime<Utc>,
}

/// Represents the claims (payload) inside our JWT.
/// We are only storing the user's ID here for simplicity.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub user_id: Uuid, // The subject of the token, typically the user ID
    pub exp: usize, // Required for validation - expiration time
}

impl Credentials {
    /// Hashes the password using the Argon2 algorithm.
    pub fn hash_password(&self) -> Result<String, argon2::password_hash::Error> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let password_hash = argon2.hash_password(self.password.as_bytes(), &salt)?.to_string();
        Ok(password_hash)
    }

    /// Verifies a plain-text password against a stored Argon2 hash.
    pub fn verify_password(&self, password_hash: &str) -> bool {
        let parsed_hash = match PasswordHash::new(password_hash) {
            Ok(h) => h,
            Err(_) => return false,
        };
        Argon2::default().verify_password(self.password.as_bytes(), &parsed_hash).is_ok()
    }
}

/// Generates a JSON Web Token (JWT) for a given user ID.
pub fn create_jwt_token(user_id: Uuid, jwt_secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let expiration_time = Utc::now()
        .checked_add_signed(chrono::Duration::hours(24))
        .expect("valid timestamp")
        .timestamp();

    let claims = Claims {
        user_id,
        exp: expiration_time as usize,
    };

   let header = Header::default();
   let encoding_key = EncodingKey::from_secret(jwt_secret.as_bytes());
    encode(&header, &claims, &encoding_key)
}

/// Validates a JWT and returns the claims if the token is valid.
pub fn validate_jwt_token(token: &str, jwt_secret: &str) -> Result<TokenData<Claims>, jsonwebtoken::errors::Error> {
    decode::<Claims>(token, &DecodingKey::from_secret(jwt_secret.as_bytes()), &Validation::default())
}

