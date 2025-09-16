use actix_web::{
    post,get, web, App, HttpServer, Responder, HttpResponse,
};
use actix_web::http::header::HeaderMap;
use actix_web::HttpRequest;
use serde_json::json;
use sqlx::PgPool;
use dotenv::dotenv;
use uuid::Uuid;
use std::env;
use jsonwebtoken::TokenData;

mod models;
use models::{Credentials, User, Claims , create_jwt_token, validate_jwt_token};

/// Represents the application state, which we will share across all handlers.
/// This will hold our database connection pool and other configurations.
struct AppState {
    db: PgPool,
    jwt_secret: String,
}

/// Handler for the user registration route.
#[post("/api/register")]
async fn register_user(
    app_state: web::Data<AppState>,
    credentials: web::Json<Credentials>,
) -> impl Responder {
    // 1. Hash the password
    let hashed_password = match credentials.hash_password() {
        Ok(hash) => hash,
        Err(_) => return HttpResponse::InternalServerError().json(json!({"error": "Failed to hash password"})),
    };

    // 2. Create a new user entry
    let new_user = User {
        id: Uuid::new_v4(),
        email: credentials.email.clone(),
        password_hash: hashed_password,
        created_at: chrono::Utc::now(),
    };

    // 3. Save the new user to the database
    match sqlx::query_as!(
        User,
        "INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3) RETURNING id, email, password_hash, created_at",
        new_user.id,
        new_user.email,
        new_user.password_hash
    )
    .fetch_one(&app_state.db)
    .await
    {
        Ok(_) => HttpResponse::Created().json(json!({"message": "User registered successfully"})),
        Err(e) => {
            eprintln!("Failed to register user: {}", e);
            HttpResponse::InternalServerError().json(json!({"error": "Failed to register user"}))
        }
    }
}
/// Handler for the user login route.
#[post("/api/login")]
async fn login_user(
    app_state: web::Data<AppState>,
    credentials: web::Json<Credentials>,
) -> impl Responder {
    // 1. Find the user by email in the database
    let user_option = sqlx::query_as!(
        User,
        "SELECT id, email, password_hash, created_at FROM users WHERE email = $1",
        credentials.email
    )
    .fetch_optional(&app_state.db)
    .await;

    let user = match user_option {
        Ok(Some(u)) => u,
        _ => return HttpResponse::Unauthorized().json(json!({"error": "Invalid email or password"})),
    };
        // 2. Verify the submitted password against the stored hash
    if !credentials.verify_password(&user.password_hash) {
        return HttpResponse::Unauthorized().json(json!({"error": "Invalid email or password"}));
    }

    // 3. If password is valid, create a JWT
    let token = match create_jwt_token(user.id, &app_state.jwt_secret) {
        Ok(t) => t,
        Err(_) => return HttpResponse::InternalServerError().json(json!({"error": "Failed to generate token"})),
    };

    // 4. Return the token in the response
    HttpResponse::Ok().json(json!({"token": token}))
}

#[get("/api/protected")]
async fn protected_route(
    app_state: web::Data<AppState>,
    req: HttpRequest,
) -> impl Responder {
    //1. Get the Authorization header from the HttpRequest object
    let headers: &HeaderMap = req.headers();
    let auth_header = match headers.get("Authorization") {
        Some(header) => header.to_str().unwrap_or(""),
        None => return HttpResponse::Unauthorized().json(json!({"error": "Missing Authorization header"})),
    };

    //2. Extract the token from "Bearer <token>"
    if !auth_header.starts_with("Bearer ") {
        return HttpResponse::Unauthorized().json(json!({"error": "Invalid token format"}));
    }
    let token = auth_header.trim_start_matches("Bearer ");

    // 3. Validate the token using our function
    let token_data: TokenData<Claims> = match validate_jwt_token(token, &app_state.jwt_secret) {
        Ok(data) => data,
        Err(_) => return HttpResponse::Unauthorized().json(json!({"error": "Invalid or expired token"})),

    };
    // 4. Return a success message with the user ID from the token 
    let user_id = token_data.claims.user_id.to_string();
    HttpResponse::Ok().json(json!({"message": format!("Welcome, user {}! This is a protected route.", user_id)}))
}


/// Main function to start the Actix-Web server.
#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load environment variables from the .env file.
    dotenv().ok();

    // Set up the database connection pool.
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool = PgPool::connect(&database_url)
        .await
        .expect("Failed to create PostgreSQL connection pool");

        // Get the JWT secret from environment variables.
    let jwt_secret = env::var("JWT_SECRET").expect("JWT_SECRET must be set");

    // Run database migrations on startup.
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run database migrations");

    println!("Server running on http://127.0.0.1:8080");

    // Start the HTTP server.
    HttpServer::new(move || {
        App::new()
            // Pass the database pool and JWT secret to the application state
            .app_data(web::Data::new(AppState {
                db: pool.clone(),
                jwt_secret: jwt_secret.clone(),
            }))
            // Register our routes
            .service(register_user)
            .service(login_user)
            .service(protected_route)
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
