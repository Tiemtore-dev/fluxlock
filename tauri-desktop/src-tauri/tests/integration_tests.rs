// Tests d'intégration pour FluXlock

use fluxlock_lib::config::Config;
use fluxlock_lib::database::Database;
use fluxlock_lib::password_store;
use fluxlock_lib::secure_key::SecureKey;
use fluxlock_lib::CreatePasswordRequest;
use tempfile::TempDir;

#[tokio::test]
async fn test_database_initialization() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.db");

    let db = Database::new(&db_path).await.unwrap();
    db.initialize().await.unwrap();

    println!("✅ Base de données initialisée avec succès");
}

#[tokio::test]
async fn test_user_creation() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.db");

    let db = Database::new(&db_path).await.unwrap();
    db.initialize().await.unwrap();

    let user_id = db
        .create_user("testuser", "test@test.com", "hash123", "salt123")
        .await
        .unwrap();

    assert!(user_id > 0, "User ID doit être positif");

    let user = db.get_user_by_username("testuser").await.unwrap();
    assert!(user.is_some(), "Utilisateur doit exister");

    let user = user.unwrap();
    assert_eq!(user.username, "testuser");
    assert_eq!(user.email, "test@test.com");

    println!("✅ Utilisateur créé et récupéré avec succès");
}

#[tokio::test]
async fn test_password_operations() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.db");

    let db = Database::new(&db_path).await.unwrap();
    db.initialize().await.unwrap();

    let user_id = db
        .create_user("user1", "u1@test.com", "hash", "salt")
        .await
        .unwrap();
    let key = SecureKey::from_slice(&[0x42; 32]);

    let pwd_id = password_store::insert(
        &db,
        &key,
        user_id,
        &CreatePasswordRequest {
            title: "Test Password".into(),
            username: Some("testuser".into()),
            password: "secret_password_value".into(),
            url: Some("https://test.com".into()),
            notes: None,
            category: Some("General".into()),
            totp_secret: None,
        },
    )
    .await
    .unwrap();

    assert!(pwd_id > 0);

    let raw_rows = db.get_passwords(user_id).await.unwrap();
    assert_eq!(raw_rows.len(), 1);
    assert_ne!(raw_rows[0].title, "Test Password");
    assert!(raw_rows[0].crypto_id.is_some());

    let root = password_store::migrate(&db, &key, user_id).await.unwrap();
    let secret = password_store::decrypt(
        &raw_rows[0],
        &root,
        "password",
        &raw_rows[0].password,
        &key,
    )
    .unwrap();
    assert_eq!(secret, "secret_password_value");

    let decrypted = password_store::metadata(raw_rows.into_iter().next().unwrap(), &root, &key).unwrap();
    assert_eq!(decrypted.title, "Test Password");
    assert_eq!(decrypted.username.as_deref(), Some("testuser"));
    assert_eq!(decrypted.url.as_deref(), Some("https://test.com"));
    assert_eq!(decrypted.category.as_deref(), Some("General"));

    println!("✅ Opérations password chiffrées v3 réussies");
}

#[tokio::test]
async fn test_single_database_for_operations() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.db");

    let db = Database::new(&db_path).await.unwrap();
    db.initialize().await.unwrap();

    let user_id = db
        .create_user("alluser", "all@test.com", "hash", "salt")
        .await
        .unwrap();
    let key = SecureKey::from_slice(&[0x24; 32]);

    password_store::insert(
        &db,
        &key,
        user_id,
        &CreatePasswordRequest {
            title: "pwd".into(),
            username: Some("user".into()),
            password: "enc".into(),
            url: None,
            notes: None,
            category: Some("cat".into()),
            totp_secret: None,
        },
    )
    .await
    .unwrap();

    let user_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&db.pool)
        .await
        .unwrap();

    let pwd_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM passwords")
        .fetch_one(&db.pool)
        .await
        .unwrap();

    assert_eq!(user_count.0, 1);
    assert_eq!(pwd_count.0, 1);

    println!("✅ Opérations utilisent une seule base de données");
}

#[test]
fn test_config_default() {
    let config = Config::default();

    assert_eq!(config.p2p_port, 52820);
    assert_eq!(config.beacon_port, 52821);
    assert!(config.argon2_memory_kb >= 19456);

    println!("✅ Configuration par défaut correcte");
}

#[test]
fn test_config_from_env() {
    let config = Config::from_env();

    assert!(config.validate().is_ok());

    println!("✅ Configuration chargée depuis environnement");
}

#[tokio::test]
async fn a_vault_has_one_owner_even_during_concurrent_registration() {
    let temp = TempDir::new().unwrap();
    let db = Database::new(&temp.path().join("vault.db")).await.unwrap();
    db.initialize().await.unwrap();
    assert!(db.get_vault_owner().await.unwrap().is_none());

    let (first, second) = tokio::join!(
        db.create_user("first", "first@example.net", "hash", "salt"),
        db.create_user("second", "second@example.net", "hash", "salt"),
    );
    let winner = match (first, second) {
        (Ok(id), Err(_)) | (Err(_), Ok(id)) => id,
        _ => panic!("Exactly one registration must succeed"),
    };
    assert_eq!(db.get_vault_owner().await.unwrap().unwrap().id, winner);

    sqlx::query("INSERT INTO users (username, email, password_hash, crypto_salt) VALUES (?, ?, ?, ?)")
        .bind("legacy")
        .bind("legacy@example.net")
        .bind("hash")
        .bind("salt")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db.get_vault_owner().await.is_err());
}
