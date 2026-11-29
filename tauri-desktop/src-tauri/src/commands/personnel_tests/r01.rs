//! Substitution tests exercise real native commands and authenticated rows.
use super::*;

#[tokio::test]
async fn password_aad_rejects_same_column_between_records() {
    let f=fixture().await;
    let a=create_password(password(None),f.app.state(),f.context.clone()).await.unwrap();
    let mut request=password(None);request.title="Other object".into();request.password="synthetic distinct secret B".into();
    let b=create_password(request,f.app.state(),f.context.clone()).await.unwrap();
    {
        let state=f.app.state::<AppState>();let database=state.db.lock().await;
        sqlx::query("UPDATE passwords SET password=(SELECT password FROM passwords WHERE id=?) WHERE id=?")
            .bind(a).bind(b).execute(&database.as_ref().unwrap().pool).await.unwrap();
    }
    assert_eq!(decrypt_password(a,f.app.state(),f.context.clone()).await.unwrap(),"synthetic password sentinel");
    assert!(decrypt_password(b,f.app.state(),f.context.clone()).await.is_err(),"same-owner ciphertext from A was accepted on B");
}

#[tokio::test]
async fn linked_totp_aad_rejects_same_column_between_records() {
    let f=fixture().await;
    let a=create_password(password(Some("JBSWY3DPEHPK3PXP")),f.app.state(),f.context.clone()).await.unwrap();
    let mut request=password(Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));request.title="Other TOTP object".into();
    let b=create_password(request,f.app.state(),f.context.clone()).await.unwrap();
    {
        let state=f.app.state::<AppState>();let database=state.db.lock().await;
        sqlx::query("UPDATE passwords SET totp_secret=(SELECT totp_secret FROM passwords WHERE id=?) WHERE id=?")
            .bind(a).bind(b).execute(&database.as_ref().unwrap().pool).await.unwrap();
    }
    assert!(generate_password_totp(a,f.app.state(),f.context.clone()).await.is_ok());
    assert!(generate_password_totp(b,f.app.state(),f.context.clone()).await.is_err(),"linked seed from A was accepted on B");
}

fn card() -> CreatePaymentCardRequest {
    CreatePaymentCardRequest {
        title:"Synthetic card".into(),cardholder_name:"Synthetic holder".into(),
        card_number:"4111111111111111".into(),exp_month:"12".into(),exp_year:"2030".into(),
        cvv:"123".into(),notes:Some("Synthetic notes".into()),
    }
}

#[tokio::test]
async fn card_aad_rejects_same_column_between_records() {
    let f=fixture().await;
    let a=create_payment_card(card(),f.app.state(),f.context.clone()).await.unwrap();
    let mut input=card();input.card_number="5555555555554444".into();input.cvv="456".into();
    let b=create_payment_card(input,f.app.state(),f.context.clone()).await.unwrap();
    {
        let state=f.app.state::<AppState>();let database=state.db.lock().await;
        sqlx::query("UPDATE payment_cards SET card_number=(SELECT card_number FROM payment_cards WHERE id=?),cvv=(SELECT cvv FROM payment_cards WHERE id=?) WHERE id=?")
            .bind(a).bind(a).bind(b).execute(&database.as_ref().unwrap().pool).await.unwrap();
    }
    assert_eq!(decrypt_payment_card_secret(a,f.app.state(),f.context.clone()).await.unwrap().card_number,"4111111111111111");
    assert!(decrypt_payment_card_secret(b,f.app.state(),f.context.clone()).await.is_err(),"same-owner PAN/CVV from A were accepted on B");
}

#[tokio::test]
async fn card_metadata_substitution_is_an_explicit_error() {
    let f=fixture().await;
    let a=create_payment_card(card(),f.app.state(),f.context.clone()).await.unwrap();
    let b=create_payment_card(card(),f.app.state(),f.context.clone()).await.unwrap();
    {
        let state=f.app.state::<AppState>();let database=state.db.lock().await;
        sqlx::query("UPDATE payment_cards SET title=(SELECT title FROM payment_cards WHERE id=?) WHERE id=?")
            .bind(a).bind(b).execute(&database.as_ref().unwrap().pool).await.unwrap();
    }
    assert!(get_payment_cards(f.app.state(),f.context.clone()).await.is_err(),"substituted card metadata was presented as a valid list");
}
